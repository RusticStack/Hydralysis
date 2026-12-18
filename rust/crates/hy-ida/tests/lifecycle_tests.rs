mod common;

use common::{FakeIdaTransport, SharedFakeTransport, sample_config};
use hy_ida::cache::sha256_file;
use hy_ida::config::{compute_seal, inspect_ida_backend, resolve_ida_config, save_ida_config};
use hy_ida::error::IdaError;
use hy_ida::lifecycle::{IdaPool, OpenIdbRequest, PoolConfig};
use hy_ida::protocol::{METHOD_EXECUTE_PYTHON, METHOD_FUNCTIONS};
use hy_ida::transport::{ExternalCommandTransport, IdaTransport};
use serde_json::{Map, json};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[test]
fn open_verifies_sha256_and_refuses_wrong_build() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("swkotor.exe");
    std::fs::write(&exe, b"MZ-FAKE-PE-CONTENT").unwrap();
    let actual_sha = sha256_file(&exe).unwrap();

    let fake = FakeIdaTransport::new(&"b".repeat(64));
    let pool = IdaPool::new(sample_config(dir.path()), PoolConfig::default(), Arc::new(SharedFakeTransport(Arc::clone(&fake))));

    let idb = dir.path().join("swkotor.i64");
    let err = pool
        .open(
            &OpenIdbRequest {
                exe: Some(exe.clone()),
                idb: idb.clone(),
                expected_sha256: None,
                reanalyze: false,
                timeout_s: Some(30),
                load: Default::default(),
            },
            None,
        )
        .unwrap_err();
    assert!(matches!(err, IdaError::WrongBuild { .. }), "expected WrongBuild, got {err:?}");
    assert_eq!(pool.active_count(), 0);

    *fake.reported_sha256.lock().unwrap() = actual_sha.clone();
    let opened = pool
        .open(
            &OpenIdbRequest {
                exe: Some(exe),
                idb,
                expected_sha256: Some(actual_sha.clone()),
                reanalyze: false,
                timeout_s: Some(30),
                load: Default::default(),
            },
            None,
        )
        .unwrap();
    assert_eq!(opened.sha256, actual_sha);
    assert!(!opened.reused);
    assert!(!opened.resumed);
    assert_eq!(pool.active_count(), 1);
}

#[test]
fn worker_is_reused_across_consecutive_calls() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "a".repeat(64);
    let fake = FakeIdaTransport::new(&sha);
    let pool = IdaPool::new(sample_config(dir.path()), PoolConfig::default(), Arc::new(SharedFakeTransport(Arc::clone(&fake))));
    let idb = dir.path().join("game.i64");

    let first = pool
        .open(
            &OpenIdbRequest {
                exe: None,
                idb: idb.clone(),
                expected_sha256: Some(sha.clone()),
                reanalyze: false,
                timeout_s: None,
                load: Default::default(),
            },
            None,
        )
        .unwrap();
    let second = pool
        .open(
            &OpenIdbRequest {
                exe: None,
                idb: idb.clone(),
                expected_sha256: Some(sha),
                reanalyze: false,
                timeout_s: None,
                load: Default::default(),
            },
            None,
        )
        .unwrap();

    assert!(!first.reused);
    assert!(second.reused);
    assert_eq!(first.worker_pid, second.worker_pid);

    let _ = pool.call(&idb, METHOD_FUNCTIONS, Map::new(), None, None).unwrap();
    let _ = pool.call(&idb, METHOD_FUNCTIONS, Map::new(), None, None).unwrap();
    assert_eq!(fake.counters.spawns.load(Ordering::SeqCst), 1);
}

#[test]
fn single_flight_concurrent_open_spawns_once() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "c".repeat(64);
    let mut fake_raw = FakeIdaTransport::new(&sha);
    Arc::get_mut(&mut fake_raw).unwrap().open_delay = Duration::from_millis(80);
    let fake = fake_raw;

    let pool = Arc::new(IdaPool::new(sample_config(dir.path()), PoolConfig::default(), Arc::new(SharedFakeTransport(Arc::clone(&fake)))));
    let idb = dir.path().join("concurrent.i64");

    let mut threads = Vec::new();
    for _ in 0..8 {
        let pool = Arc::clone(&pool);
        let idb = idb.clone();
        let sha = sha.clone();
        threads.push(std::thread::spawn(move || {
            pool.open(
                &OpenIdbRequest { exe: None, idb, expected_sha256: Some(sha), reanalyze: false, timeout_s: None, load: Default::default() },
                None,
            )
            .unwrap()
        }));
    }

    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(fake.counters.spawns.load(Ordering::SeqCst), 1);
    assert_eq!(fake.counters.opens.load(Ordering::SeqCst), 1);
    let first_pid = results[0].worker_pid;
    assert!(results.iter().all(|r| r.worker_pid == first_pid));
}

#[test]
fn close_saves_releases_lease_and_next_open_resumes() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "d".repeat(64);
    let fake = FakeIdaTransport::new(&sha);
    let pool = IdaPool::new(sample_config(dir.path()), PoolConfig::default(), Arc::new(SharedFakeTransport(Arc::clone(&fake))));
    let idb = dir.path().join("resume.i64");

    let first = pool
        .open(
            &OpenIdbRequest {
                exe: None,
                idb: idb.clone(),
                expected_sha256: Some(sha.clone()),
                reanalyze: false,
                timeout_s: None,
                load: Default::default(),
            },
            None,
        )
        .unwrap();
    assert!(!first.resumed);

    let closed = pool.close(&idb).unwrap();
    assert!(closed.saved);
    assert!(closed.closed);
    assert!(idb.is_file(), "fake save_database should write .i64");
    assert_eq!(pool.active_count(), 0);
    assert_eq!(fake.counters.saves.load(Ordering::SeqCst), 1);
    assert_eq!(fake.counters.closes.load(Ordering::SeqCst), 1);

    let second = pool
        .open(
            &OpenIdbRequest {
                exe: None,
                idb: idb.clone(),
                expected_sha256: Some(sha),
                reanalyze: false,
                timeout_s: None,
                load: Default::default(),
            },
            None,
        )
        .unwrap();
    assert!(second.resumed, "second open after close must resume saved .i64");
    assert!(!second.reused);
    assert_ne!(first.worker_pid, second.worker_pid);
    assert_eq!(fake.counters.spawns.load(Ordering::SeqCst), 2);
}

#[test]
fn crash_recovery_respawns_for_idempotent_reads_but_not_mutating_script() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "e".repeat(64);
    let fake = FakeIdaTransport::new(&sha);
    let pool = IdaPool::new(sample_config(dir.path()), PoolConfig::default(), Arc::new(SharedFakeTransport(Arc::clone(&fake))));
    let idb = dir.path().join("crash.i64");

    pool.open(
        &OpenIdbRequest {
            exe: None,
            idb: idb.clone(),
            expected_sha256: Some(sha),
            reanalyze: false,
            timeout_s: None,
            load: Default::default(),
        },
        None,
    )
    .unwrap();

    fake.fail_next_call_dead.store(true, Ordering::SeqCst);
    let reply = pool.call(&idb, METHOD_FUNCTIONS, Map::new(), None, None).unwrap();
    assert_eq!(reply["total"], json!(8966));
    assert_eq!(fake.counters.spawns.load(Ordering::SeqCst), 2);

    // a script may have changed something before the crash: never retried silently
    fake.fail_next_call_dead.store(true, Ordering::SeqCst);
    let err = pool.call(&idb, METHOD_EXECUTE_PYTHON, Map::new(), None, None).unwrap_err();
    assert!(matches!(err, IdaError::WorkerDead(_)), "expected WorkerDead, got {err:?}");
    assert_eq!(fake.counters.spawns.load(Ordering::SeqCst), 2);
}

#[test]
fn cross_process_lease_contention_returns_database_busy() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "1".repeat(64);
    let fake1 = FakeIdaTransport::new(&sha);
    let fake2 = FakeIdaTransport::new(&sha);

    let pool1 = IdaPool::new(
        sample_config(dir.path()),
        PoolConfig { lease_timeout_s: 0.1, ..PoolConfig::default() },
        Arc::new(SharedFakeTransport(Arc::clone(&fake1))),
    );
    let pool2 = IdaPool::new(
        sample_config(dir.path()),
        PoolConfig { lease_timeout_s: 0.1, ..PoolConfig::default() },
        Arc::new(SharedFakeTransport(Arc::clone(&fake2))),
    );
    let idb = dir.path().join("leased.i64");

    pool1
        .open(
            &OpenIdbRequest {
                exe: None,
                idb: idb.clone(),
                expected_sha256: Some(sha.clone()),
                reanalyze: false,
                timeout_s: None,
                load: Default::default(),
            },
            None,
        )
        .unwrap();

    let err = pool2
        .open(
            &OpenIdbRequest {
                exe: None,
                idb: idb.clone(),
                expected_sha256: Some(sha.clone()),
                reanalyze: false,
                timeout_s: None,
                load: Default::default(),
            },
            None,
        )
        .unwrap_err();
    assert!(matches!(err, IdaError::DatabaseBusy { .. }), "expected DatabaseBusy, got {err:?}");

    pool1.close(&idb).unwrap();
    let opened = pool2
        .open(
            &OpenIdbRequest { exe: None, idb, expected_sha256: Some(sha), reanalyze: false, timeout_s: None, load: Default::default() },
            None,
        )
        .unwrap();
    assert!(opened.resumed);
}

#[test]
fn stale_idle_worker_is_pinged_and_recovered_when_dead() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "2".repeat(64);
    let fake = FakeIdaTransport::new(&sha);
    let pool = IdaPool::new(
        sample_config(dir.path()),
        PoolConfig { stale_ping_after: Duration::ZERO, ..PoolConfig::default() },
        Arc::new(SharedFakeTransport(Arc::clone(&fake))),
    );
    let idb = dir.path().join("stale.i64");

    pool.open(
        &OpenIdbRequest {
            exe: None,
            idb: idb.clone(),
            expected_sha256: Some(sha),
            reanalyze: false,
            timeout_s: None,
            load: Default::default(),
        },
        None,
    )
    .unwrap();

    let _ = pool.call(&idb, METHOD_FUNCTIONS, Map::new(), None, None).unwrap();
    assert_eq!(fake.counters.pings.load(Ordering::SeqCst), 1);
    assert_eq!(fake.counters.spawns.load(Ordering::SeqCst), 1);

    fake.fail_next_ping_dead.store(true, Ordering::SeqCst);
    let _ = pool.call(&idb, METHOD_FUNCTIONS, Map::new(), None, None).unwrap();
    assert_eq!(fake.counters.spawns.load(Ordering::SeqCst), 2);
}

#[test]
fn silent_worker_death_between_calls_triggers_transparent_respawn() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "3".repeat(64);
    let fake = FakeIdaTransport::new(&sha);
    let pool = IdaPool::new(sample_config(dir.path()), PoolConfig::default(), Arc::new(SharedFakeTransport(Arc::clone(&fake))));
    let idb = dir.path().join("silent_death.i64");

    pool.open(
        &OpenIdbRequest {
            exe: None,
            idb: idb.clone(),
            expected_sha256: Some(sha),
            reanalyze: false,
            timeout_s: None,
            load: Default::default(),
        },
        None,
    )
    .unwrap();
    assert_eq!(fake.counters.spawns.load(Ordering::SeqCst), 1);

    fake.kill_all_live_handles();
    let reply = pool.call(&idb, METHOD_FUNCTIONS, Map::new(), None, None).unwrap();
    assert_eq!(reply["total"], json!(8966));
    assert_eq!(fake.counters.spawns.load(Ordering::SeqCst), 2);
}

#[cfg(unix)]
#[test]
fn external_command_transport_speaks_newline_json_rpc_over_stdio() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "4".repeat(64);
    let mut cfg = sample_config(dir.path());
    // answers open_database, ping, save and close
    let script = format!(
        r#"while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"open_database"'*)
      printf '{{"id":%s,"ok":true,"result":{{"sha256":"{sha}","image_base":"0x400000","bits":64,"functions":42,"resumed":false}}}}\n' "$id"
      ;;
    *'"method":"ping"'*)
      printf '{{"id":%s,"ok":true,"result":{{"pong":true}}}}\n' "$id"
      ;;
    *'"method":"save_database"'*)
      printf '{{"id":%s,"ok":true,"result":{{"saved":true}}}}\n' "$id"
      ;;
    *'"method":"close_database"'*)
      printf '{{"id":%s,"ok":true,"result":{{"closed":true}}}}\n' "$id"
      exit 0
      ;;
    *)
      printf '{{"id":%s,"ok":true,"result":{{"echo":true}}}}\n' "$id"
      ;;
  esac
done"#
    );
    cfg.worker_command = vec!["sh".into(), "-c".into(), script];

    let pool = IdaPool::new(cfg, PoolConfig::default(), Arc::new(ExternalCommandTransport));
    let idb = dir.path().join("stdio.i64");
    let opened = pool
        .open(
            &OpenIdbRequest {
                exe: None,
                idb: idb.clone(),
                expected_sha256: Some(sha.clone()),
                reanalyze: false,
                timeout_s: Some(10),
                load: Default::default(),
            },
            None,
        )
        .unwrap();
    assert_eq!(opened.sha256, sha);
    assert_eq!(opened.functions, 42);
    assert!(opened.worker_pid.is_some());

    let pong = pool.call(&idb, "ping", Map::new(), Some(5_000), None).unwrap();
    assert_eq!(pong["pong"], json!(true));

    let closed = pool.close(&idb).unwrap();
    assert!(closed.saved);
    assert!(closed.closed);
}

#[test]
fn external_command_transport_refuses_empty_worker_command() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = sample_config(dir.path());
    let transport = ExternalCommandTransport;
    let err = transport.spawn(&cfg, &dir.path().join("x.i64")).err().unwrap();
    assert!(matches!(err, IdaError::Config(_)), "expected Config error, got {err:?}");
}

#[test]
fn backend_config_save_resolve_and_seal_verification() {
    let dir = tempfile::tempdir().unwrap();
    let ida_dir = dir.path().join("ida95");
    std::fs::create_dir_all(&ida_dir).unwrap();
    let idat = ida_dir.join(if cfg!(windows) { "idat.exe" } else { "idat" });
    std::fs::write(&idat, b"FAKE-IDAT").unwrap();

    let cfg = sample_config(&ida_dir);
    let saved = save_ida_config(dir.path(), &cfg).unwrap();
    assert!(saved.seal.is_some());
    assert_eq!(saved.seal.as_deref(), Some(compute_seal(&saved).as_str()));

    let resolved = resolve_ida_config(&json!({}), dir.path()).unwrap().unwrap();
    assert_eq!(resolved.engine_version, "9.5.0");

    let report = inspect_ida_backend(&json!({}), dir.path()).unwrap();
    assert!(report.ready, "idat runs the worker that ships with Hydralysis: {report:?}");
    assert!(report.seal_ok);

    let mut configured = resolve_ida_config(&json!({}), dir.path()).unwrap().unwrap();
    configured.worker_command = vec!["worker".into()];
    save_ida_config(dir.path(), &configured).unwrap();
    let report = inspect_ida_backend(&json!({}), dir.path()).unwrap();
    assert!(report.ready, "expected ready report once a worker command is configured: {report:?}");
    assert!(report.seal_ok);

    std::fs::write(&idat, b"MODIFIED-IDAT-BINARY").unwrap();
    let report = inspect_ida_backend(&json!({}), dir.path()).unwrap();
    assert!(!report.ready);
    assert!(!report.seal_ok);
}

#[test]
fn an_idle_database_is_handed_to_another_process_that_waits_for_it() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "3".repeat(64);
    let pool = || {
        let fake = FakeIdaTransport::new(&sha);
        Arc::new(IdaPool::new(sample_config(dir.path()), PoolConfig::default(), Arc::new(SharedFakeTransport(fake))))
    };
    let (holder, other) = (pool(), pool());
    let request = OpenIdbRequest {
        exe: None,
        idb: dir.path().join("shared.i64"),
        expected_sha256: Some(sha.clone()),
        reanalyze: false,
        timeout_s: None,
        load: Default::default(),
    };
    holder.open(&request, None).unwrap();
    holder.share();

    other.open(&request, None).expect("the holder gives the idle database up");
    assert_eq!((holder.active_count(), other.active_count()), (0, 1));
    let left: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".wanted"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[cfg(windows)]
#[test]
fn an_external_worker_that_does_not_answer_is_stopped_at_its_limit_or_when_cancelled() {
    use hy_ida::protocol::WorkerRequest;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = sample_config(dir.path());
    // reads nothing and prints nothing for a minute
    cfg.worker_command = ["cmd.exe", "/d", "/c", "ping -n 60 127.0.0.1 >nul"].map(str::to_owned).to_vec();
    let request = |timeout_ms| WorkerRequest { id: 1, method: "functions".into(), params: Map::new(), timeout_ms };

    let worker = ExternalCommandTransport.spawn(&cfg, &dir.path().join("x.i64")).unwrap();
    let began = std::time::Instant::now();
    let slow = worker.call(&request(300), None).unwrap_err();
    assert!(matches!(&slow, IdaError::WorkerFailed { code, .. } if code == "timeout"), "{slow:?}");
    assert!(began.elapsed() < Duration::from_secs(20), "the limit did not hold");
    assert!(!worker.is_alive());

    let worker = ExternalCommandTransport.spawn(&cfg, &dir.path().join("y.i64")).unwrap();
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let cancel = || asked.fetch_add(1, Ordering::SeqCst) > 2;
    let cancelled = worker.call(&request(60_000), Some(&cancel)).unwrap_err();
    assert!(matches!(cancelled, IdaError::Cancelled(_)), "{cancelled:?}");
    assert!(!worker.is_alive());
}
