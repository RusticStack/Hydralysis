//! Bounded authenticated JSON RPC over a single loopback connection (`runtime_ipc.py`): a four-byte big-endian length, then
//! UTF-8 JSON. The same frames, validation and error texts, so a Python client can drive a native worker and the reverse.

use crate::error::{Result, RunnerError};
use serde_json::{Map, Value, json};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

pub const MAX_FRAME: usize = 262_144;

fn is_hex(value: Option<&str>, len: usize) -> bool {
    value.is_some_and(|text| text.len() == len && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn is_uuid(value: Option<&Value>) -> bool {
    is_hex(value.and_then(Value::as_str), 32)
}

fn exceeded() -> RunnerError {
    RunnerError::timeout("local IPC deadline exceeded")
}

fn remaining(deadline: Instant) -> Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() { Err(exceeded()) } else { Ok(left) }
}

fn io_error(error: std::io::Error) -> RunnerError {
    if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) { exceeded() } else { RunnerError::os(&error) }
}

fn exact(connection: &mut TcpStream, length: usize, deadline: Instant) -> Result<Vec<u8>> {
    let mut result = vec![0u8; length];
    let mut got = 0;
    while got < length {
        connection.set_read_timeout(Some(remaining(deadline)?)).map_err(io_error)?;
        match connection.read(&mut result[got..]) {
            Ok(0) => return Err(RunnerError::value("runtime IPC peer closed an incomplete frame")),
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(io_error(e)),
        }
    }
    Ok(result)
}

/// One frame, as an object.
pub fn receive(connection: &mut TcpStream, deadline: Instant) -> Result<Map<String, Value>> {
    let head = exact(connection, 4, deadline)?;
    let length = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
    if !(1..=MAX_FRAME).contains(&length) {
        return Err(RunnerError::value(format!("local IPC frame must be 1..{MAX_FRAME} bytes")));
    }
    let body = exact(connection, length, deadline)?;
    match serde_json::from_slice::<Value>(&body) {
        Ok(Value::Object(value)) => Ok(value),
        Ok(_) => Err(RunnerError::value("runtime IPC frame must contain a JSON object")),
        Err(e) => Err(RunnerError::value(e.to_string())),
    }
}

/// One frame out.
pub fn send(connection: &mut TcpStream, value: &Value, deadline: Instant) -> Result<()> {
    let payload = serde_json::to_vec(value).map_err(|e| RunnerError::value(e.to_string()))?;
    if !(1..=MAX_FRAME).contains(&payload.len()) {
        return Err(RunnerError::value(format!("local IPC frame must be 1..{MAX_FRAME} bytes")));
    }
    connection.set_write_timeout(Some(remaining(deadline)?)).map_err(io_error)?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    connection.write_all(&frame).map_err(io_error)
}

/// The admitted request's fields, or the refusal. The secret is compared without an early exit.
fn validate(request: &Map<String, Value>, secret: &str) -> Result<()> {
    let token = request.get("token").and_then(Value::as_str);
    if !is_hex(token, 64) || !token.is_some_and(|t| crate::py::same_secret(t, secret)) {
        return Err(RunnerError::value("runtime IPC authentication failed"));
    }
    if !is_uuid(request.get("id")) {
        return Err(RunnerError::value("runtime IPC request id must be a full UUID hex value"));
    }
    if !request.get("action").and_then(Value::as_str).is_some_and(|a| (1..=32).contains(&a.chars().count())) {
        return Err(RunnerError::value("runtime IPC action must be a bounded name"));
    }
    if !request.get("args").is_some_and(Value::is_object) {
        return Err(RunnerError::value("runtime IPC args must be an object"));
    }
    if !request.get("deadline_s").and_then(Value::as_i64).is_some_and(|b| (1..=60).contains(&b)) {
        return Err(RunnerError::value("runtime IPC deadline_s must be 1..60"));
    }
    Ok(())
}

/// Serve exactly one request; true when it was admitted. Bad peers do not retire the target session. The connection has
/// `first_timeout` for the request.
pub fn serve(
    connection: &mut TcpStream,
    secret: &str,
    first_timeout: Duration,
    handler: impl FnOnce(&str, Map<String, Value>, u64) -> Result<Value>,
) -> bool {
    let mut request = Map::new();
    let mut admitted = false;
    let mut budget = first_timeout;
    let answer = || -> Result<()> {
        request = receive(connection, Instant::now() + first_timeout)?;
        validate(&request, secret)?;
        admitted = true;
        let deadline_s = request.get("deadline_s").and_then(Value::as_u64).unwrap_or(1);
        budget = Duration::from_secs(deadline_s + 3);
        let action = request.get("action").and_then(Value::as_str).unwrap_or_default().to_owned();
        let args = request.get("args").and_then(Value::as_object).cloned().unwrap_or_default();
        let result = handler(&action, args, deadline_s)?;
        let response = json!({"id": request.get("id"), "ok": true, "result": result});
        send(connection, &response, Instant::now() + budget)
    };
    if let Err(error) = answer() {
        // Never echo the incoming token field, arbitrary packet or secret.
        let text: String = error.message.replace(secret, "[redacted]").chars().take(2048).collect();
        let id = if is_uuid(request.get("id")) { request.get("id").cloned().unwrap_or(Value::Null) } else { Value::Null };
        let mut response = Map::new();
        response.insert("id".into(), id);
        response.insert("ok".into(), json!(false));
        response.insert("error".into(), json!(text));
        if let Some(name) = error.wire_type() {
            response.insert("error_type".into(), json!(name));
        }
        // The peer may already have closed or exceeded its deadline.
        let _ = send(connection, &Value::Object(response), Instant::now() + budget);
    }
    admitted
}

/// One round trip: the only destination is loopback; callers cannot supply URLs.
pub fn rpc(endpoint: &Map<String, Value>, packet: &Map<String, Value>, timeout: Duration) -> Result<Map<String, Value>> {
    let port = endpoint.get("port").filter(|p| !p.is_boolean()).and_then(Value::as_i64).filter(|p| (1..=65535).contains(p));
    let Some(port) = port else {
        return Err(RunnerError::value("runtime IPC endpoint has an invalid local port"));
    };
    let secret = endpoint.get("token").and_then(Value::as_str);
    if !is_hex(secret, 64) {
        return Err(RunnerError::value("runtime IPC endpoint has an invalid authentication secret"));
    }
    if !is_uuid(packet.get("id")) {
        return Err(RunnerError::value("local IPC request id must be a full UUID hex value"));
    }
    let deadline = Instant::now() + timeout;
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port as u16));
    let mut connection = TcpStream::connect_timeout(&address, remaining(deadline)?).map_err(io_error)?;
    let mut sealed = packet.clone();
    sealed.insert("token".into(), json!(secret));
    send(&mut connection, &Value::Object(sealed), deadline)?;
    let response = receive(&mut connection, deadline)?;
    if response.get("id") != packet.get("id") || !response.get("ok").is_some_and(Value::is_boolean) {
        return Err(RunnerError::value("runtime IPC response does not match the admitted request"));
    }
    Ok(response)
}

/// `request`: a validated packet, sent with `budget + 3` seconds for the round trip.
pub fn request(
    endpoint: &Map<String, Value>,
    id: &str,
    action: &str,
    args: &Map<String, Value>,
    budget: i64,
) -> Result<Map<String, Value>> {
    let token = endpoint.get("token").cloned().unwrap_or(Value::Null);
    let mut packet = Map::new();
    packet.insert("id".into(), json!(id));
    packet.insert("token".into(), token.clone());
    packet.insert("action".into(), json!(action));
    packet.insert("args".into(), Value::Object(args.clone()));
    packet.insert("deadline_s".into(), json!(budget));
    validate(&packet, token.as_str().unwrap_or_default())?;
    rpc(endpoint, &packet, Duration::from_secs((budget + 3) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    const SECRET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ID: &str = "0123456789abcdef0123456789abcdef";

    /// A server thread answering one connection, and the client's stream.
    fn pair(handler: fn(&str, Map<String, Value>, u64) -> Result<Value>) -> (std::thread::JoinHandle<bool>, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            serve(&mut c, SECRET, Duration::from_secs(3), handler)
        });
        (server, port)
    }

    fn endpoint(port: u16) -> Map<String, Value> {
        json!({"port": port, "token": SECRET}).as_object().cloned().unwrap()
    }

    #[test]
    fn a_request_is_answered_with_its_id() {
        let (server, port) = pair(|action, args, budget| Ok(json!({"action": action, "args": args, "budget": budget})));
        let args = json!({"x": 1}).as_object().cloned().unwrap();
        let reply = request(&endpoint(port), ID, "status", &args, 2).unwrap();
        assert_eq!(reply["id"], ID);
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["result"]["action"], "status");
        assert_eq!(reply["result"]["budget"], 2);
        assert!(server.join().unwrap());
    }

    #[test]
    fn a_handler_error_keeps_its_class_and_never_shows_the_secret() {
        let (server, port) = pair(|_, _, _| Err(RunnerError::permission(format!("leak {SECRET}"))));
        let reply = request(&endpoint(port), ID, "detach", &Map::new(), 2).unwrap();
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["error"], "leak [redacted]");
        assert_eq!(reply["error_type"], "PermissionError");
        assert!(server.join().unwrap());
    }

    #[test]
    fn a_runtime_error_has_no_error_type() {
        let (server, port) = pair(|_, _, _| Err(RunnerError::runtime("no")));
        let reply = request(&endpoint(port), ID, "x", &Map::new(), 2).unwrap();
        assert!(!reply.contains_key("error_type"));
        server.join().unwrap();
    }

    #[test]
    fn a_wrong_token_is_refused_and_not_admitted() {
        let (server, port) = pair(|_, _, _| Ok(Value::Null));
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let packet = json!({"id": ID, "token": "b".repeat(64), "action": "status", "args": {}, "deadline_s": 1});
        send(&mut c, &packet, Instant::now() + Duration::from_secs(2)).unwrap();
        let reply = receive(&mut c, Instant::now() + Duration::from_secs(2)).unwrap();
        assert_eq!(reply["error"], "runtime IPC authentication failed");
        assert_eq!(reply["id"], ID);
        assert!(!server.join().unwrap());
    }

    #[test]
    fn validation_says_which_field_is_wrong() {
        let ok = json!({"id": ID, "token": SECRET, "action": "a", "args": {}, "deadline_s": 1});
        let cases = [
            ("id", json!("x"), "runtime IPC request id must be a full UUID hex value"),
            ("action", json!(""), "runtime IPC action must be a bounded name"),
            ("action", json!("a".repeat(33)), "runtime IPC action must be a bounded name"),
            ("args", json!([]), "runtime IPC args must be an object"),
            ("deadline_s", json!(61), "runtime IPC deadline_s must be 1..60"),
            ("deadline_s", json!(true), "runtime IPC deadline_s must be 1..60"),
        ];
        for (key, value, message) in cases {
            let mut bad = ok.as_object().cloned().unwrap();
            bad.insert(key.into(), value);
            assert_eq!(validate(&bad, SECRET).unwrap_err().message, message);
        }
        assert!(validate(ok.as_object().unwrap(), SECRET).is_ok());
    }

    #[test]
    fn endpoints_are_checked_before_any_connection() {
        let packet = json!({"id": ID}).as_object().cloned().unwrap();
        let bad = json!({"port": true, "token": SECRET}).as_object().cloned().unwrap();
        assert_eq!(rpc(&bad, &packet, Duration::from_secs(1)).unwrap_err().message, "runtime IPC endpoint has an invalid local port");
        let bad = json!({"port": 5, "token": "x"}).as_object().cloned().unwrap();
        assert_eq!(
            rpc(&bad, &packet, Duration::from_secs(1)).unwrap_err().message,
            "runtime IPC endpoint has an invalid authentication secret"
        );
    }
}
