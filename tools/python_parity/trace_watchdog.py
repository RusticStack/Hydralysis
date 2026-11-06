"""Python's answers for tests/test_trace_watchdog_native.py: `trace_watchdog.capture_stacks` (hy-trace `capture`, `stall`).

The Python test captured the same sleeping process with both implementations and compared threads and frames. A live
process's stacks cannot be frozen into a fixture (addresses, thread ids and module bases change every run), so what is
recorded is the part that does not depend on the run:

    refused     the whole answer for a process that does not exist (pid 0x7FFFFFF0): state, reason text, key order
    keys        the key order of a captured answer, of a captured thread and of a frame, from a capture of a child
                Python whose threads all sleep (only the key lists are kept)

The cargo test `rust/crates/hy-trace/tests/python_parity_trace_watchdog.rs` compares `hy_trace::stall::capture_stacks_value`
(the answer the pyo3 binding built, in the same order) with both. The live capture itself (every thread, suspended only
for the register read, the target keeps running) is the cargo test `stall::tests::test_captures_every_thread_without_stopping_the_target`.
"""

from __future__ import annotations

import subprocess
import sys
import time

REPLACES = "tests/test_trace_watchdog_native.py"

SLEEPERS = "import threading,time\nfor _ in range(3): threading.Thread(target=time.sleep,args=(60,),daemon=True).start()\ntime.sleep(60)"
MISSING = 0x7FFFFFF0


def record():
    from hydralysis import trace_watchdog as wd

    refused = wd.capture_stacks(MISSING)
    child = subprocess.Popen([sys.executable, "-c", SLEEPERS])
    try:
        time.sleep(1.5)
        captured = wd.capture_stacks(child.pid)
    finally:
        child.kill()
        child.wait()
    assert captured["state"] == "captured", captured
    thread = next(t for t in captured["threads"] if t["state"] == "captured" and t["frames"])
    return {"missing_pid": MISSING, "depth": 24, "scan_bytes": 4096, "refused": refused,
            "note": captured["note"], "keys": {"captured": list(captured), "thread": list(thread), "frame": list(thread["frames"][0])}}
