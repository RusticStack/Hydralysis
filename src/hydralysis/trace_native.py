"""Opt-in routing of the trace tool's pure logic to the Rust port (`hydralysis._native`, crate `hy-trace`).

On in Rust mode (`hydralysis._mode`), off in Python mode. A
missing extension or an input the port does not model (`hydralysis._native.TraceFallback`) leaves the call to the Python
implementation, which stays the specification: the tests under tests/test_trace*.py run against both.
"""

from __future__ import annotations

from hydralysis import _mode


def native():
    """The `hydralysis._native` module when routing is on and it carries the trace port, else None."""
    module = _mode.rust_module()
    return module if hasattr(module, "TraceFallback") else None


def function(name: str):
    """The native function NAME, or None (routing off, or this build of the extension lacks it)."""
    module = native()
    if module is None:
        return None
    return getattr(module, name, None)
