"""Bounded Windows native shared reads with native error preservation.

The native reader requests ordinary read access and shares read/write/delete.
It never changes permissions. Native error codes and filenames remain attached
to exceptions, including genuine access denials. The public reader closes its
handle before returning bytes; it does not guarantee that a filesystem permits
concurrent replacement while a handle remains open.

An open refused as missing or denied is retried only while a replace of the file
is in progress (the replace window, see `_open_after`); the Rust twin is
`hy_core::fsio::open_shared`.
"""

from __future__ import annotations

import ctypes
import os
import sys
import time
from contextlib import contextmanager
from functools import lru_cache

from hydralysis import _mode

DEFAULT_MAX_BYTES = 32 * 1024 * 1024


@lru_cache(maxsize=1)
def _kernel():
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                  wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.GetFileSizeEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_longlong)]
    kernel.GetFileSizeEx.restype = wintypes.BOOL
    kernel.ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                               ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
    kernel.ReadFile.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    return kernel


def _native_error(filename: str) -> OSError:
    error = ctypes.WinError(ctypes.get_last_error())
    error.filename = filename
    return error


# The replace window. On NTFS a replace is not atomic for a reader that looks the name up, and a rename that waits on the
# disk under load stretches that to milliseconds (measured: 17.5 ms in an ETW trace, retries up to 42 ms). Inside it an open
# fails in one of two ways: the name is missing (ERROR_FILE_NOT_FOUND: the old name went when the rename started, the new one
# comes when it completes), or the name led to the old file just as it was unlinked (ERROR_ACCESS_DENIED with
# STATUS_FILE_DELETED or STATUS_DELETE_PENDING). The second is looked up again at once. The first is looked up again while a
# sibling `<name>.<32 hex>.tmp` of durable.atomic_write is being renamed, and stands when the open right after a check
# that found none misses it too. Both stop after RETRY_TOTAL_S; a genuine denial (STATUS_ACCESS_DENIED) is raised at once. The Rust twin
# is hy_core::fsio::open_shared.
_ERROR_FILE_NOT_FOUND = 2
_ERROR_ACCESS_DENIED = 5
_ERROR_SHARING_VIOLATION = 32
_STATUS_DELETE_PENDING = 0xC0000056
_STATUS_FILE_DELETED = 0xC0000123
RETRY_TOTAL_S = 10.0
_FIRST_PAUSE_S = 0.0002
_MAX_PAUSE_S = 0.02
_monotonic = time.monotonic
_sleep = time.sleep


@lru_cache(maxsize=1)
def _finder():
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.FindFirstFileW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.WIN32_FIND_DATAW)]
    kernel.FindFirstFileW.restype = wintypes.HANDLE
    kernel.FindNextFileW.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.WIN32_FIND_DATAW)]
    kernel.FindNextFileW.restype = wintypes.BOOL
    kernel.FindClose.argtypes = [wintypes.HANDLE]
    kernel.FindClose.restype = wintypes.BOOL
    return kernel


def _is_temporary_of(candidate: str, name: str) -> bool:
    prefix = name + "."
    if not (candidate.startswith(prefix) and candidate.endswith(".tmp")):
        return False
    identity = candidate[len(prefix):-len(".tmp")]
    return len(identity) == 32 and all(c in "0123456789abcdefABCDEF" for c in identity)


def _temporaries(filename: str) -> list[str]:
    from ctypes import wintypes

    directory, name = os.path.split(os.path.abspath(filename))
    finder = _finder()
    data = wintypes.WIN32_FIND_DATAW()
    pattern = os.path.join(directory, name + ".*.tmp")
    if len(pattern) >= 240 and not pattern.startswith("\\\\?\\"):
        pattern = "\\\\?\\UNC\\" + pattern[2:] if pattern.startswith("\\\\") else "\\\\?\\" + pattern
    find = finder.FindFirstFileW(pattern, ctypes.byref(data))
    if find == ctypes.c_void_p(-1).value:
        return []
    found = []
    try:
        while True:
            if _is_temporary_of(data.cFileName, name):
                found.append(os.path.join(directory, data.cFileName))
            if not finder.FindNextFileW(find, ctypes.byref(data)):
                return found
    finally:
        finder.FindClose(find)


def _rename_in_progress(kernel, filename: str) -> bool:
    """A rename holds its source open with DELETE access, so an open that does not share delete is refused with a sharing
    violation; a temporary that vanishes meanwhile has just been renamed. One left by a killed writer is not open."""
    for temporary in _temporaries(filename):
        # GENERIC_READ; FILE_SHARE_READ | FILE_SHARE_WRITE (not delete); OPEN_EXISTING.
        handle = kernel.CreateFileW(temporary, 0x80000000, 3, None, 3, 0x80, None)
        if handle == ctypes.c_void_p(-1).value:
            if ctypes.get_last_error() in (_ERROR_SHARING_VIOLATION, _ERROR_FILE_NOT_FOUND):
                return True
        else:
            kernel.CloseHandle(handle)
    return False


@lru_cache(maxsize=1)
def _ntdll():
    ntdll = ctypes.WinDLL("ntdll")
    ntdll.RtlGetLastNtStatus.argtypes = []
    ntdll.RtlGetLastNtStatus.restype = ctypes.c_ulong
    return ntdll


def _refusal() -> tuple[int, int]:
    """The last error of a failed CreateFileW and the NTSTATUS behind it, read before anything else can change them."""
    status = _ntdll().RtlGetLastNtStatus()
    return ctypes.get_last_error(), status


def _missing(code: int, status: int) -> bool:
    return code == _ERROR_FILE_NOT_FOUND


def _deleted(code: int, status: int) -> bool:
    return code == _ERROR_ACCESS_DENIED and status in (_STATUS_FILE_DELETED, _STATUS_DELETE_PENDING)


def _open_after(kernel, filename: str, code: int, status: int):
    deadline = _monotonic() + RETRY_TOTAL_S
    pause = 0.0
    quiet = False  # a check found no rename in progress since the last open
    while True:
        if _missing(code, status):
            if quiet:
                break
            quiet = not _rename_in_progress(kernel, filename)
        elif _deleted(code, status):
            quiet = False
        else:
            break
        if _monotonic() >= deadline:
            break
        if not quiet:
            _sleep(pause)
            pause = min(max(pause * 2, _FIRST_PAUSE_S), _MAX_PAUSE_S)
        handle = kernel.CreateFileW(filename, 0x80000000, 7, None, 3, 0x80, None)
        if handle != ctypes.c_void_p(-1).value:
            return handle
        code, status = _refusal()
    error = ctypes.WinError(code)
    error.filename = filename
    raise error


@contextmanager
def _shared_handle(filename: str):
    kernel = _kernel()
    # GENERIC_READ; FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    # OPEN_EXISTING; FILE_ATTRIBUTE_NORMAL. No access/security setting changes.
    handle = kernel.CreateFileW(filename, 0x80000000, 7, None, 3, 0x80, None)
    if handle == ctypes.c_void_p(-1).value:
        code, status = _refusal()
        if not (_missing(code, status) or _deleted(code, status)):
            error = ctypes.WinError(code)
            error.filename = filename
            raise error
        handle = _open_after(kernel, filename, code, status)
    try:
        yield kernel, handle
    finally:
        if not kernel.CloseHandle(handle):
            error = _native_error(filename)
            active = sys.exc_info()[1]
            if active is None:
                raise error
            active.add_note("Native shared-read CloseHandle also failed: %s" % error)


def _read_handle(kernel, handle, filename: str, max_bytes: int) -> bytes:
    from ctypes import wintypes

    size = ctypes.c_longlong()
    if not kernel.GetFileSizeEx(handle, ctypes.byref(size)):
        raise _native_error(filename)
    if size.value > max_bytes:
        raise ValueError("metadata exceeds %d-byte read budget: %s" % (max_bytes, filename))
    result = bytearray()
    while len(result) <= max_bytes:
        capacity = min(65536, max_bytes + 1 - len(result))
        buffer = ctypes.create_string_buffer(capacity)
        count = wintypes.DWORD()
        if not kernel.ReadFile(handle, buffer, capacity, ctypes.byref(count), None):
            raise _native_error(filename)
        if count.value == 0:
            break
        result.extend(buffer.raw[:count.value])
    if len(result) > max_bytes:
        raise ValueError("metadata exceeds %d-byte read budget: %s" % (max_bytes, filename))
    return bytes(result)


def read_bytes(path, *, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= DEFAULT_MAX_BYTES:
        raise ValueError("metadata read budget must be 1..%d bytes" % DEFAULT_MAX_BYTES)
    filename = os.fsdecode(os.fspath(path))
    if "\x00" in filename:
        raise ValueError("metadata filename contains a null character")
    if os.name == "nt":
        with _shared_handle(filename) as (kernel, handle):
            return _read_handle(kernel, handle, filename, max_bytes)
    with open(filename, "rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("metadata exceeds %d-byte read budget: %s" % (max_bytes, filename))
    return data


def read_text(path, *, encoding: str = "utf-8", max_bytes: int = DEFAULT_MAX_BYTES) -> str:
    return read_bytes(path, max_bytes=max_bytes).decode(encoding, errors="strict")

# --- Rust mode --------------------------------------------------------------------------------------------------
# The Rust twin (rust/crates/hy-engine, bound in native/src/hyapi.rs) answers what it models exactly; see _rust_engine.py.
if _mode.rust():
    from hydralysis import _rust_engine
    _rust_engine.install()
