"""Is this volume on a spinning disk? Asked of the storage driver; needs no admin rights."""

from __future__ import annotations

import ctypes
import os
from functools import lru_cache

IS_WINDOWS = os.name == "nt"

_IOCTL_VOLUME_DISK_EXTENTS = 0x560000
_IOCTL_STORAGE_QUERY_PROPERTY = 0x2D1400
_SEEK_PENALTY_QUERY = (7).to_bytes(4, "little") + bytes(8)


def _ioctl(device: str, code: int, query: bytes, size: int) -> bytes:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.DeviceIoControl.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
        ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p,
    ]
    # Zero access rights: metadata queries only.
    handle = kernel32.CreateFileW(device, 0, 0x1 | 0x2, None, 3, 0, None)
    if handle in (None, ctypes.c_void_p(-1).value):
        return b""
    try:
        output, returned = ctypes.create_string_buffer(size), ctypes.c_ulong()
        ok = kernel32.DeviceIoControl(handle, code, query or None, len(query), output, size, ctypes.byref(returned), None)
        return output.raw[:returned.value] if ok else b""
    finally:
        kernel32.CloseHandle(handle)


@lru_cache(maxsize=64)
def is_mechanical(path: str) -> bool | None:
    """True for a hard disk, False for solid state, None when Windows cannot say."""
    drive = os.path.splitdrive(os.path.abspath(path))[0] if IS_WINDOWS else ""
    if len(drive) != 2:
        return None
    # Go through the volume's disk numbers: dynamic and spanned volumes refuse a direct query.
    extents = _ioctl(f"\\\\.\\{drive}", _IOCTL_VOLUME_DISK_EXTENTS, b"", 1024)
    count = int.from_bytes(extents[:4], "little")
    answers = []
    for index in range(count):
        offset = 8 + index * 24
        disk = int.from_bytes(extents[offset:offset + 4], "little")
        answer = _ioctl(f"\\\\.\\PhysicalDrive{disk}", _IOCTL_STORAGE_QUERY_PROPERTY, _SEEK_PENALTY_QUERY, 12)
        if len(answer) >= 9:
            answers.append(bool(answer[8]))
    return any(answers) if answers else None
