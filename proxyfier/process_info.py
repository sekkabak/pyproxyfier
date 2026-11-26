"""Resolve local connection tuples to process identity.

Map (local IP, local port) → PID → executable basename for process-glob
matching in the rules engine.
"""

from __future__ import annotations

import ctypes
import logging
import os
import socket
import struct
import sys
from ctypes import wintypes

logger = logging.getLogger(__name__)

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


def _int_to_ipv4(value: int) -> str:
    return socket.inet_ntoa(struct.pack("!I", value))


def _dword_to_port(value: int) -> int:
    return socket.ntohs(value & 0xFFFF)


if sys.platform == "win32":

    class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
        _fields_ = [
            ("dwState", wintypes.DWORD),
            ("dwLocalAddr", wintypes.DWORD),
            ("dwLocalPort", wintypes.DWORD),
            ("dwRemoteAddr", wintypes.DWORD),
            ("dwRemotePort", wintypes.DWORD),
            ("dwOwningPid", wintypes.DWORD),
        ]

    class _MIB_TCPTABLE_OWNER_PID(ctypes.Structure):
        _fields_ = [
            ("dwNumEntries", wintypes.DWORD),
            ("table", _MIB_TCPROW_OWNER_PID * 1),
        ]

    _IPHLPAPI = ctypes.WinDLL("iphlpapi")
    _GetExtendedTcpTable = _IPHLPAPI.GetExtendedTcpTable
    _GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    _GetExtendedTcpTable.restype = wintypes.DWORD

    AF_INET = 2
    TCP_TABLE_OWNER_PID_ALL = 5


def _iter_tcp_owner_rows() -> list[tuple[str, int, str, int, int]]:
    """Return rows as ``(local_addr, local_port, remote_addr, remote_port, pid)``."""
    if sys.platform != "win32":
        return []

    size = wintypes.DWORD(0)
    _GetExtendedTcpTable(
        None,
        ctypes.byref(size),
        True,
        AF_INET,
        TCP_TABLE_OWNER_PID_ALL,
        0,
    )
    buf = ctypes.create_string_buffer(size.value)
    err = _GetExtendedTcpTable(
        ctypes.byref(buf),
        ctypes.byref(size),
        True,
        AF_INET,
        TCP_TABLE_OWNER_PID_ALL,
        0,
    )
    if err != 0:
        logger.debug("GetExtendedTcpTable failed with %s", err)
        return []

    table = ctypes.cast(buf, ctypes.POINTER(_MIB_TCPTABLE_OWNER_PID)).contents
    rows: list[tuple[str, int, str, int, int]] = []
    row_size = ctypes.sizeof(_MIB_TCPROW_OWNER_PID)
    base = ctypes.addressof(table.table)
    for i in range(table.dwNumEntries):
        row = _MIB_TCPROW_OWNER_PID.from_address(base + i * row_size)
        rows.append(
            (
                _int_to_ipv4(row.dwLocalAddr),
                _dword_to_port(row.dwLocalPort),
                _int_to_ipv4(row.dwRemoteAddr),
                _dword_to_port(row.dwRemotePort),
                int(row.dwOwningPid),
            )
        )
    return rows


def get_pid_for_endpoint(
    local_addr: str,
    local_port: int,
    *,
    remote_addr: str | None = None,
    remote_port: int | None = None,
) -> int | None:
    """Return owning PID for a local TCP endpoint, or None if not found."""
    if sys.platform != "win32":
        return None

    for la, lp, ra, rp, pid in _iter_tcp_owner_rows():
        if lp != local_port:
            continue
        if la != local_addr and la != "0.0.0.0":
            continue
        if remote_addr is not None and ra != remote_addr:
            continue
        if remote_port is not None and rp != remote_port:
            continue
        return pid
    return None


def get_process_basename(pid: int) -> str | None:
    """Return executable file name (e.g. ``curl.exe``) for *pid*, or None."""
    if sys.platform != "win32" or pid <= 0:
        return None
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        buf = ctypes.create_unicode_buffer(512)
        size = wintypes.DWORD(len(buf))
        if not kernel32.QueryFullProcessImageNameW(
            handle, 0, buf, ctypes.byref(size)
        ):
            return None
        return os.path.basename(buf.value)
    finally:
        kernel32.CloseHandle(int(handle))


def resolve_process_name(
    local_addr: str,
    local_port: int,
    *,
    remote_addr: str | None = None,
    remote_port: int | None = None,
    default: str = "unknown.exe",
) -> str:
    """Resolve ``(local_addr, local_port)`` to an exe basename for rule matching."""
    pid = get_pid_for_endpoint(
        local_addr,
        local_port,
        remote_addr=remote_addr,
        remote_port=remote_port,
    )
    if pid is None:
        return default
    name = get_process_basename(pid)
    return name if name else default


def current_process_basename() -> str:
    """Basename of the current process (handy for unit tests on Windows)."""
    return os.path.basename(sys.executable)