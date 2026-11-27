"""Route the fake-IP block out a real NIC so WinDivert can see it.

These addresses are not assigned on the host, so they never hit a local
listener on port 443 (IIS keeps that port).
"""

from __future__ import annotations

import subprocess

_DEST = "198.18.0.0"
_MASK = "255.254.0.0"


def add_fake_route() -> None:
    gateway, if_index = _default_gateway()
    _run(["route", "delete", _DEST])
    _run(
        [
            "route",
            "add",
            _DEST,
            "mask",
            _MASK,
            gateway,
            "if",
            str(if_index),
        ],
        check=True,
    )


def remove_fake_route() -> None:
    _run(["route", "delete", _DEST])


def _default_gateway() -> tuple[str, int]:
    script = (
        "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | "
        "Select-Object -First 1 | "
        "ForEach-Object { $_.NextHop + ' ' + $_.InterfaceIndex })"
    )
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", script],
        capture_output=True,
        text=True,
        check=False,
    )
    parts = (result.stdout or "").strip().split()
    if len(parts) != 2 or result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise OSError(detail or "no IPv4 default route")
    return parts[0], int(parts[1])


def _run(argv: list[str], *, check: bool = False) -> None:
    result = subprocess.run(argv, capture_output=True, text=True, check=False)
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise OSError(detail or f"command failed: {' '.join(argv)}")
