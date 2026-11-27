"""Forward 127.0.0.1:443 to the configured local HTTPS port.

The hosts file can only map a name to an IP. HTTPS clients still connect to
port 443. When ``listen_port`` is not 443, Windows portproxy sends that
traffic to the actual listener.
"""

from __future__ import annotations

import subprocess

_LISTEN = "127.0.0.1"
_PUBLIC_PORT = 443


def add_loopback_forward(connect_port: int) -> None:
    """Map 127.0.0.1:443 to 127.0.0.1:*connect_port*."""
    if connect_port == _PUBLIC_PORT:
        return
    _run(
        [
            "netsh",
            "interface",
            "portproxy",
            "add",
            "v4tov4",
            f"listenaddress={_LISTEN}",
            f"listenport={_PUBLIC_PORT}",
            f"connectaddress={_LISTEN}",
            f"connectport={connect_port}",
        ]
    )


def remove_loopback_forward() -> None:
    """Remove the 127.0.0.1:443 portproxy entry if present."""
    subprocess.run(
        [
            "netsh",
            "interface",
            "portproxy",
            "delete",
            "v4tov4",
            f"listenaddress={_LISTEN}",
            f"listenport={_PUBLIC_PORT}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def _run(argv: list[str]) -> None:
    result = subprocess.run(argv, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise OSError(detail or f"command failed: {' '.join(argv)}")
