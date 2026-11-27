"""Hosts-file entries so ruled hostnames resolve when DNS MITM is bypassed (e.g. DoH).

Windows may send DNS over HTTPS to 1.1.1.1 / 8.8.8.8, never hitting outbound UDP/53.
Pre-seeding ``%SystemRoot%\\System32\\drivers\\etc\\hosts`` maps ruled names to the
same fake IPs as :class:`~pyproxyfier.dns_mitm.DnsMitm`, so TCP divert still works.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterable
from pathlib import Path

from pyproxyfier.dns_mitm import FakeIpMap, _normalize_hostname

_MARKER_BEGIN = "# pyproxyfier:begin"
_MARKER_END = "# pyproxyfier:end"
_OLD_MARKERS = frozenset(
    {
        _MARKER_BEGIN,
        _MARKER_END,
        "# python-proxyfier:begin",
        "# python-proxyfier:end",
    }
)


def default_hosts_path() -> Path:
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    return Path(system_root) / "System32" / "drivers" / "etc" / "hosts"


def _strip_managed_block(text: str) -> str:
    lines = text.splitlines()
    out: list[str] = []
    skip = False
    for line in lines:
        stripped = line.strip()
        if stripped in _OLD_MARKERS and stripped.endswith(":begin"):
            skip = True
            continue
        if stripped in _OLD_MARKERS and stripped.endswith(":end"):
            skip = False
            continue
        if not skip:
            out.append(line)
    # Preserve trailing newline behavior
    if text.endswith("\n") or not text:
        return "\n".join(out).rstrip("\n") + "\n"
    return "\n".join(out)


def build_hosts_block(
    fake_ip_map: FakeIpMap,
    hostnames: Iterable[str],
    *,
    ip_override: str | None = None,
) -> str:
    """Return the managed block body (markers + ``IP hostname`` lines)."""
    rows: list[str] = [_MARKER_BEGIN]
    for host in sorted({_normalize_hostname(h) for h in hostnames}):
        if ip_override is not None:
            ip = ip_override
        else:
            ip = fake_ip_map.lookup_ip(host)
            if ip is None:
                ip = fake_ip_map.allocate(host)
        rows.append(f"{ip}\t{host}")
    rows.append(_MARKER_END)
    return "\n".join(rows) + "\n"


def apply_hosts_fallback(
    fake_ip_map: FakeIpMap,
    hostnames: Iterable[str],
    *,
    hosts_path: Path | None = None,
    ip_override: str | None = None,
) -> list[tuple[str, str]]:
    """Merge a managed block into the hosts file. Returns ``(hostname, ip)`` rows."""
    path = hosts_path or default_hosts_path()
    host_set = {_normalize_hostname(h) for h in hostnames}
    for h in host_set:
        fake_ip_map.allocate(h)

    block = build_hosts_block(fake_ip_map, host_set, ip_override=ip_override)
    original = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
    cleaned = _strip_managed_block(original)
    if cleaned and not cleaned.endswith("\n"):
        cleaned += "\n"
    merged = cleaned + block

    _atomic_write(path, merged)

    out: list[tuple[str, str]] = []
    for line in block.splitlines():
        if line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            out.append((parts[1], parts[0]))
    return out


def remove_hosts_fallback(*, hosts_path: Path | None = None) -> bool:
    """Remove the managed block if present. Returns True when file changed."""
    path = hosts_path or default_hosts_path()
    if not path.is_file():
        return False
    original = path.read_text(encoding="utf-8", errors="replace")
    if _MARKER_BEGIN not in original:
        return False
    cleaned = _strip_managed_block(original)
    _atomic_write(path, cleaned)
    return True


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix="hosts.",
        suffix=".tmp",
    )
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        tmp.write_text(content, encoding="utf-8", newline="\n")
        try:
            tmp.replace(path)
            return
        except OSError:
            # Windows hosts is often not replaceable (ACL); overwrite in place.
            path.write_text(content, encoding="utf-8", newline="\n")
    finally:
        if tmp.is_file():
            tmp.unlink(missing_ok=True)