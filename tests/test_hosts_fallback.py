"""Hosts-file fallback block (no elevation required)."""

from __future__ import annotations

from pathlib import Path

from pyproxyfier.dns_mitm import FakeIpMap
from pyproxyfier.hosts_fallback import (
    _MARKER_BEGIN,
    _MARKER_END,
    apply_hosts_fallback,
    build_hosts_block,
    remove_hosts_fallback,
)

CDNJS = "cdnjs.cloudflare.com"


def test_build_hosts_block_contains_markers_and_fake_ip():
    m = FakeIpMap()
    block = build_hosts_block(m, {CDNJS})
    assert _MARKER_BEGIN in block
    assert _MARKER_END in block
    assert CDNJS in block
    ip = m.lookup_ip(CDNJS)
    assert ip is not None
    assert ip in block


def test_apply_and_remove_hosts_fallback_roundtrip(tmp_path: Path):
    m = FakeIpMap()
    hosts_path = tmp_path / "hosts"
    hosts_path.write_text("# comment\n127.0.0.1 localhost\n", encoding="utf-8")

    rows = apply_hosts_fallback(m, {CDNJS}, hosts_path=hosts_path)
    assert len(rows) == 1
    assert rows[0][0] == CDNJS

    text = hosts_path.read_text(encoding="utf-8")
    assert "127.0.0.1 localhost" in text
    assert _MARKER_BEGIN in text
    assert m.lookup_ip(CDNJS) in text

    assert remove_hosts_fallback(hosts_path=hosts_path) is True
    after = hosts_path.read_text(encoding="utf-8")
    assert _MARKER_BEGIN not in after
    assert CDNJS not in after
    assert "127.0.0.1 localhost" in after