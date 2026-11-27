"""Unit tests for TCP divert helpers (no live WinDivert required)."""

from __future__ import annotations

import pytest

from pyproxyfier.dns_mitm import FakeIpMap
from pyproxyfier.rules import RuleEngine
from pyproxyfier.tcp_divert import (
    ConnectionTable,
    ConnEntry,
    TcpDivert,
    TcpDivertError,
    build_tcp_filter,
    is_in_fake_network,
    is_managed_fake_ip,
    ports_from_rules,
)

REPO_ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]
EXAMPLE_RULES = REPO_ROOT / "config" / "rules.example.yaml"
CDNJS = "cdnjs.cloudflare.com"


def test_build_tcp_filter_includes_mitm_port():
    f = build_tcp_filter(mitm_port=43210)
    assert "198.18.0.1" in f
    assert "43210" not in f


def test_fake_ip_redirect_to_mitm():
    m = FakeIpMap()
    fake_ip = m.allocate(CDNJS)
    assert is_in_fake_network(fake_ip)
    assert is_managed_fake_ip(fake_ip, m)

    divert = TcpDivert(fake_ip_map=m, mitm_port=8443, ruled_ports=frozenset({443}))
    mod, src, sport, dst, dport = divert.handle_packet_decision(
        is_outbound=True,
        src_addr="192.168.1.50",
        src_port=50100,
        dst_addr=fake_ip,
        dst_port=443,
    )
    assert mod is True
    assert src == "192.168.1.50" and sport == 50100
    assert dst == "127.0.0.1" and dport == 8443
    entry = divert.connections.get("192.168.1.50", 50100)
    assert entry is not None
    assert entry.hostname == CDNJS.casefold()
    assert entry.fake_dst == fake_ip


def test_inbound_rewrite_restores_fake_source():
    m = FakeIpMap()
    fake_ip = m.allocate(CDNJS)
    divert = TcpDivert(fake_ip_map=m, mitm_port=9000, ruled_ports=frozenset({443}))
    divert.connections.put(
        ConnEntry(
            client_addr="10.0.0.2",
            client_port=60000,
            hostname=CDNJS,
            fake_dst=fake_ip,
            fake_port=443,
            pid=None,
            process_name="curl.exe",
        )
    )
    mod, src, sport, dst, dport = divert.handle_packet_decision(
        is_outbound=False,
        src_addr="127.0.0.1",
        src_port=9000,
        dst_addr="10.0.0.2",
        dst_port=60000,
    )
    assert mod is True
    assert src == fake_ip and sport == 443
    assert dst == "10.0.0.2" and dport == 60000


def test_unknown_fake_ip_not_modified():
    m = FakeIpMap()
    divert = TcpDivert(fake_ip_map=m, mitm_port=8443)
    mod, *_ = divert.handle_packet_decision(
        is_outbound=True,
        src_addr="1.2.3.4",
        src_port=1234,
        dst_addr="198.18.0.99",
        dst_port=443,
    )
    assert mod is False


def test_ports_from_rules_example():
    engine = RuleEngine.from_yaml_file(EXAMPLE_RULES)
    assert ports_from_rules(engine) == frozenset()


def test_connection_table_roundtrip():
    t = ConnectionTable()
    e = ConnEntry(
        client_addr="127.0.0.1",
        client_port=1,
        hostname="h",
        fake_dst="198.18.0.1",
        fake_port=443,
        pid=1,
        process_name="x.exe",
    )
    t.put(e)
    assert t.get("127.0.0.1", 1) == e
    t.drop("127.0.0.1", 1)
    assert t.get("127.0.0.1", 1) is None


def test_tcp_divert_start_raises_when_pydivert_missing(monkeypatch):
    divert = TcpDivert(fake_ip_map=FakeIpMap(), mitm_port=443)
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "pydivert" or (isinstance(name, str) and name.startswith("pydivert.")):
            raise ImportError("No module named 'pydivert'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(TcpDivertError) as excinfo:
        divert.start()
    assert "pydivert" in str(excinfo.value).lower()


def test_resolve_process_name_from_conn_table():
    divert = TcpDivert(fake_ip_map=FakeIpMap(), mitm_port=443)
    divert.connections.put(
        ConnEntry(
            client_addr="10.9.8.7",
            client_port=7777,
            hostname=CDNJS,
            fake_dst="198.18.0.1",
            fake_port=443,
            pid=42,
            process_name="curl.exe",
        )
    )
    assert divert.resolve_process_name(("10.9.8.7", 7777)) == "curl.exe"