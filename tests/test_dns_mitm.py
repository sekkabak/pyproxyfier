"""Unit tests for DNS MITM fake-IP map and packet forge (no WinDivert)."""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path

import pytest

from pyproxyfier.dns_mitm import (
    WINDIVERT_DNS_FILTER,
    DnsMitm,
    DnsMitmError,
    FakeIpMap,
    build_dns_response,
    hosts_from_rules,
    parse_dns_question,
)
from pyproxyfier.rules import RuleEngine, load_rules

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_RULES = REPO_ROOT / "config" / "rules.example.yaml"
CDNJS = "cdnjs.cloudflare.com"


def _encode_name(hostname: str) -> bytes:
    out = bytearray()
    for label in hostname.rstrip(".").split("."):
        raw = label.encode("ascii")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def _build_query(hostname: str, qtype: int = 1, qid: int = 0x1234) -> bytes:
    """Build a minimal DNS standard query (QDCOUNT=1)."""
    flags = 0x0100  # RD
    header = struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 0)
    question = _encode_name(hostname) + struct.pack("!HH", qtype, 1)  # IN
    return header + question


def test_windivert_filter_string():
    assert "udp.DstPort == 53" in WINDIVERT_DNS_FILTER
    assert "tcp.DstPort == 53" in WINDIVERT_DNS_FILTER
    assert "outbound" in WINDIVERT_DNS_FILTER


def test_fake_ip_map_stable_allocation_in_240_slash_4():
    m = FakeIpMap()
    ip1 = m.allocate(CDNJS)
    ip2 = m.allocate(CDNJS)
    assert ip1 == ip2
    assert ipaddress.IPv4Address(ip1) in ipaddress.IPv4Network("198.18.0.0/15")
    assert m.lookup_ip(CDNJS) == ip1
    assert m.lookup_ip("CDNJS.Cloudflare.COM") == ip1
    assert m.lookup_host(ip1) == CDNJS.casefold()


def test_fake_ip_map_distinct_hosts():
    m = FakeIpMap()
    a = m.allocate("a.example")
    b = m.allocate("b.example")
    assert a != b
    assert m.lookup_host(a) == "a.example"
    assert m.lookup_host(b) == "b.example"


def test_hosts_from_rules_example_yaml():
    engine = RuleEngine.from_yaml_file(EXAMPLE_RULES)
    assert hosts_from_rules(engine) == frozenset()


def test_parse_dns_question_a():
    query = _build_query(CDNJS, qtype=1)
    parsed = parse_dns_question(query)
    assert parsed is not None
    qname, qtype, qclass = parsed
    assert qname.casefold() == CDNJS.casefold()
    assert qtype == 1
    assert qclass == 1


def test_build_dns_response_forges_a_for_cdnjs():
    query = _build_query(CDNJS, qtype=1, qid=0xABCD)
    fake = "198.18.0.1"
    response = build_dns_response(query, fake)

    qid, flags, qdcount, ancount, nscount, arcount = struct.unpack(
        "!HHHHHH", response[:12]
    )
    assert qid == 0xABCD
    assert flags & 0x8000  # QR
    assert qdcount == 1
    assert ancount == 1
    assert nscount == 0
    assert arcount == 0

    query_question = query[12:]
    assert response[12 : 12 + len(query_question)] == query_question

    offset = 12 + len(query_question)
    assert response[offset : offset + 2] == b"\xc0\x0c"
    atype, aclass, ttl, rdlen = struct.unpack(
        "!HHLH", response[offset + 2 : offset + 12]
    )
    assert atype == 1
    assert aclass == 1
    assert rdlen == 4
    assert ttl >= 0
    assert response[offset + 12 : offset + 16] == ipaddress.IPv4Address(fake).packed


def test_build_dns_response_empty_for_aaaa():
    query = _build_query(CDNJS, qtype=28)
    response = build_dns_response(query, empty=True)
    _qid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", response[:12])
    assert flags & 0x8000
    assert qdcount == 1
    assert ancount == 0


def test_dns_mitm_forges_cdnjs_a():
    mitm = DnsMitm(hosts={CDNJS})
    query = _build_query(CDNJS, qtype=1)
    forged = mitm.handle_query(query)
    assert forged is not None
    _qid, flags, _qd, ancount, _ns, _ar = struct.unpack("!HHHHHH", forged[:12])
    assert flags & 0x8000
    assert ancount == 1
    fake = mitm.fake_ip_map.lookup_ip(CDNJS)
    assert fake is not None
    assert fake.startswith("198.18.")
    # RDATA at end of forged packet
    assert forged[-4:] == ipaddress.IPv4Address(fake).packed


def test_dns_mitm_aaaa_empty_not_none():
    mitm = DnsMitm(hosts={CDNJS})
    query = _build_query(CDNJS, qtype=28)
    forged = mitm.handle_query(query)
    assert forged is not None  # do not reinject
    _qid, _flags, _qd, ancount, _ns, _ar = struct.unpack("!HHHHHH", forged[:12])
    assert ancount == 0


def test_dns_mitm_unmatched_returns_none():
    mitm = DnsMitm(hosts={CDNJS})
    query = _build_query("example.com", qtype=1)
    assert mitm.handle_query(query) is None


def test_dns_mitm_unmatched_leaves_question_intact_via_none():
    """Unmatched means reinject — API returns None; original bytes unchanged."""
    mitm = DnsMitm(hosts={CDNJS})
    query = _build_query("unmatched.example", qtype=1)
    original = bytes(query)
    result = mitm.handle_query(query)
    assert result is None
    assert query == original
    parsed = parse_dns_question(query)
    assert parsed is not None
    assert parsed[0].casefold() == "unmatched.example"


def test_dns_mitm_from_rule_engine():
    engine = load_rules(
        {
            "rules": [
                {
                    "name": "cdn",
                    "process": "*",
                    "hosts": [CDNJS],
                    "ports": [443],
                    "action": "DIRECT",
                }
            ]
        }
    )
    mitm = DnsMitm.from_rule_engine(engine)
    assert mitm.should_forge(CDNJS)
    forged = mitm.handle_query(_build_query(CDNJS))
    assert forged is not None
    assert mitm.handle_query(_build_query("google.com")) is None


def test_dns_mitm_start_raises_clear_error_without_driver(monkeypatch):
    mitm = DnsMitm(hosts={CDNJS})

    class Boom:
        def __init__(self, *_a, **_k):
            pass

        def open(self):
            raise OSError(5, "Access is denied")

    import sys
    import types

    mod = types.ModuleType("pydivert")
    mod.WinDivert = Boom
    monkeypatch.setitem(sys.modules, "pydivert", mod)

    with pytest.raises(DnsMitmError) as excinfo:
        mitm.start()
    msg = str(excinfo.value).lower()
    assert "windivert" in msg or "admin" in msg or "elevated" in msg


def test_dns_mitm_start_raises_when_pydivert_missing(monkeypatch):
    mitm = DnsMitm(hosts={CDNJS})
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "pydivert" or (isinstance(name, str) and name.startswith("pydivert.")):
            raise ImportError("No module named 'pydivert'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(DnsMitmError) as excinfo:
        mitm.start()
    assert "pydivert" in str(excinfo.value).lower()
