"""DNS MITM via WinDivert.

Intercept outbound UDP/53, forge A records for ruled hosts into the
198.18.0.0/15 fake-IP range (Windows rejects 240.0.0.0/4 in getaddrinfo),
and maintain the fake-IP ↔ hostname map.
Unmatched queries are reinjected. AAAA queries for forged hosts get an
empty answer (no AAAA RRs).

The packet forge + map APIs work without admin or WinDivert. The capture
loop is optional behind :meth:`DnsMitm.start`.
"""

from __future__ import annotations

import ipaddress
import logging
import struct
import threading
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pyproxyfier.rules import RuleEngine

logger = logging.getLogger(__name__)

# RFC 2544 benchmarking range. Windows getaddrinfo drops 240.0.0.0/4, so
# Class-E addresses never reach TCP divert (curl error 6).
FAKE_IP_NETWORK = ipaddress.IPv4Network("198.18.0.0/15")
_FIRST_FAKE_IP = int(ipaddress.IPv4Address("198.18.0.1"))
_LAST_FAKE_IP = int(FAKE_IP_NETWORK.broadcast_address)

# WinDivert filter: outbound DNS (UDP preferred; TCP 53 for resolvers that use it).
WINDIVERT_DNS_FILTER = (
    "outbound and (udp.DstPort == 53 or tcp.DstPort == 53)"
)

# DNS constants
_QTYPE_A = 1
_QTYPE_AAAA = 28
_QCLASS_IN = 1
_DEFAULT_TTL = 60


class DnsMitmError(RuntimeError):
    """Raised when WinDivert DNS capture cannot start."""


class FakeIpMap:
    """Stable hostname ↔ fake IPv4 map in 198.18.0.0/15."""

    def __init__(
        self,
        *,
        network: ipaddress.IPv4Network | str = FAKE_IP_NETWORK,
        start: str | None = None,
    ) -> None:
        self._network = (
            network
            if isinstance(network, ipaddress.IPv4Network)
            else ipaddress.IPv4Network(network)
        )
        if self._network.version != 4:
            raise ValueError("FakeIpMap only supports IPv4 networks")
        first = int(self._network.network_address) + 1
        last = int(self._network.broadcast_address)
        if start is not None:
            start_int = int(ipaddress.IPv4Address(start))
            if start_int < first or start_int > last:
                raise ValueError(f"start {start} is outside {self._network}")
            first = start_int
        self._next = first
        self._last = last
        self._host_to_ip: dict[str, str] = {}
        self._ip_to_host: dict[str, str] = {}

    def allocate(self, hostname: str) -> str:
        """Return the fake IP for *hostname*, allocating a new one if needed."""
        key = _normalize_hostname(hostname)
        existing = self._host_to_ip.get(key)
        if existing is not None:
            return existing
        if self._next > self._last:
            raise RuntimeError(f"Fake IP pool exhausted ({self._network})")
        ip = str(ipaddress.IPv4Address(self._next))
        self._next += 1
        self._host_to_ip[key] = ip
        self._ip_to_host[ip] = key
        return ip

    def lookup_ip(self, hostname: str) -> str | None:
        """Return the fake IP for *hostname*, or None if not allocated."""
        return self._host_to_ip.get(_normalize_hostname(hostname))

    def lookup_host(self, ip: str) -> str | None:
        """Return the hostname for fake *ip*, or None if unknown.

        TCP divert should call this to resolve a destination fake IP back to
        the original QNAME / hostname for SNI, conn table, and rule eval.
        """
        try:
            normalized = str(ipaddress.IPv4Address(ip))
        except ipaddress.AddressValueError:
            return None
        return self._ip_to_host.get(normalized)

    def __contains__(self, hostname_or_ip: str) -> bool:
        key = _normalize_hostname(hostname_or_ip)
        if key in self._host_to_ip:
            return True
        try:
            return str(ipaddress.IPv4Address(hostname_or_ip)) in self._ip_to_host
        except ipaddress.AddressValueError:
            return False

    def items(self) -> Mapping[str, str]:
        """Read-only view of hostname → fake IP."""
        return dict(self._host_to_ip)


def hosts_from_rules(engine: RuleEngine) -> frozenset[str]:
    """Collect unique hostnames from all rules (casefolded)."""
    hosts: set[str] = set()
    for rule in engine.rules:
        for host in rule.hosts:
            hosts.add(_normalize_hostname(host))
    for host in engine.origins:
        hosts.add(_normalize_hostname(host))
    return frozenset(hosts)


def parse_dns_question(
    query_bytes: bytes,
) -> tuple[str, int, int] | None:
    """Parse the first question from a DNS message.

    Returns ``(qname, qtype, qclass)`` or None if the packet is not a valid
    single-question query.
    """
    if len(query_bytes) < 12:
        return None
    _id, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack(
        "!HHHHHH", query_bytes[:12]
    )
    # Only handle standard queries (QR=0, OPCODE=0).
    if flags & 0x8000:
        return None
    if (flags >> 11) & 0xF:
        return None
    if qdcount < 1:
        return None
    try:
        qname, offset = _decode_name(query_bytes, 12)
        if offset + 4 > len(query_bytes):
            return None
        qtype, qclass = struct.unpack("!HH", query_bytes[offset : offset + 4])
    except (ValueError, struct.error):
        return None
    return qname, qtype, qclass


def build_dns_response(
    query_bytes: bytes,
    answer_ip: str | None = None,
    *,
    ttl: int = _DEFAULT_TTL,
    empty: bool = False,
) -> bytes:
    """Forge a DNS response for *query_bytes*.

    - If *answer_ip* is set, emit one A record with that IPv4 address.
    - If *empty* is True (or answer_ip is None and empty requested via AAAA
      handling), emit a response with ANCOUNT=0 (no answers).

    The question section is preserved from the query. Raises ValueError if the
    query cannot be parsed.
    """
    parsed = parse_dns_question(query_bytes)
    if parsed is None:
        raise ValueError("Invalid or unsupported DNS query")
    qname, qtype, qclass = parsed

    # Preserve ID and RD; set QR=1, AA=1, RA=1.
    query_id = struct.unpack("!H", query_bytes[:2])[0]
    rd = struct.unpack("!H", query_bytes[2:4])[0] & 0x0100
    flags = 0x8400 | rd | 0x0080  # QR | AA | (RD) | RA

    # Rebuild question from parsed fields (canonical wire form).
    question = _encode_name(qname) + struct.pack("!HH", qtype, qclass)

    answers = b""
    ancount = 0
    if answer_ip is not None and not empty:
        ip_bytes = ipaddress.IPv4Address(answer_ip).packed
        # NAME as pointer to question name at offset 12.
        answers = struct.pack("!HHHLH", 0xC00C, _QTYPE_A, _QCLASS_IN, ttl, 4)
        answers += ip_bytes
        ancount = 1

    header = struct.pack(
        "!HHHHHH",
        query_id,
        flags,
        1,  # QDCOUNT
        ancount,
        0,  # NSCOUNT
        0,  # ARCOUNT
    )
    return header + question + answers


class DnsMitm:
    """Forge DNS answers for a configured host set; optional WinDivert loop."""

    def __init__(
        self,
        hosts: Iterable[str] | RuleEngine | None = None,
        *,
        fake_ip_map: FakeIpMap | None = None,
        engine: RuleEngine | None = None,
    ) -> None:
        from pyproxyfier.rules import RuleEngine as _RuleEngine

        self.fake_ip_map = fake_ip_map or FakeIpMap()
        host_set: set[str] = set()
        if engine is not None:
            host_set |= set(hosts_from_rules(engine))
        if hosts is not None:
            if isinstance(hosts, _RuleEngine):
                host_set |= set(hosts_from_rules(hosts))
            else:
                host_set |= {_normalize_hostname(h) for h in hosts}
        self._hosts = frozenset(host_set)
        self.answer_ip: str | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._divert = None

    @classmethod
    def from_rule_engine(
        cls,
        engine: RuleEngine,
        *,
        fake_ip_map: FakeIpMap | None = None,
    ) -> DnsMitm:
        return cls(engine=engine, fake_ip_map=fake_ip_map)

    @property
    def hosts(self) -> frozenset[str]:
        return self._hosts

    def replace_hosts(self, hostnames: Iterable[str]) -> None:
        self._hosts = frozenset(_normalize_hostname(h) for h in hostnames)

    def should_forge(self, hostname: str) -> bool:
        return _normalize_hostname(hostname) in self._hosts

    def handle_query(self, query_bytes: bytes) -> bytes | None:
        """Handle a DNS query datagram.

        Returns forged response bytes, or ``None`` to mean pass-through /
        reinject the original packet unchanged.
        """
        parsed = parse_dns_question(query_bytes)
        if parsed is None:
            return None
        qname, qtype, qclass = parsed
        if qclass != _QCLASS_IN:
            return None
        if not self.should_forge(qname):
            return None

        if qtype == _QTYPE_AAAA:
            # No IPv6 support in v1: empty answer (do not reinject to real DNS).
            logger.info("Forged DNS empty AAAA for %s", qname)
            return build_dns_response(query_bytes, empty=True)

        if qtype == _QTYPE_A:
            if self.answer_ip:
                ip = self.answer_ip
            else:
                ip = self.fake_ip_map.allocate(qname)
            logger.info("Forged DNS A %s -> %s", qname, ip)
            return build_dns_response(query_bytes, ip)

        # Other QTYPEs for ruled hosts: empty answer rather than leaking.
        return build_dns_response(query_bytes, empty=True)

    def start(self, *, filter: str = WINDIVERT_DNS_FILTER) -> None:
        """Start the WinDivert capture loop in a background thread.

        Raises :class:`DnsMitmError` if ``pydivert`` is missing or the handle
        cannot be opened (typically missing driver or lack of admin rights).
        """
        if self._thread is not None and self._thread.is_alive():
            raise DnsMitmError("DNS MITM WinDivert loop is already running")

        try:
            import pydivert
        except ImportError as exc:
            raise DnsMitmError(
                "pydivert is not installed. Install dependencies and ensure "
                "the WinDivert driver is available on Windows."
            ) from exc

        try:
            divert = pydivert.WinDivert(filter)
            divert.open()
        except Exception as exc:  # noqa: BLE001 — surface driver/admin errors
            raise DnsMitmError(
                "Failed to open WinDivert for DNS capture. Run elevated as "
                f"Administrator and ensure the WinDivert driver is installed. "
                f"Underlying error: {exc}"
            ) from exc

        self._divert = divert
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._capture_loop,
            name="dns-mitm-windivert",
            daemon=True,
        )
        self._thread.start()
        logger.info("DNS MITM started with filter %r", filter)

    def stop(self, *, timeout: float = 5.0) -> None:
        """Stop the WinDivert loop if running."""
        self._stop.set()
        divert = self._divert
        if divert is not None:
            try:
                divert.close()
            except Exception:  # noqa: BLE001
                logger.debug("Error closing WinDivert handle", exc_info=True)
            self._divert = None
        thread = self._thread
        if thread is not None:
            thread.join(timeout=timeout)
            self._thread = None

    def _capture_loop(self) -> None:
        divert = self._divert
        if divert is None:
            return
        try:
            while not self._stop.is_set():
                try:
                    packet = divert.recv()
                except Exception:  # noqa: BLE001
                    if self._stop.is_set():
                        break
                    logger.exception("WinDivert recv failed")
                    break
                if packet is None:
                    continue
                # TCP/53 is length-prefixed; only UDP payloads are forged here.
                forged = None
                if packet.udp is not None:
                    payload = bytes(packet.payload) if packet.payload else b""
                    forged = self.handle_query(payload) if payload else None
                elif packet.tcp is not None and packet.dst_port == 53:
                    logger.debug(
                        "Pass-through TCP/53 DNS (use --hosts-fallback if DoH is enabled)"
                    )
                if forged is None:
                    # Unmatched / unparsable: reinject original packet.
                    divert.send(packet)
                    continue
                # Swap UDP payload with forged DNS response and reverse
                # direction so the querying host receives the answer.
                try:
                    packet.payload = forged
                    # Invert endpoints: response goes back to the querier.
                    packet.dst_port, packet.src_port = packet.src_port, packet.dst_port
                    packet.dst_addr, packet.src_addr = packet.src_addr, packet.dst_addr
                    # Clear direction so WinDivert recalculates checksums/route.
                    if hasattr(packet, "direction"):
                        try:
                            import pydivert

                            packet.direction = pydivert.Direction.INBOUND
                        except Exception:  # noqa: BLE001
                            pass
                    divert.send(packet, recalculate_checksum=True)
                except Exception:  # noqa: BLE001
                    logger.exception("Failed to inject forged DNS response")
                    try:
                        divert.send(packet)
                    except Exception:  # noqa: BLE001
                        pass
        finally:
            logger.info("DNS MITM capture loop exited")


def _normalize_hostname(hostname: str) -> str:
    name = hostname.strip().rstrip(".").casefold()
    return name


def _decode_name(message: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS name; returns (name, offset_after_name)."""
    labels: list[str] = []
    jumped = False
    end_offset = offset
    seen: set[int] = set()
    while True:
        if offset >= len(message):
            raise ValueError("Truncated DNS name")
        length = message[offset]
        if length == 0:
            offset += 1
            if not jumped:
                end_offset = offset
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(message):
                raise ValueError("Truncated DNS name pointer")
            pointer = ((length & 0x3F) << 8) | message[offset + 1]
            if pointer in seen:
                raise ValueError("DNS name pointer loop")
            seen.add(pointer)
            if not jumped:
                end_offset = offset + 2
            jumped = True
            offset = pointer
            continue
        if (length & 0xC0) != 0:
            raise ValueError("Unsupported DNS name label type")
        offset += 1
        if offset + length > len(message):
            raise ValueError("Truncated DNS label")
        label = message[offset : offset + length].decode("idna", errors="strict")
        labels.append(label)
        offset += length
        if not jumped:
            end_offset = offset
    return ".".join(labels), end_offset


def _encode_name(hostname: str) -> bytes:
    """Encode a hostname as an uncompressed DNS name (wire format)."""
    name = _normalize_hostname(hostname)
    if not name:
        return b"\x00"
    parts = name.split(".")
    out = bytearray()
    for part in parts:
        label = part.encode("idna")
        if len(label) > 63:
            raise ValueError(f"DNS label too long: {part!r}")
        out.append(len(label))
        out.extend(label)
    out.append(0)
    return bytes(out)


def is_admin() -> bool:
    """Best-effort check for elevated privileges on Windows."""
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False
