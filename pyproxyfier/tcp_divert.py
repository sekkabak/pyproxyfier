"""TCP divert via WinDivert.

Divert TCP connections destined for fake-IPs (from DNS MITM) to the local TLS
MITM listener. Maintain a connection table (host, PID) for rule evaluation.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pyproxyfier.dns_mitm import FAKE_IP_NETWORK, FakeIpMap
from pyproxyfier import process_info

if TYPE_CHECKING:
    from pyproxyfier.rules import RuleEngine

logger = logging.getLogger(__name__)

_MITM_HOST = "127.0.0.1"


def build_tcp_filter(*, mitm_host: str = _MITM_HOST, mitm_port: int) -> str:
    """WinDivert filter for outbound TCP toward fake IPs.

    The local HTTPS socket is a normal connection to ``mitm_host:mitm_port``.
    Capturing those packets would steal them from the listener.
    """
    del mitm_host, mitm_port
    first = ipaddress.IPv4Address(int(FAKE_IP_NETWORK.network_address) + 1)
    last = ipaddress.IPv4Address(int(FAKE_IP_NETWORK.broadcast_address) - 1)
    return f"outbound and tcp and ip.DstAddr >= {first} and ip.DstAddr <= {last}"


# Default template (port filled in at :meth:`TcpDivert.start`).
WINDIVERT_TCP_FILTER = build_tcp_filter(mitm_port=443)


class TcpDivertError(RuntimeError):
    """Raised when WinDivert TCP divert cannot start."""


def ports_from_rules(engine: RuleEngine) -> frozenset[int]:
    """Collect destination ports referenced by all rules."""
    ports: set[int] = set()
    for rule in engine.rules:
        ports.update(rule.ports)
    return frozenset(ports)


def is_managed_fake_ip(ip: str, fake_ip_map: FakeIpMap) -> bool:
    """True if *ip* is a known fake IP in the shared map."""
    try:
        normalized = str(ipaddress.IPv4Address(ip))
    except ipaddress.AddressValueError:
        return False
    return fake_ip_map.lookup_host(normalized) is not None


def is_in_fake_network(ip: str) -> bool:
    try:
        return ipaddress.IPv4Address(ip) in FAKE_IP_NETWORK
    except ipaddress.AddressValueError:
        return False


@dataclass
class ConnEntry:
    client_addr: str
    client_port: int
    hostname: str
    fake_dst: str
    fake_port: int
    pid: int | None
    process_name: str


class ConnectionTable:
    """Maps client (src_ip, src_port) to diverted connection metadata."""

    def __init__(self) -> None:
        self._by_client: dict[tuple[str, int], ConnEntry] = {}
        self._lock = threading.Lock()

    def put(self, entry: ConnEntry) -> None:
        key = (entry.client_addr, entry.client_port)
        with self._lock:
            self._by_client[key] = entry

    def get(self, client_addr: str, client_port: int) -> ConnEntry | None:
        with self._lock:
            return self._by_client.get((client_addr, client_port))

    def drop(self, client_addr: str, client_port: int) -> None:
        with self._lock:
            self._by_client.pop((client_addr, client_port), None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._by_client)


class TcpDivert:
    """WinDivert NAT loop: fake-IP:port → local MITM listener."""

    def __init__(
        self,
        *,
        fake_ip_map: FakeIpMap,
        mitm_port: int,
        ruled_ports: Iterable[int] | None = None,
        mitm_host: str = _MITM_HOST,
    ) -> None:
        self.fake_ip_map = fake_ip_map
        self.mitm_host = mitm_host
        self.mitm_port = mitm_port
        self.ruled_ports = frozenset(ruled_ports or (443,))
        self.connections = ConnectionTable()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._divert = None

    def resolve_process_name(self, peer: tuple[str, int]) -> str:
        """Map MITM peer address to client process basename (for TLS mock server)."""
        entry = self.connections.get(peer[0], peer[1])
        if entry is not None:
            return entry.process_name
        return process_info.resolve_process_name(peer[0], peer[1])

    def start(self, *, filter: str | None = None) -> None:
        if filter is None:
            filter = build_tcp_filter(mitm_host=self.mitm_host, mitm_port=self.mitm_port)
        if self._thread is not None and self._thread.is_alive():
            raise TcpDivertError("TCP divert WinDivert loop is already running")

        try:
            import pydivert
        except ImportError as exc:
            raise TcpDivertError(
                "pydivert is not installed. Install dependencies and ensure "
                "the WinDivert driver is available on Windows."
            ) from exc

        try:
            divert = pydivert.WinDivert(filter)
            divert.open()
        except Exception as exc:  # noqa: BLE001
            raise TcpDivertError(
                "Failed to open WinDivert for TCP divert. Run elevated as "
                f"Administrator and ensure the WinDivert driver is installed. "
                f"Underlying error: {exc}"
            ) from exc

        self._divert = divert
        from pyproxyfier.splice import TcpSplice

        self._splice = TcpSplice(
            mitm_host=self.mitm_host,
            mitm_port=self.mitm_port,
            http_port=getattr(self, "http_port", None),
        )
        self._splice.bind_divert(divert)
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._capture_loop,
            name="tcp-divert-windivert",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "TCP divert started (mitm %s:%s, filter %r)",
            self.mitm_host,
            self.mitm_port,
            filter,
        )

    def stop(self, *, timeout: float = 5.0) -> None:
        self._stop.set()
        divert = self._divert
        if divert is not None:
            try:
                divert.close()
            except Exception:  # noqa: BLE001
                logger.debug("Error closing TCP WinDivert handle", exc_info=True)
            self._divert = None
        thread = self._thread
        if thread is not None:
            thread.join(timeout=timeout)
            self._thread = None

    def handle_packet_decision(
        self,
        *,
        is_outbound: bool,
        src_addr: str,
        src_port: int,
        dst_addr: str,
        dst_port: int,
    ) -> tuple[bool, str, int, str, int]:
        """Pure decision helper for unit tests.

        Returns ``(should_modify, new_src, new_sport, new_dst, new_dport)``.
        """
        if is_outbound:
            if (
                is_managed_fake_ip(dst_addr, self.fake_ip_map)
                and dst_port in self.ruled_ports
            ):
                hostname = self.fake_ip_map.lookup_host(dst_addr) or dst_addr
                pid = process_info.get_pid_for_endpoint(
                    src_addr, src_port, remote_addr=dst_addr, remote_port=dst_port
                )
                proc = (
                    process_info.get_process_basename(pid)
                    if pid is not None
                    else "unknown.exe"
                ) or "unknown.exe"
                self.connections.put(
                    ConnEntry(
                        client_addr=src_addr,
                        client_port=src_port,
                        hostname=hostname,
                        fake_dst=dst_addr,
                        fake_port=dst_port,
                        pid=pid,
                        process_name=proc,
                    )
                )
                return True, src_addr, src_port, self.mitm_host, self.mitm_port
            if src_addr == self.mitm_host and src_port == self.mitm_port:
                entry = self.connections.get(dst_addr, dst_port)
                if entry is not None:
                    return (
                        True,
                        entry.fake_dst,
                        entry.fake_port,
                        dst_addr,
                        dst_port,
                    )
            return False, src_addr, src_port, dst_addr, dst_port

        # Inbound from MITM back toward client
        if (
            src_addr == self.mitm_host
            and src_port == self.mitm_port
        ):
            entry = self.connections.get(dst_addr, dst_port)
            if entry is not None:
                return (
                    True,
                    entry.fake_dst,
                    entry.fake_port,
                    dst_addr,
                    dst_port,
                )
        return False, src_addr, src_port, dst_addr, dst_port

    def _capture_loop(self) -> None:
        import pydivert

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
                    logger.exception("TCP WinDivert recv failed")
                    break
                if packet is None or packet.tcp is None:
                    continue

                if (
                    packet.is_outbound
                    and is_managed_fake_ip(packet.dst_addr, self.fake_ip_map)
                    and packet.dst_port in self.ruled_ports
                ):
                    splice = getattr(self, "_splice", None)
                    if splice is not None:
                        splice.feed(packet)
                        continue

                is_outbound = packet.is_outbound
                should_mod, n_src, n_sport, n_dst, n_dport = self.handle_packet_decision(
                    is_outbound=is_outbound,
                    src_addr=packet.src_addr,
                    src_port=packet.src_port,
                    dst_addr=packet.dst_addr,
                    dst_port=packet.dst_port,
                )

                if not should_mod:
                    divert.send(packet)
                    continue

                redirect_to_local = (
                    is_outbound
                    and n_dst == self.mitm_host
                    and n_dport == self.mitm_port
                )
                packet.src_addr = n_src
                packet.src_port = n_sport
                packet.dst_addr = n_dst
                packet.dst_port = n_dport
                if redirect_to_local:
                    # WinDivert only delivers a rewritten packet to a local
                    # listener when it is reinjected as inbound loopback.
                    packet.is_outbound = False
                    packet.loopback = True
                try:
                    divert.send(packet, recalculate_checksum=True)
                except Exception:  # noqa: BLE001
                    logger.exception("Failed to reinject modified TCP packet")
                    try:
                        divert.send(packet)
                    except Exception:  # noqa: BLE001
                        pass

                if packet.tcp is not None and (packet.tcp.fin or packet.tcp.rst):
                    if is_outbound:
                        self.connections.drop(packet.src_addr, packet.src_port)
                    elif (
                        packet.src_addr == self.mitm_host
                        and packet.src_port == self.mitm_port
                    ):
                        self.connections.drop(packet.dst_addr, packet.dst_port)
        finally:
            logger.info("TCP divert capture loop exited")