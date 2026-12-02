"""Relay TCP to the local HTTPS port without binding port 443.

IIS owns TCP 443. Ruled names resolve to a fake address. Client packets toward
that address are completed here and copied to ``127.0.0.1:<listen_port>``.
"""

from __future__ import annotations

import logging
import socket
import threading
from dataclasses import dataclass, field

from pydivert.packet import Packet

logger = logging.getLogger(__name__)


@dataclass
class _Flow:
    client_addr: str
    client_port: int
    fake_addr: str
    fake_port: int
    iface: tuple[int, int]
    template: bytes
    client_seq: int
    our_seq: int
    sock: socket.socket
    lock: threading.Lock = field(default_factory=threading.Lock)
    closed: bool = False


class TcpSplice:
    def __init__(self, *, mitm_host: str, mitm_port: int, http_port: int | None = None) -> None:
        self.mitm_host = mitm_host
        self.mitm_port = mitm_port
        self.http_port = http_port
        self._divert = None
        self._send_lock = threading.Lock()
        self._flows: dict[tuple[str, int], _Flow] = {}
        self._lock = threading.Lock()

    def bind_divert(self, divert) -> None:
        self._divert = divert

    def feed(self, packet) -> None:
        """Consume one client packet. The original must not be reinjected."""
        tcp = packet.tcp
        if tcp is None:
            return
        key = (packet.src_addr, packet.src_port)
        if tcp.syn and not tcp.ack:
            self._open(packet)
            return
        with self._lock:
            flow = self._flows.get(key)
        if flow is None or flow.closed:
            return
        if tcp.rst:
            self._close(flow)
            return
        payload = bytes(packet.payload or b"")
        if payload and tcp.seq_num == flow.client_seq:
            try:
                flow.sock.sendall(payload)
            except OSError:
                self._close(flow)
                return
            flow.client_seq = (flow.client_seq + len(payload)) & 0xFFFFFFFF
            self._send_tcp(flow, payload=b"")
        if tcp.fin:
            self._send_tcp(flow, payload=b"", fin=True)
            self._close(flow)

    def _open(self, packet) -> None:
        key = (packet.src_addr, packet.src_port)
        dest_port = self.mitm_port
        if packet.dst_port == 80 and self.http_port:
            dest_port = self.http_port
        try:
            sock = socket.create_connection((self.mitm_host, dest_port), timeout=5)
        except OSError as exc:
            logger.warning("splice connect %s:%s failed: %s", self.mitm_host, dest_port, exc)
            return
        sock.settimeout(0.2)
        isn = packet.tcp.seq_num
        flow = _Flow(
            client_addr=packet.src_addr,
            client_port=packet.src_port,
            fake_addr=packet.dst_addr,
            fake_port=packet.dst_port,
            iface=tuple(packet.interface),
            template=bytes(packet.raw),
            client_seq=(isn + 1) & 0xFFFFFFFF,
            our_seq=10_000,
            sock=sock,
        )
        with self._lock:
            old = self._flows.get(key)
            self._flows[key] = flow
        if old is not None:
            self._close(old)
        self._send_tcp(flow, payload=b"", syn=True)
        flow.our_seq = (flow.our_seq + 1) & 0xFFFFFFFF
        threading.Thread(target=self._pump, args=(flow,), name="tcp-splice", daemon=True).start()

    def _pump(self, flow: _Flow) -> None:
        while not flow.closed:
            try:
                data = flow.sock.recv(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                self._send_tcp(flow, payload=b"", fin=True)
                break
            self._send_tcp(flow, payload=data)
        self._close(flow)

    def _send_tcp(self, flow: _Flow, *, payload: bytes, syn: bool = False, fin: bool = False) -> None:
        divert = self._divert
        if divert is None or (flow.closed and not syn):
            return
        reply = Packet(
            bytearray(flow.template),
            interface=flow.iface,
            direction=__import__("pydivert").Direction.INBOUND,
            loopback=False,
        )
        reply.src_addr = flow.fake_addr
        reply.dst_addr = flow.client_addr
        reply.src_port = flow.fake_port
        reply.dst_port = flow.client_port
        reply.tcp.syn = syn
        reply.tcp.ack = True
        reply.tcp.fin = fin
        reply.tcp.psh = bool(payload)
        reply.tcp.rst = False
        reply.tcp.seq_num = flow.our_seq
        reply.tcp.ack_num = flow.client_seq
        reply.payload = payload
        if reply.ipv4 is not None:
            reply.ipv4.packet_len = len(reply.raw)
        reply.is_outbound = False
        reply.loopback = False
        reply.interface = flow.iface
        reply._invalidate_checksums()
        with self._send_lock:
            try:
                divert.send(reply, recalculate_checksum=False)
            except Exception:  # noqa: BLE001
                logger.exception("splice send failed")
                return
        if payload:
            flow.our_seq = (flow.our_seq + len(payload)) & 0xFFFFFFFF
        if fin:
            flow.our_seq = (flow.our_seq + 1) & 0xFFFFFFFF

    def _close(self, flow: _Flow) -> None:
        flow.closed = True
        try:
            flow.sock.close()
        except OSError:
            pass
        with self._lock:
            key = (flow.client_addr, flow.client_port)
            if self._flows.get(key) is flow:
                self._flows.pop(key, None)
