"""Local HTTPS mock origin server (TLS terminate + MOCK/BLOCK/DIRECT).

Historical module name ``tls_mitm``: this is a local HTTPS server that answers
rule-engine actions. Packet diversion and Windows CA install are out of scope.

On each connection:
  1. SNI → ``issue_leaf(sni)`` for the TLS certificate
  2. Parse HTTP/1.1 request line for path
  3. ``engine.match(process, host=sni, port=match_port, path=path)``
  4. MOCK / BLOCK / DIRECT (or no-match) HTTP response
"""

from __future__ import annotations

import logging
import socket
import ssl
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from pyproxyfier.certs import ensure_ca, issue_leaf
from pyproxyfier.rules import Action

if TYPE_CHECKING:
    from pyproxyfier.rules import Rule, RuleEngine

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[1]

# Logical HTTPS destination port used for rule matching when the listener
# binds to an ephemeral/non-443 port (tests, or divert target).
DEFAULT_MATCH_PORT = 443

ProcessNameProvider = Callable[[tuple[str, int]], str]


@dataclass
class HttpResponse:
    status: int
    reason: str
    body: bytes
    content_type: str | None = None
    extra_headers: list[tuple[str, str]] | None = None


class MockHttpsServer:
    """Threaded TLS HTTP/1.1 server handle returned by :func:`start_mock_server`."""

    def __init__(
        self,
        sock: socket.socket,
        thread: threading.Thread,
        *,
        bind_host: str,
        port: int,
        stop_event: threading.Event,
    ) -> None:
        self._sock = sock
        self._thread = thread
        self._bind_host = bind_host
        self._port = port
        self._stop_event = stop_event

    @property
    def host(self) -> str:
        return self._bind_host

    @property
    def port(self) -> int:
        return self._port

    def stop(self, *, timeout: float = 5.0) -> None:
        """Stop accepting connections and join the server thread."""
        self._stop_event.set()
        try:
            # Unblock accept() with a self-connect when possible.
            with socket.create_connection((self._bind_host, self._port), timeout=0.5):
                pass
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=timeout)


def start_mock_server(
    bind_host: str,
    bind_port: int,
    rule_engine: RuleEngine,
    *,
    process_name: str = "*",
    process_name_provider: ProcessNameProvider | None = None,
    repo_root: Path | str | None = None,
    match_port: int | None = None,
    rules_path: Path | str | None = None,
    default_host: str = "localhost",
    http_port: int | None = None,
) -> MockHttpsServer:
    """Start a local TLS HTTPS mock server.

    Parameters
    ----------
    bind_host, bind_port
        Listen address. ``bind_port=0`` selects an ephemeral port.
    rule_engine
        First-match rule evaluator.
    process_name
        Default process name for ``engine.match`` when no provider is set.
    process_name_provider
        Optional ``(peer_host, peer_port) -> process_name``. TCP divert should
        pass a provider that resolves the client peer via the conn table /
        ``process_info`` APIs.
    repo_root
        Base directory for relative MOCK ``file`` paths (default: repo root).
    match_port
        Port passed to ``engine.match``. Defaults to ``bind_port`` when it is a
        real non-zero port, otherwise ``443`` (logical HTTPS / divert dest).

    Returns
    -------
    MockHttpsServer
        Handle with ``.port`` and ``.stop()``.
    """
    ensure_ca()
    root = Path(repo_root) if repo_root is not None else REPO_ROOT
    logical_port = (
        match_port
        if match_port is not None
        else (bind_port if bind_port not in (0,) else DEFAULT_MATCH_PORT)
    )

    listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listen.bind((bind_host, bind_port))
    listen.listen(128)
    listen.settimeout(1.0)
    actual_port = listen.getsockname()[1]
    if match_port is None and bind_port != 0:
        logical_port = actual_port

    stop_event = threading.Event()
    tls_ctx = _build_server_ssl_context(default_host)
    published_rules = Path(rules_path) if rules_path is not None else None
    engine_box: list[RuleEngine] = [rule_engine]
    rules_mtime = published_rules.stat().st_mtime if published_rules and published_rules.is_file() else 0.0

    def _serve() -> None:
        while not stop_event.is_set():
            try:
                client, addr = listen.accept()
            except socket.timeout:
                continue
            except OSError:
                if stop_event.is_set():
                    break
                continue
            if stop_event.is_set():
                try:
                    client.close()
                except OSError:
                    pass
                break
            try:
                nonlocal rules_mtime
                if published_rules is not None and published_rules.is_file():
                    mtime = published_rules.stat().st_mtime
                    if mtime != rules_mtime:
                        import yaml

                        from pyproxyfier.rules import load_rules

                        engine_box[0] = load_rules(
                            yaml.safe_load(published_rules.read_text(encoding="utf-8")),
                            source=str(published_rules),
                        )
                        rules_mtime = mtime
                _handle_client(
                    client,
                    addr,
                    tls_ctx=tls_ctx,
                    rule_engine=engine_box[0],
                    rules_path=published_rules,
                    process_name=process_name,
                    process_name_provider=process_name_provider,
                    repo_root=root,
                    match_port=logical_port,
                )
            except Exception:  # noqa: BLE001 — keep accept loop alive
                logger.exception("mock HTTPS client handler failed for %s", addr)
                try:
                    client.close()
                except OSError:
                    pass

        try:
            listen.close()
        except OSError:
            pass

    thread = threading.Thread(
        target=_serve,
        name=f"pyproxyfier-mock-https-{actual_port}",
        daemon=True,
    )
    thread.start()
    if http_port:
        _start_http_listener(
            bind_host,
            http_port,
            engine_box,
            published_rules,
            process_name=process_name,
            process_name_provider=process_name_provider,
            repo_root=root,
            stop_event=stop_event,
        )
    return MockHttpsServer(
        listen,
        thread,
        bind_host=bind_host,
        port=actual_port,
        stop_event=stop_event,
    )


def _build_server_ssl_context(default_host: str = "localhost") -> ssl.SSLContext:
    """TLS server context with SNI → per-host leaf via ``issue_leaf``."""
    # Default chain for clients that omit SNI; replaced per-connection on SNI.
    logger.info("default certificate host %s", default_host)
    default_cert, default_key = issue_leaf(default_host)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(default_cert), str(default_key))

    def _sni_callback(
        sock: ssl.SSLSocket,
        server_name: str | None,
        _initial_ctx: ssl.SSLContext,
    ) -> None:
        if not server_name:
            return
        host = server_name.strip().lower().rstrip(".")
        if not host:
            return
        cert_path, key_path = issue_leaf(host)
        new_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        new_ctx.load_cert_chain(str(cert_path), str(key_path))
        sock.context = new_ctx

    ctx.sni_callback = _sni_callback
    return ctx


def _start_http_listener(
    bind_host: str,
    http_port: int,
    engine_box: list[RuleEngine],
    rules_path: Path | None,
    *,
    process_name: str,
    process_name_provider: ProcessNameProvider | None,
    repo_root: Path,
    stop_event: threading.Event,
) -> None:
    """Plain HTTP on port 80. DIRECT uses the port-80 A record."""
    try:
        listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listen.bind((bind_host, http_port))
        listen.listen(128)
        listen.settimeout(1.0)
    except OSError as exc:
        logger.warning("plain HTTP port %s unavailable: %s", http_port, exc)
        return

    mtime = rules_path.stat().st_mtime if rules_path and rules_path.is_file() else 0.0

    def _loop() -> None:
        nonlocal mtime
        while not stop_event.is_set():
            try:
                client, addr = listen.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                if rules_path is not None and rules_path.is_file():
                    current = rules_path.stat().st_mtime
                    if current != mtime:
                        import yaml

                        from pyproxyfier.rules import load_rules

                        engine_box[0] = load_rules(
                            yaml.safe_load(rules_path.read_text(encoding="utf-8")),
                            source=str(rules_path),
                        )
                        mtime = current
                _handle_plain(
                    client,
                    addr,
                    rule_engine=engine_box[0],
                    rules_path=rules_path,
                    process_name=process_name,
                    process_name_provider=process_name_provider,
                    repo_root=repo_root,
                )
            except Exception:  # noqa: BLE001
                logger.exception("HTTP client handler failed for %s", addr)
                try:
                    client.close()
                except OSError:
                    pass
        try:
            listen.close()
        except OSError:
            pass

    threading.Thread(target=_loop, name=f"pyproxyfier-http-{http_port}", daemon=True).start()
    logger.info("plain HTTP listening on %s:%s", bind_host, http_port)


def _handle_plain(
    client: socket.socket,
    addr: tuple[str, int],
    *,
    rule_engine: RuleEngine,
    rules_path: Path | None,
    process_name: str,
    process_name_provider: ProcessNameProvider | None,
    repo_root: Path,
) -> None:
    try:
        request = _read_http_request(client)  # type: ignore[arg-type]
        if request is None:
            return
        method, path, headers, request_bytes = request
        if method.upper() == "OPTIONS":
            _send_response(client, HttpResponse(204, "No Content", b""))  # type: ignore[arg-type]
            return
        host = (headers.get("host") or "localhost").split(":", 1)[0].strip().lower()
        from pyproxyfier.certs import http_public_body

        public = http_public_body(path.split("?", 1)[0])
        if public is not None:
            body, content_type = public
            _send_response(client, HttpResponse(200, "OK", body, content_type))  # type: ignore[arg-type]
            return
        proc = process_name_provider(addr) if process_name_provider else process_name
        rule = rule_engine.match(proc, host=host, port=80, path=path)
        if rule is not None and rule.action in (Action.MOCK, Action.BLOCK):
            file_root = rules_path.parent if rules_path is not None else repo_root
            _send_response(client, _response_for_rule(rule, repo_root=file_root))  # type: ignore[arg-type]
            return
        origin = rule_engine.origin_for(host, 80)
        if not origin:
            _send_response(  # type: ignore[arg-type]
                client,
                HttpResponse(
                    502,
                    "Bad Gateway",
                    f"No original A record for {host} port 80.\n".encode("utf-8"),
                    "text/plain; charset=utf-8",
                ),
            )
            return
        _forward_to_upstream(client, request_bytes, host, 80, origin)  # type: ignore[arg-type]
    finally:
        try:
            client.close()
        except OSError:
            pass


def _handle_client(
    client: socket.socket,
    addr: tuple[str, int],
    *,
    tls_ctx: ssl.SSLContext,
    rule_engine: RuleEngine,
    process_name: str,
    process_name_provider: ProcessNameProvider | None,
    repo_root: Path,
    match_port: int,
    rules_path: Path | None = None,
) -> None:
    tls: ssl.SSLSocket | None = None
    try:
        try:
            tls = tls_ctx.wrap_socket(client, server_side=True)
        except ssl.SSLError as exc:
            logger.warning("TLS handshake closed for %s: %s", addr, exc)
            return
        request = _read_http_request(tls)
        if request is None:
            return
        method, path, headers, request_bytes = request
        if method.upper() == "OPTIONS":
            _send_response(tls, HttpResponse(204, "No Content", b""))
            return
        # Server-side SSLSocket.server_hostname is usually unset; Host header
        # carries the name clients intended (matches SNI in normal browsers).
        host = _sni_or_host_header(tls, headers) or "localhost"
        from pyproxyfier.admin_ui import handle_admin

        admin = handle_admin(method, path, headers, request_bytes, rules_path=rules_path)
        if admin is not None:
            _send_response(tls, admin)
            return
        shared = _shared_response(path, rules_path=rules_path)
        if shared is not None:
            _send_response(tls, shared)
            return

        if process_name_provider is not None:
            proc = process_name_provider(addr)
        else:
            proc = process_name

        rule = rule_engine.match(proc, host=host, port=match_port, path=path)
        if rule is not None and rule.action in (Action.MOCK, Action.BLOCK):
            file_root = rules_path.parent if rules_path is not None else repo_root
            response = _response_for_rule(rule, repo_root=file_root)
            _send_response(tls, response)
        else:
            origin = rule_engine.origin_for(host, match_port)
            if not origin:
                _send_response(
                    tls,
                    HttpResponse(
                        502,
                        "Bad Gateway",
                        f"No original A record for {host}.\n".encode("utf-8"),
                        "text/plain; charset=utf-8",
                    ),
                )
                return
            upstream_port = _upstream_port(match_port)
            _forward_to_upstream(tls, request_bytes, host, upstream_port, origin)
    finally:
        if tls is not None:
            try:
                tls.close()
            except OSError:
                pass
        else:
            try:
                client.close()
            except OSError:
                pass


def _shared_response(path: str, *, rules_path: Path | None) -> HttpResponse | None:
    """CA and rules published so Windows can mirror this host over HTTPS."""
    if path == "/pyproxyfier/ca.crt":
        from pyproxyfier.certs import get_ca_paths

        cert_path, _key = get_ca_paths()
        if not cert_path.is_file():
            return HttpResponse(404, "Not Found", b"CA missing\n", "text/plain")
        return HttpResponse(200, "OK", cert_path.read_bytes(), "application/x-pem-file")
    if path == "/pyproxyfier/rules.yaml":
        if rules_path is None or not rules_path.is_file():
            return HttpResponse(404, "Not Found", b"rules missing\n", "text/plain")
        return HttpResponse(200, "OK", rules_path.read_bytes(), "application/yaml")
    return None


def _sni_or_host_header(
    tls: ssl.SSLSocket,
    headers: dict[str, str],
) -> str | None:
    # Client-set server_hostname is not present on server sockets; the SNI
    # callback already selected the leaf. Prefer Host header for rule host.
    host_hdr = headers.get("host")
    if host_hdr:
        # Strip optional port
        return host_hdr.split(":", 1)[0].strip().lower().rstrip(".")
    sni = tls.server_hostname
    if sni:
        return sni.strip().lower().rstrip(".")
    return None


def _read_http_request(
    conn: ssl.SSLSocket,
) -> tuple[str, str, dict[str, str], bytes] | None:
    """Read one HTTP/1.1 request; return (method, path, headers, raw_bytes) or None."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        try:
            chunk = conn.recv(4096)
        except OSError:
            return None
        if not chunk:
            return None
        buf.extend(chunk)
        if len(buf) > 64 * 1024:
            break
    if b"\r\n\r\n" not in buf:
        return None
    header_end = buf.index(b"\r\n\r\n") + 4
    try:
        header_blob = bytes(buf[:header_end])
        text = header_blob.decode("iso-8859-1")
    except UnicodeDecodeError:
        return None
    lines = text.split("\r\n")
    if not lines:
        return None
    parts = lines[0].split()
    if len(parts) < 2:
        return None
    method, target = parts[0], parts[1]
    path = target.split("?", 1)[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()
    try:
        content_length = int(headers.get("content-length", "0") or "0")
    except ValueError:
        content_length = 0
    body_start = header_end
    while len(buf) - body_start < content_length:
        try:
            chunk = conn.recv(4096)
        except OSError:
            return None
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > 16 * 1024 * 1024:
            break
    return method, path, headers, bytes(buf)


def _public_ipv4(host: str) -> str:
    """Resolve *host* via TCP DNS, skipping the hosts file and UDP/53 forge.

    ``run`` maps ruled names to 127.0.0.1. UDP/53 answers for those names are
    fake. TCP/53 is passed through, so the real A record is used for DIRECT.
    """
    import struct

    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in host.strip(".").split(".")
    ) + b"\x00"
    query = struct.pack("!HHHHHH", 0xBEEF, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)
    last_error: Exception | None = None
    for resolver in ("1.1.1.1", "8.8.8.8"):
        try:
            with socket.create_connection((resolver, 53), timeout=5) as sock:
                sock.sendall(struct.pack("!H", len(query)) + query)
                size = struct.unpack("!H", _read_exact(sock, 2))[0]
                message = _read_exact(sock, size)
            ip = _first_a_record(message)
            if ip is not None:
                return ip
        except OSError as exc:
            last_error = exc
    raise OSError(f"no public A record for {host}") from last_error


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("short DNS response")
        buf.extend(chunk)
    return bytes(buf)


def _first_a_record(message: bytes) -> str | None:
    import struct

    if len(message) < 12:
        return None
    _qid, _flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", message[:12])
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(message, offset)
        offset += 4
    for _ in range(ancount):
        offset = _skip_dns_name(message, offset)
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", message[offset : offset + 10])
        offset += 10
        rdata = message[offset : offset + rdlen]
        offset += rdlen
        if rtype == 1 and rdlen == 4:
            ip = ".".join(str(b) for b in rdata)
            if not ip.startswith(("127.", "198.18.", "198.19.", "240.")):
                return ip
    return None


def _skip_dns_name(message: bytes, offset: int) -> int:
    while True:
        if offset >= len(message):
            raise OSError("truncated DNS name")
        length = message[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length


def _upstream_port(match_port: int) -> int:
    """HTTPS upstream port for DIRECT forwarding (logical dest, default 443)."""
    if match_port in (0,):
        return DEFAULT_MATCH_PORT
    return match_port


def _forward_to_upstream(
    client: ssl.SSLSocket,
    request_bytes: bytes,
    host: str,
    port: int,
    target: str,
) -> None:
    """TLS-connect to the stored origin address and relay the HTTP request/response."""
    upstream_raw: socket.socket | None = None
    upstream: ssl.SSLSocket | None = None
    try:
        upstream_raw = socket.create_connection((target, port), timeout=10)
        if port == 80:
            upstream = upstream_raw
        else:
            ctx = ssl.create_default_context()
            upstream = ctx.wrap_socket(upstream_raw, server_hostname=host)
        upstream.sendall(request_bytes)
        pending = bytearray()
        headers_done = False
        while True:
            try:
                chunk = upstream.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            if headers_done:
                client.sendall(chunk)
                continue
            pending.extend(chunk)
            marker = pending.find(b"\r\n\r\n")
            if marker < 0:
                continue
            head = bytes(pending[:marker])
            if b"access-control-allow-origin:" not in head.lower():
                head += b"\r\nAccess-Control-Allow-Origin: *"
            client.sendall(head + b"\r\n\r\n")
            rest = pending[marker + 4 :]
            if rest:
                client.sendall(rest)
            headers_done = True
            pending.clear()
    except OSError as exc:
        logger.warning("DIRECT upstream %s:%s failed: %s", host, port, exc)
        body = b"Upstream unreachable.\n"
        _send_response(
            client,
            HttpResponse(502, "Bad Gateway", body, "text/plain; charset=utf-8"),
        )
    finally:
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass
        elif upstream_raw is not None:
            try:
                upstream_raw.close()
            except OSError:
                pass


def _response_for_rule(
    rule: Rule,
    *,
    repo_root: Path,
) -> HttpResponse:
    if rule.action is Action.MOCK:
        assert rule.mock is not None
        root = repo_root.resolve()
        mock_path = Path(rule.mock.file)
        mock_path = mock_path.resolve() if mock_path.is_absolute() else (root / mock_path).resolve()
        if root != mock_path and root not in mock_path.parents:
            body = b"Mock file is outside the rules folder.\n"
            return HttpResponse(403, "Forbidden", body, "text/plain; charset=utf-8")
        if not mock_path.is_file():
            logger.warning("MOCK asset missing for rule %r: %s", rule.name, mock_path)
            body = f"Mock file not found: {rule.mock.file}\n".encode("utf-8")
            return HttpResponse(404, "Not Found", body, "text/plain; charset=utf-8")
        data = mock_path.read_bytes()
        return HttpResponse(200, "OK", data, rule.mock.content_type)

    if rule.action is Action.BLOCK:
        body = b"Blocked by pyproxyfier rule.\n"
        return HttpResponse(403, "Forbidden", body, "text/plain; charset=utf-8")

    raise ValueError(f"unexpected action for local response: {rule.action!r}")


def _send_response(conn: ssl.SSLSocket, response: HttpResponse) -> None:
    headers = [
        f"HTTP/1.1 {response.status} {response.reason}",
        f"Content-Length: {len(response.body)}",
        "Connection: close",
        "Access-Control-Allow-Origin: *",
        "Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS",
        "Access-Control-Allow-Headers: *",
        "Access-Control-Max-Age: 86400",
    ]
    if response.content_type:
        headers.append(f"Content-Type: {response.content_type}")
    for name, value in response.extra_headers or []:
        headers.append(f"{name}: {value}")
    head = ("\r\n".join(headers) + "\r\n\r\n").encode("iso-8859-1")
    conn.sendall(head + response.body)
