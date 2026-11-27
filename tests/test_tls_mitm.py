"""Unit tests for the local HTTPS mock origin server (no WinDivert)."""

from __future__ import annotations

import socket
import ssl
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from pyproxyfier import certs
from pyproxyfier.rules import RuleEngine
from pyproxyfier.tls_mitm import start_mock_server

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_RULES = REPO_ROOT / "config" / "rules.example.yaml"
CDNJS = "cdnjs.cloudflare.com"
MOCK_PATH = "/lib/app.js"
MOCK_BODY = b"local-mock-bytes"


@pytest.fixture()
def cert_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isolate CA/leaf storage under a temp application directory."""
    monkeypatch.setenv("PROXYFIER_DATA", str(tmp_path))
    return tmp_path


def _rules_file(tmp_path: Path, asset: Path) -> Path:
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        f"""
rules:
  - name: mock-file
    process: "*"
    hosts: ["{CDNJS}"]
    ports: [443]
    path: "{MOCK_PATH}"
    action: MOCK
    mock:
      file: {asset.name}
      content_type: application/javascript
  - name: other
    process: "*"
    hosts: ["{CDNJS}"]
    ports: [443]
    action: DIRECT
""",
        encoding="utf-8",
    )
    return rules


def _https_get(
    port: int,
    *,
    path: str,
    server_hostname: str,
    ca_cert: Path,
) -> tuple[int, bytes, dict[str, str]]:
    ctx = ssl.create_default_context(cafile=str(ca_cert))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=server_hostname) as tls:
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {server_hostname}\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii")
            tls.sendall(req)
            buf = bytearray()
            while True:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
    raw_resp = bytes(buf)
    header_blob, _, body = raw_resp.partition(b"\r\n\r\n")
    status_line, *header_lines = header_blob.decode("iso-8859-1").split("\r\n")
    status = int(status_line.split()[1])
    headers: dict[str, str] = {}
    for line in header_lines:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
    return status, body, headers


def _patch_upstream_response(
    response: bytes,
) -> tuple[MagicMock, MagicMock]:
    """Return (mock_create_connection, mock_upstream_tls) for DIRECT tests."""
    mock_upstream_tls = MagicMock()
    state = {"sent": False}

    def _recv(_size: int) -> bytes:
        if not state["sent"]:
            state["sent"] = True
            return response
        return b""

    mock_upstream_tls.recv.side_effect = _recv
    mock_raw = MagicMock()
    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value = mock_upstream_tls
    return mock_raw, mock_ctx


def test_mock_jquery_path_returns_asset_bytes(cert_home: Path, tmp_path: Path) -> None:
    ca_cert, _ = certs.ensure_ca()
    asset = tmp_path / "app.js"
    asset.write_bytes(MOCK_BODY)
    engine = RuleEngine.from_yaml_file(_rules_file(tmp_path, asset))
    server = start_mock_server("127.0.0.1", 0, engine, repo_root=tmp_path)
    try:
        assert server.port > 0
        status, body, headers = _https_get(
            server.port,
            path=MOCK_PATH,
            server_hostname=CDNJS,
            ca_cert=ca_cert,
        )
        assert status == 200
        assert body == MOCK_BODY
        assert headers.get("content-type") == "application/javascript"
    finally:
        server.stop()


def test_other_cdnjs_path_forwards_to_upstream(cert_home: Path, tmp_path: Path) -> None:
    ca_cert, _ = certs.ensure_ca()
    asset = tmp_path / "app.js"
    asset.write_bytes(MOCK_BODY)
    engine = RuleEngine.from_yaml_file(_rules_file(tmp_path, asset))
    upstream = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Length: 11\r\n"
        b"Connection: close\r\n"
        b"\r\n"
        b"from-upstrm"
    )
    mock_raw, mock_ctx = _patch_upstream_response(upstream)
    server = start_mock_server("127.0.0.1", 0, engine, repo_root=tmp_path)
    try:
        with (
            patch("pyproxyfier.tls_mitm._public_ipv4", return_value="203.0.113.10"),
            patch(
                "pyproxyfier.tls_mitm.socket.create_connection",
                return_value=mock_raw,
            ) as mock_conn,
            patch(
                "pyproxyfier.tls_mitm.ssl.create_default_context",
                return_value=mock_ctx,
            ),
        ):
            status, body, headers = _https_get(
                server.port,
                path="/ajax/libs/jquery/3.0.0/jquery.min.js",
                server_hostname=CDNJS,
                ca_cert=ca_cert,
            )
        mock_conn.assert_called_once()
        call_args = mock_conn.call_args[0][0]
        assert call_args[0] == "203.0.113.10"
        assert call_args[1] == 443
        assert status == 200
        assert body == b"from-upstrm"
        assert headers.get("content-type") == "text/plain"
    finally:
        server.stop()


def test_no_matching_rule_defaults_to_direct(cert_home: Path, tmp_path: Path) -> None:
    ca_cert, _ = certs.ensure_ca()
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(
        """
rules:
  - name: offline-jquery-only
    process: "*"
    hosts: ["cdnjs.cloudflare.com"]
    ports: [443]
    path: "/ajax/libs/jquery/4.1.0/jquery.min.js"
    action: MOCK
    mock:
      file: assets/jquery.min.js
      content_type: application/javascript
""",
        encoding="utf-8",
    )
    engine = RuleEngine.from_yaml_file(rules_path)
    upstream = (
        b"HTTP/1.1 204 No Content\r\n"
        b"Connection: close\r\n"
        b"\r\n"
    )
    mock_raw, mock_ctx = _patch_upstream_response(upstream)
    server = start_mock_server("127.0.0.1", 0, engine, repo_root=REPO_ROOT)
    try:
        with (
            patch("pyproxyfier.tls_mitm._public_ipv4", return_value="203.0.113.10"),
            patch(
                "pyproxyfier.tls_mitm.socket.create_connection",
                return_value=mock_raw,
            ),
            patch(
                "pyproxyfier.tls_mitm.ssl.create_default_context",
                return_value=mock_ctx,
            ),
        ):
            status, body, _ = _https_get(
                server.port,
                path="/other",
                server_hostname=CDNJS,
                ca_cert=ca_cert,
            )
        assert status == 204
        assert body == b""
    finally:
        server.stop()


def test_upstream_unreachable_returns_502(cert_home: Path, tmp_path: Path) -> None:
    ca_cert, _ = certs.ensure_ca()
    asset = tmp_path / "app.js"
    asset.write_bytes(MOCK_BODY)
    engine = RuleEngine.from_yaml_file(_rules_file(tmp_path, asset))
    server = start_mock_server("127.0.0.1", 0, engine, repo_root=tmp_path)
    try:
        with (
            patch("pyproxyfier.tls_mitm._public_ipv4", return_value="203.0.113.10"),
            patch(
                "pyproxyfier.tls_mitm.socket.create_connection",
                side_effect=ConnectionRefusedError("offline"),
            ),
        ):
            status, body, _ = _https_get(
                server.port,
                path="/ajax/libs/jquery/3.0.0/jquery.min.js",
                server_hostname=CDNJS,
                ca_cert=ca_cert,
            )
        assert status == 502
        assert b"Upstream unreachable" in body
    finally:
        server.stop()


def test_explicit_block_still_returns_403(cert_home: Path, tmp_path: Path) -> None:
    ca_cert, _ = certs.ensure_ca()
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(
        """
rules:
  - name: block-all
    process: "*"
    hosts: ["cdnjs.cloudflare.com"]
    ports: [443]
    action: BLOCK
""",
        encoding="utf-8",
    )
    engine = RuleEngine.from_yaml_file(rules_path)
    server = start_mock_server("127.0.0.1", 0, engine)
    try:
        status, body, _ = _https_get(
            server.port,
            path="/anything",
            server_hostname=CDNJS,
            ca_cert=ca_cert,
        )
        assert status == 403
        assert body
    finally:
        server.stop()


def test_process_name_provider_is_used(cert_home: Path, tmp_path: Path) -> None:
    ca_cert, _ = certs.ensure_ca()
    asset = tmp_path / "app.js"
    asset.write_bytes(MOCK_BODY)
    engine = RuleEngine.from_yaml_file(_rules_file(tmp_path, asset))
    seen: list[tuple[str, int]] = []

    def provider(peer: tuple[str, int]) -> str:
        seen.append(peer)
        return "curl.exe"

    server = start_mock_server(
        "127.0.0.1",
        0,
        engine,
        repo_root=tmp_path,
        process_name="should-not-be-used.exe",
        process_name_provider=provider,
    )
    try:
        status, body, _ = _https_get(
            server.port,
            path=MOCK_PATH,
            server_hostname=CDNJS,
            ca_cert=ca_cert,
        )
        assert status == 200
        assert body == MOCK_BODY
        assert seen  # provider was invoked with peer address
    finally:
        server.stop()


def test_missing_mock_file_returns_404_and_server_stays_up(
    cert_home: Path, tmp_path: Path
) -> None:
    ca_cert, _ = certs.ensure_ca()
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(
        """
rules:
  - name: missing-asset
    process: "*"
    hosts: ["cdnjs.cloudflare.com"]
    ports: [443]
    path: "/missing.js"
    action: MOCK
    mock:
      file: assets/does-not-exist.js
      content_type: application/javascript
  - name: block-rest
    process: "*"
    hosts: ["cdnjs.cloudflare.com"]
    ports: [443]
    action: BLOCK
""",
        encoding="utf-8",
    )
    engine = RuleEngine.from_yaml_file(rules_path)
    server = start_mock_server("127.0.0.1", 0, engine, repo_root=REPO_ROOT)
    try:
        status, _body, _ = _https_get(
            server.port,
            path="/missing.js",
            server_hostname=CDNJS,
            ca_cert=ca_cert,
        )
        assert status == 404
        # Server still accepts subsequent connections
        status2, _, _ = _https_get(
            server.port,
            path="/other",
            server_hostname=CDNJS,
            ca_cert=ca_cert,
        )
        assert status2 == 403
    finally:
        server.stop()