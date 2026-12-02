"""Local CA and per-SNI leaf certificate management.

Persist CA material in the ``certs`` directory next to this package.
``install_ca`` / ``uninstall_ca`` target Local Machine Trusted Root via Crypt32.
Windows shows a Root trust confirmation dialog; ``install_ca`` auto-clicks Yes.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import shutil
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

APP_DIR_NAME = "pyproxyfier"
CA_COMMON_NAME = "pyproxyfier Local CA"
CA_ORG = "pyproxyfier"
CA_CERT_FILENAME = "ca.crt"
CA_KEY_FILENAME = "ca.key"
LEAVES_DIRNAME = "leaves"
CA_CRL_FILENAME = "ca.crl"
CRL_HTTP_PORT = 80
CRL_URL = "http://127.0.0.1/ca.crl"
_CRL_BIND = ("127.0.0.1", CRL_HTTP_PORT)
_RULES_FILE: Path | None = None


def publish_rules_file(path: Path) -> None:
    """Serve this rules file on the plain HTTP port used for the CA."""
    global _RULES_FILE
    _RULES_FILE = path


def configure_crl(*, advertise_host: str, bind_host: str = "0.0.0.0", port: int = CRL_HTTP_PORT) -> str:
    """Point leaf certificates at a CRL Windows clients can fetch.

    ``advertise_host`` is the address written into certificates. ``bind_host``
    is where this process listens.
    """
    global CRL_URL, _CRL_BIND
    host = advertise_host.strip()
    if not host:
        raise ValueError("advertise_host must be non-empty")
    if port == 80:
        CRL_URL = f"http://{host}/ca.crl"
    else:
        CRL_URL = f"http://{host}:{port}/ca.crl"
    _CRL_BIND = (bind_host, port)
    return CRL_URL

# Validity windows
CA_VALIDITY_DAYS = 3650
LEAF_VALIDITY_DAYS = 825  # ~27 months, under common browser limits


def get_data_dir() -> Path:
    """Return the ``certs`` directory inside the application folder.

    ``PROXYFIER_DATA`` overrides that location. An existing CA under
    ``%LOCALAPPDATA%/pyproxyfier`` is copied once so the same CA is kept.
    """
    override = os.environ.get("PROXYFIER_DATA")
    if override:
        return Path(override)
    path = Path(__file__).resolve().parents[1] / "certs"
    _migrate_legacy_data(path)
    return path


def _migrate_legacy_data(path: Path) -> None:
    if (path / CA_CERT_FILENAME).is_file():
        return
    env = os.environ.get("LOCALAPPDATA")
    local = Path(env) if env else Path.home() / "AppData" / "Local"
    legacy = local / "python-proxyfier"
    if not (legacy / CA_CERT_FILENAME).is_file():
        return
    path.mkdir(parents=True, exist_ok=True)
    for item in legacy.iterdir():
        dest = path / item.name
        if dest.exists():
            continue
        if item.is_file():
            shutil.copyfile(item, dest)
        elif item.is_dir():
            shutil.copytree(item, dest)


def get_ca_paths() -> tuple[Path, Path]:
    """Return ``(ca_cert_path, ca_key_path)`` under the data dir."""
    base = get_data_dir()
    return base / CA_CERT_FILENAME, base / CA_KEY_FILENAME


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _write_pem(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _generate_rsa_key(key_size: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def _serialize_key(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _serialize_cert(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _build_ca(key: rsa.RSAPrivateKey) -> x509.Certificate:
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, CA_ORG),
        ]
    )
    now = _now()
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=CA_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
    )
    return builder.sign(key, hashes.SHA256())


def ensure_ca() -> tuple[Path, Path]:
    """Generate and persist the local CA if missing; return ``(cert_path, key_path)``.

    An existing certificate or key file is left unchanged.
    """
    cert_path, key_path = get_ca_paths()
    if cert_path.is_file() or key_path.is_file():
        return cert_path, key_path

    get_data_dir().mkdir(parents=True, exist_ok=True)
    key = _generate_rsa_key()
    cert = _build_ca(key)
    _write_pem(key_path, _serialize_key(key))
    _write_pem(cert_path, _serialize_cert(cert))
    return cert_path, key_path


def _load_ca() -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    cert_path, key_path = ensure_ca()
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("CA private key must be RSA")
    return cert, key


def _safe_hostname_dir(hostname: str) -> str:
    """Filesystem-safe directory name for a hostname (preserve readability)."""
    host = hostname.strip().lower().rstrip(".")
    if not host:
        raise ValueError("hostname must be non-empty")
    if re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", host):
        return host
    digest = hashlib.sha256(host.encode("utf-8")).hexdigest()[:16]
    return f"h-{digest}"


def _leaf_paths(hostname: str) -> tuple[Path, Path]:
    base = get_data_dir() / LEAVES_DIRNAME / _safe_hostname_dir(hostname)
    return base / "cert.pem", base / "key.pem"


def issue_leaf(hostname: str) -> tuple[Path, Path]:
    """Mint (or return cached) a CA-signed leaf for ``hostname``.

    Returns ``(cert_pem_path, key_pem_path)`` suitable for ``ssl.SSLContext``.
    """
    host = hostname.strip().lower().rstrip(".")
    if not host:
        raise ValueError("hostname must be non-empty")

    cert_path, key_path = _leaf_paths(host)
    if cert_path.is_file() or key_path.is_file():
        return cert_path, key_path

    ca_cert, ca_key = _load_ca()
    leaf_key = _generate_rsa_key()
    now = _now()
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, host[:64]),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, CA_ORG),
        ]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=LEAF_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([_san_for_host(host)]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        full_name=[x509.UniformResourceIdentifier(CRL_URL)],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]
            ),
            critical=False,
        )
    )
    write_crl()
    leaf_cert = builder.sign(ca_key, hashes.SHA256())
    _write_pem(key_path, _serialize_key(leaf_key))
    _write_pem(cert_path, _serialize_cert(leaf_cert))
    return cert_path, key_path


def _san_for_host(host: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        return x509.DNSName(host)


def _leaf_has_crl(cert: x509.Certificate) -> bool:
    try:
        ext = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints)
    except x509.ExtensionNotFound:
        return False
    for point in ext.value:
        for name in point.full_name or []:
            if isinstance(name, x509.UniformResourceIdentifier) and name.value == CRL_URL:
                return True
    return False


def crl_path() -> Path:
    return get_data_dir() / CA_CRL_FILENAME


def write_crl() -> Path:
    """Write an empty (nothing revoked) CRL signed by the local CA."""
    ca_cert, ca_key = _load_ca()
    now = _now()
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now - timedelta(minutes=5))
        .next_update(now + timedelta(days=7))
        .sign(ca_key, hashes.SHA256())
    )
    path = crl_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(crl.public_bytes(serialization.Encoding.DER))
    return path


def http_public_body(path: str) -> tuple[bytes, str] | None:
    """CRL, CA, rules, and leaf certs served on plain HTTP port 80."""
    if path == "/ca.crl":
        der = crl_path()
        if not der.is_file():
            write_crl()
        return der.read_bytes(), "application/pkix-crl"
    if path == "/pyproxyfier/ca.crt":
        cert_file, _key = get_ca_paths()
        if not cert_file.is_file():
            return None
        return cert_file.read_bytes(), "application/x-pem-file"
    if path == "/pyproxyfier/rules.yaml" and _RULES_FILE is not None and _RULES_FILE.is_file():
        return _RULES_FILE.read_bytes(), "application/yaml"
    if path == "/pyproxyfier/leaves.txt":
        lines = []
        leaves = get_data_dir() / LEAVES_DIRNAME
        if leaves.is_dir():
            for child in sorted(leaves.iterdir()):
                if (child / "cert.pem").is_file():
                    lines.append(child.name)
        return ("\n".join(lines) + "\n").encode("utf-8"), "text/plain"
    if path.startswith("/pyproxyfier/leaves/") and path.endswith("/cert.pem"):
        name = path[len("/pyproxyfier/leaves/") : -len("/cert.pem")]
        leaf = get_data_dir() / LEAVES_DIRNAME / name / "cert.pem"
        if not leaf.is_file() or name != Path(name).name:
            return None
        return leaf.read_bytes(), "application/x-pem-file"
    return None


def start_crl_http_server() -> threading.Thread:
    """Serve ``ca.crl`` at ``CRL_URL`` so Windows can complete revocation checks."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    der_path = write_crl()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/ca.crl":
                body = der_path.read_bytes()
                content_type = "application/pkix-crl"
            elif path == "/pyproxyfier/ca.crt":
                cert_file, _key = get_ca_paths()
                if not cert_file.is_file():
                    self.send_error(404)
                    return
                body = cert_file.read_bytes()
                content_type = "application/x-pem-file"
            elif path == "/pyproxyfier/rules.yaml" and _RULES_FILE is not None and _RULES_FILE.is_file():
                body = _RULES_FILE.read_bytes()
                content_type = "application/yaml"
            elif path == "/pyproxyfier/leaves.txt":
                lines = []
                leaves = get_data_dir() / LEAVES_DIRNAME
                if leaves.is_dir():
                    for child in sorted(leaves.iterdir()):
                        if (child / "cert.pem").is_file():
                            lines.append(child.name)
                body = ("\n".join(lines) + "\n").encode("utf-8")
                content_type = "text/plain"
            elif path.startswith("/pyproxyfier/leaves/") and path.endswith("/cert.pem"):
                name = path[len("/pyproxyfier/leaves/") : -len("/cert.pem")]
                leaf = get_data_dir() / LEAVES_DIRNAME / name / "cert.pem"
                if not leaf.is_file() or name != Path(name).name:
                    self.send_error(404)
                    return
                body = leaf.read_bytes()
                content_type = "application/x-pem-file"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(_CRL_BIND, Handler)
    thread = threading.Thread(target=server.serve_forever, name="crl-http", daemon=True)
    thread.start()
    setattr(thread, "httpd", server)
    return thread


def _ca_fingerprint_sha1() -> str | None:
    """Return uppercase hex SHA1 of CA cert DER (Windows thumbprint), or None."""
    cert_path, _ = get_ca_paths()
    if not cert_path.is_file():
        return None
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    return hashlib.sha1(cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()


def _ca_der() -> bytes | None:
    cert_path, _ = get_ca_paths()
    if not cert_path.is_file():
        return None
    return x509.load_pem_x509_certificate(cert_path.read_bytes()).public_bytes(
        serialization.Encoding.DER
    )


def _crypt32():
    import ctypes
    from ctypes import wintypes

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    HCERTSTORE = ctypes.c_void_p
    PCCERT_CONTEXT = ctypes.c_void_p

    crypt32.CertOpenStore.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_wchar_p,
    ]
    crypt32.CertOpenStore.restype = HCERTSTORE
    crypt32.CertAddEncodedCertificateToStore.argtypes = [
        HCERTSTORE,
        wintypes.DWORD,
        ctypes.c_char_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    crypt32.CertAddEncodedCertificateToStore.restype = wintypes.BOOL
    crypt32.CertFindCertificateInStore.argtypes = [
        HCERTSTORE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        PCCERT_CONTEXT,
    ]
    crypt32.CertFindCertificateInStore.restype = PCCERT_CONTEXT
    crypt32.CertDeleteCertificateFromStore.argtypes = [PCCERT_CONTEXT]
    crypt32.CertDeleteCertificateFromStore.restype = wintypes.BOOL
    crypt32.CertFreeCertificateContext.argtypes = [PCCERT_CONTEXT]
    crypt32.CertCloseStore.argtypes = [HCERTSTORE, wintypes.DWORD]
    crypt32.CertCloseStore.restype = wintypes.BOOL
    return crypt32, ctypes, wintypes


def _open_root_store(*, readonly: bool = False):
    crypt32, ctypes, _w = _crypt32()
    CERT_STORE_PROV_SYSTEM = 10
    CERT_SYSTEM_STORE_LOCAL_MACHINE = 0x00020000
    CERT_STORE_READONLY_FLAG = 0x8000
    flags = CERT_SYSTEM_STORE_LOCAL_MACHINE
    if readonly:
        flags |= CERT_STORE_READONLY_FLAG
    store = crypt32.CertOpenStore(
        CERT_STORE_PROV_SYSTEM,
        0,
        None,
        flags,
        "ROOT",
    )
    if not store:
        raise OSError(ctypes.get_last_error(), "CertOpenStore(ROOT) failed")
    return crypt32, ctypes, store


def _find_ca_context(crypt32, ctypes, store, der: bytes):
    from ctypes import wintypes

    class CRYPT_HASH_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    X509_ASN_ENCODING = 0x1
    CERT_FIND_SHA1_HASH = 1 << 16
    sha1 = hashlib.sha1(der).digest()
    buf = (ctypes.c_ubyte * 20).from_buffer_copy(sha1)
    hb = CRYPT_HASH_BLOB(20, ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
    return crypt32.CertFindCertificateInStore(
        store, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, ctypes.byref(hb), None
    )


_CERT_DIALOG_TITLES = frozenset({"Security Warning", "Root Certificate Store"})


def _click_cert_store_yes(*, timeout: float = 30.0) -> bool:
    """Click Yes on Windows Root CA add/delete confirmation dialogs."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    BM_CLICK = 0x00F5
    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    deadline = time.monotonic() + timeout
    clicked_any = False
    while time.monotonic() < deadline:
        dialogs: list[int] = []

        @WNDENUMPROC
        def enum_top(hwnd, _lparam):  # noqa: ANN001
            if user32.IsWindowVisible(hwnd):
                title = ctypes.create_unicode_buffer(512)
                user32.GetWindowTextW(hwnd, title, 512)
                if title.value in _CERT_DIALOG_TITLES:
                    dialogs.append(hwnd)
            return True

        user32.EnumWindows(enum_top, 0)
        if not dialogs and clicked_any:
            return True
        for hwnd in dialogs:
            children: list[tuple[int, str]] = []

            @WNDENUMPROC
            def enum_child(ch, _lparam):  # noqa: ANN001
                text = ctypes.create_unicode_buffer(256)
                user32.GetWindowTextW(ch, text, 256)
                children.append((ch, text.value))
                return True

            user32.EnumChildWindows(hwnd, enum_child, 0)
            for ch, text in children:
                label = text.replace("&", "").strip().lower()
                if label in ("yes", "tak"):  # EN / PL
                    user32.SetForegroundWindow(hwnd)
                    user32.SendMessageW(ch, BM_CLICK, 0, 0)
                    clicked_any = True
                    break
        time.sleep(0.2)
    return clicked_any


def is_ca_installed() -> bool:
    """True if the local CA appears in Local Machine Trusted Root store."""
    if sys.platform != "win32":
        return False
    der = _ca_der()
    if der is None:
        return False
    crypt32, ctypes, store = _open_root_store(readonly=True)
    try:
        ctx = _find_ca_context(crypt32, ctypes, store, der)
        if ctx:
            crypt32.CertFreeCertificateContext(ctx)
            return True
        return False
    finally:
        crypt32.CertCloseStore(store, 0)


def install_ca() -> None:
    """Ensure CA exists and install into Local Machine Trusted Root.

    Uses Crypt32 ``CertAddEncodedCertificateToStore``. Local Machine store
    requires Administrator. Windows shows a trust dialog; this function
    auto-clicks **Yes** on the ``Security Warning`` window.
    """
    if sys.platform != "win32":
        raise RuntimeError("install_ca is only supported on Windows")

    ensure_ca()
    _trust_current_ca_file()


def install_shared_ca(pem: bytes) -> Path:
    """Trust a CA certificate downloaded from the Linux server. Does not mint a new CA."""
    if sys.platform != "win32":
        raise RuntimeError("install_shared_ca is only supported on Windows")
    if b"BEGIN CERTIFICATE" not in pem:
        raise RuntimeError("remote CA is not a PEM certificate")
    get_data_dir().mkdir(parents=True, exist_ok=True)
    cert_path, _key_path = get_ca_paths()
    cert_path.write_bytes(pem if pem.endswith(b"\n") else pem + b"\n")
    _trust_current_ca_file()
    return cert_path


def _trust_current_ca_file() -> None:
    if is_ca_installed():
        return

    der = _ca_der()
    if der is None:
        raise RuntimeError("CA certificate missing after ensure_ca()")

    X509_ASN_ENCODING = 0x1
    PKCS_7_ASN_ENCODING = 0x10000
    CERT_STORE_ADD_REPLACE_EXISTING = 3

    result: dict[str, object] = {"ok": None, "err": None}

    def _add() -> None:
        try:
            crypt32, ctypes, store = _open_root_store()
            try:
                ok = crypt32.CertAddEncodedCertificateToStore(
                    store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    der,
                    len(der),
                    CERT_STORE_ADD_REPLACE_EXISTING,
                    None,
                )
                result["ok"] = bool(ok)
                if not ok:
                    result["err"] = ctypes.get_last_error()
            finally:
                crypt32.CertCloseStore(store, 0)
        except Exception as exc:  # noqa: BLE001
            result["err"] = exc

    worker = threading.Thread(target=_add, daemon=True)
    worker.start()
    _click_cert_store_yes(timeout=30.0)
    worker.join(timeout=35.0)
    if worker.is_alive():
        raise RuntimeError(
            "install_ca timed out waiting for Crypt32 / Security Warning dialog. "
            "Click Yes on the Root CA trust dialog if it is still open, then retry."
        )
    if result["err"] is not None and not isinstance(result["err"], int):
        raise RuntimeError(f"install_ca failed: {result['err']}")
    if not result["ok"] and not is_ca_installed():
        raise RuntimeError(f"install_ca failed (winerr={result['err']})")
    if not is_ca_installed():
        raise RuntimeError("install_ca completed but CA is not in Local Machine Root")


def uninstall_ca() -> None:
    """Remove the local CA from Local Machine Trusted Root if present.

    No-op if CA files or store entry are missing. Requires Administrator.
    Windows may show a delete confirmation; this auto-clicks **Yes**.
    """
    if sys.platform != "win32":
        raise RuntimeError("uninstall_ca is only supported on Windows")

    der = _ca_der()
    if der is None:
        return
    if not is_ca_installed():
        return

    result: dict[str, object] = {"ok": None, "err": None}

    def _delete() -> None:
        try:
            crypt32, ctypes, store = _open_root_store()
            try:
                ctx = _find_ca_context(crypt32, ctypes, store, der)
                if not ctx:
                    result["ok"] = True
                    return
                # CertDeleteCertificateFromStore frees the context on success.
                ok = crypt32.CertDeleteCertificateFromStore(ctx)
                result["ok"] = bool(ok)
                if not ok:
                    crypt32.CertFreeCertificateContext(ctx)
                    result["err"] = ctypes.get_last_error()
            finally:
                crypt32.CertCloseStore(store, 0)
        except Exception as exc:  # noqa: BLE001
            result["err"] = exc

    worker = threading.Thread(target=_delete, daemon=True)
    worker.start()
    _click_cert_store_yes(timeout=30.0)
    worker.join(timeout=35.0)
    if worker.is_alive():
        raise RuntimeError(
            "uninstall_ca timed out waiting for Root Certificate Store dialog. "
            "Click Yes if a delete confirmation is still open, then retry."
        )
    if result["err"] is not None and not isinstance(result["err"], int):
        raise RuntimeError(f"uninstall_ca failed: {result['err']}")
    if not result["ok"] and is_ca_installed():
        raise RuntimeError(f"uninstall_ca failed (winerr={result['err']})")
