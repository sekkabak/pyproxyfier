"""Unit tests for CA / leaf cert management (no admin / no trust-dialog wait)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from proxyfier import certs


@pytest.fixture()
def cert_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isolate cert storage under a temp LOCALAPPDATA."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    return tmp_path


def test_get_data_dir_uses_localappdata(cert_home: Path) -> None:
    assert certs.get_data_dir() == cert_home / "python-proxyfier"


def test_ensure_ca_creates_files(cert_home: Path) -> None:
    cert_path, key_path = certs.ensure_ca()
    assert cert_path.is_file()
    assert key_path.is_file()
    assert cert_path == cert_home / "python-proxyfier" / "ca.crt"
    assert key_path == cert_home / "python-proxyfier" / "ca.key"

    ca = x509.load_pem_x509_certificate(cert_path.read_bytes())
    cn = ca.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == certs.CA_COMMON_NAME
    bc = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca is True


def test_ensure_ca_is_idempotent(cert_home: Path) -> None:
    c1, k1 = certs.ensure_ca()
    cert_bytes = c1.read_bytes()
    key_bytes = k1.read_bytes()
    c2, k2 = certs.ensure_ca()
    assert (c2, k2) == (c1, k1)
    assert c2.read_bytes() == cert_bytes
    assert k2.read_bytes() == key_bytes


def test_issue_leaf_signed_by_ca(cert_home: Path) -> None:
    host = "cdnjs.cloudflare.com"
    leaf_cert_path, leaf_key_path = certs.issue_leaf(host)
    assert leaf_cert_path.is_file()
    assert leaf_key_path.is_file()

    ca_cert_path, _ = certs.get_ca_paths()
    ca = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    leaf = x509.load_pem_x509_certificate(leaf_cert_path.read_bytes())
    leaf_key = serialization.load_pem_private_key(
        leaf_key_path.read_bytes(), password=None
    )
    assert isinstance(leaf_key, rsa.RSAPrivateKey)

    assert leaf.issuer == ca.subject

    sans = leaf.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.DNSName)
    assert host in sans

    eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.SERVER_AUTH in eku

    ca_pub = ca.public_key()
    assert isinstance(ca_pub, rsa.RSAPublicKey)
    ca_pub.verify(
        leaf.signature,
        leaf.tbs_certificate_bytes,
        padding.PKCS1v15(),
        leaf.signature_hash_algorithm,
    )


def test_issue_leaf_caches_on_disk(cert_home: Path) -> None:
    host = "example.com"
    p1, k1 = certs.issue_leaf(host)
    cert_bytes = p1.read_bytes()
    key_bytes = k1.read_bytes()
    p2, k2 = certs.issue_leaf(host)
    assert (p2, k2) == (p1, k1)
    assert p2.read_bytes() == cert_bytes
    assert k2.read_bytes() == key_bytes


def test_issue_leaf_rejects_empty_hostname(cert_home: Path) -> None:
    with pytest.raises(ValueError):
        certs.issue_leaf("  ")


def test_get_ca_paths(cert_home: Path) -> None:
    cert_path, key_path = certs.get_ca_paths()
    assert cert_path.name == "ca.crt"
    assert key_path.name == "ca.key"
    assert cert_path.parent == certs.get_data_dir()


@pytest.mark.skipif(os.name != "nt", reason="Windows cert store only")
def test_is_ca_installed_false_when_not_in_store(cert_home: Path) -> None:
    certs.ensure_ca()
    # Fresh temp CA should not be in the system store
    assert certs.is_ca_installed() is False
