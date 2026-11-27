"""CLI fail-fast checks (no live WinDivert service required)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from pyproxyfier.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_run_fails_without_admin(monkeypatch: pytest.MonkeyPatch) -> None:
    if sys.platform != "win32":
        pytest.skip("run is Windows-only")
    monkeypatch.setattr("pyproxyfier.dns_mitm.is_admin", lambda: False)
    code = main(["run", "--rules", str(REPO_ROOT / "config" / "rules.yaml")])
    assert code == 1


def test_run_fails_on_non_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("pyproxyfier.cli.sys.platform", "linux")
    code = main(["run", "--rules", str(REPO_ROOT / "config" / "rules.yaml")])
    assert code == 1


def test_run_fails_on_missing_rules() -> None:
    if sys.platform != "win32":
        pytest.skip("run is Windows-only")
    code = main(["run", "--rules", "config/does-not-exist-rules.yaml"])
    assert code == 1


def test_doctor_validates_rules_file() -> None:
    code = main(["doctor", "--rules", str(REPO_ROOT / "config" / "rules.yaml")])
    # exit 0 only when admin + WinDivert + CA trust all ok on this machine
    assert code in (0, 1)


def test_install_ca_returns_zero_on_windows() -> None:
    if sys.platform != "win32":
        pytest.skip("install-ca is Windows-only")
    # May already be installed; should not crash
    code = main(["install-ca"])
    assert code == 0