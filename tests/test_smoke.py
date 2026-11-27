"""Smoke tests that do not require WinDivert."""

import proxyfier


def test_import_proxyfier():
    assert proxyfier.__version__
