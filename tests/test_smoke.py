"""Smoke tests that do not require WinDivert."""

import pyproxyfier


def test_import_pyproxyfier():
    assert pyproxyfier.__version__
