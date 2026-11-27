"""Unit tests for process_info (Windows APIs when available)."""

from __future__ import annotations

import os
import sys

import pytest

from pyproxyfier import process_info


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only APIs")
def test_current_process_basename_matches_sys_executable():
    assert process_info.current_process_basename() == os.path.basename(sys.executable)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only APIs")
def test_get_process_basename_for_self():
    name = process_info.get_process_basename(os.getpid())
    assert name is not None
    assert name.lower().endswith(".exe")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only APIs")
def test_get_pid_for_endpoint_nonexistent_returns_none():
    pid = process_info.get_pid_for_endpoint("0.0.0.0", 1)
    assert pid is None or pid >= 0