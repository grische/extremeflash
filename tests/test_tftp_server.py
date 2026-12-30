"""Tests for `TftpServer`."""

import tempfile
import threading

import pytest

from extremeflash.tftp_server import TftpServer


@pytest.fixture
def initramfs(tmp_path):
    path = tmp_path / "initramfs.bin"
    path.write_bytes(b"fake firmware")
    return path


@pytest.fixture(autouse=True)
def tmp_root(tmp_path, monkeypatch):
    """Directory that contains every temporary directory created during the test."""
    path = tmp_path / "tmp"
    path.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(path))
    return path


@pytest.fixture(autouse=True)
def assert_nothing_left(tmp_root):
    """Fail the test if a thread or a temporary directory remains."""
    threads = set(threading.enumerate())
    yield
    assert set(threading.enumerate()) <= threads
    assert list(tmp_root.iterdir()) == []


def test_constructor_does_not_access_the_file_system(tmp_path, tmp_root):
    TftpServer(tmp_path / "missing.bin")
    assert list(tmp_root.iterdir()) == []


def test_stop_without_start(initramfs):
    TftpServer(initramfs).stop()
