"""Tests for `TftpServer`. The servers listen on 127.0.0.1 and a port chosen by the OS."""

import errno
import socket
import tempfile
import threading
import time

import pytest
import tftpy

from extremeflash.exceptions import TftpServerError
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


@pytest.fixture
def fast_select(monkeypatch):
    """Shorten the select() timeout of tftpy, which determines how long stop() takes."""
    listen = tftpy.TftpServer.listen
    monkeypatch.setattr(tftpy.TftpServer, "listen", lambda self, ip, port: listen(self, ip, port, timeout=0.1))


def test_constructor_does_not_access_the_file_system(tmp_path, tmp_root):
    TftpServer(tmp_path / "missing.bin")
    assert list(tmp_root.iterdir()) == []


def test_serves_the_file_until_stopped(initramfs, tmp_path, tmp_root, fast_select):
    server = TftpServer(str(initramfs), listenip="127.0.0.1", port=0)
    with server as entered:
        assert entered is server
        port = server.listen_port
        target = tmp_path / "downloaded.bin"
        tftpy.TftpClient("127.0.0.1", port).download("initramfs.bin", str(target))
        assert target.read_bytes() == b"fake firmware"
    assert list(tmp_root.iterdir()) == []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", port))  # fails if the server still holds the port


def test_listens_only_on_the_given_address(initramfs, fast_select):
    """Without this, the image would be offered in every network of the computer."""
    with TftpServer(initramfs, listenip="127.0.0.1", port=0) as server:
        assert server._server.sock.getsockname() == ("127.0.0.1", server.listen_port)


def test_offers_no_other_file(initramfs, tmp_path, fast_select):
    """Everybody in the network can send requests, so the files next to the image must stay private."""
    (tmp_path / "private.txt").write_bytes(b"private")
    with TftpServer(initramfs, listenip="127.0.0.1", port=0) as server:
        client = tftpy.TftpClient("127.0.0.1", server.listen_port)
        with pytest.raises(tftpy.TftpException, match="File not found"):
            client.download("private.txt", str(tmp_path / "downloaded.txt"))


@pytest.mark.parametrize("now", [False, True])
def test_stop_twice(initramfs, fast_select, now):
    server = TftpServer(initramfs, listenip="127.0.0.1", port=0)
    server.start()
    server.stop(now=now)
    server.stop(now=now)


def test_cleanup_failure_is_logged_and_does_not_hide_the_outcome(initramfs, fast_select, monkeypatch, caplog):
    cleanup = tempfile.TemporaryDirectory.cleanup

    def failing_cleanup(self):
        cleanup(self)  # leave nothing behind after the test
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(tempfile.TemporaryDirectory, "cleanup", failing_cleanup)
    with pytest.raises(ValueError, match="outcome of the flash"):
        with TftpServer(initramfs, listenip="127.0.0.1", port=0) as server:
            directory = server._tmpdir.name
            raise ValueError("outcome of the flash")
    assert f"Unable to remove the temporary directory {directory}: " in caplog.text
    assert "Access is denied" in caplog.text


def test_restart_uses_the_configured_port(initramfs, fast_select):
    server = TftpServer(initramfs, listenip="127.0.0.1", port=0)
    for _ in range(2):
        assert server.listen_port is None
        with server:
            assert server.listen_port
            assert server.port == 0
    assert server.listen_port is None


def test_second_start_raises_and_leaves_the_server_running(initramfs, fast_select):
    server = TftpServer(initramfs, listenip="127.0.0.1", port=0)
    with server:
        port = server.listen_port
        with pytest.raises(RuntimeError, match="already started"):
            server.start()
        assert server.listen_port == port


def test_keyboard_interrupt_during_the_start_cleans_up(initramfs, fast_select, monkeypatch):
    """assert_nothing_left checks that neither the thread nor the directory remains."""

    class InterruptedServer(tftpy.TftpServer):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.is_running.wait = self.interrupted_wait

        def interrupted_wait(self, _timeout):
            raise KeyboardInterrupt

    monkeypatch.setattr(tftpy, "TftpServer", InterruptedServer)
    with pytest.raises(KeyboardInterrupt):
        TftpServer(initramfs, listenip="127.0.0.1", port=0).start()


def test_stop_without_start(initramfs):
    TftpServer(initramfs).stop()


@pytest.fixture
def stop_calls(monkeypatch):
    """The argument `now` of every call of tftpy's stop()."""
    calls = []
    stop = tftpy.TftpServer.stop

    def recording_stop(self, now):
        calls.append(now)
        stop(self, now)

    monkeypatch.setattr(tftpy.TftpServer, "stop", recording_stop)
    return calls


@pytest.mark.parametrize("now", [False, True])
def test_stop_passes_now_to_tftpy(initramfs, fast_select, stop_calls, now):
    server = TftpServer(initramfs, listenip="127.0.0.1", port=0)
    server.start()
    server.stop(now=now)
    assert stop_calls == [now]


def test_context_manager_drops_running_transfers(initramfs, fast_select, stop_calls):
    with TftpServer(initramfs, listenip="127.0.0.1", port=0):
        pass
    assert stop_calls == [True]


def test_server_that_does_not_stop_in_time_is_logged(initramfs, monkeypatch, caplog):
    release = threading.Event()

    def listen(self, ip, port):
        self.is_running.set()
        release.wait(10)

    monkeypatch.setattr(tftpy.TftpServer, "listen", listen)
    monkeypatch.setattr(TftpServer, "STOP_TIMEOUT", 0.1)
    server = TftpServer(initramfs, listenip="127.0.0.1", port=0)
    server.start()
    thread = server._thread
    try:
        server.stop()
        assert thread.is_alive()
        assert "The TFTP server did not stop in time" in caplog.text
    finally:
        release.set()
        thread.join()


def test_port_in_use_raises_and_cleans_up(initramfs, tmp_root, caplog, monkeypatch):
    servers = []
    listen = tftpy.TftpServer.listen

    def recording_listen(self, ip, port):
        servers.append(self)
        listen(self, ip, port)

    monkeypatch.setattr(tftpy.TftpServer, "listen", recording_listen)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        server = TftpServer(initramfs, listenip="127.0.0.1", port=port)
        with pytest.raises(TftpServerError, match=f"cannot listen on 127.0.0.1:{port}: ") as excinfo:
            server.start()
    # The text of the error depends on the operating system and its language.
    assert isinstance(excinfo.value.__cause__, OSError)
    assert excinfo.value.__cause__.errno == errno.EADDRINUSE
    assert str(excinfo.value).endswith(str(excinfo.value.__cause__)), "the hints belong to other errors"
    assert "stopped unexpectedly" not in caplog.text, "start() already reports this error"
    assert [server.sock.fileno() for server in servers] == [-1], "the socket must be closed"
    assert list(tmp_root.iterdir()) == []
    server.stop()


def test_missing_permission_names_the_required_capability(initramfs, monkeypatch):
    def listen(self, ip, port):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(tftpy.TftpServer, "listen", listen)
    with pytest.raises(TftpServerError, match="192.0.2.1:69: .*Permission denied.*below 1024.*CAP_NET_BIND_SERVICE"):
        TftpServer(initramfs, listenip="192.0.2.1").start()


def test_address_that_is_not_local_names_the_likely_cause(initramfs, monkeypatch):
    def listen(self, ip, port):
        raise OSError(errno.EADDRNOTAVAIL, "Cannot assign requested address")

    monkeypatch.setattr(tftpy.TftpServer, "listen", listen)
    with pytest.raises(
        TftpServerError, match="192.0.2.1:69: .*Cannot assign.*No local network interface.*link is down"
    ):
        TftpServer(initramfs, listenip="192.0.2.1").start()


def test_startup_timeout_raises(initramfs, monkeypatch):
    def listen(self, ip, port):
        # Without the time limit of start(), the end of this thread ends the test.
        deadline = time.monotonic() + 5
        while not self.shutdown_immediately and time.monotonic() < deadline:
            time.sleep(0.01)

    monkeypatch.setattr(tftpy.TftpServer, "listen", listen)
    monkeypatch.setattr(TftpServer, "STARTUP_TIMEOUT", 0.1)
    with pytest.raises(TftpServerError, match="not ready"):
        TftpServer(initramfs, listenip="127.0.0.1", port=0).start()


def test_start_waits_for_a_slow_server(initramfs, monkeypatch):
    def listen(self, ip, port):
        time.sleep(0.2)
        self.listenport = 12345
        self.is_running.set()

    monkeypatch.setattr(tftpy.TftpServer, "listen", listen)
    with TftpServer(initramfs, listenip="127.0.0.1", port=0) as server:
        assert server.listen_port == 12345


def test_stop_waits_longer_than_a_select_call_of_tftpy():
    """tftpy only notices the request to stop after its select() call has returned."""
    assert TftpServer.STOP_TIMEOUT > tftpy.TftpShared.SOCK_TIMEOUT


def test_thread_does_not_block_the_interpreter_exit(initramfs, fast_select):
    """Python only waits for threads that are not daemons."""
    with TftpServer(initramfs, listenip="127.0.0.1", port=0) as server:
        assert server._thread.daemon


def test_unreadable_file_raises(tmp_path):
    with pytest.raises(TftpServerError, match="missing.bin"):
        TftpServer(tmp_path / "missing.bin", listenip="127.0.0.1", port=0).start()


def test_failure_after_startup_is_logged(initramfs, monkeypatch, caplog):
    fail = threading.Event()

    def listen(self, ip, port):
        self.listenport = 12345
        self.is_running.set()
        fail.wait(5)
        raise OSError("network is down")

    monkeypatch.setattr(tftpy.TftpServer, "listen", listen)
    server = TftpServer(initramfs, listenip="127.0.0.1", port=0)
    server.start()
    fail.set()
    server.stop()
    assert "The TFTP server stopped unexpectedly" in caplog.text
    assert "network is down" in caplog.text
