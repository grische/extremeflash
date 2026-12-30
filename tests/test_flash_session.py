"""Tests for `FlashSession` with fakes for the serial port, the TFTP server and SSH."""

import contextlib
import logging
import threading
import time

import pytest

from extremeflash.exceptions import (
    FlashError,
    OperationCancelled,
    UBootError,
)
from extremeflash.flash_session import FlashSession

from .fakes import FakeSerial

SUCCESS_MESSAGE = "All steps finished"


class SilentSerial(FakeSerial):
    """Access point that sends nothing, so the first step waits until `cancel` is set.

    That step has no time limit. If the session never cancels it, the port ends it after 10 s
    and `assert_stopped` fails.
    """

    def __init__(self):
        super().__init__()
        self.deadline = time.monotonic() + 10
        self.was_abandoned = False

    @property
    def in_waiting(self):
        if time.monotonic() >= self.deadline:
            self.was_abandoned = True
            raise AssertionError("the serial side was not told to stop")
        return super().in_waiting


class Environment:
    """The fakes of one test and a record of how the session used them."""

    def __init__(self, tmp_path):
        self.initramfs = tmp_path / "initramfs.bin"
        self.sysupgrade = tmp_path / "sysupgrade.bin"
        for path in (self.initramfs, self.sysupgrade):
            path.write_bytes(b"fake firmware")
        self.serial = self._silent_serial = SilentSerial()
        self.tftp_events = []

    @contextlib.contextmanager
    def tftp_server(self, path, listenip):
        self.tftp_events.append(("start", path, listenip))
        try:
            yield
        finally:
            self.tftp_events.append(("stop",))

    def session(self, **kwargs):
        kwargs.setdefault("serial_factory", lambda _port: self.serial)
        kwargs.setdefault("ssh_flash", ssh_flash_until_abort)
        kwargs.setdefault("tftp_server_factory", self.tftp_server)
        return FlashSession(
            "/dev/fakeserial",
            self.initramfs,
            self.sysupgrade,
            "192.168.1.70/24",
            **kwargs,
        )

    def assert_stopped(self):
        assert not self._silent_serial.was_abandoned, "the serial side was not told to stop"
        assert self.serial.closed
        assert self.tftp_events[-1] == ("stop",)
        assert not {"serial", "ssh"} & {thread.name for thread in threading.enumerate()}


@pytest.fixture
def env(tmp_path):
    return Environment(tmp_path)


@pytest.fixture(autouse=True)
def assert_no_unhandled_thread_exception(monkeypatch):
    """Exceptions that leave a thread are printed as a traceback. No run may cause that."""
    unhandled = []
    monkeypatch.setattr(threading, "excepthook", unhandled.append)
    yield
    assert unhandled == []


@pytest.fixture(autouse=True)
def log(caplog):
    caplog.set_level(logging.INFO)
    return caplog


def ssh_flash_until_abort(_firmware_path, _ap_ip, *, ready, abort, **_kwargs):
    """Behave like `run_ssh_flash` if the AP never becomes ready."""
    assert ready.wait(10), "the SSH side was not woken up"
    assert abort.is_set(), "the SSH side was not told to abort"
    raise OperationCancelled("abort set")


def test_accepts_paths_as_strings(env):
    env.initramfs = str(env.initramfs)
    env.sysupgrade = str(env.sysupgrade)
    env.session()


def test_uses_the_given_ap_ip(env):
    """Without the argument, the address would be 192.168.1.254."""
    session = env.session(ap_ip="192.168.1.50/24")
    assert str(session.ap_ip_interface) == "192.168.1.50/24"


# Cancellation


def test_cancel_ssh_sets_abort_before_ready(env, monkeypatch):
    """The SSH side stops waiting when `ready` is set and connects unless `abort` is set."""
    session = env.session()
    abort_state = []
    monkeypatch.setattr(session.ssh_ready, "set", lambda: abort_state.append(session.ssh_abort.is_set()))
    session.cancel_ssh()
    assert abort_state == [True]


def test_cancel_run_tells_both_sides_to_stop(env):
    session = env.session()
    session.cancel_run()
    assert session.cancel.is_set()
    assert session.ssh_abort.is_set()
    assert session.ssh_ready.is_set()


def test_cancelled_run_is_not_reported_as_success(env, log):
    session = env.session(ssh_flash=lambda *_args, **_kwargs: session.cancel_run())
    with pytest.raises(OperationCancelled):
        session.run()
    assert SUCCESS_MESSAGE not in log.text
    env.assert_stopped()


def test_cancel_after_both_sides_have_finished_does_not_change_the_outcome(env, log, monkeypatch):
    """run() must not raise OperationCancelled after it has logged the success message."""

    @contextlib.contextmanager
    def tftp_server(_path, _listenip):
        yield
        # The real server needs several seconds to stop. Another thread can call this meanwhile.
        session.cancel_run()

    env.tftp_server = tftp_server
    session = env.session(ssh_flash=lambda *_args, **_kwargs: None)
    monkeypatch.setattr(session, "_run_serial", lambda: None)
    session.run()
    assert session.cancel.is_set()
    assert SUCCESS_MESSAGE in log.text


# Failures


def test_ssh_failure_stops_the_run(env, log):
    failure = FlashError("connection refused")

    def ssh_flash(*_args, **_kwargs):
        raise failure

    with pytest.raises(FlashError) as excinfo:
        env.session(ssh_flash=ssh_flash).run()
    assert excinfo.value is failure
    assert SUCCESS_MESSAGE not in log.text
    env.assert_stopped()


def test_serial_failure_stops_the_run(env, log):
    log.set_level(logging.DEBUG)
    env.serial.inject(b"Hit 'd' for diagnostics")
    failure = UBootError("write failed")

    def write(_data):
        raise failure

    env.serial.write = write
    ssh_stopped = threading.Event()

    def ssh_flash(*args, **kwargs):
        try:
            ssh_flash_until_abort(*args, **kwargs)
        finally:
            ssh_stopped.set()

    with pytest.raises(UBootError) as excinfo:
        env.session(ssh_flash=ssh_flash).run()
    assert excinfo.value is failure
    assert ssh_stopped.is_set()
    assert "the ssh side" not in log.text.lower(), "the expected stop of the SSH side is not a failure"
    assert SUCCESS_MESSAGE not in log.text
    env.assert_stopped()


def test_the_type_of_an_unexpected_exception_is_logged(env, log):
    """The message of this KeyError is only 'AP3710', which does not explain anything."""

    def ssh_flash(*_args, **_kwargs):
        raise KeyError("AP3710")

    with pytest.raises(KeyError):
        env.session(ssh_flash=ssh_flash).run()
    assert "the ssh side failed: KeyError('AP3710')" in log.text
    env.assert_stopped()


def test_system_exit_in_a_thread_is_a_failure(env):
    """threading ignores SystemExit, so an unrecorded one would leave the serial side running."""

    def ssh_flash(*_args, **_kwargs):
        raise SystemExit("raised by mistake")

    with pytest.raises(SystemExit, match="raised by mistake"):
        env.session(ssh_flash=ssh_flash).run()
    env.assert_stopped()


def test_threads_do_not_block_the_interpreter_exit(env):
    """A call in either thread can hang, and Python only waits for threads that are not daemons."""
    is_daemon = {}

    def record_thread():
        thread = threading.current_thread()
        is_daemon[thread.name] = thread.daemon

    def serial_factory(_port):
        record_thread()
        return env.serial

    def ssh_flash(*_args, **_kwargs):
        record_thread()
        session.cancel_run()

    session = env.session(serial_factory=serial_factory, ssh_flash=ssh_flash)
    with pytest.raises(OperationCancelled):
        session.run()
    assert is_daemon == {"serial": True, "ssh": True}


def test_run_waits_for_the_ssh_side_after_a_serial_failure(env):
    """An SSH call cannot be interrupted, so the SSH side can end long after the abort."""

    @contextlib.contextmanager
    def serial_factory(_port):
        raise UBootError("write failed")
        yield

    def ssh_flash(*_args, ready, **_kwargs):
        assert ready.wait(10), "the SSH side was not woken up"
        time.sleep(0.2)  # enough time for a run() that does not wait to stop the TFTP server
        env.tftp_events.append(("ssh ended",))

    with pytest.raises(UBootError):
        env.session(serial_factory=serial_factory, ssh_flash=ssh_flash).run()
    assert env.tftp_events[1:] == [("ssh ended",), ("stop",)]


def test_serial_failure_after_the_ssh_side_has_finished(env, log):
    """`cancel` stays unset in this case, because there is no other side to stop."""
    ssh_finished = threading.Event()

    @contextlib.contextmanager
    def serial_factory(_port):
        assert ssh_finished.wait(10), "the SSH side did not finish"
        raise UBootError("no reboot")
        yield

    session = env.session(serial_factory=serial_factory, ssh_flash=lambda *_args, **_kwargs: ssh_finished.set())
    with pytest.raises(UBootError, match="no reboot"):
        session.run()
    assert not session.cancel.is_set()
    assert SUCCESS_MESSAGE not in log.text


def test_failure_is_logged_while_the_other_side_is_still_running(env, log):
    log_while_ssh_runs = []

    @contextlib.contextmanager
    def serial_factory(_port):
        raise UBootError("write failed")
        yield

    def ssh_flash(*args, **kwargs):
        try:
            ssh_flash_until_abort(*args, **kwargs)
        finally:
            log_while_ssh_runs.extend(log.record_tuples)

    with pytest.raises(UBootError):
        env.session(serial_factory=serial_factory, ssh_flash=ssh_flash).run()
    message = "Stopping the other side, because the serial side failed: write failed"
    assert ("extremeflash.flash_session", logging.WARNING, message) in log_while_ssh_runs


def test_serial_failure_wins_over_later_ssh_failure(env, log):
    log.set_level(logging.DEBUG)

    @contextlib.contextmanager
    def serial_factory(_port):
        raise UBootError("first")
        yield

    def ssh_flash(*args, **kwargs):
        with pytest.raises(OperationCancelled):
            ssh_flash_until_abort(*args, **kwargs)
        raise FlashError("second")

    with pytest.raises(UBootError, match="first"):
        env.session(serial_factory=serial_factory, ssh_flash=ssh_flash).run()
    (record,) = [record for record in log.records if "after the first failure" in record.getMessage()]
    assert record.levelno == logging.DEBUG
    assert isinstance(record.exc_info[1], FlashError)


def test_ssh_failure_wins_over_later_serial_failure(env):
    serial_failed = threading.Event()

    @contextlib.contextmanager
    def serial_factory(_port):
        try:
            yield env.serial
        finally:
            # The serial side only gets here after the SSH failure has cancelled it.
            serial_failed.set()
            raise UBootError("second")

    def ssh_flash(*_args, **_kwargs):
        raise FlashError("first")

    with pytest.raises(FlashError, match="first"):
        env.session(serial_factory=serial_factory, ssh_flash=ssh_flash).run()
    assert serial_failed.is_set()


def test_operation_cancelled_from_ssh_without_abort_is_a_failure(env, log):
    def ssh_flash(*_args, **_kwargs):
        raise OperationCancelled("raised by mistake")

    with pytest.raises(OperationCancelled, match="raised by mistake"):
        env.session(ssh_flash=ssh_flash).run()
    assert SUCCESS_MESSAGE not in log.text
    env.assert_stopped()


def test_ssh_abort_does_not_excuse_operation_cancelled_from_serial(env):
    @contextlib.contextmanager
    def serial_factory(_port):
        raise OperationCancelled("raised by mistake")
        yield

    session = env.session(serial_factory=serial_factory, ssh_flash=lambda *_args, **_kwargs: None)
    session.cancel_ssh()
    with pytest.raises(OperationCancelled, match="raised by mistake"):
        session.run()


def test_operation_cancelled_without_cancel_is_a_failure(env, log):
    @contextlib.contextmanager
    def serial_factory(_port):
        raise OperationCancelled("raised by mistake")
        yield

    with pytest.raises(OperationCancelled, match="raised by mistake"):
        env.session(serial_factory=serial_factory).run()
    assert SUCCESS_MESSAGE not in log.text


def test_tftp_failure_prevents_the_start_of_the_threads(env):
    @contextlib.contextmanager
    def tftp_server(_path, _listenip):
        raise PermissionError("port 69")
        yield

    env.tftp_server = tftp_server
    opened = []
    with pytest.raises(PermissionError):
        env.session(serial_factory=opened.append, ssh_flash=opened.append).run()
    assert opened == []
