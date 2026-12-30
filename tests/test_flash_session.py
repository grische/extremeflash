"""Tests for `FlashSession` with fakes for the serial port, the TFTP server and SSH."""

import contextlib
import logging
import signal
import sys
import threading
import time
from unittest.mock import MagicMock, create_autospec

import pytest
import serial

from extremeflash import flash_session
from extremeflash.exceptions import (
    ConfigError,
    OperationCancelled,
    SerialPortError,
    SerialTimeoutError,
    SshFlashError,
    UBootError,
)
from extremeflash.flash_session import FlashSession
from extremeflash.models import SUPPORTED_MODELS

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


@pytest.fixture
def interrupt_main_thread():
    """A function that sends SIGINT to the main thread, like Ctrl-C. It interrupts a join() there."""
    # Python does not install this handler if the test process ignores SIGINT, for
    # example because it runs as a background job of a shell script.
    previous_handler = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield lambda: signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
    signal.signal(signal.SIGINT, previous_handler)


needs_pthread_kill = pytest.mark.skipif(sys.platform == "win32", reason="Windows has no signal.pthread_kill")


# Constructor


@pytest.mark.parametrize("missing", ["initramfs", "sysupgrade"])
def test_missing_image_raises_config_error(env, missing):
    getattr(env, missing).unlink()
    with pytest.raises(ConfigError, match=f"{missing} image .*{missing}.bin does not exist"):
        env.session()


def test_directory_as_image_raises_config_error(env, tmp_path):
    env.sysupgrade = tmp_path
    with pytest.raises(ConfigError, match="not a file"):
        env.session()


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
    failure = SshFlashError("connection refused")

    def ssh_flash(*_args, **_kwargs):
        raise failure

    with pytest.raises(SshFlashError) as excinfo:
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


@pytest.mark.parametrize(
    "interrupted,expected_threads",
    [(False, ["ssh", "serial"]), (True, ["ssh", "serial", "ssh"])],
    ids=["normal end", "Ctrl-C during the first join"],
)
def test_every_join_has_a_timeout(env, monkeypatch, interrupted, expected_threads):
    """On Windows, Ctrl-C does not interrupt a join() without one. After Ctrl-C, a thread can hang."""
    calls = []
    joined = {"serial": threading.Event(), "ssh": threading.Event()}
    join = threading.Thread.join

    def recording_join(thread, timeout=None):
        calls.append((thread.name, timeout))
        if interrupted and len(calls) == 1:
            raise KeyboardInterrupt
        joined[thread.name].set()
        join(thread, timeout)

    def run_until_joined(*_args, **_kwargs):
        # run() only joins a thread that is still alive.
        assert joined[threading.current_thread().name].wait(5), "run() did not join this thread"

    session = env.session(ssh_flash=run_until_joined)
    monkeypatch.setattr(session, "_run_serial", run_until_joined)
    monkeypatch.setattr(threading.Thread, "join", recording_join)
    with pytest.raises(KeyboardInterrupt) if interrupted else contextlib.nullcontext():
        session.run()
    assert [name for name, _timeout in calls] == expected_threads
    assert all(timeout is not None and timeout <= 5 for _name, timeout in calls), calls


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


def test_default_serial_port_has_a_read_timeout(env, monkeypatch):
    """Without the timeout, a read would block until the AP sends data and never see `cancel`."""
    serial_class = MagicMock(return_value=env.serial)
    monkeypatch.setattr(serial, "Serial", serial_class)
    session = env.session(serial_factory=None, ssh_flash=lambda *_args, **_kwargs: session.cancel_run())
    with pytest.raises(OperationCancelled):
        session.run()
    serial_class.assert_called_once_with(port="/dev/fakeserial", baudrate=115200, timeout=1)
    env.assert_stopped()


def test_default_tftp_server_and_ssh_flash(env, monkeypatch):
    """The command line tool passes neither of them, so it depends on these defaults."""
    # The fakes reject arguments that the real implementation does not accept.
    tftp_server_class = create_autospec(flash_session.TftpServer, side_effect=env.tftp_server)
    ssh_flash = create_autospec(flash_session.run_ssh_flash, side_effect=lambda *_args, **_kwargs: session.cancel_run())
    monkeypatch.setattr(flash_session, "TftpServer", tftp_server_class)
    monkeypatch.setattr(flash_session, "run_ssh_flash", ssh_flash)
    session = env.session(tftp_server_factory=None, ssh_flash=None)
    with pytest.raises(OperationCancelled):
        session.run()
    tftp_server_class.assert_called_once_with(env.initramfs, "192.168.1.70")
    ssh_flash.assert_called_once_with(
        str(env.sysupgrade),
        "192.168.1.254",
        ready=session.ssh_ready,
        abort=session.ssh_abort,
        dryrun=False,
        connect_timeout=30.0,
        banner_timeout=15.0,
    )
    env.assert_stopped()


def test_port_that_cannot_be_opened_raises_serial_port_error(env):
    cause = serial.SerialException(2, "could not open port")

    def serial_factory(_port):
        raise cause

    with pytest.raises(SerialPortError, match="/dev/fakeserial failed: .*could not open port") as excinfo:
        env.session(serial_factory=serial_factory).run()
    assert excinfo.value.__cause__ is cause


def test_unplugged_adapter_raises_serial_port_error(env):
    class UnpluggedSerial(FakeSerial):
        @property
        def in_waiting(self):
            raise OSError(5, "Input/output error")

    env.serial = UnpluggedSerial()
    with pytest.raises(SerialPortError, match="/dev/fakeserial failed: .*Input/output error"):
        env.session().run()
    env.assert_stopped()


def test_serial_timeout_is_not_reported_as_a_port_failure(env):
    """SerialTimeoutError is an OSError too, because it inherits from TimeoutError."""
    failure = SerialTimeoutError("no prompt")

    def serial_factory(_port):
        raise failure

    with pytest.raises(SerialTimeoutError) as excinfo:
        env.session(serial_factory=serial_factory).run()
    assert excinfo.value is failure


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
        raise SshFlashError("second")

    with pytest.raises(UBootError, match="first"):
        env.session(serial_factory=serial_factory, ssh_flash=ssh_flash).run()
    (record,) = [record for record in log.records if "after the first failure" in record.getMessage()]
    assert record.levelno == logging.DEBUG
    assert isinstance(record.exc_info[1], SshFlashError)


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
        raise SshFlashError("first")

    with pytest.raises(SshFlashError, match="first"):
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


@needs_pthread_kill
def test_keyboard_interrupt_is_raised_after_cleanup(env, log, interrupt_main_thread):
    def ssh_flash(*args, **kwargs):
        interrupt_main_thread()
        ssh_flash_until_abort(*args, **kwargs)

    with pytest.raises(KeyboardInterrupt):
        env.session(ssh_flash=ssh_flash).run()
    assert "Aborting the flash" in log.messages
    assert SUCCESS_MESSAGE not in log.text
    env.assert_stopped()


@needs_pthread_kill
def test_keyboard_interrupt_aborts_ssh_after_the_serial_side_has_returned(env, monkeypatch, interrupt_main_thread):
    """The serial side does not stop the SSH side in this case, so run() has to do it."""
    serial_returned = threading.Event()
    abort_seen = []
    ssh_ended = threading.Event()

    def ssh_flash(*_args, abort, **_kwargs):
        assert serial_returned.wait(10), "the serial side did not return"
        interrupt_main_thread()
        abort_seen.append(abort.wait(10))
        ssh_ended.set()

    session = env.session(ssh_flash=ssh_flash)
    monkeypatch.setattr(session, "_run_serial", serial_returned.set)
    try:
        with pytest.raises(KeyboardInterrupt):
            session.run()
        # Up to Python 3.12, run() does not wait for the SSH thread if Ctrl-C has interrupted a
        # join(), because this marks the thread as ended although it still runs.
        assert ssh_ended.wait(10)
        assert abort_seen == [True]
    finally:
        session.ssh_abort.set()  # ends the SSH thread if run() did not do it


# Success


class ScriptedAccessPoint(FakeSerial):
    """FakeSerial that answers each written command like an AP3710 during a flash."""

    RESPONSES = {
        b"x": b"[30s timeout]\r\n",
        b"new2day\n": b"password: new2day\r\nBoot (PRI)->",
        b"printenv\n": b"printenv\r\nMODEL=AP3710i\r\nBoot (PRI)->",
        b"saveenv\n": b"Writing to Flash... done\r\nBoot (PRI)->",
        b"tftpboot 0x1000000 192.168.1.70:initramfs.bin\n": b"tftpboot\r\nBytes transferred = 6291456\r\n",
        b"bootm\n": (
            b"bootm\r\n"
            b"## Booting kernel from FIT Image at 01000000 ...\r\n"
            b"br-lan: port 1(eth0) entered forwarding state\r\n"
        ),
        b"\n": b"\r\nBusyBox v1.37.0 built-in shell (ash)\r\n\r\nroot@OpenWrt:~# ",
        b"ip address del 192.168.1.1 dev br-lan\n": b"root@OpenWrt:~# ",
        b"ip address add 192.168.1.254/24 dev br-lan\n": b"root@OpenWrt:~# ",
        b"ip -4 address show\n": b"    inet 192.168.1.254/24 scope global br-lan\r\nroot@OpenWrt:~# ",
    }

    def __init__(self):
        super().__init__([b"U-Boot 2009\r\nHit 'd' for diagnostics"], timeout=1, responses=self.RESPONSES)


STEPS = [
    "bootup_interrupt",
    "bootup_login",
    "bootup_login_verification",
    "bootup_set_boot_openwrt",
    "boot_via_tftp",
    "wait_for_ramboot",
    "boot_wait_for_brlan",
    "boot_set_ips",
    "keep_logging_until_reboot",
]


@pytest.mark.parametrize(
    "dryrun,final_message",
    [(False, SUCCESS_MESSAGE), (True, "Dry run finished. No persistent change was made.")],
)
def test_complete_run(env, log, monkeypatch, virtual_time, dryrun, final_message):
    env.serial = ScriptedAccessPoint()
    fake_tftp_server = env.tftp_server
    messages_before_tftp_stop = []

    @contextlib.contextmanager
    def tftp_server(path, listenip):
        with fake_tftp_server(path, listenip):
            yield
            messages_before_tftp_stop.extend(log.messages)

    env.tftp_server = tftp_server
    opened_ports = []
    ssh_calls = []
    ssh_finished = threading.Event()

    sequence = []

    def record_calls(name):
        step = getattr(flash_session, name)

        def wrapper(*args):
            sequence.append(name)
            assert session.cancel in args, f"{name} cannot be cancelled"
            if name == "keep_logging_until_reboot":
                # The virtual time limit of this step elapses faster than the SSH thread can react.
                assert ssh_finished.wait(10), "the SSH side did not finish"
            return step(*args)

        monkeypatch.setattr(flash_session, name, wrapper)

    for name in STEPS:
        record_calls(name)

    def serial_factory(port):
        opened_ports.append(port)
        return env.serial

    def ssh_flash(firmware_path, ap_ip, *, ready, abort, **kwargs):
        assert ready.wait(10), "the AP did not become ready"
        assert not abort.is_set()
        ssh_calls.append((firmware_path, ap_ip, kwargs))
        if not dryrun:  # sysupgrade --test does not write the image
            env.serial.inject(b"Upgrade completed\r\n")
        env.serial.inject(b"reboot: Restarting system\r\n")
        ssh_finished.set()

    session = env.session(
        serial_factory=serial_factory,
        ssh_flash=ssh_flash,
        dryrun=dryrun,
        ssh_connect_timeout=1.0,
        ssh_banner_timeout=2.0,
    )
    set_ssh_ready = session.ssh_ready.set

    def record_ssh_ready():
        sequence.append("ssh_ready")
        set_ssh_ready()

    monkeypatch.setattr(session.ssh_ready, "set", record_ssh_ready)
    session.run()

    # A skipped wait step does not change the writes, because the next step reads over its output.
    # The SSH side must not connect before the AP has its IP address.
    assert sequence == [*STEPS[:-1], "ssh_ready", STEPS[-1]]
    assert opened_ports == ["/dev/fakeserial"]
    assert ssh_calls == [
        (str(env.sysupgrade), "192.168.1.254", {"dryrun": dryrun, "connect_timeout": 1.0, "banner_timeout": 2.0})
    ]
    assert env.tftp_events == [("start", env.initramfs, "192.168.1.70"), ("stop",)]
    assert env.serial.writes == [
        b"x",
        b"admin\n",
        b"new2day\n",
        b"printenv\n",
        b'setenv boot_openwrt "' + SUPPORTED_MODELS[0].boot_openwrt_params + b'"\n',
        b'setenv bootcmd "run boot_openwrt"\n',
        *([] if dryrun else [b"saveenv\n"]),
        b"setenv ipaddr 192.168.1.254\n",
        b"setenv netmask 255.255.255.0\n",
        b"setenv serverip 192.168.1.70\n",
        b"setenv gatewayip 192.168.1.70\n",
        b"tftpboot 0x1000000 192.168.1.70:initramfs.bin\n",
        b"bootm\n",
        b"\n",
        b"ip address del 192.168.1.1 dev br-lan\n",
        b"ip address add 192.168.1.254/24 dev br-lan\n",
        b"ip -4 address show\n",
    ]
    assert ("Flashing successful." in log.text) is not dryrun
    assert (SUCCESS_MESSAGE in log.text) is not dryrun
    assert log.messages[-1].startswith(final_message)
    assert messages_before_tftp_stop == log.messages
    env.assert_stopped()
