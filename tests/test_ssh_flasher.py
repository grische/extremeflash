"""Unit tests for `run_ssh_flash`. The network, paramiko and scp are replaced by fakes."""

import logging
import socket
import threading
from unittest.mock import MagicMock, call

import paramiko
import pytest
import scp

from extremeflash import ssh_flasher
from extremeflash.exceptions import OperationCancelled, SshFlashError
from extremeflash.ssh_flasher import run_ssh_flash

AP_IP = "192.168.1.254"


@pytest.fixture
def fakes(monkeypatch):
    """Replace the connection, the SSH transport and the SCP client."""
    fakes = MagicMock()
    fakes.transport = fakes.Transport.return_value.__enter__.return_value
    fakes.scp_client = fakes.SCPClient.return_value.__enter__.return_value
    fakes.channel = fakes.transport.open_session.return_value.__enter__.return_value
    fakes.channel.makefile.return_value.read.return_value = b""
    fakes.channel.makefile_stderr.return_value.read.return_value = b"Commencing upgrade"
    # A truthy __exit__ result would suppress exceptions raised inside the block.
    for context in (
        fakes.create_connection.return_value,
        fakes.Transport.return_value,
        fakes.SCPClient.return_value,
        fakes.transport.open_session.return_value,
    ):
        context.__exit__.return_value = False
    monkeypatch.setattr(ssh_flasher.socket, "create_connection", fakes.create_connection)
    monkeypatch.setattr(ssh_flasher.paramiko, "Transport", fakes.Transport)
    monkeypatch.setattr(ssh_flasher.scp, "SCPClient", fakes.SCPClient)
    return fakes


def _run(*, ready=None, abort=None, dryrun=False):
    if ready is None:
        ready = threading.Event()
        ready.set()
    run_ssh_flash(
        "/tmp/sysupgrade.bin",
        AP_IP,
        ready=ready,
        abort=abort or threading.Event(),
        dryrun=dryrun,
        connect_timeout=30.0,
        banner_timeout=15.0,
    )


class ReadyWhenWaitedFor(threading.Event):
    """Runs `while_waiting` and becomes set as soon as somebody waits for it."""

    def __init__(self, while_waiting):
        super().__init__()
        self.while_waiting = while_waiting

    def wait(self, timeout=None):
        assert timeout is None, "the AP can take any time to boot"
        self.while_waiting()
        self.set()
        return super().wait()


def test_does_not_connect_before_ready_is_set(fakes):
    ready = ReadyWhenWaitedFor(fakes.create_connection.assert_not_called)
    _run(ready=ready)
    assert ready.is_set(), "run_ssh_flash must wait for ready"
    fakes.create_connection.assert_called_once()


def test_abort_while_waiting_for_ready_does_not_connect(fakes):
    abort = threading.Event()
    with pytest.raises(OperationCancelled):
        _run(ready=ReadyWhenWaitedFor(abort.set), abort=abort)
    fakes.create_connection.assert_not_called()


def test_abort_before_ready_does_not_connect(fakes):
    abort = threading.Event()
    abort.set()
    with pytest.raises(OperationCancelled):
        _run(abort=abort)
    fakes.create_connection.assert_not_called()


def test_login_sets_the_banner_timeout_before_it_connects(fakes):
    """connect() reads the banner, and it creates the session that auth_none() authenticates."""

    def connect():
        assert fakes.transport.banner_timeout == 15.0

    fakes.transport.connect.side_effect = connect
    _run()
    assert fakes.transport.mock_calls[:2] == [call.connect(), call.auth_none("root")]


def test_abort_during_login_does_not_upload(fakes):
    abort = threading.Event()
    fakes.transport.auth_none.side_effect = lambda _user: abort.set()
    with pytest.raises(OperationCancelled):
        _run(abort=abort)
    fakes.scp_client.put.assert_not_called()


def test_abort_during_upload_does_not_run_sysupgrade(fakes):
    abort = threading.Event()
    fakes.scp_client.put.side_effect = lambda *_args: abort.set()
    with pytest.raises(OperationCancelled):
        _run(abort=abort)
    fakes.transport.open_session.assert_not_called()


@pytest.mark.parametrize(
    "dryrun,expected_command",
    [
        (False, "sysupgrade -n /tmp/firmware.bin"),
        (True, "sysupgrade --test -n /tmp/firmware.bin && reboot"),
    ],
)
def test_uploads_image_and_runs_sysupgrade(fakes, dryrun, expected_command):
    _run(dryrun=dryrun)
    fakes.create_connection.assert_called_once_with((AP_IP, 22), timeout=30.0)
    fakes.scp_client.put.assert_called_once_with("/tmp/sysupgrade.bin", "/tmp/firmware.bin")
    fakes.channel.exec_command.assert_called_once_with(expected_command)


def test_reads_the_output_of_sysupgrade_before_the_channel_is_closed(fakes):
    """The reads wait for the end of the command. Closing the channel earlier could stop it."""
    _run()
    opened = call.__enter__()
    assert fakes.transport.open_session.return_value.mock_calls == [
        opened,
        opened.makefile("r"),
        opened.makefile_stderr("r"),
        opened.exec_command("sysupgrade -n /tmp/firmware.bin"),
        opened.makefile().read(),
        opened.makefile_stderr().read(),
        call.__exit__(None, None, None),
    ]


@pytest.mark.parametrize("stderr,is_logged", [(b"Commencing upgrade. Closing all shell sessions.", True), (b"", False)])
def test_reports_that_the_upgrade_has_started(fakes, caplog, stderr, is_logged):
    caplog.set_level(logging.INFO)
    fakes.channel.makefile_stderr.return_value.read.return_value = stderr
    _run()
    assert ("Flashing in progress..." in caplog.messages) is is_logged


@pytest.mark.parametrize(
    "stdout,stderr",
    [(b"verifying \xff", b"Commencing upgrade"), (b"", b"\xff Commencing upgrade")],
    ids=["stdout", "stderr"],
)
def test_output_of_sysupgrade_that_is_not_utf_8_is_escaped(fakes, caplog, stdout, stderr):
    """sysupgrade has already run at this point, so its output must not cause a failure."""
    caplog.set_level(logging.DEBUG)
    fakes.channel.makefile.return_value.read.return_value = stdout
    fakes.channel.makefile_stderr.return_value.read.return_value = stderr
    _run()
    assert "\\xff" in caplog.text
    assert "Flashing in progress..." in caplog.messages


def test_connect_failure_becomes_ssh_flash_error(fakes):
    refused = ConnectionRefusedError(111, "Connection refused")
    fakes.create_connection.side_effect = refused
    with pytest.raises(SshFlashError, match=f"SSH connection failed on {AP_IP}.*refused") as excinfo:
        _run()
    assert excinfo.value.__cause__ is refused


def test_transport_setup_failure_closes_socket(fakes, monkeypatch):
    sock, peer = socket.socketpair()
    monkeypatch.setattr(ssh_flasher.socket, "create_connection", lambda *_args, **_kwargs: sock)
    fakes.Transport.side_effect = paramiko.SSHException("no transport")
    with peer, pytest.raises(SshFlashError, match="no transport"):
        _run()
    assert sock.fileno() == -1, "the socket must be closed"


@pytest.mark.parametrize(
    "error,reason",
    [
        (paramiko.SSHException("Error reading SSH protocol banner"), "protocol banner"),
        (EOFError(), "EOFError"),
    ],
)
def test_login_failure_becomes_ssh_flash_error(fakes, error, reason):
    fakes.transport.connect.side_effect = error
    with pytest.raises(SshFlashError, match=f"SSH login failed on {AP_IP}: .*{reason}"):
        _run()


def test_upload_failure_becomes_ssh_flash_error(fakes):
    fakes.scp_client.put.side_effect = scp.SCPException("No space left on device")
    with pytest.raises(SshFlashError, match=f"Firmware upload failed on {AP_IP}: No space left"):
        _run()
    fakes.transport.open_session.assert_not_called()


def test_exec_failure_becomes_ssh_flash_error(fakes):
    fakes.channel.exec_command.side_effect = paramiko.SSHException("Channel closed.")
    with pytest.raises(SshFlashError, match=f"Running sysupgrade failed on {AP_IP}: Channel closed"):
        _run()


def test_unexpected_error_is_not_converted(fakes):
    fakes.scp_client.put.side_effect = AttributeError("bug")
    with pytest.raises(AttributeError):
        _run()
