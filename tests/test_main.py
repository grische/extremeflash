"""Tests for the command line interface. No test opens a real serial port."""

import argparse
import ipaddress
import logging
import pathlib
import subprocess
import sys
from unittest.mock import MagicMock

import pytest
import serial

from extremeflash import __main__ as cli
from extremeflash.exceptions import ConfigError, SerialPortError, SshFlashError

ARGUMENTS = [
    *("--port", "/dev/fakeserial"),
    *("--initramfs", "initramfs.bin"),
    *("--image", "sysupgrade.bin"),
    *("--local-ip", "192.168.1.70/24"),
]
SHORT_ARGUMENTS = [
    *("-p", "/dev/fakeserial"),
    *("-i", "initramfs.bin"),
    *("-j", "sysupgrade.bin"),
    *("--local-ip", "192.168.1.70/24"),
]


@pytest.fixture(autouse=True)
def serial_class(monkeypatch):
    """Replace serial.Serial, so that every port name is accepted and no port is opened."""
    serial_class = MagicMock()
    monkeypatch.setattr(serial, "Serial", serial_class)
    return serial_class


@pytest.fixture(autouse=True)
def restore_log_levels():
    """main() sets the levels of these loggers for the whole process."""
    loggers = [logging.getLogger(name) for name in (None, "tftpy", "paramiko.transport")]
    levels = [logger.level for logger in loggers]
    yield
    for logger, level in zip(loggers, levels):
        logger.setLevel(level)


@pytest.fixture
def session_class(monkeypatch):
    session_class = MagicMock()
    monkeypatch.setattr(cli, "FlashSession", session_class)
    return session_class


def error_messages(caplog):
    return [record.getMessage() for record in caplog.records if record.levelno >= logging.ERROR]


def test_find_serial_port_raises_config_error_if_no_port_exists(monkeypatch):
    probed_ports = []

    def no_such_port(port):
        probed_ports.append(port)
        raise serial.SerialException(f"[Errno 2] No such file or directory: '{port}'")

    monkeypatch.setattr(cli, "_probe_serial_port", no_such_port)
    with pytest.raises(ConfigError, match="No valid accessible port"):
        cli.find_serial_port()
    # COM1 is last, because most Windows machines have a COM1 that is not the USB adapter.
    assert probed_ports == ["/dev/ttyUSB1", "/dev/ttyUSB0", "COM4", "COM3", "COM2", "COM1"]


@pytest.mark.parametrize(
    "reason",
    [
        "[Errno 2] could not open port: [Errno 2] No such file or directory",
        "could not open port: FileNotFoundError(2, 'The system cannot find the file specified.', None, 2)",
    ],
    ids=["Linux", "Windows"],
)
def test_find_serial_port_returns_the_first_port_that_exists(serial_class, reason):
    serial_class.side_effect = [serial.SerialException(reason), MagicMock()]
    assert cli.find_serial_port() == "/dev/ttyUSB0"
    assert [call.kwargs["port"] for call in serial_class.call_args_list] == ["/dev/ttyUSB1", "/dev/ttyUSB0"]


def test_check_serial_port_opens_and_closes_the_port(serial_class):
    assert cli.check_serial_port("/dev/ttyUSB7") == "/dev/ttyUSB7"
    serial_class.assert_called_once_with(port="/dev/ttyUSB7", baudrate=115200, timeout=5)
    serial_class.return_value.__exit__.assert_called_once()


def test_check_serial_port_rejects_a_port_that_cannot_be_opened(serial_class):
    cause = serial.SerialException(13, "Permission denied")
    serial_class.side_effect = cause
    with pytest.raises(argparse.ArgumentTypeError, match="serial port /dev/ttyUSB7: .*Permission denied") as excinfo:
        cli.check_serial_port("/dev/ttyUSB7")
    assert excinfo.value.__cause__ is cause


def deny_access(port):
    raise serial.SerialException(13, f"could not open port {port}: [Errno 13] Permission denied: '{port}'")


def test_find_serial_port_names_a_port_that_cannot_be_opened(monkeypatch):
    monkeypatch.setattr(cli, "_probe_serial_port", deny_access)
    with pytest.raises(SerialPortError, match="serial port /dev/ttyUSB1: .*Permission denied"):
        cli.find_serial_port()


def test_unusable_port_argument_is_a_usage_error(session_class, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_probe_serial_port", deny_access)
    with pytest.raises(SystemExit) as excinfo:
        cli.main(ARGUMENTS)
    assert excinfo.value.code == 2
    stderr = capsys.readouterr().err
    assert "argument -p/--port: cannot open the serial port /dev/fakeserial" in stderr
    assert "Permission denied" in stderr
    session_class.assert_not_called()


@pytest.mark.parametrize("option", [["-m", "AP3825"], ["--model", "AP3710"], ["--model=AP3935"], []])
def test_model_option_is_deprecated_and_has_no_effect(session_class, caplog, option):
    """Releases up to 0.6.0 had this option, so existing scripts still pass it."""
    assert cli.main([*ARGUMENTS, *option]) == 0
    session_class.assert_called_once_with(
        "/dev/fakeserial",
        "initramfs.bin",
        "sysupgrade.bin",
        ipaddress.ip_interface("192.168.1.70/24"),
        None,
        dryrun=False,
    )
    warnings = [record.getMessage() for record in caplog.records if record.levelno == logging.WARNING]
    assert len(warnings) == (1 if option else 0)
    assert all("-m/--model is deprecated" in warning for warning in warnings)


@pytest.mark.parametrize(
    "arguments", [[*ARGUMENTS, "--dryrun"], [*SHORT_ARGUMENTS, "-d"]], ids=["long options", "short options"]
)
def test_success_returns_0(session_class, arguments):
    assert cli.main([*arguments, "--ap-ip", "192.168.1.50/24"]) == 0
    session_class.assert_called_once_with(
        "/dev/fakeserial",
        "initramfs.bin",
        "sysupgrade.bin",
        ipaddress.ip_interface("192.168.1.70/24"),
        ipaddress.ip_interface("192.168.1.50/24"),
        dryrun=True,
    )
    session_class.return_value.run.assert_called_once_with()


@pytest.mark.parametrize("option", ["--initramfs", "--image", "--local-ip"])
def test_missing_required_option_is_a_usage_error(session_class, capsys, option):
    index = ARGUMENTS.index(option)
    with pytest.raises(SystemExit) as excinfo:
        cli.main([*ARGUMENTS[:index], *ARGUMENTS[index + 2 :]])
    assert excinfo.value.code == 2
    # The last line is the error. The usage text before it always contains every option.
    assert option in capsys.readouterr().err.splitlines()[-1]
    session_class.assert_not_called()


def test_port_is_detected_if_not_given(session_class, monkeypatch):
    monkeypatch.setattr(cli, "find_serial_port", lambda: "/dev/detected")
    assert cli.main(ARGUMENTS[2:]) == 0
    assert session_class.call_args.args[0] == "/dev/detected"


def test_flash_error_returns_1_and_logs_the_message(session_class, caplog):
    session_class.return_value.run.side_effect = SshFlashError("SSH login failed")
    assert cli.main(ARGUMENTS) == 1
    assert error_messages(caplog) == ["SSH login failed"]
    assert "Traceback" not in caplog.text


def test_verbose_shows_where_a_flash_error_was_raised(session_class, caplog):
    caplog.set_level(logging.DEBUG)
    session_class.return_value.run.side_effect = SshFlashError("SSH login failed")
    assert cli.main([*ARGUMENTS, "--verbose"]) == 1
    assert error_messages(caplog) == ["SSH login failed"]
    assert "Traceback" in caplog.text


@pytest.mark.parametrize(
    "options,root_level,paramiko_level",
    [
        ([], logging.INFO, logging.CRITICAL),
        (["--verbose"], logging.DEBUG, logging.DEBUG),
        (["--debug"], logging.DEBUG, logging.DEBUG),
        (["-v"], logging.DEBUG, logging.DEBUG),
    ],
)
def test_log_levels(session_class, monkeypatch, options, root_level, paramiko_level):
    """tftpy logs every packet. paramiko logs tracebacks for failures that the CLI reports itself."""
    root = logging.getLogger()
    with monkeypatch.context() as patch:
        # logging.basicConfig() does nothing if the root logger has a handler, and pytest
        # adds its own ones for the duration of the test.
        patch.setattr(root, "handlers", [])
        assert cli.main([*ARGUMENTS, *options]) == 0
        assert len(root.handlers) == 1, "without a handler, only warnings and errors are printed"
    assert root.level == root_level
    assert logging.getLogger("tftpy").level == logging.WARNING
    assert logging.getLogger("paramiko.transport").level == paramiko_level


def test_missing_image_returns_1_and_logs_the_path(tmp_path, monkeypatch, caplog):
    monkeypatch.chdir(tmp_path)
    assert cli.main(ARGUMENTS) == 1
    assert error_messages(caplog) == ["The initramfs image initramfs.bin does not exist or is not a file."]
    assert "Traceback" not in caplog.text


def test_keyboard_interrupt_returns_130(session_class, caplog):
    session_class.return_value.run.side_effect = KeyboardInterrupt
    assert cli.main(ARGUMENTS) == 130
    assert "Aborted by the user" in caplog.text


def test_unexpected_exception_propagates(session_class):
    session_class.return_value.run.side_effect = AttributeError("bug")
    with pytest.raises(AttributeError):
        cli.main(ARGUMENTS)


@pytest.mark.parametrize("exit_code", [0, 1, 130])
def test_entry_point_exits_with_the_result_of_main(monkeypatch, exit_code):
    monkeypatch.setattr(cli, "main", lambda: exit_code)
    with pytest.raises(SystemExit) as excinfo:
        cli.run()
    assert excinfo.value.code == exit_code


def test_package_can_be_run_as_a_module():
    """The other tests import __main__, which does not run the code under its `if` statement."""
    result = subprocess.run(
        [sys.executable, "-m", "extremeflash", "--help"],
        cwd=pathlib.Path(__file__).parent.parent,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "This tool helps flashing" in result.stdout
    assert "--initramfs" in result.stdout
