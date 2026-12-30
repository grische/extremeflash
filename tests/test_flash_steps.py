"""Tests that pin the serial conversation of the steps in `flash_steps.py`.

The writes and sleeps of a step are recorded in one ordered list. A change in content,
order or duration fails a test.
"""

import ipaddress
import itertools
import logging
import threading
import time

import pytest

from extremeflash.exceptions import OperationCancelled, SerialTimeoutError, UBootError
from extremeflash.flash_steps import (
    boot_via_tftp,
    boot_wait_for_brlan,
    bootup_interrupt,
    bootup_login,
    wait_for_ramboot,
)
from extremeflash.models import SUPPORTED_MODELS

from .fakes import CancelAfterChecks, ChunkedSerial, FakeSerial

RETRY_LINE = b"Retry count exceeded; starting again\r\n"


class RecordingSerial(FakeSerial):
    """FakeSerial that logs writes to `events`.

    With the default port timeout None, `readline()` on an empty buffer returns at once.
    """

    def __init__(self, events, scripted_chunks=None, responses=None, timeout=None):
        super().__init__(scripted_chunks=scripted_chunks, responses=responses, timeout=timeout)
        self._events = events

    def write(self, b: bytes) -> int:
        self._events.append(("write", b))
        return super().write(b)


@pytest.fixture
def events(monkeypatch):
    """Ordered log of writes and sleeps. Sleeps are recorded instead of executed.

    Every reading of the clock is 10 ms after the previous one. A step that waits for
    output that never arrives therefore reaches its time limit after a few milliseconds.
    """
    log = []
    monkeypatch.setattr(time, "sleep", lambda seconds: log.append(("sleep", seconds)))
    clock = itertools.count()
    monkeypatch.setattr(time, "monotonic", lambda: next(clock) / 100)
    return log


def test_bootup_interrupt_sends_interrupt_key(events):
    ser = RecordingSerial(events, [b"U-Boot 2009\r\nHit 'd' for diagnostics"])
    bootup_interrupt(ser, CancelAfterChecks())
    assert events == [("sleep", 0.01), ("sleep", 0.5), ("write", b"x")]


def test_bootup_interrupt_keeps_data_with_non_ascii_bytes(events):
    """Line noise at power-on must not discard a prompt received in the same read."""
    ser = RecordingSerial(events, [b"\xea\x90 Hit 'd' for diagnostics"])
    bootup_interrupt(ser, CancelAfterChecks())
    assert ser.writes == [b"x"]


class ObservedSerial(ChunkedSerial):
    """ChunkedSerial that must not be written to while a scripted chunk is still unread."""

    def write(self, b):
        assert self.in_waiting == 0, "the interrupt key was sent before the prompt was read"
        return super().write(b)


def test_bootup_interrupt_waits_for_the_prompt(events):
    """The key is only meant for the prompt. U-Boot is not known to accept it earlier."""
    ser = ObservedSerial([b"U-Boot 2009\r\n", b"CPU: P1020\r\n", b"Hit 'd' for diagnostics"])
    bootup_interrupt(ser, CancelAfterChecks())
    assert ser.writes == [b"x"]


def test_bootup_interrupt_finds_a_prompt_that_is_split_across_reads(events):
    """The first part contains all but the last character, and it must not be enough."""
    ser = ObservedSerial([b"U-Boot 2009\r\nHit 'd' for diagnostic", b"s"])
    bootup_interrupt(ser, CancelAfterChecks())
    assert ser.writes == [b"x"]


def test_bootup_interrupt_raises_on_cancel(events):
    """A normal return means that U-Boot was interrupted, so cancel must not return."""
    cancel = threading.Event()
    ser = CancellingSerial(events, cancel, cancel_at=None, responses={})
    with pytest.raises(OperationCancelled):
        bootup_interrupt(ser, cancel)
    assert ser.writes == []


def test_bootup_login_sends_credentials(events):
    """Only the echo of the password shows that the login attempt has arrived."""
    ser = RecordingSerial(events, [b"[30s timeout]\r\n", b"password: \r\n", b"password: new2day\r\n"])
    bootup_login(ser, CancelAfterChecks())
    assert ser.in_waiting == 0, "the step must not end at a password prompt without the echo"
    assert events == [
        ("sleep", 0.1),
        ("write", b"admin\n"),
        ("sleep", 0.1),
        ("write", b"new2day\n"),
        ("sleep", 0.1),
    ]


def _boot_via_tftp(ser, model, cancel=None):
    boot_via_tftp(
        ser,
        ipaddress.ip_interface("192.168.1.70/24"),
        "initramfs.bin",
        ipaddress.ip_interface("192.168.1.254/24"),
        model,
        cancel or threading.Event(),
    )


def _tftpboot_command(model):
    return b"tftpboot " + model.tftp_load_address + b" 192.168.1.70:initramfs.bin\n"


def _writes_until_tftpboot(model):
    return [
        ("write", b"setenv ipaddr 192.168.1.254\n"),
        ("write", b"setenv netmask 255.255.255.0\n"),
        ("write", b"setenv serverip 192.168.1.70\n"),
        ("write", b"setenv gatewayip 192.168.1.70\n"),
        ("write", _tftpboot_command(model)),
    ]


@pytest.mark.parametrize("model", SUPPORTED_MODELS, ids=lambda model: model.name)
def test_boot_via_tftp_pauses_after_the_transfer_and_between_bootm_commands(events, model):
    """tests/test_models.py pins the commands and pauses in `bootm_sequence`."""
    transfer = b"tftpboot\r\nLoading: ####\r\nBytes transferred = 6291456 (600000 hex)\r\n"
    _boot_via_tftp(RecordingSerial(events, responses={_tftpboot_command(model): transfer}), model)

    expected = [*_writes_until_tftpboot(model), ("sleep", 1)]
    for command, pause in model.bootm_sequence:
        expected.append(("write", command))
        if pause:
            expected.append(("sleep", pause))
    assert events == expected


@pytest.mark.parametrize("model", SUPPORTED_MODELS, ids=lambda model: model.name)
def test_boot_via_tftp_does_not_boot_before_the_transfer_has_finished(events, model):
    """bootm would run an image that is only partly in RAM."""
    transfer = b"tftpboot\r\nLoading: T T T\r\nRetry count exceeded; starting again\r\n"
    ser = RecordingSerial(events, responses={_tftpboot_command(model): transfer})
    with pytest.raises(SerialTimeoutError, match="TFTP transfer"):
        _boot_via_tftp(ser, model)
    assert ser.in_waiting == 0, "the output of the unfinished transfer must have been read"
    assert events == _writes_until_tftpboot(model)


def test_wait_for_ramboot_interrupts_uboot_after_last_retry(events):
    ser = RecordingSerial(events, [RETRY_LINE] * 3, responses={b"\x03": b"Abort\r\n"})
    with pytest.raises(UBootError, match="Maximum TFTP retries"):
        wait_for_ramboot(ser, threading.Event())
    assert events == [("write", b"\x03")]
    # write_to_serial reads one line after the interrupt. If the step gave up after the
    # second message, that line would be the third message and "Abort" would remain.
    assert ser.in_waiting == 0, "the step must only give up after the third message"


def test_wait_for_ramboot_tolerates_two_retries(events, caplog):
    ser = RecordingSerial(events, [RETRY_LINE, RETRY_LINE, b"## Booting kernel from FIT Image at 01000000 ...\r\n"])
    wait_for_ramboot(ser, threading.Event())
    assert ser.in_waiting == 0
    assert events == []
    warnings = [record.getMessage() for record in caplog.records if record.levelno == logging.WARNING]
    assert len(warnings) == 2
    assert all("Retry count exceeded" in warning for warning in warnings)


def test_wait_for_ramboot_reports_an_unusable_image(events, caplog):
    ser = RecordingSerial(events, [b"Wrong Image Format for bootm command\r\n", b"ERROR: can't get kernel image!\r\n"])
    with pytest.raises(UBootError, match="Unable to boot initramfs file"):
        wait_for_ramboot(ser, threading.Event())
    message = "TFTP boot found wrong image format"
    assert caplog.record_tuples == [("extremeflash.flash_steps", logging.ERROR, message)]
    assert ser.in_waiting == 0
    assert events == []


class CancellingSerial(RecordingSerial):
    """Sets `cancel` at a given moment of the conversation. Any later use of the port is an error.

    `cancel_at` is the command that is written, or the line that is read, at this moment.
    With None, `cancel` is set from the start.
    """

    def __init__(self, events, cancel, cancel_at, responses):
        super().__init__(events, responses=responses)
        self._cancel = cancel
        self._cancel_at = cancel_at
        if cancel_at is None:
            cancel.set()

    def _check_cancel(self):
        assert not self._cancel.is_set(), "the step used the serial port after the cancel"

    def write(self, b):
        self._check_cancel()
        length = super().write(b)
        if b == self._cancel_at:
            self._cancel.set()
        return length

    def read(self, n):
        self._check_cancel()
        return super().read(n)

    def readline(self):
        self._check_cancel()
        line = super().readline()
        if line == self._cancel_at:
            self._cancel.set()
        return line

    @property
    def in_waiting(self):
        self._check_cancel()
        return super().in_waiting


@pytest.mark.parametrize(
    "ready_line",
    [
        b"IPv6: ADDRCONF(NETDEV_CHANGE): br-lan: link becomes ready\r\n",
        b"br-lan: port 1(eth0) entered forwarding state\r\n",
    ],
    ids=["OpenWrt 22.03", "OpenWrt 24.10"],
)
def test_boot_wait_for_brlan_pauses_after_the_bridge_is_ready(events, ready_line):
    """The default IP is sometimes not reachable yet when the message appears."""
    earlier_lines = [
        b"IPv6: ADDRCONF(NETDEV_CHANGE): eth0: link becomes ready\r\n",
        b"br-guest: port 1(eth1) entered forwarding state\r\n",
        b"br-lan: port 1(eth0) entered blocking state\r\n",
    ]
    ser = RecordingSerial(events, [*earlier_lines, ready_line])
    boot_wait_for_brlan(ser, threading.Event())
    assert ser.in_waiting == 0, "the step must not end at an earlier line"
    assert events == [("sleep", 2)]
