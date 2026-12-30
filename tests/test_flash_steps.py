"""Tests that pin the serial conversation of the steps in `flash_steps.py`.

The writes and sleeps of a step are recorded in one ordered list. A change in content,
order or duration fails a test.
"""

import threading
import time

import pytest

from extremeflash.exceptions import OperationCancelled
from extremeflash.flash_steps import (
    bootup_interrupt,
    bootup_login,
)

from .fakes import CancelAfterChecks, ChunkedSerial, FakeSerial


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
    """Ordered log of writes and sleeps. Sleeps are recorded instead of executed."""
    log = []
    monkeypatch.setattr(time, "sleep", lambda seconds: log.append(("sleep", seconds)))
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
