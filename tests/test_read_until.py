"""Unit tests for `read_until` (line-oriented serial read primitive)."""

import logging
import threading
import time

import pytest

from extremeflash.exceptions import OperationCancelled, SerialTimeoutError
from extremeflash.serial_console import read_until

from .fakes import FakeSerial


class ScriptedReads(FakeSerial):
    """FakeSerial that runs `actions[n]` during the n-th `readline()` call.

    A read without data returns at once, like a read that ends at the port timeout.
    """

    def __init__(self, actions):
        super().__init__()
        self.actions = actions
        self.reads = 0

    def readline(self):
        self.reads += 1
        assert self.reads <= 10, "read_until does not stop"
        if self.reads in self.actions:
            self.actions[self.reads]()
        return super().readline()


def test_first_matching_predicate_wins():
    """Two predicates match the same line. The one that comes first in the mapping is
    returned, and the one before it is skipped because it does not match."""
    fake = FakeSerial(scripted_chunks=[b"unrelated\n", b"target line here\n"], timeout=0.05)
    cancel = threading.Event()
    key, line = read_until(
        fake,
        predicates={
            "never": lambda line: False,
            "target": lambda line: "target" in line,
            "line": lambda line: "target line" in line,
        },
        cancel=cancel,
        timeout=2.0,
        waiting_for="the target",
    )
    assert key == "target"
    assert line == "target line here\n"


def test_logs_every_line_without_its_newline(caplog):
    """The debug log is the only record of the console output."""
    caplog.set_level(logging.DEBUG)
    fake = FakeSerial(scripted_chunks=[b"unrelated\r\ntarget\r\nunread\r\n"])
    read_until(
        fake,
        predicates={"target": lambda line: "target" in line},
        cancel=threading.Event(),
        waiting_for="the target",
    )
    assert caplog.record_tuples == [
        ("extremeflash.serial_console", logging.DEBUG, "unrelated"),
        ("extremeflash.serial_console", logging.DEBUG, "target"),
    ]


def test_cancel_raises_operation_cancelled():
    """If `cancel` is already set, the function must not wait for output."""
    fake = ScriptedReads({})
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(OperationCancelled):
        read_until(
            fake,
            predicates={"never": lambda line: False},
            cancel=cancel,
            timeout=None,
            waiting_for="the target",
        )
    assert fake.reads == 0


def test_timeout_raises_serial_timeout_error(virtual_time):
    """Explicit timeout argument elapses → SerialTimeoutError."""
    fake = FakeSerial(scripted_chunks=[], timeout=0.05)
    cancel = threading.Event()
    with pytest.raises(SerialTimeoutError, match="^Timed out after 0.2 s while waiting for the target$"):
        read_until(
            fake,
            predicates={"never": lambda line: False},
            cancel=cancel,
            timeout=0.2,
            waiting_for="the target",
        )
    assert 0.2 <= time.monotonic() < 0.3, "the last read may exceed the limit by one port timeout"


def test_timeout_message_contains_a_rounded_limit(virtual_time):
    """The limit is a measured value if it is the rest of a limit that several reads share."""
    with pytest.raises(SerialTimeoutError, match="^Timed out after 3 s while waiting for the target$"):
        read_until(FakeSerial(timeout=0.05), {}, threading.Event(), timeout=2.99871, waiting_for="the target")


def test_non_ascii_bytes_do_not_stop_the_read():
    """Non-ASCII bytes (occasionally arrive after the 16550 driver banner) must
    not raise a decoding error."""
    fake = FakeSerial(scripted_chunks=[b"\xea\x90\xff bad bytes\n", b"target\n"], timeout=0.05)
    cancel = threading.Event()
    # First line contains "bad bytes" but isn't `target`; second matches.
    key, line = read_until(
        fake,
        predicates={"target": lambda line: "target" in line},
        cancel=cancel,
        timeout=2.0,
        waiting_for="the target",
    )
    assert key == "target"


def test_retries_past_port_timeouts():
    """An empty read only means that the port timeout has elapsed. `read_until` must
    continue until a predicate matches, its own `timeout` elapses or `cancel` is set."""
    fake = ScriptedReads({3: lambda: fake.inject(b"target line\n")})
    key, _line = read_until(
        fake,
        predicates={"target": lambda line: "target" in line},
        cancel=threading.Event(),
        timeout=None,
        waiting_for="the target",
    )
    assert key == "target"
    assert fake.reads == 3


def test_cancel_during_a_read_prevents_the_next_read():
    """`cancel` is checked before every read, also if no predicate has matched yet."""
    cancel = threading.Event()
    fake = ScriptedReads({2: cancel.set})
    with pytest.raises(OperationCancelled):
        read_until(
            fake,
            predicates={"never": lambda line: False},
            cancel=cancel,
            timeout=None,
            waiting_for="the target",
        )
    assert fake.reads == 2
