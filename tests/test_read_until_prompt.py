"""Unit tests for `read_until_prompt` (byte-level no-newline match)."""

import logging
import threading

import pytest

from extremeflash.exceptions import OperationCancelled, SerialTimeoutError
from extremeflash.serial_console import read_until_prompt

from .fakes import ChunkedSerial, FakeSerial


def test_single_read_prompt_in_buffer():
    """Happy path: prompt arrives in one chunk (no preceding noise)."""
    fake = FakeSerial(scripted_chunks=[b"Boot (PRI)->"], timeout=0.05)
    cancel = threading.Event()
    matched, buffer = read_until_prompt(
        fake,
        prompts=["Boot (PRI)->", "Boot (BAK)->"],
        cancel=cancel,
        timeout=2.0,
        waiting_for="the target",
    )
    assert matched == "Boot (PRI)->"
    assert "Boot (PRI)->" in buffer


def test_split_across_reads_accumulates(caplog):
    """The prompt must be found even if a read ends in the middle of it."""
    caplog.set_level(logging.DEBUG)
    fake = ChunkedSerial([b"some noise from the device\r\n", b"more noise\r\nBoot (P", b"RI)->"], timeout=0.05)
    matched, buffer = read_until_prompt(
        fake,
        prompts=["Boot (PRI)->", "Boot (BAK)->"],
        cancel=threading.Event(),
        timeout=2.0,
        waiting_for="the target",
    )
    assert matched == "Boot (PRI)->"
    assert buffer == "some noise from the device\r\nmore noise\r\nBoot (PRI)->"
    assert caplog.messages == ["some noise from the device", "more noise\r\nBoot (P", "RI)->"]


def test_backup_prompt_matches():
    """Either prompt in the `prompts` Sequence may match."""
    fake = FakeSerial(scripted_chunks=[b"some preamble\r\nBoot (BAK)->"], timeout=0.05)
    cancel = threading.Event()
    matched, _buffer = read_until_prompt(
        fake,
        prompts=["Boot (PRI)->", "Boot (BAK)->"],
        cancel=cancel,
        timeout=2.0,
        waiting_for="the target",
    )
    assert matched == "Boot (BAK)->"


def test_cancel_raises_operation_cancelled(virtual_time):
    fake = FakeSerial(timeout=0.05)
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(OperationCancelled):
        read_until_prompt(fake, prompts=["never"], cancel=cancel, timeout=None, waiting_for="the target")


def test_timeout_raises_serial_timeout_error(virtual_time):
    fake = FakeSerial(timeout=0.05)
    cancel = threading.Event()
    with pytest.raises(SerialTimeoutError, match="^Timed out after 0.2 s while waiting for the target$"):
        read_until_prompt(fake, prompts=["never"], cancel=cancel, timeout=0.2, waiting_for="the target")


def test_non_ascii_bytes_fall_back():
    """Non-ASCII bytes in the buffer don't crash the read; ASCII prompt still matches."""
    fake = FakeSerial(scripted_chunks=[b"\xea\x90 garbage \r\nBoot (PRI)->"], timeout=0.05)
    cancel = threading.Event()
    matched, _buffer = read_until_prompt(
        fake,
        prompts=["Boot (PRI)->"],
        cancel=cancel,
        timeout=2.0,
        waiting_for="the target",
    )
    assert matched == "Boot (PRI)->"
