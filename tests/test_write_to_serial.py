"""Unit tests for `write_to_serial`."""

import logging
import time

from extremeflash.serial_console import write_to_serial

from .fakes import FakeSerial


def test_writes_text_and_returns_response_line(caplog):
    caplog.set_level(logging.DEBUG)
    fake = FakeSerial(scripted_chunks=[b"setenv foo bar\r\n", b"next line\r\n"])
    assert write_to_serial(fake, b"setenv foo bar\n") == "setenv foo bar\r\n"
    assert fake.writes == [b"setenv foo bar\n"]
    assert caplog.messages == ["setenv foo bar"]


def test_reads_the_response_after_the_sleep(monkeypatch):
    fake = FakeSerial()
    monkeypatch.setattr(time, "sleep", lambda seconds: fake.inject(f"answer after {seconds} s\r\n".encode()))
    assert write_to_serial(fake, b"bootm\n", sleep=0.1) == "answer after 0.1 s\r\n"


def test_non_ascii_response_does_not_raise():
    """The kernel can print non-ASCII bytes while `boot_set_ips` types commands."""
    fake = FakeSerial(scripted_chunks=[b"\xea\x90 garbage\r\n"])
    assert "garbage" in write_to_serial(fake, b"\n")
