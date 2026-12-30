"""Serial console transport primitives.

  - `read_until` reads line by line and returns the first line that matches one of
    several named predicates.
  - `read_until_prompt` reads raw bytes until a prompt appears. The U-Boot prompt has
    no trailing newline, so `readline()` would only return it after the port timeout.
  - `write_to_serial` sends a command and returns the next line in the receive buffer.

Cancellation: `read_until` and `read_until_prompt` check `cancel` before every blocking
read. If it is set during a read, they raise the exception after this read has returned.

Blocking reads: `readline()` returns at a newline or after the device has sent nothing for
one port timeout. Output that keeps arriving without a newline, for example a row of "#"
during `tftpboot`, extends the read until one of the two happens. This delays the reaction
to `cancel` and to the `timeout` argument of `read_until`. `read_until_prompt` only reads
bytes that have already arrived, so it is not affected.

Port timeouts: an empty read only means that no data arrived within the port timeout.
The read functions continue until a match, until `cancel` is set, or until their own
`timeout` argument elapses.
"""

import logging
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Optional, Protocol

from .exceptions import OperationCancelled, SerialTimeoutError

logger = logging.getLogger(__name__)

BAUDRATE = 115200


class SerialPort(Protocol):
    """The part of `serial.Serial` that this package uses."""

    @property
    def in_waiting(self) -> int:
        """Number of received bytes that can be read without blocking."""

    def read(self, size: int, /) -> bytes:
        """Read up to `size` bytes. Returns fewer bytes if the port timeout elapses."""

    def readline(self) -> bytes:
        """Read up to and including the next newline, or until no byte arrives for one port timeout."""

    def write(self, data: bytes, /) -> Optional[int]:
        """Send `data`."""


def decode_serial(data: bytes) -> str:
    """Decode console output as ASCII and escape every other byte as `\\xNN`.

    Only the non-ASCII bytes are escaped. The text around them, including the line
    endings, stays intact, so that callers can still search it.

    The Linux kernel sometimes prints bytes such as 0xea or 0x90 after
    "Serial: 8250/16550 driver, 16 ports, IRQ sharing enabled".
    """
    return data.decode("ascii", errors="backslashreplace")


def log_serial(text: str) -> None:
    """Write console output to the debug log without its trailing newline."""
    logger.debug(text.rstrip())


def _timeout_error(timeout: Optional[float], waiting_for: str) -> SerialTimeoutError:
    assert timeout is not None  # Without a limit, there is no timeout to report.
    # `timeout` can be the rest of a limit that several reads share, for example 2.99871.
    return SerialTimeoutError(f"Timed out after {round(timeout, 1):g} s while waiting for {waiting_for}")


def read_until(
    ser: SerialPort,
    predicates: Mapping[str, Callable[[str], bool]],
    cancel: threading.Event,
    timeout: Optional[float] = None,
    *,
    waiting_for: str,
) -> tuple[str, str]:
    """Read decoded lines from `ser` until one predicate matches, cancel fires,
    or `timeout` (in seconds) elapses.

    Returns (predicate_key, full_line). Never returns a sentinel — every
    successful return carries a matched key + the line that matched. If several predicates
    match the same line, the first one in `predicates` wins.

    `waiting_for` is a noun phrase that completes "while waiting for ..." in the message
    of the SerialTimeoutError.

    Raises:
      OperationCancelled: `cancel` was set before any predicate matched.
      SerialTimeoutError: `timeout` elapsed before any predicate matched.
    """
    deadline = None if timeout is None else time.monotonic() + timeout
    while True:
        if cancel.is_set():
            raise OperationCancelled("cancel set before any predicate matched")
        if deadline is not None and time.monotonic() >= deadline:
            raise _timeout_error(timeout, waiting_for)

        bytestring = ser.readline()
        if not bytestring:
            # Empty readline = port-timeout cycle elapsed with no data. Loop and
            # re-check cancel/deadline; do NOT treat as match failure.
            continue

        line = decode_serial(bytestring)
        log_serial(line)
        for key, predicate in predicates.items():
            if predicate(line):
                return key, line


def read_until_prompt(
    ser: SerialPort,
    prompts: Sequence[str],
    cancel: threading.Event,
    timeout: Optional[float] = None,
    *,
    waiting_for: str,
) -> tuple[str, str]:
    """Read raw bytes from `ser`, accumulating the decoded text in a buffer
    until any prompt string appears in the buffer, cancel fires, or `timeout` elapses.

    Returns (matched_prompt, accumulated_buffer). The buffer includes everything
    read up to and including the chunk that contained the prompt.

    The buffer accumulates across reads, so output that arrives before the prompt
    does not prevent the match.

    `waiting_for` is a noun phrase that completes "while waiting for ..." in the message
    of the SerialTimeoutError.

    Raises:
      OperationCancelled: `cancel` was set before any prompt matched.
      SerialTimeoutError: `timeout` elapsed before any prompt matched.
    """
    deadline = None if timeout is None else time.monotonic() + timeout
    buffer = ""
    while True:
        if cancel.is_set():
            raise OperationCancelled("cancel set before any prompt matched")
        if deadline is not None and time.monotonic() >= deadline:
            raise _timeout_error(timeout, waiting_for)

        # Use `in_waiting` to avoid the line-oriented blocking of readline()
        # — prompts have no trailing newline, so readline would only return at
        # the port-timeout deadline. Drain whatever's available; if nothing,
        # sleep briefly and re-check cancel/deadline.
        n = ser.in_waiting
        if n == 0:
            time.sleep(0.05)
            continue

        chunk = ser.read(n)
        if not chunk:
            time.sleep(0.05)
            continue
        decoded = decode_serial(chunk)
        log_serial(decoded)
        buffer += decoded
        for prompt in prompts:
            if prompt in buffer:
                return prompt, buffer


def write_to_serial(ser: SerialPort, text: bytes, sleep: float = 0) -> str:
    """Send `text`, wait `sleep` seconds and return the next line in the receive buffer.

    That line is usually the echo of the command and not its result. It can also be older
    output that nobody has read yet. The result is empty if the device sends nothing.

    The read returns at a newline or after the device has sent nothing for one port timeout.
    It has no other limit, so output that keeps arriving without a newline extends it. It
    does not check `cancel`.
    """
    ser.write(text)
    if sleep > 0:
        time.sleep(sleep)

    return_string = decode_serial(ser.readline())
    log_serial(return_string)
    return return_string
