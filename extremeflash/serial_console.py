"""Read from and write to the serial console of the access point.

`read_until` reads line by line and returns the first line that matches one of several
named predicates.

Cancellation: `read_until` checks `cancel` before every blocking read. If it is set during
a read, it raises the exception after this read has returned.

Blocking reads: `readline()` returns at a newline or after the device has sent nothing for
one port timeout. Output that keeps arriving without a newline, for example a row of "#"
during `tftpboot`, extends the read until one of the two happens. This delays the reaction
to `cancel` and to the `timeout` argument.

Port timeouts: an empty read only means that no data arrived within the port timeout.
`read_until` continues until a match, until `cancel` is set, or until its own `timeout`
argument elapses.
"""

import logging
import threading
import time
from collections.abc import Callable, Mapping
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


def write_to_serial(ser: SerialPort, text: bytes, sleep: float = 0) -> str:
    ser.write(text)
    if sleep > 0:
        time.sleep(sleep)

    return_string = decode_serial(ser.readline())
    log_serial(return_string)
    return return_string


def readline_from_serial(ser: SerialPort) -> str:
    line = decode_serial(ser.readline())
    log_serial(line)
    return line
