"""Read from and write to the serial console of the access point."""

import logging
import time
from typing import Optional, Protocol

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
