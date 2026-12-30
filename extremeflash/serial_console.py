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


def debug_serial(string: str):
    logger.debug(string.rstrip())


def write_to_serial(ser: SerialPort, text: bytes, sleep: float = 0) -> str:
    ser.write(text)
    if sleep > 0:
        time.sleep(sleep)

    return_string = ser.readline().decode("ascii")
    debug_serial(return_string)
    return return_string


def readline_from_serial(ser: SerialPort) -> str:
    bytestring = ser.readline()
    try:
        line = bytestring.decode("ascii")
    except UnicodeDecodeError:
        # We receive non-ascii/non-utf8 chars from the Linux kernel like 0xea or 0x90
        # after "Serial: 8250/16550 driver, 16 ports, IRQ sharing enabled"
        line = str(bytestring)
        line.replace(r"\n", "\n")

    debug_serial(line)
    return line
