"""Exceptions raised by extremeflash.

`FlashError` is the base class of every failure that is expected in normal use,
for example an unsupported access point or a lost SSH connection. The CLI logs
its message and exits with status 1. Any other exception is a bug.

`OperationCancelled` is control flow and not a failure, so it is deliberately not
a `FlashError`.
"""


class FlashError(Exception):
    """Base class for expected failures that are reported to the user."""


class ConfigError(FlashError, ValueError):
    """The user input is invalid, for example the IP plan or an image path."""


class UnsupportedModelError(FlashError):
    """The U-Boot environment names an unknown access point model or none at all."""


class SerialTimeoutError(FlashError, TimeoutError):
    """The expected output did not arrive on the serial console in time."""


class SerialPortError(FlashError):
    """The serial port cannot be opened, or it failed while it was in use."""


class UBootError(FlashError):
    """A U-Boot step failed, for example `saveenv` or booting the initramfs."""


class SshFlashError(FlashError):
    """Connecting to the access point, uploading the image or running sysupgrade failed."""


class TftpServerError(FlashError):
    """The TFTP server could not be started."""


class OperationCancelled(Exception):
    """A step or the SSH flash stopped because the event that cancels it was set."""
