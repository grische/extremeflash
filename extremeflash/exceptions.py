"""Exceptions raised by extremeflash.

`FlashError` is the base class of every failure that is expected in normal use,
for example an unsupported access point or a lost SSH connection. Any
other exception is a bug.
"""


class FlashError(Exception):
    """Base class for expected failures that are reported to the user."""


class UBootError(FlashError):
    """A U-Boot step failed, for example booting the initramfs."""
