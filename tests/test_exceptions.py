"""Tests for the exception hierarchy, which decides how the CLI reports a failure."""

import pytest

from extremeflash.exceptions import (
    ConfigError,
    FlashError,
    OperationCancelled,
    SerialPortError,
    SerialTimeoutError,
    SshFlashError,
    TftpServerError,
    UBootError,
    UnsupportedModelError,
)


@pytest.mark.parametrize(
    "error",
    [
        ConfigError,
        SerialPortError,
        SerialTimeoutError,
        SshFlashError,
        TftpServerError,
        UBootError,
        UnsupportedModelError,
    ],
)
def test_expected_failures_are_flash_errors(error):
    """The CLI prints a traceback for every exception that is not a FlashError."""
    assert issubclass(error, FlashError)


def test_operation_cancelled_is_not_a_flash_error():
    """It is control flow. Code that handles failures must not catch it."""
    assert not issubclass(OperationCancelled, FlashError)
