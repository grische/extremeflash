"""Unit tests for `decode_serial`."""

from extremeflash.serial_console import decode_serial


def test_decodes_ascii():
    assert decode_serial(b"MODEL=AP3710i\r\n") == "MODEL=AP3710i\r\n"


def test_escapes_only_non_ascii_bytes():
    assert decode_serial(b"a=\xea\r\nMODEL=AP3710i\r\n") == "a=\\xea\r\nMODEL=AP3710i\r\n"
