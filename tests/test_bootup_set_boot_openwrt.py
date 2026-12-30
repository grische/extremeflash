"""Unit tests for how `bootup_set_boot_openwrt` reads U-Boot's responses.

The function waits for the U-Boot prompt after `printenv`. No test uses a thread or the
real clock.
"""

import threading

import pytest

from extremeflash.exceptions import UBootError
from extremeflash.flash_steps import bootup_set_boot_openwrt

from .fakes import FakeSerial

# Realistic-shaped printenv response containing MODEL= line and the U-Boot
# prompt at the end. The prompt has no trailing newline (the very reason
# read_until_prompt exists).
_PRINTENV_RESPONSE_AP3825 = (
    b"some=other\r\n"
    b"bootcmd=run boot_openwrt\r\n"
    b"boot_openwrt=cp.b 0xEC000000 0x2000000 0x2000000;interrupts off;bootm start 0x2000000;"
    b"bootm loados;fdt resize;fdt boardsetup;fdt resize;fdt boardsetup;fdt chosen;"
    b"fdt resize;fdt chosen;bootm prep;bootm go;\r\n"
    b"MODEL=AP3825i\r\n"
    b"Boot (PRI)->"
)

PROMPT = b"Boot (PRI)->"

pytestmark = pytest.mark.usefixtures("virtual_time")


def setenv_commands(model):
    return [
        b'setenv boot_openwrt "' + model.boot_openwrt_params + b'"\n',
        b'setenv bootcmd "run boot_openwrt"\n',
    ]


def test_returns_apmodel_for_ap3825_with_existing_correct_boot_openwrt():
    """Happy path on AP3825: existing boot_openwrt matches the registry value;
    function returns the model without touching saveenv."""
    fake = FakeSerial(scripted_chunks=[_PRINTENV_RESPONSE_AP3825], timeout=0.05)
    model = bootup_set_boot_openwrt(fake, threading.Event(), dryrun=False)
    assert model.name == "AP3825"
    assert fake.writes == [b"printenv\n"]


def test_boot_openwrt_that_cannot_be_parsed_raises_uboot_error():
    """Here bootcmd refers to the variable boot_openwrt, which itself is missing."""
    printenv = b"bootcmd=run boot_openwrt\r\nMODEL=AP3825i\r\n" + PROMPT
    fake = FakeSerial(timeout=1, responses={b"printenv\n": printenv})
    with pytest.raises(UBootError, match="Unable to parse detected boot_openwrt"):
        bootup_set_boot_openwrt(fake, threading.Event(), dryrun=False)
    assert fake.writes == [b"printenv\n"]


def test_detects_model_if_printenv_contains_a_non_ascii_byte():
    """One bad byte must not hide the other lines of the same read."""
    response = _PRINTENV_RESPONSE_AP3825.replace(b"some=other", b"some=\xeaother")
    fake = FakeSerial(scripted_chunks=[response], timeout=0.05)
    model = bootup_set_boot_openwrt(fake, threading.Event(), dryrun=True)
    assert model.name == "AP3825"
    assert fake.writes == [b"printenv\n"], "the existing boot_openwrt value must be recognized as correct"
