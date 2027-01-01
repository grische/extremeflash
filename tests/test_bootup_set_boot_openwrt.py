"""Unit tests for how `bootup_set_boot_openwrt` reads U-Boot's responses.

The function waits for the U-Boot prompt after `printenv`, and for a success marker
followed by the prompt after `saveenv`. These tests check both on representative device
output. No test uses a thread or the real clock.
"""

import math
import threading
import time

import pytest

from extremeflash.exceptions import SerialTimeoutError, UBootError
from extremeflash.flash_steps import bootup_set_boot_openwrt
from extremeflash.models import SUPPORTED_MODELS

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

_PRINTENV_RESPONSE_AP3710_NO_BOOT_OPENWRT = b"some=other\r\nMODEL=AP3710i\r\nBoot (PRI)->"

PROMPT = b"Boot (PRI)->"

pytestmark = pytest.mark.usefixtures("virtual_time")


def setenv_commands(model):
    return [
        b'setenv boot_openwrt "' + model.boot_openwrt_params + b'"\n',
        b'setenv bootcmd "run boot_openwrt"\n',
    ]


def uboot_responses(printenv, saveenv, model=SUPPORTED_MODELS[0]):
    """Like U-Boot, print the echo and a prompt after each setenv command."""
    responses = {command: command.replace(b"\n", b"\r\n") + PROMPT for command in setenv_commands(model)}
    return {b"printenv\n": printenv, b"saveenv\n": saveenv, **responses}


def test_returns_apmodel_for_ap3825_with_existing_correct_boot_openwrt():
    """Happy path on AP3825: existing boot_openwrt matches the registry value;
    function returns the model without touching saveenv."""
    fake = FakeSerial(scripted_chunks=[_PRINTENV_RESPONSE_AP3825], timeout=0.05)
    model = bootup_set_boot_openwrt(fake, threading.Event(), dryrun=False)
    assert model.name == "AP3825"
    assert fake.writes == [b"printenv\n"]


def test_replaces_an_outdated_boot_openwrt(caplog):
    model = next(model for model in SUPPORTED_MODELS if model.name == "AP3825")
    printenv = b"boot_openwrt=bootm 0x2000000\r\nMODEL=AP3825i\r\n" + PROMPT
    saveenv = b"Writing to Flash... done\r\n" + PROMPT
    fake = FakeSerial(timeout=1, responses=uboot_responses(printenv, saveenv, model))
    assert bootup_set_boot_openwrt(fake, threading.Event(), dryrun=False) is model
    assert fake.writes == [b"printenv\n", *setenv_commands(model), b"saveenv\n"]
    assert "Overwriting unexpected param for 'boot_openwrt': boot_openwrt=bootm 0x2000000" in caplog.text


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


@pytest.mark.parametrize("marker", [b"Writing to Flash", b"Writing to NAND", b"Writing to redundant NAND"])
def test_saveenv_succeeds_after_each_marker(marker):
    """The marker depends on the type of the flash and on the copy that is written."""
    saveenv = b"saveenv\r\nSaving Environment...\r\nErasing...\r\n" + marker + b"... done\r\n" + PROMPT
    fake = FakeSerial(timeout=1, responses=uboot_responses(_PRINTENV_RESPONSE_AP3710_NO_BOOT_OPENWRT, saveenv))
    model = bootup_set_boot_openwrt(fake, threading.Event())
    assert model.name == "AP3710"
    assert fake.writes[-1] == b"saveenv\n"
    assert fake.in_waiting == 0


# Literal text and not UBOOT_PROMPTS. Removing a prompt from there must fail a test.
@pytest.mark.parametrize("prompt", [b"Boot (PRI)->", b"Boot (BAK)->"])
def test_accepts_both_prompts_after_printenv_and_saveenv(prompt):
    """The prompt names the boot partition that is in use."""
    saveenv = b"Writing to Flash... done\r\n" + PROMPT
    responses = uboot_responses(_PRINTENV_RESPONSE_AP3710_NO_BOOT_OPENWRT, saveenv)
    fake = FakeSerial(timeout=1, responses={key: value.replace(PROMPT, prompt) for key, value in responses.items()})
    bootup_set_boot_openwrt(fake, threading.Event())
    assert fake.writes == [b"printenv\n", *setenv_commands(SUPPORTED_MODELS[0]), b"saveenv\n"]
    assert fake.in_waiting == 0


def test_saveenv_timeout_raises_uboot_error():
    """If no 'Writing to ...' marker arrives in time, the environment was not
    saved. The error must name saveenv instead of the generic serial timeout."""
    saveenv = b"saveenv\r\nSaving Environment...\r\nWriting failed\r\n" + PROMPT
    fake = FakeSerial(timeout=1, responses=uboot_responses(_PRINTENV_RESPONSE_AP3710_NO_BOOT_OPENWRT, saveenv))
    message = r"^saveenv did not finish within 4 s: no 'Writing to \.\.\.' message appeared$"
    with pytest.raises(UBootError, match=message) as excinfo:
        bootup_set_boot_openwrt(fake, threading.Event())
    assert isinstance(excinfo.value.__cause__, SerialTimeoutError)


class SlowFlashSerial(FakeSerial):
    """U-Boot that erases the flash, prints the marker, writes and then prints the prompt.

    The marker has no newline, so `readline()` returns it after the port timeout.
    """

    def __init__(self, write_seconds, erase_seconds=0):
        saveenv = b"saveenv\r\nErasing Flash...\r\n"
        super().__init__(timeout=1, responses=uboot_responses(_PRINTENV_RESPONSE_AP3710_NO_BOOT_OPENWRT, saveenv))
        self.erase_seconds = erase_seconds
        self.write_seconds = write_seconds
        self.write_starts_at = math.inf
        self.write_ends_at = math.inf
        self.write_finished = False

    def write(self, b):
        length = super().write(b)
        if b == b"saveenv\n":
            self.write_starts_at = time.monotonic() + self.erase_seconds
            self.write_ends_at = self.write_starts_at + self.write_seconds
        return length

    def readline(self):
        if time.monotonic() >= self.write_starts_at:
            self.write_starts_at = math.inf
            self.inject(b"Writing to Flash... ")
        return super().readline()

    @property
    def in_waiting(self):
        if not self.write_finished and time.monotonic() >= self.write_ends_at:
            self.write_finished = True
            self.inject(b"done\r\n" + PROMPT)
        return super().in_waiting


def test_returns_only_after_the_prompt_that_follows_saveenv():
    """U-Boot does not read its UART during the write, so the next command must wait."""
    fake = SlowFlashSerial(write_seconds=3)
    bootup_set_boot_openwrt(fake, threading.Event())
    assert fake.write_finished
    assert fake.in_waiting == 0, "the prompt must have been read"


@pytest.mark.parametrize("erase_seconds", [0, 2.5])
def test_missing_prompt_after_saveenv_raises_uboot_error(erase_seconds):
    """The write has started in this case. The error must not claim that it did not.

    It names the limit of the whole step, no matter how much of it the erase has used.
    """
    fake = SlowFlashSerial(write_seconds=math.inf, erase_seconds=erase_seconds)
    with pytest.raises(UBootError, match="^saveenv did not finish within 4 s: no U-Boot prompt appeared$") as excinfo:
        bootup_set_boot_openwrt(fake, threading.Event())
    assert isinstance(excinfo.value.__cause__, SerialTimeoutError)
