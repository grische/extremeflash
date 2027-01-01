"""Tests that pin the serial conversation of every step in `flash_steps.py`.

They pin the following properties:

  - The writes and sleeps of each step, recorded in one ordered list. A change in content,
    order or duration fails a test. Sleeps inside `read_until_prompt` are not covered,
    because the scripted output is already waiting when it is called.
  - The time limit of each `read_until` and `read_until_prompt` call, and the message of
    the error after it has elapsed. `bootup_interrupt` calls neither and has no limit.
  - The console messages that end a step, and those that must not end it.

`tests/test_bootup_set_boot_openwrt.py` covers the responses to `printenv` and `saveenv`
in more detail. `tests/test_boot_via_tftp.py` compares the bytes of `boot_via_tftp` with
golden fixtures.
"""

import ipaddress
import itertools
import logging
import threading
import time

import pytest

from extremeflash import flash_steps
from extremeflash.exceptions import OperationCancelled, SerialTimeoutError, UBootError
from extremeflash.flash_steps import (
    boot_set_ips,
    boot_via_tftp,
    boot_wait_for_brlan,
    bootup_interrupt,
    bootup_login,
    bootup_login_verification,
    bootup_set_boot_openwrt,
    keep_logging_until_reboot,
    wait_for_ramboot,
)
from extremeflash.models import SUPPORTED_MODELS

from .fakes import CancelAfterChecks, ChunkedSerial, FakeSerial

RETRY_LINE = b"Retry count exceeded; starting again\r\n"


class RecordingSerial(FakeSerial):
    """FakeSerial that logs writes to `events`.

    With the default port timeout None, `readline()` on an empty buffer returns at once.
    """

    def __init__(self, events, scripted_chunks=None, responses=None, timeout=None):
        super().__init__(scripted_chunks=scripted_chunks, responses=responses, timeout=timeout)
        self._events = events

    def write(self, b: bytes) -> int:
        self._events.append(("write", b))
        return super().write(b)


@pytest.fixture
def events(monkeypatch):
    """Ordered log of writes and sleeps. Sleeps are recorded instead of executed.

    Every reading of the clock is 10 ms after the previous one. A step that waits for
    output that never arrives therefore reaches its time limit after a few milliseconds.
    """
    log = []
    monkeypatch.setattr(time, "sleep", lambda seconds: log.append(("sleep", seconds)))
    clock = itertools.count()
    monkeypatch.setattr(time, "monotonic", lambda: next(clock) / 100)
    return log


def test_bootup_interrupt_sends_interrupt_key(events):
    ser = RecordingSerial(events, [b"U-Boot 2009\r\nHit 'd' for diagnostics"])
    bootup_interrupt(ser, CancelAfterChecks())
    assert events == [("sleep", 0.01), ("sleep", 0.5), ("write", b"x")]


def test_bootup_interrupt_logs_the_boot_output(events, caplog):
    caplog.set_level(logging.DEBUG, logger="extremeflash.serial_console")
    ser = RecordingSerial(events, [b"U-Boot 2009\r\nCPU: P1020\r\nHit 'd' for diagnostics"])
    bootup_interrupt(ser, CancelAfterChecks())
    lines = [message for name, _level, message in caplog.record_tuples if name == "extremeflash.serial_console"]
    assert lines == ["U-Boot 2009", "CPU: P1020", "Hit 'd' for diagnostics"]


def test_bootup_interrupt_keeps_data_with_non_ascii_bytes(events):
    """Line noise at power-on must not discard a prompt received in the same read."""
    ser = RecordingSerial(events, [b"\xea\x90 Hit 'd' for diagnostics"])
    bootup_interrupt(ser, CancelAfterChecks())
    assert ser.writes == [b"x"]


class ObservedSerial(ChunkedSerial):
    """ChunkedSerial that must not be written to while a scripted chunk is still unread."""

    def write(self, b):
        assert self.in_waiting == 0, "the interrupt key was sent before the prompt was read"
        return super().write(b)


def test_bootup_interrupt_waits_for_the_prompt(events):
    """The key is only meant for the prompt. U-Boot is not known to accept it earlier."""
    ser = ObservedSerial([b"U-Boot 2009\r\n", b"CPU: P1020\r\n", b"Hit 'd' for diagnostics"])
    bootup_interrupt(ser, CancelAfterChecks())
    assert ser.writes == [b"x"]


def test_bootup_interrupt_finds_a_prompt_that_is_split_across_reads(events):
    """The first part contains all but the last character, and it must not be enough."""
    ser = ObservedSerial([b"U-Boot 2009\r\nHit 'd' for diagnostic", b"s"])
    bootup_interrupt(ser, CancelAfterChecks())
    assert ser.writes == [b"x"]


def test_bootup_interrupt_raises_on_cancel(events):
    """A normal return means that U-Boot was interrupted, so cancel must not return."""
    cancel = threading.Event()
    ser = CancellingSerial(events, cancel, cancel_at=None, responses={})
    with pytest.raises(OperationCancelled):
        bootup_interrupt(ser, cancel)
    assert ser.writes == []


def test_bootup_login_sends_credentials(events):
    """Only the echo of the password shows that the login attempt has arrived."""
    ser = RecordingSerial(events, [b"[30s timeout]\r\n", b"password: \r\n", b"password: new2day\r\n"])
    bootup_login(ser, CancelAfterChecks())
    assert ser.in_waiting == 0, "the step must not end at a password prompt without the echo"
    assert events == [
        ("sleep", 0.1),
        ("write", b"admin\n"),
        ("sleep", 0.1),
        ("write", b"new2day\n"),
        ("sleep", 0.1),
    ]


@pytest.mark.parametrize("dryrun", [False, True])
@pytest.mark.parametrize("model", SUPPORTED_MODELS, ids=lambda model: model.name)
def test_bootup_set_boot_openwrt_sends_environment(events, model, dryrun):
    ser = RecordingSerial(
        events,
        responses={
            b"printenv\n": b"MODEL=" + model.name.encode("ascii") + b"i\r\nBoot (PRI)->",
            b"saveenv\n": b"Writing to Flash... done\r\nBoot (PRI)->",
        },
    )
    assert bootup_set_boot_openwrt(ser, threading.Event(), dryrun) is model

    expected = [
        ("write", b"printenv\n"),
        ("write", b'setenv boot_openwrt "' + model.boot_openwrt_params + b'"\n'),
        ("sleep", 0.5),
        ("write", b'setenv bootcmd "run boot_openwrt"\n'),
        ("sleep", 0.5),
    ]
    if not dryrun:
        expected.append(("write", b"saveenv\n"))
    assert events == expected


def test_cancel_during_setenv_prevents_saveenv(events):
    """saveenv makes a persistent change, which must not happen after Ctrl-C."""
    cancel = threading.Event()

    class CancelDuringSetenvSerial(RecordingSerial):
        def write(self, b):
            if b.startswith(b"setenv bootcmd"):
                cancel.set()
            return super().write(b)

    ser = CancelDuringSetenvSerial(events, responses={b"printenv\n": b"MODEL=AP3710i\r\nBoot (PRI)->"})
    with pytest.raises(OperationCancelled):
        bootup_set_boot_openwrt(ser, cancel)
    assert ser.writes[-1] == b'setenv bootcmd "run boot_openwrt"\n'


def _boot_via_tftp(ser, model, cancel=None):
    boot_via_tftp(
        ser,
        ipaddress.ip_interface("192.168.1.70/24"),
        "initramfs.bin",
        ipaddress.ip_interface("192.168.1.254/24"),
        model,
        cancel or threading.Event(),
    )


def _boot_set_ips(ser, cancel=None):
    boot_set_ips(ser, ipaddress.ip_interface("192.168.1.254/24"), cancel or threading.Event())


def _tftpboot_command(model):
    return b"tftpboot " + model.tftp_load_address + b" 192.168.1.70:initramfs.bin\n"


def _writes_until_tftpboot(model):
    return [
        ("write", b"setenv ipaddr 192.168.1.254\n"),
        ("write", b"setenv netmask 255.255.255.0\n"),
        ("write", b"setenv serverip 192.168.1.70\n"),
        ("write", b"setenv gatewayip 192.168.1.70\n"),
        ("write", _tftpboot_command(model)),
    ]


@pytest.mark.parametrize("model", SUPPORTED_MODELS, ids=lambda model: model.name)
def test_boot_via_tftp_pauses_after_the_transfer_and_between_bootm_commands(events, model):
    """tests/test_models.py pins the commands and pauses in `bootm_sequence`."""
    transfer = b"tftpboot\r\nLoading: ####\r\nBytes transferred = 6291456 (600000 hex)\r\n"
    _boot_via_tftp(RecordingSerial(events, responses={_tftpboot_command(model): transfer}), model)

    expected = [*_writes_until_tftpboot(model), ("sleep", 1)]
    for command, pause in model.bootm_sequence:
        expected.append(("write", command))
        if pause:
            expected.append(("sleep", pause))
    assert events == expected


@pytest.mark.parametrize("model", SUPPORTED_MODELS, ids=lambda model: model.name)
def test_boot_via_tftp_does_not_boot_before_the_transfer_has_finished(events, model):
    """bootm would run an image that is only partly in RAM."""
    transfer = b"tftpboot\r\nLoading: T T T\r\nRetry count exceeded; starting again\r\n"
    ser = RecordingSerial(events, responses={_tftpboot_command(model): transfer})
    with pytest.raises(SerialTimeoutError, match="TFTP transfer"):
        _boot_via_tftp(ser, model)
    assert ser.in_waiting == 0, "the output of the unfinished transfer must have been read"
    assert events == _writes_until_tftpboot(model)


def test_wait_for_ramboot_interrupts_uboot_after_last_retry(events):
    ser = RecordingSerial(events, [RETRY_LINE] * 3, responses={b"\x03": b"Abort\r\n"})
    with pytest.raises(UBootError, match="Maximum TFTP retries"):
        wait_for_ramboot(ser, threading.Event())
    assert events == [("write", b"\x03")]
    # write_to_serial reads one line after the interrupt. If the step gave up after the
    # second message, that line would be the third message and "Abort" would remain.
    assert ser.in_waiting == 0, "the step must only give up after the third message"


def test_wait_for_ramboot_tolerates_two_retries(events, caplog):
    ser = RecordingSerial(events, [RETRY_LINE, RETRY_LINE, b"## Booting kernel from FIT Image at 01000000 ...\r\n"])
    wait_for_ramboot(ser, threading.Event())
    assert ser.in_waiting == 0
    assert events == []
    warnings = [record.getMessage() for record in caplog.records if record.levelno == logging.WARNING]
    assert len(warnings) == 2
    assert all("Retry count exceeded" in warning for warning in warnings)


def test_wait_for_ramboot_reports_an_unusable_image(events, caplog):
    ser = RecordingSerial(events, [b"Wrong Image Format for bootm command\r\n", b"ERROR: can't get kernel image!\r\n"])
    with pytest.raises(UBootError, match="Unable to boot initramfs file"):
        wait_for_ramboot(ser, threading.Event())
    message = "TFTP boot found wrong image format"
    assert caplog.record_tuples == [("extremeflash.flash_steps", logging.ERROR, message)]
    assert ser.in_waiting == 0
    assert events == []


class CancellingSerial(RecordingSerial):
    """Sets `cancel` at a given moment of the conversation. Any later use of the port is an error.

    `cancel_at` is the command that is written, or the line that is read, at this moment.
    With None, `cancel` is set from the start.
    """

    def __init__(self, events, cancel, cancel_at, responses):
        super().__init__(events, responses=responses)
        self._cancel = cancel
        self._cancel_at = cancel_at
        if cancel_at is None:
            cancel.set()

    def _check_cancel(self):
        assert not self._cancel.is_set(), "the step used the serial port after the cancel"

    def write(self, b):
        self._check_cancel()
        length = super().write(b)
        if b == self._cancel_at:
            self._cancel.set()
        return length

    def read(self, n):
        self._check_cancel()
        return super().read(n)

    def readline(self):
        self._check_cancel()
        line = super().readline()
        if line == self._cancel_at:
            self._cancel.set()
        return line

    @property
    def in_waiting(self):
        self._check_cancel()
        return super().in_waiting


@pytest.mark.parametrize(
    "step,cancel_at",
    [
        (bootup_login, None),
        (bootup_login_verification, None),
        (bootup_set_boot_openwrt, b"printenv\n"),
        (bootup_set_boot_openwrt, b"saveenv\n"),
        (bootup_set_boot_openwrt, b"Writing to Flash... done\r\n"),
        (lambda ser, cancel: _boot_via_tftp(ser, SUPPORTED_MODELS[0], cancel), b"tftpboot\r\n"),
        (wait_for_ramboot, None),
        (boot_wait_for_brlan, None),
        (_boot_set_ips, b"\n"),
        (_boot_set_ips, b"ip address del 192.168.1.1 dev br-lan\n"),
        (keep_logging_until_reboot, None),
    ],
    ids=[
        "login",
        "login verification",
        "printenv",
        "saveenv marker",
        "saveenv prompt",
        "TFTP transfer",
        "ramboot",
        "br-lan",
        "shell prompt",
        "IP command",
        "reboot",
    ],
)
def test_every_wait_ends_on_cancel(events, step, cancel_at):
    """Otherwise the serial side would continue until the time limit after Ctrl-C."""
    cancel = threading.Event()
    responses = {
        b"printenv\n": b"MODEL=AP3710i\r\nBoot (PRI)->",
        b"saveenv\n": b"Writing to Flash... done\r\n",
        _tftpboot_command(SUPPORTED_MODELS[0]): b"tftpboot\r\n",
    }
    if cancel_at != b"\n":
        responses[b"\n"] = b"root@OpenWrt:~# "
    with pytest.raises(OperationCancelled):
        step(CancellingSerial(events, cancel, cancel_at, responses), cancel)
    assert cancel.is_set()


@pytest.mark.parametrize(
    "step,expected",
    [
        (bootup_login_verification, "30 s while waiting for the U-Boot prompt after the login .*password"),
        (bootup_set_boot_openwrt, "10 s while waiting for the U-Boot prompt after printenv"),
        (
            lambda ser, cancel: boot_via_tftp(
                ser,
                ipaddress.ip_interface("192.168.1.70/24"),
                "initramfs.bin",
                ipaddress.ip_interface("192.168.1.254/24"),
                SUPPORTED_MODELS[0],
                cancel,
            ),
            "120 s while waiting for the TFTP transfer of initramfs.bin to finish .*UDP port 69 .*192.168.1.70",
        ),
        (wait_for_ramboot, "60 s while waiting for the kernel"),
        (boot_wait_for_brlan, "180 s while waiting for .*br-lan"),
        (keep_logging_until_reboot, "900 s while waiting for sysupgrade to finish .*do not power off"),
    ],
)
def test_timeout_message_names_the_step(events, monkeypatch, step, expected):
    # Every reading of the clock is one hour after the previous one, so the limit of each
    # step has elapsed at its first check.
    clock = itertools.count(step=3600)
    monkeypatch.setattr(time, "monotonic", lambda: float(next(clock)))
    with pytest.raises(SerialTimeoutError, match=f"^Timed out after {expected}"):
        step(RecordingSerial(events), threading.Event())


# Literal text and not UBOOT_PROMPTS. Removing a prompt from there must fail a test.
@pytest.mark.parametrize("prompt", [b"Boot (PRI)->", b"Boot (BAK)->"])
def test_bootup_login_verification_accepts_both_prompts(events, prompt):
    ser = RecordingSerial(events, [b"password: new2day\r\n\r\n" + prompt])
    bootup_login_verification(ser, threading.Event())
    assert ser.in_waiting == 0
    assert events == []


FORWARDING = b"br-lan: port 1(eth0) entered forwarding state\r\n"
LINK_READY = b"IPv6: ADDRCONF(NETDEV_CHANGE): br-lan: link becomes ready\r\n"
LINK_DOWN = b"fsl-gianfar ffe24000.ethernet eth0: Link is Down\r\n"


class TimedSerial(FakeSerial):
    """FakeSerial that receives each line of `schedule` at a given second of the virtual time."""

    def __init__(self, schedule):
        super().__init__(timeout=1)
        self._schedule = list(schedule)

    def readline(self):
        while self._schedule and self._schedule[0][0] <= time.monotonic():
            self.inject(self._schedule.pop(0)[1])
        if self._schedule and not self._available():
            # A read ends early if a line arrives before the port timeout.
            time.sleep(min(self.timeout, self._schedule[0][0] - time.monotonic()))
            return b""
        return super().readline()


@pytest.mark.parametrize(
    "ready_lines",
    [[LINK_READY], [FORWARDING, LINK_READY], [FORWARDING]],
    ids=["only link becomes ready", "OpenWrt 22.03", "OpenWrt 24.10"],
)
def test_boot_wait_for_brlan_ends_after_the_link_has_settled(virtual_time, ready_lines):
    """The default IP is sometimes not reachable yet when the message appears."""
    earlier_lines = [
        b"IPv6: ADDRCONF(NETDEV_CHANGE): eth0: link becomes ready\r\n",
        b"br-guest: port 1(eth1) entered forwarding state\r\n",
        b"br-lan: port 1(eth0) entered blocking state\r\n",
        b"br-lan: port 1(eth0) entered disabled state\r\n",
    ]
    ser = TimedSerial([*((1, line) for line in earlier_lines), *((20, line) for line in ready_lines)])
    boot_wait_for_brlan(ser, threading.Event())
    assert time.monotonic() == pytest.approx(25, abs=0.1)


@pytest.mark.parametrize("ready_lines", [[LINK_READY], [FORWARDING, LINK_READY], [FORWARDING]])
def test_boot_wait_for_brlan_waits_until_the_link_is_back(virtual_time, caplog, ready_lines):
    """The times are from the console of an AP3825i. "link becomes ready" is not printed again."""
    caplog.set_level(logging.INFO)
    ser = TimedSerial(
        [
            (30.65, b"br-lan: port 1(eth0) entered disabled state\r\n"),
            (33.81, b"fsl-gianfar ffe24000.ethernet eth0: Link is Up - 10Mbps/Full\r\n"),
            *((33.82, line) for line in ready_lines),
            (36.93, LINK_DOWN),
            (36.94, b"br-lan: port 1(eth0) entered disabled state\r\n"),
            (40.05, b"fsl-gianfar ffe24000.ethernet eth0: Link is Up - 1Gbps/Full\r\n"),
            (40.06, FORWARDING),
        ]
    )
    boot_wait_for_brlan(ser, threading.Event())
    assert time.monotonic() == pytest.approx(45.06, abs=0.1)
    assert caplog.messages == ["The link of br-lan went down. Waiting for it to come back.", "br-lan is ready."]


def test_boot_wait_for_brlan_ignores_the_link_of_other_ports(virtual_time):
    """The WAN port of an AP3715 and an AP3935 is eth0. It never reports a state of br-lan."""
    ser = TimedSerial([(20, b"br-lan: port 1(eth1) entered forwarding state\r\n"), (22, LINK_DOWN)])
    boot_wait_for_brlan(ser, threading.Event())
    assert time.monotonic() == pytest.approx(25, abs=0.1)


@pytest.mark.parametrize(
    "schedule",
    [
        [(30, FORWARDING), (33, LINK_DOWN)],
        [
            (second, line)
            for start in range(0, 400, 6)
            for second, line in ((start, FORWARDING), (start + 3, LINK_DOWN))
        ],
    ],
    ids=["link stays down", "link goes up and down"],
)
def test_boot_wait_for_brlan_reports_a_link_that_does_not_stay_up(virtual_time, schedule):
    """The limit does not start again after a loss of the link."""
    with pytest.raises(SerialTimeoutError, match="^br-lan did not become ready within 180 s: its link went down"):
        boot_wait_for_brlan(TimedSerial(schedule), threading.Event())
    assert time.monotonic() == pytest.approx(180, abs=5)


def test_boot_wait_for_brlan_watches_the_link_for_the_whole_time_near_the_limit(virtual_time):
    """The limit of 180 s only applies until br-lan is ready for the last time."""
    ser = TimedSerial([(170, FORWARDING), (173, LINK_DOWN), (178, FORWARDING)])
    boot_wait_for_brlan(ser, threading.Event())
    assert time.monotonic() == pytest.approx(183, abs=0.1)


def test_boot_wait_for_brlan_ends_on_cancel_while_the_link_settles(events):
    cancel = threading.Event()
    ser = CancellingSerial(events, cancel, cancel_at=b"last line\r\n", responses={})
    ser.inject(FORWARDING)
    ser.inject(b"last line\r\n")
    with pytest.raises(OperationCancelled):
        boot_wait_for_brlan(ser, cancel)


def test_keep_logging_until_reboot_continues_after_the_upgrade(events):
    ser = RecordingSerial(
        events, [b"Upgrade completed\r\n", b"Rebooting system...\r\n", b"reboot: Restarting system\r\n"]
    )
    keep_logging_until_reboot(ser, threading.Event())
    assert ser.in_waiting == 0, "the step must not end before the reboot"
    assert events == []


def test_keep_logging_until_reboot_does_not_report_a_failed_upgrade_as_successful(events, caplog):
    caplog.set_level(logging.INFO)
    ser = RecordingSerial(events, [b"Upgrade failed\r\n", b"reboot: Restarting system\r\n"])
    keep_logging_until_reboot(ser, threading.Event())
    assert "Flashing successful." not in caplog.text


@pytest.fixture
def time_limits(events, monkeypatch):
    """Names and time limits of the read calls of a step. Every call takes 1 s.

    Apart from that, time only passes in time.sleep(). Use a serial port with a timeout,
    so that waiting for missing output takes time and ends at the limit.
    """
    limits = []
    now = 0.0

    def sleep(seconds):
        nonlocal now
        now += seconds

    monkeypatch.setattr(time, "sleep", sleep)
    monkeypatch.setattr(time, "monotonic", lambda: now)

    def record_calls(name):
        read = getattr(flash_steps, name)

        def wrapper(*args, timeout, **kwargs):
            nonlocal now
            limits.append((name, timeout))
            result = read(*args, timeout=timeout, **kwargs)
            now += 1
            return result

        monkeypatch.setattr(flash_steps, name, wrapper)

    record_calls("read_until")
    record_calls("read_until_prompt")
    return limits


@pytest.mark.parametrize(
    "step,output,expected",
    [
        (
            bootup_login,
            [b"[30s timeout]\r\n", b"password: new2day\r\n"],
            [("read_until", None), ("read_until", None)],
        ),
        (bootup_login_verification, [b"Boot (PRI)->"], [("read_until_prompt", 30)]),
        (
            wait_for_ramboot,
            [RETRY_LINE, b"## Booting kernel from FIT Image at 01000000 ...\r\n"],
            [("read_until", 60), ("read_until", 60)],
        ),
        (boot_wait_for_brlan, [FORWARDING], [("read_until", 180), ("read_until", 5)]),
        (
            boot_wait_for_brlan,
            [FORWARDING, LINK_DOWN, FORWARDING],
            [("read_until", 180), ("read_until", 5), ("read_until", 178), ("read_until", 5)],
        ),
        (
            keep_logging_until_reboot,
            [b"Upgrade completed\r\n", b"reboot: Restarting system\r\n"],
            [("read_until", 900), ("read_until", 900)],
        ),
    ],
)
def test_time_limits(events, time_limits, step, output, expected):
    step(RecordingSerial(events, output, timeout=1), CancelAfterChecks())
    assert time_limits == expected


def test_time_limit_of_boot_via_tftp(events, time_limits):
    model = SUPPORTED_MODELS[0]
    responses = {_tftpboot_command(model): b"tftpboot\r\nBytes transferred = 6291456 (600000 hex)\r\n"}
    _boot_via_tftp(RecordingSerial(events, responses=responses, timeout=1), model)
    assert time_limits == [("read_until", 120)]


@pytest.mark.parametrize("model_name,saveenv_limit", [("AP3710", 4), ("AP3715", 12), ("AP3825", 4), ("AP3935", 4)])
def test_time_limits_of_bootup_set_boot_openwrt(events, time_limits, model_name, saveenv_limit):
    """The marker and the prompt after saveenv share one limit. The marker takes 1 s of it."""
    responses = {
        b"printenv\n": b"MODEL=" + model_name.encode("ascii") + b"i\r\nBoot (PRI)->",
        b"saveenv\n": b"Writing to Flash... done\r\nBoot (PRI)->",
    }
    bootup_set_boot_openwrt(RecordingSerial(events, responses=responses, timeout=1), threading.Event())
    assert time_limits == [
        ("read_until_prompt", 10),
        ("read_until", saveenv_limit),
        ("read_until_prompt", saveenv_limit - 1),
    ]


SET_IP_COMMANDS = [
    b"ip address del 192.168.1.1 dev br-lan\n",
    b"ip address add 192.168.1.254/24 dev br-lan\n",
    b"ip -4 address show\n",
]


class OpenWrtConsole(FakeSerial):
    """OpenWrt console whose shell starts `startup` seconds after the first newline.

    Input that arrives before that is lost. `prompt` is printed after the start and after each
    command. `commands` contains the input that has reached the shell.
    """

    def __init__(self, startup, prompt):
        super().__init__(timeout=1)
        self._startup = startup
        self._prompt = prompt
        self._ready_at = None
        self._has_started = False
        self.commands = []

    def _start_shell(self):
        if not self._has_started and self._ready_at is not None and time.monotonic() >= self._ready_at:
            self._has_started = True
            self.inject(b"BusyBox v1.37.0 built-in shell (ash)\r\n\r\n" + self._prompt)

    def _available(self):
        self._start_shell()
        return super()._available()

    def write(self, b):
        self._start_shell()
        if self._has_started:
            self.commands.append(b)
            self.inject(b.replace(b"\n", b"\r\n") + self._prompt)
        elif self._ready_at is None:
            self._ready_at = time.monotonic() + self._startup
        return super().write(b)


@pytest.mark.parametrize(
    "prompt",
    [b"root@OpenWrt:~# ", b"root@OpenWrt:/# ", b"root@ap-kitchen:~# "],
    ids=["OpenWrt 25.12", "OpenWrt 22.03", "other host name"],
)
def test_boot_set_ips_replaces_default_ip(events, prompt):
    commands = [b"\n", *SET_IP_COMMANDS]
    ser = RecordingSerial(events, responses={command: b"output\r\n" + prompt for command in commands})
    _boot_set_ips(ser)
    assert events == [*(("write", command) for command in commands), ("sleep", 0.5)]


def test_boot_set_ips_waits_until_the_shell_has_started(virtual_time, caplog):
    """The shell of an AP3825i received only "1.1 dev br-lan" of a command that was sent too early."""
    ser = OpenWrtConsole(startup=0.72, prompt=b"root@OpenWrt:~# ")
    _boot_set_ips(ser)
    assert ser.commands == SET_IP_COMMANDS
    assert time.monotonic() < 2, "the step must continue as soon as the prompt appears"
    assert caplog.messages == []


def test_boot_set_ips_continues_without_a_known_prompt(virtual_time, caplog):
    ser = OpenWrtConsole(startup=0.72, prompt=b"custom> ")
    _boot_set_ips(ser)
    assert ser.commands == SET_IP_COMMANDS
    assert time.monotonic() == pytest.approx(10 + 3 * 2 + 0.5, abs=0.3)
    assert caplog.messages[0] == (
        "Timed out after 10 s while waiting for the prompt of the OpenWrt shell. Continuing without it."
    )
    assert [record.levelno for record in caplog.records] == [logging.WARNING] * 4
