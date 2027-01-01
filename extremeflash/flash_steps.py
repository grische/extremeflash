#
#     Copyright (C) 2023 Grische
#
#     This program is free software: you can redistribute it and/or modify
#     it under the terms of the GNU General Public License as published by
#     the Free Software Foundation, version 3.
#
#     This program is distributed in the hope that it will be useful,
#     but WITHOUT ANY WARRANTY; without even the implied warranty of
#     MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#     GNU General Public License for more details.
#
#     You should have received a copy of the GNU General Public License
#     along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
# SPDX-License-Identifier: GPL-3.0-only
"""The steps of the serial conversation with the access point, in execution order.

`FlashSession` calls one function per step: interrupt U-Boot, log in, store the
OpenWrt boot command, load the initramfs over TFTP, wait for OpenWrt, configure its IP
address, and watch the console until the final reboot.

Every step takes the open serial port. Steps that wait for the device also take a
`cancel` event.
"""

import logging
import re
import time
from threading import Event

from .exceptions import OperationCancelled, SerialTimeoutError, UBootError
from .ip_planning import IPInterface
from .models import ApModel, get_model_from_printenv
from .serial_console import (
    SerialPort,
    decode_serial,
    log_serial,
    read_until,
    read_until_prompt,
    write_to_serial,
)

logger = logging.getLogger(__name__)

# The prompt names the boot partition that is in use: primary or backup.
UBOOT_PROMPTS = ("Boot (PRI)->", "Boot (BAK)->")

# Factory default credentials of the U-Boot shell.
UBOOT_USER = "admin"
UBOOT_PASSWORD = "new2day"

# The end of the prompt of the OpenWrt shell. The shell starts in the home directory or, in
# OpenWrt 22.03, in the root directory. The part before that contains the host name.
OPENWRT_PROMPTS = (":~# ", ":/# ")

# IP address that a freshly booted OpenWrt configures on br-lan.
OPENWRT_DEFAULT_IP = "192.168.1.1"

# br-lan is only ready after its link has stayed up for this time. On an AP3825i, the link
# went down 3.1 s after it had come up for the first time.
BRLAN_SETTLE_SECONDS = 5


def bootup_interrupt(ser: SerialPort, cancel: Event):
    """Watch for the U-Boot diag prompt and send `x` to enter the boot prompt.

    The prompt has no trailing newline, so `read_until` does not fit.
    `read_until_prompt` does not fit either, because this function logs the boot
    output line by line while it waits.
    """
    bootlog_buffer = ""

    while True:
        if cancel.is_set():
            raise OperationCancelled("cancel set before the U-Boot diagnostics prompt appeared")
        time.sleep(0.01)
        if ser.in_waiting == 0:
            continue

        bootlog_buffer += decode_serial(ser.read(ser.in_waiting))

        # Only print full lines to debug output
        while "\n" in bootlog_buffer:
            line_end = bootlog_buffer.find("\n") + 1
            log_serial(bootlog_buffer[:line_end])
            bootlog_buffer = bootlog_buffer[line_end:]

        if "Hit 'd' for diagnostics" in bootlog_buffer:
            text = b"x"  # send interrupt key
            log_serial(bootlog_buffer)  # print remaining debug buffer
            logger.info(f"Sending interrupt key {text.decode()} to enter Boot prompt.")
            time.sleep(0.5)  # sleep 500ms
            ser.write(text)
            break


def bootup_login(ser: SerialPort, cancel: Event):
    # Loop until the echo of the password confirms that the login attempt arrived.
    # There is no timeout, because U-Boot may take any time to reach the login prompt.
    while True:
        key, _line = read_until(
            ser,
            predicates={
                "timeout_prompt": lambda line: "[30s timeout]" in line,
                "password_echo": lambda line: f"password: {UBOOT_PASSWORD}" in line,
            },
            cancel=cancel,
            timeout=None,
            waiting_for="the U-Boot login prompt",
        )
        if key == "timeout_prompt":
            time.sleep(0.1)
            logger.info("Attempting to log in.")
            ser.write(UBOOT_USER.encode("ascii") + b"\n")
            time.sleep(0.1)
            ser.write(UBOOT_PASSWORD.encode("ascii") + b"\n")
            continue
        # key == "password_echo"
        time.sleep(0.1)
        logger.info("Checking if login was successful.")
        break


def bootup_login_verification(ser: SerialPort, cancel: Event):
    """Wait for the U-Boot prompt confirming login succeeded.

    Other output before the prompt is ignored.

    Timeout: 30 s — login response should arrive within seconds; 30 s is generous
    headroom over real-world latency.
    """
    read_until_prompt(
        ser,
        prompts=UBOOT_PROMPTS,
        cancel=cancel,
        timeout=30,
        waiting_for=f"the U-Boot prompt after the login (is the U-Boot password different from '{UBOOT_PASSWORD}'?)",
    )
    logger.info("U-Boot login successful!")


def bootup_set_boot_openwrt(ser: SerialPort, cancel: Event, dryrun: bool = False) -> ApModel:
    """Read U-Boot env via `printenv`, set `boot_openwrt`/`bootcmd` if needed,
    persist with `saveenv`. Detects model from `printenv` output.

    Returns only after U-Boot has finished writing the environment and accepts commands
    again."""
    ser.write(b"printenv\n")
    # Read printenv output until the U-Boot prompt (no trailing newline) closes
    # the response. Use read_until_prompt because the prompt has no \r\n.
    _matched_prompt, printenv_return = read_until_prompt(
        ser,
        prompts=UBOOT_PROMPTS,
        cancel=cancel,
        timeout=10,
        waiting_for="the U-Boot prompt after printenv",
    )
    model = get_model_from_printenv(printenv_return)

    if "boot_openwrt" in printenv_return:
        logger.debug("Found existing U-Boot boot_openwrt parameter. Verifying.")
        existing_boot_openwrt_params = re.search(r"boot_openwrt=(.*)\r\n", printenv_return)
        if not existing_boot_openwrt_params:
            raise UBootError("Unable to parse detected boot_openwrt paramter")

        if model.boot_openwrt_params.decode("ascii") != existing_boot_openwrt_params.group(1):
            # Some AP3825i had wrong and/or outdated boot_openwrt parameters in the past.
            logger.warning(f"Overwriting unexpected param for 'boot_openwrt': {existing_boot_openwrt_params.group(0)}")
        else:
            # do not set anything if we found boot_openwrt
            # TODO: should we check if bootcmd is also set correctly?
            logger.debug("Existing U-Boot boot_openwrt parameter looks good.")
            return model
    else:
        logger.info("Did not find boot_openwrt in U-Boot parameters. Setting it.")

    write_to_serial(ser, b'setenv boot_openwrt "' + model.boot_openwrt_params + b'"\n')
    time.sleep(0.5)

    write_to_serial(ser, b'setenv bootcmd "run boot_openwrt"\n')
    time.sleep(0.5)

    if dryrun:
        logger.info("dryrun: Skipping saveenv")
        return model

    # saveenv makes a persistent change, so it must not run after the user has aborted.
    if cancel.is_set():
        raise OperationCancelled("cancel set before saveenv")
    ser.write(b"saveenv\n")
    # The limit covers both waits below: 4 s for most models, 12 s for the slower AP3715
    # SPI flash.
    saveenv_timeout = 2 * model.saveenv_wait_seconds
    deadline = time.monotonic() + saveenv_timeout
    missing_output = "'Writing to ...' message"
    try:
        # Wait for one of the three "Writing to ..." success markers. The prompt that
        # follows the last setenv command is still unread. Reading up to the marker skips it.
        read_until(
            ser,
            predicates={
                "flash": lambda line: "Writing to Flash" in line,
                "nand": lambda line: "Writing to NAND" in line,
                "rnand": lambda line: "Writing to redundant NAND" in line,
            },
            cancel=cancel,
            timeout=saveenv_timeout,
            waiting_for="saveenv to write to flash",
        )
        # U-Boot prints the marker before it writes, and it does not read its UART during
        # the write. A command that is sent before the prompt appears loses characters.
        missing_output = "U-Boot prompt"
        read_until_prompt(
            ser,
            prompts=UBOOT_PROMPTS,
            cancel=cancel,
            timeout=max(0.0, deadline - time.monotonic()),
            waiting_for="the U-Boot prompt after saveenv",
        )
    except SerialTimeoutError as exc:
        # The message of `exc` only names the part of the limit that was left for the second wait.
        raise UBootError(f"saveenv did not finish within {saveenv_timeout:g} s: no {missing_output} appeared") from exc

    return model


def boot_via_tftp(
    ser: SerialPort,
    tftp_ip: IPInterface,
    tftp_file: str,
    new_ap_ip: IPInterface,
    model: ApModel,
    cancel: Event,
):
    new_ap_ip_str = str(new_ap_ip.ip).encode("ascii")
    new_ap_netmask_str = str(new_ap_ip.netmask).encode("ascii")
    tftp_ip_str = str(tftp_ip.ip).encode("ascii")

    write_to_serial(ser, b"setenv ipaddr " + new_ap_ip_str + b"\n")
    write_to_serial(ser, b"setenv netmask " + new_ap_netmask_str + b"\n")
    write_to_serial(ser, b"setenv serverip " + tftp_ip_str + b"\n")
    write_to_serial(ser, b"setenv gatewayip " + tftp_ip_str + b"\n")
    logger.info("Did setup TFTP Boot.")
    write_to_serial(
        ser,
        b"tftpboot " + model.tftp_load_address + b" " + tftp_ip_str + b":" + tftp_file.encode("ascii") + b"\n",
    )

    # TODO: a failed transfer ends in the timeout of this read. The "Retry count exceeded"
    # messages that U-Boot prints in this case are not evaluated here.
    # wait until TFTP transfer is complete (timeout=120: 2x expected transfer time
    # for ~6 MB initramfs at conservative throughput)
    read_until(
        ser,
        predicates={"transferred": lambda line: "Bytes transferred" in line},
        cancel=cancel,
        timeout=120,
        waiting_for=(
            f"the TFTP transfer of {tftp_file} to finish "
            f"(can the access point reach UDP port 69 of the local IP {tftp_ip.ip}?)"
        ),
    )
    time.sleep(1)

    for cmd, sleep in model.bootm_sequence:
        write_to_serial(ser, cmd, sleep=sleep)

    logger.info("Starting TFTP Boot.")


def is_kernel_booting(line: str) -> bool:
    if "## Booting kernel from FIT Image at" in line:  # with U-Boot v2009.x
        # https://github.com/u-boot/u-boot/blob/f20393c5e787b3776c179d20f82a86bda124d651/common/cmd_bootm.c#L897
        return True

    # TODO: check if this works! the original check above might be called different with newer version of U-Boot:
    if "## Loading kernel from FIT Image at" in line:  # with U-Boot v2013.07 and newer
        # https://github.com/u-boot/u-boot/blob/8c39999acb726ef083d3d5de12f20318ee0e5070/boot/image-fit.c#L2079
        return True

    # TODO: improve this section. Mixing usages here.
    if "[    0.000000] Linux version " in line:
        # kernel is booting
        return True

    return False


def wait_for_ramboot(ser: SerialPort, cancel: Event):
    """Wait for the kernel to start booting from RAM after the TFTP load.

    `boot_via_tftp` returns only after the transfer has finished, so this step covers
    only `bootm` and the start of the kernel.

    Timeout: 60 s. It starts again after each message that does not end the step.

    A failed transfer never reaches this step, because `boot_via_tftp` raises
    SerialTimeoutError for it. The third 'Retry count exceeded' message would abort the
    boot here, but U-Boot only prints it during a transfer.
    """
    max_retries = 2
    cur_retries = 0
    while True:
        key, line = read_until(
            ser,
            predicates={
                "retry_exceeded": lambda line: "Retry count exceeded" in line,
                "wrong_image_format": lambda line: "Wrong Image Format for bootm command" in line,
                "no_kernel_image": lambda line: "ERROR: can't get kernel image!" in line,
                "kernel_booting": is_kernel_booting,
            },
            cancel=cancel,
            timeout=60,
            waiting_for="the kernel of the initramfs to start",
        )
        if key == "retry_exceeded":
            # https://github.com/u-boot/u-boot/blob/8c39999acb726ef083d3d5de12f20318ee0e5070/net/tftp.c#L704
            logger.warning(f"Failed booting from TFTP (attempt #{cur_retries}): {line}")
            cur_retries = cur_retries + 1
            if cur_retries > max_retries:
                write_to_serial(ser, b"\x03")
                raise UBootError(f"Maximum TFTP retries {max_retries} reached. Aborting")
            continue
        if key == "wrong_image_format":
            # https://github.com/u-boot/u-boot/blob/8c39999acb726ef083d3d5de12f20318ee0e5070/boot/bootm.c#L974
            logger.error("TFTP boot found wrong image format")
            continue
        if key == "no_kernel_image":
            # https://github.com/u-boot/u-boot/blob/8c39999acb726ef083d3d5de12f20318ee0e5070/boot/bootm.c#L123
            raise UBootError("Unable to boot initramfs file. Check you provided the correct file. Aborting.")
        # key == "kernel_booting"
        logger.info("Booting Linux kernel in RAM")
        return


def boot_wait_for_brlan(ser: SerialPort, cancel: Event):
    """Wait until the AP's br-lan bridge is ready to receive traffic.

    The link of the br-lan port, which is eth0 or eth1 depending on the model, comes up, then
    goes down again and then comes up again after the port has entered promiscuous mode and the
    bridge has been created. br-lan can report that it is ready before the link goes down. The
    step therefore only ends after the link has stayed up for BRLAN_SETTLE_SECONDS. This also
    covers the short time in which br-lan is ready but the default IP is still not reachable.

    Timeout: 180 s until br-lan is ready for the last time — 2x the observed worst-case
    kernel-to-br-lan time on the slowest supported model (AP3825).
    """
    limit = 180
    deadline = time.monotonic() + limit
    timeout: float = limit
    link_was_lost = False
    while True:
        try:
            _key, line = read_until(
                ser,
                predicates={
                    # OpenWRT 23.05 and earlier. Printed only once, even if the link goes down
                    # and comes back:
                    "link_ready_22": lambda line: "br-lan: link becomes ready" in line,
                    # Printed by all versions each time the link comes up. The only message of
                    # OpenWRT 24.10 and later:
                    "fwd_state_24": lambda line: "br-lan: port" in line and "entered forwarding state" in line,
                },
                cancel=cancel,
                timeout=timeout,
                waiting_for="the network bridge br-lan of the initramfs to become ready",
            )
        except SerialTimeoutError as exc:
            if not link_was_lost:
                raise
            # The message of `exc` only names the part of the limit that was left.
            raise SerialTimeoutError(
                f"br-lan did not become ready within {limit} s: its link went down and did not stay up"
            ) from exc

        port = re.search(r"br-lan: port \d+\((\S+)\)", line)
        if _link_stays_up(ser, cancel, port.group(1) if port else ""):
            logger.info("br-lan is ready.")
            return
        logger.info("The link of br-lan went down. Waiting for it to come back.")
        link_was_lost = True
        timeout = max(0.0, deadline - time.monotonic())


def _link_stays_up(ser: SerialPort, cancel: Event, port: str) -> bool:
    """Watch the link of `port` for BRLAN_SETTLE_SECONDS. Returns False as soon as it goes down.

    Most models have a second port for the WAN, which is not part of br-lan. Its link does not
    matter here. If `port` is empty, the link of every port counts.
    """
    try:
        read_until(
            ser,
            predicates={"link_down": lambda line: f"{port}: Link is Down" in line},
            cancel=cancel,
            timeout=BRLAN_SETTLE_SECONDS,
            waiting_for="the link of br-lan to go down",
        )
    except SerialTimeoutError:
        return True
    return False


def boot_set_ips(ser: SerialPort, new_ap_ip: IPInterface, cancel: Event) -> None:
    """Open the OpenWrt shell and replace the default IP address of br-lan with `new_ap_ip`.

    The shell only starts after the first newline, and input that arrives before it is ready can
    be lost. Each command is therefore sent after the prompt has appeared.
    """
    logger.info(f"Setting new AP ip to {new_ap_ip}")
    ip_str = new_ap_ip.with_prefixlen.encode("ascii")

    ser.write(b"\n")  # login
    # On an AP3825i, the prompt appeared at most 0.8 s after the newline.
    _wait_for_openwrt_prompt(ser, cancel, timeout=10)
    for command in (
        # remove default IP to avoid collisions
        b"ip address del " + OPENWRT_DEFAULT_IP.encode("ascii") + b" dev br-lan\n",
        b"ip address add " + ip_str + b" dev br-lan\n",
        b"ip -4 address show\n",
    ):
        ser.write(command)
        _wait_for_openwrt_prompt(ser, cancel, timeout=2)
    time.sleep(0.5)


def _wait_for_openwrt_prompt(ser: SerialPort, cancel: Event, timeout: float) -> None:
    """Wait for the prompt of the OpenWrt shell. Continue without it after `timeout` seconds.

    A missing prompt is not an error, because the commands can still work, for example if the
    initramfs uses a different prompt or if a kernel message was printed in the middle of it.
    """
    try:
        read_until_prompt(
            ser, prompts=OPENWRT_PROMPTS, cancel=cancel, timeout=timeout, waiting_for="the prompt of the OpenWrt shell"
        )
    except SerialTimeoutError as exc:
        logger.warning(f"{exc}. Continuing without it.")


def keep_logging_until_reboot(ser: SerialPort, cancel: Event):
    """Watch for sysupgrade completion and the eventual reboot.

    `Upgrade completed` is logged on first sighting; the loop terminates only
    on `reboot: Restarting system`.

    Timeout: 900 s until `Upgrade completed` appears, and another 900 s until the reboot.
    This step starts when the SSH thread is told to connect. The first period therefore
    contains the SSH connection, the upload of the image and the sysupgrade. An AP3825i needs
    93 s for it. The limit is much longer, because other models can have a slower flash, and
    a user who sees an error might power off the access point while it writes its flash.
    """
    while True:
        key, _line = read_until(
            ser,
            predicates={
                "upgrade_done": lambda line: "Upgrade completed" in line,
                "rebooting": lambda line: "reboot: Restarting system" in line,
            },
            cancel=cancel,
            timeout=900,
            waiting_for=(
                "sysupgrade to finish and the access point to reboot "
                "(do not power off the access point, because it may still be writing its flash)"
            ),
        )
        if key == "upgrade_done":
            logger.info("Flashing successful.")
            continue
        # key == "rebooting"
        logger.info("Reboot detected. Stopping serial connection.")
        break
