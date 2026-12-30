"""Run one flash: the TFTP server, the serial conversation and the SSH upload."""

import logging
import pathlib
from threading import Thread
from typing import Optional, Union

import serial

from .flash_steps import (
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
from .helpers import event_abort_ssh, event_cancel_serial, event_ssh_ready, post_cleanup
from .ip_planning import IPInterface, setting_up_ips
from .serial_console import BAUDRATE
from .ssh_flasher import run_ssh_flash
from .tftp_server import TftpServer

logger = logging.getLogger(__name__)


def start_tftp_boot_via_serial(
    name: str,
    tftp_ip: IPInterface,
    tftp_file: str,
    new_ap_ip: IPInterface,
    dryrun: bool = False,
):
    with serial.Serial(port=name, baudrate=BAUDRATE, timeout=30) as ser:
        logger.info(f"Starting to connect to serial port {ser.name}")

        bootup_interrupt(ser, event_cancel_serial)
        bootup_login(ser, event_cancel_serial)
        bootup_login_verification(ser, event_cancel_serial)
        model = bootup_set_boot_openwrt(ser, dryrun)
        boot_via_tftp(ser, tftp_ip, tftp_file, new_ap_ip, model, event_cancel_serial)
        wait_for_ramboot(ser, event_cancel_serial)
        boot_wait_for_brlan(ser, event_cancel_serial)
        boot_set_ips(ser, new_ap_ip)
        event_ssh_ready.set()
        keep_logging_until_reboot(ser, event_cancel_serial)


def main(
    serial_port: str,
    initramfs_path_str: str,
    sysupgrade_path_str: str,
    local_ip: Union[str, IPInterface],
    ap_ip: Optional[Union[str, IPInterface]] = None,
    dryrun: bool = False,
):
    ap_ip_interface, local_ip_interface = setting_up_ips(local_ip, ap_ip)

    initramfs_path = pathlib.Path(initramfs_path_str)
    sysupgrade_path = pathlib.Path(sysupgrade_path_str)

    with TftpServer(initramfs_path, listenip=str(local_ip_interface.ip)):
        serial_thread = None
        ssh_thread = None
        try:
            serial_thread = Thread(
                target=start_tftp_boot_via_serial,
                args=[serial_port, local_ip_interface, initramfs_path.name, ap_ip_interface, dryrun],
                daemon=True,
            )
            ssh_thread = Thread(
                target=run_ssh_flash,
                args=[str(sysupgrade_path), str(ap_ip_interface.ip)],
                kwargs={"ready": event_ssh_ready, "abort": event_abort_ssh, "dryrun": dryrun},
            )
            logger.debug("Starting serial thread")
            serial_thread.start()
            logger.debug("Starting ssh thread")
            ssh_thread.start()

            logger.debug("Waiting for ssh thread")
            # Strange workaround to allow ctrl+c or system stop events during a join()
            while ssh_thread.is_alive():
                ssh_thread.join(5)  # wait for SSH to conclude its actions

            logger.debug("Waiting for serial thread")
            # Strange workaround to allow ctrl+c or system stop events during a join()
            while serial_thread.is_alive():
                serial_thread.join(5)

            logger.info("All steps finished. Give the AP some time to reboot and then access it on http://192.168.1.1")
        except (KeyboardInterrupt, SystemExit, SystemError):
            logger.warning("Aborting main process")
        finally:
            post_cleanup(ssh_thread, serial_thread)
