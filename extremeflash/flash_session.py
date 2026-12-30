"""FlashSession: one flash run with its threads and their cancellation.

`run()` starts the TFTP server, a thread for the serial conversation and a thread for
the SSH upload. The TFTP server is a context manager, so it is stopped however the run
ends.

Cancellation:
  - `cancel` stops the serial thread at its next check.
  - `ssh_ready` tells the SSH thread that the AP is reachable. The SSH thread blocks
    until it is set.
  - `ssh_abort` tells the SSH thread to stop. It must be set before `ssh_ready`,
    because the SSH thread checks it as soon as `ssh_ready` is set.
"""

import logging
import os
import pathlib
import threading
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Optional, Protocol, Union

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
from .ip_planning import IPInterface, setting_up_ips
from .serial_console import BAUDRATE, SerialPort
from .ssh_flasher import run_ssh_flash
from .tftp_server import TftpServer

logger = logging.getLogger(__name__)

StrPath = Union[str, os.PathLike[str]]

# Takes the name of the serial port.
SerialFactory = Callable[[str], AbstractContextManager[SerialPort]]
# Takes the path of the initramfs image and the IP address to listen on.
TftpServerFactory = Callable[[pathlib.Path, str], AbstractContextManager[object]]


class SshFlash(Protocol):  # pylint: disable=too-few-public-methods
    """The signature of `run_ssh_flash`."""

    def __call__(
        self,
        firmware_path: str,
        ap_ip: str,
        *,
        ready: threading.Event,
        abort: threading.Event,
        dryrun: bool,
    ) -> None: ...


def _open_serial_port(port: str) -> AbstractContextManager[SerialPort]:
    return serial.Serial(port=port, baudrate=BAUDRATE, timeout=30)


class FlashSession:
    """One flash run. All cancel state and lifecycle live here."""

    def __init__(
        self,
        serial_port: str,
        initramfs_path: StrPath,
        sysupgrade_path: StrPath,
        local_ip: Union[str, IPInterface],
        ap_ip: Optional[Union[str, IPInterface]] = None,
        *,
        dryrun: bool = False,
        serial_factory: Optional[SerialFactory] = None,
        tftp_server_factory: Optional[TftpServerFactory] = None,
        ssh_flash: Optional[SshFlash] = None,
    ):
        """Prepare a flash run without any network or serial access.

        `serial_factory`, `tftp_server_factory` and `ssh_flash` replace the connections
        to the outside world, for example in tests. None selects the real implementation.
        """
        self.serial_port = serial_port
        self.initramfs_path = pathlib.Path(initramfs_path)
        self.sysupgrade_path = pathlib.Path(sysupgrade_path)
        self.dryrun = dryrun

        self._serial_factory: SerialFactory = _open_serial_port if serial_factory is None else serial_factory
        self._tftp_server_factory: TftpServerFactory = (
            TftpServer if tftp_server_factory is None else tftp_server_factory
        )
        self._ssh_flash: SshFlash = run_ssh_flash if ssh_flash is None else ssh_flash

        # IP plan computed eagerly so misconfigurations surface before any thread starts.
        self.ap_ip_interface, self.local_ip_interface = setting_up_ips(local_ip, ap_ip)

        self.cancel = threading.Event()
        self.ssh_ready = threading.Event()
        self.ssh_abort = threading.Event()

    def cancel_ssh(self) -> None:
        """Tell the SSH thread to stop, and wake it if it still waits for `ssh_ready`."""
        # The order matters: the SSH thread checks ssh_abort as soon as ssh_ready is set.
        self.ssh_abort.set()
        self.ssh_ready.set()

    def cancel_run(self) -> None:
        """Tell both threads to stop. Does not wait for them."""
        self.cancel.set()
        self.cancel_ssh()

    def _run_ssh(self) -> None:
        self._ssh_flash(
            str(self.sysupgrade_path),
            str(self.ap_ip_interface.ip),
            ready=self.ssh_ready,
            abort=self.ssh_abort,
            dryrun=self.dryrun,
        )

    def _run_serial(self) -> None:
        # The serial port is opened inside the worker thread so that its lifetime
        # matches the thread's.
        with self._serial_factory(self.serial_port) as ser:
            logger.info(f"Connected to serial port {self.serial_port}")

            bootup_interrupt(ser, self.cancel)
            bootup_login(ser, self.cancel)
            bootup_login_verification(ser, self.cancel)
            model = bootup_set_boot_openwrt(ser, self.dryrun)
            boot_via_tftp(
                ser, self.local_ip_interface, self.initramfs_path.name, self.ap_ip_interface, model, self.cancel
            )
            wait_for_ramboot(ser, self.cancel)
            boot_wait_for_brlan(ser, self.cancel)
            boot_set_ips(ser, self.ap_ip_interface)
            self.ssh_ready.set()
            keep_logging_until_reboot(ser, self.cancel)

    def run(self) -> None:
        """Execute the flash. Blocks until it is complete."""
        serial_thread = threading.Thread(target=self._run_serial, name="serial", daemon=True)
        ssh_thread = threading.Thread(target=self._run_ssh, name="ssh")

        with self._tftp_server_factory(self.initramfs_path, str(self.local_ip_interface.ip)):
            try:
                serial_thread.start()
                ssh_thread.start()
                for thread in (ssh_thread, serial_thread):
                    logger.debug(f"Waiting for the {thread.name} thread")
                    # Without a timeout, join() cannot be interrupted by Ctrl-C on Windows.
                    while thread.is_alive():
                        thread.join(5)

                logger.info(
                    "All steps finished. Give the AP some time to reboot and then access it on http://192.168.1.1"
                )
            except (KeyboardInterrupt, SystemExit, SystemError):
                logger.warning("Aborting main process")
            finally:
                self.cancel_run()
