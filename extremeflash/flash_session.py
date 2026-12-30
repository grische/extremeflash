"""FlashSession: one flash run with its threads, cancellation and failure handling.

`run()` starts the TFTP server, a thread for the serial conversation and a thread for
the SSH upload. It returns if the flash succeeded and raises the first failure
otherwise. The TFTP server is a context manager, so it is stopped however the run ends.

Cancellation:
  - `cancel` stops the serial thread at its next check.
  - `ssh_ready` tells the SSH thread that the AP is reachable. The SSH thread blocks
    until it is set.
  - `ssh_abort` tells the SSH thread to stop. It must be set before `ssh_ready`,
    because the SSH thread checks it as soon as `ssh_ready` is set.

Failures: a thread that fails records its exception and tells the other thread to stop.
Only the first exception is kept, because a later one can be a consequence of it. The
thread logs a warning at once, because the other thread can be inside a call that takes
minutes and cannot be interrupted. `run()` raises the exception in the main thread after
both threads have ended and the TFTP server has stopped. The threads never raise.
"""

import logging
import os
import pathlib
import threading
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Optional, Protocol, Union

import serial

from .exceptions import ConfigError, FlashError, OperationCancelled, SerialPortError
from .flash_steps import (
    OPENWRT_DEFAULT_IP,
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
        connect_timeout: float,
        banner_timeout: float,
    ) -> None: ...


def _open_serial_port(port: str) -> AbstractContextManager[SerialPort]:
    # The port timeout limits how long a blocking read can delay the reaction to
    # `cancel` when the device sends nothing.
    return serial.Serial(port=port, baudrate=BAUDRATE, timeout=1)


class FlashSession:
    """One flash run. All cancel state, failure state, and lifecycle live here."""

    # Provisional values that have not been tuned on hardware.
    DEFAULT_SSH_CONNECT_TIMEOUT = 30.0
    DEFAULT_SSH_BANNER_TIMEOUT = 15.0

    def __init__(
        self,
        serial_port: str,
        initramfs_path: StrPath,
        sysupgrade_path: StrPath,
        local_ip: Union[str, IPInterface],
        ap_ip: Optional[Union[str, IPInterface]] = None,
        *,
        dryrun: bool = False,
        ssh_connect_timeout: float = DEFAULT_SSH_CONNECT_TIMEOUT,
        ssh_banner_timeout: float = DEFAULT_SSH_BANNER_TIMEOUT,
        serial_factory: Optional[SerialFactory] = None,
        tftp_server_factory: Optional[TftpServerFactory] = None,
        ssh_flash: Optional[SshFlash] = None,
    ):
        """Prepare a flash run without any network or serial access.

        `serial_factory`, `tftp_server_factory` and `ssh_flash` replace the connections
        to the outside world, for example in tests. None selects the real implementation.

        Raises ConfigError if an image file is missing or the IP addresses are invalid.
        """
        self.serial_port = serial_port
        self.initramfs_path = pathlib.Path(initramfs_path)
        self.sysupgrade_path = pathlib.Path(sysupgrade_path)
        # The sysupgrade image is only read after the AP has booted the initramfs, which is
        # too late to notice a wrong path.
        for description, path in (("initramfs", self.initramfs_path), ("sysupgrade", self.sysupgrade_path)):
            if not os.path.isfile(path):
                raise ConfigError(f"The {description} image {path} does not exist or is not a file.")

        self.dryrun = dryrun
        self.ssh_connect_timeout = ssh_connect_timeout
        self.ssh_banner_timeout = ssh_banner_timeout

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

        self._failure: Optional[BaseException] = None
        self._failure_lock = threading.Lock()

    def cancel_ssh(self) -> None:
        """Tell the SSH thread to stop, and wake it if it still waits for `ssh_ready`."""
        # The order matters: the SSH thread checks ssh_abort as soon as ssh_ready is set.
        self.ssh_abort.set()
        self.ssh_ready.set()

    def cancel_run(self) -> None:
        """Tell both threads to stop.

        The TFTP server keeps running until `run()` leaves its context, because the
        serial thread may need a moment to react.
        """
        self.cancel.set()
        self.cancel_ssh()

    def _record_failure(self, exc: BaseException) -> None:
        """Keep `exc` as the failure of this run unless there already is one.

        Called in the thread that failed, whose name identifies the side in the log.
        """
        side = threading.current_thread().name
        with self._failure_lock:
            is_first = self._failure is None
            if is_first:
                self._failure = exc
        if is_first:
            # The message of a bug, for example a KeyError, is often useless without its type.
            reason = str(exc) if isinstance(exc, FlashError) else repr(exc)
            logger.warning(f"Stopping the other side, because the {side} side failed: {reason}")
        else:
            logger.debug(f"The {side} side failed after the first failure", exc_info=exc)

    def _run_thread(
        self, work: Callable[[], None], cancelled: threading.Event, stop_other_thread: Callable[[], None]
    ) -> None:
        """Run `work` as the body of a thread. Record its failure instead of raising it.

        `cancelled` is the event that tells `work` to stop.
        """
        try:
            work()
        except BaseException as exc:  # pylint: disable=broad-exception-caught
            # OperationCancelled is the expected way to stop if this thread was told to stop.
            # Otherwise it is a bug in `work`.
            if not (isinstance(exc, OperationCancelled) and cancelled.is_set()):
                self._record_failure(exc)
            stop_other_thread()

    def _run_ssh(self) -> None:
        self._ssh_flash(
            str(self.sysupgrade_path),
            str(self.ap_ip_interface.ip),
            ready=self.ssh_ready,
            abort=self.ssh_abort,
            dryrun=self.dryrun,
            connect_timeout=self.ssh_connect_timeout,
            banner_timeout=self.ssh_banner_timeout,
        )

    def _run_serial(self) -> None:
        """Run the serial conversation. Raises SerialPortError if the port itself fails."""
        try:
            self._flash_over_serial()
        except FlashError:  # pylint: disable=try-except-raise
            # SerialTimeoutError is also an OSError, but the port still works in that case.
            raise
        except OSError as exc:
            # pyserial raises SerialException, a subclass of OSError, or on POSIX a plain
            # OSError from `in_waiting`, for example if the adapter was unplugged.
            raise SerialPortError(f"The serial port {self.serial_port} failed: {exc}") from exc

    def _flash_over_serial(self) -> None:
        # The serial port is opened inside the worker thread so that its lifetime
        # matches the thread's.
        with self._serial_factory(self.serial_port) as ser:
            logger.info(f"Connected to serial port {self.serial_port}")

            bootup_interrupt(ser, self.cancel)
            bootup_login(ser, self.cancel)
            bootup_login_verification(ser, self.cancel)
            model = bootup_set_boot_openwrt(ser, self.cancel, self.dryrun)
            boot_via_tftp(
                ser, self.local_ip_interface, self.initramfs_path.name, self.ap_ip_interface, model, self.cancel
            )
            wait_for_ramboot(ser, self.cancel)
            boot_wait_for_brlan(ser, self.cancel)
            boot_set_ips(ser, self.ap_ip_interface, self.cancel)
            self.ssh_ready.set()
            keep_logging_until_reboot(ser, self.cancel)

    def run(self) -> None:
        """Execute the flash. Blocks until it is complete.

        Raises the first failure of either thread. If the main thread is interrupted, for
        example by Ctrl-C, both threads are told to stop and the exception is re-raised.
        """
        # Daemon threads do not block the interpreter exit if a call in them hangs.
        serial_thread = threading.Thread(
            target=self._run_thread, args=(self._run_serial, self.cancel, self.cancel_ssh), name="serial", daemon=True
        )
        ssh_thread = threading.Thread(
            target=self._run_thread, args=(self._run_ssh, self.ssh_abort, self.cancel_run), name="ssh", daemon=True
        )

        with self._tftp_server_factory(self.initramfs_path, str(self.local_ip_interface.ip)):
            try:
                serial_thread.start()
                ssh_thread.start()
                for thread in (ssh_thread, serial_thread):
                    logger.debug(f"Waiting for the {thread.name} thread")
                    # Without a timeout, join() cannot be interrupted by Ctrl-C on Windows.
                    while thread.is_alive():
                        thread.join(5)
            except BaseException:
                logger.warning("Aborting the flash")
                self.cancel_run()
                for thread in (serial_thread, ssh_thread):
                    if thread.is_alive():
                        thread.join(2)
                raise

            # Both threads have ended, so a later cancel_run() has no effect on this run.
            cancelled = self.cancel.is_set()

            # Stopping the TFTP server takes several seconds. Report the success before that,
            # so that the user sees it even if Ctrl-C interrupts the wait.
            if self._failure is None and not cancelled:
                if self.dryrun:
                    logger.info(
                        "Dry run finished. No persistent change was made. The AP reboots into its previous firmware."
                    )
                else:
                    logger.info(
                        "All steps finished. "
                        f"Give the AP some time to reboot and then access it on http://{OPENWRT_DEFAULT_IP}"
                    )

        if self._failure is not None:
            raise self._failure
        if cancelled:
            raise OperationCancelled("the flash was cancelled")
