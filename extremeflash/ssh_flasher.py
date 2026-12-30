"""SSH-based sysupgrade upload + remote-exec.

Cancellation: `run_ssh_flash` checks `abort` before it connects, between two attempts to
connect, after the login and after the upload. A call that is already running is not
interrupted, because neither `socket.create_connection` nor paramiko and scp offer a way to
do that. An attempt to connect ends after CONNECT_ATTEMPT_TIMEOUT at the latest, but this is
a timeout and not a reaction to `abort`. Run this function in a daemon thread, so that a
hanging call does not block interpreter exit.
"""

import logging
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

import paramiko
import scp

from .exceptions import OperationCancelled, SshFlashError

logger = logging.getLogger(__name__)

# Time limit of one attempt to connect, in seconds.
CONNECT_ATTEMPT_TIMEOUT = 5.0
# Pause between two attempts to connect, in seconds.
CONNECT_RETRY_DELAY = 1.0


@contextmanager
def _ssh_stage(ap_ip: str, stage: str) -> Iterator[None]:
    """Convert the expected errors of one stage into an SshFlashError naming the stage.

    paramiko raises a plain EOFError if the AP closes the connection during the handshake.
    """
    try:
        yield
    except (OSError, EOFError, paramiko.SSHException, scp.SCPException) as exc:
        reason = str(exc) or type(exc).__name__
        raise SshFlashError(f"{stage} failed on {ap_ip}: {reason}") from exc


def _connect(ap_ip: str, abort: threading.Event, timeout: float) -> socket.socket:
    """Connect to the SSH port of the AP. Try again for `timeout` seconds if that fails.

    The link of the AP can go down for a few seconds after OpenWrt has started. The operating
    system can report this at once as an unreachable host.

    An attempt that starts just before `timeout` elapses can end up to
    CONNECT_ATTEMPT_TIMEOUT later.

    Raises:
      OperationCancelled: `abort` was set after a failed attempt.
      OSError: the last attempt failed.
    """
    deadline = time.monotonic() + timeout
    while True:
        try:
            return socket.create_connection((ap_ip, 22), timeout=min(CONNECT_ATTEMPT_TIMEOUT, timeout))
        except OSError as exc:
            logger.info(f"SSH port of {ap_ip} is not reachable: {exc}")
            if abort.wait(CONNECT_RETRY_DELAY):
                raise OperationCancelled("abort set while connecting to the SSH port") from exc
            if time.monotonic() >= deadline:
                raise


def run_ssh_flash(
    firmware_path: str,
    ap_ip: str,
    *,
    ready: threading.Event,
    abort: threading.Event,
    dryrun: bool,
    connect_timeout: float,
    banner_timeout: float,
) -> None:
    """Wait for `ready`, then upload the sysupgrade image via SCP and run it.

    To cancel a waiting call, set `abort` before `ready`, because `abort` is checked as
    soon as `ready` is set.

    `connect_timeout` limits how long failed attempts to connect are repeated. Later steps
    are not repeated.

    A normal return means that the sysupgrade command was run.

    Raises:
      OperationCancelled: `abort` was set at one of the checks.
      SshFlashError: connecting, uploading or running sysupgrade failed.
    """
    logger.info("SSH waiting for ready signal.")
    ready.wait()
    if abort.is_set():
        raise OperationCancelled("abort set before the SSH connection")
    logger.info("SSH Starting")

    with _ssh_stage(ap_ip, "SSH connection"):
        sock = _connect(ap_ip, abort, connect_timeout)

    # `sock` is a context manager of its own because Transport.close() does not close
    # the socket if the transport was never started.
    with sock, _ssh_stage(ap_ip, "SSH session"), paramiko.Transport(sock) as transport:
        with _ssh_stage(ap_ip, "SSH login"):
            transport.banner_timeout = banner_timeout
            transport.connect()  # ignoring all security
            transport.auth_none("root")  # password-less login

        if abort.is_set():
            raise OperationCancelled("abort set before the firmware upload")

        firmware_target_path = "/tmp/firmware.bin"

        # Basic OpenWRT only supports SCP, not SFTP
        with _ssh_stage(ap_ip, "Firmware upload"), scp.SCPClient(transport) as scp_client:
            scp_client.put(firmware_path, firmware_target_path)

        if abort.is_set():
            raise OperationCancelled("abort set before sysupgrade")

        with _ssh_stage(ap_ip, "Running sysupgrade"), transport.open_session() as chan:
            sysupgrade_command = "sysupgrade -n " + firmware_target_path
            if dryrun:
                logger.info("dryrun: running sysupgrade with test and rebooting")
                sysupgrade_command = sysupgrade_command.replace("sysupgrade", "sysupgrade --test")
                sysupgrade_command = sysupgrade_command + " && reboot"
            logger.debug(f"Running remote: {sysupgrade_command}")
            stdout = chan.makefile("r")
            stderr = chan.makefile_stderr("r")

            chan.exec_command(sysupgrade_command)
            sysupgrade_stdout = stdout.read().decode(errors="backslashreplace")
            sysupgrade_stderr = stderr.read().decode(errors="backslashreplace")
            logger.debug("sysupgrade stdout: %s", sysupgrade_stdout)
            logger.debug("sysupgrade stderr: %s", sysupgrade_stderr)

            # sysupgrade prints to stderr by default
            if "Commencing upgrade" in sysupgrade_stderr:
                logger.info("Flashing in progress...")
        logger.debug("Closing SSH session.")
