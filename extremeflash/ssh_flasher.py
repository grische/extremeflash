"""Upload the sysupgrade image over SSH and run sysupgrade."""

import logging
import threading

import paramiko
import scp

from .exceptions import OperationCancelled

logger = logging.getLogger(__name__)


def run_ssh_flash(
    firmware_path: str,
    ap_ip: str,
    *,
    ready: threading.Event,
    abort: threading.Event,
    dryrun: bool,
) -> None:
    """Wait for `ready`, then upload the sysupgrade image via SCP and run it.

    To cancel a waiting call, set `abort` before `ready`, because `abort` is checked as
    soon as `ready` is set.

    A normal return means that the sysupgrade command was run.

    Raises OperationCancelled if `abort` was set before the connection.
    """
    logger.info("SSH waiting for ready signal.")
    ready.wait()
    if abort.is_set():
        raise OperationCancelled("abort set before the SSH connection")
    logger.info("SSH Starting")
    with paramiko.Transport(ap_ip) as transport:
        transport.connect()  # ignoring all security
        transport.auth_none("root")  # password-less login

        firmware_target_path = "/tmp/firmware.bin"

        # Basic OpenWRT only supports SCP, not SFTP
        with scp.SCPClient(transport) as scp_client:
            scp_client.put(firmware_path, firmware_target_path)

        with transport.open_session() as chan:
            sysupgrade_command = "sysupgrade -n " + firmware_target_path
            if dryrun:
                logger.info("dryrun: running sysupgrade with test and rebooting")
                sysupgrade_command = sysupgrade_command.replace("sysupgrade", "sysupgrade --test")
                sysupgrade_command = sysupgrade_command + " && reboot"
            logger.debug(f"Running remote: {sysupgrade_command}")
            stdout = chan.makefile("r")
            stderr = chan.makefile_stderr("r")

            chan.exec_command(sysupgrade_command)
            sysupgrade_stdout = stdout.read().decode()
            sysupgrade_stderr = stderr.read().decode()
            logger.debug("sysupgrade stdout: %s", sysupgrade_stdout)
            logger.debug("sysupgrade stderr: %s", sysupgrade_stderr)

            # sysupgrade prints to stderr by default
            if "Commencing upgrade" in sysupgrade_stderr:
                logger.info("Flashing in progress...")
        logger.debug("Closing SSH session.")
