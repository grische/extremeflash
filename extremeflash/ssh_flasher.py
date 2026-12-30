"""Upload the sysupgrade image over SSH and run sysupgrade."""

import logging

import paramiko
import scp

from .helpers import event_abort_ssh, event_ssh_ready

logger = logging.getLogger(__name__)


def start_ssh(sysupgrade_firmware_path: str, ap_ip: str = "192.168.1.1", dryrun: bool = False):
    logger.info("SSH waiting for ready signal.")
    event_ssh_ready.wait()
    if event_abort_ssh.is_set():
        return
    logger.info("SSH Starting")
    with paramiko.Transport(ap_ip) as transport:
        transport.connect()  # ignoring all security
        transport.auth_none("root")  # password-less login

        firmware_target_path = "/tmp/firmware.bin"

        # Basic OpenWRT only supports SCP, not SFTP
        with scp.SCPClient(transport) as scp_client:
            scp_client.put(sysupgrade_firmware_path, firmware_target_path)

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
