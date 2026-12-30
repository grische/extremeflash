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
"""This tool allows flashing Enterasys WS-AP3710i access points fully automatically, using OpenWRT's initramfs image."""

import logging
from threading import Event

logger = logging.getLogger(__name__)

DRYRUN = False
#
#  What this tool actually does
#
# 1. It will start a "TFTP server thread" on the `local_ip` on port `69`.
# 2. Starting a "serial thread" to watch and interact with the serial console.
#    First, it will interrupt the U-Boot boot process, set boot parameters for TFTP and execute the TFTP boot using
#    the initramfs-kernel.bin file.
# 3. Once the serial thread identified that the TFTP boot succeeded, an "SSH Thread" will establish an SSH connection
#    and upload the sysupgrade.bin file, run sysupgrade to install it and then terminate
# 4. In the meanwhile, the "serial thread" will watch for a message that flashing was successful and that the reboot was
#    initiated and then terminate.
# 5. In the meanwhile the main programm will wait for SSH and Serial threads to terminate and then stop the TFTP server
#
# Main Thread: .....................................................................................................
# |  |  |                                                                                           (join) /     |  \
# \  \  \_ SSH Thread: halt ....................................... resume: upload file + flash it + terminate   |   \
#  \  \                                                        (event) /                                 (join) /     \
#   \  \_ Serial Thread: Interrupt U-Boot .. Boot TFTP .. Wait for br-lan .. Wait for flash + reboot .. terminate      |
#    \                                                                                                          (stop) |
#     \_ TFTP Server Thread: ................................................................................. terminate


# TODO: these global events might need a better location
event_keep_serial_active = Event()
event_abort_ssh = Event()
event_ssh_ready = Event()


def post_cleanup(tftp_server, ssh_thread, serial_thread):
    if ssh_thread and ssh_thread.is_alive():
        logger.info("Stopping SSH thread")
        event_abort_ssh.set()
        event_ssh_ready.set()
    if serial_thread and serial_thread.is_alive():
        logger.info("Stopping Serial thread")
        event_keep_serial_active.clear()

    if tftp_server and tftp_server.is_alive():
        logger.debug("Stopping TFTP server.")
        tftp_server.stop()  # set now=True to force shutdown
