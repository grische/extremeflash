"""Command line interface: argument parsing, logging setup and exit codes.

Exit codes: 0 if the flash succeeded, 1 if it failed with a FlashError, 2 if the
arguments are invalid (from argparse), and 130 if the user pressed Ctrl-C.
"""

import argparse
import ipaddress
import logging
import sys
from collections.abc import Sequence
from typing import Optional

import serial

from .exceptions import ConfigError, FlashError, SerialPortError
from .flash_session import FlashSession
from .serial_console import BAUDRATE

logger = logging.getLogger(__name__)


def _probe_serial_port(port: str) -> None:
    """Open and close `port`. Raises OSError, usually a SerialException, if that fails."""
    # Use `with` so the probe-open closes its file descriptor immediately.
    with serial.Serial(port=port, baudrate=BAUDRATE, timeout=5):
        pass


def check_serial_port(port: str) -> str:
    """Return `port` if it can be opened. Used as the argparse type of `--port`."""
    try:
        _probe_serial_port(port)
    except OSError as exc:
        # argparse prints the message of this exception type as a usage error.
        raise argparse.ArgumentTypeError(f"cannot open the serial port {port}: {exc}") from exc
    return port


def find_serial_port() -> str:
    """Return the first common serial port that exists.

    Raises SerialPortError if that port cannot be opened, for example because the user
    has no permission, and ConfigError if none of the ports exists.
    """
    common_serial_ports = [
        "/dev/ttyUSB1",
        "/dev/ttyUSB0",
        "COM4",
        "COM3",
        "COM2",
        "COM1",  # COM1 needs to be last as it usually always exists
    ]
    for potential_serial_port in common_serial_ports:
        try:
            _probe_serial_port(potential_serial_port)
            return potential_serial_port
        except OSError as e:
            if "FileNotFoundError" in str(e) or "No such file or directory" in str(  # Windows
                e
            ):  # Linux: [Errno 2] No such file or directory: "/dev/tty.."
                logger.debug(f"Failed to access {potential_serial_port}.")
                continue
            raise SerialPortError(f"Cannot open the serial port {potential_serial_port}: {e}") from e
    raise ConfigError(f"No valid accessible port found in {common_serial_ports}")


def _create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ExtremeFlash", description="This tool helps flashing Extreme Networks or Enterasys access points"
    )

    parser_group_force = parser.add_mutually_exclusive_group()
    parser_group_force.add_argument(
        "-d", "--dryrun", action="store_true", help="Skip all steps that would make persistent changes"
    )
    # parser_group_force.add_argument("-f", "--force", action="store_true",
    #                                 help="Ignore any safeguards. WARNING: This can be destructive.")

    parser.add_argument("-v", "--verbose", "--debug", action="store_true", help="Enable debugging output")
    parser.add_argument(
        "-p",
        "--port",
        action="store",
        type=check_serial_port,
        help="The serial port to use to communicate with the access point",
        required=False,
    )
    parser.add_argument(
        "-i",
        "--initramfs",
        action="store",
        type=str,
        help="The path to the initramfs for the access point",
        required=True,
    )
    parser.add_argument(
        "-j",
        "--image",
        action="store",
        type=str,
        help="The path to the image that should be flashed on the access point",
        required=True,
    )
    parser.add_argument(
        "--local-ip",
        action="store",
        type=ipaddress.ip_interface,
        help="The IP of a local interface that will run TFTP and communicate with the access point",
        required=True,
    )
    parser.add_argument(
        "--ap-ip",
        action="store",
        type=ipaddress.ip_interface,
        help="The (temporary) IP of the access point to communicate with. Defaults to broadcast ip-1.",
        required=False,
    )
    # Existing scripts still pass this option. argparse only supports `deprecated=True` in
    # Python 3.13 and later, so main() logs the warning.
    parser.add_argument(
        "-m",
        "--model",
        action="store",
        type=str,
        help="Deprecated: this option has no effect, because the model is detected automatically",
        required=False,
    )

    return parser


def _configure_logging(verbose: bool) -> None:
    loglevel = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=loglevel)
    logging.getLogger("tftpy").setLevel(max(loglevel, logging.WARNING))  # tftpy is very spammy
    # paramiko logs the traceback of a failed connection at error level and then raises the
    # exception. The CLI reports it as SshFlashError, so the normal output omits paramiko's
    # copy. --verbose shows paramiko's own log.
    logging.getLogger("paramiko.transport").setLevel(logging.DEBUG if verbose else logging.CRITICAL)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the command line tool and return its exit code.

    `argv` defaults to the arguments of the process. An exception that is neither a
    FlashError nor a KeyboardInterrupt is a bug and propagates with its traceback.
    """
    args = _create_parser().parse_args(argv)
    _configure_logging(args.verbose)
    if args.model is not None:
        logger.warning(
            "The option -m/--model is deprecated and will be removed in a future release. "
            "It has no effect, because the model is detected automatically."
        )

    try:
        session = FlashSession(
            args.port or find_serial_port(),
            args.initramfs,
            args.image,
            args.local_ip,
            args.ap_ip,
            dryrun=args.dryrun,
        )
        session.run()
    except FlashError as exc:
        logger.error(str(exc))
        logger.debug("The error was raised here:", exc_info=True)
        return 1
    except KeyboardInterrupt:
        logger.warning("Aborted by the user")
        return 130
    return 0


def run() -> None:
    """Entry point of the `extremeflash` command."""
    sys.exit(main())


if __name__ == "__main__":
    run()
