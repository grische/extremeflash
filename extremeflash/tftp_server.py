"""TFTP server that offers a single file for the duration of one flash."""

import errno
import logging
import os
import tempfile
import time
from pathlib import Path
from shutil import copyfile
from threading import Thread
from typing import Optional, Union

import tftpy

from .exceptions import TftpServerError

logger = logging.getLogger(__name__)


def _bind_error_hint(error: Optional[Exception]) -> str:
    """Return a likely cause of `error` to append to its message, or an empty string."""
    if isinstance(error, PermissionError):
        return ". Binding a port below 1024 usually requires root or CAP_NET_BIND_SERVICE"
    if isinstance(error, OSError) and error.errno == errno.EADDRNOTAVAIL:
        return (
            ". No local network interface has this address. Some network managers also remove a static "
            "address while the link is down, for example because the access point has no power yet"
        )
    return ""


class TftpServer:
    """Serve one file over TFTP from a background thread.

    The file is copied to a temporary directory, so that no other file is offered.
    Use the server as a context manager, or call `start()` and `stop()`.
    """

    # Binding a UDP socket takes milliseconds. The limit only prevents an endless wait.
    STARTUP_TIMEOUT = 5.0
    # tftpy notices a stop request when its select() call returns, which takes up to 5 s.
    STOP_TIMEOUT = 6.0

    def __init__(self, filepath: Union[str, "os.PathLike[str]"], listenip: str = "0.0.0.0", port: int = 69):
        self.filepath = Path(filepath)
        self.listenip = listenip
        self.port = port
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._server: Optional[tftpy.TftpServer] = None
        self._thread: Optional[Thread] = None
        self._error: Optional[Exception] = None
        self._listen_port: Optional[int] = None

    @property
    def listen_port(self) -> Optional[int]:
        """The port that `start()` has bound, or None before `start()` and after `stop()`.

        It differs from `port` if that is 0. It does not show whether the server still
        works: the value remains until `stop()`, even if the server fails before that.
        """
        return self._listen_port

    def start(self) -> None:
        """Start the server and return as soon as it accepts requests.

        With port 0 the operating system selects a free port, which `listen_port` returns.

        Raises TftpServerError if the server cannot be started.
        """
        if self._thread is not None:
            raise RuntimeError("the TFTP server was already started")
        try:
            self._prepare_directory()
            self._start_listening()
        except BaseException:
            # __exit__ does not run if __enter__ raises.
            self.stop(now=True)
            raise

    def _prepare_directory(self) -> None:
        try:
            # The directory outlives this function. stop() removes it.
            self._tmpdir = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
            copyfile(self.filepath, Path(self._tmpdir.name) / self.filepath.name)
        except OSError as exc:
            raise TftpServerError(f"Unable to provide {self.filepath} over TFTP: {exc}") from exc
        self._server = tftpy.TftpServer(self._tmpdir.name)

    def _start_listening(self) -> None:
        assert self._server is not None
        address = f"{self.listenip}:{self.port}"
        logger.info(f"Starting TFTP server on {address} for {self.filepath}")
        self._error = None
        self._thread = Thread(target=self._listen, args=[self._server], daemon=True)
        self._thread.start()

        # tftpy sets is_running after the socket is bound. If binding fails, the thread
        # ends without setting it.
        deadline = time.monotonic() + self.STARTUP_TIMEOUT
        while not self._server.is_running.wait(0.05):
            if not self._thread.is_alive():
                raise TftpServerError(
                    f"The TFTP server cannot listen on {address}: {self._error}{_bind_error_hint(self._error)}"
                ) from self._error
            if time.monotonic() >= deadline:
                raise TftpServerError(
                    f"The TFTP server cannot listen on {address}: not ready after {self.STARTUP_TIMEOUT} s"
                )
        self._listen_port = self._server.listenport

    def _listen(self, server: tftpy.TftpServer) -> None:
        """Thread target. Keeps the exception for start() instead of printing a traceback."""
        try:
            server.listen(self.listenip, self.port)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            self._error = exc
            # tftpy only closes its socket after a requested stop. It is None if it was not created.
            if server.sock is not None:
                server.sock.close()
            if server.is_running.is_set():
                # start() has already returned, so nobody else reports this error.
                logger.exception("The TFTP server stopped unexpectedly")

    def stop(self, now: bool = False) -> None:
        """Stop the server and remove the temporary directory.

        With `now=False` running transfers are completed first, as long as they finish
        within STOP_TIMEOUT. With `now=True` they are dropped. In both cases the call can
        take several seconds, because tftpy only checks for the request between two
        select() calls.

        Does nothing if the server is not running.
        """
        thread, self._thread = self._thread, None
        server, self._server = self._server, None
        tmpdir, self._tmpdir = self._tmpdir, None
        self._listen_port = None
        try:
            if server is not None and thread is not None and thread.is_alive():
                server.stop(now=now)
                thread.join(self.STOP_TIMEOUT)
                if thread.is_alive():
                    logger.warning("The TFTP server did not stop in time")
        finally:
            if tmpdir is not None:
                try:
                    tmpdir.cleanup()
                except OSError as exc:
                    # A leftover copy of the image is harmless. An exception from here would
                    # leave __exit__ and hide the outcome of the flash.
                    logger.warning(f"Unable to remove the temporary directory {tmpdir.name}: {exc}")

    def __enter__(self) -> "TftpServer":
        self.start()
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        # Drop running transfers. After a successful flash there are none, and after a
        # failure their result is no longer needed.
        self.stop(now=True)
