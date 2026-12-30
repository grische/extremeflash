"""TFTP server that offers a single file for the duration of one flash."""

import logging
import os
import tempfile
from pathlib import Path
from shutil import copyfile
from threading import Thread
from typing import Optional, Union

import tftpy

logger = logging.getLogger(__name__)


class TftpServer:
    """Serve one file over TFTP from a background thread.

    The file is copied to a temporary directory, so that no other file is offered.
    Use the server as a context manager, or call `start()` and `stop()`.
    """

    # tftpy notices a stop request when its select() call returns, which takes up to 5 s.
    STOP_TIMEOUT = 6.0

    def __init__(self, filepath: Union[str, "os.PathLike[str]"], listenip: str = "0.0.0.0", port: int = 69):
        self.filepath = Path(filepath)
        self.listenip = listenip
        self.port = port
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._server: Optional[tftpy.TftpServer] = None
        self._thread: Optional[Thread] = None

    def start(self) -> None:
        """Start the server in a background thread."""
        if self._thread is not None:
            raise RuntimeError("the TFTP server was already started")
        try:
            # The directory outlives this function. stop() removes it.
            self._tmpdir = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
            copyfile(self.filepath, Path(self._tmpdir.name) / self.filepath.name)
            self._server = tftpy.TftpServer(self._tmpdir.name)
            logger.info(f"Starting TFTP server on {self.listenip}:{self.port} for {self.filepath}")
            self._thread = Thread(target=self._server.listen, args=[self.listenip, self.port], daemon=True)
            self._thread.start()
        except BaseException:
            # __exit__ does not run if __enter__ raises.
            self.stop(now=True)
            raise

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
