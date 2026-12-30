"""Test doubles for hardware/IO dependencies."""

import threading
import time
from collections import deque


class FakeSerial:
    """Implementation of the `SerialPort` protocol backed by a scripted byte stream.

    Byte semantics:
      - `write(b)` appends to `self.writes` (a list of bytes); never blocks. If `responses`
         has an entry for `b`, that entry is injected as the answer of the device.
      - `read(n)` drains up to n bytes from the head of the scripted-chunk queue. If the
         queue is empty and `self.timeout` is set, it sleeps `min(timeout, 0.05)` then returns b"".
      - `readline()` accumulates bytes from the queue until a `\\n` is seen, the queue is
         exhausted, or `self.timeout` elapses (real wall-clock).
      - `in_waiting` returns the count of bytes currently buffered.
      - `inject(b)` appends `b` to the queue mid-test (e.g., from another thread).
      - `in_waiting`, `read()` and `readline()` raise AssertionError after MAX_EMPTY_READS
         results without data. A loop that misses its end then fails its test instead of
         hanging. This needs a replaced `time.sleep`, because real sleeps take too long.
    """

    # Far more than a passing test needs. With a clock that advances by 10 ms per read, this
    # limit corresponds to 200 s.
    MAX_EMPTY_READS = 20000

    def __init__(self, scripted_chunks=None, timeout=None, name="/dev/fakeserial", responses=None):
        self._buffer = deque()
        if scripted_chunks:
            for chunk in scripted_chunks:
                self._buffer.append(chunk)
        self.timeout = timeout
        self.name = name
        self.responses = responses or {}
        self.writes: list[bytes] = []
        self.closed = False
        self._empty_reads = 0

    def _count_empty_read(self) -> None:
        self._empty_reads += 1
        assert self._empty_reads <= self.MAX_EMPTY_READS, "the code under test does not stop reading"

    def write(self, b: bytes) -> int:
        self.writes.append(b)
        if b in self.responses:
            self.inject(self.responses[b])
        return len(b)

    def read(self, n: int) -> bytes:
        if not self._buffer:
            self._count_empty_read()
            if self.timeout is not None:
                time.sleep(min(self.timeout, 0.05))
            return b""
        out = bytearray()
        while self._buffer and len(out) < n:
            chunk = self._buffer.popleft()
            take = min(len(chunk), n - len(out))
            out.extend(chunk[:take])
            if take < len(chunk):
                self._buffer.appendleft(chunk[take:])
        return bytes(out)

    def readline(self) -> bytes:
        line = self._readline()
        if not line:
            self._count_empty_read()
        return line

    def _readline(self) -> bytes:
        deadline = None if self.timeout is None else time.monotonic() + self.timeout
        out = bytearray()
        while True:
            while self._buffer and self._buffer[0]:
                chunk = self._buffer.popleft()
                nl_idx = chunk.find(b"\n")
                if nl_idx >= 0:
                    out.extend(chunk[: nl_idx + 1])
                    if nl_idx + 1 < len(chunk):
                        self._buffer.appendleft(chunk[nl_idx + 1 :])
                    return bytes(out)
                out.extend(chunk)
            if deadline is None:
                return bytes(out)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return bytes(out)
            time.sleep(min(remaining, 0.01))

    @property
    def in_waiting(self) -> int:
        length = self._available()
        if length == 0:
            self._count_empty_read()
        return length

    def _available(self) -> int:
        return sum(len(c) for c in self._buffer)

    def inject(self, b: bytes) -> None:
        self._buffer.append(b)

    def close(self) -> None:
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()


class ChunkedSerial(FakeSerial):
    """FakeSerial that receives each scripted chunk only after the previous one was read.

    `in_waiting` of a real port often covers only a part of the output that is on its way.
    """

    def _available(self) -> int:
        return len(self._buffer[0]) if self._buffer else 0


class CancelAfterChecks(threading.Event):
    """A `cancel` event that becomes set after `limit` checks.

    Some steps have no time limit. With this event, such a step raises OperationCancelled
    if it misses the output that ends it. With a plain Event it would never return.
    """

    def __init__(self, limit=1000):
        super().__init__()
        self._checks_left = limit

    def is_set(self) -> bool:
        if self._checks_left == 0:
            self.set()
        else:
            self._checks_left -= 1
        return super().is_set()
