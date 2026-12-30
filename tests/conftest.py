"""Shared pytest configuration and fixtures."""

import time

import pytest


@pytest.fixture
def virtual_time(monkeypatch):
    """Let time pass only in time.sleep(), so that a time limit elapses at once.

    Use a FakeSerial with a timeout. Without one, a read of missing output takes no time and
    the limit never elapses.
    """
    now = 0.0

    def sleep(seconds):
        nonlocal now
        now += seconds

    monkeypatch.setattr(time, "sleep", sleep)
    monkeypatch.setattr(time, "monotonic", lambda: now)
