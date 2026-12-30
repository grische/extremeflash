"""Tests for `FlashSession`."""

import pytest

from extremeflash.flash_session import FlashSession


class Environment:
    """The arguments of a session."""

    def __init__(self, tmp_path):
        self.initramfs = tmp_path / "initramfs.bin"
        self.sysupgrade = tmp_path / "sysupgrade.bin"
        for path in (self.initramfs, self.sysupgrade):
            path.write_bytes(b"fake firmware")

    def session(self, **kwargs):
        return FlashSession("/dev/fakeserial", self.initramfs, self.sysupgrade, "192.168.1.70/24", **kwargs)


@pytest.fixture
def env(tmp_path):
    return Environment(tmp_path)


def test_accepts_paths_as_strings(env):
    env.initramfs = str(env.initramfs)
    env.sysupgrade = str(env.sysupgrade)
    env.session()


def test_uses_the_given_ap_ip(env):
    """Without the argument, the address would be 192.168.1.254."""
    session = env.session(ap_ip="192.168.1.50/24")
    assert str(session.ap_ip_interface) == "192.168.1.50/24"


# Cancellation


def test_cancel_ssh_sets_abort_before_ready(env, monkeypatch):
    """The SSH side stops waiting when `ready` is set and connects unless `abort` is set."""
    session = env.session()
    abort_state = []
    monkeypatch.setattr(session.ssh_ready, "set", lambda: abort_state.append(session.ssh_abort.is_set()))
    session.cancel_ssh()
    assert abort_state == [True]


def test_cancel_run_tells_both_sides_to_stop(env):
    session = env.session()
    session.cancel_run()
    assert session.cancel.is_set()
    assert session.ssh_abort.is_set()
    assert session.ssh_ready.is_set()
