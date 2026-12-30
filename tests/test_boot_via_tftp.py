"""Tests that pin the bytes `boot_via_tftp` sends for each supported model.

They are compared with the fixtures under `tests/fixtures/`, which
`tests/_capture_golden.py` writes.
"""

import ipaddress
from pathlib import Path

import pytest

from extremeflash.helpers import event_keep_serial_active
from extremeflash.ws import boot_via_tftp

from .fakes import FakeSerial

FIXTURES_DIR = Path(__file__).parent / "fixtures"

pytestmark = pytest.mark.usefixtures("virtual_time")


@pytest.fixture(autouse=True)
def serial_active():
    """Without this event, the steps stop before they read anything."""
    event_keep_serial_active.set()
    yield
    event_keep_serial_active.clear()


def _drive_boot_via_tftp(model_name: str) -> bytes:
    fake = FakeSerial(timeout=0.01)
    placeholder = b"\r\n"
    for _ in range(5):
        fake.inject(placeholder)
    fake.inject(b"Bytes transferred = 6291456 (600000 hex)\r\n")
    for _ in range(20):
        fake.inject(placeholder)
    tftp_ip = ipaddress.ip_interface("192.168.1.70/24")
    new_ap_ip = ipaddress.ip_interface("192.168.1.254/24")
    boot_via_tftp(fake, tftp_ip, "openwrt-initramfs.bin", new_ap_ip, model_name)
    return b"".join(fake.writes)


@pytest.mark.parametrize("model_name", ["AP3710", "AP3825", "AP3935"])
def test_byte_sequence_matches_golden(model_name):
    expected = (FIXTURES_DIR / f"boot_via_tftp_{model_name}.bytes").read_bytes()
    actual = _drive_boot_via_tftp(model_name)
    assert actual == expected, f"byte stream regression for {model_name}"
