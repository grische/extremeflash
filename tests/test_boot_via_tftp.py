"""Tests that pin the bytes `boot_via_tftp` sends for each supported model.

AP3710, AP3825 and AP3935 are compared with the fixtures under `tests/fixtures/`,
which `tests/_capture_golden.py` writes. The AP3715 sequence is written out here.
"""

import ipaddress
from pathlib import Path

import pytest

from extremeflash.flash_steps import boot_via_tftp
from extremeflash.helpers import event_keep_serial_active
from extremeflash.models import SUPPORTED_MODELS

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
    model = next(m for m in SUPPORTED_MODELS if m.name == model_name)
    boot_via_tftp(fake, tftp_ip, "openwrt-initramfs.bin", new_ap_ip, model)
    return b"".join(fake.writes)


@pytest.mark.parametrize("model_name", ["AP3710", "AP3825", "AP3935"])
def test_byte_sequence_matches_golden(model_name):
    expected = (FIXTURES_DIR / f"boot_via_tftp_{model_name}.bytes").read_bytes()
    actual = _drive_boot_via_tftp(model_name)
    assert actual == expected, f"byte stream regression for {model_name}"


def test_ap3715_byte_sequence():
    actual = _drive_boot_via_tftp("AP3715")
    expected = (
        b"setenv ipaddr 192.168.1.254\n"
        b"setenv netmask 255.255.255.0\n"
        b"setenv serverip 192.168.1.70\n"
        b"setenv gatewayip 192.168.1.70\n"
        b"tftpboot 0x2000000 192.168.1.70:openwrt-initramfs.bin\n"
        b"bootm\n"
    )
    assert actual == expected
