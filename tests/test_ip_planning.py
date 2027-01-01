"""Unit tests for IP planning helpers (`setting_up_ips`, `ip_address_fix_prefix`)."""

import ipaddress
import logging

import pytest

from extremeflash.exceptions import ConfigError
from extremeflash.ip_planning import ip_address_fix_prefix, setting_up_ips


def test_setting_up_ips_ipv4_with_prefix():
    ap, local = setting_up_ips("192.168.1.70/24")
    assert local.ip == ipaddress.IPv4Address("192.168.1.70")
    assert local.network.prefixlen == 24
    assert ap.ip == ipaddress.IPv4Address("192.168.1.254")  # broadcast - 1
    assert ap.network.prefixlen == 24


def test_setting_up_ips_ipv4_no_prefix_assumes_24(caplog):
    ap, local = setting_up_ips("192.168.1.70")
    assert local.network.prefixlen == 24
    assert ap.ip == ipaddress.IPv4Address("192.168.1.254")
    message = "Received too small network prefix 32 for 192.168.1.70/32. Assuming 192.168.1.70/24."
    assert caplog.record_tuples == [("extremeflash.ip_planning", logging.WARNING, message)]


def test_setting_up_ips_ipv6_no_prefix_assumes_64():
    ap, local = setting_up_ips("2001:db8::1")
    assert local.network.prefixlen == 64


def test_setting_up_ips_explicit_ap_ip():
    ap, local = setting_up_ips("192.168.1.70/24", "192.168.1.50/24")
    assert ap.ip == ipaddress.IPv4Address("192.168.1.50")


def test_setting_up_ips_explicit_ap_ip_no_prefix_assumes_24():
    """A /32 would give the access point the netmask 255.255.255.255."""
    ap, local = setting_up_ips("192.168.1.70/24", "192.168.1.50")
    assert str(ap) == "192.168.1.50/24"


def test_setting_up_ips_accepts_interface_objects():
    ap, local = setting_up_ips(ipaddress.ip_interface("192.168.1.70/24"), ipaddress.ip_interface("192.168.1.50/24"))
    assert str(ap) == "192.168.1.50/24"
    assert str(local) == "192.168.1.70/24"


def test_setting_up_ips_invalid_address_raises():
    with pytest.raises(ConfigError, match="not-an-ip"):
        setting_up_ips("not-an-ip")


@pytest.mark.parametrize("ap_ip", ["192.168.1.50/24", "192.168.1.50/25"])
def test_setting_up_ips_collision_raises(ap_ip):
    """Two devices cannot share an address, even if their prefixes differ."""
    with pytest.raises(ConfigError, match="identical"):
        setting_up_ips("192.168.1.50/24", ap_ip)


def test_ip_address_fix_prefix_too_small_raises():
    iface = ipaddress.ip_interface("192.168.1.0/31")
    with pytest.raises(ConfigError, match="Too small IP prefix"):
        ip_address_fix_prefix(iface)


def test_ip_address_fix_prefix_passthrough_when_already_sized():
    iface = ipaddress.ip_interface("192.168.1.70/24")
    assert ip_address_fix_prefix(iface) == iface
