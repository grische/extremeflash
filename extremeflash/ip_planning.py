"""Derive the IP interfaces of the access point and the local machine from the CLI arguments."""

import ipaddress
import logging
from typing import Optional, Union

from .exceptions import ConfigError

logger = logging.getLogger(__name__)

IPInterface = Union[ipaddress.IPv4Interface, ipaddress.IPv6Interface]


def setting_up_ips(
    local_ip: Union[str, IPInterface], ap_ip: Optional[Union[str, IPInterface]] = None
) -> tuple[IPInterface, IPInterface]:
    """Return the interfaces of the access point and of the local machine, in this order.

    Raises ConfigError if an address is invalid or both addresses are identical.
    """
    local_ip_interface = ip_address_fix_prefix(_parse_interface(local_ip))
    # the ap shall have one less than the broadcast address re-using the same prefix
    ap_ip_interface = ipaddress.ip_interface(
        f"{local_ip_interface.network.broadcast_address - 1}/{local_ip_interface.network.prefixlen}"
    )

    if ap_ip:
        ap_ip_interface = ip_address_fix_prefix(_parse_interface(ap_ip))

    if local_ip_interface.ip == ap_ip_interface.ip:
        raise ConfigError(
            f"Local IP {local_ip_interface.with_prefixlen} and AP IP {ap_ip_interface.with_prefixlen} are identical."
        )

    # TODO: Check that AP and Local ip can reach each other: ap_ip_interface.network.overlaps(...) maybe?
    return ap_ip_interface, local_ip_interface


def _parse_interface(address: Union[str, IPInterface]) -> IPInterface:
    try:
        return ipaddress.ip_interface(address)
    except ValueError as exc:
        raise ConfigError(f"Invalid IP address: {exc}") from exc


def ip_address_fix_prefix(ip_interface: IPInterface) -> IPInterface:
    if ip_interface.network.prefixlen == ip_interface.network.max_prefixlen:  # probably forgot to specify network
        if isinstance(ip_interface, ipaddress.IPv4Interface):
            new_prefix = 24
        elif isinstance(ip_interface, ipaddress.IPv6Interface):
            new_prefix = 64
        else:
            raise ConfigError(f"Invalid IP interface received {type(ip_interface)}")

        logger.warning(
            "Received too small network prefix %s for %s. Assuming %s/%s.",
            ip_interface.network.prefixlen,
            ip_interface,
            ip_interface.ip,
            new_prefix,
        )
        ip_interface = ipaddress.ip_interface(f"{ip_interface.ip}/{new_prefix}")
    elif ip_interface.network.prefixlen == ip_interface.network.max_prefixlen - 1:  # we need at least two IPs+broadcast
        raise ConfigError(f"Too small IP prefix for {ip_interface}. Requires space for at least two IPs + broadcast.")

    return ip_interface
