"""IP address normalization for outbound checks."""

import ipaddress


def normalized_ip(value):
    address = ipaddress.ip_address(value.split("%", 1)[0])
    return address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped else address
