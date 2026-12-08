"""Strict Nmap target validation and overlap helpers.

Hostname targets are intentionally rejected until a resolver can bind every
resolved address to the authorized scope.
"""

from __future__ import annotations

import ctypes
import ipaddress
import socket
import sys
from collections.abc import Iterable

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_BLOCKED_NETWORKS: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(value)
    for value in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "64:ff9b::/96",
        "2001:db8::/32",
        "2002::/16",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
    )
)


class NmapTargetError(ValueError):
    """A target is not an explicitly approved Nmap host/network form."""


def local_interface_addresses() -> frozenset[IPAddress]:
    """Return assigned addresses, using Linux getifaddrs where available."""
    addresses: set[IPAddress] = set()
    if sys.platform.startswith("linux"):

        class Sockaddr(ctypes.Structure):
            _fields_ = [("family", ctypes.c_ushort)]

        class IfAddrs(ctypes.Structure):
            pass

        IfAddrsPointer = ctypes.POINTER(IfAddrs)
        IfAddrs._fields_ = [
            ("next", IfAddrsPointer),
            ("name", ctypes.c_char_p),
            ("flags", ctypes.c_uint),
            ("address", ctypes.POINTER(Sockaddr)),
            ("netmask", ctypes.POINTER(Sockaddr)),
            ("ifu", ctypes.c_void_p),
            ("data", ctypes.c_void_p),
        ]
        libc = ctypes.CDLL(None, use_errno=True)
        getifaddrs = libc.getifaddrs
        getifaddrs.argtypes = [ctypes.POINTER(IfAddrsPointer)]
        getifaddrs.restype = ctypes.c_int
        freeifaddrs = libc.freeifaddrs
        freeifaddrs.argtypes = [IfAddrsPointer]
        freeifaddrs.restype = None
        head = IfAddrsPointer()
        if getifaddrs(ctypes.byref(head)) == 0:
            try:
                current = head
                while current:
                    sockaddr = current.contents.address
                    if sockaddr:
                        family = sockaddr.contents.family
                        if family == socket.AF_INET:
                            raw = ctypes.string_at(sockaddr, 16)[4:8]
                        elif family == socket.AF_INET6:
                            raw = ctypes.string_at(sockaddr, 28)[8:24]
                        else:
                            current = current.contents.next
                            continue
                        address = ipaddress.ip_address(socket.inet_ntop(family, raw))
                        addresses.add(_normalize_address(address))
                    current = current.contents.next
            finally:
                freeifaddrs(head)
        return frozenset(addresses)

    # Windows has no standard-library interface enumeration API. Resolve all
    # addresses registered for the machine's local host name as a safe fallback.
    for hostname in {socket.gethostname(), socket.getfqdn()}:
        try:
            results = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        except OSError:
            continue
        for result in results:
            host_address = result[4][0]
            if not isinstance(host_address, str):
                continue
            try:
                address = ipaddress.ip_address(host_address.split("%", 1)[0])
            except ValueError:
                continue
            addresses.add(_normalize_address(address))
    return frozenset(addresses)


def _normalize_address(address: IPAddress) -> IPAddress:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _parse_blocked_networks(values: Iterable[str]) -> tuple[IPNetwork, ...]:
    parsed: list[IPNetwork] = []
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=True)
        except ValueError:
            raise NmapTargetError("blocked_network_invalid") from None
        if isinstance(network, ipaddress.IPv6Network) and network.network_address.ipv4_mapped:
            mapped_address = network.network_address.ipv4_mapped
            if network.prefixlen < 96:
                raise NmapTargetError("blocked_network_invalid")
            network = ipaddress.ip_network(
                f"{mapped_address}/{network.prefixlen - 96}", strict=True
            )
        parsed.append(network)
    return tuple(parsed)


def _target_network(target: str) -> IPNetwork:
    try:
        if "/" in target:
            network = ipaddress.ip_network(target, strict=True)
            if (
                isinstance(network, ipaddress.IPv6Network)
                and network.network_address.ipv4_mapped is not None
            ):
                if network.prefixlen < 96:
                    raise ValueError
                address = network.network_address.ipv4_mapped
                return ipaddress.ip_network(f"{address}/{network.prefixlen - 96}", strict=True)
            return network
        normalized_address = _normalize_address(ipaddress.ip_address(target))
        return ipaddress.ip_network(
            f"{normalized_address}/{normalized_address.max_prefixlen}", strict=True
        )
    except NmapTargetError:
        raise
    except ValueError:
        raise NmapTargetError("target_invalid") from None


def nmap_targets_overlap(left: str, right: str) -> bool:
    """Return whether two already-canonical IP or CIDR targets intersect."""
    left_network = _target_network(left)
    right_network = _target_network(right)
    return left_network.version == right_network.version and left_network.overlaps(right_network)


def validate_nmap_target(
    target: str,
    *,
    asset_type: str,
    blocked_networks: Iterable[str] = (),
    interface_addresses: Iterable[IPAddress] | None = None,
) -> str:
    if not isinstance(target, str) or not target or target != target.strip() or len(target) > 2048:
        raise NmapTargetError("target_invalid")
    if any(char in target for char in " \t\r\n,;|&$`()<>\\*?"):
        raise NmapTargetError("target_invalid")
    try:
        if asset_type == "ip":
            address = _normalize_address(ipaddress.ip_address(target))
            network = ipaddress.ip_network(f"{address}/{address.max_prefixlen}", strict=True)
            canonical = address.compressed.lower()
        elif asset_type == "cidr":
            network = _target_network(target)
            max_prefix = 24 if network.version == 4 else 120
            if network.prefixlen < max_prefix:
                raise NmapTargetError("target_range_too_large")
            canonical = str(network)
        else:
            raise NmapTargetError("hostname_targets_not_supported")
    except NmapTargetError:
        raise
    except ValueError:
        raise NmapTargetError("target_invalid") from None

    if not network.is_global:
        raise NmapTargetError("target_not_allowed")

    blocked = (*_BLOCKED_NETWORKS, *_parse_blocked_networks(blocked_networks))
    assigned = local_interface_addresses() if interface_addresses is None else interface_addresses
    for raw_address in assigned:
        address = _normalize_address(raw_address)
        blocked += (ipaddress.ip_network(f"{address}/{address.max_prefixlen}"),)
    if any(
        blocked_network.version == network.version and network.overlaps(blocked_network)
        for blocked_network in blocked
    ):
        raise NmapTargetError("target_not_allowed")
    return canonical
