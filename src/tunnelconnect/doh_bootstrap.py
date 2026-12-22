"""Finding the server's address when the machine's own resolver cannot.

A profile names a server. Usually the system resolver answers and nothing here
runs. When it does not - a poisoned answer, a resolver that is down, a captive
network that answers everything with one address - the profile dies before
anything is dialled, and the tunnel is blamed for it. This resolves the name over
DoH on 443 instead and returns the address.

What it must never do is change what the config says. The name in the config is
still the name the core dials, still the SNI the handshake carries and still the
Host the transport sends: only the address behind that name is looked up
differently. Nothing here writes back into a profile.

The idea of a DoH bootstrap for a blocked name comes from SNI-Tunnel by
Belal H Helmy (github.com/belalhushelmy2-cmyk/SNI-Tunnel); this is our
implementation of it.
"""

from __future__ import annotations

import ipaddress
import random
import socket
import ssl
import struct

from tunnelconnect.dns_chain import DOH_PORT, doh_ask

#: Resolvers asked in order, over HTTPS on 443. Each carries the address in its
#: own certificate, so the connection is verified against the address it dials.
DOH_RESOLVERS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9")

_BOOTSTRAP_TIMEOUT = 4.0


def _a_query(name: str) -> bytes:
    identifier = random.randint(0, 0xFFFF).to_bytes(2, "big")
    labels = b"".join(
        bytes([len(part)]) + part.encode("idna") for part in name.strip(".").split(".") if part
    )
    return identifier + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + b"\x00" + b"\x00\x01\x00\x01"


def first_a_record(answer: bytes) -> str:
    """The first A record in a DNS answer, or "" when it carries none."""
    if len(answer) < 12:
        return ""
    try:
        qdcount = int.from_bytes(answer[4:6], "big")
        ancount = int.from_bytes(answer[6:8], "big")
    except ValueError:
        return ""
    offset = 12
    for _ in range(qdcount):
        while offset < len(answer) and answer[offset]:
            if answer[offset] & 0xC0:
                offset += 2
                break
            offset += 1 + answer[offset]
        else:
            offset += 1
        offset += 4
    for _ in range(ancount):
        if offset >= len(answer):
            return ""
        # Name: a compression pointer (2 bytes) or a literal name.
        if answer[offset] & 0xC0:
            offset += 2
        else:
            while offset < len(answer) and answer[offset]:
                offset += 1 + answer[offset]
            offset += 1
        if offset + 10 > len(answer):
            return ""
        rtype = int.from_bytes(answer[offset:offset + 2], "big")
        rdlength = int.from_bytes(answer[offset + 8:offset + 10], "big")
        offset += 10
        if rtype == 1 and rdlength == 4 and offset + 4 <= len(answer):
            return str(ipaddress.IPv4Address(answer[offset:offset + 4]))
        offset += rdlength
    return ""


def usable(address: str) -> bool:
    """Whether an answer is worth dialling: a real address, not a placeholder."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    if parsed.version != 4:
        return False
    return not (
        parsed.is_unspecified
        or parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_multicast
        or parsed.is_reserved
    )


def system_addresses(name: str, port: int = 443) -> list[str]:
    """Every usable address the machine's own resolver gives for a name.

    Every one, not just the first: a name in front of a CDN answers with several
    edges, and a caller that tries them in turn needs all of them.
    """
    try:
        infos = socket.getaddrinfo(name, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except OSError:
        return []
    addresses: list[str] = []
    for info in infos:
        address = str(info[4][0])
        if usable(address) and address not in addresses:
            addresses.append(address)
    return addresses


def system_address(name: str, port: int = 443) -> str:
    """The first usable address the machine's own resolver gives for a name."""
    addresses = system_addresses(name, port)
    return addresses[0] if addresses else ""


def doh_address(
    name: str, *, providers: tuple[str, ...] = DOH_RESOLVERS, timeout: float = _BOOTSTRAP_TIMEOUT
) -> str:
    """Ask the DoH resolvers for a name's address, in order, until one answers."""
    packet = _a_query(name)
    for provider in providers:
        try:
            raw = socket.create_connection((provider, DOH_PORT), timeout=timeout)
        except OSError:
            continue
        try:
            context = ssl.create_default_context()
            with context.wrap_socket(raw, server_hostname=provider) as connection:
                connection.settimeout(timeout)
                answer = doh_ask(connection, provider, packet)
        except (OSError, ssl.SSLError):
            raw.close()
            continue
        if not answer:
            continue
        address = first_a_record(answer)
        if usable(address):
            return address
    return ""


def resolve_all(name: str, *, port: int = 443, providers: tuple[str, ...] = DOH_RESOLVERS,
                timeout: float = _BOOTSTRAP_TIMEOUT) -> list[str]:
    """Every address behind a name: the system resolver's, or DoH's when it has none.

    A caller that tries addresses in turn needs the list; a caller that dials one
    takes the first. Either way the name is never rewritten.
    """
    name = (name or "").strip()
    if not name:
        return []
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        return [name]
    addresses = system_addresses(name, port)
    if addresses:
        return addresses
    address = doh_address(name, providers=providers, timeout=timeout)
    return [address] if address else []


def resolve(name: str, *, port: int = 443, providers: tuple[str, ...] = DOH_RESOLVERS,
            timeout: float = _BOOTSTRAP_TIMEOUT) -> str:
    """The address behind a name: the system resolver first, DoH when it fails.

    Returns "" when neither answers. The name is never rewritten and nothing is
    cached here; callers keep whatever they need for the session.
    """
    name = (name or "").strip()
    if not name:
        return ""
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        return name
    address = system_address(name, port)
    if address:
        return address
    return doh_address(name, providers=providers, timeout=timeout)
