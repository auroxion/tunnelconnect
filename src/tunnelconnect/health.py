"""Health probes.

Two probes exist because there are two ways this app can be connected:

* :func:`check_through_tun` for full-device mode. It exercises the path the
  user's applications actually take -- the TUN device, the tunnel's DNS and the
  tunnel route -- so a dead sing-box can no longer read as green.
* :func:`check_internet` for proxy-only mode, where the local SOCKS5 endpoint is
  the only path there is.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass

from tunnelconnect import resolver
from tunnelconnect.tun import TUN_INTERFACE, interface_present, route_present


@dataclass(frozen=True)
class HealthResult:
    ok: bool
    latency_ms: float | None
    category: str
    detail: str


def network_signature() -> str:
    """Return a cheap signature that changes when the default route changes."""
    try:
        route = open("/proc/net/route", encoding="ascii").read()
    except OSError:
        route = ""
    return f"{socket.gethostname()}:{route}"


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise OSError("proxy closed during SOCKS handshake")
        result.extend(chunk)
    return bytes(result)


#: An address reached by number, so this probe never depends on DNS.
PROBE_ADDRESS = "1.1.1.1"
PROBE_PORT = 443
#: Plain HTTP is tried first and TLS second, so a network that blocks one port
#: does not read as a dead tunnel. Either answer is proof of a round trip.
PROBE_HTTP_PORT = 80


#: The resolver the probe asks by address, so no resolver configuration is in
#: the way. It is the same one the tunnel's DNS module answers with.
DNS_PROBE_SERVER = "1.1.1.1"


def _build_dns_query(name: str, identifier: int = 0x5453) -> bytes:
    """One A-record question, built by hand so no resolver is involved."""
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in name.rstrip(".").split(".")
        if part
    )
    header = identifier.to_bytes(2, "big") + b"\x01\x00" + b"\x00\x01" + b"\x00\x00" + b"\x00\x00" + b"\x00\x00"
    return header + labels + b"\x00" + b"\x00\x01" + b"\x00\x01"


def dns_query_by_address(
    name: str, *, server: str = DNS_PROBE_SERVER, port: int = 53, timeout: float = 4.0,
) -> tuple[bool, str]:
    """Ask a resolver by address, over UDP, without the system resolver.

    A failed system lookup and a core that does not answer port 53 fail for
    different reasons, and the message has to say which one happened. This asks
    the tunnel directly, with no resolver configuration in the way.
    """
    query = _build_dns_query(name)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (server, port))
            reply, _address = sock.recvfrom(512)
    except socket.timeout:
        return False, f"no reply to a DNS query for {name} sent to {server}:{port} through the tunnel"
    except OSError as exc:
        return False, f"a DNS query for {name} to {server}:{port} through the tunnel failed: {exc}"
    if len(reply) < 12 or reply[:2] != query[:2]:
        return False, f"the reply to a DNS query for {name} did not match the question"
    rcode = reply[3] & 0x0F
    answers = int.from_bytes(reply[6:8], "big")
    if rcode:
        return False, f"{server}:{port} answered the DNS query for {name} with error code {rcode}"
    if not answers:
        return False, f"{server}:{port} answered the DNS query for {name} with no addresses"
    return True, f"{server}:{port} answered a DNS query for {name} through the tunnel"


def _http_round_trip(timeout: float) -> tuple[bool, str]:
    """Send a request and wait for a reply, by address, through the tunnel."""
    request = (
        f"HEAD / HTTP/1.1\r\nHost: {PROBE_ADDRESS}\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    try:
        with socket.create_connection((PROBE_ADDRESS, PROBE_HTTP_PORT), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(request)
            reply = sock.recv(32)
    except socket.timeout:
        return False, f"nothing came back from {PROBE_ADDRESS}:{PROBE_HTTP_PORT}"
    except OSError as exc:
        return False, f"{PROBE_ADDRESS}:{PROBE_HTTP_PORT} could not be reached ({exc})"
    if not reply.startswith(b"HTTP/"):
        return False, f"{PROBE_ADDRESS}:{PROBE_HTTP_PORT} answered, but not with an HTTP reply"
    return True, f"{PROBE_ADDRESS}:{PROBE_HTTP_PORT} answered an HTTP request through the tunnel"


def _tls_round_trip(timeout: float) -> tuple[bool, str]:
    """Complete a TLS handshake with the far end, which needs bytes both ways."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((PROBE_ADDRESS, PROBE_PORT), timeout=timeout) as raw:
            raw.settimeout(timeout)
            with context.wrap_socket(raw):
                return True, f"{PROBE_ADDRESS}:{PROBE_PORT} completed a TLS handshake through the tunnel"
    except socket.timeout:
        return False, f"nothing came back from {PROBE_ADDRESS}:{PROBE_PORT}"
    except (OSError, ssl.SSLError) as exc:
        return False, f"{PROBE_ADDRESS}:{PROBE_PORT} did not complete a handshake ({exc})"


def tunnel_carries_traffic(timeout: float = 4.0) -> tuple[bool, str]:
    """Whether a real request through the tunnel gets a real answer.

    This runs before any lookup on purpose: if it fails, the problem is the
    tunnel, not the resolver, and saying "DNS failed" would send the reader to
    the wrong place.

    A connection that merely completes is not proof. The TUN's userspace stack
    answers the handshake locally, so a tunnel whose far end is dead still
    "accepts" a connection; that is how a dead config came to be reported as a
    DNS failure. Only bytes from the other end prove the request left the
    machine, so this sends a request and waits for the reply.
    """
    http_ok, http_detail = _http_round_trip(timeout)
    if http_ok:
        return True, http_detail
    tls_ok, tls_detail = _tls_round_trip(timeout)
    if tls_ok:
        return True, tls_detail
    return False, f"{http_detail}, and {tls_detail}"


def check_through_tun(
    *,
    interface: str = TUN_INTERFACE,
    target_host: str = "connectivitycheck.gstatic.com",
    target_port: int = 80,
    timeout: float = 6.0,
) -> HealthResult:
    """Probe the tunnel the way an application would use it.

    The device and the route are checked first (a sing-box that died leaves
    neither behind), then a name is resolved through the tunnel's DNS and a TCP
    connection is opened to it. Every step happens over the default route, which
    is the TUN, so a broken tunnel fails here instead of reporting green.
    """
    started = time.monotonic()
    if not interface_present(interface):
        # The interface is the only thing this check looked at, and the core that
        # owns it is not always the one the user picked: an xray or v2ray profile
        # still runs sing-box as the tunnel device. Naming sing-box here read as
        # "the core is down" when the core was running and the device was gone.
        return HealthResult(False, None, "tunnel_down", f"the {interface} interface is gone; the tunnel device is not running")
    route_ok, route_detail = route_present(interface)
    if not route_ok:
        return HealthResult(False, None, "route_missing", f"traffic is not routed through the tunnel: {route_detail}")
    carries, carries_detail = tunnel_carries_traffic()
    if not carries:
        return HealthResult(False, None, "network", f"the tunnel is not passing traffic: {carries_detail}")

    try:
        addresses = socket.getaddrinfo(target_host, target_port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        where = resolver.describe_current(interface)
        answered, answer_detail = dns_query_by_address(target_host)
        if answered:
            # The core answers DNS; the system is not asking it. That is resolver
            # state, not a tunnel problem, and saying so stops the reader looking
            # in the wrong place.
            return HealthResult(
                False, None, "dns",
                f"the tunnel carries traffic ({carries_detail}) and answers DNS itself ({answer_detail}), but the "
                f"system lookup of {target_host} failed ({exc}), so the resolver the system is using is not "
                f"reaching the tunnel. It is set to {where}",
            )
        return HealthResult(
            False, None, "dns",
            f"the tunnel carries traffic ({carries_detail}) but the lookup of {target_host} was not answered "
            f"({exc}), and a DNS query sent straight to {DNS_PROBE_SERVER}:53 through the tunnel was not "
            f"answered either ({answer_detail}), so the tunnel is not answering DNS: {where}",
        )
    # The TUN carries IPv4 only, so an AAAA answer would only add a timeout.
    ipv4_addresses = [info for info in addresses if info[0] == socket.AF_INET]
    if not ipv4_addresses:
        return HealthResult(False, None, "dns", f"no IPv4 address for {target_host} through the tunnel")

    last_error = "no address could be reached"
    for family, socktype, proto, _canonical, sockaddr in ipv4_addresses:
        try:
            with socket.socket(family, socktype, proto) as sock:
                sock.settimeout(timeout)
                sock.connect(sockaddr)
                request = (
                    f"HEAD /generate_204 HTTP/1.1\r\nHost: {target_host}\r\n"
                    "Connection: close\r\nUser-Agent: tunnelconnect-health\r\n\r\n"
                ).encode("ascii")
                sock.sendall(request)
                response = sock.recv(64)
        except socket.timeout:
            last_error = "the connection through the tunnel timed out"
            continue
        except OSError as exc:
            last_error = str(exc)
            continue
        latency = (time.monotonic() - started) * 1000
        if not response.startswith(b"HTTP/"):
            return HealthResult(False, None, "http_protocol", "health endpoint returned invalid HTTP")
        status = response.split()[1].decode("ascii", errors="replace")
        if status.startswith(("2", "3")):
            return HealthResult(True, latency, "ok", f"internet reachable through the tunnel (HTTP {status})")
        return HealthResult(False, latency, "http_status", f"health endpoint returned HTTP {status}")
    return HealthResult(False, None, "network", last_error)


def check_internet(
    proxy_host: str,
    proxy_port: int,
    *,
    target_host: str = "connectivitycheck.gstatic.com",
    target_port: int = 80,
    timeout: float = 6.0,
) -> HealthResult:
    """Perform a small HTTP request through the local SOCKS5 proxy."""
    started = time.monotonic()
    try:
        with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as sock:
            sock.sendall(b"\x05\x01\x00")
            if _recv_exact(sock, 2) != b"\x05\x00":
                return HealthResult(False, None, "proxy_handshake", "local SOCKS5 proxy rejected no-auth")
            host_bytes = target_host.encode("idna")
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + target_port.to_bytes(2, "big"))
            header = _recv_exact(sock, 4)
            if header[1] != 0:
                return HealthResult(False, None, "tunnel_connect", f"SOCKS CONNECT failed with code {header[1]}")
            if header[3] == 1:
                _recv_exact(sock, 6)
            elif header[3] == 3:
                length = _recv_exact(sock, 1)[0]
                _recv_exact(sock, length + 2)
            elif header[3] == 4:
                _recv_exact(sock, 18)
            request = (
                f"HEAD /generate_204 HTTP/1.1\r\nHost: {target_host}\r\n"
                "Connection: close\r\nUser-Agent: tunnelconnect-health\r\n\r\n"
            ).encode("ascii")
            sock.sendall(request)
            response = _recv_exact(sock, 12)
            if not response.startswith(b"HTTP/"):
                return HealthResult(False, None, "http_protocol", "health endpoint returned invalid HTTP")
            status = response.split()[1].decode("ascii", errors="replace")
            latency = (time.monotonic() - started) * 1000
            if status.startswith(("2", "3")):
                return HealthResult(True, latency, "ok", f"internet reachable via tunnel (HTTP {status})")
            return HealthResult(False, latency, "http_status", f"health endpoint returned HTTP {status}")
    except socket.timeout:
        return HealthResult(False, None, "timeout", "internet health check timed out")
    except ConnectionRefusedError:
        return HealthResult(False, None, "local_proxy", "local SOCKS proxy refused the health check")
    except socket.gaierror as exc:
        return HealthResult(False, None, "dns", f"DNS resolution failed: {exc}")
    except OSError as exc:
        return HealthResult(False, None, "network", str(exc))
