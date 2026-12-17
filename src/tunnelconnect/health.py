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


def tunnel_carries_traffic(timeout: float = 4.0) -> tuple[bool, str]:
    """Whether the tunnel passes packets at all, asked by address.

    This runs before any lookup on purpose: if it fails, the problem is the
    tunnel, not the resolver, and saying "DNS failed" would send the reader to
    the wrong place.
    """
    try:
        with socket.create_connection((PROBE_ADDRESS, PROBE_PORT), timeout=timeout):
            return True, f"{PROBE_ADDRESS}:{PROBE_PORT} answered through the tunnel"
    except socket.timeout:
        return False, f"a connection to {PROBE_ADDRESS}:{PROBE_PORT} through the tunnel timed out"
    except OSError as exc:
        return False, f"could not reach {PROBE_ADDRESS}:{PROBE_PORT} through the tunnel: {exc}"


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
        return HealthResult(False, None, "tunnel_down", f"the {interface} interface is gone; sing-box is not running")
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
        return HealthResult(
            False, None, "dns",
            f"the tunnel carries traffic ({carries_detail}) but the lookup of {target_host} was not "
            f"answered: {exc}. The resolver was moved into the tunnel ({where}) and nothing answered the "
            "query there",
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
