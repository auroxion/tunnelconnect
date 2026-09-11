"""Health probes that run through the connector's local SOCKS5 endpoint."""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass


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
