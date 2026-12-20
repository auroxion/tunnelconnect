"""Is a profile's server reachable, and how long does it take to answer.

A ping here is a TCP connection to the host and port the profile would open
first, timed. It needs no privileges, opens no tunnel and sends nothing: it
answers the only question the profile manager asks, which is whether the server
is there at all.

It is not a health check of the tunnel. A server that answers here can still
refuse the SSH login or drop the payload, and a server behind a port knock will
look dead until the knock happens. That is why a failed ping marks a profile
"no answer" rather than deleting it on its own.
"""

from __future__ import annotations

import socket
import time

from tunnelconnect.profile import ConnectionProfile

DEFAULT_TIMEOUT = 3.0


def target(profile: ConnectionProfile) -> tuple[str, int]:
    """The host and port this profile opens first."""
    host = profile.connect_host or profile.ssh_host
    port = profile.connect_port or profile.ssh_port
    return host, int(port or 0)


def ping(host: str, port: int, *, timeout: float = DEFAULT_TIMEOUT) -> float | None:
    """Milliseconds to open a TCP connection, or None when it does not answer."""
    if not host or not port:
        return None
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return (time.monotonic() - started) * 1000.0
    except (OSError, ValueError):
        return None


def ping_profile(profile: ConnectionProfile, *, timeout: float = DEFAULT_TIMEOUT) -> float | None:
    host, port = target(profile)
    return ping(host, port, timeout=timeout)
