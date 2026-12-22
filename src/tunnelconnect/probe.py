"""Does this profile actually work, or does its port merely answer?

A TCP connection to the server proves a port is open. It says nothing about the
password, the protocol, the transport or the account behind it, so every dead
config on a live host looks healthy. The profile manager asks a different
question, and this module answers it: start what the profile describes, drive
one request through it, and report what happened.

The cheap check stays: a server that will not accept a TCP connection has
already failed, and finding that out in three seconds beats starting a core to
learn the same thing. Past that:

* an SSH profile is tested by logging in with its own credentials,
* a VMess/VLESS/Trojan profile by starting the core with its own config and
  asking the core's own SOCKS inbound for a connection,
* a relay profile by asking the relay for one.

What comes back is a result, not a verdict on the server's honesty: a config can
fail because the server is down, the credentials are wrong, the account has
expired, or the protocol cannot be driven from here. Where those can be told
apart without guessing, the reason says which.
"""

from __future__ import annotations

import contextlib
import socket
import subprocess
import struct
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from tunnelconnect import ping
from tunnelconnect.profile import ConnectionKind, ConnectionProfile

#: Where the probe asks for a connection. Addressed by number, so the probe
#: never depends on the DNS it is testing.
PROBE_TARGET = ("1.1.1.1", 443)

#: Where it asks for an *answer*. A connection that completes only proves the
#: core accepted it: the core's own SOCKS inbound replies before it has dialled
#: anything, so a dead server reads as healthy. This is the request the probe
#: sends and the status the reply has to carry. It is the same target the health
#: check uses, so the two cannot disagree about whether a tunnel works.
PROBE_HTTP_TARGET = ("www.google.com", 443)
PROBE_HTTP_PATH = "/gen_204"
PROBE_EXPECTED_STATUS = 204

#: How long the whole probe may take, past the cheap TCP check.
DEFAULT_TIMEOUT = 12.0

#: How long a started core gets to open its own local port.
CORE_START_TIMEOUT = 8.0


@dataclass(frozen=True)
class ProbeResult:
    """What a test found: whether it worked, how long it took, and why not."""

    ok: bool
    milliseconds: float | None = None
    reason: str = ""
    detail: str = ""

    def label(self) -> str:
        """The few characters the profile manager puts in its column."""
        if self.ok and self.milliseconds is not None:
            return f"{self.milliseconds:.0f} ms"
        return self.reason or "no answer"


def _fail(reason: str, detail: str) -> ProbeResult:
    return ProbeResult(ok=False, reason=reason, detail=detail)


def _ok(milliseconds: float, detail: str = "") -> ProbeResult:
    return ProbeResult(ok=True, milliseconds=milliseconds, detail=detail)


def probe_profile(profile: ConnectionProfile, *, timeout: float = DEFAULT_TIMEOUT) -> ProbeResult:
    """Test the profile the way the app would use it, and say what happened."""
    host, port = ping.target(profile)
    if not host or not port:
        return _fail("no server", "This profile names no server address or port to test.")

    kind = profile.kind
    if kind is ConnectionKind.SSH_PAYLOAD and _ssh_is_behind_a_payload(profile):
        # The SSH server here sits behind a payload and a front host. Testing
        # the front with an SSH login produces a protocol error that describes
        # nothing real: the front is not an SSH server.
        return _fail(
            "not testable",
            "This kind of profile cannot be tested from here yet: its SSH runs inside a payload, "
            "so only a real connect can tell whether it works.",
        )

    # The cheap check first: a closed port needs no core and no credentials.
    if ping.ping(host, port, timeout=min(3.0, timeout)) is None:
        return _fail("no answer", f"{host}:{port} did not accept a TCP connection.")

    if kind is ConnectionKind.SSH_PAYLOAD:
        return _probe_ssh(profile, timeout=timeout)
    if kind in (ConnectionKind.VMESS, ConnectionKind.VLESS, ConnectionKind.TROJAN):
        return _probe_core(profile, timeout=timeout)
    if kind in (ConnectionKind.SOCKS_PROXY, ConnectionKind.HTTP_PROXY):
        return _probe_relay(profile, timeout=timeout)
    return _fail("not testable", f"A {kind.value} profile has no way to be tested from here.")


def _ssh_is_behind_a_payload(profile: ConnectionProfile) -> bool:
    """Whether an SSH login here would test a front host rather than the server."""
    if profile.payload:
        return True
    front = (profile.connect_host or "").strip()
    real = (profile.ssh_host or "").strip()
    return bool(front and real and front.lower() != real.lower())


# -- SSH ------------------------------------------------------------------------


def _probe_ssh(profile: ConnectionProfile, *, timeout: float) -> ProbeResult:
    """Log in with the profile's own credentials: that is what connecting does."""
    import paramiko

    from tunnelconnect.connectors.ssh_payload import ConnectorError, authenticate_transport

    started = time.monotonic()
    transport = None
    try:
        transport = paramiko.Transport((profile.ssh_host or profile.connect_host,
                                        int(profile.ssh_port or profile.connect_port or 22)))
        transport.start_client(timeout=timeout)
        authenticate_transport(transport, profile, {})
        if not transport.is_authenticated():
            return _fail("login refused", "The server accepted the connection but not these credentials.")
        return _ok((time.monotonic() - started) * 1000.0, "Logged in with this profile's own credentials.")
    except paramiko.AuthenticationException:
        return _fail("login refused", "The server rejected this profile's username, password or key.")
    except ConnectorError as exc:
        message = str(exc)
        if "private key" in message or "agent" in message:
            return _fail("no usable key", message.split(":", 2)[-1].strip()[:200])
        return _fail("login refused", message.split(":", 2)[-1].strip()[:200])
    except paramiko.SSHException as exc:
        text = str(exc)
        if "authentication" in text.lower():
            # Some servers report a rejected login as a plain SSH error rather
            # than an AuthenticationException. It is still a rejected login.
            return _fail("login refused", f"The server rejected this profile's credentials ({text}).")
        return _fail("protocol error", f"The server answered, but the SSH exchange failed: {text}")
    except (OSError, socket.timeout):
        return _fail("timed out", "The server stopped answering during the SSH exchange.")
    finally:
        if transport is not None:
            with contextlib.suppress(Exception):
                transport.close()


# -- V2Ray family ---------------------------------------------------------------


def _probe_core(profile: ConnectionProfile, *, timeout: float) -> ProbeResult:
    """Start the core with this profile's config and ask it for a connection."""
    from tunnelconnect import winproc
    from tunnelconnect.connectors.v2ray_core import build_core_config
    from tunnelconnect.exceptions import ConnectorError

    try:
        from tunnelconnect.connectors.v2ray_core import _find_binary

        binary, run_args, _test_args = _find_binary()
    except Exception as exc:  # noqa: BLE001 - a missing core is an answer, not a crash
        return _fail("no core", str(exc)[:200])

    local_port = _free_port()
    try:
        config = build_core_config(profile, local_port=local_port)
    except ConnectorError as exc:
        return _fail("config refused", str(exc)[:200])
    except Exception as exc:  # noqa: BLE001 - a config we cannot build is a failure to report
        return _fail("config refused", f"This profile's config could not be built: {exc}"[:200])

    directory = Path(tempfile.mkdtemp(prefix="tunnelconnect-probe-"))
    config_path = directory / "probe.json"
    import json

    config_path.write_text(json.dumps(config), encoding="utf-8")

    process = None
    started = time.monotonic()
    try:
        # Through winproc, like every other child this app starts: a console
        # window flashing up during a test would be worse than no test.
        process = winproc.popen(
            [binary, *run_args, str(config_path)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
        if not _wait_for_port(local_port, deadline=started + CORE_START_TIMEOUT, process=process):
            return _core_failure(process, "The core did not open its local port.")

        # A connection the core accepted is not evidence: its SOCKS inbound
        # answers before it has dialled the server, so every dead config used to
        # come back "1 ms, carried a connection". Ask for an answer instead.
        connect_started = time.monotonic()
        budget = max(4.0, timeout - 4.0)
        try:
            with _socks5_connect("127.0.0.1", local_port, PROBE_HTTP_TARGET, timeout=budget) as sock:
                answered, detail = https_round_trip(sock, PROBE_HTTP_TARGET[0], timeout=budget)
            if answered:
                return _ok((time.monotonic() - connect_started) * 1000.0,
                           f"The server answered {PROBE_EXPECTED_STATUS} through this profile.")
            detail = f"the request did not come back as expected ({detail})"
        except OSError as exc:
            detail = f"the core did not carry the request ({exc})"
        return _core_failure(
            process,
            f"The core started, but the request through it did not come back as expected: {detail}. "
            "If this network blocks that address, the profile can still be fine.",
        )
    finally:
        if process is not None:
            with contextlib.suppress(Exception):
                process.terminate()
            with contextlib.suppress(Exception):
                process.wait(timeout=5)
        with contextlib.suppress(Exception):
            config_path.unlink()
        with contextlib.suppress(Exception):
            directory.rmdir()


def _core_failure(process, fallback: str) -> ProbeResult:
    """Read what the core said before it gave up, and say it in one line."""
    output = ""
    with contextlib.suppress(Exception):
        if process.poll() is None:
            process.terminate()
        output = (process.stdout.read() or "") if process.stdout else ""
    lowered = output.lower()
    if "authentication" in lowered or "invalid user" in lowered or "unauthorized" in lowered:
        return _fail("login refused", _last_line(output) or fallback)
    if "certificate" in lowered or "tls" in lowered:
        return _fail("tls refused", _last_line(output) or fallback)
    if "failed to" in lowered or "invalid" in lowered:
        return _fail("core refused", _last_line(output) or fallback)
    # Nothing the core said points at this, so the caller's own account of what
    # came back is the better line: the core's last words here are usually a
    # deprecation notice, which reads as the reason when it is not.
    return _fail("no traffic", fallback)


def _last_line(output: str) -> str:
    lines = [line.strip() for line in (output or "").splitlines() if line.strip()]
    useful = [line for line in lines if "deprecat" not in line.lower()]
    return (useful or lines)[-1][:200] if lines else ""


def _wait_for_port(port: int, *, deadline: float, process) -> bool:
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def https_round_trip(sock: socket.socket, host: str, *, timeout: float) -> tuple[bool, str]:
    """Fetch the probe URL over an open socket and check the status it returns.

    An empty read is not an answer: the far end closed without saying anything,
    which is what a tunnel with nothing behind it looks like. Anything other
    than the expected status is a failure that says what came back, including a
    refused certificate, which is what a network that intercepts the request
    looks like.
    """
    import ssl

    context = ssl.create_default_context()
    sock.settimeout(timeout)
    try:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            tls.sendall(
                f"GET {PROBE_HTTP_PATH} HTTP/1.1\r\nHost: {host}\r\n"
                f"User-Agent: tunnelconnect-probe\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            reply = tls.recv(64)
    except ssl.SSLCertVerificationError as exc:
        return False, f"the certificate {host} presented was not accepted ({exc.verify_message})"
    except (OSError, ssl.SSLError) as exc:
        return False, f"{host} did not answer over TLS ({exc})"
    if not reply:
        return False, f"{host} closed the connection without answering"
    if not reply.startswith(b"HTTP/"):
        return False, f"{host} answered, but not with an HTTP reply"
    status_line = reply.split(b"\r\n")[0].decode("latin-1", "replace").strip()
    if f" {PROBE_EXPECTED_STATUS}" not in status_line:
        return False, f"{host} answered {status_line} instead of {PROBE_EXPECTED_STATUS}"
    return True, f"{host} answered {PROBE_EXPECTED_STATUS} to {PROBE_HTTP_PATH}"


def tls_round_trip(sock: socket.socket, host: str, *, timeout: float) -> tuple[bool, str]:
    """Complete a TLS handshake over an open socket, which needs bytes both ways."""
    import ssl

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    sock.settimeout(timeout)
    try:
        with context.wrap_socket(sock):
            return True, f"{host} completed a TLS handshake"
    except (OSError, ssl.SSLError) as exc:
        return False, f"{host} did not complete a handshake ({exc})"


def _drain_socks_reply(sock: socket.socket, address_type: int) -> None:
    """Read the rest of a SOCKS5 reply: the bound address and port."""
    if address_type == 3:
        length = sock.recv(1)
        if not length:
            raise OSError("the proxy closed during its SOCKS5 reply")
        remaining = length[0] + 2
    else:
        remaining = {1: 4 + 2, 4: 16 + 2}.get(address_type, 4 + 2)
    received = 0
    while received < remaining:
        chunk = sock.recv(remaining - received)
        if not chunk:
            raise OSError("the proxy closed during its SOCKS5 reply")
        received += len(chunk)


def _socks5_connect(host: str, port: int, target: tuple[str, int], *, timeout: float):
    """Ask a SOCKS5 server for a connection, the way an application would."""
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            raise OSError("the proxy refused the SOCKS5 greeting")
        address = target[0].encode()
        request = b"\x05\x01\x00\x03" + struct.pack("B", len(address)) + address + struct.pack(">H", target[1])
        sock.sendall(request)
        reply = sock.recv(4)
        if len(reply) < 2 or reply[1] != 0:
            raise OSError(f"the proxy refused the connection (code {reply[1] if len(reply) > 1 else '?'})")
        # The reply carries the bound address and port after the four bytes
        # already read. Leaving them in the socket hands them to the next read as
        # if they were the far end's answer: the probe then "sees" a reply that
        # is really its own proxy's bookkeeping.
        _drain_socks_reply(sock, reply[3] if len(reply) > 3 else 1)
        return sock
    except Exception:
        sock.close()
        raise


# -- relays ---------------------------------------------------------------------


def _probe_relay(profile: ConnectionProfile, *, timeout: float) -> ProbeResult:
    """Ask the relay itself for a connection: that is the whole of what it does."""
    host = profile.connect_host or profile.ssh_host
    port = int(profile.connect_port or profile.ssh_port or 0)
    started = time.monotonic()
    try:
        if profile.kind is ConnectionKind.SOCKS_PROXY:
            with _socks5_connect(host, port, PROBE_TARGET, timeout=timeout):
                pass
        else:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(f"CONNECT {PROBE_TARGET[0]}:{PROBE_TARGET[1]} HTTP/1.1\r\n"
                             f"Host: {PROBE_TARGET[0]}:{PROBE_TARGET[1]}\r\n\r\n".encode())
                reply = sock.recv(64)
                if not reply.startswith(b"HTTP/1.") or b" 200" not in reply.split(b"\r\n")[0]:
                    return _fail("proxy refused", f"The HTTP proxy answered: {reply[:60]!r}")
        return _ok((time.monotonic() - started) * 1000.0, "The relay opened a connection through itself.")
    except OSError as exc:
        return _fail("no traffic", f"The relay is listening but did not carry a connection: {exc}")


__all__ = ["ProbeResult", "probe_profile", "PROBE_TARGET"]
