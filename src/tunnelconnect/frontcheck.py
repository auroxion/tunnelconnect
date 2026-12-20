"""Ask a config's front whether it will carry this profile, without a tunnel.

A profile can be perfectly decoded and still never connect, because the front in
front of it answers 403, 404 or 429 instead of switching protocols. The core
reports that as "no traffic", which sends the search in the wrong direction, and
the app cannot show it because the core does not log the HTTP status.

This asks the front directly, with the same bytes the app would send: the
payload for an SSH profile (and the retry block when the payload holds more than
one request), and for a core profile the WebSocket upgrade request the core
itself writes, header for header. It never elevates, never opens a TUN device and
never needs the GUI.
"""

from __future__ import annotations

import base64
import glob
import os
import socket
import ssl
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tunnelconnect.connectors import create_connector
from tunnelconnect.loader import load_from_bytes
from tunnelconnect.profile import ConnectionKind, ConnectionProfile, substitute_placeholders
from tunnelconnect.storage import profile_key, restore_profiles

#: xray's own WebSocket client writes these, in this order, and a front that
#: fingerprints its clients can tell the difference. Captured from the core and
#: reproduced here rather than invented.
WS_HEADERS = (
    ("User-Agent",
     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Chrome/151.0.0.0 Safari/537.36"),
    ("Accept", "*/*"),
    ("Accept-Language", "en-US,en;q=0.9"),
    ("Cache-Control", "no-cache"),
    ("Connection", "Upgrade"),
    ("DNT", "1"),
    ("Pragma", "no-cache"),
    ('Sec-CH-UA', '"Not=A?Brand";v="99", "Google Chrome";v="151", "Chromium";v="151"'),
    ("Sec-CH-UA-Mobile", "?0"),
    ("Sec-CH-UA-Platform", '"Windows"'),
    ("Sec-Fetch-Dest", "empty"),
    ("Sec-Fetch-Mode", "websocket"),
    ("Sec-Fetch-Site", "same-origin"),
    ("Sec-WebSocket-Version", "13"),
    ("Upgrade", "websocket"),
)

BODY_PREVIEW = 240

#: Cached answer to "does this machine have an IPv6 route at all?". Asked once:
#: on a host without one every v6 attempt costs a failed connect and tells us
#: nothing the first one did not.
_IPV6_AVAILABLE: bool | None = None


def ipv6_available() -> bool:
    """Whether this host can reach an IPv6 address, asked once."""
    global _IPV6_AVAILABLE
    if _IPV6_AVAILABLE is None:
        probe = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            probe.connect(("2606:4700:4700::1111", 53))
            _IPV6_AVAILABLE = True
        except OSError:
            _IPV6_AVAILABLE = False
        finally:
            probe.close()
    return _IPV6_AVAILABLE


def _is_v6(address: str) -> bool:
    return ":" in address


@dataclass
class Attempt:
    address: str
    tcp: bool = False
    tls: bool = False
    tls_error: str = ""
    sni: str = ""
    sent: str = ""
    status: str = ""
    headers: list[str] = field(default_factory=list)
    body: str = ""
    upgraded: bool = False
    error: str = ""


def _quote_path(path: str) -> str:
    """Percent-encode a WebSocket path the way the core does."""
    from urllib.parse import quote

    if not path:
        return "/"
    if not path.startswith("/"):
        path = "/" + path
    return quote(path, safe="/%:@!$&'()*+,;=-._~?")


def ws_upgrade_request(profile: ConnectionProfile) -> bytes:
    """The request the core writes for a WebSocket outbound, byte for byte."""
    path = _quote_path(profile.path or "/")
    host = profile.host_header or profile.sni or profile.connect_host
    lines = [f"GET {path} HTTP/1.1", f"Host: {host}"]
    lines += [f"{name}: {value}" for name, value in WS_HEADERS if name.lower() != "host"]
    # The core makes this key up per connection; only this line differs from
    # what it writes, and it has to differ.
    key = base64.b64encode(os.urandom(16)).decode()
    lines.insert(-1, f"Sec-WebSocket-Key: {key}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def _connector(profile: ConnectionProfile):
    return create_connector(profile, local_port=0, on_log=lambda _m: None, on_status=lambda *_a: None)


def payload_request(profile: ConnectionProfile) -> tuple[bytes, str]:
    """The bytes an SSH-payload profile sends first, and what they are."""
    return profile.payload.encode("utf-8", errors="replace"), "whole payload"


def payload_retry_request(profile: ConnectionProfile) -> tuple[bytes, str] | None:
    """The retry the connector falls back to, built by the connector itself."""
    block = _connector(profile)._last_request_block()
    if not block:
        return None
    return block.encode("utf-8", errors="replace"), "last request alone"


def _resolve(profile: ConnectionProfile) -> list[str]:
    try:
        infos = socket.getaddrinfo(profile.connect_host, profile.connect_port, type=socket.SOCK_STREAM)
    except OSError:
        return []
    addresses = []
    for info in infos:
        address = str(info[4][0])
        if address not in addresses:
            addresses.append(address)
    return addresses


def _addresses_to_try(profile: ConnectionProfile) -> list[str]:
    """Every address worth asking: the config's own, then whatever the name says."""
    candidates: list[str] = []
    literal = profile.connect_host
    try:
        socket.inet_aton(literal)
        candidates.append(literal)
    except OSError:
        pass
    for address in _resolve(profile):
        if address not in candidates:
            candidates.append(address)
    # The config can point at an address while the front is a name; a name that
    # resolves somewhere other than that address is worth asking too, and one of
    # these resolves to a host that is not a CDN at all.
    name = front_name(profile)
    if name and name != profile.connect_host:
        try:
            for info in socket.getaddrinfo(name, profile.connect_port, type=socket.SOCK_STREAM):
                address = str(info[4][0])
                if address not in candidates:
                    candidates.append(address)
        except OSError:
            pass
    if not ipv6_available():
        candidates = [address for address in candidates if not _is_v6(address)]
    return candidates


def front_name(profile: ConnectionProfile) -> str:
    """The name the app asks for: the config's SNI with its tokens resolved."""
    raw = (profile.sni or "").strip()
    if raw:
        resolved = substitute_placeholders(raw, target_host=profile.host_header or profile.connect_host,
                                           target_port=profile.connect_port).strip()
        if resolved:
            return resolved
    return profile.host_header or profile.connect_host


def _tls(profile: ConnectionProfile, sock: socket.socket,
         timeout: float) -> tuple[ssl.SSLSocket | None, str, str]:
    """Wrap the socket with the name the app would use, and say which that was."""
    name = front_name(profile)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    # A name the edge will not serve can hang instead of failing, and that one
    # handshake would otherwise eat the whole budget for the run.
    sock.settimeout(timeout)
    try:
        return context.wrap_socket(sock, server_hostname=name), name, ""
    except Exception as exc:  # noqa: BLE001 - every failure here is a result
        return None, name, f"{type(exc).__name__}: {exc}"


def _read_reply(sock: socket.socket, timeout: float) -> tuple[str, list[str], str]:
    sock.settimeout(timeout)
    buf = b""
    try:
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = sock.recv(2048)
            if not chunk:
                break
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        body = rest
        if len(body) < BODY_PREVIEW:
            with_socket_timeout = 0.4
            sock.settimeout(with_socket_timeout)
            try:
                body += sock.recv(BODY_PREVIEW)
            except (TimeoutError, socket.timeout, OSError):
                pass
    except (TimeoutError, socket.timeout):
        return "", [], ""
    except OSError as exc:
        return "", [], f"<read failed: {exc}>"
    lines = head.decode("latin-1", errors="replace").split("\r\n")
    status = lines[0].strip() if lines else ""
    headers = [line.strip() for line in lines[1:] if line.strip()]
    return status, headers, body.decode("latin-1", errors="replace")


def check_address(profile: ConnectionProfile, address: str, request: bytes, sent: str,
                  timeout: float, tls_timeout: float = 4.0) -> Attempt:
    attempt = Attempt(address=address, sent=sent)
    try:
        sock = socket.create_connection((address, profile.connect_port), timeout=timeout)
        attempt.tcp = True
    except OSError as exc:
        attempt.error = f"tcp: {exc}"
        return attempt

    tls_needed = bool(profile.tls) or str(profile.connect_port) in {"443", "8443", "2053", "2083", "2087", "2096"}
    try:
        if tls_needed:
            wrapped, name, error = _tls(profile, sock, tls_timeout)
            attempt.sni = name
            if wrapped is None:
                attempt.tls_error = error
                return attempt
            attempt.tls = True
            sock = wrapped
        sock.sendall(request)
        status, headers, body = _read_reply(sock, timeout)
        attempt.status, attempt.headers, attempt.body = status, headers, body
        attempt.upgraded = status.upper().startswith("HTTP/1.1 101") or status.upper().startswith("HTTP/1.0 101")
    except OSError as exc:
        attempt.error = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return attempt


def _verdict(profile: ConnectionProfile, attempts: Sequence[Attempt]) -> tuple[bool, str]:
    for attempt in attempts:
        if attempt.upgraded:
            return True, f"upgraded to a tunnel on {attempt.address} (SNI {attempt.sni or 'none'})"
    if not attempts:
        return False, "could not resolve or reach the front at all"
    reasons = []
    for attempt in attempts:
        if attempt.tls_error:
            reasons.append(f"{attempt.address}: TLS refused ({attempt.tls_error})")
        elif attempt.status:
            reasons.append(f"{attempt.address}: answered {attempt.status}")
        elif attempt.error:
            reasons.append(f"{attempt.address}: {attempt.error}")
        else:
            reasons.append(f"{attempt.address}: no reply")
    return False, "; ".join(reasons)


def _profile_requests(profile: ConnectionProfile) -> list[tuple[bytes, str]]:
    """The requests to try, in the order the app tries them."""
    kind = profile.kind
    if kind is ConnectionKind.SSH_PAYLOAD and profile.payload:
        requests = [payload_request(profile)]
        retry = payload_retry_request(profile)
        if retry is not None:
            requests.append(retry)
        return requests
    return [(ws_upgrade_request(profile), f"websocket upgrade {_quote_path(profile.path or '/')}")]


def _print_attempt(profile: ConnectionProfile, attempt: Attempt, out) -> None:
    print(f"  address {attempt.address}", file=out)
    print(f"    tcp:  {'ok' if attempt.tcp else 'failed'}", file=out)
    if attempt.sni:
        state = "ok" if attempt.tls else "refused"
        detail = f" ({attempt.tls_error})" if attempt.tls_error else ""
        print(f"    tls:  {state}, SNI {attempt.sni}{detail}", file=out)
    if attempt.tls_error:
        return
    print(f"    sent: {attempt.sent}", file=out)
    if attempt.status:
        print(f"    reply: {attempt.status}", file=out)
        for header in attempt.headers[:6]:
            print(f"           {header}", file=out)
        if attempt.body.strip():
            body = " ".join(attempt.body.split())[:BODY_PREVIEW]
            print(f"    body: {body}", file=out)
    elif attempt.error:
        print(f"    error: {attempt.error}", file=out)
    else:
        print("    reply: nothing came back", file=out)
    print(f"    upgraded: {'yes' if attempt.upgraded else 'no'}", file=out)


def check_profile(profile: ConnectionProfile, *, timeout: float = 6.0, tls_timeout: float = 4.0,
                  quiet: bool = False, out=None) -> bool:
    out = out or sys.stdout
    addresses = _addresses_to_try(profile)
    if not quiet:
        print(f"front: {profile.name}", file=out)
        print(f"  host: {profile.connect_host}:{profile.connect_port}  sni: {profile.sni or '(none)'}", file=out)
        print(f"  addresses: {', '.join(addresses) if addresses else '(none resolved)'}", file=out)
        if not ipv6_available():
            print("  ipv6: no route on this machine, so v6 addresses are skipped", file=out)
    requests = _profile_requests(profile)
    attempts: list[Attempt] = []
    for address in addresses:
        for request, sent in requests:
            attempt = check_address(profile, address, request, sent, timeout, tls_timeout)
            attempts.append(attempt)
            if not quiet:
                _print_attempt(profile, attempt, out)
            if attempt.upgraded:
                break
        if any(a.upgraded for a in attempts):
            break
    ok, verdict = _verdict(profile, attempts)
    if quiet:
        print(f"  {'WORKS' if ok else 'FAILS'}  {profile.name[:40]:42} {verdict[:110]}", file=out)
    else:
        print(f"  verdict: {'WORKS' if ok else 'DOES NOT CARRY IT'} - {verdict}", file=out)
        print("", file=out)
    return ok


def _expand(names: Sequence[str]) -> list[str]:
    """Every path a name stands for.

    A shell expands ``*.hc`` before the program is started on Linux and macOS.
    On Windows neither cmd nor PowerShell does that for a native executable, so
    the program expands it itself: without this, ``fronts *.hc`` there reads one
    file literally called ``*.hc``, reports it as missing and checks nothing. A
    name that matches nothing is kept as typed, so the report still names what
    was asked for.
    """
    expanded: list[str] = []
    for name in names:
        if glob.has_magic(name):
            matches = sorted(glob.glob(name, recursive=True))
            if matches:
                expanded.extend(matches)
                continue
        expanded.append(name)
    return expanded


def load_profiles(*, files: Sequence[str] = (), profile_ids: Sequence[str] = ()) -> list[ConnectionProfile]:
    profiles: list[ConnectionProfile] = []
    for name in _expand(files):
        # A glob brings whatever is in the folder. One file that will not parse
        # is a line in the report, not the end of the run.
        try:
            result = load_from_bytes(Path(name).read_bytes(), filename=Path(name).name)
        except Exception as exc:  # noqa: BLE001 - every failure here is a line, not a crash
            print(f"skipped {name}: {exc}", file=sys.stdout)
            continue
        if not result.profiles:
            print(f"skipped {name}: no usable profile in it", file=sys.stdout)
            continue
        profiles.extend(result.profiles)
    if profile_ids:
        stored = restore_profiles()
        for wanted in profile_ids:
            matches = [p for p in stored if profile_key(p) == wanted or wanted in profile_key(p)]
            if not matches:
                raise SystemExit(f"no saved profile matches {wanted!r}")
            profiles.extend(matches)
    return profiles


USAGE = ("usage: fronts FILE ... | --profile-id KEY ...\n"
         "       [--timeout SECONDS] [--tls-timeout SECONDS] [--summary]")


def main(argv: Sequence[str]) -> int:
    args = list(argv)
    files: list[str] = []
    ids: list[str] = []
    timeout = 6.0
    tls_timeout = 4.0
    summary = False
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in {"--profile-id", "--id"}:
            index += 1
            ids.append(args[index])
        elif arg == "--timeout":
            index += 1
            timeout = float(args[index])
        elif arg == "--tls-timeout":
            index += 1
            tls_timeout = float(args[index])
        elif arg in {"--summary", "-s"}:
            summary = True
        elif arg in {"-h", "--help"}:
            print(USAGE, file=sys.stdout)
            return 0
        else:
            files.append(arg)
        index += 1
    if not files and not ids:
        print(USAGE, file=sys.stderr)
        return 2

    profiles = load_profiles(files=files, profile_ids=ids)
    if not profiles:
        print("nothing to check: no file in that input produced a profile", file=sys.stdout)
        return 1

    started = time.time()
    results = [check_profile(profile, timeout=timeout, tls_timeout=tls_timeout, quiet=summary)
               for profile in profiles]
    working = sum(1 for result in results if result)
    print(f"{working} of {len(results)} front(s) upgraded ({time.time() - started:.1f}s)")
    return 0 if working else 1


if __name__ == "__main__":  # pragma: no cover - the module's own entry point
    raise SystemExit(main(sys.argv[1:]))
