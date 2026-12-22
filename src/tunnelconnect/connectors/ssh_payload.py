"""Connects over SSH -- optionally via a "payload injection" front host."""

from __future__ import annotations

import contextlib
import ipaddress
import re
import json
import os
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
from collections import deque
from pathlib import Path
from typing import Any

import paramiko

from tunnelconnect import winproc
from tunnelconnect.connectors.base import BaseConnector, ConnectorStatus
from tunnelconnect.connectors.socks_server import ChannelOpenError, SocketLike, Socks5Server
from tunnelconnect.connectors.v2ray_core import build_core_config
from tunnelconnect.core_config import validate_config
from tunnelconnect.exceptions import ConnectorError, MissingRuntimeError
from tunnelconnect import bundled
from tunnelconnect.profile import (
    ConnectionKind,
    ConnectionProfile,
    _sanitize_dark_tunnel_v2ray,
    substitute_placeholders,
)

_CHAIN_STARTUP_GRACE_SECONDS = 1.5
_TCP_CONNECT_TIMEOUT_SECONDS = 15.0
#: Ports that mean TLS when the config says nothing about it. A payload
#: written in the clear to one of these is refused by any real TLS endpoint.
_TLS_PORTS = frozenset({443, 8443, 2053, 2083, 2087, 2096})

_PAYLOAD_RESPONSE_READ_TIMEOUT_SECONDS = 3.0
_PAYLOAD_RESPONSE_MAX_BYTES = 4096
_GATEWAY_BODY_PREVIEW_BYTES = 512
_SSH_BANNER_TIMEOUT_SECONDS = 20.0
_SSH_AUTH_TIMEOUT_SECONDS = 20.0
_CHANNEL_OPEN_TIMEOUT_SECONDS = 15.0


_CHAIN_TAG = "tunnelconnect-ssh-chain"


def _loadable_key_types() -> tuple[Any, ...]:
    """Private-key classes this paramiko build can load, best first.

    paramiko 4.0 removed DSA support and with it ``DSSKey``, so the list is built
    from what the installed version ships rather than naming a class that may not
    exist. Ed25519 first, then ECDSA, then RSA: the same preference order the
    handshake uses.
    """
    return tuple(
        getattr(paramiko, name)
        for name in ("Ed25519Key", "ECDSAKey", "RSAKey", "DSSKey")
        if hasattr(paramiko, name)
    )


def _looks_like_dsa_key(path: Path) -> bool:
    """True when a private-key file is a DSA key (PEM header or OpenSSH type)."""
    try:
        head = path.read_bytes()[:2048]
    except OSError:
        return False
    return b"DSA PRIVATE KEY" in head or b"ssh-dss" in head


def _build_chain_config(embedded: dict[str, Any], *, socks_port: int, core_port: int) -> dict[str, Any]:
    """Assemble the xray config for Dark Tunnel's inject-mode chain.

    The embedded VLESS outbound is preserved untouched from the config, and a
    sibling SOCKS outbound pointed at the SSH tunnel's local listener dials
    for it: the core must reach its VLESS endpoint through the SSH tunnel,
    not directly (the carrier usually can't reach it directly -- that's the
    whole point of inject mode). ``sockopt.dialerProxy`` carries the tag of
    that sibling outbound.
    """
    core_profile = ConnectionProfile(
        name="chain",
        kind=ConnectionKind.VLESS,
        source_format="dark_tunnel",
        core_config=_sanitize_dark_tunnel_v2ray(json.loads(json.dumps(embedded))),
    )
    config = build_core_config(core_profile, local_port=core_port)
    if not config["outbounds"]:
        raise ConnectorError("stage=inject_chain: embedded V2Ray config has no outbounds to chain through")
    config["outbounds"][0]["sockopt"] = {"dialerProxy": _CHAIN_TAG}
    config["outbounds"].append(
        {
            "protocol": "socks",
            "tag": _CHAIN_TAG,
            "settings": {"servers": [{"address": "127.0.0.1", "port": socks_port}]},
        }
    )
    return config


def authenticate_transport(transport: paramiko.Transport, profile: ConnectionProfile,
                           values: dict[str, Any] | None = None, *,
                           username: str | None = None) -> None:
    """Log in over ``transport`` with ``profile``'s own credentials.

    Module level so the connection probe can test a profile without building a
    connector: a probe that logged in its own way would be testing itself.
    """
    values = values or {}
    username = username or profile.username or "guest"
    private_key = str(values.get("private_key") or profile.private_key)
    passphrase = values.get("private_key_passphrase") or profile.private_key_passphrase
    use_agent = bool(values.get("use_ssh_agent", profile.use_ssh_agent))

    if private_key:
        key_path = Path(private_key).expanduser()
        if not key_path.is_file():
            raise ConnectorError(f"stage=ssh_auth: private key does not exist: {key_path}")
        if not hasattr(paramiko, "DSSKey") and _looks_like_dsa_key(key_path):
            raise ConnectorError(
                "stage=ssh_auth: this is a DSA key and paramiko 5 no longer supports DSA; "
                "convert it to Ed25519, ECDSA or RSA"
            )
        key_errors: list[str] = []
        key_types = _loadable_key_types()
        if not key_types:  # pragma: no cover - every supported paramiko ships at least RSA
            raise ConnectorError("stage=ssh_auth: this paramiko build exposes no private-key loaders")
        for key_type in key_types:
            try:
                key = key_type.from_private_key_file(str(key_path), password=passphrase)
                transport.auth_publickey(username, key)
                return
            except (paramiko.SSHException, ValueError, OSError) as exc:
                key_errors.append(f"{key_type.__name__}: {exc}")
        raise ConnectorError(f"stage=ssh_auth: could not load private key: {'; '.join(key_errors)}")

    if use_agent:
        agent = paramiko.Agent()
        try:
            for key in agent.get_keys():
                try:
                    transport.auth_publickey(username, key)
                    return
                except paramiko.AuthenticationException:
                    continue
        finally:
            agent.close()
        raise ConnectorError("stage=ssh_auth: SSH agent had no accepted key")

    password = values.get("password", profile.password)
    if password:
        transport.auth_password(username, password, event=None)
        return

    try:
        transport.auth_none(username)
        return
    except paramiko.BadAuthenticationType as exc:
        if "password" in exc.allowed_types:
            transport.auth_password(username, "", event=None)
            return
        raise ConnectorError(
            f"stage=ssh_auth: server requires an unsupported authentication method: {exc.allowed_types}"
        ) from exc


class SshPayloadConnector(BaseConnector):
    """SSH-over-(optionally-injected-front-connection) with a local SOCKS5 proxy."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._transport: paramiko.Transport | None = None
        self._socks_server: Socks5Server | None = None
        self._raw_socket: socket.socket | None = None
        self._forward_listeners: list[socket.socket] = []
        self._forward_threads: list[threading.Thread] = []
        self._jump_transports: list[paramiko.Transport] = []
        self._chain_process: subprocess.Popen[str] | None = None
        self._chain_config_path: Path | None = None
        self._chain_output: deque[str] = deque(maxlen=400)

    def _dial_host(self, profile: ConnectionProfile) -> str:
        """The address to dial: the config's name, except on Windows.

        Windows has no resolver of ours answering the endpoint's own name once
        the device is routed, so there the dial goes to the address the name
        resolved to before the tunnel existed. SNI and the Host header still
        carry the name, so the front and the certificate see what the config
        said.
        """
        address = (self.endpoint_address or "").strip()
        host = (profile.connect_host or "").strip()
        if sys.platform == "win32" and address and host and address != host:
            if not getattr(self, "_said_windows_pin", False):
                self._said_windows_pin = True
                self.log(
                    f"stage=tcp_connect: dialling {host} at {address} on Windows, because the routed device "
                    f"cannot resolve the endpoint's own name; the Host header and SNI still say {host}"
                )
            return address
        return host

    def _connect_and_serve(self, stop_event: threading.Event) -> None:
        profile = self.profile
        if not profile.connect_host or not profile.connect_port:
            raise ConnectorError("stage=configuration: profile has no host/port to connect to")
        if profile.connect_host in {"localhost", "127.0.0.1", "::1"} and profile.ssh_host not in {
            "localhost",
            "127.0.0.1",
            "::1",
            "",
        }:
            # A real SSH endpoint was configured elsewhere; dialing loopback
            # here would just refuse connections on the local machine.
            raise ConnectorError(
                f"stage=configuration: refusing to connect to {profile.connect_host}:{profile.connect_port} "
                f"when the SSH endpoint is {profile.ssh_host}:{profile.ssh_port}; profile is misconfigured"
            )

        # The config's hostname is dialled as a name. Resolving it here and
        # dialling the address instead was our decision, not the config's: it
        # froze one member of a rotating record for the whole session, and the
        # config's own selection never got a say. Resolving the tunnel's own
        # server while the tunnel is what does the resolving is a real loop, but
        # it is the resolver's job to break it, not this dial's.
        dial_host = self._dial_host(profile)
        self.log(f"stage=tcp_connect: connecting to {profile.connect_host}:{profile.connect_port} ...")
        sock = socket.create_connection(
            (dial_host, profile.connect_port), timeout=_TCP_CONNECT_TIMEOUT_SECONDS
        )
        self._raw_socket = sock

        # Before anything is written: a payload sent in the clear to a TLS port
        # is answered with "the plain HTTP request was sent to HTTPS port", and
        # the SSH handshake after it would be refused the same way.
        if self._wants_tls():
            sock = self._start_tls(sock, lambda: socket.create_connection(
                (dial_host, profile.connect_port), timeout=_TCP_CONNECT_TIMEOUT_SECONDS))
            self._raw_socket = sock

        if profile.payload:
            sock = self._send_payload_and_drain_response(sock)

        ssh_target = (
            f"{profile.ssh_host}:{profile.ssh_port}"
            if profile.ssh_host
            else f"{profile.connect_host}:{profile.connect_port}"
        )
        self.log(f"stage=ssh_banner: starting SSH handshake with {ssh_target} ...")
        transport = paramiko.Transport(sock)
        transport.banner_timeout = _SSH_BANNER_TIMEOUT_SECONDS
        transport.set_keepalive(30)
        self._transport = transport

        try:
            transport.start_client(timeout=_SSH_BANNER_TIMEOUT_SECONDS)
            self._authenticate(transport)
            transport = self._connect_jump_chain(transport)
            self._transport = transport
        except paramiko.AuthenticationException as exc:
            # A rejected login is neither a banner nor a gateway problem. Filed
            # under ssh_banner it sent the reader to the wrong stage.
            raise ConnectorError(
                f"stage=ssh_auth: the server rejected these credentials ({exc})"
            ) from exc
        except paramiko.SSHException as exc:
            message = str(exc)
            lowered = message.lower()
            if "protocol banner" in lowered:
                message = (
                    "SSH server did not send a protocol banner; the socket may have been closed by the gateway "
                    "or the endpoint is not speaking SSH"
                )
            elif "kex" in lowered or "incompatible" in lowered or "ssh-rsa" in lowered:
                message = (
                    f"{message}. paramiko 5 removed the SHA-1 key exchanges and ssh-rsa signatures, so a server "
                    "that offers only those cannot be reached from this build; update the server, or use a "
                    "paramiko 3.x install for that host"
                )
            raise ConnectorError(f"stage=ssh_banner: {message}") from exc

        if stop_event.is_set():
            return

        self.log("stage=ssh_session: SSH session established; starting local SOCKS5 proxy ...")
        server = Socks5Server(
            bind_host="127.0.0.1",
            bind_port=self.local_port,
            channel_opener=self._open_channel,
            on_log=self.log,
            datagram_opener=self._open_datagram if self._datagrams_supported() else None,
        )
        self._socks_server = server
        server.start()

        core_port = self._start_embedded_v2ray_core(server.bound_port)
        if core_port is not None:
            # Inject mode: the embedded VLESS core is chained behind this SSH
            # tunnel, so the user-facing proxy is the core's own local SOCKS.
            self._set_status(ConnectorStatus.CONNECTED, f"127.0.0.1:{core_port}")
        else:
            self._set_status(ConnectorStatus.CONNECTED, f"127.0.0.1:{server.bound_port}")
        self._start_configured_forwards()

        while not stop_event.is_set() and transport.is_active():
            stop_event.wait(1.0)

    def _start_embedded_v2ray_core(self, socks_port: int) -> int | None:
        """Spawn xray/v2ray behind this SSH tunnel when the config requested it.

        Dark Tunnel's "inject mode" routes the embedded VLESS core's traffic
        through the SSH payload connection (the carrier often can't reach the
        VLESS endpoint directly). The core's own local SOCKS listener becomes
        the user-facing proxy port. Returns its port, or None when the profile
        doesn't request the chain.
        """
        embedded = self.profile.extra.get("embedded_v2ray") if isinstance(self.profile.extra, dict) else None
        if not isinstance(embedded, dict):
            return None

        binary = bundled.core_binary("xray")
        if binary is None and not bundled.frozen():
            binary = bundled.core_binary("v2ray")
        if binary is None:
            raise MissingRuntimeError(
                "This config chains a V2Ray core behind SSH (inject mode), but no xray or v2ray "
                "binary was found on PATH.",
                binary_names=("xray", "v2ray"),
                install_hint=bundled.missing_core_detail(
                    "xray",
                    "Install xray-core (https://github.com/XTLS/Xray-core/releases) and ensure the "
                    "'xray' binary is on your PATH, then reconnect.",
                ),
            )

        core_port = self._pick_free_port()
        config = _build_chain_config(embedded, socks_port=socks_port, core_port=core_port)
        problems = validate_config(config)
        if problems:
            raise ConnectorError(
                "stage=inject_chain: the chained config would be rejected: " + "; ".join(problems)
            )

        if self.artifact_dir is not None:
            self.artifact_dir.mkdir(parents=True, exist_ok=True)
            config_path = self.artifact_dir / "xray-chain-config.json"
            config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
        else:
            fd, path_str = tempfile.mkstemp(prefix="tunnelconnect-chain-", suffix=".json")
            config_path = Path(path_str)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(config, fh)
        self._chain_config_path = config_path

        self.log(f"stage=inject_chain: starting {os.path.basename(binary)} behind SSH on 127.0.0.1:{core_port} ...")
        process = winproc.popen(
            [binary, "run", "-c", str(config_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self._chain_process = process
        threading.Thread(target=self._pump_chain_output, args=(process,), daemon=True, name="inject-chain-log").start()
        self._stop_event.wait(_CHAIN_STARTUP_GRACE_SECONDS)
        if process.poll() is not None:
            tail = "\n".join(list(self._chain_output)[-40:])
            self.log(f"stage=inject_chain: chained core output was:\n{tail}")
            raise ConnectorError(
                f"stage=inject_chain: chained V2Ray core exited immediately with code {process.returncode}; "
                f"generated config kept at {config_path}"
            )
        return core_port

    def _pump_chain_output(self, process: subprocess.Popen[str]) -> None:
        if process.stdout is None:
            return
        for line in process.stdout:
            text = line.rstrip()
            self._chain_output.append(text)
            self.log(text)

    @staticmethod
    def _pick_free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]

    def _connect_jump_chain(self, transport: paramiko.Transport) -> paramiko.Transport:
        current = transport
        for jump in self.profile.jump_hosts:
            host = str(jump.get("host", ""))
            port = int(jump.get("port", 22))
            username = str(jump.get("username") or self.profile.username or "guest")
            channel = current.open_channel(
                "direct-tcpip", (host, port), ("127.0.0.1", 0), timeout=_CHANNEL_OPEN_TIMEOUT_SECONDS
            )
            next_transport = paramiko.Transport(channel)
            next_transport.banner_timeout = _SSH_BANNER_TIMEOUT_SECONDS
            next_transport.start_client(timeout=_SSH_BANNER_TIMEOUT_SECONDS)
            self._authenticate_transport(next_transport, username, jump)
            self._jump_transports.append(next_transport)
            current = next_transport
        return current

    def _start_configured_forwards(self) -> None:
        for item in self.profile.local_forwards:
            self._start_local_forward(item)
        for item in self.profile.remote_forwards:
            self._start_remote_forward(item)

    def _start_local_forward(self, item: dict[str, Any]) -> None:
        bind_host = str(item.get("bind_host", "127.0.0.1"))
        bind_port = int(item.get("bind_port", 0))
        destination = (str(item.get("host", "")), int(item.get("port", 0)))
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((bind_host, bind_port))
        listener.listen(16)
        self._forward_listeners.append(listener)
        thread = threading.Thread(target=self._local_forward_loop, args=(listener, destination), daemon=True)
        self._forward_threads.append(thread)
        thread.start()
        self.log(f"local forward listening on {listener.getsockname()[0]}:{listener.getsockname()[1]}")

    def _local_forward_loop(self, listener: socket.socket, destination: tuple[str, int]) -> None:
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            try:
                remote = self._open_channel(*destination)
                threading.Thread(target=_relay_socket_like, args=(client, remote), daemon=True).start()
            except (OSError, ChannelOpenError):
                client.close()

    def _start_remote_forward(self, item: dict[str, Any]) -> None:
        if self._transport is None:
            return
        bind_host = str(item.get("bind_host", "127.0.0.1"))
        bind_port = int(item.get("bind_port", 0))
        destination = (str(item.get("host", "")), int(item.get("port", 0)))
        listener = self._transport.request_port_forward(bind_host, bind_port)
        self._forward_listeners.append(listener)
        thread = threading.Thread(target=self._remote_forward_loop, args=(listener, destination), daemon=True)
        self._forward_threads.append(thread)
        thread.start()
        self.log(f"remote forward listening on {bind_host}:{bind_port}")

    def _remote_forward_loop(self, listener: Any, destination: tuple[str, int]) -> None:
        while True:
            channel = listener.accept(1.0)
            if channel is None:
                continue
            try:
                remote = self._open_channel(*destination)
                threading.Thread(target=_relay_socket_like, args=(channel, remote), daemon=True).start()
            except (OSError, ChannelOpenError):
                channel.close()

    def _wants_tls(self) -> bool:
        """Whether this profile's payload and SSH handshake travel inside TLS.

        The config says so when it lists SSL among its methods; that is read into
        ``profile.tls``. When it says nothing, a TLS port decides: writing a
        plain payload to port 443 is what produced a Cloudflare 400 four times
        over, and a config that really wanted plain HTTP on that port would be
        the odd one out.
        """
        if self.profile.tls:
            return True
        return int(self.profile.connect_port or 0) in _TLS_PORTS

    def _configured_sni(self) -> str:
        """The config's SNI, with any placeholder tokens resolved.

        A config can write [host] in its SNI field exactly as it does in the
        payload. Sending the token itself asks every front for a name no zone
        serves, which is a handshake failure that looks like a dead config.
        """
        raw = (self.profile.sni or "").strip()
        if not raw:
            return ""
        return substitute_placeholders(
            raw, target_host=self._front_name() or self.profile.connect_host,
            target_port=self.profile.connect_port,
        ).strip()

    def _front_name(self) -> str:
        """The name the payload's own requests carry in Host.

        That is the zone the front serves, so it is the name to ask for when the
        configured SNI does not work: falling back to the connect host instead
        lands the session in whatever zone that address answers for.
        """
        for block in reversed(self._payload_request_blocks()):
            match = re.search(r"(?im)^Host:[ \t]*([^\s]+)", block)
            if match:
                # A Host line can end in the payload's own tokens ([crlf] and
                # friends) when the config wrote it that way; the name stops
                # where the token starts.
                name = match.group(1).strip().split("[")[0].rstrip(".:")
                if name and not _is_ip_literal(name):
                    return name
        return self.profile.ssh_host or ""

    def _start_tls(self, sock: socket.socket, connect) -> ssl.SSLSocket:
        """Wrap the socket, asking for the configured name, then the front, then the host.

        A config's SNI is often stale or a decoy: it asks for a name its front
        does not serve and the handshake is refused, while the front answers
        happily for the name the payload itself uses. That name is tried before
        the connect host, and the log says which name the session ended up on.
        """
        host = self.profile.connect_host
        configured = self._configured_sni()
        front = self._front_name()
        names: list[str] = []
        for name in (configured, front, host):
            if name and name not in names:
                names.append(name)
        why = "the config asks for SSL" if self.profile.tls else f"port {self.profile.connect_port} is a TLS port"
        bypass = bool(self.profile.extra.get("ssl_bypass")) if isinstance(self.profile.extra, dict) else False
        # A decoy name is the point of these configs: the certificate presented
        # belongs to the front host, never to the name being asked for, so
        # verifying against the decoy can only fail. HTTP Injector and HTTP
        # Custom do not verify in that case either.
        decoy = bool(configured) and configured != host
        context = ssl.create_default_context()
        if bypass or decoy:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            reason = "this config asks for that" if bypass else f"{configured} is a decoy name, not the host"
            self.log(f"stage=tls: certificate verification is off, because {reason}")
        else:
            self.log(f"stage=tls: the certificate will be verified against {host}")
        last_error: Exception | None = None
        for index, name in enumerate(names):
            self.log(f"stage=tls: starting TLS with {name} ({why}); payload and SSH travel inside it")
            try:
                wrapped = context.wrap_socket(sock, server_hostname=name)
                self.log(f"stage=tls: the session is with {name}")
                return wrapped
            except Exception as exc:  # noqa: BLE001 - every failure here must reach the log
                last_error = exc
                with contextlib.suppress(Exception):
                    sock.close()
                if index + 1 < len(names):
                    self.log(
                        f"stage=tls: {name} was refused ({type(exc).__name__}: {exc}); "
                        f"trying {names[index + 1]}"
                    )
                    try:
                        sock = connect()
                    except Exception as reopen_exc:  # noqa: BLE001
                        raise ConnectorError(
                            f"stage=tls: could not reconnect to try {names[index + 1]} "
                            f"({type(reopen_exc).__name__}: {reopen_exc})"
                        ) from reopen_exc
                    continue
                # The last name failing has no successor to log, and a TLS
                # failure with no line at all is worse than a wrong one.
                self.log(f"stage=tls: {name} was refused ({type(exc).__name__}: {exc})")
                break
        raise ConnectorError(
            f"stage=tls: no TLS session with {', '.join(names)} "
            f"({type(last_error).__name__}: {last_error}); nothing was sent, so the payload and the SSH "
            "handshake were not attempted"
        ) from last_error

    def _send_payload_and_drain_response(self, sock: socket.socket) -> socket.socket:
        """Send the injector payload and return the socket the SSH handshake uses.

        A payload can hold a decoy request followed by the real one. Some fronts
        refuse the pair (403 for a host they do not serve) and accept the second
        request on its own with 101 Switching Protocols, so a 4xx reply is
        retried once on a fresh connection with that request alone. The retry
        only runs when the payload really holds more than one request, so a
        single-request payload behaves exactly as before.
        """
        self.log("stage=gateway_payload: sending injector payload ...")
        try:
            sock.sendall(self.profile.payload.encode("utf-8", errors="replace"))
        except OSError as exc:
            raise ConnectorError(f"stage=gateway_payload: could not send injector payload: {exc}") from exc

        sock.settimeout(_PAYLOAD_RESPONSE_READ_TIMEOUT_SECONDS)
        try:
            response = sock.recv(_PAYLOAD_RESPONSE_MAX_BYTES)
            if not response:
                self.log("stage=gateway_response: gateway closed without a response; SSH was not attempted")
                raise ConnectorError(
                    "stage=gateway_response: gateway closed the connection without accepting the payload; "
                    "likely payload/endpoint protocol mismatch (check TLS-vs-plain-HTTP, Host, method, and CRLFs)"
                )
        except TimeoutError:
            self.log("stage=gateway_response: no response within 3.0s; continuing to SSH")
            return sock
        except socket.timeout:
            self.log("stage=gateway_response: no response within 3.0s; continuing to SSH")
            return sock
        finally:
            sock.settimeout(None)

        status_code = _status_code(_parse_http_response(response)[0] or "")
        if status_code is not None and 400 <= status_code < 500 and len(self._payload_request_blocks()) > 1:
            retried = self._retry_with_last_request(status_code)
            if retried is not None:
                return retried
        self._handle_gateway_response(response)
        return sock

    def _payload_request_blocks(self) -> list[str]:
        """The blank-line-separated requests a payload holds, in order."""
        payload = (self.profile.payload or "").strip()
        if not payload:
            return []
        # A blank line separates the requests, and a payload written with CRLF
        # has "\r\n\r\n" there, which a plain "\n\n" split would miss.
        return [block for block in re.split(r"\r?\n[ \t]*\r?\n", payload) if block.strip()]

    def _last_request_block(self) -> str:
        """The payload's last request on its own, with the front named as its Host.

        The Host is forced only when the request names the connect host, because
        a front answers for its own name and refuses the address it was dialled
        at. Anything else in the request is left as the file wrote it.
        """
        blocks = self._payload_request_blocks()
        if len(blocks) < 2:
            return ""
        block = blocks[-1].rstrip()
        host = self.profile.connect_host
        front = self.profile.sni or ""
        if host and front and host != front:
            block = re.sub(r"(?im)^Host:[ \t]*" + re.escape(host) + r"[ \t]*$", f"Host: {front}", block)
        # The blank line that ends the request is part of the payload's shape,
        # not padding: without it the front keeps waiting for the rest of the
        # request and never answers.
        return block + "\r\n\r\n"

    def _retry_with_last_request(self, status_code: int) -> socket.socket | None:
        """Reconnect and send only the payload's last request. None means it failed."""
        block = self._last_request_block()
        if not block:
            return None
        first_line = block.strip().splitlines()[0] if block.strip() else ""
        self.log(
            f"stage=gateway_response: {status_code} for the whole payload; retrying this attempt with the "
            f"last request on its own ({first_line})"
        )
        dial_host = self._dial_host(self.profile)
        try:
            sock = socket.create_connection(
                (dial_host, self.profile.connect_port), timeout=_TCP_CONNECT_TIMEOUT_SECONDS
            )
            if self._wants_tls():
                sock = self._start_tls(sock, lambda: socket.create_connection(
                    (dial_host, self.profile.connect_port), timeout=_TCP_CONNECT_TIMEOUT_SECONDS))
            self._raw_socket = sock
            sock.sendall(block.encode("utf-8", errors="replace"))
            sock.settimeout(_PAYLOAD_RESPONSE_READ_TIMEOUT_SECONDS)
            try:
                response = sock.recv(_PAYLOAD_RESPONSE_MAX_BYTES)
            except (TimeoutError, socket.timeout):
                self.log("stage=gateway_response: the last request was not answered within 3.0s")
                with contextlib.suppress(Exception):
                    sock.close()
                raise ConnectorError(
                    "stage=gateway_response: the front never answered the last request, so the connection "
                    "was not upgraded and SSH was not attempted. Speaking SSH into a socket that is not a "
                    "tunnel fails as a banner or credential error, which is not what happened here."
                )
            finally:
                sock.settimeout(None)
        except OSError as exc:
            # Only the reconnect belongs here: a TLS or protocol failure raised
            # below is the attempt's own answer and must reach the caller.
            self.log(f"stage=gateway_response: the retry with the last request could not connect ({exc})")
            return None

        if not response:
            self.log("stage=gateway_response: the front closed the connection on the last request")
            with contextlib.suppress(Exception):
                sock.close()
            return None
        status_line = _parse_http_response(response)[0] or ""
        code = _status_code(status_line)
        if code != 101:
            # Only a switch of protocols makes this socket a tunnel. Anything
            # else - a refusal, a plain page, or bytes that are not HTTP - is a
            # failed attempt, not an invitation to start SSH on it.
            self.log(
                f"stage=gateway_response: the last request did not switch protocols "
                f"({status_line or 'no status line'})"
            )
            with contextlib.suppress(Exception):
                sock.close()
            return None
        self.log(f"stage=gateway_response: the last request was accepted ({status_line})")
        return sock

    def _handle_gateway_response(self, response: bytes) -> None:
        status_line, headers, body = _parse_http_response(response)
        if status_line is None:
            preview = _compact_bytes(response[:_GATEWAY_BODY_PREVIEW_BYTES])
            self.log(
                f"stage=gateway_response: non-HTTP response ({len(response)} bytes); "
                f"preview={preview}; continuing to SSH"
            )
            return

        status_code = _status_code(status_line)
        header_summary = ", ".join(
            f"{name}={value}"
            for name, value in headers.items()
            if name.lower() in {"server", "connection", "content-type"}
        )
        body_preview = _compact_bytes(body[:_GATEWAY_BODY_PREVIEW_BYTES])
        detail = f"status={status_line}"
        if header_summary:
            detail += f" headers=[{header_summary}]"
        if body_preview:
            detail += f" body={body_preview}"
        self.log(f"stage=gateway_response: {detail}")

        if status_code is not None and status_code >= 400:
            raise ConnectorError(
                f"stage=gateway_response: gateway rejected the injector payload with {status_line}; "
                f"SSH was not attempted. Likely payload/protocol mismatch: verify the HTTP method, Host/SNI, "
                f"line endings, target host, and whether this endpoint expects TLS before the payload."
            )

    def _authenticate(self, transport: paramiko.Transport) -> None:
        profile = self.profile
        username = profile.username or "guest"
        self._authenticate_transport(transport, username, {})

    def _authenticate_transport(self, transport: paramiko.Transport, username: str, values: dict[str, Any]) -> None:
        authenticate_transport(transport, self.profile, values, username=username)

    def _open_channel(self, dest_host: str, dest_port: int) -> SocketLike:
        if self._transport is None or not self._transport.is_active():
            raise ChannelOpenError("SSH transport is not active")
        try:
            channel = self._transport.open_channel(
                "direct-tcpip", (dest_host, dest_port), ("127.0.0.1", 0), timeout=_CHANNEL_OPEN_TIMEOUT_SECONDS
            )
        except paramiko.SSHException as exc:
            raise ChannelOpenError(str(exc)) from exc
        if channel is None:
            raise ChannelOpenError(f"server refused to open a channel to {dest_host}:{dest_port}")
        return channel

    def _datagrams_supported(self) -> bool:
        """Whether UDP over this SSH session can actually work.

        UDP over SSH needs a remote helper command to carry each datagram. When
        the profile has none, the local SOCKS5 server must answer UDP ASSOCIATE
        with "command not supported" -- otherwise it accepts the association and
        then dies on the first datagram, which is what took SSH profiles down.
        """
        if not self.profile.enable_udp_forwarding:
            return False
        helper = self.profile.extra.get("udp_helper_command") if isinstance(self.profile.extra, dict) else None
        return bool(helper)

    def _open_datagram(self, dest_host: str, dest_port: int, payload: bytes) -> bytes | None:
        helper = self.profile.extra.get("udp_helper_command") if isinstance(self.profile.extra, dict) else None
        if not helper or self._transport is None or not self._transport.is_active():
            raise ChannelOpenError("SSH UDP forwarding requires an active remote UDP helper command")
        # The host arrives from whatever local program is using the SOCKS proxy,
        # and this string becomes a command that runs on the server. It is
        # quoted here as well as validated at the SOCKS parser: the parser is
        # the boundary, and this is the one place the value is turned into a
        # command line.
        command = str(helper).format(
            host=shlex.quote(str(dest_host)), port=shlex.quote(str(dest_port))
        )
        channel = self._transport.open_session()
        channel.exec_command(command)
        frame = struct.pack("!H", len(payload)) + payload
        channel.sendall(frame)
        length_data = channel.recv(2)
        if len(length_data) != 2:
            channel.close()
            return None
        response = channel.recv(struct.unpack("!H", length_data)[0])
        channel.close()
        return response

    def _request_stop(self) -> None:
        for listener in self._forward_listeners:
            try:
                listener.close()
            except OSError:
                pass
        self._forward_listeners.clear()
        if self._chain_process is not None and self._chain_process.poll() is None:
            self._chain_process.terminate()
            try:
                self._chain_process.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self._chain_process.kill()
        self._chain_process = None
        if self._chain_config_path is not None and self.artifact_dir is None:
            self._chain_config_path.unlink(missing_ok=True)
        self._chain_config_path = None
        if self._socks_server is not None:
            self._socks_server.stop()
        if self._transport is not None:
            self._transport.close()
        for transport in self._jump_transports:
            transport.close()
        self._jump_transports.clear()
        if self._raw_socket is not None:
            try:
                self._raw_socket.close()
            except OSError:
                pass


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def _parse_http_response(response: bytes) -> tuple[str | None, dict[str, str], bytes]:
    """Parse just enough of a gateway response for safe, useful diagnostics."""
    header_bytes, separator, body = response.partition(b"\r\n\r\n")
    if not separator:
        header_bytes, separator, body = response.partition(b"\n\n")
    lines = header_bytes.splitlines()
    if not lines or not lines[0].startswith(b"HTTP/"):
        return None, {}, response
    status_line = lines[0].decode("iso-8859-1", errors="replace")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, separator, value = line.partition(b":")
        if separator:
            headers[name.decode("iso-8859-1", errors="replace").strip()] = value.decode(
                "iso-8859-1", errors="replace"
            ).strip()
    return status_line, headers, body


def _status_code(status_line: str) -> int | None:
    parts = status_line.split()
    if len(parts) < 2 or not parts[1].isdigit():
        return None
    return int(parts[1])


def _compact_bytes(value: bytes) -> str:
    return value.decode("utf-8", errors="replace").replace("\r", "").replace("\n", " | ").strip()


def _relay_socket_like(left: Any, right: Any) -> None:
    """Relay bytes between a local socket and an SSH channel/socket."""
    stop = threading.Event()

    def pump(source: Any, target: Any) -> None:
        try:
            while not stop.is_set():
                chunk = source.recv(65536)
                if not chunk:
                    return
                target.sendall(chunk)
        except (OSError, EOFError):
            return
        finally:
            stop.set()

    threads = [
        threading.Thread(target=pump, args=(left, right), daemon=True),
        threading.Thread(target=pump, args=(right, left), daemon=True),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    for stream in (left, right):
        try:
            stream.close()
        except OSError:
            pass
