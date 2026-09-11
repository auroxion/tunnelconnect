"""Connects over SSH -- optionally via a "payload injection" front host."""

from __future__ import annotations

import socket
import struct
import threading
from pathlib import Path
from typing import Any

import paramiko

from tunnelconnect.connectors.base import BaseConnector, ConnectorStatus
from tunnelconnect.connectors.socks_server import ChannelOpenError, SocketLike, Socks5Server
from tunnelconnect.exceptions import ConnectorError

_TCP_CONNECT_TIMEOUT_SECONDS = 15.0
_PAYLOAD_RESPONSE_READ_TIMEOUT_SECONDS = 3.0
_PAYLOAD_RESPONSE_MAX_BYTES = 4096
_GATEWAY_BODY_PREVIEW_BYTES = 512
_SSH_BANNER_TIMEOUT_SECONDS = 20.0
_SSH_AUTH_TIMEOUT_SECONDS = 20.0
_CHANNEL_OPEN_TIMEOUT_SECONDS = 15.0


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

    def _connect_and_serve(self, stop_event: threading.Event) -> None:
        profile = self.profile
        if not profile.connect_host or not profile.connect_port:
            raise ConnectorError("stage=configuration: profile has no host/port to connect to")

        self.log(f"stage=tcp_connect: connecting to {profile.connect_host}:{profile.connect_port} ...")
        sock = socket.create_connection(
            (profile.connect_host, profile.connect_port), timeout=_TCP_CONNECT_TIMEOUT_SECONDS
        )
        self._raw_socket = sock

        if profile.payload:
            self._send_payload_and_drain_response(sock)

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
        except paramiko.SSHException as exc:
            message = str(exc)
            if "protocol banner" in message.lower():
                message = (
                    "SSH server did not send a protocol banner; the socket may have been closed by the gateway "
                    "or the endpoint is not speaking SSH"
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
            datagram_opener=self._open_datagram if self.profile.enable_udp_forwarding else None,
        )
        self._socks_server = server
        server.start()
        self._set_status(ConnectorStatus.CONNECTED, f"127.0.0.1:{server.bound_port}")
        self._start_configured_forwards()

        while not stop_event.is_set() and transport.is_active():
            stop_event.wait(1.0)

    def _connect_jump_chain(self, transport: paramiko.Transport) -> paramiko.Transport:
        current = transport
        for jump in self.profile.jump_hosts:
            host = str(jump.get("host", ""))
            port = int(jump.get("port", 22))
            username = str(jump.get("username") or self.profile.username or "guest")
            channel = current.open_channel("direct-tcpip", (host, port), ("127.0.0.1", 0), timeout=_CHANNEL_OPEN_TIMEOUT_SECONDS)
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

    def _send_payload_and_drain_response(self, sock: socket.socket) -> None:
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
            self._handle_gateway_response(response)
        except TimeoutError:
            self.log("stage=gateway_response: no response within 3.0s; continuing to SSH")
        except socket.timeout:
            self.log("stage=gateway_response: no response within 3.0s; continuing to SSH")
        finally:
            sock.settimeout(None)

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
            f"{name}={value}" for name, value in headers.items() if name.lower() in {"server", "connection", "content-type"}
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
        profile = self.profile
        private_key = str(values.get("private_key") or profile.private_key)
        passphrase = values.get("private_key_passphrase") or profile.private_key_passphrase
        use_agent = bool(values.get("use_ssh_agent", profile.use_ssh_agent))

        if private_key:
            key_path = Path(private_key).expanduser()
            if not key_path.is_file():
                raise ConnectorError(f"stage=ssh_auth: private key does not exist: {key_path}")
            key_errors: list[str] = []
            for key_type in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey, paramiko.DSSKey):
                try:
                    key = key_type.from_private_key_file(
                        str(key_path), password=passphrase
                    )
                    transport.auth_publickey(username, key)
                    return
                except (paramiko.SSHException, ValueError, OSError) as exc:
                    key_errors.append(str(exc))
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
                f"stage=ssh_auth: server requires an authentication method this app doesn't support: {exc.allowed_types}"
            ) from exc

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

    def _open_datagram(self, dest_host: str, dest_port: int, payload: bytes) -> bytes | None:
        helper = self.profile.extra.get("udp_helper_command") if isinstance(self.profile.extra, dict) else None
        if not helper or self._transport is None or not self._transport.is_active():
            raise ChannelOpenError("SSH UDP forwarding requires an active remote UDP helper command")
        command = str(helper).format(host=dest_host, port=dest_port)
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
