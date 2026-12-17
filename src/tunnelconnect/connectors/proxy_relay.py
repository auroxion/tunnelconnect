"""Connector for configs that already specify a plain SOCKS5 or HTTP CONNECT
proxy (no SSH/V2Ray tunneling involved). Exposes a local SOCKS5 proxy that
chains each request through to the remote proxy, so the rest of the app
(and the system-proxy integration) only ever needs to know about one local
SOCKS5 endpoint regardless of which upstream protocol a given profile uses.
"""

from __future__ import annotations

import base64
import socket
import struct
import threading
from typing import Any

from tunnelconnect.connectors.base import BaseConnector, ConnectorStatus
from tunnelconnect.connectors.socks_server import ChannelOpenError, SocketLike, Socks5Server
from tunnelconnect.exceptions import ConnectorError
from tunnelconnect.profile import ConnectionKind

_UPSTREAM_CONNECT_TIMEOUT_SECONDS = 15.0


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise ValueError("upstream SOCKS5 proxy closed the control connection")
        chunks.extend(chunk)
    return bytes(chunks)


def _encode_udp_address(host: str, port: int) -> bytes:
    try:
        return bytes([1]) + socket.inet_aton(host) + struct.pack("!H", port)
    except OSError:
        encoded = host.encode("idna")
        return bytes([3, len(encoded)]) + encoded + struct.pack("!H", port)


def _decode_udp_packet(packet: bytes) -> tuple[str, int, bytes]:
    if len(packet) < 4 or packet[:3] != b"\x00\x00\x00":
        raise ValueError("invalid upstream SOCKS5 UDP response")
    offset = 4
    atyp = packet[3]
    if atyp == 1:
        host = socket.inet_ntoa(packet[offset : offset + 4])
        offset += 4
    elif atyp == 3:
        length = packet[offset]
        offset += 1
        host = packet[offset : offset + length].decode("idna")
        offset += length
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, packet[offset : offset + 16])
        offset += 16
    else:
        raise ValueError("unsupported upstream SOCKS5 UDP address type")
    port = struct.unpack("!H", packet[offset : offset + 2])[0]
    return host, port, packet[offset + 2 :]


class ProxyRelayConnector(BaseConnector):
    """Chains a local SOCKS5 proxy to a remote SOCKS5 or HTTP CONNECT proxy."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._server: Socks5Server | None = None

    def _connect_and_serve(self, stop_event: threading.Event) -> None:
        profile = self.profile
        if not profile.connect_host or not profile.connect_port:
            raise ConnectorError("Profile has no proxy host/port to connect to.")

        self.log(f"verifying upstream proxy {profile.connect_host}:{profile.connect_port} is reachable ...")
        probe = socket.create_connection(
            (profile.connect_host, profile.connect_port), timeout=_UPSTREAM_CONNECT_TIMEOUT_SECONDS
        )
        probe.close()

        self.log("upstream reachable; starting local SOCKS5 proxy ...")
        server = Socks5Server(
            bind_host="127.0.0.1",
            bind_port=self.local_port,
            channel_opener=self._open_channel,
            on_log=self.log,
            datagram_opener=self._open_datagram,
        )
        self._server = server
        server.start()
        self._set_status(ConnectorStatus.CONNECTED, f"127.0.0.1:{server.bound_port}")

        while not stop_event.is_set():
            stop_event.wait(1.0)

    def _open_channel(self, dest_host: str, dest_port: int) -> SocketLike:
        profile = self.profile
        sock = socket.create_connection(
            (profile.connect_host, profile.connect_port), timeout=_UPSTREAM_CONNECT_TIMEOUT_SECONDS
        )
        try:
            if profile.kind is ConnectionKind.HTTP_PROXY:
                _http_connect(sock, dest_host, dest_port, profile.proxy_username, profile.proxy_password)
            else:
                _socks5_connect(sock, dest_host, dest_port, profile.proxy_username, profile.proxy_password)
        except (OSError, ValueError) as exc:
            sock.close()
            raise ChannelOpenError(str(exc)) from exc
        return sock

    def _open_datagram(self, dest_host: str, dest_port: int, payload: bytes) -> bytes | None:
        if self.profile.kind is not ConnectionKind.SOCKS_PROXY:
            raise ValueError("HTTP CONNECT proxies do not support UDP ASSOCIATE")
        control = socket.create_connection(
            (self.profile.connect_host, self.profile.connect_port), timeout=_UPSTREAM_CONNECT_TIMEOUT_SECONDS
        )
        try:
            methods = b"\x00\x02" if self.profile.proxy_username or self.profile.proxy_password else b"\x00"
            control.sendall(bytes([5, len(methods)]) + methods)
            reply = _recv_exact(control, 2)
            if reply[1] == 2:
                user = self.profile.proxy_username.encode()
                password = self.profile.proxy_password.encode()
                control.sendall(bytes([1, len(user)]) + user + bytes([len(password)]) + password)
                if _recv_exact(control, 2)[1] != 0:
                    raise ValueError("upstream SOCKS5 authentication failed")
            elif reply[1] != 0:
                raise ValueError("upstream SOCKS5 proxy rejected UDP authentication")
            control.sendall(struct.pack("!BBBB4sH", 5, 3, 0, 1, b"\x00" * 4, 0))
            header = _recv_exact(control, 10)
            if header[1] != 0:
                raise ValueError("upstream SOCKS5 proxy rejected UDP ASSOCIATE")
            relay_host = socket.inet_ntoa(header[4:8]) or self.profile.connect_host
            relay_port = struct.unpack("!H", header[8:10])[0]
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                udp.settimeout(_UPSTREAM_CONNECT_TIMEOUT_SECONDS)
                address = _encode_udp_address(dest_host, dest_port)
                udp.sendto(b"\x00\x00\x00" + address + payload, (relay_host, relay_port))
                response, _ = udp.recvfrom(65535)
                _, _, response_payload = _decode_udp_packet(response)
                return response_payload
            finally:
                udp.close()
        finally:
            control.close()

    def _request_stop(self) -> None:
        if self._server is not None:
            self._server.stop()


def _socks5_connect(
    sock: socket.socket, dest_host: str, dest_port: int, username: str = "", password: str = ""
) -> None:
    methods = b"\x00\x02" if username or password else b"\x00"
    sock.sendall(bytes([0x05, len(methods)]) + methods)
    reply = sock.recv(2)
    if len(reply) != 2 or reply[0] != 0x05:
        raise ValueError("upstream SOCKS5 proxy returned an invalid handshake")
    if reply[1] == 0x02:
        user_bytes, password_bytes = username.encode(), password.encode()
        if len(user_bytes) > 255 or len(password_bytes) > 255:
            raise ValueError("upstream SOCKS5 credentials are too long")
        sock.sendall(bytes([0x01, len(user_bytes)]) + user_bytes + bytes([len(password_bytes)]) + password_bytes)
        auth_reply = sock.recv(2)
        if len(auth_reply) != 2 or auth_reply[1] != 0x00:
            raise ValueError("upstream SOCKS5 proxy rejected username/password authentication")
    elif reply[1] != 0x00:
        raise ValueError("upstream SOCKS5 proxy rejected supported authentication methods")

    dest_bytes = dest_host.encode("ascii", errors="ignore")
    request = bytes([0x05, 0x01, 0x00, 0x03, len(dest_bytes)]) + dest_bytes + struct.pack(">H", dest_port)
    sock.sendall(request)

    header = sock.recv(4)
    if len(header) != 4 or header[1] != 0x00:
        raise ValueError(f"upstream SOCKS5 proxy refused CONNECT (reply code {header[1] if len(header) > 1 else '?'})")
    atyp = header[3]
    if atyp == 0x01:
        sock.recv(4 + 2)
    elif atyp == 0x03:
        length = sock.recv(1)[0]
        sock.recv(length + 2)
    elif atyp == 0x04:
        sock.recv(16 + 2)


def _http_connect(sock: socket.socket, dest_host: str, dest_port: int, username: str = "", password: str = "") -> None:
    auth_header = ""
    if username or password:
        token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
        auth_header = f"Proxy-Authorization: Basic {token}\r\n"
    request = (
        f"CONNECT {dest_host}:{dest_port} HTTP/1.1\r\n"
        f"Host: {dest_host}:{dest_port}\r\n"
        f"{auth_header}"
        "Proxy-Connection: keep-alive\r\n\r\n"
    )
    sock.sendall(request.encode("ascii"))

    response = bytearray()
    sock.settimeout(_UPSTREAM_CONNECT_TIMEOUT_SECONDS)
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            raise ValueError("upstream HTTP proxy closed the connection before completing CONNECT")
        response.extend(chunk)
    sock.settimeout(None)

    status_line = response.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    if " 200 " not in f" {status_line} ":
        raise ValueError(f"upstream HTTP proxy refused CONNECT: {status_line}")
