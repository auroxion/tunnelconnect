"""A minimal, local-only SOCKS5 server (RFC 1928, CONNECT and UDP ASSOCIATE).

This is deliberately small in scope: no-auth only (it binds to 127.0.0.1 for
a single local user), CONNECT plus UDP ASSOCIATE when the caller supplies a
``datagram_opener``, and IPv4/IPv6/domain destination addresses. Without a
datagram opener, UDP ASSOCIATE is answered with "command not supported" so a
client falls back to TCP instead of hanging on a broken association.

It is transport-agnostic: callers supply a ``channel_opener`` callback that
turns a requested ``(host, port)`` destination into anything exposing a
socket-like ``recv``/``sendall`` interface -- a plain ``socket.socket`` for
proxy-chaining, or a ``paramiko.Channel`` for tunneling over SSH. Both
satisfy that interface, so the same relay loop drives either.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import re
import selectors
import socket
import struct
import threading
from collections.abc import Callable
from typing import Protocol

_log = logging.getLogger("tunnelconnect.socks_server")

_SOCKS_VERSION = 0x05
_CMD_CONNECT = 0x01
_CMD_UDP_ASSOCIATE = 0x03
_ATYP_IPV4 = 0x01
_ATYP_DOMAIN = 0x03
_ATYP_IPV6 = 0x04

_REPLY_OK = 0x00
_REPLY_GENERAL_FAILURE = 0x01
_REPLY_HOST_UNREACHABLE = 0x04
_REPLY_CONNECTION_REFUSED = 0x05
_REPLY_COMMAND_NOT_SUPPORTED = 0x07

_RELAY_CHUNK_SIZE = 65536
_HANDSHAKE_TIMEOUT_SECONDS = 10.0

#: One label of a DNS name: a letter or digit at each end, up to 63 of them.
#: Underscores are allowed because real host names in this app's own ecosystem
#: carry them; every character that means something to a shell, a path or a
#: command line is not.
_DNS_LABEL = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")


def checked_destination_host(host: str) -> str:
    """The host a SOCKS client asked for, or a refusal.

    A SOCKS5 destination is bytes from whatever local program is using the
    proxy, and the SSH connector writes it into a command that runs on the far
    side of the tunnel (``udp_helper_command``). A host is a literal address or
    a plain name and nothing else, so a semicolon, a space, a quote, a ``$``, a
    backtick or a newline is refused here, where the bytes are still untrusted,
    instead of being quoted correctly at one call site and forgotten at the next.

    Raises:
        ValueError: The destination is not an IP address or a DNS name.
    """
    text = str(host or "")
    if not text:
        raise ValueError("refusing a SOCKS destination with an empty host")
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        pass
    name = text[:-1] if text.endswith(".") else text
    if not name or len(name) > 253:
        raise ValueError(f"refusing a SOCKS destination that is not a DNS name: {text!r}")
    if not all(_DNS_LABEL.match(label) for label in name.split(".")):
        raise ValueError(
            "refusing a SOCKS destination that is not an IP address or a DNS name: "
            f"{text!r}"
        )
    return text


class SocketLike(Protocol):
    """The minimal socket-like surface a channel opener must return."""

    def recv(self, bufsize: int) -> bytes: ...
    def sendall(self, data: bytes) -> None: ...
    def close(self) -> None: ...
    def settimeout(self, value: float | None) -> None: ...


ChannelOpener = Callable[[str, int], SocketLike]
DatagramOpener = Callable[[str, int, bytes], bytes | None]


class ChannelOpenError(Exception):
    """Raised by a ``channel_opener`` to report a specific SOCKS5 failure reply."""

    def __init__(self, message: str, *, reply_code: int = _REPLY_GENERAL_FAILURE) -> None:
        super().__init__(message)
        self.reply_code = reply_code


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        piece = sock.recv(n - len(chunks))
        if not piece:
            raise ConnectionError("client closed the connection during the SOCKS5 handshake")
        chunks.extend(piece)
    return bytes(chunks)


def _send_reply(sock: socket.socket, reply_code: int) -> None:
    # Bound address/port are not meaningful for our use case; clients that
    # talk to a local SOCKS proxy for CONNECT-only traffic ignore them.
    sock.sendall(struct.pack("!BBBB4sH", _SOCKS_VERSION, reply_code, 0x00, _ATYP_IPV4, b"\x00\x00\x00\x00", 0))


def _relay(client_sock: socket.socket, remote: SocketLike, *, on_log: Callable[[str], None]) -> None:
    client_sock.setblocking(False)
    selector = selectors.DefaultSelector()
    selector.register(client_sock, selectors.EVENT_READ, data="client")

    remote_fileno_wrapper: socket.socket | None = None
    if isinstance(remote, socket.socket):
        remote.setblocking(False)
        selector.register(remote, selectors.EVENT_READ, data="remote")
        remote_fileno_wrapper = remote

    try:
        if remote_fileno_wrapper is not None:
            _relay_via_selector(client_sock, remote_fileno_wrapper, selector)
        else:
            _relay_via_threads(client_sock, remote)
    except OSError as exc:
        on_log(f"relay ended: {exc}")
    finally:
        selector.close()
        with contextlib.suppress(OSError):
            client_sock.close()
        with contextlib.suppress(OSError):
            remote.close()


def _relay_via_selector(
    client_sock: socket.socket, remote_sock: socket.socket, selector: selectors.BaseSelector
) -> None:
    while True:
        for key, _ in selector.select(timeout=60):
            source = client_sock if key.data == "client" else remote_sock
            destination = remote_sock if key.data == "client" else client_sock
            try:
                chunk = source.recv(_RELAY_CHUNK_SIZE)
            except BlockingIOError:
                continue
            if not chunk:
                return
            destination.sendall(chunk)


def _relay_via_threads(client_sock: socket.socket, remote: SocketLike) -> None:
    """Fallback relay for non-``socket.socket`` remotes (e.g. paramiko Channel),
    which don't expose a selectable file descriptor the way a raw socket does.
    """
    client_sock.setblocking(True)
    remote.settimeout(None)
    stop = threading.Event()

    def pump(read_from: Callable[[int], bytes], write_to: Callable[[bytes], None]) -> None:
        try:
            while not stop.is_set():
                chunk = read_from(_RELAY_CHUNK_SIZE)
                if not chunk:
                    break
                write_to(chunk)
        except OSError:
            pass
        finally:
            stop.set()

    t1 = threading.Thread(target=pump, args=(client_sock.recv, remote.sendall), daemon=True)
    t2 = threading.Thread(target=pump, args=(remote.recv, client_sock.sendall), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()


class Socks5Server:
    """A local SOCKS5 CONNECT-only proxy backed by a pluggable channel opener."""

    def __init__(
        self, *, bind_host: str, bind_port: int, channel_opener: ChannelOpener,
        on_log: Callable[[str], None], datagram_opener: DatagramOpener | None = None
    ) -> None:
        self._bind_host = bind_host
        self._bind_port = bind_port
        self._channel_opener = channel_opener
        self._datagram_opener = datagram_opener
        self._on_log = on_log
        self._listener: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stopping = threading.Event()

    @property
    def bound_port(self) -> int:
        if self._listener is None:
            raise RuntimeError("server has not been started")
        return self._listener.getsockname()[1]

    def start(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((self._bind_host, self._bind_port))
        listener.listen(16)
        listener.settimeout(1.0)
        self._listener = listener
        self._stopping.clear()
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        self._on_log(f"SOCKS5 proxy listening on {self._bind_host}:{self.bound_port}")

    def stop(self) -> None:
        self._stopping.set()
        if self._listener is not None:
            with contextlib.suppress(OSError):
                self._listener.close()
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)

    def _accept_loop(self) -> None:
        assert self._listener is not None
        while not self._stopping.is_set():
            try:
                client_sock, addr = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle_client, args=(client_sock, addr), daemon=True).start()

    def _handle_client(self, client_sock: socket.socket, addr: tuple[str, int]) -> None:
        client_sock.settimeout(_HANDSHAKE_TIMEOUT_SECONDS)
        try:
            self._do_handshake_and_relay(client_sock)
        except (OSError, ValueError, ConnectionError, ChannelOpenError) as exc:
            self._on_log(f"SOCKS5 client {addr[0]}:{addr[1]} error: {exc}")
            with contextlib.suppress(OSError):
                client_sock.close()

    def _do_handshake_and_relay(self, client_sock: socket.socket) -> None:
        version_and_count = _recv_exact(client_sock, 2)
        version, method_count = version_and_count[0], version_and_count[1]
        if version != _SOCKS_VERSION:
            raise ValueError(f"unsupported SOCKS version: {version}")
        _recv_exact(client_sock, method_count)  # method list; we always choose no-auth
        client_sock.sendall(bytes([_SOCKS_VERSION, 0x00]))

        header = _recv_exact(client_sock, 4)
        _, cmd, _reserved, _atyp_peek = header
        if cmd == _CMD_UDP_ASSOCIATE:
            if self._datagram_opener is None:
                _send_reply(client_sock, _REPLY_COMMAND_NOT_SUPPORTED)
                client_sock.close()
                return
            self._handle_udp_associate(client_sock)
            return
        if cmd != _CMD_CONNECT:
            _send_reply(client_sock, _REPLY_COMMAND_NOT_SUPPORTED)
            client_sock.close()
            return

        # _read_destination expects to read the address type itself, so we
        # rewind by handing it the already-read atyp byte via a tiny shim.
        dest_host, dest_port = self._read_destination_with_known_atyp(client_sock, _atyp_peek)

        try:
            remote = self._channel_opener(dest_host, dest_port)
        except ChannelOpenError as exc:
            self._on_log(f"could not reach {dest_host}:{dest_port}: {exc}")
            _send_reply(client_sock, exc.reply_code)
            client_sock.close()
            return
        except OSError as exc:
            self._on_log(f"could not reach {dest_host}:{dest_port}: {exc}")
            _send_reply(client_sock, _REPLY_HOST_UNREACHABLE)
            client_sock.close()
            return

        _send_reply(client_sock, _REPLY_OK)
        client_sock.settimeout(None)
        _relay(client_sock, remote, on_log=self._on_log)

    def _handle_udp_associate(self, client_sock: socket.socket) -> None:
        datagram_opener = self._datagram_opener
        assert datagram_opener is not None  # caller verified and sent COMMAND_NOT_SUPPORTED otherwise
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.bind((self._bind_host, 0))
        udp_sock.settimeout(_HANDSHAKE_TIMEOUT_SECONDS)
        host, port = udp_sock.getsockname()
        client_sock.sendall(
            struct.pack("!BBBB4sH", _SOCKS_VERSION, _REPLY_OK, 0, _ATYP_IPV4, socket.inet_aton(host), port)
        )
        client_addr = client_sock.getpeername()[0]
        try:
            while True:
                packet, source = udp_sock.recvfrom(65535)
                if source[0] != client_addr:
                    continue
                try:
                    host, port, payload = self._parse_udp_request(packet)
                except ValueError as exc:
                    # A refused or malformed datagram is dropped, not fatal: one
                    # bad packet used to end the whole association.
                    self._on_log(f"SOCKS5 UDP datagram refused: {exc}")
                    continue
                try:
                    reply = datagram_opener(host, port, payload)
                except ChannelOpenError as exc:
                    # One unusable datagram must not tear down the association:
                    # that took SSH profiles down on their first UDP packet.
                    self._on_log(f"SOCKS5 UDP datagram to {host}:{port} could not be tunnelled: {exc}")
                    continue
                if reply is not None:
                    udp_sock.sendto(self._pack_udp_response(host, port, reply), source)
        except (OSError, ValueError, ConnectionError):
            pass
        finally:
            udp_sock.close()

    @staticmethod
    def _parse_udp_request(packet: bytes) -> tuple[str, int, bytes]:
        if len(packet) < 4 or packet[0:2] != b"\x00\x00" or packet[2] != 0:
            raise ValueError("invalid SOCKS5 UDP request")
        offset = 4
        atyp = packet[3]
        if atyp == _ATYP_IPV4:
            host = socket.inet_ntoa(packet[offset : offset + 4])
            offset += 4
        elif atyp == _ATYP_DOMAIN:
            length = packet[offset]
            offset += 1
            host = checked_destination_host(packet[offset : offset + length].decode("ascii"))
            offset += length
        elif atyp == _ATYP_IPV6:
            host = socket.inet_ntop(socket.AF_INET6, packet[offset : offset + 16])
            offset += 16
        else:
            raise ValueError("unsupported SOCKS5 UDP address type")
        port = struct.unpack("!H", packet[offset : offset + 2])[0]
        return host, port, packet[offset + 2 :]

    @staticmethod
    def _pack_udp_response(host: str, port: int, payload: bytes) -> bytes:
        try:
            address = bytes([_ATYP_IPV4]) + socket.inet_aton(host)
        except OSError:
            encoded = host.encode("idna")
            address = bytes([_ATYP_DOMAIN, len(encoded)]) + encoded
        return b"\x00\x00\x00" + address + struct.pack("!H", port) + payload

    @staticmethod
    def _read_destination_with_known_atyp(sock: socket.socket, atyp: int) -> tuple[str, int]:
        if atyp == _ATYP_IPV4:
            addr = socket.inet_ntoa(_recv_exact(sock, 4))
        elif atyp == _ATYP_DOMAIN:
            length = _recv_exact(sock, 1)[0]
            addr = checked_destination_host(_recv_exact(sock, length).decode("ascii", errors="replace"))
        elif atyp == _ATYP_IPV6:
            addr = socket.inet_ntop(socket.AF_INET6, _recv_exact(sock, 16))
        else:
            raise ValueError(f"unsupported SOCKS5 address type: {atyp}")
        (port,) = struct.unpack(">H", _recv_exact(sock, 2))
        return addr, port
