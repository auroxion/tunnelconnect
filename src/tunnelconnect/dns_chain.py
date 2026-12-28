"""Answer DNS inside the tunnel, with an ordered chain of resolvers.

sing-box takes one DNS upstream and has no fallback of its own, so a single
provider decided whether a working tunnel could resolve anything: a far end that
cannot reach Cloudflare made every lookup fail, and each lookup opened a fresh
connection to it. This is the chain sing-box lacks: a loopback DNS server that
tries resolvers in order, keeps each connection open, and caches answers.

Every upstream connection is dialled through the tunnel's own local SOCKS proxy,
so no lookup ever leaves the machine outside the tunnel.
"""

from __future__ import annotations

import contextlib
import socket
import ssl
import struct
import threading
import time
from collections.abc import Callable, Sequence

#: Resolvers tried in order, after any the profile itself names. Each speaks
#: DNS over TLS on 853: one connection carries many queries, which is what stops
#: a connection per lookup.
DEFAULT_PROVIDERS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9")

#: DNS over TLS.
DOT_PORT = 853

#: DNS over HTTPS, for a network that blocks 853. 443 is used because that is the
#: port the tunnel has already proved it can reach - the connector's own TLS
#: handshake and the health check both go through it - and because a network that
#: blocks DoT rarely blocks HTTPS. Plain DNS on 53 is deliberately not an option:
#: it is unencrypted, and falling back to cleartext without saying so would be
#: worse than answering nothing.
DOH_PORT = 443
DOH_PATH = "/dns-query"

#: Providers whose DoH endpoint cannot be used by this client: Quad9 answers an
#: HTTP/1.1 request on 9.9.9.9 with "505 HTTP Version Not Supported" and wants
#: HTTP/2, which this client does not speak. Its DoT is unaffected, so it stays
#: a provider - it is only not offered a transport that cannot answer.
_NO_DOH = frozenset({"9.9.9.9"})

#: How often the serving loop looks up from the socket to see whether it was
#: stopped. Short enough that a stopped chain releases its port at once, long
#: enough that it costs nothing while it runs.
_SERVE_POLL_SECONDS = 0.25


def _dot_port(provider: str) -> int:
    """The port this provider is asked on over DoT: its own, or 853."""
    _, _, port_text = provider.partition(":")
    try:
        return int(port_text) if port_text else DOT_PORT
    except ValueError:
        return DOT_PORT

#: How long the tunnel endpoint's own name stays pinned to the address the
#: system resolver gave for it. It lasts as long as the resolver does, which is
#: the session: the kill switch's endpoint rules are built from that same
#: address, so letting the pin lapse would let a reconnect resolve the name to
#: an address the rules do not allow, and the tunnel would be reset by its own
#: kill switch.
BOOTSTRAP_TTL_SECONDS = None

#: Answers are kept at most this long, and never longer than their own TTL.
MAX_CACHE_SECONDS = 600.0
MIN_CACHE_SECONDS = 30.0

_QUERY_TIMEOUT = 4.0

#: How long a provider whose channel could not be opened at all is left alone,
#: and the ceiling that doubling stops at. A dead upstream is a state, not a
#: per-query event: without this, every lookup re-dials every provider.
_COOLDOWN_START_SECONDS = 2.0
_COOLDOWN_MAX_SECONDS = 30.0

#: The shortest gap between recovery probes while every provider is cooling
#: down. Recovery must not wait for a timer to expire, but neither may a dead
#: upstream be dialled on every query.
_PROBE_FLOOR_SECONDS = 2.0


def parse_question(packet: bytes) -> tuple[str, int] | None:
    """Return (lower-case name, qtype) for a one-question DNS message."""
    if len(packet) < 12:
        return None
    qdcount = int.from_bytes(packet[4:6], "big")
    if qdcount != 1:
        return None
    offset = 12
    labels: list[str] = []
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0:
            return None
        label = packet[offset + 1:offset + 1 + length]
        labels.append(label.decode("ascii", "replace").lower())
        offset += 1 + length
    if offset + 4 > len(packet):
        return None
    qtype = int.from_bytes(packet[offset:offset + 2], "big")
    return ".".join(labels).lower(), qtype


def _skip_name(packet: bytes, offset: int) -> int:
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0:
            return offset + 2
        offset += 1 + length
    return offset


def answer_ttl(packet: bytes) -> float | None:
    """The shortest TTL in the answer section, or None when there is none."""
    if len(packet) < 12:
        return None
    qdcount = int.from_bytes(packet[4:6], "big")
    ancount = int.from_bytes(packet[6:8], "big")
    offset = 12
    for _ in range(qdcount):
        offset = _skip_name(packet, offset) + 4
    ttl: int | None = None
    for _ in range(ancount):
        offset = _skip_name(packet, offset)
        if offset + 10 > len(packet):
            break
        record_ttl = int.from_bytes(packet[offset + 4:offset + 8], "big")
        rdlength = int.from_bytes(packet[offset + 8:offset + 10], "big")
        ttl = record_ttl if ttl is None else min(ttl, record_ttl)
        offset += 10 + rdlength
    return None if ttl is None else float(ttl)


def _socks_connect(socks_host: str, socks_port: int, host: str, port: int, timeout: float) -> socket.socket:
    """Open a TCP stream to host:port through the tunnel's local SOCKS5 proxy."""
    if not 0 < int(port) <= 65535:
        # The request packs the port into two bytes, so a larger one raised
        # struct.error from here - an exception no caller expects from a dial.
        raise OSError(f"port {port} cannot be used: a port is between 1 and 65535")
    sock = socket.create_connection((socks_host, socks_port), timeout=timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            raise OSError("local SOCKS proxy rejected no-auth")
        try:
            address = socket.inet_aton(host)
            request = b"\x05\x01\x00\x01" + address
        except OSError:
            name = host.encode("idna")
            request = b"\x05\x01\x00\x03" + bytes([len(name)]) + name
        sock.sendall(request + struct.pack("!H", port))
        reply = sock.recv(4)
        if len(reply) < 4 or reply[1] != 0:
            code = reply[1] if len(reply) > 1 else "?"
            raise OSError(f"local SOCKS proxy refused {host}:{port} (code {code})")
        kind = reply[3]
        if kind == 1:
            sock.recv(4)
        elif kind == 3:
            length = sock.recv(1)
            sock.recv(length[0] if length else 0)
        elif kind == 4:
            sock.recv(16)
        sock.recv(2)
        return sock
    except BaseException:
        sock.close()
        raise


class DnsChain:
    """A loopback DNS server that tries an ordered list of resolvers."""

    def __init__(
        self,
        *,
        socks_host: str,
        socks_port: int,
        providers: Sequence[str] = (),
        on_log: Callable[[str], None] | None = None,
        timeout: float = _QUERY_TIMEOUT,
    ) -> None:
        self.socks_host = socks_host
        self.socks_port = int(socks_port)
        self.providers = [item for item in providers if item] or list(DEFAULT_PROVIDERS)
        self.timeout = timeout
        self._on_log = on_log or (lambda line: None)
        self._socket: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._cache: dict[tuple[str, int], tuple[float, bytes]] = {}
        # The tunnel endpoint's own name, answered from here: the core has to
        # reach the server before any tunnel exists, so that one name cannot go
        # through the tunnel that is being built.
        self._bootstrap: dict[str, tuple[float, str]] = {}
        self._connections: dict[str, socket.socket] = {}
        #: Failed lookups in a row per upstream, so the log carries a count
        #: instead of a line for every query.
        self._failures: dict[str, int] = {}
        #: Which transport is answering for each provider. DoT is the default;
        #: a provider whose 853 will not open moves to DoH on 443 and stays
        #: there, so it is not re-probed on the port that does not work.
        self._transport: dict[str, str] = {}
        #: When each upstream may be tried again, and the length it grew to.
        #: Only a provider whose channel could not be opened is cooled down: one
        #: that opened a channel and answered slowly is still worth asking.
        self._cooldown: dict[str, float] = {}
        self._cooldown_length: dict[str, float] = {}
        self._last_probe = 0.0
        #: "ok" once anything answers, "unreachable" once every provider has
        #: failed to open a channel. One line per change; what it means for the
        #: tunnel is the session's health check to decide.
        self._upstream_state = "unknown"
        self.port = 0

    # -- lifecycle -----------------------------------------------------------

    def start(self) -> int:
        """Bind a loopback port and serve until stop(). Returns the port."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        # A timeout, so the serving thread notices stop(): a thread blocked in
        # recvfrom holds a reference to the socket, and closing it from another
        # thread leaves the port bound until that call returns. A helper that
        # reconnects would leave one of each behind per attempt.
        sock.settimeout(_SERVE_POLL_SECONDS)
        self._socket = sock
        self.port = sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True, name="tunnelconnect-dns-chain")
        self._thread.start()
        self._on_log(f"dns: answering through {', '.join(self.providers)} in that order, inside the tunnel")
        return self.port

    def stop(self) -> None:
        self._stop.set()
        sock, self._socket = self._socket, None
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.close()
        with self._lock:
            for connection in self._connections.values():
                with contextlib.suppress(Exception):
                    connection.close()
            self._connections.clear()
        self._cache.clear()

    # -- serving -------------------------------------------------------------

    def _serve(self) -> None:
        sock = self._socket
        assert sock is not None
        while not self._stop.is_set():
            try:
                packet, peer = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._answer, args=(packet, peer), daemon=True).start()

    def _answer(self, packet: bytes, peer: tuple[str, int]) -> None:
        sock = self._socket
        if sock is None:
            return
        reply = self.resolve(packet)
        if reply is None:
            # Say so rather than staying silent: a silent server makes every
            # application wait for its own timeout.
            reply = _servfail(packet)
        with contextlib.suppress(OSError):
            sock.sendto(reply, peer)

    def add_bootstrap(self, name: str, address: str, ttl: float | None = BOOTSTRAP_TTL_SECONDS) -> None:
        """Pin the tunnel endpoint's own name to the address it resolved to.

        ``ttl`` of None means the pin lasts as long as this resolver, which is
        the session. A number is for tests that need to see it lapse.
        """
        key = name.strip().rstrip(".").lower()
        if key and address:
            expiry = float("inf") if ttl is None else time.monotonic() + ttl
            self._bootstrap[key] = (expiry, address)

    def resolve(self, packet: bytes) -> bytes | None:
        """Answer one query, from the cache or from the first resolver that replies."""
        question = parse_question(packet)
        if question is None:
            return None
        bootstrap = self._bootstrap.get(question[0])
        if bootstrap is not None and bootstrap[0] > time.monotonic() and question[1] == 1:
            return _bootstrap_answer(packet, bootstrap[1])
        cached = self._cache.get(question)
        if cached is not None and cached[0] > time.monotonic():
            return _with_id(cached[1], packet[:2])
        now = time.monotonic()
        attempted = False
        for provider in self.providers:
            if self._cooldown.get(provider, 0.0) > now:
                continue
            attempted = True
            answer = self._ask(provider, packet)
            if answer is None:
                continue
            self._answered(provider)
            self._remember(question, answer)
            return answer
        # Every provider was either skipped or failed, so nothing is known about
        # whether the upstream came back. One of them is asked anyway, soonest to
        # expire first, so a provider that recovers is usable on the next query
        # instead of when its timer runs out.
        probe = None if attempted else self._probe_provider(now)
        if probe is not None:
            self._last_probe = now
            answer = self._ask(probe, packet)
            if answer is None:
                return None
            self._answered(probe)
            self._remember(question, answer)
            return answer
        return None

    def _probe_provider(self, now: float) -> str | None:
        """The provider to ask out of turn, or None when it is too soon.

        Only reached when every provider was skipped, so this is the one attempt
        that keeps a recovery from being missed. The floor applies only while
        the upstream is already known to be down: the first probe after a
        failure is immediate.
        """
        cooling = [item for item in self.providers if self._cooldown.get(item, 0.0) > now]
        if not cooling:
            return None
        if self._upstream_state == "unreachable" and now - self._last_probe < _PROBE_FLOOR_SECONDS:
            return None
        return min(cooling, key=lambda item: self._cooldown.get(item, 0.0))

    def _cool_down(
        self, provider: str, *, both: bool = False, how: str = "", no_doh: bool = False
    ) -> None:
        """Leave a provider whose channel would not open alone for a while."""
        # Said once per outage, not once per failure: the counter below is the
        # per-lookup count, and a silent DoT exchange has already bumped it.
        first = provider not in self._cooldown
        length = self._cooldown_length.get(provider, 0.0)
        length = _COOLDOWN_START_SECONDS if length <= 0 else min(_COOLDOWN_MAX_SECONDS, length * 2)
        self._cooldown_length[provider] = length
        self._cooldown[provider] = time.monotonic() + length
        count = self._failures.get(provider, 0) + 1
        self._failures[provider] = count
        if first:
            dot = f"DoT ({_dot_port(provider)})"
            if no_doh:
                # Said plainly: this provider was not tried over DoH and failed,
                # it was never offered DoH at all. A reader deciding whether the
                # chain tried everything needs the difference.
                self._on_log(
                    f"dns: {provider} could not be used over {dot}, and its DoH endpoint needs "
                    f"HTTP/2, which this client does not speak, so it is tried over DoT only; "
                    f"leaving it alone for {length:.0f}s and trying the next resolver"
                )
            elif how == "silent":
                # The port answered the connection and then said nothing: worth
                # saying, because it is a different network problem from a block.
                reached = f"on {dot}, which opened but did not answer, or over DoH ({DOH_PORT})"
                self._on_log(
                    f"dns: {provider} could not be used {reached}; leaving it alone for "
                    f"{length:.0f}s and trying the next resolver"
                )
            else:
                reached = f"over {dot} or DoH ({DOH_PORT})" if both else f"over {dot}"
                self._on_log(
                    f"dns: {provider} could not be reached {reached}; leaving it alone for "
                    f"{length:.0f}s and trying the next resolver"
                )
        if self._upstream_state != "unreachable" and all(
            self._cooldown.get(item, 0.0) > time.monotonic() for item in self.providers
        ):
            self._upstream_state = "unreachable"
            self._on_log(
                "dns: no upstream is reachable through the tunnel yet, over DoT (853) or DoH "
                f"(443); answering SERVFAIL and re-checking every {_PROBE_FLOOR_SECONDS:.0f}s"
            )

    def _answered(self, provider: str) -> None:
        """Clear the cooldown and say so, once, when the chain comes back."""
        self._cooldown.pop(provider, None)
        self._cooldown_length.pop(provider, None)
        count = self._failures.pop(provider, 0)
        if self._upstream_state != "ok":
            self._upstream_state = "ok"
            after = f" after {count} failed lookup(s)" if count else ""
            self._on_log(
                f"dns: {provider} is answering again{after} over {self._transport_name(provider)}; "
                "lookups are going through the tunnel"
            )
            return
        if count:
            self._on_log(f"dns: {provider} is answering again, after {count} failed lookup(s)")

    def _transport_name(self, provider: str) -> str:
        """The transport actually answering for this provider, for the log."""
        if self._transport.get(provider) == "doh":
            return f"DoH on {DOH_PORT}"
        return f"DoT on {DOT_PORT}"

    @property
    def upstream_reachable(self) -> bool:
        """False only while every provider has failed to open a channel.

        This is what the chain knows, not a verdict: the session's health check
        decides what it means for the tunnel.
        """
        return self._upstream_state != "unreachable"

    def _note_failure(self, provider: str) -> None:
        """One line per failing upstream, not one per query.

        A tunnel whose upstream is unreachable answers every lookup by failing
        over, and a line for each of them buries everything else in the log
        within a second. The count is what carries the information, and it is
        repeated only when it changes by an order of magnitude.
        """
        count = self._failures.get(provider, 0) + 1
        self._failures[provider] = count
        if count == 1:
            self._on_log(f"dns: {provider} did not answer; trying the next resolver")
        elif count in (10, 100) or count % 1000 == 0:
            self._on_log(f"dns: {provider} is still not answering ({count} failed lookups)")

    def _note_recovery(self, provider: str) -> None:
        count = self._failures.pop(provider, 0)
        if count:
            self._on_log(f"dns: {provider} is answering again, after {count} failed lookup(s)")

    def _remember(self, question: tuple[str, int], answer: bytes) -> None:
        ttl = answer_ttl(answer)
        seconds = MAX_CACHE_SECONDS if ttl is None else min(MAX_CACHE_SECONDS, max(MIN_CACHE_SECONDS, ttl))
        if len(self._cache) > 512:
            self._cache.clear()
        self._cache[question] = (time.monotonic() + seconds, answer)

    def _ask(self, provider: str, packet: bytes) -> bytes | None:
        """Ask one provider, over whichever of its two transports works.

        A provider that cannot open a channel on its DoT port, or that opens one
        and never answers, is asked the same question over DoH on 443 before it
        is given up on: a network that blocks DoT usually leaves HTTPS alone, and
        a network that accepts 853 and then drops the exchange looks like silence
        rather than a refusal. The choice is remembered per provider and is what
        the log reports, so a reader can see which transport is answering. Both
        failing is one outage, cooled down once.
        """
        if self._transport.get(provider) == "doh":
            answer, unreachable = self._ask_doh(provider, packet)
            if answer is None and unreachable:
                self._cool_down(provider, both=True)
            return answer
        answer, how = self._ask_dot(provider, packet)
        if answer is not None:
            return answer
        if provider.partition(":")[0].strip() in _NO_DOH:
            self._cool_down(provider, how=how, no_doh=True)
            return None
        answer, _doh_unreachable = self._ask_doh(provider, packet)
        if answer is not None:
            self._transport[provider] = "doh"
            why = (
                f"cannot be reached on {_dot_port(provider)} (DoT)"
                if how == "unreachable"
                else f"opened on {_dot_port(provider)} (DoT) but did not answer"
            )
            self._on_log(
                f"dns: {provider} {why}, so it is asked over DoH on {DOH_PORT} instead, and that "
                "is what is answering"
            )
            return answer
        self._cool_down(provider, both=True, how=how)
        return None

    def _ask_dot(self, provider: str, packet: bytes) -> tuple[bytes | None, str]:
        """(answer, how it failed) for one provider over DoT.

        "unreachable" means no channel could be opened at all; "silent" means one
        opened and nothing usable came back. The log keeps that distinction
        because a reader needs it. The decision to try DoH does not, because both
        mean this provider is not answering.
        """
        host = provider.partition(":")[0]
        port = _dot_port(provider)
        try:
            connection = self._connection(host, port)
        except (OSError, ssl.SSLError) as exc:
            # No channel at all: the upstream is absent, not slow.
            self._drop(host, port, exc)
            return None, "unreachable"
        for _ in range(2):
            try:
                connection.sendall(len(packet).to_bytes(2, "big") + packet)
                answer = _read_message(connection)
            except (OSError, ssl.SSLError, ValueError) as exc:
                self._drop(host, port, exc)
                # The channel was open, so the upstream is there; a fresh one is
                # worth one more try, and if that fails to open it is absent.
                try:
                    connection = self._connection(host, port)
                except (OSError, ssl.SSLError) as reopen:
                    self._drop(host, port, reopen)
                    return None, "unreachable"
                continue
            if answer is None:
                self._note_failure(provider)
                return None, "silent"
            return answer, "ok"
        self._note_failure(provider)
        return None, "silent"

    def _ask_doh(self, provider: str, packet: bytes) -> tuple[bytes | None, bool]:
        """(answer, channel could not open) for one provider over DoH on 443."""
        host = provider.partition(":")[0]
        try:
            connection = self._connection(host, DOH_PORT)
        except (OSError, ssl.SSLError) as exc:
            self._drop(host, DOH_PORT, exc)
            return None, True
        try:
            answer = doh_ask(connection, host, packet)
        except (OSError, ssl.SSLError) as exc:
            self._drop(host, DOH_PORT, exc)
            return None, True
        if answer is None:
            # It answered, and the answer was not a DNS message: that is a
            # broken endpoint, not an absent one.
            self._note_failure(provider)
            return None, False
        return answer, False


    def _connection(self, host: str, port: int) -> ssl.SSLSocket:
        key = f"{host}:{port}"
        with self._lock:
            existing = self._connections.get(key)
        if existing is not None:
            return existing
        raw = _socks_connect(self.socks_host, self.socks_port, host, port, self.timeout)
        context = ssl.create_default_context()
        wrapped = context.wrap_socket(raw, server_hostname=host)
        wrapped.settimeout(self.timeout)
        with self._lock:
            self._connections[key] = wrapped
        return wrapped

    def _drop(self, host: str, port: int, exc: BaseException) -> None:
        key = f"{host}:{port}"
        with self._lock:
            connection = self._connections.pop(key, None)
        if connection is not None:
            with contextlib.suppress(Exception):
                connection.close()
            self._on_log(f"dns: {key} connection dropped ({exc})")


def doh_ask(connection: socket.socket, host: str, packet: bytes) -> bytes | None:
    """One DoH exchange over an already-open TLS connection.

    Shared with the bootstrap resolver, so the wire format and the rule about
    what counts as an answer - a 200 whose body really is a DNS message - exist
    in one place instead of two that could drift.
    """
    request = (
        f"POST {DOH_PATH} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Content-Type: application/dns-message\r\n"
        "Accept: application/dns-message\r\n"
        f"Content-Length: {len(packet)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii") + packet
    connection.sendall(request)
    raw = _read_all(connection)
    answer = _http_body(raw)
    if answer is None:
        return None
    return _with_id(answer, packet[:2])


def _read_all(connection: socket.socket, limit: int = 65536) -> bytes:
    """Read a response that ends when the peer closes the connection."""
    received = b""
    while len(received) < limit:
        chunk = connection.recv(4096)
        if not chunk:
            break
        received += chunk
    return received


def _http_body(raw: bytes) -> bytes | None:
    """The DNS message out of an HTTP response, or None if it was not one."""
    head, separator, body = raw.partition(b"\r\n\r\n")
    if not separator or not head:
        return None
    lines = head.split(b"\r\n")
    status = lines[0].split(b" ")
    if len(status) < 2 or status[1] != b"200":
        return None
    headers: dict[bytes, bytes] = {}
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        headers[name.strip().lower()] = value.strip().lower()
    # A DNS answer is the only thing this may return. A captive portal or a
    # proxy that answered with a page instead is a broken endpoint, and passing
    # that body back as a DNS message would be worse than saying nothing.
    if not headers.get(b"content-type", b"").startswith(b"application/dns-message"):
        return None
    if headers.get(b"transfer-encoding", b"").startswith(b"chunked"):
        decoded = b""
        rest = body
        while rest:
            size_line, _, rest = rest.partition(b"\r\n")
            try:
                size = int(size_line.split(b";")[0], 16)
            except ValueError:
                return None
            if size == 0:
                break
            decoded += rest[:size]
            rest = rest[size + 2:]
        return decoded or None
    return body or None


def _read_message(connection: socket.socket) -> bytes | None:
    header = _recv_exact(connection, 2)
    if header is None:
        return None
    length = int.from_bytes(header, "big")
    if not 12 <= length <= 4096:
        raise ValueError(f"implausible DNS message length {length}")
    return _recv_exact(connection, length)


def _recv_exact(connection: socket.socket, count: int) -> bytes | None:
    chunks = b""
    while len(chunks) < count:
        chunk = connection.recv(count - len(chunks))
        if not chunk:
            return None
        chunks += chunk
    return chunks


def plain_resolvers(text: str) -> tuple[str, ...]:
    """The plain addresses in a config's resolver setting, in order.

    Only an address can be handed to the system resolver. A DoH URL or a
    hostname stays on this chain, which is why it is dropped here rather than
    passed on.
    """
    found: list[str] = []
    for item in str(text or "").replace(",", " ").replace(";", " ").split():
        host = item.split("://")[-1].split("/")[0].partition(":")[0]
        try:
            socket.inet_aton(host)
        except OSError:
            continue
        if host not in found:
            found.append(host)
    return tuple(found)


def _bootstrap_answer(packet: bytes, address: str) -> bytes:
    """An A answer for the endpoint's own name, built without asking anyone."""
    offset = 12
    while offset < len(packet) and packet[offset]:
        offset += 1 + packet[offset]
    end = offset + 5
    question = packet[12:end]
    header = packet[:2] + bytes([0x81, 0x80]) + bytes([0, 1, 0, 1, 0, 0, 0, 0])
    record = b"\xc0\x0c\x00\x01\x00\x01" + (60).to_bytes(4, "big") + b"\x00\x04" + socket.inet_aton(address)
    return header + question + record


def _with_id(packet: bytes, identifier: bytes) -> bytes:
    return identifier + packet[2:]


def _servfail(packet: bytes) -> bytes:
    """A well-formed SERVFAIL for a query nothing answered."""
    if len(packet) < 12:
        return b""
    header = packet[:2] + bytes([0x81, 0x82]) + packet[4:6] + bytes(6)
    question = parse_question(packet)
    if question is None:
        return header
    offset = 12
    while offset < len(packet) and packet[offset]:
        offset += 1 + packet[offset]
    offset += 5
    return header + packet[12:offset]
