"""Linux full-device routing through the app's local SOCKS5 endpoint."""

from __future__ import annotations

import collections
import ctypes
import ipaddress
import json
import os
import queue
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path

from tunnelconnect import bundled
from tunnelconnect import routing, winproc
from tunnelconnect.dns_chain import DEFAULT_PROVIDERS, DnsChain

TUN_INTERFACE = "tunnelconnect0"
TUN_ADDRESS = "172.19.0.1/30"

# Destinations that must stay on the physical link: loopback, link-local, the
# three RFC1918 private ranges (so printers, NAS boxes, the router and other
# LAN devices keep working), and multicast/broadcast for local discovery.
_DIRECT_CIDRS = (
    "127.0.0.0/8",
    "169.254.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
)

# DNS is resolved over the tunnel, never over the physical link. A DoH endpoint
# addressed by IP needs no bootstrap lookup, and it travels over TCP/443 --
# the one port every SSH payload gateway and HTTP relay in this app is known to
# carry. Plain UDP/53 or TCP/53 is deliberately not used: the SSH connector's
# local SOCKS5 server only carries UDP when the profile configures a remote UDP
# helper, so a UDP-based resolver would break every SSH profile.
_DNS_SERVER_HOST = "1.1.1.1"
_DNS_SERVER_DOH = "https://1.1.1.1/dns-query"

#: The address the route check asks about, so "which interface would this go
#: out of" is the same question on both platforms.
_ROUTE_PROBE_ADDRESS = "1.1.1.1"

_STARTUP_TIMEOUT_SECONDS = 10.0
_INTERFACE_GONE_TIMEOUT_SECONDS = 5.0
_IP_COMMAND_TIMEOUT_SECONDS = 5.0
_LOG_TAIL_LINES = 20

#: sing-box writes one line per failed lookup, so a tunnel whose upstreams are
#: not answering fills the log with the same sentence hundreds of times before
#: anything else can be read. Those lines are folded into a state line, the way
#: the DNS chain's own "could not be reached" lines already are: the burst is
#: said once, with a count, and every raw line still goes to the diagnostics
#: tail, so nothing is lost when the tunnel fails and the tail is dumped.
_DNS_FAILURE_LINE = re.compile(
    r"\bdns: exchange failed for (?P<name>\S+?)\.?\s+IN\s+(?P<type>[A-Z0-9]+)\s*:?\s*(?P<reason>.*)$"
)
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

#: How long the burst has to stop before its count is said, and the longest a
#: burst that never stops is held back. Short enough to land next to the lines
#: that explain it, long enough to cover the whole burst.
_DNS_STATE_SETTLE_SECONDS = 1.5
_DNS_STATE_WINDOW_SECONDS = 10.0

#: The levels at which sing-box's per-query lines are folded. A config that asks
#: for debug or info asked for the detail, and gets every line it asked for.
_QUIET_CORE_LEVELS = frozenset({"warn", "warning", "error", "fatal", "panic", ""})

_PR_SET_PDEATHSIG = 1


class TunError(RuntimeError):
    """Raised when the full-device TUN bridge cannot be started."""


def check_tun_prerequisites() -> tuple[bool, str]:
    """Check prerequisites that can be verified before starting a tunnel."""
    if os.name != "posix":
        return False, "full-device TUN mode is currently supported on Linux only"
    if bundled.core_binary("sing-box") is None:
        return False, "sing-box is not installed; use the bundled AppImage or install sing-box"
    if not Path("/dev/net/tun").exists():
        return False, "Linux TUN device is unavailable at /dev/net/tun"
    if shutil.which("ip") is None:
        return False, "the iproute2 'ip' command is missing; it is required to verify the tunnel route"
    return True, "full-device TUN prerequisites found"


# -- sing-box config ---------------------------------------------------------


def _sing_box_version_tuple() -> tuple[int, int, int] | None:
    """Return the installed sing-box version, or None when it cannot be read."""
    binary = bundled.core_binary("sing-box")
    if binary is None:
        return None
    try:
        result = winproc.run(
            [binary, "version"], capture_output=True, text=True, timeout=_IP_COMMAND_TIMEOUT_SECONDS, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(r"version\s+v?(\d+)\.(\d+)\.(\d+)", (result.stdout or "") + (result.stderr or ""))
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _uses_rule_actions(version: tuple[int, int, int] | None) -> bool:
    """Route rule actions (``hijack-dns``/``reject``) exist from sing-box 1.11.0."""
    if version is None:
        return True
    return version >= (1, 11, 0)


def _uses_typed_dns_servers(version: tuple[int, int, int] | None) -> bool:
    """Typed DNS servers (``type``/``server``) exist from sing-box 1.12.0."""
    if version is None:
        return False
    return version >= (1, 12, 0)


def upstream_refusal(host: str, port: int, timeout: float = 2.0) -> str:
    """Why the tunnel's upstream cannot carry anything, or "" when it is listening.

    The tunnel forwards every connection to one loopback port owned by the
    connector. A tunnel built with a port nothing listens on carries nothing,
    logs "connection refused" per connection, and reads exactly like a working
    tunnel with broken DNS - which is how an hour went missing. This asks the
    one question that settles it before the config that names the port is built.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return ""
    except OSError as exc:
        return str(exc) or exc.__class__.__name__


def build_tun_config(
    *,
    upstream_host: str,
    upstream_port: int,
    upstream_supports_udp: bool = True,
    sing_box_version: tuple[int, int, int] | None = None,
    exclude_addresses: Sequence[str] = (),
    interface_name: str = TUN_INTERFACE,
    dns_port: int = 0,
    profile_rules: Sequence[dict[str, object]] | None = None,
    tunnel_tag: str = "proxy-out",
    tunnel_outbound: str = "proxy-out",
    blackhole_tags: Iterable[str] = (),
    known_tags: Iterable[str] | None = None,
    notes: list[str] | None = None,
) -> dict[str, object]:
    """Build the sing-box TUN configuration without starting a process.

    ``upstream_supports_udp`` says whether the local SOCKS5 endpoint behind
    ``proxy-out`` can carry UDP at all (an SSH profile without a remote UDP
    helper cannot). When it cannot, UDP is rejected outright instead of being
    forwarded to a proxy that will refuse it.
    """
    if not upstream_host or not 1 <= upstream_port <= 65535:
        raise TunError("TUN upstream must have a valid host and port")
    # The tunnel server itself has to stay reachable outside the tunnel. Without
    # this the core's own dial to the server enters the TUN, comes back to the
    # connector, and the tunnel dials itself: the log fills with the server's
    # address and nothing, DNS included, ever gets an answer.
    excluded = []
    for address in exclude_addresses:
        address = str(address).strip()
        if not address:
            continue
        try:
            excluded.append(f"{ipaddress.ip_address(address)}/32")
        except ValueError:
            continue
    modern_actions = _uses_rule_actions(sing_box_version)
    typed_dns = _uses_typed_dns_servers(sing_box_version)

    try:
        ipaddress.ip_address(upstream_host)
    except ValueError:
        endpoint_rule: dict[str, object] = {"domain": [upstream_host], "outbound": "direct"}
    else:
        endpoint_rule = {"ip_cidr": [f"{upstream_host}/32"], "outbound": "direct"}

    inbound: dict[str, object] = {
        "type": "tun",
        "tag": "tun-in",
        "interface_name": interface_name,
        "address": [TUN_ADDRESS],
        "auto_route": True,
        "strict_route": True,
        "stack": "system",
    }
    if excluded:
        modern_tun = sing_box_version is None or sing_box_version >= (1, 11, 0)
        inbound["route_exclude_address" if modern_tun else "inet4_route_exclude_address"] = excluded
    if not modern_actions:
        # sing-box < 1.11 has no rule actions, so sniffing is still an inbound field.
        inbound["sniff"] = True

    outbounds: list[dict[str, object]] = [
        {"type": "socks", "tag": "proxy-out", "server": upstream_host, "server_port": upstream_port},
        {"type": "direct", "tag": "direct"},
    ]

    rules: list[dict[str, object]] = []
    if modern_actions:
        rules.append({"action": "sniff"})
        # Answer every port-53 packet that reaches the TUN from the tunnel's own
        # DNS module. This has to be the first matching rule: a LAN DNS server
        # would otherwise take the query out of the tunnel on the direct rule.
        rules.append({"protocol": "dns", "action": "hijack-dns"})
    else:
        outbounds.append({"type": "dns", "tag": "dns-out"})
        rules.append({"protocol": "dns", "outbound": "dns-out"})
    # Do not send the local SOCKS endpoint back through the TUN. This comes
    # before the profile's rules, not after: a profile whose first rule sends
    # everything through the tunnel would otherwise route the tunnel's own dial
    # into the tunnel, and nothing would ever come up.
    rules.append(endpoint_rule)
    # The profile's own rules, translated. They sit here, ahead of our LAN
    # defaults, because a config that means "send 10.0.0.0/8 through the tunnel"
    # is asking for exactly that; where the profile says nothing about a
    # destination, the defaults below still keep the LAN on the physical link.
    translated, profile_notes = routing.translate_rules(
        profile_rules,
        tunnel_tag=tunnel_tag,
        blackhole_tags=blackhole_tags,
        known_tags=known_tags,
        modern_actions=modern_actions,
        inbound_tag="tun-in",
        block_tag="block-out",
        outbound=tunnel_outbound,
    )
    if notes is not None:
        notes.extend(profile_notes)
    if translated:
        rules.extend(translated)
        if not modern_actions and any(rule.get("outbound") == "block-out" for rule in translated):
            outbounds.append({"type": "block", "tag": "block-out"})
    rules.append({"ip_cidr": list(_DIRECT_CIDRS) + excluded, "outbound": "direct"})
    if not upstream_supports_udp:
        if modern_actions:
            rules.append({"network": "udp", "action": "reject"})
        else:
            outbounds.append({"type": "block", "tag": "block-out"})
            rules.append({"network": "udp", "outbound": "block-out"})

    if dns_port:
        # The app's own chain answers on loopback and tries resolvers in order.
        # sing-box takes one upstream and has no fallback of its own, so a single
        # DoH provider used to decide whether a working tunnel could resolve.
        dns_server: dict[str, object] = {
            "type": "udp",
            "tag": "proxy-dns",
            "server": "127.0.0.1",
            "server_port": dns_port,
        }
    elif typed_dns:
        dns_server = {
            "type": "https",
            "tag": "proxy-dns",
            "server": _DNS_SERVER_HOST,
            "detour": "proxy-out",
        }
    else:
        dns_server = {
            "tag": "proxy-dns",
            "address": _DNS_SERVER_DOH,
            "detour": "proxy-out",
            # IPv6 is not carried by the TUN, so never hand out AAAA answers
            # that nothing can reach.
            "strategy": "ipv4_only",
        }

    return {
        "log": {"level": "warn"},
        "dns": {"servers": [dns_server], "final": "proxy-dns"},
        "inbounds": [inbound],
        "outbounds": outbounds,
        "route": {"auto_detect_interface": True, "rules": rules, "final": "proxy-out"},
    }


# -- interface and route inspection -----------------------------------------


#: The table and rule preference sing-box uses for its own auto_route. We read
#: them rather than assume them, but they are the fallback when nothing is
#: there yet and we have to install the route ourselves.
_FALLBACK_ROUTE_TABLE = "2022"
_IP_RULE_PREF = "2000"


def _route_family(address: str) -> str:
    return "6" if ":" in address else "4"


def _physical_default(family: str) -> tuple[str, str] | None:
    """(gateway, device) of the physical default route, or None.

    Read, never assumed: the gateway is the machine's, and a wrong one would
    send the endpoint's traffic somewhere it cannot go.
    """
    code, output = _run_ip(f"-{family}", "route", "show", "default")
    if code != 0:
        return None
    for line in output.splitlines():
        fields = line.split()
        if not fields or fields[0] != "default" or "dev" not in fields:
            continue
        device = fields[fields.index("dev") + 1]
        gateway = fields[fields.index("via") + 1] if "via" in fields else ""
        return gateway, device
    return None


def endpoint_route_commands(addresses: Sequence[str], table: str) -> list[list[str]]:
    """The ip route commands that keep the tunnel endpoint out of the tunnel.

    A connector that dials lazily - every core we run as a connector - makes its
    upstream connection after the TUN has taken the default route. Without a
    route of its own the endpoint has no way out, and the dial fails with
    "network is unreachable" before any firewall rule is consulted.
    """
    commands: list[list[str]] = []
    for family in ("4", "6"):
        wanted = [address for address in addresses if _route_family(address) == family]
        if not wanted:
            continue
        physical = _physical_default(family)
        if physical is None:
            continue
        gateway, device = physical
        for address in wanted:
            prefix = f"{address}/{'32' if family == '4' else '128'}"
            command = [f"-{family}", "route", "replace", prefix]
            if gateway:
                command += ["via", gateway]
            command += ["dev", device, "table", table]
            commands.append(command)
    return commands


def _run_ip(*args: str) -> tuple[int, str]:
    try:
        result = winproc.run(
            ["ip", *args], capture_output=True, text=True, timeout=_IP_COMMAND_TIMEOUT_SECONDS, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)
    return result.returncode, f"{result.stdout or ''}{result.stderr or ''}"


def interface_present(interface: str = TUN_INTERFACE) -> bool:
    """True when the operating system currently has the tunnel interface.

    Linux answers from ``/sys``. Windows has no such tree, and asking there used
    to return False for a working tunnel, which the health probe then reported
    as "tunnel_down": a connect that worked and was torn down as broken.

    Windows is asked through the IP Helper API rather than a console program:
    this runs on every health check, and a child process there means a window on
    screen every twenty seconds.
    """
    if sys.platform == "win32":
        index, _detail = windows_interface_index(interface)
        return index is not None
    return Path(f"/sys/class/net/{interface}").exists()


# -- Windows: the IP Helper API, so nothing has to be started ----------------

_IPHLPAPI: object | None = None
_ADAPTER_ADDRESSES: object | None = None

_AF_UNSPEC = 0
_GAA_FLAG_SKIP_ANYCAST = 0x0002
_GAA_FLAG_SKIP_MULTICAST = 0x0004
_GAA_FLAG_SKIP_DNS_SERVER = 0x0008
_ERROR_BUFFER_OVERFLOW = 111
_NO_ERROR = 0

#: ``IP_ADAPTER_ADDRESSES_LH.OperStatus``, which the API returns as a number.
_OPER_STATUS = {
    1: "up",
    2: "down",
    3: "testing",
    4: "unknown",
    5: "dormant",
    6: "not present",
    7: "lower layer down",
}


def _adapter_addresses_struct():
    """The head of ``IP_ADAPTER_ADDRESSES_LH``, as far as ``OperStatus``.

    Only the fields read here are declared, and they have to line up with the
    real layout: the API fills a linked list of these, so everything after the
    declared part is left out rather than guessed at.
    """
    global _ADAPTER_ADDRESSES
    if _ADAPTER_ADDRESSES is None:
        import ctypes.wintypes as wintypes

        class _AdapterAddresses(ctypes.Structure):
            pass

        _AdapterAddresses._fields_ = [
            ("Length", wintypes.ULONG),
            ("IfIndex", wintypes.DWORD),
            ("Next", ctypes.POINTER(_AdapterAddresses)),
            ("AdapterName", ctypes.c_char_p),
            ("FirstUnicastAddress", ctypes.c_void_p),
            ("FirstAnycastAddress", ctypes.c_void_p),
            ("FirstMulticastAddress", ctypes.c_void_p),
            ("FirstDnsServerAddress", ctypes.c_void_p),
            ("DnsSuffix", ctypes.c_wchar_p),
            ("Description", ctypes.c_wchar_p),
            ("FriendlyName", ctypes.c_wchar_p),
            ("PhysicalAddress", ctypes.c_ubyte * 8),
            ("PhysicalAddressLength", wintypes.ULONG),
            ("Flags", wintypes.ULONG),
            ("Mtu", wintypes.ULONG),
            ("IfType", wintypes.ULONG),
            ("OperStatus", ctypes.c_int),
        ]
        _ADAPTER_ADDRESSES = _AdapterAddresses
    return _ADAPTER_ADDRESSES


def _iphlpapi():
    """Load ``iphlpapi.dll`` once, declaring the two calls used here.

    ``GetAdaptersAddresses`` lists what Windows has, with the name a person sees,
    the GUID name the API calls an adapter by, and the index the kernel uses.
    ``GetBestInterface`` says which interface Windows would send a given address
    out of. Neither starts a process, which is the point: this runs on every
    health check, and a console program there is a window on screen every time.
    """
    global _IPHLPAPI
    if _IPHLPAPI is None:
        struct = _adapter_addresses_struct()
        library = ctypes.WinDLL("iphlpapi.dll")  # type: ignore[attr-defined]
        library.GetAdaptersAddresses.argtypes = [
            ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
            ctypes.POINTER(struct), ctypes.POINTER(ctypes.c_ulong),
        ]
        library.GetAdaptersAddresses.restype = ctypes.c_ulong
        library.GetBestInterface.argtypes = [ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
        library.GetBestInterface.restype = ctypes.c_ulong
        _IPHLPAPI = library
    return _IPHLPAPI


def windows_adapters() -> tuple[list[tuple[str, str, int, str]], str]:
    """Every adapter Windows has, as ``(name, GUID name, index, status)``.

    ``GetAdaptersAddresses`` rather than ``if_nametoindex``: that one takes the
    GUID name the API uses internally, so asking it for the name sing-box was
    given ("tunnelconnect0") answers "no such interface" for an adapter that is
    up and carrying traffic. This list is also what a failed wait shows the
    reader, so the next run says what it could see instead of only what it
    missed.

    The second value is why the list could not be read, empty when it could.
    """
    try:
        library = _iphlpapi()
        struct = _adapter_addresses_struct()
        size = ctypes.c_ulong(16 * 1024)
        flags = _GAA_FLAG_SKIP_ANYCAST | _GAA_FLAG_SKIP_MULTICAST | _GAA_FLAG_SKIP_DNS_SERVER
        for _attempt in range(4):
            buffer = ctypes.create_string_buffer(size.value)
            code = int(library.GetAdaptersAddresses(
                _AF_UNSPEC, flags, None, ctypes.cast(buffer, ctypes.POINTER(struct)),
                ctypes.byref(size),
            ))
            if code == _NO_ERROR:
                break
            if code != _ERROR_BUFFER_OVERFLOW:
                return [], f"GetAdaptersAddresses returned {code}"
        else:
            return [], "the adapter list did not fit in the buffer"
        adapters: list[tuple[str, str, int, str]] = []
        current = ctypes.cast(buffer, ctypes.POINTER(struct))
        while current:
            item = current.contents
            adapters.append((
                item.FriendlyName or "",
                (item.AdapterName or b"").decode("ascii", "replace"),
                int(item.IfIndex),
                _OPER_STATUS.get(int(item.OperStatus), f"status {int(item.OperStatus)}"),
            ))
            current = item.Next
        return adapters, ""
    except (OSError, AttributeError, TypeError, ValueError) as exc:
        return [], f"the IP Helper API could not be asked: {exc}"


def _same_adapter(friendly: str, wanted: str) -> bool:
    """Whether an adapter's name is the one asked for.

    Windows adds a number when a name is taken - a stale adapter left behind by
    a run that was killed makes the next one "tunnelconnect0 2" - so a numbered
    suffix still counts as the tunnel's adapter. Without this a leftover adapter
    turns into "the adapter never appeared" on a tunnel that is up.
    """
    name = friendly.strip().lower()
    if name == wanted:
        return True
    prefix = wanted + " "
    return name.startswith(prefix) and name[len(prefix):].isdigit()


def find_tunnel_adapter(
    configured: str = TUN_INTERFACE, before: set[str] | None = None,
) -> tuple[str, int, str] | None:
    """The adapter the core just created, as ``(name, index, status)``.

    The configured name is tried first. If Windows gave the adapter another name
    - it numbers a name that is already taken - then any adapter that was not
    there before the core started counts as the tunnel's: what makes it the
    tunnel is that it appeared with the core, not the string it carries.
    ``before`` is None when the list could not be read, and then only the
    configured name is trusted, because "new" means nothing without a baseline.
    """
    adapters, _problem = windows_adapters()
    wanted = configured.strip().strip("{}").lower()
    for friendly, _guid, index, status in adapters:
        if _same_adapter(friendly, wanted):
            return friendly, index, status
    if before is None:
        return None
    for friendly, guid, index, status in adapters:
        if guid and guid not in before and status == "up":
            return friendly, index, status
    return None


def windows_adapter_guid(name: str = TUN_INTERFACE) -> tuple[str, str]:
    """The GUID Windows knows the named adapter by, or "" and why there is none.

    ``SetInterfaceDnsSettings`` takes this GUID, not the name and not the index,
    so setting DNS on the adapter through the API starts here.
    """
    adapters, problem = windows_adapters()
    if problem:
        return "", problem
    wanted = name.strip().strip("{}").lower()
    for friendly, guid, _index, status in adapters:
        if _same_adapter(friendly, wanted) or guid.strip("{}").lower() == wanted:
            return guid, f"{friendly} is {guid}, {status}"
    seen = ", ".join(friendly for friendly, _guid, _index, _status in adapters)
    return "", f"Windows has no adapter named {name}; it lists {seen or 'none'}"


def windows_interface_index(name: str = TUN_INTERFACE) -> tuple[int | None, str]:
    """The interface index Windows knows this adapter by, or None when it has none."""
    adapters, problem = windows_adapters()
    if problem:
        return None, problem
    wanted = name.strip().strip("{}").lower()
    for friendly, guid, index, status in adapters:
        if _same_adapter(friendly, wanted) or guid.strip("{}").lower() == wanted:
            return index, f"{friendly} is interface index {index}, {status}"
    seen = ", ".join(
        f"{friendly} (index {index}, {status})" for friendly, _guid, index, status in adapters
    )
    return None, f"Windows has no adapter named {name}; it lists {seen or 'none'}"


def windows_best_interface(destination: str) -> tuple[int | None, str]:
    """The interface index Windows would send traffic for ``destination`` out of."""
    try:
        library = _iphlpapi()
        address = struct.unpack("!I", socket.inet_aton(destination))[0]
        best = ctypes.c_ulong(0)
        code = int(library.GetBestInterface(ctypes.c_ulong(address), ctypes.byref(best)))
    except (OSError, AttributeError, TypeError) as exc:
        return None, f"the IP Helper API could not be asked: {exc}"
    if code != 0:
        return None, f"GetBestInterface returned {code}"
    index = int(best.value)
    if index <= 0:
        return None, "Windows named no interface for that address"
    return index, f"Windows would send it out interface index {index}"


def _route_table_for_interface(interface: str = TUN_INTERFACE) -> str | None:
    """Return the routing table holding the default route via ``interface``."""
    code, output = _run_ip("-4", "route", "show", "table", "all")
    if code != 0:
        return None
    for line in output.splitlines():
        fields = line.split()
        if "dev" not in fields:
            continue
        dev_index = fields.index("dev")
        if fields[dev_index + 1 : dev_index + 2] != [interface]:
            continue
        if not fields or fields[0] not in {"default", "0.0.0.0/1", "128.0.0.0/1"}:
            continue
        if "table" in fields:
            return fields[fields.index("table") + 1]
        return "main"
    return None


def route_present(interface: str = TUN_INTERFACE) -> tuple[bool, str]:
    """Verify that traffic really goes through the tunnel interface."""
    if sys.platform == "win32":
        return _windows_route_present(interface)
    table = _route_table_for_interface(interface)
    if table is None:
        return False, f"no default route through {interface}"
    if table == "main":
        return True, f"default route via {interface} in the main table"
    code, output = _run_ip("-4", "rule", "show")
    if code != 0:
        return False, f"could not read the IPv4 policy rules: {output.strip()}"
    if f"lookup {table}" not in output:
        return False, f"route table {table} is not selected by any ip rule"
    return True, f"default route via {interface} (table {table}, selected by an ip rule)"


def windows_adapter_name(index: int) -> str:
    """The name a person would recognise for an interface index."""
    adapters, _problem = windows_adapters()
    for friendly, _guid, adapter_index, _status in adapters:
        if adapter_index == index and friendly:
            return friendly
    return "an unnamed adapter"


def wait_for_route(
    interface: str = TUN_INTERFACE, timeout: float = 10.0, sleep=time.sleep,
) -> tuple[bool, str]:
    """Wait until Windows would actually send the probe address through the tunnel.

    The adapter appears before sing-box has finished installing the routes that
    point at it, so asking immediately can answer with the physical adapter and
    fail a connect that was about to work. This asks the same question the health
    probe asks, and keeps asking until it is true or the time is up.
    """
    deadline = time.monotonic() + timeout
    while True:
        ok, detail = _windows_route_present(interface)
        if ok or time.monotonic() >= deadline:
            return ok, detail
        sleep(0.2)


def _windows_route_present(interface: str) -> tuple[bool, str]:
    """Ask Windows which interface it would send the probe address out of.

    Deliberately not "is there a 0.0.0.0/0 route on the adapter": a tunnel that
    routes with the split-default trick (0.0.0.0/1 plus 128.0.0.0/1) has no
    such entry and would read as unrouted while working perfectly. The best
    interface for one address is the same question the health probe then asks by
    connecting to it.

    Two IP Helper calls, no process: this runs on every health check, and a
    console program here would flash a window each time.
    """
    route_index, route_detail = windows_best_interface(_ROUTE_PROBE_ADDRESS)
    if route_index is None:
        # Not knowing is not the same as knowing it is wrong. The traffic probe
        # that follows still has to pass, so a machine where this cannot be
        # asked is not refused a connect over it.
        return True, (
            f"which interface Windows would use for {_ROUTE_PROBE_ADDRESS} could not be read "
            f"({route_detail}); the traffic probe decides"
        )
    interface_index, interface_detail = windows_interface_index(interface)
    if interface_index is None:
        return False, f"traffic cannot be routed through {interface}: {interface_detail}"
    if route_index == interface_index:
        return True, f"traffic to {_ROUTE_PROBE_ADDRESS} goes out {interface} (interface index {route_index})"
    # Names, not only indexes: "index 12" tells a person nothing.
    return False, (
        f"traffic to {_ROUTE_PROBE_ADDRESS} goes out {windows_adapter_name(route_index)} "
        f"(interface index {route_index}), not {interface} (index {interface_index})"
    )


def wait_interface_gone(interface: str = TUN_INTERFACE, timeout: float = _INTERFACE_GONE_TIMEOUT_SECONDS) -> bool:
    """Wait for the TUN device to disappear; True when it is confirmed gone."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not interface_present(interface):
            return True
        time.sleep(0.05)
    return not interface_present(interface)


def remove_stale_interface(interface: str = TUN_INTERFACE) -> tuple[bool, str]:
    """Delete a TUN device left behind by a crash. Returns (removed, detail)."""
    if not interface_present(interface):
        return False, ""
    if sys.platform == "win32":
        # There is no `ip link delete` here, and the adapter belongs to the core
        # that created it: killing sing-box removes it. Say so instead of
        # running a command that does not exist.
        return False, (
            f"the {interface} adapter is still present; on Windows it goes away with the core that "
            "owns it, so restart TunnelConnect if it stays"
        )
    code, output = _run_ip("link", "delete", interface)
    if code != 0:
        return False, f"could not remove the leftover {interface} device: {output.strip()}"
    if not wait_interface_gone(interface):
        return False, f"the leftover {interface} device is still present after removal"
    return True, f"removed a leftover {interface} device"


# -- child process lifetime --------------------------------------------------

_LIBC: ctypes.CDLL | None
try:  # pragma: no cover - depends on the platform's libc
    _LIBC = ctypes.CDLL("libc.so.6", use_errno=True)
except OSError:  # pragma: no cover
    _LIBC = None


def _child_preexec(expected_parent: int) -> Callable[[], None] | None:
    """Build the pre-exec hook that ties the child's life to this process.

    ``PR_SET_PDEATHSIG`` is delivered when the *thread* that forked the child
    exits, so the child is forked from :class:`_ChildSpawner`'s long-lived
    thread. The ``getppid`` check closes the window where this process dies
    between ``fork`` and ``prctl``.

    None off POSIX: Windows has neither ``prctl`` nor ``fork``, and
    ``subprocess`` refuses a ``preexec_fn`` there outright. A caller that gets
    None has to make the child die with this process another way, which the
    Windows path does with a job object.
    """
    if os.name != "posix":
        return None

    def _preexec() -> None:
        if _LIBC is not None:
            _LIBC.prctl(_PR_SET_PDEATHSIG, int(signal.SIGTERM), 0, 0, 0)
        if os.getppid() != expected_parent:  # pragma: no cover - race with parent death
            os._exit(1)

    return _preexec


class _ChildSpawner:
    """Fork child processes from a thread that lives as long as the app.

    ``subprocess.Popen`` forks from the calling thread, and the parent-death
    signal fires when that thread exits. Starting sing-box from a short-lived
    worker thread would therefore kill it the moment the worker returned.
    """

    def __init__(self) -> None:
        self._requests: queue.Queue = queue.Queue()
        self._thread = threading.Thread(target=self._serve, daemon=True, name="tunnelconnect-spawner")
        self._thread.start()

    def spawn(self, argv: Sequence[str]) -> subprocess.Popen[str]:
        outcome: dict[str, object] = {}
        done = threading.Event()
        self._requests.put((list(argv), os.getpid(), outcome, done))
        if not done.wait(timeout=30.0):
            raise TunError("timed out while starting sing-box")
        error = outcome.get("error")
        if error is not None:
            # Any failure to spawn is reported with its own words: a platform
            # that refuses something (Windows refuses preexec_fn outright) has
            # to say so instead of looking like a core that would not start.
            raise TunError(f"could not start sing-box: {error}")
        process = outcome.get("process")
        if not isinstance(process, subprocess.Popen):
            raise TunError("could not start sing-box")
        return process

    def _serve(self) -> None:
        while True:
            argv, expected_parent, outcome, done = self._requests.get()
            try:
                outcome["process"] = winproc.popen(
                    argv,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                    preexec_fn=_child_preexec(expected_parent),
                )
            except (OSError, ValueError) as exc:
                # ValueError is what Windows raises for a preexec_fn, so a
                # platform mismatch surfaces as a start failure rather than a
                # dead spawner thread and a 30 s timeout.
                outcome["error"] = exc
            finally:
                done.set()


_spawner: _ChildSpawner | None = None
_spawner_lock = threading.Lock()


def _child_spawner() -> _ChildSpawner:
    global _spawner
    with _spawner_lock:
        if _spawner is None:
            _spawner = _ChildSpawner()
        return _spawner


class _DnsNoise:
    """Fold sing-box's per-query DNS failures into one state line per burst.

    A line per query is not more information: every one of them is the same
    answer to the same question, and a hundred of them push the line that says
    why out of the log. What the reader needs is the count, the names, and the
    reason - and a warning when the chain does not explain them, because then
    the core's own DNS is failing rather than reporting a known outage.

    The level is the TUN config's own: a config that asks for debug or info
    asked for the detail, so nothing is folded there.
    """

    def __init__(
        self,
        *,
        level: str = "",
        settle: float = _DNS_STATE_SETTLE_SECONDS,
        window: float = _DNS_STATE_WINDOW_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        upstream_reachable: Callable[[], bool] | None = None,
    ) -> None:
        self.level = (level or "").strip().lower()
        self.settle = max(0.0, settle)
        self.window = max(1.0, window)
        self._clock = clock
        self._reachable = upstream_reachable or (lambda: None)
        self._pending: dict[tuple[str, str], int] = {}
        self._reasons: collections.Counter[str] = collections.Counter()
        self._since: float | None = None
        self._last_failure = 0.0

    @property
    def quiet(self) -> bool:
        return self.level in _QUIET_CORE_LEVELS

    def feed(self, text: str) -> list[str]:
        """The lines to log for this one line of core output."""
        if not self.quiet:
            return [text]
        match = _DNS_FAILURE_LINE.search(_ANSI_ESCAPE.sub("", text))
        if match is None:
            return [text]
        now = self._clock()
        if self._since is None:
            self._since = now
        key = (match.group("name"), match.group("type"))
        self._pending[key] = self._pending.get(key, 0) + 1
        reason = match.group("reason").strip()
        if reason:
            self._reasons[reason] += 1
        self._last_failure = now
        return self.settled()

    def settled(self) -> list[str]:
        """The state line for a burst that has stopped, or for one that will not."""
        if not self._pending:
            return []
        now = self._clock()
        idle = now - self._last_failure
        if idle >= self.settle or (self._since is not None and now - self._since >= self.window):
            return [self._state_line(final=False)]
        return []

    def flush(self) -> list[str]:
        """Whatever is still folded, said once as a total (at teardown)."""
        if not self._pending:
            return []
        return [self._state_line(final=True)]

    def _state_line(self, *, final: bool) -> str:
        pending, self._pending = self._pending, {}
        reasons, self._reasons = self._reasons, collections.Counter()
        self._since = None
        total = sum(pending.values())
        names = sorted({name for name, _type in pending})
        shown = ", ".join(names[:3])
        if len(names) > 3:
            shown += f" and {len(names) - 3} more"
        lookups = f"{total} lookup" + ("" if total == 1 else "s")
        reason = ""
        for text, _count in reasons.most_common():
            if "cancel" in text.lower():
                # A lookup cut short by the tunnel stopping is not a failure to
                # report; it is what teardown looks like.
                continue
            reason = text
            break
        if not reason:
            reason = "cut short when the tunnel stopped"
        if final:
            head = f"dns: sing-box failed {lookups} for {shown} while the tunnel was up"
        else:
            head = f"dns: sing-box failed {lookups} for {shown} in the last {self.window:.0f}s"
        line = f"{head}: {reason}"
        reachable = self._reachable()
        if reachable is False:
            line += "; the chain has no reachable upstream, so this is that outage counted once"
        elif reachable is True:
            line += "; the chain has a reachable upstream, so this is sing-box's own failure"
        return line


class TunBridge:
    """Run sing-box with a TUN inbound chained to a local SOCKS5 proxy."""

    def __init__(
        self,
        *,
        upstream_host: str,
        upstream_port: int,
        on_log: Callable[[str], None],
        upstream_supports_udp: bool = True,
        exclude_addresses: Sequence[str] = (),
        dns_server: str = "",
        bootstrap: dict[str, str] | None = None,
        endpoint_addresses: Sequence[str] = (),
        profile_rules: Sequence[dict[str, object]] | None = None,
        tunnel_tag: str = "proxy-out",
        blackhole_tags: Iterable[str] = (),
        known_tags: Iterable[str] | None = None,
    ) -> None:
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.upstream_supports_udp = upstream_supports_udp
        self.exclude_addresses = tuple(exclude_addresses)
        self.dns_server = dns_server.strip()
        # The tunnel endpoint's own name, already resolved outside the tunnel:
        # the core needs that name before the tunnel it is building exists.
        self.bootstrap = dict(bootstrap or {})
        #: Every address the connector's endpoint resolved to. Each one needs a
        #: route of its own once the tunnel owns the default route, or a
        #: lazily-dialling connector has nowhere to send its upstream connection.
        self.endpoint_addresses = tuple(endpoint_addresses)
        #: The profile's own routing rules, so full-device mode splits traffic
        #: the way the config says instead of the way we would have chosen.
        self.profile_rules = tuple(profile_rules or ())
        self.tunnel_tag = tunnel_tag
        self.blackhole_tags = tuple(blackhole_tags)
        self.known_tags = None if known_tags is None else tuple(known_tags)
        self._dns_chain: DnsChain | None = None
        #: Routes we added for the endpoint, as (family, prefix, table), and
        #: whether we had to install the tunnel's own route and rule.
        self._endpoint_routes: list[tuple[str, str, str]] = []
        self._own_route = False
        self._own_rule = False
        self.interface = TUN_INTERFACE
        self._on_log = on_log
        self._process: subprocess.Popen[str] | None = None
        self._config_path: Path | None = None
        self._reader: threading.Thread | None = None
        self._recent: collections.deque[str] = collections.deque(maxlen=_LOG_TAIL_LINES)
        #: The TUN config's own log level decides whether sing-box's per-query
        #: lines are folded into a state line; see _DnsNoise.
        self._log_level = ""
        self._dns_noise = _DnsNoise(upstream_reachable=self._chain_reachable)
        self._log_stop = threading.Event()
        self._log_ticker: threading.Thread | None = None

    def _chain_reachable(self) -> bool | None:
        chain = self._dns_chain
        return None if chain is None else chain.upstream_reachable

    # -- lifecycle -----------------------------------------------------------

    def start(self) -> None:
        """Start sing-box and prove the tunnel is actually up before returning."""
        if self._process is not None and self._process.poll() is None:
            raise TunError("TUN bridge is already running")
        refused = upstream_refusal(self.upstream_host, self.upstream_port)
        if refused:
            raise TunError(
                f"the tunnel would forward to {self.upstream_host}:{self.upstream_port}, and nothing is "
                f"listening there ({refused}). The connector that owns that port is not running, so this "
                "tunnel would carry nothing; it is refused rather than brought up looking healthy."
            )
        prerequisites_ok, prerequisite_message = check_tun_prerequisites()
        if not prerequisites_ok:
            raise TunError(prerequisite_message)
        binary = bundled.core_binary("sing-box")
        assert binary is not None

        # The chain comes up before the config is built: the config names its
        # port. A profile that carries its own resolver goes first, so a config
        # written for one server keeps working.
        providers = ([self.dns_server] if self.dns_server else []) + list(DEFAULT_PROVIDERS)
        self._dns_chain = DnsChain(
            socks_host=self.upstream_host,
            socks_port=self.upstream_port,
            providers=providers,
            on_log=self._on_log,
        )
        self._dns_chain.start()
        for name, address in self.bootstrap.items():
            self._dns_chain.add_bootstrap(name, address)

        self._prepare_config(binary)

        try:
            self._process = _child_spawner().spawn([binary, "run", "-c", str(self._config_path)])
        except TunError:
            self.stop()
            raise

        if self._process.stdout is not None:
            self._reader = threading.Thread(target=self._read_output, daemon=True, name="tunnelconnect-tun-log")
            self._reader.start()
        self._log_stop.clear()
        self._log_ticker = threading.Thread(
            target=self._drain_dns_state, daemon=True, name="tunnelconnect-tun-dns"
        )
        self._log_ticker.start()

        ready, detail = self._wait_until_ready()
        if not ready:
            self.stop()
            raise TunError(detail)
        self._install_endpoint_routes()

    def _dns_chain_port(self) -> int:
        return self._dns_chain.port if self._dns_chain is not None else 0

    def _prepare_config(self, binary: str) -> dict[str, object]:
        """Build the config, validate it, and adapt the DNS block if the core wants the other shape.

        The DNS block has two spellings: typed servers from sing-box 1.12, and the
        legacy ``address`` form before it. The version comes from ``sing-box
        version``, and if that output is unreadable the guess can be wrong, so the
        core is asked and the other spelling is tried before giving up.
        """
        detected = _sing_box_version_tuple()
        # The config has version-shaped fields (the DNS block, the TUN address
        # field, the route exclusion field). When the version string cannot be
        # read, the guess can be wrong, so the core is asked and the other
        # spellings are tried before a connect fails over it.
        order: list[tuple[int, int, int] | None] = [detected]
        for fallback in ((1, 12, 0), (1, 10, 0)):
            if fallback != detected:
                order.append(fallback)

        last_error: TunError | None = None
        for index, version in enumerate(order):
            notes: list[str] = []
            candidate = build_tun_config(
                upstream_host=self.upstream_host,
                upstream_port=self.upstream_port,
                upstream_supports_udp=self.upstream_supports_udp,
                sing_box_version=version,
                exclude_addresses=self.exclude_addresses,
                dns_port=self._dns_chain_port(),
                profile_rules=self.profile_rules,
                tunnel_tag=self.tunnel_tag,
                blackhole_tags=self.blackhole_tags,
                known_tags=self.known_tags,
                notes=notes,
            )
            for note in notes:
                self._on_log(note)
            self._write_config(candidate)
            try:
                self._check_config(binary)
                if index:
                    self._on_log(f"TUN: this sing-box wanted the {version} config shape; using it")
                log_block = candidate.get("log") if isinstance(candidate.get("log"), dict) else {}
                self._dns_noise.level = str(log_block.get("level") or "")
                return candidate
            except TunError as exc:
                last_error = exc
                text = str(exc).lower()
                version_shaped = any(marker in text for marker in (
                    "dns", "unknown field", "legacy", "deprecated", "route_exclude_address",
                ))
                if index == len(order) - 1 or not version_shaped:
                    raise
                self._on_log(f"TUN: {exc}; retrying with another config shape for this sing-box")
        raise last_error if last_error is not None else TunError("sing-box config could not be built")

    def _write_config(self, config: dict[str, object]) -> None:
        fd, path = tempfile.mkstemp(prefix="tunnelconnect-tun-", suffix=".json")
        self._config_path = Path(path)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config, handle)

    def _check_config(self, binary: str) -> None:
        """Validate the generated config before touching any interface."""
        if self._config_path is None:
            return
        try:
            result = winproc.run(
                [binary, "check", "-c", str(self._config_path)],
                capture_output=True,
                text=True,
                timeout=20.0,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            self._on_log(f"TUN: could not validate the sing-box config ({exc}); starting anyway")
            return
        output = f"{result.stdout or ''}{result.stderr or ''}".strip()
        if result.returncode == 0:
            return
        if "unknown command" in output.lower() or "unknown flag" in output.lower():
            # sing-box too old for `check`; the startup verification still runs.
            return
        raise TunError(f"sing-box rejected the generated config: {output}")

    def _wait_until_ready(self) -> tuple[bool, str]:
        """Wait until the process is alive, the interface exists and the route is set."""
        deadline = time.monotonic() + _STARTUP_TIMEOUT_SECONDS
        route_detail = "the tunnel route never appeared"
        while time.monotonic() < deadline:
            process = self._process
            if process is not None and process.poll() is not None:
                code = process.returncode
                tail = "; ".join(self._recent)
                suffix = f": {tail}" if tail else ""
                return False, (
                    f"sing-box exited during TUN startup (code {code}); CAP_NET_ADMIN may be required{suffix}"
                )
            if interface_present(self.interface):
                route_ok, route_detail = route_present(self.interface)
                if route_ok:
                    return True, route_detail
            time.sleep(0.1)
        if not interface_present(self.interface):
            return False, f"sing-box started but the {self.interface} interface never appeared"
        # A route that appears a few hundred milliseconds late is not a missing
        # route: settle, look again, and only then put one there ourselves.
        for _ in range(10):
            time.sleep(0.1)
            route_ok, route_detail = route_present(self.interface)
            if route_ok:
                return True, route_detail
        if self._install_tunnel_route():
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                route_ok, route_detail = route_present(self.interface)
                if route_ok:
                    return True, f"{route_detail} (installed by this app, not by sing-box)"
                time.sleep(0.1)
        return False, f"sing-box started but traffic is not routed through {self.interface}: {route_detail}"

    def _route_table(self) -> str:
        """The table holding the tunnel's default route, read not assumed."""
        found = _route_table_for_interface(self.interface)
        if found and found != "main":
            return found
        return _FALLBACK_ROUTE_TABLE

    def _install_endpoint_routes(self) -> None:
        """Give the endpoint a way out that does not go through the tunnel."""
        if not self.endpoint_addresses:
            return
        table = self._route_table()
        installed = 0
        for command in endpoint_route_commands(self.endpoint_addresses, table):
            code, output = _run_ip(*command)
            prefix = command[3]
            if code == 0:
                self._endpoint_routes.append((command[0], prefix, table))
                installed += 1
            else:
                self._on_log(f"TUN: could not route {prefix} outside the tunnel: {output.strip()}")
        if installed:
            self._on_log(
                f"TUN: the tunnel endpoint keeps a route of its own in table {table} "
                f"({installed} address(es)); a connector that dials later can still reach it"
            )

    def _remove_endpoint_routes(self) -> None:
        for family, prefix, table in self._endpoint_routes:
            code, output = _run_ip(family, "route", "del", prefix, "table", table)
            if code != 0 and "No such process" not in output and "not found" not in output.lower():
                self._on_log(f"TUN: could not remove the endpoint route {prefix}: {output.strip()}")
        self._endpoint_routes.clear()

    def _remove_own_route(self) -> None:
        if self._own_rule:
            _run_ip("-4", "rule", "del", "pref", _IP_RULE_PREF, "lookup", _FALLBACK_ROUTE_TABLE)
            self._own_rule = False
        if self._own_route:
            _run_ip("-4", "route", "del", "default", "dev", self.interface, "table", _FALLBACK_ROUTE_TABLE)
            self._own_route = False

    def _install_tunnel_route(self) -> bool:
        """Install the tunnel's own default route when auto_route did not.

        Only reached when the route is still missing after the wait: sing-box's
        own auto_route is what normally puts it there, and a retry that reuses
        the helper can lose it. The caller re-verifies, so this is not a claim
        that traffic flows.
        """
        table = _FALLBACK_ROUTE_TABLE
        code, output = _run_ip("-4", "route", "replace", "default", "dev", self.interface, "table", table)
        if code != 0:
            self._on_log(f"TUN: could not install the tunnel route ourselves: {output.strip()}")
            return False
        self._own_route = True
        code, rules = _run_ip("-4", "rule", "show")
        if code == 0 and f"lookup {table}" not in rules:
            code, output = _run_ip("-4", "rule", "add", "pref", _IP_RULE_PREF, "lookup", table)
            if code != 0:
                self._on_log(f"TUN: installed the route but not the rule that selects it: {output.strip()}")
            else:
                self._own_rule = True
        self._on_log(
            "TUN: sing-box did not leave a default route through the interface, so this attempt installed "
            "one; the traffic check that follows decides whether it works"
        )
        return True

    def _read_output(self) -> None:
        process = self._process
        if process is None or process.stdout is None:
            return
        for line in process.stdout:
            text = line.rstrip()
            # The tail keeps every raw line, folded or not: it is what a failed
            # start or a crash is explained with.
            self._recent.append(text)
            for line_to_log in self._dns_noise.feed(text):
                self._on_log(f"TUN: {line_to_log}")

    def _drain_dns_state(self) -> None:
        """Say the folded DNS state when a burst stops, even if nothing follows it."""
        while not self._log_stop.wait(0.5):
            for line in self._dns_noise.settled():
                self._on_log(f"TUN: {line}")

    def stop(self) -> None:
        """Stop sing-box and wait until the interface is really gone."""
        chain = self._dns_chain
        if chain is not None:
            chain.stop()
        self._remove_endpoint_routes()
        self._remove_own_route()
        process = self._process
        self._process = None
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        self._log_stop.set()
        if self._reader is not None:
            self._reader.join(timeout=1.0)
        for line in self._dns_noise.flush():
            self._on_log(f"TUN: {line}")
        self._dns_chain = None
        if not wait_interface_gone(self.interface):
            self._on_log(f"TUN: {self.interface} is still present after sing-box exited")
        if self._config_path is not None:
            self._config_path.unlink(missing_ok=True)
            self._config_path = None
        self._reader = None

    # -- introspection -------------------------------------------------------

    def status_detail(self) -> str:
        """A one-line description of the verified tunnel state, for the log."""
        route_ok, route_detail = route_present(self.interface)
        return route_detail if route_ok else f"route not verified: {route_detail}"
