"""An nftables kill switch owned by the app.

While the tunnel is up nothing may leave the machine over the physical link
except traffic that is meant to: loopback, the tunnel device itself, the
connector's own upstream endpoint, DHCP, the private LAN ranges and the
connector's DNS. Everything else is dropped, including all IPv6 that is not
travelling through the tunnel.

Two things make this recoverable instead of a foot-gun:

* The table carries an ownership marker chain, and a marker file is written to
  ``/run/tunnelconnect`` so a table left behind by a crash can be recognised and
  taken over on the next start instead of blocking the user's network forever.
* A table that is not ours is never touched. ``install``/``remove`` refuse and
  report, so a same-named table from another tool is left alone.

Every function reports ``(ok, detail)`` or raises :class:`KillSwitchError`;
nothing here fails soft on the safety-critical path.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
from pathlib import Path

from tunnelconnect import winproc

TABLE_FAMILY = "inet"
TABLE_NAME = "tunnelconnect"
MARKER_CHAIN = "tunnelconnect_managed_v1"
MARKER_DIR = Path("/run/tunnelconnect")
MARKER_PATH = MARKER_DIR / "killswitch"

PRIVATE_V4 = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
PRIVATE_V6 = ("fe80::/10", "fc00::/7")
# Local discovery (mDNS, SSDP) has to keep working on the physical link.
LOCAL_MULTICAST_V4 = ("224.0.0.0/4", "255.255.255.255/32")

_NFT_TIMEOUT_SECONDS = 5.0


class KillSwitchError(RuntimeError):
    """Raised when the kill switch cannot be installed or removed."""


def available() -> tuple[bool, str]:
    """Check that this host can run the kill switch at all."""
    if os.name != "posix":
        return False, "the nftables kill switch is supported on Linux only"
    if shutil.which("nft") is None:
        return False, (
            "nft is not installed, so traffic cannot be blocked outside the tunnel; "
            "install nftables and reconnect"
        )
    return True, "nftables is available"


#: A Linux interface name, and nothing else: it is interpolated into a script
#: that runs as root, so a quote or a newline in it would be a rule of its own.
_INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,14}")


def checked_interface(interface: str) -> str:
    """The interface name, or a refusal. Never a string that can end a rule."""
    name = str(interface or "")
    if not _INTERFACE.fullmatch(name):
        raise KillSwitchError(
            "refusing to build rules for an interface name that is not a plain name: "
            f"{name!r}"
        )
    return name


def checked_endpoints(endpoints: object) -> list[tuple[str, int]]:
    """The endpoints as ``(address, port)`` pairs, or a refusal.

    Every address has to parse as an IP address and every port has to be a port.
    The list arrives from the unprivileged side, and it is written into the same
    root script as the interface name.
    """
    checked: list[tuple[str, int]] = []
    for item in endpoints or []:
        try:
            address, port = item
        except (TypeError, ValueError) as exc:
            raise KillSwitchError(
                f"refusing to build rules for an endpoint that is not a pair: {item!r}"
            ) from exc
        text = str(address)
        try:
            ipaddress.ip_address(text)
        except ValueError as exc:
            raise KillSwitchError(
                f"refusing to build rules for an endpoint that is not an IP address: {text!r}"
            ) from exc
        try:
            number = int(port)
        except (TypeError, ValueError) as exc:
            raise KillSwitchError(
                f"refusing to build rules for a port that is not a number: {port!r}"
            ) from exc
        if not 1 <= number <= 65535:
            raise KillSwitchError(f"refusing to build rules for a port outside 1-65535: {number}")
        checked.append((text, number))
    return checked


def checked_resolvers(resolvers: object) -> tuple[str, ...]:
    """The resolver addresses, or a refusal: they are written into the script too."""
    checked: list[str] = []
    for address in resolvers or ():
        text = str(address)
        try:
            ipaddress.ip_address(text)
        except ValueError as exc:
            raise KillSwitchError(
                f"refusing to build rules for a resolver that is not an IP address: {text!r}"
            ) from exc
        checked.append(text)
    return tuple(checked)


def _run_nft(args: list[str], *, stdin: str | None = None) -> tuple[int, str]:
    try:
        result = winproc.run(
            ["nft", *args],
            input=stdin,
            capture_output=True,
            text=True,
            timeout=_NFT_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)
    return result.returncode, f"{result.stdout or ''}{result.stderr or ''}"


def build_script(
    *,
    interface: str,
    endpoints: list[tuple[str, int]],
    resolvers: tuple[str, ...] = (),
    dns_ports: tuple[int, ...] = (53,),
) -> str:
    """Render the nft script for one connection.

    ``endpoints`` are the connector's own upstream addresses (the SSH/relay/VLESS
    host), which must stay reachable so the tunnel can be built at all.
    ``resolvers`` are the system's own DNS servers: the connector has to resolve
    its endpoint before any tunnel exists, so those addresses -- and only those
    -- may still receive a query over the physical link.
    """
    interface = checked_interface(interface)
    endpoints = checked_endpoints(endpoints)
    resolvers = checked_resolvers(resolvers)
    lines = [f"table {TABLE_FAMILY} {TABLE_NAME} {{", "\tchain output {"]
    lines.append("\t\ttype filter hook output priority 0; policy accept;")
    lines.append('\t\toifname "lo" accept')
    lines.append(f'\t\toifname "{interface}" accept')

    for family, allowed in (("ip", _endpoint_v4(endpoints)), ("ip6", _endpoint_v6(endpoints))):
        ports = sorted({port for address, port in endpoints if _is_family(address, family)})
        if not allowed or not ports:
            continue
        addresses = ", ".join(allowed)
        port_list = ", ".join(str(port) for port in ports)
        lines.append(f"\t\t{family} daddr {{ {addresses} }} tcp dport {{ {port_list} }} accept")

    # DHCP must keep working or the machine loses its lease.
    lines.append("\t\tudp sport 68 udp dport 67 accept")
    if resolvers:
        v4 = [address for address in resolvers if _is_family(address, "ip")]
        v6 = [address for address in resolvers if _is_family(address, "ip6")]
        for family, resolver_addresses in (("ip", v4), ("ip6", v6)):
            if not resolver_addresses:
                continue
            joined = ", ".join(resolver_addresses)
            lines.append(f"\t\t{family} daddr {{ {joined} }} udp dport 53 accept")
            lines.append(f"\t\t{family} daddr {{ {joined} }} tcp dport 53 accept")
    # No query may leave over the physical link. Packets that reach the TUN are
    # answered by the tunnel's DNS; anything else on port 53 is a leak.
    if dns_ports:
        port_list = ", ".join(str(port) for port in dns_ports)
        lines.append(f"\t\tudp dport {{ {port_list} }} drop")
        lines.append(f"\t\ttcp dport {{ {port_list} }} drop")
    lines.append(f"\t\tip daddr {{ {', '.join(PRIVATE_V4)} }} accept")
    lines.append(f"\t\tip daddr {{ {', '.join(LOCAL_MULTICAST_V4)} }} accept")
    lines.append(f"\t\tip6 daddr {{ {', '.join(PRIVATE_V6)} }} accept")
    lines.append("\t\tcounter drop")
    lines.append("\t}")
    # Ownership marker: an empty chain that only exists to prove this table is ours.
    lines.append(f"\tchain {MARKER_CHAIN} {{")
    lines.append("\t}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _is_family(address: str, family: str) -> bool:
    return (":" in address) == (family == "ip6")


def _endpoint_v4(endpoints: list[tuple[str, int]]) -> list[str]:
    return [address for address, _port in endpoints if _is_family(address, "ip")]


def _endpoint_v6(endpoints: list[tuple[str, int]]) -> list[str]:
    return [address for address, _port in endpoints if _is_family(address, "ip6")]


def system_resolvers() -> tuple[str, ...]:
    """The DNS servers the OS itself would use, from the resolv.conf files.

    A stub listener such as systemd-resolved's 127.0.0.53 is skipped: it is on
    loopback (already allowed) and forwards to the real upstreams listed in
    ``/run/systemd/resolve/resolv.conf``, which are what must be allowed.
    """
    found: list[str] = []
    for path in (Path("/etc/resolv.conf"), Path("/run/systemd/resolve/resolv.conf")):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                address = parts[1].split("%")[0]
                if address and address not in found and not address.startswith("127.") and address != "::1":
                    found.append(address)
    return tuple(found)


def table_exists() -> bool:
    code, _output = _run_nft(["list", "table", TABLE_FAMILY, TABLE_NAME])
    return code == 0


def table_state() -> str:
    """``present``, ``absent``, or ``unknown`` when nft would not answer.

    "Absent" and "could not ask" are different answers, and the recovery command
    has to tell them apart: an unprivileged process is refused by nft, and
    reporting that refusal as "nothing to remove" is how it used to lie.
    """
    code, output = _run_nft(["list", "table", TABLE_FAMILY, TABLE_NAME])
    if code == 0:
        return "present"
    if code == 127:
        # nft could not be started: a missing binary, or an exec that failed.
        # Its error text is "No such file or directory", which used to match the
        # absent test below - a machine with no nftables claimed it had nothing
        # to remove, which is exactly the wrong answer for a recovery command.
        return "unknown"
    lowered = output.lower()
    if "no such file or directory" in lowered or "does not exist" in lowered:
        return "absent"
    return "unknown"


def table_is_ours() -> bool:
    """True when the live table carries our ownership marker chain."""
    code, output = _run_nft(["list", "table", TABLE_FAMILY, TABLE_NAME])
    if code != 0:
        return False
    return f"chain {MARKER_CHAIN}" in output


def _delete_table() -> tuple[bool, str]:
    code, output = _run_nft(["delete", "table", TABLE_FAMILY, TABLE_NAME])
    if code != 0:
        return False, f"nft could not delete the kill switch table: {output.strip()}"
    if table_exists():
        return False, "the kill switch table is still present after deletion"
    return True, "kill switch table deleted"


def _write_marker(*, interface: str) -> str | None:
    """Record ownership in /run. Returns a warning when the marker cannot be written."""
    try:
        MARKER_DIR.mkdir(parents=True, exist_ok=True)
        MARKER_PATH.write_text(
            f"table={TABLE_FAMILY} {TABLE_NAME}\nchain={MARKER_CHAIN}\n"
            f"interface={interface}\npid={os.getpid()}\n",
            encoding="utf-8",
        )
    except OSError as exc:
        return f"could not write the kill-switch marker {MARKER_PATH}: {exc}"
    return None


def _clear_marker() -> None:
    try:
        MARKER_PATH.unlink(missing_ok=True)
    except OSError:
        pass


def install(*, interface: str, endpoints: list[tuple[str, int]]) -> str:
    """Install the deny-by-default table, taking over a leftover of our own.

    Returns a short human-readable note about what was done. Raises
    :class:`KillSwitchError` when the rules cannot be put in place; the caller
    must not start the interface in that case.
    """
    ok, message = available()
    if not ok:
        raise KillSwitchError(message)
    if table_exists():
        if not table_is_ours():
            raise KillSwitchError(
                f"an nft table named '{TABLE_FAMILY} {TABLE_NAME}' exists but was not created by this app; "
                "refusing to modify it"
            )
        deleted, delete_message = _delete_table()
        if not deleted:
            raise KillSwitchError(delete_message)

    # The marker goes down first. It is what a later run - or a person reading
    # --recover's answer - uses to know a table may be ours, and a table that
    # exists with no marker is a machine nothing can identify. Written first,
    # the only wrong shape is a marker with no table, which is harmless: it makes
    # recovery say it needs root and then find nothing to remove.
    warning = _write_marker(interface=interface)
    script = build_script(interface=interface, endpoints=endpoints, resolvers=system_resolvers())
    code, output = _run_nft(["-f", "-"], stdin=script)
    if code != 0:
        # Nothing was installed, so nothing should claim it was.
        _clear_marker()
        raise KillSwitchError(f"nft refused the kill switch rules: {output.strip()}")
    if not table_is_ours():
        _clear_marker()
        raise KillSwitchError("the kill switch table is missing right after installation")

    note = "kill switch installed (deny by default, IPv6 covered)"
    if warning:
        note = f"{note}; {warning}"
    return note


def remove() -> tuple[bool, str]:
    """Remove our table. Never removes a table this app did not create."""
    if not table_exists():
        _clear_marker()
        return True, "kill switch already absent"
    if not table_is_ours():
        return False, "refusing to remove an nft table this app did not create"
    deleted, message = _delete_table()
    if deleted:
        _clear_marker()
    return deleted, message


def reclaim_leftover() -> tuple[bool, str]:
    """Clear a table or marker left behind by a previous run.

    Called once at startup, before any connection exists. A table whose marker
    names a still-running process is left alone.
    """
    if not table_exists():
        if MARKER_PATH.exists():
            _clear_marker()
            return True, "removed a stale kill-switch marker"
        return True, "no leftover kill switch"
    if not table_is_ours():
        return False, f"an nft table named '{TABLE_FAMILY} {TABLE_NAME}' exists but was not created by this app"
    owner_pid = _marker_pid()
    if owner_pid is not None and _process_is_tunnelconnect(owner_pid):
        return False, f"another tunnelconnect instance (pid {owner_pid}) still owns the kill switch"
    removed, message = remove()
    if removed:
        return True, f"removed a leftover kill switch from a previous run ({message})"
    return False, message


def _marker_pid() -> int | None:
    try:
        text = MARKER_PATH.read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("pid="):
            value = line.partition("=")[2].strip()
            if value.isdigit():
                return int(value)
    return None


def _process_is_tunnelconnect(pid: int) -> bool:
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    return b"tunnelconnect" in cmdline
