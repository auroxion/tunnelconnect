"""Carrying DNS through the tunnel, and putting the machine back afterwards.

The kill switch denies everything that is not the tunnel, and sing-box answers
every port-53 packet that reaches the TUN from its own DNS module (DoH through
the connector). Neither helps while the system resolver still points at the LAN
DNS: that query is addressed to a private range, sing-box routes private ranges
out of the physical link by design, and the kill switch then drops it. Name
resolution dies with the tunnel up, which is exactly the state a user reads as
"connected but nothing works".

So while the tunnel is up the system resolver points at public resolvers, which
are carried by the tunnel like any other traffic. On the way down the machine is
put back exactly as it was found, including after a crash.

Two mechanisms, in this order of preference:

* ``systemd-resolved`` (``resolvectl``): DNS and the default DNS route are set
  on the tunnel link, and ``resolvectl revert`` puts it back. Nothing on disk is
  touched, and resolved keeps managing the rest.
* A plain ``/etc/resolv.conf``: the file (or the symlink to it) is backed up and
  replaced, then restored byte for byte. A crash leaves a state file behind, and
  the next start restores from it before doing anything else.

Windows removes half the problem: DNS is per adapter there, and the tunnel
adapter is created by the core and destroyed with it. The servers are set on
that adapter alone, so when the tunnel goes down - a disconnect, a crash or a
kill - the adapter and its DNS go together and there is nothing on the machine
left pointing at a resolver that is gone. That is why :func:`restore` has
nothing to do there. The servers are still public resolvers carried by the
tunnel, for the same reason as on Linux: they are what the tunnel carries, and
if the tunnel ever disappears they are still real resolvers rather than an
address inside a device that no longer exists.

Which mechanism applies is decided once, at import, in :data:`backend` at the
bottom of this file. Everything above it is shared, and every caller - the
elevated helper, the health probe, the janitor - goes through
``apply``/``restore``/``describe_current`` without knowing what it is running on.
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from tunnelconnect import winproc

#: Public resolvers, addressed by IP so nothing has to be resolved to reach
#: them. They are carried by the tunnel; the LAN resolver never is.
PUBLIC_RESOLVERS: tuple[str, ...] = ("1.1.1.1", "9.9.9.9")

RESOLV_CONF = Path("/etc/resolv.conf")
STATE_FILE = "resolver-state.json"
BACKUP_FILE = "resolv.conf.backup"
_COMMAND_TIMEOUT_SECONDS = 5.0
#: netsh on a cold machine starts a process and asks the DNS client to reload its
#: configuration, which is not a five-second job on a VM that has just booted.
_NETSH_TIMEOUT_SECONDS = 20.0

MODE_RESOLVED = "systemd-resolved"
MODE_FILE = "resolv.conf"


@dataclass(frozen=True)
class ResolverState:
    """What was changed, so it can be changed back."""

    mode: str
    interface: str
    servers: tuple[str, ...]
    symlink_target: str = ""
    backup: str = ""


def _state_dir(state_dir: Path | None) -> Path:
    if state_dir is not None:
        return state_dir
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return Path("/var/lib/tunnelconnect")
    return Path(os.environ.get("TMPDIR") or "/tmp") / "tunnelconnect-resolver"


def _state_path(state_dir: Path | None) -> Path:
    return _state_dir(state_dir) / STATE_FILE


def _run(command: list[str], timeout: float = _COMMAND_TIMEOUT_SECONDS) -> tuple[int, str]:
    try:
        result = winproc.run(command, capture_output=True, text=True,
                                timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return result.returncode, ((result.stdout or "") + (result.stderr or "")).strip()


def resolved_available() -> bool:
    """Whether systemd-resolved is the thing managing DNS on this machine."""
    if shutil.which("resolvectl") is None:
        return False
    code, _output = _run(["resolvectl", "status"])
    return code == 0


def _describe_posix(interface: str = "") -> str:
    """One line about who owns DNS right now, for the log."""
    if resolved_available():
        _code, output = _run(["resolvectl", "status", "--no-pager"])
        servers = ""
        for line in output.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith(("current dns server", "dns servers:")):
                servers = stripped
                break
        return f"systemd-resolved is managing DNS{f' ({servers})' if servers else ''}"
    try:
        text = RESOLV_CONF.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return f"{RESOLV_CONF} is not readable: {exc}"
    servers = [line.split()[1] for line in text.splitlines()
               if line.strip().startswith("nameserver") and len(line.split()) > 1]
    return f"{RESOLV_CONF} points at {', '.join(servers) or 'nothing'}"


def _write_state(path: Path, state: ResolverState) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({
        "mode": state.mode,
        "interface": state.interface,
        "servers": list(state.servers),
        "symlink_target": state.symlink_target,
        "backup": state.backup,
        "written_at": time.time(),
    }, indent=2), encoding="utf-8")
    os.replace(temporary, path)


def _read_state(path: Path) -> ResolverState | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    try:
        return ResolverState(
            mode=str(payload["mode"]),
            interface=str(payload.get("interface") or ""),
            servers=tuple(payload.get("servers") or ()),
            symlink_target=str(payload.get("symlink_target") or ""),
            backup=str(payload.get("backup") or ""),
        )
    except KeyError:
        return None


def _pending_state(state_dir: Path | None = None) -> ResolverState | None:
    """A change that was never undone, from a run that did not shut down cleanly."""
    return _read_state(_state_path(state_dir))


def _apply_posix(interface: str, *, servers: tuple[str, ...] = PUBLIC_RESOLVERS,
                 state_dir: Path | None = None) -> tuple[bool, str]:
    """Send DNS through the tunnel, the way a POSIX machine does it."""
    directory = _state_dir(state_dir)
    directory.mkdir(parents=True, exist_ok=True)
    state_path = _state_path(state_dir)

    if resolved_available():
        code, _output = _run(["resolvectl", "dns", interface, *servers])
        if code == 0:
            # The servers on the link are not enough: without the routing domain
            # and the default route nothing sends a query to them, so a failure
            # here is a failure, and what was half applied is taken back.
            domain_code, domain_output = _run(["resolvectl", "domain", interface, "~."])
            route_code, route_output = _run(["resolvectl", "default-route", interface, "yes"])
            if domain_code != 0 or route_code != 0:
                _run(["resolvectl", "revert", interface])
                detail = (domain_output or route_output).strip() or (
                    f"domain exit {domain_code}, default-route exit {route_code}")
                return False, (
                    f"resolvectl set the DNS on {interface} but would not route queries to it: {detail}"
                )
            flush_code, flush_output = _run(["resolvectl", "flush-caches"])
            _write_state(state_path, ResolverState(MODE_RESOLVED, interface, servers))
            note = "" if flush_code == 0 else (
                f"; the DNS cache was not flushed: {flush_output.strip() or f'exit {flush_code}'}")
            return True, f"DNS on {interface} now goes through the tunnel ({', '.join(servers)}){note}"
        # Fall through to the file path rather than leave DNS where it was.

    try:
        original = RESOLV_CONF.read_bytes()
    except OSError as exc:
        return False, f"cannot read {RESOLV_CONF}: {exc}"

    symlink_target = ""
    if RESOLV_CONF.is_symlink():
        symlink_target = os.readlink(RESOLV_CONF)

    backup = directory / BACKUP_FILE
    try:
        backup.write_bytes(original)
    except OSError as exc:
        return False, f"cannot write the {RESOLV_CONF.name} backup: {exc}"

    # The record is written before the file is touched. A kill between the two
    # must leave something that says the file was moved and what to put back;
    # the other order leaves resolv.conf pointing at the tunnel with nothing to
    # restore from, which is a machine that resolves nothing until it is edited
    # by hand.
    _write_state(state_path, ResolverState(MODE_FILE, interface, servers,
                                           symlink_target=symlink_target, backup=str(backup)))
    try:
        if RESOLV_CONF.is_symlink():
            RESOLV_CONF.unlink()
        temporary = RESOLV_CONF.with_name(RESOLV_CONF.name + ".tunnelconnect")
        temporary.write_text(
            "# written by TunnelConnect while the tunnel is up; restored on disconnect\n"
            + "".join(f"nameserver {server}\n" for server in servers),
            encoding="utf-8",
        )
        os.replace(temporary, RESOLV_CONF)
    except OSError as exc:
        return False, (
            f"cannot write {RESOLV_CONF}: {exc} (the record is kept, so a disconnect can put it back)"
        )

    return True, f"{RESOLV_CONF} now points at {', '.join(servers)} (through the tunnel)"


def set_windows_adapter_dns(
    interface: str, servers: tuple[str, ...] = PUBLIC_RESOLVERS,
) -> tuple[bool, str]:
    """Point one Windows adapter at ``servers``.

    Per adapter on purpose: only the tunnel adapter changes, the Wi-Fi or
    Ethernet adapter keeps the DNS it had, and the change is undone by that
    adapter disappearing when the core exits. Nothing is saved and nothing is
    restored, so a kill cannot leave a resolver behind that points at a device
    that is gone.

    The API first, netsh only as a fallback. ``SetInterfaceDnsSettings`` writes
    the setting directly, with no child process to start and nothing to wait
    for. netsh on a cold machine can take longer than a connect should wait, and
    on a real VM it did: it was killed at five seconds while the tunnel was up.
    """
    if not servers:
        return False, "no DNS servers to set"
    ok, api_detail = _set_windows_dns_by_api(interface, servers)
    if ok:
        return True, api_detail
    ok, netsh_detail = _set_windows_dns_by_netsh(interface, servers)
    if ok:
        return True, f"{netsh_detail} (the DNS API was not usable: {api_detail})"
    return False, f"{netsh_detail}; the DNS API also failed: {api_detail}"


class _GUID(ctypes.Structure):
    """The 16 bytes ``SetInterfaceDnsSettings`` takes as the interface."""

    _fields_ = [
        ("Data1", ctypes.c_ulong),
        ("Data2", ctypes.c_ushort),
        ("Data3", ctypes.c_ushort),
        ("Data4", ctypes.c_ubyte * 8),
    ]


_DNS_INTERFACE_SETTINGS = None

_DNS_SETTING_NAMESERVER = 0x0002
_DNS_INTERFACE_SETTINGS_VERSION1 = 1

_DNS_ERRORS = {
    5: "access denied (this has to run in the elevated helper)",
    50: "not supported by this Windows build",
    87: "invalid parameter",
    1168: "interface not found",
    1722: "the RPC server is unavailable",
}


def _dns_settings_struct():
    """``DNS_INTERFACE_SETTINGS``, as netioapi.h declares it.

    Only the name-server part is used, so only its field is filled in;
    everything else stays zeroed, which is what the API requires for fields
    whose flag is not set.
    """
    global _DNS_INTERFACE_SETTINGS
    if _DNS_INTERFACE_SETTINGS is None:
        import ctypes.wintypes as wintypes

        class _DnsInterfaceSettings(ctypes.Structure):
            _fields_ = [
                ("Version", wintypes.ULONG),
                ("Flags", ctypes.c_ulonglong),
                ("Domain", ctypes.c_wchar_p),
                ("NameServer", ctypes.c_wchar_p),
                ("SearchList", ctypes.c_wchar_p),
                ("RegistrationEnabled", wintypes.ULONG),
                ("RegisterAdapterName", wintypes.ULONG),
                ("EnableLLMNR", wintypes.ULONG),
                ("QueryAdapterName", wintypes.ULONG),
                ("ProfileNameServer", ctypes.c_wchar_p),
            ]

        _DNS_INTERFACE_SETTINGS = _DnsInterfaceSettings
    return _DNS_INTERFACE_SETTINGS


def _set_windows_dns_by_api(
    interface: str, servers: tuple[str, ...] = PUBLIC_RESOLVERS,
) -> tuple[bool, str]:
    """Set the adapter's servers with ``SetInterfaceDnsSettings``.

    No process, so there is nothing to hang and nothing to time out.
    """
    try:
        from tunnelconnect import tun  # noqa: PLC0415 - tun owns which adapter this is

        guid_text, detail = tun.windows_adapter_guid(interface)
        if not guid_text:
            return False, detail
        parsed = uuid.UUID(guid_text)
        guid = _GUID(
            parsed.time_low,
            parsed.time_mid,
            parsed.time_hi_version,
            (ctypes.c_ubyte * 8)(*parsed.bytes[8:]),
        )
        library = ctypes.WinDLL("iphlpapi.dll")  # type: ignore[attr-defined]
        settings_type = _dns_settings_struct()
        # The GUID is a by-value struct argument, which ctypes passes correctly
        # on both 32- and 64-bit Windows when it is declared as the struct type.
        library.SetInterfaceDnsSettings.argtypes = [_GUID, ctypes.POINTER(settings_type)]
        library.SetInterfaceDnsSettings.restype = ctypes.c_ulong
        settings = settings_type(
            Version=_DNS_INTERFACE_SETTINGS_VERSION1,
            Flags=_DNS_SETTING_NAMESERVER,
            NameServer=" ".join(servers),
        )
        code = int(library.SetInterfaceDnsSettings(guid, ctypes.byref(settings)))
    except (OSError, AttributeError, ValueError, TypeError) as exc:
        return False, f"the DNS API could not be used: {exc}"
    if code != 0:
        return False, f"SetInterfaceDnsSettings returned {code} ({_DNS_ERRORS.get(code, 'unknown error')})"
    return True, f"{interface} now uses {', '.join(servers)}, answered through the tunnel"


def _set_windows_dns_by_netsh(
    interface: str, servers: tuple[str, ...] = PUBLIC_RESOLVERS,
) -> tuple[bool, str]:
    """Set the adapter's servers with netsh, for Windows builds without the API.

    ``SetInterfaceDnsSettings`` needs Windows 10 2004 or later; older machines
    fall back to this.
    """
    if not servers:
        return False, "no DNS servers to set"
    commands = [
        ["netsh", "interface", "ipv4", "set", "dns", f"name={interface}", "static", servers[0], "primary"],
    ]
    for position, server in enumerate(servers[1:], start=2):
        commands.append(
            ["netsh", "interface", "ipv4", "add", "dns", f"name={interface}", server, f"index={position}"]
        )
    for command in commands:
        code, output = _run(command, timeout=_NETSH_TIMEOUT_SECONDS)
        if code != 0:
            return False, (
                f"netsh could not set the DNS on {interface}: {output.strip() or f'exit {code}'}"
            )
    return True, f"{interface} now uses {', '.join(servers)}, answered through the tunnel (netsh)"


def _link_is_gone(output: str) -> bool:
    """Whether resolvectl said the link it was asked about does not exist.

    systemd answers "Could not resolve link \"tun0\": No such device" (or "No
    such device or address") once the interface is gone, which is the normal
    result of reverting after a teardown rather than a failure.
    """
    lowered = (output or "").lower()
    return any(
        phrase in lowered
        for phrase in ("no such device", "does not exist", "could not resolve link", "unknown link")
    )


def _restore_posix(*, state_dir: Path | None = None) -> tuple[bool, str]:
    """Put DNS back the way it was. Safe to call when nothing was changed."""
    state = _pending_state(state_dir)
    if state is None:
        return True, "DNS was not changed, so there is nothing to restore"

    if state.mode == MODE_RESOLVED:
        code, output = _run(["resolvectl", "revert", state.interface])
        if code != 0 and _link_is_gone(output):
            # The device the resolvers were set on is already gone, so there is
            # nothing left to revert and nothing left to keep the record for.
            # Without this the state file survived every disconnect that raced
            # the teardown, and every later launch warned about DNS that was
            # already back.
            _state_path(state_dir).unlink(missing_ok=True)
            return True, f"DNS on {state.interface} was already handed back (the link is gone)"
        if code != 0:
            # Keep the record. It is the only note that DNS was moved at all, and
            # deleting it here would stop every later run from trying again: the
            # machine would sit on the tunnel's resolvers with nothing to restore
            # from and nothing that knows it should.
            return False, f"resolvectl revert {state.interface} failed: {output}"
        _state_path(state_dir).unlink(missing_ok=True)
        flush_code, flush_output = _run(["resolvectl", "flush-caches"])
        note = "" if flush_code == 0 else (
            f"; the DNS cache was not flushed: {flush_output.strip() or f'exit {flush_code}'}")
        return True, f"DNS on {state.interface} handed back to systemd-resolved{note}"

    backup = Path(state.backup) if state.backup else None
    if backup is None or not backup.exists():
        _state_path(state_dir).unlink(missing_ok=True)
        return False, "the resolv.conf backup is gone, so it could not be restored"
    try:
        original = backup.read_bytes()
        if RESOLV_CONF.exists() or RESOLV_CONF.is_symlink():
            RESOLV_CONF.unlink()
        if state.symlink_target:
            os.symlink(state.symlink_target, RESOLV_CONF)
        else:
            RESOLV_CONF.write_bytes(original)
    except OSError as exc:
        return False, f"cannot restore {RESOLV_CONF}: {exc}"
    backup.unlink(missing_ok=True)
    _state_path(state_dir).unlink(missing_ok=True)
    return True, f"{RESOLV_CONF} restored to what it was before the tunnel"


# -- the platform seam -------------------------------------------------------
# The one place in this module that knows which OS the process is on, decided
# once at import. Everything above it is shared; everything that calls
# apply()/restore()/describe_current() is unaware of the difference.


class _ResolverBackend:
    """What moving DNS into the tunnel means on one platform."""

    def describe(self, interface: str = "") -> str:
        raise NotImplementedError

    def apply(self, interface: str, *, servers: tuple[str, ...] = PUBLIC_RESOLVERS,
              state_dir: Path | None = None) -> tuple[bool, str]:
        raise NotImplementedError

    def restore(self, *, state_dir: Path | None = None) -> tuple[bool, str]:
        raise NotImplementedError

    def pending(self, state_dir: Path | None = None) -> ResolverState | None:
        raise NotImplementedError


class _PosixResolver(_ResolverBackend):
    """The resolver is a file, or systemd-resolved owns it, and state is on disk."""

    def describe(self, interface: str = "") -> str:
        return _describe_posix(interface)

    def apply(self, interface: str, *, servers: tuple[str, ...] = PUBLIC_RESOLVERS,
              state_dir: Path | None = None) -> tuple[bool, str]:
        return _apply_posix(interface, servers=servers, state_dir=state_dir)

    def restore(self, *, state_dir: Path | None = None) -> tuple[bool, str]:
        return _restore_posix(state_dir=state_dir)

    def pending(self, state_dir: Path | None = None) -> ResolverState | None:
        return _pending_state(state_dir)


class _WindowsResolver(_ResolverBackend):
    """DNS belongs to an adapter, and the tunnel adapter dies with the core."""

    def describe(self, interface: str = "") -> str:
        # Never a file path: /etc/resolv.conf does not exist here, and a probe
        # that names it sends the reader looking for something that was never
        # meant to be there.
        name = interface or "the tunnel adapter"
        return (
            f"{name} uses {', '.join(PUBLIC_RESOLVERS)}, set when the tunnel came up; "
            "Windows sends those queries into the tunnel and the core answers them"
        )

    def apply(self, interface: str, *, servers: tuple[str, ...] = PUBLIC_RESOLVERS,
              state_dir: Path | None = None) -> tuple[bool, str]:
        return set_windows_adapter_dns(interface, servers)

    def restore(self, *, state_dir: Path | None = None) -> tuple[bool, str]:
        # Nothing to undo, and nothing worth a log line: the servers went on the
        # tunnel adapter, and that adapter goes away with the core. Saying so
        # after a connect that failed to set them read as if it had worked.
        return True, ""

    def pending(self, state_dir: Path | None = None) -> ResolverState | None:
        return None


backend: _ResolverBackend = _WindowsResolver() if sys.platform == "win32" else _PosixResolver()


def describe_current(interface: str = "") -> str:
    """One line about who owns DNS right now, for the log."""
    return backend.describe(interface)


def apply(interface: str, *, servers: tuple[str, ...] = PUBLIC_RESOLVERS,
          state_dir: Path | None = None) -> tuple[bool, str]:
    """Send DNS through the tunnel. Returns (ok, what happened)."""
    return backend.apply(interface, servers=servers, state_dir=state_dir)


def restore(*, state_dir: Path | None = None) -> tuple[bool, str]:
    """Put DNS back the way it was. Safe to call when nothing was changed."""
    return backend.restore(state_dir=state_dir)


def pending(state_dir: Path | None = None) -> ResolverState | None:
    """A change that was never undone, from a run that did not shut down cleanly."""
    return backend.pending(state_dir)
