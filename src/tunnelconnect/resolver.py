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
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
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


def _run(command: list[str]) -> tuple[int, str]:
    try:
        result = winproc.run(command, capture_output=True, text=True,
                                timeout=_COMMAND_TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return result.returncode, ((result.stdout or "") + (result.stderr or "")).strip()


def resolved_available() -> bool:
    """Whether systemd-resolved is the thing managing DNS on this machine."""
    if shutil.which("resolvectl") is None:
        return False
    code, _output = _run(["resolvectl", "status"])
    return code == 0


def describe_current() -> str:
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


def pending(state_dir: Path | None = None) -> ResolverState | None:
    """A change that was never undone, from a run that did not shut down cleanly."""
    return _read_state(_state_path(state_dir))


def apply(interface: str, *, servers: tuple[str, ...] = PUBLIC_RESOLVERS,
          state_dir: Path | None = None) -> tuple[bool, str]:
    """Send DNS through the tunnel. Returns (ok, what happened)."""
    directory = _state_dir(state_dir)
    directory.mkdir(parents=True, exist_ok=True)
    state_path = _state_path(state_dir)

    if resolved_available():
        code, _output = _run(["resolvectl", "dns", interface, *servers])
        if code == 0:
            _run(["resolvectl", "domain", interface, "~."])
            _run(["resolvectl", "default-route", interface, "yes"])
            _run(["resolvectl", "flush-caches"])
            _write_state(state_path, ResolverState(MODE_RESOLVED, interface, servers))
            return True, f"DNS on {interface} now goes through the tunnel ({', '.join(servers)})"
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
        return False, f"cannot write {RESOLV_CONF}: {exc}"

    _write_state(state_path, ResolverState(MODE_FILE, interface, servers,
                                           symlink_target=symlink_target, backup=str(backup)))
    return True, f"{RESOLV_CONF} now points at {', '.join(servers)} (through the tunnel)"


def restore(*, state_dir: Path | None = None) -> tuple[bool, str]:
    """Put DNS back the way it was. Safe to call when nothing was changed."""
    state = pending(state_dir)
    if state is None:
        return True, "DNS was not changed, so there is nothing to restore"

    if state.mode == MODE_RESOLVED:
        code, output = _run(["resolvectl", "revert", state.interface])
        _run(["resolvectl", "flush-caches"])
        _state_path(state_dir).unlink(missing_ok=True)
        if code != 0:
            return False, f"resolvectl revert {state.interface} failed: {output}"
        return True, f"DNS on {state.interface} handed back to systemd-resolved"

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
