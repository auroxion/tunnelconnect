"""What this app changed outside its own directory, and how to put it back.

Three things can outlive the process that made them:

* the desktop's system proxy, which is written by the window and survives a
  reboot,
* the machine's DNS resolver, whose backup lives in ``/var/lib/tunnelconnect``
  and therefore also survives,
* the kill-switch table, which is kernel state and does not survive a reboot at
  all, but does survive the app being killed.

A crash, a power cut or a `kill -9` can leave any of them behind, and the person
is then on a machine with no DNS, or a proxy pointing at a port nothing listens
on, and no obvious way back. This module keeps one small record of what was
changed - including the proxy values that were there beforehand - so that three
different things can all put the machine back:

* the app's own start, which is the common case,
* a boot job, which covers the case where the app never starts again,
* one command, :func:`uninstall`, which covers someone who wants it gone.

Nothing here weakens the kill switch: the table is only ever removed through
:func:`killswitch.remove`, which refuses a table this app did not create, and
the boot job removes it only after a reboot has already cleared the kernel
state, so it is a no-op in the ordinary case.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path

from tunnelconnect import killswitch, resolver, system_proxy

#: Where the record lives, and the version of its shape.
STATE_FILE = "system.json"
RECORD_VERSION = 1
APP_DIRECTORY = "tunnelconnect"

#: The unit and the task an earlier build of this version installed. Nothing
#: creates them any more; :func:`remove_boot` only takes them away.
LINUX_UNIT = "tunnelconnect-recover.service"
LINUX_UNIT_DIR = Path("/etc/systemd/system")
WINDOWS_TASK = "TunnelConnect-Recover"


@dataclass
class Step:
    """One thing that was done, or would be done, and how it went."""

    name: str
    ok: bool
    detail: str
    changed: bool = False


@dataclass
class Record:
    """What this app changed, as far as the machine is concerned.

    Only the two things nothing else remembers: the proxy values that were
    there before, and which boot job is installed. The kill-switch table says
    for itself whether it exists, and the resolver keeps its own state file.
    """

    proxy: dict | None = None
    boot: dict = field(default_factory=dict)

    def as_json(self) -> dict:
        return {"version": RECORD_VERSION, "proxy": self.proxy, "boot": self.boot}

    @classmethod
    def from_json(cls, payload: object) -> Record:
        if not isinstance(payload, dict):
            return cls()
        proxy = payload.get("proxy")
        return cls(
            proxy=proxy if isinstance(proxy, dict) else None,
            boot=payload.get("boot") if isinstance(payload.get("boot"), dict) else {},
        )


# -- where the record lives ---------------------------------------------------


def state_dir() -> Path:
    """The per-user directory the record is kept in.

    Not ``/run`` and not ``/tmp``: the whole point is to survive a reboot.
    """
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "TunnelConnect" / "state"
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / APP_DIRECTORY


def record_path() -> Path:
    return state_dir() / STATE_FILE


def load() -> Record:
    """The record, or an empty one. Never raises: a broken file is not a crash."""
    try:
        return Record.from_json(json.loads(record_path().read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return Record()


def save(record: Record) -> None:
    """Write the record. Never raises: failing to remember is not failing to act."""
    path = record_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(record.as_json(), indent=2), encoding="utf-8")
        os.replace(temporary, path)
    except OSError:
        pass


def forget() -> None:
    """Remove the record: there is nothing left to put back."""
    try:
        record_path().unlink()
    except OSError:
        pass


# -- the proxy ----------------------------------------------------------------


def apply_proxy(host: str, port: int) -> tuple[bool, str]:
    """Point the system proxy at the tunnel, remembering what was there before.

    The snapshot is taken once, before the first change, and never overwritten:
    a second connect while the tunnel is already up must not record the proxy
    setting this app itself made, or the original is lost for good.
    """
    record = load()
    if record.proxy is None:
        ok, snapshot = system_proxy.read_system_proxy()
        if ok:
            record.proxy = snapshot
            save(record)
    return system_proxy.apply_system_proxy(host, port)


def clear_proxy() -> tuple[bool, str]:
    """Put the proxy back the way it was, and forget it."""
    record = load()
    if record.proxy is None:
        return True, "no proxy change to undo"
    ok, message = system_proxy.restore_system_proxy(record.proxy)
    if ok:
        record.proxy = None
        save(record)
    return ok, message


# -- recovery -----------------------------------------------------------------


#: Where the resolver keeps its backup when the elevated helper wrote it.
ROOT_RESOLVER_STATE = Path("/var/lib/tunnelconnect") / resolver.STATE_FILE


def has_root() -> bool:
    """Whether this process can do the two steps that touch the machine itself."""
    if not hasattr(os, "geteuid"):
        return False          # Windows: those two steps do not exist there
    return os.geteuid() == 0


def root_only_evidence() -> list[str]:
    """Signs, readable without root, that a root-only change may still be there.

    Without this a non-root ``--recover`` asks nft a question it is not allowed
    to answer and reads the wrong resolver directory, so both steps come back
    "nothing to do" on a machine that is still blocked. These two files are what
    the privileged side leaves behind, and both can be checked by anybody.
    """
    reasons: list[str] = []
    try:
        if ROOT_RESOLVER_STATE.exists():
            reasons.append(f"the resolver state in {ROOT_RESOLVER_STATE.parent} is still there")
    except OSError:
        reasons.append("the resolver state could not be checked")
    try:
        if killswitch.MARKER_PATH.exists():
            reasons.append(f"a kill-switch marker is still there ({killswitch.MARKER_PATH})")
    except OSError:
        pass
    return reasons


def recover(*, boot: bool = False, dry_run: bool = False, system: bool = True) -> list[Step]:
    """Put the machine back the way this app found it. Safe to run any time.

    Every step is idempotent and none of them needs the tunnel to exist, which is
    what makes it usable from the app's own start and from the command line.
    ``system=False`` skips the two steps that need root - the kill-switch table
    and the resolver - because the unprivileged side cannot do them and the
    elevated helper already does.
    """
    steps: list[Step] = []
    record = load()
    needs_root = system and not has_root()
    reasons = root_only_evidence() if needs_root else []
    if needs_root and not reasons:
        # Neither file is there. That is "nothing to undo" only when the table can
        # be shown to be absent, and nft cannot be asked without root: anything
        # other than a clean "absent" is unknown, and unknown is not empty.
        state = killswitch.table_state()
        if state != "absent":
            reasons.append(
                "the kill-switch table could not be checked without root"
                if state == "unknown" else "the kill-switch table is still present"
            )

    if not system:
        steps.append(Step("kill switch", True, "left to the elevated helper", False))
    elif needs_root:
        # Not "ok": the answer is unknown, and on a machine that is still blocked
        # a cheerful "nothing to do" is the worst thing this command can say.
        steps.append(Step("kill switch", not reasons, (
            "needs root: run sudo tunnelconnect --recover (" + "; ".join(reasons) + ")"
            if reasons else "nothing to undo (checked without root)")))
    elif killswitch.table_state() == "unknown":
        # nft would not answer. That is not the same as "there is nothing there".
        steps.append(Step("kill switch", False,
                          "nft could not say whether the kill-switch table is present; "
                          "run it again with sudo tunnelconnect --recover"))
    elif killswitch.table_exists():
        if dry_run:
            steps.append(Step("kill switch", True, "would remove the table if it is ours", False))
        else:
            ok, message = killswitch.remove()
            steps.append(Step("kill switch", ok, message, ok))
    else:
        steps.append(Step("kill switch", True, "nothing to remove", False))

    if not system:
        steps.append(Step("DNS", True, "left to the elevated helper", False))
    elif needs_root:
        steps.append(Step("DNS", not reasons, (
            "needs root: run sudo tunnelconnect --recover (" + "; ".join(reasons) + ")"
            if reasons else "nothing to undo (checked without root)")))
    elif resolver.pending() is not None:
        if dry_run:
            steps.append(Step("DNS", True, "would restore the resolver from its saved state", False))
        else:
            ok, message = resolver.restore()
            steps.append(Step("DNS", ok, message, ok))
    else:
        steps.append(Step("DNS", True, "nothing to restore", False))

    if record.proxy is not None:
        if dry_run:
            steps.append(Step("proxy", True, "would put back the saved proxy values", False))
        else:
            ok, message = clear_proxy()
            steps.append(Step("proxy", ok, message, ok))
    else:
        steps.append(Step("proxy", True, "no proxy change to undo", False))

    if boot:
        steps.append(Step("boot", True, "running from the boot job", False))
    return steps


# -- the boot job -------------------------------------------------------------


def boot_job_is_ours(unit: Path) -> bool:
    """Whether a unit file is one this app wrote.

    Deleting a same-named unit that somebody else wrote would be this app
    breaking a machine it does not own, so the file has to say so itself.
    """
    try:
        text = unit.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return "--recover" in text and "TunnelConnect" in text


def remove_boot() -> list[Step]:
    """Remove a boot job, wherever one was installed.

    This build does not install one: an AppImage is meant to be moved, and a
    unit naming a path the user may have moved is worse than no unit. It stays
    here because an earlier build of this same version did install one, and
    uninstalling has to take it away.
    """
    steps: list[Step] = []
    record = load()
    if os.name == "nt":
        # Only the task this app recorded making. A task with the same name that
        # somebody else registered is not ours to delete.
        if record.boot.get("kind") == "schtasks":
            ok, message = _run(["schtasks", "/Delete", "/F", "/TN", WINDOWS_TASK])
            steps.append(Step("boot job", ok, message or f"deleted {WINDOWS_TASK}", ok))
    else:
        unit = LINUX_UNIT_DIR / LINUX_UNIT
        if unit.exists() and not boot_job_is_ours(unit) and record.boot.get("kind") != "systemd":
            steps.append(Step("boot job", True,
                              f"{unit} exists but was not written by this app; left alone", False))
        elif unit.exists():
            if os.geteuid() == 0:
                for args in (["systemctl", "disable", "--now", LINUX_UNIT],
                             ["systemctl", "daemon-reload"]):
                    ok, message = _run(args)
                    steps.append(Step(args[1], ok, message, ok))
                try:
                    unit.unlink()
                    steps.append(Step("unit file", True, f"removed {unit}", True))
                except OSError as exc:
                    steps.append(Step("unit file", False, f"cannot remove {unit}: {exc}"))
            else:
                steps.append(Step("boot job", False,
                                  f"{unit} exists; removing it needs root (sudo tunnelconnect --uninstall)"))
        else:
            steps.append(Step("boot job", True, "not installed", False))
    if not steps:
        steps.append(Step("boot job", True, "not installed", False))
    # Only forget where it was when it is actually gone: a run without root that
    # could not remove it must leave the note for the run that can.
    if all(step.ok for step in steps):
        record.boot = {}
        save(record)
    return steps


# -- uninstall ----------------------------------------------------------------


def autostart_paths() -> list[Path]:
    """Desktop autostart entries this app may have left behind."""
    if os.name == "nt":
        return []
    base = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config")) / "autostart"
    return [base / "dev.tunnelconnect.App.desktop"]


def stale_session_directories() -> list[Path]:
    """Session directories this app made and never cleaned up after.

    By ownership, not by name: a directory called tunnelconnect-session-anything
    that belongs to somebody else is somebody else's, and an uninstall that
    deletes it is a bug with a friendly name.
    """
    if os.name == "nt":
        from tunnelconnect import winsession  # noqa: PLC0415 - Windows only

        base = Path(os.environ.get("PROGRAMDATA") or r"C:\ProgramData") / "TunnelConnect"
        try:
            mine = base / winsession.current_user_sid()
        except winsession.SessionDirectoryError:
            return []
        if not mine.is_dir():
            return []
        return sorted(
            path for path in mine.glob("TunnelConnect-session-*")
            if path.is_dir() and not path.is_symlink()
        )
    import tempfile

    base = Path(tempfile.gettempdir())
    if not base.is_dir():
        return []
    uid = os.getuid() if hasattr(os, "getuid") else -1
    stale: list[Path] = []
    for path in base.glob("tunnelconnect-session-*"):
        try:
            info = path.lstat()
        except OSError:
            continue
        if not path.is_dir() or path.is_symlink() or info.st_uid != uid:
            continue
        stale.append(path)
    return sorted(stale)


def uninstall(*, dry_run: bool = False) -> list[Step]:
    """Remove every system change this app made. Leaves the user's profiles alone.

    This is the command someone runs when the app is broken, so it is written to
    keep going: a step that fails is reported and the next one still runs.
    """
    steps: list[Step] = []

    if dry_run:
        record = load()
        steps.append(Step("boot job", True, "would remove the boot job if it is installed", False))
        steps.append(Step("kill switch", True,
                          {"present": "would remove the nft table if it is ours",
                           "absent": "no nft table present",
                           "unknown": "would ask nft whether the table is there"}[
                               killswitch.table_state()], False))
        steps.append(Step("DNS", True,
                          "would restore the resolver from its saved state"
                          if resolver.pending() is not None else "nothing to restore", False))
        steps.append(Step("proxy", True,
                          "would put back the saved proxy values"
                          if record.proxy is not None else "no proxy change recorded", False))
        steps.append(Step("record", True, f"would delete {record_path()}", False))
        for path in autostart_paths():
            steps.append(Step("autostart", True,
                              f"would remove {path}" if path.exists() else f"{path} is not there", False))
        for path in stale_session_directories():
            steps.append(Step("session directory", True, f"would remove {path}", False))
        return steps

    steps.extend(remove_boot())
    steps.extend(recover())

    for path in autostart_paths():
        if path.exists():
            try:
                path.unlink()
                steps.append(Step("autostart", True, f"removed {path}", True))
            except OSError as exc:
                steps.append(Step("autostart", False, f"cannot remove {path}: {exc}"))

    for path in stale_session_directories():
        try:
            shutil.rmtree(path, ignore_errors=True)
            steps.append(Step("session directory", True, f"removed {path}", True))
        except OSError as exc:
            steps.append(Step("session directory", False, f"cannot remove {path}: {exc}"))

    # The marker is in /run, which belongs to root. Not being allowed to remove it
    # is not a reason to stop with a traceback after everything else ran.
    #
    # It is also the only thing that tells an unprivileged --recover that a table
    # may still be there, so it goes only once the table is confirmed gone. A root
    # uninstall that deleted it while the kill-switch step had failed left a
    # machine blocked with nothing left to identify what was blocking it.
    if has_root():
        state = killswitch.table_state()
        if state != "absent":
            steps.append(Step("kill-switch marker", False, (
                f"kept {killswitch.MARKER_PATH}: the kill-switch table is {state}, "
                "so the marker is the only thing that still identifies it")))
        else:
            try:
                killswitch.MARKER_PATH.unlink(missing_ok=True)
            except OSError as exc:
                steps.append(Step("kill-switch marker", False, f"cannot remove {killswitch.MARKER_PATH}: {exc}"))

    # The record is the only thing that remembers the proxy values. Deleting it
    # while a restore failed would lose them for good, so it only goes when
    # everything that depends on it succeeded.
    remaining = load()
    blocked = [step.name for step in steps if not step.ok]
    if remaining.proxy is None and not blocked:
        forget()
        steps.append(Step("record", True, f"deleted {record_path()}", True))
    else:
        steps.append(Step("record", False, (
            f"kept {record_path()}: "
            + ("the proxy values could not be put back" if remaining.proxy is not None
               else "these steps did not finish: " + ", ".join(blocked)))))
    return steps


# -- plumbing -----------------------------------------------------------------


def _run(args: list[str]) -> tuple[bool, str]:
    import subprocess

    from tunnelconnect import winproc

    try:
        result = winproc.run(args, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"{args[0]}: {exc}"
    if result.returncode != 0:
        return False, (result.stderr or result.stdout or "").strip() or f"{args[0]} exited {result.returncode}"
    return True, (result.stdout or "").strip()
