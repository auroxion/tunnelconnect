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

#: The Linux unit that runs at boot, and the Windows task that runs at logon.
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


def recover(*, boot: bool = False, dry_run: bool = False, system: bool = True) -> list[Step]:
    """Put the machine back the way this app found it. Safe to run any time.

    Every step is idempotent and none of them needs the tunnel to exist, which is
    what makes it usable from a boot job, from the app's own start and by hand.
    ``system=False`` skips the two steps that need root - the kill-switch table
    and the resolver - because the unprivileged side cannot do them and the
    elevated helper already does.
    """
    steps: list[Step] = []
    record = load()

    if not system:
        steps.append(Step("kill switch", True, "left to the elevated helper", False))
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


def exec_command() -> list[str]:
    """How to run this app again, from a boot job.

    An AppImage is its own stable path, so that is what the unit names. A frozen
    build runs its own executable, and a source checkout runs the module.
    """
    appimage = os.environ.get("APPIMAGE")
    if appimage and Path(appimage).exists():
        return [appimage]
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, "-m", "tunnelconnect.qt"]


def linux_unit_text() -> str:
    """The unit that undoes a tunnel left behind, before anything needs the network.

    Ordered before ``network-pre.target`` for the same reason Mullvad does it:
    the window between the network coming up and the app starting is exactly the
    window in which a leftover DNS setting does its damage.
    """
    command = " ".join(exec_command() + ["--recover", "--boot"])
    return (
        "[Unit]\n"
        "Description=TunnelConnect: undo a tunnel left behind by a crash or a power cut\n"
        "Documentation=https://github.com/auroxion/tunnelconnect\n"
        "DefaultDependencies=no\n"
        "After=local-fs.target\n"
        "Before=network-pre.target shutdown.target\n"
        "Wants=network-pre.target\n"
        "Conflicts=shutdown.target\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={command}\n"
        "TimeoutStartSec=60\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def install_boot() -> list[Step]:
    """Install the boot job, so a machine that never runs the app still recovers."""
    steps: list[Step] = []
    if os.name == "nt":
        if shutil.which("schtasks") is None:
            return [Step("boot job", False, "schtasks not found")]
        command = " ".join(exec_command() + ["--recover"])
        ok, message = _run([
            "schtasks", "/Create", "/F", "/SC", "ONLOGON", "/TN", WINDOWS_TASK, "/TR", command,
        ])
        steps.append(Step("boot job", ok, message or f"scheduled task {WINDOWS_TASK}", ok))
        if ok:
            record = load()
            record.boot = {"kind": "schtasks", "name": WINDOWS_TASK}
            save(record)
        return steps

    if os.geteuid() != 0:
        return [Step("boot job", False,
                     "installing the boot job needs root: run it with sudo, or run "
                     "'tunnelconnect --recover' yourself after a crash")]
    unit = LINUX_UNIT_DIR / LINUX_UNIT
    try:
        unit.write_text(linux_unit_text(), encoding="utf-8")
    except OSError as exc:
        return [Step("boot job", False, f"cannot write {unit}: {exc}")]
    steps.append(Step("boot job", True, f"wrote {unit}", True))
    for args in (["systemctl", "daemon-reload"], ["systemctl", "enable", LINUX_UNIT]):
        ok, message = _run(args)
        steps.append(Step(args[1] if len(args) > 1 else args[0], ok, message, ok))
    record = load()
    record.boot = {"kind": "systemd", "unit": LINUX_UNIT}
    save(record)
    return steps


def remove_boot() -> list[Step]:
    """Remove the boot job, wherever it was installed."""
    steps: list[Step] = []
    record = load()
    if os.name == "nt":
        if record.boot.get("kind") == "schtasks" or shutil.which("schtasks"):
            ok, message = _run(["schtasks", "/Delete", "/F", "/TN", WINDOWS_TASK])
            steps.append(Step("boot job", ok, message or f"deleted {WINDOWS_TASK}", ok))
    else:
        unit = LINUX_UNIT_DIR / LINUX_UNIT
        if unit.exists():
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
    """Session directories from runs that never cleaned up after themselves."""
    if os.name == "nt":
        base = Path(os.environ.get("PROGRAMDATA") or r"C:\ProgramData") / "TunnelConnect"
    else:
        import tempfile

        base = Path(tempfile.gettempdir())
    if not base.is_dir():
        return []
    if os.name == "nt":
        return sorted(path for path in base.glob("*/*") if path.is_dir())
    return sorted(path for path in base.glob("tunnelconnect-session-*") if path.is_dir())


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
                          "would remove the nft table if it is ours" if killswitch.table_exists()
                          else "no nft table present", False))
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

    killswitch.MARKER_PATH.unlink(missing_ok=True)
    forget()
    steps.append(Step("record", True, f"deleted {record_path()}", True))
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
