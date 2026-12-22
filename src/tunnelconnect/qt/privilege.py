"""Asking for permission once, and talking to the elevated helper.

The window is never privileged. The privileged work lives in
``tunnelconnect.privileged``, a separate process the window starts through the
platform's own elevation prompt and keeps for the whole session, so permission
is asked once and never again while the app is open.

When it is asked differs by platform, and the reason is drag and drop:

* Windows asks at application start. An elevated window cannot receive a drag
  from Explorer (UIPI blocks a lower-integrity source into a higher-integrity
  window), and dropping a config on the window is one of the acceptance steps.
  So the window stays unelevated and only the helper is elevated.
* Linux asks at the first connect, through ``pkexec``. The window stays
  unprivileged there too, for the same reason.

Either way the protocol is the same: files in a session directory. The window
writes a job, the helper appends status. No elevated process parses a socket.

The helper is started by absolute path rather than with ``-m``, because both
elevation routes hand the child a fresh environment: ``pkexec`` clears the
environment and Windows builds one from the consent process, so a PYTHONPATH
that works in the parent proves nothing about the child. The module puts its own
package root on ``sys.path`` when it is run as a file.

On Linux when packaged as an AppImage, ``sys.executable`` lives inside the
FUSE mount, which pkexec cannot access. In that case pkexec is run on the
``.AppImage`` file itself (which is on disk and accessible) with a
``--privileged-helper`` flag that tells the frozen binary to run the helper
loop instead of the GUI.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import stat
import secrets
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from tunnelconnect import winproc

_JOB = "job.json"
_STATUS = "status.jsonl"
_PID = "helper.pid"
_START_TIMEOUT = 60.0
_STOP_TIMEOUT = 45.0


class PrivilegeError(RuntimeError):
    """Elevation could not be arranged, or the helper refused the job."""

    def __init__(self, short: str, reason: str) -> None:
        super().__init__(reason)
        self.short = short
        self.reason = reason


@dataclass(frozen=True)
class Elevation:
    """Whether this machine can raise privileges at all, and how."""

    available: bool
    detail: str
    command: tuple[str, ...] = ()


@dataclass(frozen=True)
class StartupPrivileges:
    """What launch-time privilege handling produced."""

    blocked_reason: str = ""
    detail: str = ""


# -- where the helper lives, and where the two of them meet --------------------


def _appimage_path() -> str | None:
    """The path to the .AppImage file if running from one, else None.

    The AppImage runtime sets ``APPIMAGE`` to the on-disk path of the bundle,
    which pkexec can access. ``sys.executable`` inside an AppImage points at the
    bootloader inside the FUSE mount, which pkexec cannot read.
    """
    appimage = os.environ.get("APPIMAGE")
    if appimage:
        return appimage
    try:
        exe = Path(sys.executable).resolve()
        if exe.suffix == ".AppImage":
            return str(exe)
    except OSError:  # pragma: no cover - a deleted interpreter
        pass
    return None


def helper_path() -> Path:
    """The helper's own file, so it can be started by path and not by module name."""
    return Path(__file__).resolve().parents[1] / "privileged.py"


def session_directory() -> Path:
    """A fresh directory both the unprivileged window and the elevated helper can write.

    Windows: directly under ProgramData, because an elevated helper may run as a
    different administrator account that cannot write the user's %TEMP%, and
    because ProgramData gives the creator full control of what it creates there
    while other users cannot delete it.
    Everywhere else: directly in the temp directory, whose sticky bit does the
    same job. Not in a shared subdirectory either way: a subdirectory another
    user could create first is a subdirectory they own.

    The name carries 128 random bits and the directory is created here, never
    adopted. That is what stops another local user from pre-creating it: the
    elevated helper reads the job in this directory, and a directory someone
    else made is a directory someone else can fill.
    """
    if sys.platform == "win32":
        # Not created here: the elevated helper creates it, with a DACL that
        # names only this user, SYSTEM and Administrators. A directory this side
        # made would inherit whatever the parent allows, which is the hole the
        # audit found. Per-user parent, so two users on one machine never fight
        # over the same ACL.
        from tunnelconnect import winsession  # noqa: PLC0415

        base = winsession.app_directory() / _windows_user_key()
        return base / f"TunnelConnect-session-{os.getpid()}-{secrets.token_hex(16)}"
    else:
        base = Path(tempfile.gettempdir())
        prefix = "tunnelconnect-session-"
    for _attempt in range(8):
        candidate = base / f"{prefix}{os.getpid()}-{secrets.token_hex(16)}"
        try:
            candidate.mkdir(mode=0o700)
        except FileExistsError:
            # Taken, by a coincidence or by someone. Never use what is there.
            continue
        except OSError as exc:
            raise PrivilegeError(
                "session directory unavailable", f"cannot create a session directory in {base}: {exc}"
            ) from exc
        return _private_directory(candidate)
    raise PrivilegeError(
        "session directory unavailable",
        f"could not create a private session directory in {base} after several attempts",
    )


def _windows_user_key() -> str:
    """A per-user name for the session parent: the account's SID, or its name."""
    from tunnelconnect import winsession

    try:
        return winsession.current_user_sid()
    except Exception:  # noqa: BLE001 - a name is enough to keep users apart
        return os.environ.get("USERNAME") or "user"


def _private_directory(path: Path) -> Path:
    """Check that ``path`` is a plain directory only this user can write.

    The elevated helper reads the files in here as root, so a link, a junction
    or a directory owned by someone else is not used. This is the second look:
    the directory was created a moment ago, and this is what proves it is the
    one that was created.
    """
    try:
        info = path.lstat()
    except OSError as exc:
        raise PrivilegeError("session directory unavailable", f"cannot read {path}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0):
        raise PrivilegeError(
            "session directory refused", f"{path} is a link or a junction, not a directory"
        )
    if not stat.S_ISDIR(info.st_mode):
        raise PrivilegeError("session directory refused", f"{path} is not a directory")
    if hasattr(os, "getuid"):
        if info.st_uid != os.getuid():
            raise PrivilegeError(
                "session directory refused",
                f"{path} belongs to another user; remove it and try again",
            )
        if info.st_mode & 0o077:
            os.chmod(path, 0o700)
    return path


def _helper_arguments(session_dir: Path) -> tuple[str, ...]:
    """What the helper needs to know to outlive nothing.

    ``--parent-pid`` is this window. The helper watches it and tears the tunnel
    down when it goes, which is what stops a Ctrl+C in a terminal from leaving
    the kill switch in place with the machine offline.
    """
    arguments = ["--session-dir", str(session_dir), "--parent-pid", str(os.getpid()),
                 "--owner-uid", str(os.getuid() if hasattr(os, "getuid") else 0)]
    if sys.platform == "win32":
        # The SID the helper must make the directory private to: the window's own
        # token, never one read back from the filesystem.
        from tunnelconnect import winsession

        arguments += ["--owner-sid", winsession.current_user_sid()]
    return tuple(arguments)


def _checked_artefact(path: str) -> str:
    """The file pkexec will run, or a refusal.

    Whatever is named here is executed as root, so it has to be a plain file
    that only this user can write. A link is refused because pkexec would run
    whatever it points at, and a file another user can write is refused because
    then that user chooses what root runs.

    This does not close the window between this check and pkexec's exec: the
    file still lives somewhere the user can rewrite, and replacing it while the
    password prompt is open beats any check made here. Closing that needs the
    artefact to be verifiable (a signature, or a hash the app can compare
    against something the attacker cannot forge) or the helper to be installed
    root-owned once. Until then this is the cheap half.
    """
    candidate = Path(path)
    try:
        info = candidate.lstat()
    except OSError as exc:
        raise PrivilegeError("elevation failed", f"the file to elevate is not there: {exc}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise PrivilegeError(
            "elevation refused", f"{candidate} is a link, and a link is not handed to root"
        )
    if not stat.S_ISREG(info.st_mode):
        raise PrivilegeError("elevation refused", f"{candidate} is not a regular file")
    if info.st_mode & 0o022:
        raise PrivilegeError(
            "elevation refused",
            f"{candidate} is writable by other users, so it is not safe to run as root",
        )
    return str(candidate.resolve())


#: Set to "1" by a developer to elevate a working tree anyway. Off by default,
#: because the whole point of the refusal below is that a tree the user can
#: rewrite is a tree whose contents root would run on that user's approval.
_SOURCE_ELEVATION_ENV = "TUNNELCONNECT_SOURCE_ELEVATION"


def _writable_by_me(path: Path) -> bool:
    """Whether this user could change that file, directly or by replacing it.

    Both the file and the directory holding it: a file root owns, sitting in a
    directory the user can write, is a file the user can swap. A virtualenv's
    ``bin/python`` is a link in a directory the user made, so it counts as
    theirs even when it points at a system interpreter.
    """
    if not hasattr(os, "getuid"):
        return False
    for candidate in {path, path.resolve()}:
        for item in (candidate, candidate.parent):
            try:
                info = item.lstat()
            except OSError:
                # Cannot tell, so it is not trusted: the answer decides whether
                # root runs it.
                return True
            if info.st_mode & 0o022:
                return True
            if info.st_uid == os.getuid():
                return True
    return False


def _source_elevation_refusal(interpreter: Path, script: Path) -> str:
    """Why a source tree must not be handed to root, or "" when it may be.

    A frozen build is one file that can at least be checked as a whole. A source
    install is two - an interpreter and a script - and each is only as
    trustworthy as the directory it sits in. When either is writable by the user
    who is being asked for a password, that user's own processes choose what
    root runs: a checkout just unpacked, a build step's virtualenv, a tarball
    from a chat. The prompt they approve says only that TunnelConnect wants to
    configure the network, so the approval is given for one thing and used for
    another.

    No check made here closes that. The file can be replaced while the prompt is
    open, and a check written inside the file is written by whoever replaced it.
    What closes it is the payload not being writable by the person approving it:
    the distro package, an install into a system prefix, the AppImage the
    packaging produces. Those pass this check. A working tree does not, and is
    refused with the command to run by hand instead.
    """
    if os.environ.get(_SOURCE_ELEVATION_ENV) == "1":
        return ""
    writable = [str(item) for item in (interpreter, script) if _writable_by_me(item)]
    if not writable:
        return ""
    return (
        "this copy runs from source, so the helper would run as root from files you can rewrite ("
        + ", ".join(writable)
        + "). Install TunnelConnect as a package, or run the helper yourself: "
        + f"sudo {interpreter} {script} --session-dir <the session directory> "
        + f"(a developer who trusts this machine sets {_SOURCE_ELEVATION_ENV}=1)"
    )


def elevation_command(session_dir: Path) -> Elevation:
    """How to start the helper elevated on this platform."""
    if sys.platform.startswith("linux"):
        pkexec = shutil.which("pkexec")
        if pkexec is None:
            return Elevation(
                False,
                "pkexec is missing; install polkit (package 'polkit' or 'policykit-1') so TunnelConnect "
                "can ask for permission once",
            )
        appimage = _appimage_path()
        if appimage:
            # pkexec runs on the .AppImage file itself (on disk, accessible) rather
            # than sys.executable (inside the FUSE mount, which pkexec cannot read).
            # The frozen binary detects --privileged-helper and runs the helper
            # loop instead of the GUI. The path comes from the environment, so it
            # is checked before it is handed to root.
            try:
                checked = _checked_artefact(appimage)
            except PrivilegeError as exc:
                return Elevation(False, exc.reason)
            return Elevation(
                True,
                f"elevation through {pkexec}",
                (pkexec, checked, "--privileged-helper", *_helper_arguments(session_dir)),
            )
        # Source/dev install: run the helper module directly through Python.
        # Refused when that tree is the user's to rewrite, which a checkout
        # always is; see _source_elevation_refusal for why no check can stand in
        # for that refusal.
        interpreter, script = Path(sys.executable), helper_path()
        refusal = _source_elevation_refusal(interpreter, script)
        if refusal:
            return Elevation(False, refusal)
        return Elevation(
            True,
            f"elevation through {pkexec}",
            (pkexec, str(interpreter), str(script), *_helper_arguments(session_dir)),
        )
    if sys.platform == "win32":
        if getattr(sys, "frozen", False):
            # A packaged build ships the helper as its own executable, which is the
            # one that carries the requireAdministrator manifest.
            exe = Path(sys.executable).with_name("TunnelConnectHelper.exe")
            return Elevation(True, "elevation through the Windows UAC prompt",
                             (str(exe), *_helper_arguments(session_dir)))
        return Elevation(True, "elevation through the Windows UAC prompt",
                         (sys.executable, str(helper_path()), *_helper_arguments(session_dir)))
    return Elevation(
        False,
        f"{sys.platform}: full-device routing is implemented for Linux and Windows only",
    )

class PrivilegedSession:
    """Owns the helper process and the session directory it works in."""

    def __init__(self, log: Callable[[str], None], directory: Path | None = None) -> None:
        self._log = log
        self._directory = directory
        self._process: subprocess.Popen[str] | None = None
        self._offset = 0
        self._ever_started = False
        self._last_event: dict = {}

    # -- lifecycle -----------------------------------------------------------

    @property
    def directory(self) -> Path:
        if self._directory is None:
            self._directory = session_directory()
        return self._directory

    def running(self) -> bool:
        """Whether the helper is alive right now, not merely recorded."""
        pid_file = self.directory / _PID
        try:
            pid = int(pid_file.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return False
        if self._process is not None and self._process.poll() is not None:
            return False
        return _process_alive(pid)

    def ensure_started(self, *, at_launch: bool = False) -> None:
        """Start the helper if it is not already up. Raises on refusal.

        ``at_launch`` is what Windows does: the prompt appears when the app opens.
        A later connect never prompts there, so if the helper is gone by then the
        connect is refused and the app has to be restarted. Linux starts it here,
        at connect, on first use.
        """
        if self.running():
            self._log("privileged helper is already running; not asking again")
            return
        elevation = elevation_command(self.directory)
        if not elevation.available:
            raise PrivilegeError("elevation unavailable", elevation.detail)
        if sys.platform == "win32" and not at_launch:
            raise PrivilegeError(
                "needs elevation",
                "the privileged helper is not running; restart TunnelConnect so Windows can start it "
                "again (permission is asked at start, not at connect)",
            )

        if sys.platform != "win32":
            # On Windows the helper creates this directory itself, with its own
            # DACL; creating it here would leave the permissions to inheritance.
            self.directory.mkdir(parents=True, exist_ok=True)
        self._log(f"starting the privileged helper: {elevation.detail}")
        self._offset = 0
        if sys.platform == "win32":
            self._start_windows(elevation)
        else:
            self._start_pkexec(elevation)

        deadline = time.monotonic() + _START_TIMEOUT
        while time.monotonic() < deadline:
            if self.running():
                self._ever_started = True
                self._log("privileged helper is up")
                return
            if self._process is not None and self._process.poll() is not None:
                raise PrivilegeError(*_elevation_failure(self._process.returncode, self._process))
            time.sleep(0.05)
        raise PrivilegeError("elevation timed out",
                             "the permission prompt was not answered in time; connect again to retry")

    def _start_pkexec(self, elevation: Elevation) -> None:
        try:
            self._process = winproc.popen(
                list(elevation.command),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                cwd=str(self.directory),
            )
        except OSError as exc:
            raise PrivilegeError("elevation failed", f"could not run elevation command: {exc}") from exc

    def _start_windows(self, elevation: Elevation) -> None:  # pragma: no cover - needs Windows
        """UAC through ShellExecuteW. The helper gets its own cwd and arguments.

        ``runas`` gives the child the environment of the consent process, so the
        helper is started by absolute path and told its session directory on the
        command line; nothing else is assumed to survive.
        """
        import ctypes

        program, *arguments = elevation.command
        params = subprocess.list2cmdline(list(arguments))
        # The working directory is the helper's own install directory, never the
        # session directory: on Windows the current directory is searched first
        # for a program, and this one is writable by the unprivileged user.
        working_directory = str(Path(program).resolve().parent)
        result = int(ctypes.windll.shell32.ShellExecuteW(
            None, "runas", program, params, working_directory, 0,  # SW_HIDE
        ))
        if result <= 32:
            raise PrivilegeError(*_windows_refusal(result))

    # -- jobs ----------------------------------------------------------------

    def send(self, job: dict, *, expect: str = "ready", timeout: float = _START_TIMEOUT) -> str:
        """Write one job and wait for the helper's terminal event for it."""
        self._write_job(job)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for event in self._read_status():
                if event.get("event") == "error":
                    raise PrivilegeError("privileged step failed", str(event.get("reason", "")))
                if event.get("event") == expect:
                    self._last_event = dict(event)
                    return str(event.get("detail", ""))
            if not self.running():
                raise PrivilegeError(
                    "helper exited",
                    "the privileged helper stopped before finishing; the tunnel is down",
                )
            time.sleep(0.05)
        raise PrivilegeError("privileged step timed out",
                             f"the helper did not report '{expect}' within {timeout:.0f}s")

    def start_tunnel(self, *, interface: str, upstream_host: str, upstream_port: int,
                     upstream_supports_udp: bool, endpoints: list[tuple[str, int]],
                     generation: int | None = None, dns_server: str = "",
                     bootstrap: dict[str, str] | None = None,
                     resolvers: tuple[str, ...] = (),
                     routing_rules: list[dict[str, object]] | None = None,
                     tunnel_tag: str = "proxy-out",
                     blackhole_tags: list[str] | None = None,
                     known_tags: list[str] | None = None) -> str:
        job: dict[str, object] = {
            "action": "start",
            "interface": interface,
            "session_dir": str(self.directory),
            "upstream_host": upstream_host,
            "upstream_port": upstream_port,
            "upstream_supports_udp": upstream_supports_udp,
            "endpoints": [[ip, port] for ip, port in endpoints],
            "dns_server": dns_server,
            "bootstrap": dict(bootstrap or {}),
            "resolvers": list(resolvers),
            # The profile's own routing rules, so full-device mode splits the
            # device the way the config says instead of the way we would have.
            "routing_rules": list(routing_rules or []),
            "tunnel_tag": tunnel_tag,
            "blackhole_tags": list(blackhole_tags or []),
            "known_tags": list(known_tags or []),
        }
        if generation is not None:
            # The helper remembers this number, and refuses a stop that names an
            # older one: a connect attempt that was already superseded must not
            # take down the tunnel its successor is running.
            job["generation"] = generation
        return self.send(job, expect="ready")

    @property
    def tunnel_interface(self) -> str:
        """The interface the helper reported for the tunnel it just brought up.

        Empty when the helper did not name one, which is every platform whose
        tunnel keeps the name it was asked for.
        """
        return str(self._last_event.get("interface", "") or "")

    def stop_tunnel(self, timeout: float = _STOP_TIMEOUT, *, generation: int | None = None) -> str:
        if not self.running():
            if self._ever_started:
                return "the privileged helper is no longer running, so there is no tunnel to stop"
            return ("no privileged helper to stop: it had not been started yet, because the connector "
                    "failed before the permission step")
        job: dict[str, object] = {"action": "stop"}
        if generation is not None:
            job["generation"] = generation
        try:
            return self.send(job, expect="stopped", timeout=timeout)
        except PrivilegeError as exc:
            self._log(f"privileged stop: {exc.reason}")
            return exc.reason

    def quit(self) -> None:
        """Ask the helper to tear down and exit; safe to call at any time."""
        if self.running():
            try:
                self.send({"action": "quit"}, expect="bye", timeout=_STOP_TIMEOUT)
            except PrivilegeError as exc:
                self._log(f"privileged helper: {exc.reason}")
        process, self._process = self._process, None
        if process is not None and process.poll() is None:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.terminate()
        try:
            (self.directory / _PID).unlink(missing_ok=True)
        except OSError:
            pass
        # The session is over. The window owns this directory (it chose the path
        # and, on Windows, the helper made it), and it is the side that knows the
        # helper has finished with it, so it is the side that removes it. Files
        # nobody reads again are how these accumulated in ProgramData.
        self._remove_session_directory()

    def _remove_session_directory(self) -> None:
        """Delete the session directory and everything in it. Never raises."""
        directory = self._directory
        if directory is None:
            return
        if sys.platform == "win32":
            from tunnelconnect import winsession

            winsession.remove_directory(directory)
            return
        try:
            for item in sorted(directory.glob("*"), reverse=True):
                try:
                    item.unlink()
                except OSError:
                    continue
            directory.rmdir()
        except OSError:
            pass

    # -- plumbing ------------------------------------------------------------

    def _write_job(self, job: dict) -> None:
        if sys.platform != "win32":
            # On Windows the helper makes the session directory with its own
            # DACL; making it here would put inherited permissions back on it.
            self.directory.mkdir(parents=True, exist_ok=True)
        target = self.directory / _JOB
        temporary = self.directory / (job.get("action", "job") + ".tmp")
        temporary.write_text(json.dumps(job), encoding="utf-8")
        os.replace(temporary, target)

    def _read_status(self) -> list[dict]:
        path = self.directory / _STATUS
        if not path.exists():
            return []
        events: list[dict] = []
        with path.open("r", encoding="utf-8") as handle:
            handle.seek(self._offset)
            # readline(), not iteration: tell() is refused inside a for loop over
            # a text file, and the offset is how the next poll resumes.
            while True:
                line = handle.readline()
                if not line:
                    break
                self._offset = handle.tell()
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(event, dict):
                    continue
                events.append(event)
                self._report(event)
        return events

    def _report(self, event: dict) -> None:
        kind = event.get("event")
        detail = event.get("detail") or event.get("reason") or ""
        if kind == "helper":
            self._log(f"privileged helper started (pid {event.get('pid')})")
        elif kind in {"killswitch", "tun", "dns", "ready", "stopped", "reclaimed", "bye", "error"} and detail:
            self._log(f"privileged: {kind}: {detail}")


def _process_alive(pid: int) -> bool:
    """Whether a pid is a live process, without needing to have started it."""
    if pid <= 0:
        return False
    if sys.platform == "win32":  # pragma: no cover - needs Windows
        import ctypes

        process_query_limited_information = 0x1000
        handle = ctypes.windll.kernel32.OpenProcess(process_query_limited_information, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if not ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == 259  # STILL_ACTIVE
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # alive, just not ours
    except OSError:
        return False
    return True


def _windows_refusal(code: int) -> tuple[str, str]:
    """ShellExecuteW's error codes, as something a person can act on."""
    if code in (5, 1223):
        return ("elevation refused",
                "The Windows permission prompt was declined, so TunnelConnect cannot route every "
                "application through the tunnel; restart it and accept the prompt to cover every app")
    if code in (2, 3):
        return ("elevation failed", "the privileged helper could not be found next to TunnelConnect")
    return ("elevation failed", f"Windows would not start the privileged helper (error {code})")


def _elevation_failure(code: int | None, process: subprocess.Popen[str] | None) -> tuple[str, str]:
    """Translate pkexec/sudo exit codes into something a person can act on."""
    stderr = ""
    if process is not None and process.stderr is not None:
        try:
            stderr = (process.stderr.read() or "").strip()
        except (OSError, ValueError):
            stderr = ""
    if code == 126:
        return ("elevation refused",
                "the permission prompt was dismissed; TunnelConnect needs administrator rights to route "
                "every application through the tunnel" + (f" ({stderr})" if stderr else ""))
    if code in (127, 1):
        return ("elevation refused",
                "authorisation was not granted; the account needs to be allowed to authenticate "
                "as an administrator" + (f" ({stderr})" if stderr else ""))
    if code == 122:
        return ("elevation failed", "the authorisation request was cancelled" + (f" ({stderr})" if stderr else ""))
    return ("elevation failed",
            f"the elevated helper could not start (exit code {code})" + (f": {stderr}" if stderr else ""))


def start_privileges_at_launch(session: PrivilegedSession, *, platform: str | None = None) -> StartupPrivileges:
    """Ask for privileges at launch, where the platform wants it there.

    Windows only: the helper is elevated now, at application start, so the window
    itself stays unelevated (drag and drop keeps working) and connect never
    prompts. Linux asks at connect instead, so there is nothing to do here.
    """
    current = sys.platform if platform is None else platform
    if not current.startswith("win"):
        return StartupPrivileges(detail="privileges are asked for at connect (pkexec)")
    try:
        session.ensure_started(at_launch=True)
    except PrivilegeError as exc:
        return StartupPrivileges(blocked_reason=exc.reason, detail=exc.reason)
    return StartupPrivileges(detail="the privileged helper is up; connect will not prompt")
