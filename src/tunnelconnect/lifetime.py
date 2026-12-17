"""Keeping a privileged process from outliving the app that started it.

A tunnel client that dies while the tunnel is up can leave the machine without a
network, because none of what it installed lives in its own process:

* the kill switch is an nftables table in the kernel,
* the resolver points at servers that only answered through the tunnel,
* the TUN device still holds the default route.

So every way the process can die has to be covered, and there are three:

* **A signal that can be caught** (Ctrl+C, SIGTERM from a service manager,
  SIGHUP when the terminal closes). :func:`install_stop_handlers` sets an event
  and the helper's main loop tears down in the order it always uses.
* **The window going away without saying so** (killed, crashed, its terminal
  closed with the helper in another session). :class:`ParentWatchdog` watches
  the pid it was started with and notices.
* **This process being killed outright** (SIGKILL, the OOM killer, a process
  group kill). :class:`Janitor` is a second, forked process that holds one end
  of a pipe; it does the teardown when the pipe closes without a clean goodbye.
  It is forked into its own session, so the same group kill that took the helper
  cannot take it too.

Two smaller things belong to the same problem: ``PR_SET_PDEATHSIG`` ties this
process to its direct parent (which covers a helper run by hand under sudo),
and the pid's *start time* is recorded alongside it, so a recycled pid cannot
keep a helper alive.

Nothing here needs privileges of its own: the janitor is forked from the helper
and so already runs with the helper's rights.
"""

from __future__ import annotations

import ctypes
import os
import signal
import sys
import threading
from pathlib import Path
from typing import Callable

_PR_SET_PDEATHSIG = 1
_POLL_SECONDS = 0.25

#: Signals that mean "whoever is running this wants it to stop", by name.
#:
#: Names, not numbers, because not every interpreter has every one of them:
#: Windows has no SIGHUP and POSIX has no SIGBREAK, and reading a missing name
#: with a ``getattr(..., None)`` default puts a None where a signal number has to
#: be. That exact mistake crashed the Windows build at launch, before the first
#: window existed.
QUIT_SIGNALS: tuple[str, ...] = ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK", "SIGQUIT")
_STILL_ACTIVE = 259
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_SYNCHRONIZE = 0x00100000


# -- parent death ------------------------------------------------------------


def set_parent_death_signal(signum: int = signal.SIGTERM) -> bool:
    """Ask the kernel to signal this process when its parent dies.

    Linux only, and only useful when the parent is the thing that can disappear
    (a helper started straight from a shell or under sudo). Under pkexec the
    parent is pkexec, which lives exactly as long as this process, so the
    watchdog is what covers the window going away.

    Returns whether the signal was armed. A False is not fatal: the watchdog and
    the janitor do not depend on it.
    """
    if not sys.platform.startswith("linux"):
        return False
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        if libc.prctl(_PR_SET_PDEATHSIG, int(signum), 0, 0, 0) != 0:
            return False
    except (OSError, AttributeError):  # pragma: no cover - no libc to talk to
        return False
    # A parent that died between fork and prctl has already missed the signal;
    # the caller sees that as ppid 1 and stops on its own.
    return True


# -- is the process we were started for still there? -------------------------


def process_start_token(pid: int) -> tuple[int, int] | None:
    """A pid plus the moment it started, or None when that pid is not running.

    The start time is what makes the identity stable: a pid on its own is
    recycled, and a watchdog that only compared pids could sit watching an
    unrelated process for hours.
    """
    if pid <= 0:
        return None
    if sys.platform == "win32":  # pragma: no cover - needs Windows
        if not _windows_alive(pid):
            return None
        return (pid, 0)
    state = _proc_stat(pid)
    if state is not None:
        return (pid, state[1])
    # No /proc: fall back to "the pid exists", which is all this can know.
    return (pid, 0) if _posix_alive(pid) else None


def token_alive(token: tuple[int, int]) -> bool:
    """Whether the process behind a token is still running.

    A zombie counts as gone: the process has exited, and only its parent's
    ``wait`` is outstanding.
    """
    pid, started = token
    if sys.platform == "win32":  # pragma: no cover - needs Windows
        return _windows_alive(pid)
    state = _proc_stat(pid)
    if state is not None:
        state_letter, start_time = state
        if state_letter in ("Z", "X", "x"):
            return False
        return started == 0 or start_time == started
    return _posix_alive(pid)


def _proc_stat(pid: int) -> tuple[str, int] | None:
    """``(state, starttime)`` from /proc, or None when /proc cannot answer."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    # The command name is in parentheses and may contain spaces or brackets, so
    # every field is counted from the last ')' instead of from the front.
    close = raw.rfind(")")
    if close < 0:
        return None
    fields = raw[close + 1 :].split()
    if len(fields) < 20:
        return None
    try:
        return fields[0], int(fields[19])
    except ValueError:  # pragma: no cover - malformed /proc entry
        return None


def _posix_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # alive, just not ours
    except OSError:  # pragma: no cover - anything else means "cannot say"
        return False
    return True


def _windows_alive(pid: int) -> bool:  # pragma: no cover - needs Windows
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION | _SYNCHRONIZE, False, pid)
        if not handle:
            return False
        try:
            # A held handle keeps the pid from being recycled, and a wait that
            # returns immediately means the process has exited.
            if kernel32.WaitForSingleObject(handle, 0) == 0:
                return False
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == _STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    except Exception:  # noqa: BLE001 - a probe that cannot answer is not a death
        return True


# -- signals ----------------------------------------------------------------


def available_signals(names: tuple[str, ...] = QUIT_SIGNALS) -> tuple[int, ...]:
    """The signals this interpreter actually has, in the order given.

    Everything is looked up by name and kept only when it resolves to a real
    signal number, so a caller can never end up handing ``None`` to
    :func:`signal.signal`. Windows and POSIX differ in both directions: no
    SIGHUP and no SIGQUIT on Windows, no SIGBREAK anywhere else.
    """
    found: list[int] = []
    for name in names:
        value = getattr(signal, name, None)
        if isinstance(value, int) and value not in found:
            found.append(value)
    return tuple(found)


def install_handlers(
    handler: Callable[[str], None],
    names: tuple[str, ...] = QUIT_SIGNALS,
) -> list[tuple[int, object]]:
    """Install ``handler(signal name)`` for every signal this platform has.

    Returns what was replaced, so a caller can put it back. A signal the
    interpreter will not let us catch (not the main thread, an uncatchable
    number, a name the platform does not have) is skipped instead of raising:
    the handler is a safety net, not a precondition for the app starting.
    """
    previous: list[tuple[int, object]] = []
    for name in names:
        signum = getattr(signal, name, None)
        if not isinstance(signum, int):
            continue

        def one(_signum, _frame, _name: str = name) -> None:
            handler(_name)

        try:
            previous.append((signum, signal.signal(signum, one)))
        except (ValueError, OSError, TypeError, RuntimeError):
            # ValueError: not the main thread. OSError: not catchable here.
            # TypeError/RuntimeError: a platform that refuses this number; the
            # old code let that escape and killed the app before its window.
            continue
    return previous


def install_stop_handlers(
    stop: threading.Event,
    *,
    on_signal: Callable[[str], None] | None = None,
    names: tuple[str, ...] = QUIT_SIGNALS,
) -> list[tuple[int, object]]:
    """Turn the catchable signals into "stop", and hand back what was replaced.

    The handler only sets the event. The teardown runs on the main thread, in
    the order the helper already uses, so a signal that arrives in the middle of
    a step cannot tear anything down underneath it.
    """

    def handler(name: str) -> None:
        if on_signal is not None:
            on_signal(name)
        stop.set()

    return install_handlers(handler, names)


def restore_handlers(previous: list[tuple[int, object]]) -> None:
    """Put back whatever the signal handlers replaced (used by the tests)."""
    for signum, handler in previous:
        try:
            signal.signal(signum, handler)  # type: ignore[arg-type]
        except (ValueError, OSError, TypeError):  # pragma: no cover - best effort
            continue


# -- the parent watchdog -----------------------------------------------------


class ParentWatchdog:
    """Notice that the process we were started for is gone.

    Runs in its own thread and only reports: the teardown still happens on the
    main thread. Polling is cheap (one read of /proc) and the interval is short
    enough that the machine is back within a second of the window disappearing.
    """

    def __init__(
        self,
        token: tuple[int, int],
        on_gone: Callable[[tuple[int, int]], None],
        log: Callable[[str], None] | None = None,
        *,
        interval: float = _POLL_SECONDS,
    ) -> None:
        self.token = token
        self._on_gone = on_gone
        self._log = log or (lambda _message: None)
        self._interval = interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True, name="tunnelconnect-parent-watch")

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive() and self._thread is not threading.current_thread():
            self._thread.join(timeout=1.0)

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            if token_alive(self.token):
                continue
            if self._stop.is_set():
                return
            self._log(f"the process this helper was started for (pid {self.token[0]}) is gone")
            try:
                self._on_gone(self.token)
            except Exception as exc:  # noqa: BLE001 - a callback must not kill the thread
                self._log(f"parent watchdog: {exc}")
            return


# -- the janitor -------------------------------------------------------------


class Janitor:
    """A forked process whose only job is to clean up after a hard kill.

    The parent keeps the write end of a pipe; the janitor blocks on the read end.
    A clean exit writes ``ok`` first, so an empty read means the process died
    without tearing down, and that is when the janitor runs the cleanup.

    It is forked before any thread is started (``fork`` in a threaded process
    only gives the child the calling thread), and it puts itself in its own
    session so a signal aimed at the helper's process group cannot take both.
    """

    def __init__(
        self,
        cleanup: Callable[[], object],
        log: Callable[[str], None] | None = None,
    ) -> None:
        self._cleanup = cleanup
        self._log = log or (lambda _message: None)
        self._pid: int | None = None
        self._write_fd: int | None = None

    @property
    def pid(self) -> int | None:
        return self._pid

    def start(self) -> bool:
        """Fork the janitor. False when this platform has no ``fork``."""
        if os.name != "posix":
            return False
        try:
            read_fd, write_fd = os.pipe()
        except OSError as exc:  # pragma: no cover - out of descriptors
            self._log(f"no janitor: could not make a pipe ({exc})")
            return False
        try:
            pid = os.fork()
        except OSError as exc:
            os.close(read_fd)
            os.close(write_fd)
            self._log(f"no janitor: could not fork ({exc})")
            return False

        if pid == 0:  # pragma: no cover - this is the forked side
            self._serve_in_child(read_fd, write_fd)
            os._exit(0)

        os.close(read_fd)
        self._pid = pid
        self._write_fd = write_fd
        return True

    def _serve_in_child(self, read_fd: int, write_fd: int) -> None:  # pragma: no cover - forked side
        try:
            os.close(write_fd)
            try:
                os.setsid()
            except OSError:
                pass
            for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"):
                signum = getattr(signal, name, None)
                if signum is not None:
                    try:
                        signal.signal(signum, signal.SIG_IGN)
                    except (ValueError, OSError):
                        pass
            goodbye = b""
            while True:
                chunk = os.read(read_fd, 1)
                if not chunk:
                    break
                goodbye += chunk
            if goodbye.startswith(b"ok"):
                return
            self._log("the helper died without tearing down; the janitor is cleaning up")
            self._cleanup()
        except BaseException as exc:  # noqa: BLE001 - nothing may escape a forked child
            try:
                self._log(f"janitor: {exc}")
            except Exception:  # noqa: BLE001
                pass
        finally:
            try:
                os.close(read_fd)
            except OSError:
                pass

    def abandon(self) -> None:
        """Close the pipe without a goodbye, so the janitor does the cleanup.

        Used when the helper reached its exit but the teardown did not finish:
        the honest thing is to let the janitor try the stateless version rather
        than tell it everything is fine.
        """
        if self._write_fd is None:
            return
        try:
            os.close(self._write_fd)
        except OSError:  # pragma: no cover
            pass
        self._write_fd = None

    def finish(self) -> None:
        """Say goodbye, so a clean shutdown does not trigger the cleanup."""
        if self._write_fd is None:
            return
        try:
            os.write(self._write_fd, b"ok")
        except OSError:  # pragma: no cover - the janitor is already gone
            pass
        try:
            os.close(self._write_fd)
        except OSError:  # pragma: no cover
            pass
        self._write_fd = None
