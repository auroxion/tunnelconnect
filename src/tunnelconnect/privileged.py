"""The elevated half of TunnelConnect: kill switch, TUN, and teardown.

The window runs unprivileged. When it connects it starts this module once, under
``pkexec`` on Linux or a UAC elevation on Windows, and from then on the two talk
through a directory of files: the window writes ``job.json``, this process
appends JSON lines to ``status.jsonl``. Nothing else crosses the boundary, which
keeps the protocol identical on both platforms and keeps a root process from
ever parsing a socket.

The helper holds no policy of its own. It does exactly what the core already
does for a privileged caller: deny-by-default rules first, then the interface,
then proof that traffic really goes through it; on the way down, interface first
and rules second. If any step fails it says so and leaves the machine safe.

Everything this process installs lives in the kernel, so it cannot simply be
allowed to outlive the process. Three things make that true, and they are all in
:mod:`tunnelconnect.lifetime`:

* catchable signals set a stop flag and the main loop tears down in order;
* a watchdog notices that the window it was started for is gone;
* a forked janitor tears the machine down if this process is killed outright.

Run by hand for debugging (as root)::

    python -m tunnelconnect.privileged --session-dir /run/tunnelconnect-session

The window starts it by file path instead, because neither pkexec nor UAC
promises the parent's environment reaches the child.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import signal
import socket
import subprocess
import stat
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

# Both elevation routes start this file by absolute path and hand the child a
# fresh environment: pkexec clears the environment, and Windows builds one from
# the consent process. So the package root is put on sys.path here rather than
# relied on from PYTHONPATH, which the parent cannot promise the child.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tunnelconnect import build_info, bundled, killswitch, lifetime, resolver, winproc
from tunnelconnect.tun import (
    TUN_INTERFACE,
    TunBridge,
    TunError,
    check_tun_prerequisites,
    find_tunnel_adapter,
    interface_present,
    remove_stale_interface,
    wait_for_route,
    windows_adapters,
    windows_interface_index,
)

#: A config's routing table is a routing table, not a payload: this is a limit
#: on what a job can make the privileged side parse, well past any real config.
_MAX_ROUTING_RULES = 4000

_POLL_SECONDS = 0.1
_JOB = "job.json"
_JOB_TAKEN = "job.taken"
_STATUS = "status.jsonl"
_PID = "helper.pid"
_LOG = "helper.log"


#: The mode the helper's own files are created with. The directory they live in
#: is 0700 and belongs to the window's user, so 0644 means "the window and root",
#: not "everybody": nobody else can traverse the directory to reach them.
_HELPER_FILE_MODE = 0o644


def _open_owned(
    path: Path, flags: int, *, allowed_uids: tuple[int, ...] = (), create_exclusive: bool = False
) -> int:
    """Open one of the session directory's files without following a planted link.

    The session directory belongs to the unprivileged user, who can replace any
    file in it with a symlink to something root would not otherwise write. A
    link is refused rather than followed, and so is anything that is not a plain
    file with a single link.

    Ownership is checked against the two processes that legitimately put files
    here: this one (root, for the status channel and the pid) and the window
    (``allowed_uids``, for the job it writes). Checking only for this process
    was wrong in the other direction: it refused the window's job file, and the
    files root created were 0600 and unreadable by the window, so a Linux
    full-device connect could never start.
    """
    if create_exclusive:
        # The file is ours to create, so anything already at that name is either
        # a leftover or something planted. It is removed rather than opened, and
        # O_EXCL then refuses whatever appears in the meantime. On Windows, where
        # os.O_NOFOLLOW does not exist and a reparse point would otherwise be
        # followed, this is the check that matters: an exclusive create never
        # opens an existing object, so there is nothing to be redirected to.
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise OSError(f"cannot clear {path} before creating it: {exc}") from exc
        flags |= os.O_CREAT | os.O_EXCL
    fd = os.open(
        path,
        flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
        _HELPER_FILE_MODE,
    )
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"{path} is not a regular file")
        if info.st_nlink != 1:
            raise OSError(f"{path} has {info.st_nlink} hard links, so it is not ours alone")
        if hasattr(os, "geteuid"):
            permitted = {os.geteuid(), *allowed_uids}
            if info.st_uid not in permitted:
                raise OSError(
                    f"{path} belongs to uid {info.st_uid}, which is neither this process nor the window"
                )
    except OSError:
        os.close(fd)
        raise
    return fd


def _refuse_link(path: Path) -> None:
    """Refuse a name that is a link, before anything opens it.

    POSIX gets ``O_NOFOLLOW`` in :func:`_open_owned`; Windows has no such flag,
    and an ordinary open follows a file link or a junction, which comes back as
    an ordinary file and passes every check afterwards. The name is therefore
    looked at first. The look and the open are two operations, so this narrows
    the window rather than closing it; every file the helper creates is created
    exclusively, and an exclusive create cannot be redirected at all.
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError:
        raise
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0):
        raise OSError(f"{path} is a link or a junction; refusing to open it")


def _read_owned(path: Path, *, allowed_uids: tuple[int, ...] = ()) -> str:
    """Read one of the session directory's files, refusing a link to somebody else's."""
    _refuse_link(path)
    fd = _open_owned(path, os.O_RDONLY, allowed_uids=allowed_uids)
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        return handle.read()


class _Abandoned(RuntimeError):
    """Startup was told to stop part-way through; the caller tears down."""


class _Status:
    """Append-only status channel back to the window."""

    def __init__(self, directory: Path, allowed_uids: tuple[int, ...] = ()) -> None:
        self.path = directory / _STATUS
        self.log_path = directory / _LOG
        self.allowed_uids = allowed_uids
        #: Created once, exclusively, then appended to. Recreating it on every
        #: event would move the file under the window, which reads it by offset.
        self._created = False
        self._log_created = False

    def emit(self, event: str, **fields: Any) -> None:
        line = json.dumps({"event": event, "ts": time.time(), **fields}, ensure_ascii=False)
        with os.fdopen(
            _open_owned(
                self.path,
                os.O_WRONLY | os.O_APPEND,
                allowed_uids=self.allowed_uids,
                create_exclusive=not self._created,
            ),
            "a",
            encoding="utf-8",
        ) as handle:
            self._created = True
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def log(self, message: str) -> None:
        try:
            with os.fdopen(
                _open_owned(
                    self.log_path,
                    os.O_WRONLY | os.O_APPEND,
                    allowed_uids=self.allowed_uids,
                    create_exclusive=not self._log_created,
                ),
                "a",
                encoding="utf-8",
            ) as handle:
                self._log_created = True
                handle.write(f"{time.strftime('%H:%M:%S')}  {message}\n")
        except OSError:
            pass


# -- Windows: the tunnel core must not outlive this process -------------------

_KILL_ON_JOB_CLOSE = 0x00002000
_JOBOBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001


def _windows_job_structs():  # pragma: no cover - needs Windows
    import ctypes
    import ctypes.wintypes as wintypes

    class _BasicLimit(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IoCounters(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _ExtendedLimit(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimit),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    return ctypes, _ExtendedLimit


def keep_child_with_us(process: subprocess.Popen, log: Callable[[str], None]) -> bool:
    """Windows: kill the child when this process dies, however it dies.

    ``PR_SET_PDEATHSIG`` does not exist here, and a killed helper would otherwise
    leave sing-box holding the Wintun adapter and the default route: every
    application pointed at a tunnel with nothing behind it. A job object with
    KILL_ON_JOB_CLOSE is the Windows equivalent, and the kernel applies it even
    for a process that was killed with no chance to clean up.

    Best effort: a machine that refuses the job object keeps the old behaviour
    (the core dies with the adapter when the helper's teardown runs) and says so
    in the log instead of failing the connect.
    """
    if sys.platform != "win32":  # pragma: no cover - nothing to do elsewhere
        return False
    try:  # pragma: no cover - needs Windows
        ctypes, extended_limit = _windows_job_structs()
        kernel32 = ctypes.windll.kernel32
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            log("windows: could not create a job object; a killed helper would leave the adapter up")
            return False
        information = extended_limit()
        information.BasicLimitInformation.LimitFlags = _KILL_ON_JOB_CLOSE
        if not kernel32.SetInformationJobObject(
            job, _JOBOBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(information), ctypes.sizeof(information),
        ):
            log("windows: could not set kill-on-close on the job object")
            kernel32.CloseHandle(job)
            return False
        handle = kernel32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, int(process.pid))
        if not handle:
            log("windows: could not open the tunnel core to tie it to this process")
            kernel32.CloseHandle(job)
            return False
        try:
            if not kernel32.AssignProcessToJobObject(job, handle):
                log("windows: could not tie the tunnel core to this process")
                kernel32.CloseHandle(job)
                return False
        finally:
            kernel32.CloseHandle(handle)
        # The job handle is deliberately leaked: closing it is what kills the
        # child, and it must happen when this process dies, not before.
        log("windows: the tunnel core is tied to this process and dies with it")
        return True
    except Exception as exc:  # noqa: BLE001 - never fail a connect over this
        log(f"windows: job object unavailable ({exc})")
        return False


class _WindowsTun:
    """Full-device routing on Windows: sing-box with Wintun, no nftables.

    There is no kill switch here yet, and this class says so in the log rather
    than pretending. Readiness is the process being alive and the adapter
    appearing; the route is proven afterwards by the health probe the window
    runs through the device.
    """

    def __init__(self, job: dict[str, Any], status: _Status) -> None:
        self.job = job
        self.status = status
        self.interface = job.get("interface") or TUN_INTERFACE
        self._process: subprocess.Popen[str] | None = None
        self._config_path: Path | None = None
        self._before: set[str] | None = None
        self._detail = ""
        #: The resolver chain sing-box asks, the same one Linux uses. It holds a
        #: loopback port the config names, so it is started before that config.
        self._dns_chain: Any = None

    def _build_config(self) -> dict[str, Any]:
        """The TUN config, with the resolver chain already listening on its port.

        sing-box takes one upstream and has no fallback of its own, so a single
        DoH provider used to decide whether a working tunnel could resolve
        anything - the failure the Linux chain was built to solve. The chain is
        started first and its port goes into the config, the same order the
        POSIX bridge uses, so a Windows report can be read against a Linux one.
        """
        from tunnelconnect.dns_chain import DEFAULT_PROVIDERS, DnsChain  # noqa: PLC0415
        from tunnelconnect.tun import (  # noqa: PLC0415
            _sing_box_version_tuple,
            build_tun_config,
            upstream_refusal,
        )

        refused = upstream_refusal(
            str(self.job["upstream_host"]), int(self.job["upstream_port"])
        )
        if refused:
            raise TunError(
                f"the tunnel would forward to {self.job['upstream_host']}:{self.job['upstream_port']}, and "
                f"nothing is listening there ({refused}). The connector that owns that port is not running, "
                "so this tunnel would carry nothing; it is refused rather than brought up looking healthy."
            )
        named = str(self.job.get("dns_server") or "").strip()
        chain = DnsChain(
            socks_host=str(self.job["upstream_host"]),
            socks_port=int(self.job["upstream_port"]),
            providers=([named] if named else []) + list(DEFAULT_PROVIDERS),
            on_log=self.status.log,
        )
        port = chain.start()
        self._dns_chain = chain
        for name, address in (self.job.get("bootstrap") or {}).items():
            chain.add_bootstrap(str(name), str(address))
        notes: list[str] = []
        try:
            return build_tun_config(
                upstream_host=self.job["upstream_host"],
                upstream_port=int(self.job["upstream_port"]),
                upstream_supports_udp=bool(self.job.get("upstream_supports_udp", True)),
                sing_box_version=_sing_box_version_tuple(),
                exclude_addresses=excluded_addresses(self.job),
                interface_name=self.interface,
                dns_port=port,
                profile_rules=self.job.get("routing_rules") or [],
                tunnel_tag=str(self.job.get("tunnel_tag") or "proxy-out"),
                blackhole_tags=self.job.get("blackhole_tags") or [],
                known_tags=self.job.get("known_tags") or [],
                notes=notes,
            )
        except BaseException:
            # A config that could not be built leaves nothing behind to ask.
            self.stop()
            raise
        finally:
            for note in notes:
                self.status.log(note)

    def start(self) -> None:
        binary = bundled.core_binary("sing-box")
        if binary is None:
            raise TunError(bundled.missing_core_detail(
                "sing-box", "sing-box.exe is not on PATH; install sing-box for Windows and put it on PATH"))
        wintun = Path(binary).with_name("wintun.dll")
        if not wintun.exists():
            raise TunError(
                f"wintun.dll is missing next to {binary}; full-device routing on Windows needs Wintun "
                "(the sing-box Windows release ships it, or download it from wintun.net)"
            )
        # The server's own address has to stay outside the TUN, exactly as on
        # Linux. Without it the core's dial to the server enters the tunnel, comes
        # back to the connector, and dials itself: the log fills with the server's
        # address and nothing, DNS included, ever gets an answer.
        excluded = excluded_addresses(self.job)
        # The same builder, the same arguments as the POSIX bridge, with the
        # adapter name as the only difference. Two config builders is how the
        # server-address exclusion went missing on Windows once already. The
        # resolver chain is inside it: it is listening before the config that
        # names its port exists.
        config = self._build_config()
        directory = Path(self.job["session_dir"])
        self._config_path = directory / "sing-box-windows.json"
        # Written through the same check as the helper's other files: this runs
        # as Administrator, and the directory belongs to the window's user, so a
        # link planted at this name would have root write somewhere else.
        with os.fdopen(
            _open_owned(self._config_path, os.O_WRONLY, create_exclusive=True),
            "w",
            encoding="utf-8",
        ) as handle:
            handle.write(json.dumps(config))
        # What Windows had before the core started, so the adapter it creates can
        # be told apart from everything else even when the name differs.
        snapshot, problem = windows_adapters()
        self._before = None if problem else {guid for _name, guid, _index, _status in snapshot if guid}
        self._process = winproc.popen(
            [binary, "run", "-c", str(self._config_path)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
        if not excluded:
            self.status.log(
                "no server address was known to keep outside the tunnel; if the core's own dial enters the "
                "tunnel it will loop back into the connector"
            )
        # Count the core's own dials to the server as they come past: a routing
        # loop starves the start, and "the adapter never appeared" would be the
        # wrong thing to tell the reader.
        loop_hits = 0

        def watch(line: str) -> None:
            nonlocal loop_hits
            if any(address in line for address in excluded):
                loop_hits += 1
            self.status.log(line)

        keep_child_with_us(self._process, watch)
        # A cold Wintun start installs a driver and can be slow on a machine that
        # has just booted; the adapter is the only thing worth waiting for. The
        # adapters that were there before the core started are the baseline, so
        # the tunnel is found even if Windows gave it another name.
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if self._process.poll() is not None:
                tail = (self._process.stdout.read() or "")[-400:] if self._process.stdout else ""
                raise TunError(f"sing-box exited during startup (code {self._process.returncode}): {tail}")
            if loop_hits > 50:
                raise TunError(
                    "sing-box is routing its own dial to " + ", ".join(excluded) + " back into the tunnel "
                    f"({loop_hits} connections in a few seconds): a routing loop, so the tunnel dials itself "
                    "and nothing gets through. The server's address has to stay outside the TUN"
                )
            found = find_tunnel_adapter(self.interface, self._before)
            if found is not None:
                name, index, status = found
                self.interface = name
                self.status.log(f"windows adapter {name} is up (index {index}, {status}); no kill switch on "
                                "Windows yet, so a dropped tunnel can fall back to the physical link")
                # The adapter exists before sing-box has finished pointing the
                # routes at it. Wait for the same evidence the health probe will
                # ask for, so a ready cannot be contradicted a second later.
                routed, route_detail = wait_for_route(name)
                self._detail = route_detail
                if not routed:
                    raise TunError(
                        f"the {name} adapter is up but traffic is not going through it: {route_detail}"
                    )
                self.status.log(route_detail)
                return
            time.sleep(0.2)
        _index, seen = windows_interface_index(self.interface)
        looping = (
            f" Its own dial to {', '.join(excluded)} was routed back into the tunnel {loop_hits} times, "
            "which is a routing loop, not a missing adapter."
            if loop_hits else ""
        )
        raise TunError(
            f"sing-box started but the {self.interface} adapter never appeared within 30s: {seen}.{looping}"
        )

    def stop(self) -> None:
        process, self._process = self._process, None
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if self._config_path is not None:
            self._config_path.unlink(missing_ok=True)
            self._config_path = None
        chain, self._dns_chain = self._dns_chain, None
        if chain is not None:
            chain.stop()

    def status_detail(self) -> str:
        """What this bridge actually established, for the ready event."""
        return self._detail or f"adapter {self.interface} is up"


#: The cores this app runs, by the name the process carries.
_CORE_NAMES = frozenset({"sing-box", "xray"})


def leftover_cores(directory: Path) -> list[tuple[int, str]]:
    """Core processes this app started that a crash left behind.

    Only ours are returned: the executable has to be one of the two cores this
    app runs, and its command line has to name a config this app wrote - a
    tunnel temp file or a session directory. Anything from the session that is
    running now is left alone, because the window starts the connector before it
    asks for the helper.
    """
    current = str(Path(directory))
    found: list[tuple[int, str]] = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return found
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            raw = Path(f"/proc/{entry}/cmdline").read_bytes()
        except OSError:
            continue
        args = [item.decode("utf-8", "replace") for item in raw.split(b"\0") if item]
        if not args:
            continue
        if os.path.basename(args[0]) not in _CORE_NAMES:
            continue
        text = " ".join(args)
        if "tunnelconnect" not in text:
            continue
        if current and current in text:
            continue
        found.append((int(entry), text))
    return found


def _gone(pid: int) -> bool:
    """Whether a process is gone or a zombie waiting for a parent to reap it."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return True
    after_name = stat.rpartition(")")[2].split()
    return bool(after_name) and after_name[0] == "Z"


def stop_process(pid: int, timeout: float = 3.0) -> bool:
    """Ask a leftover core to stop, then make it. False when it would not go."""
    for signal_number in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.kill(pid, signal_number)
        except ProcessLookupError:
            return True
        except OSError:
            return False
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if _gone(pid):
                return True
            time.sleep(0.05)
    return _gone(pid)


def excluded_addresses(job: dict) -> list[str]:
    """The addresses that must never enter the TUN: the tunnel server's own.

    They come from the same resolved endpoints the kill switch allows, so a
    server that changes address (or a helper that restarts and re-reads the
    job) is excluded by whatever it resolves to at connect time, not by a
    value baked into the app.
    """
    addresses: list[str] = []
    for item in job.get("endpoints", []) or []:
        try:
            host = str(item[0])
        except (IndexError, TypeError):
            continue
        if host and host not in addresses:
            addresses.append(host)
    return addresses


# -- the machine, put back with no state from the run that died ---------------


def emergency_teardown(log: Callable[[str], None] | None = None) -> str:
    """Undo everything this app installs, without knowing what was installed.

    This is the janitor's whole job, and it is deliberately stateless: it reads
    the world instead of a variable, so it works in a process that never ran a
    connect. Every step is idempotent, and the nftables step refuses a table
    this app did not create, so running it when there is nothing to undo costs
    one failed lookup and nothing else.

    The order is the one teardown always uses: the interface first (so no route
    points at a dead device), then the rules, then DNS.
    """
    notes: list[str] = []

    def say(message: str) -> None:
        notes.append(message)
        if log is not None:
            log(message)

    if sys.platform == "win32":  # pragma: no cover - needs Windows
        say("windows: the adapter goes with the core that owns it")
    else:
        try:
            removed, detail = remove_stale_interface()
            if detail:
                say(detail if removed else f"tun: {detail}")
        except Exception as exc:  # noqa: BLE001 - keep going, the rules matter more
            say(f"could not remove the tunnel device: {exc}")
        try:
            _removed, message = killswitch.remove()
            say(f"kill switch: {message}")
        except Exception as exc:  # noqa: BLE001
            say(f"could not remove the kill switch: {exc}")
    try:
        ok, message = resolver.restore()
        say(f"dns: {message}")
    except Exception as exc:  # noqa: BLE001
        say(f"could not restore DNS: {exc}")
    return "; ".join(notes)


def _is_loopback(host: str) -> bool:
    """Whether a host names this machine's own loopback."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validated_job(job: dict[str, Any], directory: Path) -> dict[str, Any]:
    """The job with its fields checked, or a refusal.

    Everything in here arrives in a file the unprivileged window wrote, so
    nothing is used as it arrives. The interface and the endpoints are written
    into a root-owned firewall script on Linux. The upstream is the one outbound
    the elevated core is given: if it named anything but this machine's own
    loopback connector, every application's traffic and DNS would go through
    whatever it named, and the health probe would still pass because the probe
    takes the same path. The session directory has to be the one this helper was
    started with, so a job cannot send its files somewhere else.
    """
    try:
        interface = killswitch.checked_interface(str(job.get("interface") or TUN_INTERFACE))
        endpoints = killswitch.checked_endpoints(job.get("endpoints") or [])
    except killswitch.KillSwitchError as exc:
        raise TunError(str(exc)) from exc

    host = str(job.get("upstream_host") or "")
    if not _is_loopback(host):
        raise TunError(
            f"refusing a job whose upstream is not this machine's loopback: {host!r}"
        )
    try:
        port = int(job.get("upstream_port"))
    except (TypeError, ValueError) as exc:
        raise TunError(
            f"refusing a job whose upstream port is not a number: {job.get('upstream_port')!r}"
        ) from exc
    if not 1 <= port <= 65535:
        raise TunError(f"refusing a job whose upstream port is outside 1-65535: {port}")

    routing_rules = job.get("routing_rules")
    if routing_rules is not None and not isinstance(routing_rules, list):
        raise TunError("refusing a job whose routing_rules is not a list")
    if isinstance(routing_rules, list):
        if len(routing_rules) > _MAX_ROUTING_RULES:
            raise TunError(
                f"refusing a job with {len(routing_rules)} routing rules; the limit is {_MAX_ROUTING_RULES}"
            )
        if not all(isinstance(rule, dict) for rule in routing_rules):
            raise TunError("refusing a job whose routing rules are not all objects")
    tunnel_tag = job.get("tunnel_tag")
    if tunnel_tag is not None and not isinstance(tunnel_tag, str):
        raise TunError("refusing a job whose tunnel_tag is not a string")
    for field in ("blackhole_tags", "known_tags"):
        value = job.get(field)
        if value is None:
            continue
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise TunError(f"refusing a job whose {field} is not a list of names")

    claimed = str(job.get("session_dir") or "")
    if claimed and Path(claimed) != Path(directory):
        raise TunError(f"refusing a job that names a different session directory: {claimed!r}")

    return {
        **job,
        "routing_rules": list(routing_rules or []),
        "tunnel_tag": str(tunnel_tag or "proxy-out"),
        "blackhole_tags": list(job.get("blackhole_tags") or []),
        "known_tags": list(job.get("known_tags") or []),
        "interface": interface,
        "endpoints": endpoints,
        "upstream_host": host,
        "upstream_port": port,
        "session_dir": str(directory),
    }


def _session_directory_problem(directory: Path, owner_uid: int) -> str:
    """Why this directory must not be used, or "" when it is fine.

    It is created by the unprivileged window and read here as root, so a symlink
    or a directory another user owns is another user choosing what root reads.
    """
    try:
        info = os.lstat(directory)
    except OSError as exc:
        return f"cannot read the session directory {directory}: {exc}"
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0):
        return f"the session directory {directory} is a link or a junction; refusing to use it"
    if not stat.S_ISDIR(info.st_mode):
        return f"the session directory {directory} is not a directory"
    if hasattr(os, "getuid"):
        if owner_uid and info.st_uid != owner_uid:
            return (f"the session directory {directory} belongs to uid {info.st_uid}, "
                    f"not to the window that asked (uid {owner_uid})")
        if info.st_mode & 0o022:
            return (f"the session directory {directory} is writable by other users "
                    f"(mode {oct(stat.S_IMODE(info.st_mode))})")
    return ""


class _Helper:
    def __init__(self, directory: Path, parent_pid: int = 0, owner_uid: int = 0) -> None:
        self.directory = directory
        #: The uid of the window that asked. Its files are the job it writes and
        #: the session directory itself; the helper's own files belong to root.
        self._owner_uids: tuple[int, ...] = (owner_uid,) if owner_uid else ()
        self.status = _Status(directory, allowed_uids=self._owner_uids)
        self._bridge: Any = None
        #: The client's number for the connect attempt that owns the tunnel. A
        #: stop naming an older attempt is refused: the attempt it belonged to
        #: has already been superseded, and taking the tunnel down here would
        #: kill the one the newer attempt is running.
        self._generation: int | None = None
        self._kill_switch = False
        self._running = False
        # Set by any signal, by the watchdog, or by a quit job: the main loop
        # stops at the next opportunity and tears down on its own thread.
        self._closing = threading.Event()
        self._stop_reason = ""
        self._parent_pid = parent_pid if parent_pid > 0 and parent_pid != os.getpid() else 0
        self._watchdog: lifetime.ParentWatchdog | None = None
        self._janitor: lifetime.Janitor | None = None
        self._handlers: list[tuple[int, object]] = []
        self._finished = False
        # True once a teardown has run to the end. It starts true (a helper that
        # never touched the machine has nothing to undo) and is cleared for the
        # duration of every teardown, so a teardown that fails half-way leaves
        # the janitor to try instead of telling it all is well.
        self._torn_down = True

    def log_build(self) -> None:
        """Put the build line at the top of the helper's own log."""
        self.status.log(build_info.describe())

    # -- jobs ----------------------------------------------------------------

    def serve(self) -> int:
        self.directory.mkdir(parents=True, exist_ok=True)
        with os.fdopen(
            _open_owned(
                self.directory / _PID,
                os.O_WRONLY,
                allowed_uids=self._owner_uids,
                create_exclusive=True,
            ),
            "w",
            encoding="utf-8",
        ) as handle:
            handle.write(str(os.getpid()))
        self.status.emit("helper", pid=os.getpid(), platform=sys.platform, parent_pid=self._parent_pid)
        self.status.log(f"helper started as uid {getattr(os, 'geteuid', lambda: 'n/a')()} on {sys.platform}")
        # Which build this helper is. The DNS chain's lines live in this file, and
        # until now nothing here said which build wrote them, so a helper log
        # could not be tied to an artefact the way a session log now can.
        self.log_build()
        # Before anything can be installed: from here on every way out of this
        # process runs the teardown.
        if lifetime.set_parent_death_signal():
            self.status.log("a parent-death signal is armed on the helper")
        self._handlers = lifetime.install_stop_handlers(self._closing, on_signal=self._on_signal)
        # The janitor forks before any thread exists, so it comes before the
        # watchdog. The watchdog comes before the reclaim: a window that is
        # already gone must stop this process before it installs anything, not
        # after a reclaim that can be slow on a machine with a hanging nft.
        self._start_janitor()
        self._start_watchdog()
        self._reclaim()
        try:
            while not self._closing.is_set():
                job = self._take_job()
                if job is None:
                    self._closing.wait(_POLL_SECONDS)
                    continue
                action = str(job.get("action", ""))
                if action == "quit":
                    self._stop()
                    self.status.emit("bye")
                    return 0
                if action == "start":
                    self._start(job)
                elif action == "stop":
                    self._stop_job(job)
                else:
                    self.status.emit("error", reason=f"unknown action {action!r}")
            self.status.log(f"stopping: {self._stop_reason or 'asked to stop'}")
            self._stop()
            return 0
        except KeyboardInterrupt:  # pragma: no cover - the handler covers this
            self._stop()
            return 0
        finally:
            self._finish()

    def _reclaim(self) -> None:
        """Clear what a previous run left behind, now that we are privileged."""
        try:
            # A core this app started and a crash left behind keeps its own
            # config: a tunnel whose connector port has since closed, or a
            # connector nothing points at. Both look alive and lie about the
            # state - a leaked tunnel writes "connection refused" per connection
            # into the same helper log as the live one, which is how a working
            # tunnel came to be read as dead.
            for pid, detail in leftover_cores(self.directory):
                if stop_process(pid):
                    self.status.log(f"stopped a leftover core from an earlier run (pid {pid}): {detail}")
                else:
                    self.status.log(f"could not stop a leftover core (pid {pid}): {detail}")
            leftover = resolver.pending()
            if leftover is not None:
                ok, message = resolver.restore()
                self.status.log(f"dns: {message}")
                self.status.emit("reclaimed", detail=message)
            ok, message = killswitch.reclaim_leftover()
            if message:
                self.status.log(f"kill switch: {message}")
                self.status.emit("reclaimed", detail=message)
            removed, detail = remove_stale_interface()
            if detail:
                self.status.log(detail if removed else f"tun: {detail}")
        except Exception as exc:  # noqa: BLE001 - a stale table must not stop the helper
            self.status.log(f"reclaim failed: {exc}")

    # -- staying honest about who we belong to -------------------------------

    def _start_janitor(self) -> None:
        janitor = lifetime.Janitor(lambda: emergency_teardown(self.status.log), self.status.log)
        if janitor.start():
            self._janitor = janitor
            self.status.log(
                f"janitor armed (pid {janitor.pid}): if this helper is killed outright, it tears the machine down"
            )
        else:
            self.status.log(
                "no janitor on this platform: a hard kill of the helper relies on the window's own teardown"
            )

    def _start_watchdog(self) -> None:
        if not self._parent_pid:
            self.status.log("no parent pid was given; the window going away cannot be noticed from here")
            return
        token = lifetime.process_start_token(self._parent_pid)
        if token is None:
            self.status.log(f"the window (pid {self._parent_pid}) is already gone; not staying up for it")
            self._stop_reason = f"the window (pid {self._parent_pid}) was already gone"
            self._closing.set()
            return
        self._watchdog = lifetime.ParentWatchdog(token, self._on_parent_gone, self.status.log)
        self._watchdog.start()
        self.status.log(f"watching the window (pid {token[0]}): if it goes away, the tunnel comes down")

    def _on_parent_gone(self, token: tuple[int, int]) -> None:
        self._stop_reason = f"the window (pid {token[0]}) is gone"
        self._closing.set()

    def _on_signal(self, name: str) -> None:
        self._stop_reason = f"received {name}"
        self.status.log(f"{name} received: tearing the tunnel down")

    def _finish(self) -> None:
        if self._finished:
            return
        self._finished = True
        if self._watchdog is not None:
            self._watchdog.stop()
            self._watchdog = None
        # Tell the janitor this was a clean exit before the pipe closes under it.
        # If the teardown did not finish, say nothing: an empty read is what makes
        # the janitor run the stateless cleanup.
        if self._janitor is not None:
            if self._torn_down:
                self._janitor.finish()
            else:
                self.status.log("the teardown did not finish; leaving it to the janitor")
                self._janitor.abandon()
            self._janitor = None
        lifetime.restore_handlers(self._handlers)
        self._handlers = []
        try:
            (self.directory / _PID).unlink(missing_ok=True)
        except OSError:  # pragma: no cover
            pass

    def _take_job(self) -> dict[str, Any] | None:
        job_path = self.directory / _JOB
        if not job_path.exists():
            return None
        try:
            job_path.replace(self.directory / _JOB_TAKEN)
        except OSError:
            return None
        try:
            payload = json.loads(_read_owned(self.directory / _JOB_TAKEN, allowed_uids=self._owner_uids))
        except (OSError, ValueError) as exc:
            self.status.emit("error", reason=f"could not read the job: {exc}")
            return None
        finally:
            (self.directory / _JOB_TAKEN).unlink(missing_ok=True)
        return payload if isinstance(payload, dict) else None

    # -- start / stop --------------------------------------------------------

    def _check_still_wanted(self) -> None:
        if self._closing.is_set():
            raise _Abandoned(self._stop_reason or "the helper was asked to stop during startup")

    def _stop_job(self, job: dict[str, Any]) -> None:
        """Stop, unless the job belongs to a tunnel that has been replaced."""
        wanted = job.get("generation")
        if (
            isinstance(wanted, int)
            and isinstance(self._generation, int)
            and wanted < self._generation
            and (self._running or self._kill_switch)
        ):
            self.status.log(
                f"stop ignored: attempt {wanted} has been replaced by attempt {self._generation}"
            )
            self.status.emit("stopped", detail="stop ignored: a newer attempt owns the tunnel")
            return
        self._stop()

    def _start(self, job: dict[str, Any]) -> None:
        try:
            job = _validated_job(job, self.directory)
        except TunError as exc:
            self.status.log(f"job refused: {exc}")
            self.status.emit("error", reason=str(exc))
            return
        generation = job.get("generation")
        if isinstance(generation, int):
            self._generation = generation
        if self._running or self._kill_switch:
            # A retry, not a first connect: the previous tunnel comes down and
            # the rules stay up. Taking them down here would leave the machine on
            # its normal link in the moment between two attempts.
            self.status.log("restarting: the previous tunnel comes down, the kill switch stays up")
            self._stop(keep_kill_switch=True)
        interface = str(job.get("interface") or TUN_INTERFACE)
        try:
            if sys.platform == "win32":
                self._check_still_wanted()
                self._bridge = _WindowsTun({**job, "interface": interface}, self.status)
                self._bridge.start()
                self._running = True
                # The name Windows actually gave it, which is what DNS has to be
                # set on and what the health probe has to look for. The ready
                # detail is what this helper established - the adapter is up and
                # Windows routes the probe address through it - not a claim about
                # a probe that has not run yet.
                interface = getattr(self._bridge, "interface", interface)
                ready_detail = self._bridge.status_detail()
                self.status.emit("tun", detail=f"{interface} adapter is up")
            else:
                ok, message = check_tun_prerequisites()
                if not ok:
                    raise TunError(message)
                endpoints = [tuple(item) for item in job.get("endpoints", []) if len(item) == 2]
                self._check_still_wanted()
                self.status.emit("killswitch", detail="installing deny-by-default rules")
                note = killswitch.install(
                    interface=interface, endpoints=[(str(ip), int(port)) for ip, port in endpoints]
                )
                self._kill_switch = True
                self.status.emit("killswitch", detail=note)
                self._check_still_wanted()
                self._bridge = TunBridge(
                    upstream_host=str(job["upstream_host"]),
                    upstream_port=int(job["upstream_port"]),
                    on_log=lambda line: self.status.log(line),
                    upstream_supports_udp=bool(job.get("upstream_supports_udp", True)),
                    # The server's own addresses stay outside the tunnel, or the
                    # core's dial to the server loops back into the connector.
                    exclude_addresses=excluded_addresses(job),
                    # A config that names its own resolver keeps it, tried first.
                    dns_server=str(job.get("dns_server") or ""),
                    bootstrap={str(k): str(v) for k, v in (job.get("bootstrap") or {}).items()},
                    # The profile's own routing, so the device is split the way
                    # the config says rather than the way we would have chosen.
                    profile_rules=job.get("routing_rules") or [],
                    tunnel_tag=str(job.get("tunnel_tag") or "proxy-out"),
                    blackhole_tags=job.get("blackhole_tags") or [],
                    known_tags=job.get("known_tags") or [],
                    # Every address the endpoint resolved to: the connector dials
                    # these after the tunnel owns the default route, so each needs
                    # a way out of its own.
                    endpoint_addresses=[str(address) for address, _port in endpoints],
                )
                self._bridge.start()
                self._running = True
                ready_detail = self._bridge.status_detail()
                self.status.emit("tun", detail=ready_detail)

            # The same call on both platforms, and the same reason: until this
            # succeeds, name resolution still points at a server the tunnel has
            # just cut off - the kill switch on POSIX, strict_route on Windows -
            # so the tunnel carries traffic and no name resolves. What it does
            # underneath (resolv.conf, resolvectl, or the adapter's own servers)
            # is the resolver's business, not this helper's.
            self._check_still_wanted()
            # A config that names plain-address resolvers keeps them; ours is
            # only the fallback when it names none.
            wanted = tuple(str(item) for item in (job.get("resolvers") or ()) if str(item).strip())
            dns_ok, dns_message = resolver.apply(interface, servers=wanted or resolver.PUBLIC_RESOLVERS)
            self.status.log(f"dns: {dns_message}")
            if not dns_ok:
                raise TunError(
                    "the tunnel is up but DNS could not be moved into it: " + dns_message
                )
            self.status.emit("dns", detail=dns_message)
            # The name goes in the event, not only in the detail: Windows may
            # give the adapter a different name from the one asked for, and the
            # health probe has to look for the adapter that exists.
            self.status.emit("ready", detail=ready_detail, interface=interface)
        except _Abandoned as exc:
            self.status.log(f"start abandoned: {exc}")
            self._stop()
        except (TunError, killswitch.KillSwitchError) as exc:
            self.status.log(f"start failed: {exc}")
            self._stop()
            self.status.emit("error", reason=str(exc))
        except Exception as exc:  # noqa: BLE001 - never leave the machine in a half state
            self.status.log(f"start failed unexpectedly: {exc!r}")
            self._stop()
            self.status.emit("error", reason=f"privileged start failed: {exc}")

    def _stop(self, *, keep_kill_switch: bool = False) -> None:
        """Take everything down, whatever this helper thinks it installed.

        The rules come off even when the interface is somehow still there: a
        table left in place with nothing behind it is the state that reads to
        the user as "my internet is broken", and a route to a dead device fails
        fast on its own. Removal refuses a table this app did not create, so
        being liberal here cannot touch anyone else's firewall.
        """
        self._torn_down = False
        bridge, self._bridge = self._bridge, None
        if bridge is not None:
            try:
                bridge.stop()
            except Exception as exc:  # noqa: BLE001
                self.status.log(f"tunnel stop error: {exc}")

        detail = ""
        if sys.platform == "win32":
            detail = "adapter down"
        elif keep_kill_switch:
            # Only the tunnel goes. The rules stay, so nothing leaves the machine
            # outside the tunnel while the next attempt is being made.
            detail = "tunnel down, kill switch kept up for the next attempt"
        else:
            if interface_present(TUN_INTERFACE):
                removed, removal = remove_stale_interface()
                self.status.log(removal if removed else f"tun: {removal}")
                if not removed:
                    self.status.log("the tunnel device survived teardown; removing the rules anyway")
            try:
                ok, message = killswitch.remove()
            except Exception as exc:  # noqa: BLE001
                ok, message = False, f"could not remove the kill switch: {exc}"
            self.status.log(f"kill switch: {message}")
            detail = message if ok else f"kill switch removal failed: {message}"
        self._kill_switch = keep_kill_switch and self._kill_switch
        # The machine is not put back while the rules are still up, so the janitor
        # and the exit path must still run their own teardown.
        self._torn_down = not self._kill_switch

        # DNS last, after the rules are off: handing DNS back while the kill
        # switch is still up would point the machine at resolvers it is not
        # allowed to use. The device the per-link resolvers were set on is gone
        # by now, so resolvectl answers "No such device"; the resolver treats
        # that as already handed back rather than as a failure to retry for ever.
        dns_ok, dns_message = resolver.restore()
        if dns_message:
            # A platform with nothing to undo says nothing: the line used to read
            # as "DNS was set" when it printed after a connect that failed to set it.
            self.status.log(f"dns: {dns_message}")
            self.status.emit("dns", detail=dns_message)
        self._running = False
        self._torn_down = not self._kill_switch
        self.status.emit("stopped", detail=detail or "nothing was running")


def main(argv: list[str] | None = None) -> int:
    # The helper is started by pkexec or ShellExecuteW with a fresh environment,
    # so it puts the bundled cores on PATH itself instead of inheriting it.
    bundled.install()
    parser = argparse.ArgumentParser(description="TunnelConnect privileged helper")
    parser.add_argument("--session-dir", required=True)
    parser.add_argument(
        "--parent-pid", type=int, default=0,
        help="the process that asked for this helper; when it goes away, so does the tunnel",
    )
    parser.add_argument("--selftest", action="store_true",
                        help="report the prerequisites this helper can see, then exit")
    parser.add_argument(
        "--owner-uid", type=int, default=0,
        help="the uid of the window that asked; the session directory must belong to it",
    )
    parser.add_argument(
        "--owner-sid", default="",
        help="the Windows SID of the window that asked; the session directory is made private to it",
    )
    args = parser.parse_args(argv)

    directory = Path(args.session_dir)
    if sys.platform == "win32":
        # The helper makes the directory, and makes it private, because only the
        # elevated side can take ownership of one that already exists. It is
        # created here rather than by the window so its permissions are set
        # explicitly instead of inherited from whatever is above it.
        from tunnelconnect import winsession  # noqa: PLC0415

        try:
            detail = winsession.ensure_private_directory(directory, owner_sid=args.owner_sid or None)
        except winsession.SessionDirectoryError as exc:
            print(json.dumps({"ok": False, "detail": str(exc), "platform": sys.platform}))
            return 2
        print(json.dumps({"ok": True, "detail": detail, "platform": sys.platform}))
    problem = _session_directory_problem(directory, args.owner_uid)
    if problem:
        print(json.dumps({"ok": False, "detail": problem, "platform": sys.platform}))
        return 2
    # Nothing below resolves a program or a file against the working directory:
    # it belongs to the window that asked, and on Windows it is searched first.
    try:
        os.chdir(str(Path(sys.argv[0]).resolve().parent))
    except OSError:  # pragma: no cover - an install directory that cannot be entered
        pass
    if args.selftest:
        ok, message = check_tun_prerequisites()
        print(json.dumps({"ok": ok, "detail": message, "platform": sys.platform}))
        return 0 if ok else 1
    return _Helper(directory, parent_pid=args.parent_pid, owner_uid=args.owner_uid).serve()


if __name__ == "__main__":
    raise SystemExit(main())
