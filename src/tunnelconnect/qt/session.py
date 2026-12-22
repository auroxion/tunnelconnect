"""The connection session the window drives.

This owns the real core: preflight, the connector, the elevated helper that
brings the tunnel up, and the health probe through it. It never touches widgets;
it reports through signals, so every blocking call stays on a worker thread and
the UI thread only paints.

There is one routing mode: full device, every application through the tunnel.
When that cannot be done the connect fails and says which piece is missing --
there is no quieter mode to fall back to, because a green disc that means "some
apps, maybe" is the failure this app exists to avoid.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import QObject, Signal

from tunnelconnect import build_info, bundled, dns_chain, doh_bootstrap, i18n, retry, storage
from tunnelconnect.connectors import BaseConnector, ConnectorStatus, create_connector
from tunnelconnect.dependencies import check_profile_dependencies
from tunnelconnect.health import check_through_tun
from tunnelconnect.exceptions import PassphraseRejected, PassphraseRequired
from tunnelconnect.loader import load_from_bytes
from tunnelconnect.profile import ConnectionKind, ConnectionProfile
from tunnelconnect.qt.privilege import PrivilegedSession, PrivilegeError, elevation_command
from tunnelconnect.tun import TUN_INTERFACE, remove_stale_interface

KIND_LABELS = {
    ConnectionKind.SSH_PAYLOAD: "SSH",
    ConnectionKind.VMESS: "VMess",
    ConnectionKind.VLESS: "VLESS",
    ConnectionKind.TROJAN: "Trojan",
    ConnectionKind.SOCKS_PROXY: "SOCKS5",
    ConnectionKind.HTTP_PROXY: "HTTP",
}


def kind_label(profile: ConnectionProfile) -> str:
    return KIND_LABELS.get(profile.kind, profile.kind.value.upper())


def endpoint_label(profile: ConnectionProfile) -> str:
    host = profile.connect_host or "?"
    port = profile.connect_port or 0
    return f"{host}:{port}" if port else host


def facts_line(profile: ConnectionProfile | None) -> str:
    """The dropdown cannot fit protocol and endpoint; the status line can."""
    if profile is None:
        return i18n.tr("drag a config file here to load a profile")
    return f"{kind_label(profile)} · {endpoint_label(profile)}"


_BUILD_LINE_LOGGED = False


class ConnectError(RuntimeError):
    """A failure that already knows how to introduce itself on screen."""

    def __init__(self, short: str, reason: str) -> None:
        super().__init__(reason)
        self.short = short
        self.reason = reason


@dataclass(frozen=True)
class Prerequisite:
    """One thing full-device routing needs, whether it is there, and the fix."""

    name: str
    ok: bool
    detail: str
    short: str


def full_device_stage(platform: str | None = None) -> str:
    """What the full-device stage is called on this platform.

    Windows has no kill switch yet, so naming one there would be the window
    claiming work this app did not do.
    """
    return "TUN" if (platform or sys.platform) == "win32" else "kill switch · TUN"


def prerequisites() -> list[Prerequisite]:
    """Everything full-device routing needs on this machine, checked without privileges."""
    items: list[Prerequisite] = []

    if sys.platform == "win32":
        binary = bundled.core_binary("sing-box")
        items.append(Prerequisite(
            "sing-box", binary is not None,
            binary or bundled.missing_core_detail(
                "sing-box", "install sing-box for Windows and put sing-box.exe on PATH"),
            "needs sing-box"))
        wintun_ok = False
        wintun_detail = "install sing-box first: wintun.dll has to sit next to sing-box.exe"
        if binary:
            wintun = Path(binary).with_name("wintun.dll")
            wintun_ok = wintun.exists()
            wintun_detail = (str(wintun) if wintun_ok else
                             f"wintun.dll is missing next to {binary}; the sing-box Windows release ships it, "
                             "or download it from wintun.net")
        items.append(Prerequisite("wintun", wintun_ok, wintun_detail, "needs wintun"))
    elif sys.platform.startswith("linux"):
        binary = bundled.core_binary("sing-box")
        items.append(Prerequisite(
            "sing-box", binary is not None,
            binary or bundled.missing_core_detail(
                "sing-box", "install sing-box and put it on PATH"),
            "needs sing-box"))
        nft = shutil.which("nft")
        items.append(Prerequisite(
            "nftables", nft is not None,
            nft or "install nftables so traffic can be blocked outside the tunnel (package 'nftables')",
            "needs nftables"))
        tun_device = Path("/dev/net/tun")
        items.append(Prerequisite(
            "/dev/net/tun", tun_device.exists(),
            str(tun_device) if tun_device.exists()
            else "the Linux TUN device is missing; load the module with: sudo modprobe tun",
            "no TUN device"))
        ip = shutil.which("ip")
        items.append(Prerequisite(
            "iproute2", ip is not None,
            ip or "install iproute2 so the tunnel route can be verified",
            "needs iproute2"))
    else:
        items.append(Prerequisite(
            "full-device routing", False,
            f"{sys.platform}: full-device routing is implemented for Linux and Windows only",
            "unsupported platform"))

    elevation = elevation_command(Path("/tmp"))
    items.append(Prerequisite("elevation", elevation.available, elevation.detail, "elevation unavailable"))
    return items


def missing_prerequisites() -> list[Prerequisite]:
    return [item for item in prerequisites() if not item.ok]


def describe_prerequisites() -> str:
    """One line per prerequisite, for the Details dialog and the log."""
    return "\n".join(f"{'ok  ' if item.ok else 'MISS'} {item.name:12} {item.detail}" for item in prerequisites())


#: Health categories where retrying cannot change the answer.
_STRUCTURAL_FAILURES = ("tunnel_down", "route_missing")


def resolver_only_failure(health) -> str:
    """The reason line when the tunnel is up and only the resolver is not.

    Empty when the tunnel itself is the problem, or when nothing is wrong. This
    is the line between "a failed attempt that retries underneath him" and "a
    state he can sit in": the tunnel carries traffic, so tearing it down would
    take away something that works, and calling it connected would claim a
    readiness that is not there.
    """
    if getattr(health, "ok", False):
        return ""
    if getattr(health, "category", "") != "dns":
        return ""
    return str(getattr(health, "detail", "") or "")


def classify_failure(profile: ConnectionProfile | None, message: str) -> ConnectError:
    """Turn a core error into the two lines the window shows.

    Both lines describe the same failure: the short one names it, the reason
    line carries what the user needs to act on.
    """
    text = (message or "").strip()
    lowered = text.lower()

    if "missing dependency" in lowered or "no v2ray-family core" in lowered:
        return ConnectError("needs a core", text.replace("missing dependency: ", ""))

    if "refused the generated config" in lowered or "generated config would be rejected" in lowered:
        # The core's own words, plus where the config and its output were kept.
        return ConnectError("bad config", text)

    if profile is not None and profile.kind is ConnectionKind.SSH_PAYLOAD and (
        "authentication failed" in lowered or "authentication exception" in lowered
        or "auth_password" in lowered or "authentication" in lowered
    ):
        who = profile.username or "this user"
        return ConnectError("password rejected", f"the server rejected the password for {who}")

    if "kill switch" in lowered or "nft" in lowered:
        return ConnectError("kill switch", text)
    if "wintun" in lowered:
        return ConnectError("needs wintun", text)
    if "/dev/net/tun" in lowered or re.search(r"\btun\b", lowered):
        return ConnectError("no TUN device", text)
    if "the tunnel is not passing traffic" in lowered or "the tunnel answered the lookup but not the request" in lowered:
        return ConnectError("tunnel not passing traffic", text)
    if "was not answered" in lowered or "not reaching the tunnel" in lowered or "is not answering dns" in lowered:
        return ConnectError("DNS did not answer", text)
    if "timed out" in lowered or "timeout" in lowered:
        return ConnectError("timed out", text)
    if "refused" in lowered:
        return ConnectError("connection refused", text)
    if "resolve" in lowered or "name or service" in lowered or "nodename" in lowered:
        return ConnectError("cannot resolve", text)
    return ConnectError("connect error", text or "the tunnel could not be established")


def profile_supports_udp(profile: ConnectionProfile | None) -> bool:
    """Whether the connector behind the local SOCKS port can carry UDP."""
    if profile is None:
        return False
    if profile.kind is ConnectionKind.SSH_PAYLOAD:
        helper = profile.extra.get("udp_helper_command") if isinstance(profile.extra, dict) else None
        return bool(profile.enable_udp_forwarding and helper)
    # The V2Ray family: the config's own inbound says whether its proxy carries
    # UDP. Reading it in the inbound we build and ignoring it here is how a
    # config that says udp:false ended up with a TUN forwarding UDP into a proxy
    # that refuses it - honoured where it was written, ignored where it acts.
    core = profile.core_config if isinstance(profile.core_config, dict) else {}
    inbounds = core.get("inbounds")
    if isinstance(inbounds, list):
        for inbound in inbounds:
            settings = inbound.get("settings") if isinstance(inbound, dict) else None
            if isinstance(settings, dict) and "udp" in settings:
                return bool(settings["udp"])
    return True


def leftover_warning() -> str:
    """What a previous run left on the machine that this process cannot undo.

    Removing either of these needs root, and the elevated helper only starts at
    connect, so the window can do nothing but say so. It cannot ask nft itself:
    an unprivileged process is refused, and a refusal read as "no table" is how
    this warning used to be unreachable. What it can read is what the privileged
    side leaves on disk.
    """
    from tunnelconnect import systemstate  # noqa: PLC0415 - keeps the import graph flat

    evidence = systemstate.root_only_evidence()
    if not evidence:
        return ""
    return (
        "a previous run left something on this machine: " + "; ".join(evidence)
        + " - connect once, or run: sudo tunnelconnect --recover"
    )


class SessionController(QObject):
    """Owns the tunnel. Emits what the window needs; blocks only its own threads."""

    stage = Signal(str)                  # connecting: what step it is on
    connected = Signal(float)            # latency ms from the health probe
    degraded = Signal(str)               # tunnel up, resolver not working: the reason
    failed = Signal(str, str)            # short reason, full reason
    ready = Signal(str)                  # facts line for the idle state
    log = Signal(str)
    profiles_changed = Signal()
    busy_changed = Signal(bool)
    reconnecting = Signal(int, str)      # attempt number, why the last one failed
    load_failed = Signal(str)            # nothing usable came out of the file that was opened
    needs_passphrase = Signal(str, str)  # path, name: the file is locked, ask for its passphrase
    passphrase_rejected = Signal(str, str, str)  # path, name, why it did not open

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.profiles: list[ConnectionProfile] = []
        self.selected = -1
        # Settings that live beside the profile list in state.json; today that
        # is only which profile was selected last, kept by key so a rename of
        # the list order cannot point at the wrong config.
        self._settings: dict[str, object] = {}
        self._session = 0
        self._connector: BaseConnector | None = None
        self._load_threads: list[threading.Thread] = []
        self._privileged = PrivilegedSession(self.log_line)
        self._busy = False
        self._endpoint: tuple[str, int] | None = None
        # The interface the helper reported for the tunnel that is up. Windows
        # can give the adapter a name other than the one asked for, and the
        # health probe has to look for the one that exists.
        self._interface = TUN_INTERFACE
        # True only between a helper reporting the tunnel up and the teardown
        # that takes it down. Without it a teardown that ran before the helper
        # ever started still logged "tunnel down", above the connector failure
        # that was the actual news.
        self._tunnel_up = False
        # True while the tunnel is up and the resolver is not: a state the user
        # can sit in, not an attempt that keeps retrying underneath them.
        self._degraded = False
        self._degraded_detail = ""
        self._endpoint_event = threading.Event()
        self._connector_error = ""
        self._monitor_stop = threading.Event()
        self._monitor_thread: threading.Thread | None = None
        # Coming back on its own after a drop: how many attempts so far, and the
        # flag that lets Disconnect win. There is no give-up timer: the backoff
        # is what bounds this, and Disconnect is the way out.
        self._retrying = False
        self._retry_cancel = threading.Event()
        self._retry_attempt = 0
        self._log_history: list[str] = []
        # Keys deleted in this process, so the next save tombstones them and the
        # merge cannot put them back from the copy on disk.
        self._deletions: set[str] = set()
        # Set at launch when the platform could not give us the privileges full
        # device needs (Windows, UAC declined). Connect refuses while it is set.
        self.blocked_reason = ""

    # -- settings ------------------------------------------------------------

    def setting(self, name: str, default: object = None) -> object:
        """A saved setting, or ``default`` when it was never written."""
        return self._settings.get(name, default)

    def set_setting(self, name: str, value: object) -> None:
        """Remember a setting for the next launch; never fatal."""
        self._settings[name] = value
        self._persist()

    # -- profiles ------------------------------------------------------------

    def restore(self) -> None:
        """Bring back the profile list and the selection the last run left behind."""
        try:
            profiles, settings = storage.restore_snapshot()
        except Exception as exc:
            self.log_line(f"could not read the saved profiles: {exc}")
            return
        self._settings = dict(settings)
        if not profiles:
            return
        self.profiles = profiles
        self.selected = self._saved_selection(profiles)
        self._emit(self.profiles_changed)
        self._emit(self.ready, facts_line(self.current()))
        self.log_line(f"restored {len(profiles)} saved profile(s)")

    def _saved_selection(self, profiles: list[ConnectionProfile]) -> int:
        """The index of the profile that was selected last time, or 0."""
        wanted = self._settings.get("selected")
        if isinstance(wanted, str):
            for index, profile in enumerate(profiles):
                if storage.profile_key(profile) == wanted:
                    return index
        return 0

    def _remember_selection(self) -> None:
        """Record the current selection so the next launch starts on it."""
        profile = self.current()
        self._settings["selected"] = storage.profile_key(profile) if profile is not None else None

    def _start_load_thread(self, worker, name: str) -> None:
        """Run an import off the UI thread, but keep it joinable.

        The import is what puts profiles on disk. A daemon thread that is still
        decoding when the window closes takes the whole import with it, and the
        next launch comes up with nothing, so the thread is remembered and
        joined at shutdown.
        """
        thread = threading.Thread(target=worker, daemon=True, name=name)
        self._load_threads.append(thread)
        thread.start()

    def _wait_for_imports(self, timeout: float = 3.0) -> None:
        """Let an import that is already running finish and save."""
        for thread in list(self._load_threads):
            if thread.is_alive():
                thread.join(timeout=timeout)
        self._load_threads = [thread for thread in self._load_threads if thread.is_alive()]

    def _persist(self) -> None:
        """Save the profile list before returning; never fatal.

        This used to run on a daemon thread. A daemon thread is killed with the
        process, so a save that had not run yet was lost when the window closed,
        and the next launch found nothing: the import had happened in memory and
        never reached the disk. The write is a few milliseconds, so it happens
        here, where nothing can exit in the middle of it.
        """
        profiles = list(self.profiles)
        settings = dict(self._settings)
        deleted = tuple(self._deletions)
        try:
            storage.save_state_merged(settings=settings, profiles=profiles, deleted_keys=deleted)
        except Exception as exc:
            self.log_line(f"could not save the profile list: {exc}")
            return
        for key in deleted:
            self._deletions.discard(key)

    def set_profiles(self, profiles: list[ConnectionProfile], selected: int = 0) -> None:
        self.profiles = list(profiles)
        self.selected = selected if profiles else -1
        self._remember_selection()
        self._emit(self.profiles_changed)
        if not self.is_active():
            self._emit(self.ready, facts_line(self.current()))
        # Replacing the list is a change like any other. Without this, a caller
        # that set the list wholesale left nothing on disk and the next launch
        # came up empty.
        self._persist()

    def current(self) -> ConnectionProfile | None:
        if 0 <= self.selected < len(self.profiles):
            return self.profiles[self.selected]
        return None

    def select(self, index: int) -> None:
        if 0 <= index < len(self.profiles):
            self.selected = index
            self._remember_selection()
            self._emit(self.profiles_changed)
            if not self.is_active():
                self._emit(self.ready, facts_line(self.current()))
            self._persist()

    def add_profiles(self, incoming: list[ConnectionProfile]) -> int:
        """Merge new profiles, keeping the current selection stable."""
        existing = {self._key(p) for p in self.profiles}
        added = 0
        for profile in incoming:
            if self._key(profile) in existing:
                continue
            self.profiles.append(profile)
            existing.add(self._key(profile))
            added += 1
        if added:
            self.selected = len(self.profiles) - added
            self._remember_selection()
            self._emit(self.profiles_changed)
            # Importing a config while the tunnel is up must not repaint the
            # status as idle: the tunnel is still running.
            if not self.is_active():
                self._emit(self.ready, facts_line(self.current()))
            self._persist()
        return added

    @staticmethod
    def _key(profile: ConnectionProfile) -> str:
        """What makes two profiles the same config.

        The full identity, not the server: two HTTP Custom configs point at the
        same host with different payloads, and keying on the server alone merged
        them and threw the second away while reporting only the first as added.
        """
        return storage.profile_key(profile)

    def can_delete(self) -> bool:
        """Whether the selected config may be deleted right now.

        Not while a tunnel is up: the tunnel is running on that config's
        connector, and removing the row underneath it would leave a live tunnel
        with nothing on screen to explain it.
        """
        return self.current() is not None and not self.is_active()

    def delete_current(self) -> ConnectionProfile | None:
        """Forget the selected config. Returns the profile that was deleted.

        Only the app's own copy goes: a profile is stored in the app's state,
        never as a path to the file it came from, so the config file the user
        dragged in is untouched by design. The deletion is tombstoned on save so
        a merge with the state on disk cannot bring it back.
        """
        profile = self.current()
        if profile is None:
            return None
        if self.is_active():
            self.log_line("not deleting a config while the tunnel is up; disconnect first")
            return None
        key = storage.profile_key(profile)
        index = self.selected
        del self.profiles[index]
        self._deletions.add(key)
        self.selected = min(index, len(self.profiles) - 1) if self.profiles else -1
        self._remember_selection()
        self._emit(self.profiles_changed)
        self._emit(self.ready, facts_line(self.current()))
        self._persist()
        self.log_line(f"deleted the config {profile.name!r}; the file it was imported from is untouched")
        return profile

    def delete_profiles(self, profiles: list[ConnectionProfile]) -> int:
        """Forget these configs, the way delete_current forgets one.

        The tunnel's own config cannot be deleted while it is up: the connector
        is running on it. Each removal is tombstoned, so a merge with the state
        on disk cannot bring it back.
        """
        if self.is_active():
            self.log_line("not deleting configs while the tunnel is up; disconnect first")
            return 0
        doomed = {storage.profile_key(profile) for profile in profiles}
        remaining = [profile for profile in self.profiles
                     if storage.profile_key(profile) not in doomed]
        removed = len(self.profiles) - len(remaining)
        if not removed:
            return 0
        self.profiles = remaining
        self._deletions |= doomed
        self.selected = min(self.selected, len(self.profiles) - 1) if self.profiles else -1
        self._remember_selection()
        self._emit(self.profiles_changed)
        self._emit(self.ready, facts_line(self.current()))
        self._persist()
        self.log_line(f"deleted {removed} config(s); the files they came from are untouched")
        return removed

    def sort_profiles(self, key: str, *, pings: dict[str, float | None] | None = None) -> None:
        """Reorder the list: by name, protocol, or last ping (dead ones last)."""
        current = self.current()
        pings = pings or {}
        if key == "ping":
            self.profiles.sort(key=lambda profile: (
                pings.get(storage.profile_key(profile)) is None,
                pings.get(storage.profile_key(profile)) or 0.0,
                profile.name.lower(),
            ))
        elif key == "protocol":
            self.profiles.sort(key=lambda profile: (profile.kind.value, profile.name.lower()))
        else:
            self.profiles.sort(key=lambda profile: profile.name.lower())
        if current is not None and current in self.profiles:
            self.selected = self.profiles.index(current)
        self._remember_selection()
        self._emit(self.profiles_changed)
        self._persist()

    #: A config is text - a share link, a small JSON object, or an encrypted
    #: blob. Anything this large is not one, and reading it whole to find that
    #: out only freezes the window for as long as the decode takes.
    MAX_CONFIG_BYTES = 8 * 1024 * 1024

    def load_files(self, paths: list[str], *, passphrase: str | None = None) -> None:
        """Parse config files off the UI thread (the codec is the entry point).

        A locked config does not fail here: it is reported through
        :attr:`needs_passphrase` so the window can ask, and the same path comes
        back with ``passphrase`` set. A passphrase that does not open it is
        reported through :attr:`passphrase_rejected`.
        """

        def worker() -> None:
            loaded: list[ConnectionProfile] = []
            # A locked file and a wrong passphrase are not "could not read this":
            # each one has its own way forward, so they are kept apart.
            locked: list[tuple[str, str, str]] = []
            rejected: list[tuple[str, str, str]] = []
            # The last thing that went wrong, so a file that produced nothing can
            # say why on screen instead of only in the log window.
            problem = ""
            for path in paths:
                # basename, not a "/" split: a path that arrived from Explorer on
                # Windows is separated by backslashes.
                name = os.path.basename(path)
                try:
                    with open(path, "rb") as handle:
                        # One byte past the limit is enough to know it is over it,
                        # and works for a pipe or a file that grew since stat().
                        data = handle.read(self.MAX_CONFIG_BYTES + 1)
                except OSError as exc:
                    problem = f"{name}: {exc}"
                    self.log_line(f"could not read {path}: {exc}")
                    continue
                if len(data) > self.MAX_CONFIG_BYTES:
                    problem = (f"{name}: larger than {self.MAX_CONFIG_BYTES // (1024 * 1024)} MB, "
                               "which is too big to be a config; nothing was imported")
                    self.log_line(problem)
                    continue
                try:
                    result = load_from_bytes(data, filename=name, passphrase=passphrase)
                except PassphraseRequired as exc:
                    locked.append((path, name, str(exc)))
                    self.log_line(f"{name}: locked, its passphrase is needed")
                    continue
                except PassphraseRejected as exc:
                    rejected.append((path, name, str(exc)))
                    self.log_line(f"{name}: {exc}")
                    continue
                except Exception as exc:
                    problem = f"{name}: {exc}"
                    self.log_line(f"{name}: {exc}")
                    continue
                loaded.extend(result.profiles)
                self.log_line(f"decoded {name} as {result.source_label}: "
                              f"{len(result.profiles)} profile(s)")
                for warning in result.warnings:
                    self.log_line(f"warning: {warning}")
            if loaded:
                added = self.add_profiles(loaded)
                self.log_line(f"{added} new profile(s) added, {len(self.profiles)} loaded")
            if locked:
                path, name, _reason = locked[0]
                self.needs_passphrase.emit(path, name)
                return
            if rejected:
                self.passphrase_rejected.emit(*rejected[0])
                return
            if not loaded:
                reason = problem or "nothing in that file that TunnelConnect can use"
                self.log_line(reason)
                self.load_failed.emit(reason)

        self._start_load_thread(worker, "tunnelconnect-load")

    def load_text(self, text: str) -> None:
        from tunnelconnect.loader import load_from_text

        def worker() -> None:
            try:
                result = load_from_text(text)
            except Exception as exc:
                self.log_line(f"pasted config: {exc}")
                return
            added = self.add_profiles(result.profiles)
            self.log_line(f"decoded pasted text as {result.source_label}: {added} new profile(s)")

        self._start_load_thread(worker, "tunnelconnect-load-text")

    # -- state ---------------------------------------------------------------

    def is_active(self) -> bool:
        """Whether the app is holding the tunnel: connecting, up, or coming back."""
        return self._busy or self._connector is not None or self._retrying

    def log_line(self, message: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        entry = f"{stamp}  {message}"
        self._log_history.append(entry)
        self._emit(self.log, entry)

    @property
    def log_history(self) -> list[str]:
        return list(self._log_history)

    def _emit(self, signal, *args) -> None:
        """Emit from a worker thread, tolerating a window that has already gone."""
        try:
            signal.emit(*args)
        except RuntimeError:  # the Qt object was deleted while a worker was running
            pass

    # -- startup -------------------------------------------------------------

    def start_privileges_at_launch(self):
        """Ask for privileges at launch where the platform wants it there.

        Windows elevates the helper now, so the window stays unelevated and the
        first connect does not prompt. Linux does nothing here.
        """
        from tunnelconnect.qt.privilege import start_privileges_at_launch

        startup = start_privileges_at_launch(self._privileged)
        if startup.blocked_reason:
            self.blocked_reason = startup.blocked_reason
            self.log_line(f"privileges: {startup.detail}")
        else:
            self.log_line(f"privileges: {startup.detail}")
        return startup


    def reclaim_leftovers(self) -> None:
        """Report what routing needs, and clear a stale TUN device if we can."""

        def worker() -> None:
            removed, detail = remove_stale_interface()
            if detail:
                self.log_line(detail if removed else f"tun: {detail}")
            # What a crash may have left behind outside this app's own files.
            # The two steps that need root are the helper's, so they are skipped
            # here.
            from tunnelconnect import systemstate  # noqa: PLC0415 - not needed at import

            for step in systemstate.recover(system=False):
                if step.changed:
                    self.log_line(f"recovered: {step.name}: {step.detail}")
            warning = leftover_warning()
            if warning:
                self.log_line(warning)
            missing = missing_prerequisites()
            if missing:
                self.log_line("routing: full device is not ready here — "
                              + "; ".join(f"{item.short}: {item.detail}" for item in missing))
            else:
                self.log_line("routing: full-device mode is available here; every application will go through the tunnel once it is up")

        threading.Thread(target=worker, daemon=True, name="tunnelconnect-reclaim").start()

    def _endpoint_bootstrap(self, profile: ConnectionProfile) -> dict[str, str]:
        """Resolve the tunnel endpoint's own name once, before the tunnel exists.

        This is the one lookup that cannot happen inside the tunnel: the core
        needs the address of the server in order to build the tunnel it would
        otherwise ask the tunnel to resolve. The answer is pinned in the tunnel's
        own resolver for that one name, with a short TTL, so the core asking for
        the server gets it without a round trip through a tunnel that is not up.
        """
        name = (profile.connect_host or "").strip()
        if not name:
            return {}
        try:
            socket.inet_aton(name)
            return {}
        except OSError:
            pass
        # The system resolver first; DoH on 443 when it cannot answer. The name
        # the config wrote is what the core dials, what the handshake carries and
        # what the transport sends - only the address behind it is found here.
        system = doh_bootstrap.system_address(name, profile.connect_port or 443)
        address = system or doh_bootstrap.doh_address(name)
        if not address:
            self.log_line(
                f"dns: the tunnel endpoint {name} did not resolve outside the tunnel, and DoH had no "
                "answer for it either"
            )
            return {}
        if system:
            self.log_line(
                f"dns: the tunnel endpoint {name} resolves to {address} outside the tunnel; that one "
                "lookup is the endpoint itself"
            )
        else:
            self.log_line(
                f"dns: this machine's resolver did not answer for the tunnel endpoint {name}, so its "
                f"address ({address}) came from DoH on 443; the name the config wrote is unchanged"
            )
        return {name: address}

    # -- connect / disconnect ------------------------------------------------

    def toggle(self) -> None:
        if self._connector is not None or self._busy or self._retrying:
            self.disconnect()
        else:
            self.connect()

    def connect(self) -> None:
        if self.blocked_reason:
            self._emit(self.failed, "needs elevation", self.blocked_reason)
            self.log_line(f"connect refused: {self.blocked_reason}")
            return
        profile = self.current()
        if profile is None:
            self._emit(self.failed, "no profile", "drag a config file onto the window to load a profile")
            return
        if self.is_active():
            return
        self._session += 1
        session = self._session
        self._set_busy(True)
        threading.Thread(target=self._run_connect, args=(session, profile), daemon=True,
                         name="tunnelconnect-connect").start()

    def disconnect(self) -> None:
        if not self.is_active():
            return
        # A retry waiting out its delay stops here: the person pressing
        # Disconnect outranks anything the app decided to do on its own.
        self._retry_cancel.set()
        self._retrying = False
        self._session += 1
        session = self._session
        self._set_busy(True)
        self._emit(self.stage, "disconnecting")
        threading.Thread(target=self._run_disconnect, args=(session,), daemon=True,
                         name="tunnelconnect-disconnect").start()

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self._emit(self.busy_changed, busy)

    def _run_connect(self, session: int, profile: ConnectionProfile, *, resume: bool = False) -> None:
        """Connect, and keep trying while a retry could plausibly help.

        ``resume`` is a drop that happened with the tunnel already up: the
        attempt count and the window carry on from where they were, so a tunnel
        that flaps cannot retry forever by starting its clock again each time.
        """
        if not resume:
            self._retry_attempt = 0
        try:
            while True:
                error = self._connect_once(session, profile)
                if error is None or session != self._session:
                    return
                if not self._retry_after(session, error):
                    return
        finally:
            self._retrying = False

    def _connect_once(self, session: int, profile: ConnectionProfile) -> ConnectError | None:
        """One attempt. Returns the failure, or None when the tunnel is up."""
        try:
            # Which build this is, once per run: every pre-release asset carries
            # the same filename, so without this a log cannot be tied to one.
            global _BUILD_LINE_LOGGED
            if not _BUILD_LINE_LOGGED:
                _BUILD_LINE_LOGGED = True
                self.log_line(build_info.describe())
            # Cheapest, most specific failure first: a missing core is a property
            # of the profile, not of the machine.
            ok, message = check_profile_dependencies(profile)
            if not ok:
                raise classify_failure(profile, message)

            missing = missing_prerequisites()
            if missing:
                first = missing[0]
                raise ConnectError(first.short, first.detail)
            self.log_line("routing: full device; every application will go through the tunnel once it is up")
            self.log_line(f"diagnostics for this attempt go to {self._privileged.directory}")

            if self._tunnel_up:
                # A retry starts a new connector, and a connector picks its own
                # port: the tunnel from the previous attempt points at the old
                # one. Left up, it carries nothing while looking healthy - the
                # health check then blames DNS, and sing-box logs "connection
                # refused" per connection. Take it down before the new connector
                # exists, so no attempt can inherit the previous port.
                self.log_line("stopping the tunnel from the previous attempt: its connector is gone")
                self._privileged.stop_tunnel()
                self._tunnel_up = False
            self._emit(self.stage, f"handshake · {endpoint_label(profile)}")
            bootstrap = self._endpoint_bootstrap(profile)
            connector = create_connector(
                profile,
                local_port=0,
                on_log=lambda line: self.log_line(line),
                on_status=lambda status, detail: self._on_connector_status(status, detail),
                auto_retry=True,
                artifact_dir=self._privileged.directory,
                # Windows only, and only when the name was resolved: the routed
                # device cannot resolve the endpoint's own name there.
                endpoint_address=bootstrap.get(profile.connect_host, ""),
            )
            self._connector = connector
            self._endpoint = None
            self._connector_error = ""
            self._endpoint_event = threading.Event()
            connector.start()
            endpoint = self._await_endpoint(session, timeout=45.0)
            if session != self._session:
                return None
            if endpoint is None:
                raise ConnectError("no endpoint", "the connector never reported a local endpoint")
            host, port = endpoint
            self._endpoint = endpoint
            self.log_line(f"connector is up at {host}:{port}")
            # "Up" so far means the connector's listener exists, which for a
            # lazily dialling core says nothing about whether its server can be
            # reached. Once the TUN's routes go in, that question gets a
            # different answer, so it is asked now, through the connector, and
            # the tunnel does not take the route until it answers.
            self.log_line(
                f"checking the connector can reach {endpoint_label(profile)} before the tunnel takes the route"
            )
            unreachable = connector.verify_upstream()
            if session != self._session:
                return None
            if unreachable is not None:
                raise ConnectError(
                    "connector cannot reach its server",
                    f"the connector is listening on 127.0.0.1:{port} but could not reach "
                    f"{profile.connect_host}:{profile.connect_port} through it: {unreachable}",
                )

            self._emit(self.stage, "permission")
            self._privileged.ensure_started()

            self._emit(self.stage, full_device_stage())
            config_resolvers = dns_chain.plain_resolvers(getattr(profile, "dns_server", ""))
            if getattr(profile, "dns_server", "") and not config_resolvers:
                self.log_line(
                    f"dns: the config's resolver {profile.dns_server} is not a plain address, so it stays on "
                    "the tunnel's own chain instead of the system resolver"
                )
            elif config_resolvers:
                self.log_line("dns: using the resolver this config names: " + ", ".join(config_resolvers))
            detail = self._privileged.start_tunnel(
                interface=TUN_INTERFACE,
                upstream_host=host,
                upstream_port=port,
                upstream_supports_udp=profile_supports_udp(profile),
                endpoints=self._kill_switch_endpoints(profile, extra=tuple(bootstrap.values())),
                generation=session,
                dns_server=getattr(profile, "dns_server", "") or "",
                bootstrap=bootstrap,
                resolvers=config_resolvers,
                **self._routing_for_job(profile),
            )
            if session != self._session:
                self._privileged.stop_tunnel(generation=session)
                return None
            self._interface = self._privileged.tunnel_interface or TUN_INTERFACE
            self._tunnel_up = True
            self.log_line(f"tunnel is up: {detail}")

            self._emit(self.stage, "health")
            health = check_through_tun(interface=self._interface)
            if session != self._session:
                self._privileged.stop_tunnel(generation=session)
                return None
            if not health.ok and health.category not in _STRUCTURAL_FAILURES:
                # One probe that did not pass is not a verdict on the tunnel.
                self.log_line(f"health check did not pass ({health.detail}); asking again once")
                time.sleep(2.0)
                if session != self._session:
                    self._privileged.stop_tunnel(generation=session)
                    return None
                health = check_through_tun(interface=self._interface)
                if session != self._session:
                    self._privileged.stop_tunnel(generation=session)
                    return None
            if not health.ok:
                resolver_only = resolver_only_failure(health)
                if not resolver_only:
                    raise classify_failure(profile, health.detail)
                # The tunnel is up and passing traffic; what is not working is
                # the resolver. Tearing that down would take a working tunnel
                # away, and retrying would hammer the same broken resolver, so
                # this is a state to sit in and say plainly what is broken.
                self._retry_attempt = 0
                self._retrying = False
                self._degraded = True
                self._degraded_detail = resolver_only
                self.log_line(f"resolver unavailable: {resolver_only}")
                self._emit(self.degraded, resolver_only)
                self._set_busy(False)
                self._start_monitor(session, profile)
                return None
            self._degraded = False
            self._degraded_detail = ""
            self.log_line(health.detail)
            # Up: the next drop starts its own count again.
            self._retry_attempt = 0
            self._retrying = False
            self._emit(self.connected, float(health.latency_ms or 0.0))
            self._set_busy(False)
            self._start_monitor(session, profile)
            return None
        except (ConnectError, PrivilegeError) as exc:
            self.log_line(f"error: {exc.reason}")
            if session != self._session:
                return None
            self._stop_connector()
            return ConnectError(exc.short, exc.reason)
        except Exception as exc:
            self.log_line(f"error: {exc}")
            if session != self._session:
                return None
            self._stop_connector()
            return classify_failure(profile, str(exc))

    def _retry_after(self, session: int, error: ConnectError) -> bool:
        """Wait out the backoff, then say whether another attempt should run.

        The tunnel's rules stay up for the whole wait: a retry that took them
        down would put the machine on its normal link with the tunnel's DNS
        still set, which is the leak this app exists to prevent. There is no
        attempt limit, so the only ways out are the tunnel coming up, a failure
        a retry cannot fix, or the person pressing Disconnect.
        """
        if not retry.worth_retrying(error.short, error.reason):
            self.log_line(f"not retrying: {error.short} is not something a retry can fix")
            self._give_up(error)
            return False
        self._retry_attempt += 1
        delay = retry.delay_for(self._retry_attempt)
        self._retry_cancel.clear()
        self._retrying = True
        self.log_line(
            f"reconnecting in {delay:.0f}s (attempt {self._retry_attempt}): {error.short} - {error.reason}"
        )
        self._emit(self.reconnecting, self._retry_attempt, error.reason or error.short)
        if self._retry_cancel.wait(delay) or session != self._session:
            self._retrying = False
            return False
        # Still retrying while the next attempt runs: the window has to keep
        # showing the way out, not flip back to Ready between two attempts.
        return True

    def _give_up(self, error: ConnectError) -> None:
        """Stop, because another attempt cannot fix this one.

        Not a give-up timer: this is reached only for a failure a retry cannot
        change, and the machine is handed back its normal internet rather than
        left with the rules up and no way out.
        """
        self._retrying = False
        self._teardown()
        self._emit(self.failed, error.short, error.reason)
        self._set_busy(False)

    def _run_disconnect(self, session: int) -> None:
        try:
            self._teardown()
        finally:
            if session == self._session:
                self._emit(self.ready, facts_line(self.current()))
                self._set_busy(False)
                self.log_line("disconnected")

    # -- connector plumbing ---------------------------------------------------

    def _on_connector_status(self, status: ConnectorStatus, detail: str) -> None:
        if status is ConnectorStatus.CONNECTED:
            host, _, port_text = detail.rpartition(":")
            if port_text.isdigit():
                self._endpoint = (host, int(port_text))
                self._endpoint_event.set()
        elif status is ConnectorStatus.ERROR:
            self._connector_error = detail
            self._endpoint_event.set()

    def _await_endpoint(self, session: int, timeout: float) -> tuple[str, int] | None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if session != self._session:
                return None
            if self._endpoint_event.wait(0.1):
                if self._endpoint is not None:
                    return self._endpoint
                raise classify_failure(self.current(), self._connector_error)
        return None

    def _routing_for_job(self, profile: ConnectionProfile) -> dict[str, object]:
        """The profile's own routing, for the full-device config.

        Full-device mode used to build its own table, so the same config split
        traffic one way in proxy mode and another way with the device routed.
        The rules are carried across as the profile wrote them and translated on
        the privileged side, which is where the sing-box config is built.
        """
        core = profile.core_config if isinstance(profile.core_config, dict) else {}
        route = core.get("routing") if isinstance(core.get("routing"), dict) else {}
        raw_rules = route.get("rules")
        rules = (
            [rule for rule in raw_rules if isinstance(rule, dict)]
            if isinstance(raw_rules, list)
            else []
        )
        outbounds = core.get("outbounds") if isinstance(core.get("outbounds"), list) else []
        selected = profile.outbound if isinstance(profile.outbound, dict) else {}
        tag = selected.get("tag")
        known = [
            item.get("tag")
            for item in outbounds
            if isinstance(item, dict) and isinstance(item.get("tag"), str) and item.get("tag")
        ]
        blackholes = [
            item.get("tag")
            for item in outbounds
            if isinstance(item, dict)
            and item.get("protocol") == "blackhole"
            and isinstance(item.get("tag"), str)
            and item.get("tag")
        ]
        return {
            "routing_rules": rules,
            "tunnel_tag": tag if isinstance(tag, str) and tag else "proxy-out",
            "blackhole_tags": blackholes,
            "known_tags": known,
        }

    def _kill_switch_endpoints(self, profile: ConnectionProfile, extra: tuple[str, ...] = ()) -> list[tuple[str, int]]:
        """The connector's own upstream addresses, which must stay reachable.

        The connector pins one address when it dials, and a fresh lookup here can
        return a different member of the same rotation: a deny-by-default table
        that only listed the new answer cut the connection the connector was
        already using, which reads as the peer resetting it. Both go in, and the
        list is logged so a reset right after install can be traced.
        """
        # The same lookup every other caller gets: the machine's resolver first,
        # DoH on 443 when it cannot answer. Raising here on a blocked lookup
        # would undo the bootstrap that just succeeded.
        addresses = set(
            doh_bootstrap.resolve_all(profile.connect_host, port=profile.connect_port or 443)
        )
        # The address the tunnel's own resolver will hand the core for this name.
        # It is pinned for the session, so the rules and the answer cannot drift
        # apart: a deny-by-default table that did not list it would cut the
        # tunnel's own connection.
        addresses.update(str(item) for item in extra if str(item).strip())
        pinned = self._connector.upstream_address if self._connector is not None else ""
        if pinned:
            addresses.add(pinned)
        if not addresses:
            raise ConnectError("cannot resolve", f"could not resolve {profile.connect_host}")
        ordered = sorted(addresses)
        self.log_line(
            f"kill switch keeps the connector endpoint reachable: {', '.join(ordered)}:{profile.connect_port}"
        )
        return [(address, profile.connect_port) for address in ordered]

    def _teardown(self) -> None:
        """Tunnel and rules down first, then the connector under them."""
        self._stop_monitor()
        self._interface = TUN_INTERFACE
        self._degraded = False
        self._degraded_detail = ""
        was_up, self._tunnel_up = self._tunnel_up, False
        detail = self._privileged.stop_tunnel()
        if was_up:
            self.log_line(f"tunnel down: {detail or 'the tunnel is down'}")
        elif detail:
            # Nothing was up, so nothing came down. Saying "tunnel down" here
            # read as a teardown of a tunnel the log had just reported starting.
            self.log_line(f"nothing to tear down: {detail}")
        self._stop_connector_process()

    def _stop_connector(self) -> None:
        """Drop the connector but leave the tunnel and its rules where they are.

        A retry needs that: the rules come off only when the app stops trying,
        so a drop never leaves a window of traffic outside the tunnel.
        """
        self._stop_monitor()
        self._stop_connector_process()

    def _stop_connector_process(self) -> None:
        connector, self._connector = self._connector, None
        if connector is not None:
            try:
                connector.stop()
            except Exception as exc:
                self.log_line(f"connector stop error: {exc}")
        self._endpoint = None

    # -- health ---------------------------------------------------------------

    def _start_monitor(self, session: int, profile: ConnectionProfile) -> None:
        self._stop_monitor()
        self._monitor_stop = threading.Event()
        stop = self._monitor_stop

        strikes = 0

        def worker() -> None:
            nonlocal strikes
            while not stop.wait(20.0):
                if session != self._session:
                    return
                if not self._privileged.running():
                    # The tunnel lived in the helper. It is gone, so nothing is
                    # routed any more; say that instead of showing Connected.
                    error = ConnectError(
                        "helper exited",
                        "the privileged helper stopped, so the tunnel went down with it; DNS may be left "
                        "pointing at the tunnel's resolver until the next connect puts it back",
                    )
                    self.log_line("health check skipped: the privileged helper is gone")
                    self._stop_connector()
                    if session == self._session:
                        threading.Thread(
                            target=self._run_connect, args=(session, profile),
                            kwargs={"resume": True}, daemon=True,
                            name="tunnelconnect-retry",
                        ).start()
                    return
                health = check_through_tun(interface=self._interface)
                if session != self._session:
                    return
                if health.ok:
                    strikes = 0
                    if self._degraded:
                        self._degraded = False
                        self._degraded_detail = ""
                        self.log_line("the resolver is answering again; the tunnel was up the whole time")
                    self._emit(self.connected, float(health.latency_ms or 0.0))
                    continue
                if resolver_only_failure(health):
                    # The tunnel is up and the resolver is not. Stay in the
                    # degraded state and say it once per change: a working
                    # tunnel must not be torn down because DNS is broken, and
                    # retrying underneath him is the "connecting" trap again.
                    strikes = 0
                    if not self._degraded or health.detail != self._degraded_detail:
                        self._degraded = True
                        self._degraded_detail = health.detail
                        self.log_line(f"resolver unavailable: {health.detail}")
                        self._emit(self.degraded, health.detail)
                    continue
                strikes += 1
                structural = health.category in _STRUCTURAL_FAILURES
                if not structural and strikes < 2:
                    # A single unanswered probe can be a dropped packet, not a
                    # dead tunnel. Say so and ask again on the next round.
                    self.log_line(f"health check did not pass ({health.detail}); checking again before tearing down")
                    continue
                error = classify_failure(profile, health.detail)
                self.log_line(f"health check failed: {health.detail}")
                self._stop_connector()
                if session == self._session:
                    # Back to the attempt loop, which owns the backoff, the
                    # window and the decision to stop trying.
                    threading.Thread(
                        target=self._run_connect, args=(session, profile),
                        kwargs={"resume": True}, daemon=True,
                        name="tunnelconnect-retry",
                    ).start()
                return

        self._monitor_thread = threading.Thread(target=worker, daemon=True, name="tunnelconnect-health")
        self._monitor_thread.start()

    def _stop_monitor(self) -> None:
        self._monitor_stop.set()
        thread = self._monitor_thread
        self._monitor_thread = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=1.0)

    # -- shutdown -------------------------------------------------------------

    def shutdown(self) -> None:
        """Blocking teardown for app exit: leave no rules and no interface behind."""
        # An import still decoding would be lost with the process, and with it
        # every profile it had not saved yet.
        self._wait_for_imports()
        self._retry_cancel.set()
        self._retrying = False
        self._session += 1
        if self.is_active():
            self._teardown()
        self._privileged.quit()
        self._set_busy(False)
