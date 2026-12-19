"""Small, permission-restricted JSON store for app settings and profile history.

Saves are merge-aware: ``save_state_merged`` re-reads the on-disk state and
keeps profiles this process never had (added by a second instance or an
external editor of state.json), drops profiles that vanished from disk
(deleted externally), and never resurrects profiles deleted in the UI
(deletions are recorded as bounded tombstones keyed like
:func:`profile_key`). A cross-process advisory lock keeps the
read-merge-write cycle atomic between instances on POSIX; Windows has no
``fcntl``, so there the lock is in-process only and the single-instance guard is
what keeps two windows apart.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import tempfile
import threading
import time
from collections.abc import Iterable
from dataclasses import asdict
from pathlib import Path
from typing import Any

from tunnelconnect.profile import ConnectionKind, ConnectionProfile

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

_APP_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "tunnelconnect"
_STATE_PATH = _APP_DIR / "state.json"
_STATE_VERSION = 1
_MAX_TOMBSTONES = 500

_THREAD_LOCK = threading.Lock()


def profile_key(profile: ConnectionProfile) -> str:
    """Stable identity used for deduplication, merging, and tombstones.

    Everything that changes what the connector does belongs in here. The payload
    and the SSH credentials do: an HTTP Custom config is a server *plus* a
    payload, so two of them against one server are two configs. Keying on the
    server alone merged them and dropped the second without a word.
    """
    values = (
        profile.kind.value,
        profile.connect_host,
        str(profile.connect_port),
        profile.ssh_host,
        str(profile.ssh_port),
        profile.username,
        profile.password or "",
        profile.private_key,
        profile.payload,
        profile.uuid,
        profile.password_trojan,
        profile.network,
        profile.path,
        profile.host_header,
        str(profile.tls),
        profile.sni,
        # The core config is what the connector will actually run. Two profiles
        # that differ only there - one verifying the server's certificate and one
        # not, say - are two configs, and merging them silently kept whichever
        # arrived first.
        _core_config_digest(profile.core_config),
    )
    return "|".join(values)


def _core_config_digest(core_config: object) -> str:
    """A stable digest of a profile's core config, empty when it has none."""
    if not core_config:
        return ""
    try:
        payload = json.dumps(core_config, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return repr(core_config)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def legacy_profile_key(profile: ConnectionProfile) -> str:
    """The identity older builds wrote, kept so their tombstones still match."""
    values = (
        profile.kind.value,
        profile.connect_host,
        str(profile.connect_port),
        profile.ssh_host,
        str(profile.ssh_port),
        profile.username,
        profile.uuid,
        profile.password_trojan,
        profile.network,
        profile.path,
        profile.host_header,
        str(profile.tls),
        profile.sni,
    )
    return "|".join(values)


def profile_keys(profile: ConnectionProfile) -> tuple[str, str]:
    """Both forms of this profile's key: the current one and the older one."""
    return (profile_key(profile), legacy_profile_key(profile))


# Backward-compatible alias for older callers of the private name.
_profile_key = profile_key


def deduplicate_profiles(profiles: list[ConnectionProfile]) -> tuple[list[ConnectionProfile], int]:
    """Return profiles in original order and count exact connection duplicates."""
    unique: list[ConnectionProfile] = []
    seen: set[str] = set()
    duplicates = 0
    for profile in profiles:
        key = _profile_key(profile)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        unique.append(profile)
    return unique, duplicates


def _to_jsonable(profile: ConnectionProfile) -> dict[str, Any]:
    data = asdict(profile)
    data["kind"] = profile.kind.value
    return data


def _from_jsonable(data: dict[str, Any]) -> ConnectionProfile:
    values = dict(data)
    values["kind"] = ConnectionKind(values["kind"])
    return ConnectionProfile(**values)


#: The marker a profile bundle carries, so importing one is not a guess.
BUNDLE_MARKER = "tunnelconnect.profiles"


def profiles_to_bundle(profiles: list[ConnectionProfile]) -> dict[str, Any]:
    """A profile bundle: the app's own profiles, in the app's own shape.

    Share links cannot carry everything a profile can hold (an SSH payload, a
    jump host), so the manager exports what the app actually stores rather than
    something lossier that happens to look standard.
    """
    return {
        "schema": BUNDLE_MARKER,
        "version": _STATE_VERSION,
        "profiles": [_to_jsonable(profile) for profile in profiles],
    }


def profiles_from_bundle(payload: Any) -> list[ConnectionProfile]:
    """The profiles in a bundle, skipping any entry this build cannot read."""
    if not isinstance(payload, dict) or payload.get("schema") != BUNDLE_MARKER:
        return []
    items = payload.get("profiles")
    if not isinstance(items, list):
        return []
    profiles: list[ConnectionProfile] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        try:
            profiles.append(_from_jsonable(item))
        except (KeyError, TypeError, ValueError):
            continue
    return profiles


def load_state() -> dict[str, Any]:
    empty: dict[str, Any] = {"version": _STATE_VERSION, "settings": {}, "profiles": [], "deleted": []}
    try:
        payload = json.loads(_STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return empty
    if not isinstance(payload, dict):
        return empty
    settings = payload.get("settings")
    profiles = payload.get("profiles")
    deleted = payload.get("deleted")
    return {
        "version": payload.get("version", 0),
        "settings": settings if isinstance(settings, dict) else {},
        "profiles": profiles if isinstance(profiles, list) else [],
        "deleted": [item for item in deleted if isinstance(item, str)] if isinstance(deleted, list) else [],
    }


def _profiles_from_state(state: dict[str, Any]) -> list[ConnectionProfile]:
    profiles: list[ConnectionProfile] = []
    for item in state.get("profiles", []):
        try:
            profiles.append(_from_jsonable(item))
        except (KeyError, TypeError, ValueError):
            continue
    return profiles


@contextlib.contextmanager
def _exclusive_lock():
    """Serialize read-merge-write cycles across threads and instances."""
    with _THREAD_LOCK:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        handle = open(_APP_DIR / "state.lock", "w")
        try:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            handle.close()


#: A rename over the state file is retried this many times, this far apart. On
#: Windows a rename fails while another process has the target open, and the
#: ones that do that here are not ours: a virus scanner reading the file it just
#: saw written, or a backup agent. The temporary file is complete before the
#: rename, so a retry costs a few milliseconds and losing the write costs the
#: whole profile list.
_REPLACE_ATTEMPTS = 6
_REPLACE_DELAY_SECONDS = 0.05


def _replace_with_retry(temporary: str, target: Path) -> None:
    """``os.replace``, waiting out a momentary lock on the target."""
    for attempt in range(_REPLACE_ATTEMPTS):
        try:
            os.replace(temporary, target)
            return
        except PermissionError:
            if attempt == _REPLACE_ATTEMPTS - 1:
                raise
            time.sleep(_REPLACE_DELAY_SECONDS)


def _write_state(*, settings: dict[str, Any], profiles: list[ConnectionProfile], deleted: list[str]) -> None:
    payload = {
        "version": _STATE_VERSION,
        "settings": settings,
        "profiles": [_to_jsonable(profile) for profile in profiles],
        "deleted": deleted,
    }
    fd, temporary = tempfile.mkstemp(prefix="state-", suffix=".json", dir=_APP_DIR)
    try:
        if hasattr(os, "fchmod"):
            # Unix: the state file carries profile credentials, so it is 0600
            # from the moment it exists rather than after a rename. Windows has
            # no fchmod at all, and an unguarded call here raised on every save,
            # which lost the whole profile list on every launch there.
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
        _replace_with_retry(temporary, _STATE_PATH)
    finally:
        Path(temporary).unlink(missing_ok=True)


def save_state(*, settings: dict[str, Any], profiles: list[ConnectionProfile]) -> None:
    """Full-overwrite save (legacy shape; prefer :func:`save_state_merged`)."""
    with _exclusive_lock():
        _write_state(settings=settings, profiles=profiles, deleted=[])


def save_state_merged(
    *,
    settings: dict[str, Any],
    profiles: list[ConnectionProfile],
    deleted_keys: Iterable[str] = (),
    known_keys: set[str] | None = None,
) -> list[ConnectionProfile]:
    """Merge ``profiles`` with what is currently on disk and persist the result.

    Merge rules, in order:

    1. In-memory profiles win over same-key disk copies (fresh edits).
    2. Profiles tombstoned here or on disk are dropped and stay dropped.
    3. When ``known_keys`` is given, an in-memory profile that used to be on
       disk but is now missing there was deleted externally (editor/other
       instance) and is dropped + tombstoned as well.
    4. Disk-only profiles not covered by a tombstone are additions from
       elsewhere and are appended.

    Args:
        settings: Settings to persist as-is (last writer wins).
        profiles: This process's current profile list.
        deleted_keys: Keys deleted in this process since the last sync.
        known_keys: Keys that existed on disk at this process's last
            load/save (``None`` disables external-deletion detection).

    Returns:
        The merged list that was persisted; callers should adopt it as their
        new in-memory list so the UI reflects external changes.
    """
    with _exclusive_lock():
        disk_state = load_state()
        disk_profiles = _profiles_from_state(disk_state)
        tombstones = set(disk_state.get("deleted", [])) | set(deleted_keys)
        disk_keys = {profile_key(profile) for profile in disk_profiles}

        merged: list[ConnectionProfile] = []
        merged_keys: set[str] = set()
        for profile in profiles:
            keys = profile_keys(profile)
            key = keys[0]
            if any(candidate in tombstones for candidate in keys):
                continue
            if known_keys is not None and any(c in known_keys for c in keys) and not any(c in disk_keys for c in keys):
                # Present in memory, was on disk, now gone: deleted externally.
                tombstones.update(keys)
                continue
            merged.append(profile)
            merged_keys.update(keys)
        for profile in disk_profiles:
            keys = profile_keys(profile)
            if not any(c in merged_keys for c in keys) and not any(c in tombstones for c in keys):
                merged.append(profile)
                merged_keys.update(keys)

        _write_state(
            settings=settings,
            profiles=merged,
            deleted=list(tombstones)[-_MAX_TOMBSTONES:],
        )
        return merged


def restore_profiles() -> list[ConnectionProfile]:
    return _profiles_from_state(load_state())


def restore_snapshot() -> tuple[list[ConnectionProfile], dict[str, Any]]:
    """The saved profiles and the settings saved with them.

    The window needs both on start: the profiles to show, and the setting that
    says which one was selected last time.
    """
    state = load_state()
    return _profiles_from_state(state), dict(state.get("settings") or {})


def clear_state() -> None:
    with _exclusive_lock():
        _STATE_PATH.unlink(missing_ok=True)


def state_path() -> Path:
    return _STATE_PATH
