"""Small, permission-restricted JSON store for app settings and profile history."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Any

from tunnelconnect.profile import ConnectionKind, ConnectionProfile

_APP_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "tunnelconnect"
_STATE_PATH = _APP_DIR / "state.json"


def _profile_key(profile: ConnectionProfile) -> str:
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


def load_state() -> dict[str, Any]:
    try:
        return json.loads(_STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {"settings": {}, "profiles": []}


def save_state(*, settings: dict[str, Any], profiles: list[ConnectionProfile]) -> None:
    _APP_DIR.mkdir(parents=True, exist_ok=True)
    payload = {"settings": settings, "profiles": [_to_jsonable(profile) for profile in profiles]}
    fd, temporary = tempfile.mkstemp(prefix="state-", suffix=".json", dir=_APP_DIR)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
        os.replace(temporary, _STATE_PATH)
    finally:
        Path(temporary).unlink(missing_ok=True)


def restore_profiles() -> list[ConnectionProfile]:
    profiles: list[ConnectionProfile] = []
    for item in load_state().get("profiles", []):
        try:
            profiles.append(_from_jsonable(item))
        except (KeyError, TypeError, ValueError):
            continue
    return profiles


def clear_state() -> None:
    _STATE_PATH.unlink(missing_ok=True)


def state_path() -> Path:
    return _STATE_PATH
