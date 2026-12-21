"""Check every config the app has already imported, from a terminal.

    TunnelConnect profiles            one line per imported config
    TunnelConnect profiles --json     the same, for diffing two runs

Nothing here connects to anything: it re-reads the store the app writes, rebuilds
each profile the way the app rebuilds it on launch, and says whether that worked
and what the profile would use. A config that cannot be rebuilt is a failure with
the reason, never a line that quietly disappears.

Read-only on purpose. The store's save path takes a lock, and taking it creates
the app's directory and a lock file on a machine that may never have run the app,
so this never calls it.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from tunnelconnect import storage
from tunnelconnect.profile import ConnectionKind


def _describe(profile) -> dict[str, Any]:
    """The connection options worth showing, without the secrets."""
    return {
        "name": profile.name,
        "kind": profile.kind.value,
        "host": profile.connect_host,
        "port": profile.connect_port,
        "server": profile.ssh_host or profile.connect_host,
        "server_port": profile.ssh_port or profile.connect_port,
        "username": profile.username,
        "has_password": bool(profile.password),
        "has_payload": bool(profile.payload),
        "tls": bool(profile.tls),
        "sni": profile.sni,
    }


def check_store() -> list[dict[str, Any]]:
    """One result per imported config, plus a result for the store itself."""
    results: list[dict[str, Any]] = []

    state_path = storage._STATE_PATH
    if not state_path.exists():
        # A machine that has imported nothing yet is not a broken machine, and a
        # red exit here would read as a bug on a fresh install.
        return [{"ok": True, "reason": f"no store at {state_path}: nothing has been imported here yet"}]
    try:
        raw = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError) as exc:
        # load_state turns this into an empty state, which reads as "no profiles".
        # A corrupt store is not an empty one, and saying so is the whole point.
        return [{"ok": False, "reason": f"the store at {state_path} cannot be read as JSON: {exc}"}]
    if not isinstance(raw, dict):
        return [{"ok": False, "reason": f"the store at {state_path} is not a JSON object"}]

    entries = raw.get("profiles")
    if not isinstance(entries, list):
        return [{"ok": False, "reason": f"the store at {state_path} has no profile list"}]
    if not entries:
        return [{"ok": True, "reason": "the store holds no imported configs"}]

    for index, entry in enumerate(entries):
        label = f"profile {index}"
        if not isinstance(entry, dict):
            results.append({"ok": False, "name": label, "reason": "the entry is not an object"})
            continue
        name = str(entry.get("name") or label)
        try:
            profile = storage._from_jsonable(entry)
        except Exception as exc:  # noqa: BLE001 - any failure is the verdict
            # _profiles_from_state skips these with a bare continue; that is why
            # a broken entry looks like it was never imported.
            results.append({"ok": False, "name": name, "reason": f"{type(exc).__name__}: {exc}"})
            continue
        described = _describe(profile)
        described["ok"] = True
        results.append(described)
    return results


def _line(result: dict[str, Any]) -> str:
    if not result.get("ok"):
        return f"FAIL  {result.get('name', 'store')}: {result.get('reason', 'unreadable')}"
    if "kind" not in result:
        return f"OK    {result.get('reason', '')}"
    where = f"{result['server']}:{result['server_port']}"
    extras = []
    if result["username"]:
        extras.append(f"user {result['username']}")
    if result["has_password"]:
        extras.append("password set")
    if result["has_payload"]:
        extras.append("payload")
    if result["tls"]:
        extras.append("tls")
    tail = ("  " + ", ".join(extras)) if extras else ""
    return f"OK    {result['name']}  {result['kind']}  {where}{tail}"


#: The only option this command takes. Anything else is a mistake, and printing
#: the plain listing for `--jsn` is how somebody reads the wrong output and
#: believes it.
KNOWN_FLAGS = ("--json",)


def main(argv: list[str]) -> int:
    """Print the check, and exit non-zero when anything failed to parse."""
    unknown = [item for item in argv if item.startswith("-") and item not in KNOWN_FLAGS]
    if unknown:
        print(f"profiles: unknown option {unknown[0]}. It takes {' '.join(KNOWN_FLAGS)} and nothing else.")
        return 2
    as_json = "--json" in argv
    results = check_store()
    if as_json:
        print(json.dumps(results, indent=2))
    else:
        for result in results:
            print(_line(result))
        failed = sum(1 for result in results if not result.get("ok"))
        total = len(results)
        print(f"\n{total - failed} readable, {failed} failed, of {total}")
    return 1 if any(not result.get("ok") for result in results) else 0
