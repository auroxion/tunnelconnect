"""Find the cores that travel with the app, before anything else on PATH.

A release ships ``xray`` and ``sing-box`` next to the executable, in a ``cores``
folder. Everything in the app looks a core up with :func:`shutil.which`, so the
one thing needed is for that folder to come first on ``PATH``: a machine with an
older ``sing-box`` installed keeps working, and a machine with none never has to
fetch one.

The privileged helper is a separate process (elevated on Windows, run through
pkexec on Linux) and starts with a fresh environment, so it installs the same
directories itself. Both entry points call :func:`install` before anything can
look a core up.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

#: Name of the folder that carries the bundled cores, next to the executable.
CORES_DIRNAME = "cores"


def frozen() -> bool:
    """True when this is a built artefact, not a source checkout."""
    return bool(getattr(sys, "frozen", False))


def missing_core_detail(name: str, source_hint: str) -> str:
    """What to tell someone when a core cannot be found.

    A release carries its cores inside the artefact, so one that is missing means
    the build is damaged: telling the user to install it would be asking them to
    repair a packaging mistake. From source, the install hint is the useful line.
    """
    if frozen():
        return (f"this build is damaged: it shipped without {name}. Reinstall TunnelConnect from the "
                "same download; if a fresh copy says this too, the bundle itself is broken")
    return source_hint


def bundled_dirs() -> list[Path]:
    """The directories that ship with this build, first choice first.

    Only directories that exist are returned, so a source checkout (where the
    cores are on the developer's PATH already) adds nothing.
    """
    candidates: list[Path] = []
    frozen_root = getattr(sys, "_MEIPASS", None)
    if frozen_root:
        # PyInstaller unpacks its own files here; ``cores`` is copied in beside them.
        candidates.append(Path(frozen_root) / CORES_DIRNAME)
    try:
        executable = Path(sys.executable).resolve()
    except OSError:  # pragma: no cover - a deleted interpreter, not a real case
        executable = None
    if executable is not None:
        candidates.append(executable.parent / CORES_DIRNAME)
        candidates.append(executable.parent)

    seen: list[Path] = []
    for candidate in candidates:
        try:
            if candidate.is_dir() and candidate not in seen:
                seen.append(candidate)
        except OSError:  # pragma: no cover - unreadable path
            continue
    return seen


def install(env: dict[str, str] | None = None) -> list[str]:
    """Put the bundled directories first on ``PATH``; return what was added."""
    target = os.environ if env is None else env
    added = [str(directory) for directory in bundled_dirs()]
    if not added:
        return []
    current = target.get("PATH", "")
    parts = [part for part in current.split(os.pathsep) if part] if current else []
    target["PATH"] = os.pathsep.join(added + [part for part in parts if part not in added])
    return added
