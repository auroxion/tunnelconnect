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
import shutil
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


def _names(name: str) -> tuple[str, ...]:
    """The file names a core can have here: ``sing-box`` and ``sing-box.exe``."""
    return (name + ".exe", name) if sys.platform == "win32" else (name,)


def bundled_core(name: str) -> Path | None:
    """The absolute path of a core that shipped with this build, or None."""
    for directory in bundled_dirs():
        for candidate in _names(name):
            path = directory / candidate
            try:
                if path.is_file():
                    return path.resolve()
            except OSError:  # pragma: no cover - unreadable path
                continue
    return None


def trusted_path() -> str:
    """``PATH`` with every entry that is relative, empty or the current directory.

    A relative entry is resolved against the working directory, which is exactly
    what must not decide which program is started.
    """
    kept = [part for part in os.environ.get("PATH", "").split(os.pathsep)
            if part and part != os.curdir and os.path.isabs(part)]
    return os.pathsep.join(kept)


def core_binary(name: str) -> Path | None:
    """Where to start a core from: the copy this build carries, else ``PATH``.

    Never the working directory. On Windows ``shutil.which`` searches the
    current directory first, and the elevated helper is started with a working
    directory the unprivileged window owns, so a planted ``sing-box.exe`` there
    would be started as administrator. A frozen build also refuses a core it did
    not ship: a core found on ``PATH`` cannot stand in for the one in the bundle.
    """
    carried = bundled_core(name)
    if carried is not None:
        return carried
    if frozen():
        return None
    found = shutil.which(name, path=trusted_path())
    return Path(found).resolve() if found else None
