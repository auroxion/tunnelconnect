"""The licence texts this build carries, so a person can read them in the app.

A release bundles four pieces of software that are not ours, and each one's
licence asks for its text to travel with the binary. The build puts them in a
``licenses`` folder next to the executable: this project's licence and notice,
the text each core shipped with, and the texts that come from the repository
rather than from an archive.

This module only finds them. Nothing here parses a licence or decides what it
means; a file is listed by the name it was published under.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

from tunnelconnect import bundled

#: Name of the folder that carries the licence texts.
LICENSES_DIRNAME = "licenses"

#: The order they are shown in: ours first, then each component by name.
_ORDER = (
    "LICENSE",
    "NOTICE",
    "SOURCES.md",
    "xray-MPL-2.0.txt",
    "sing-box-GPL-3.0-or-later.txt",
    "GPL-3.0.txt",
    "wintun-Prebuilt-Binaries-License.txt",
    "cronet-BSD-3-Clause.txt",
)


@dataclass(frozen=True)
class Licence:
    """One text, with the name to show for it."""

    title: str
    path: Path

    def text(self) -> str:
        """The file's contents, or why they could not be read."""
        try:
            return self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return f"This file could not be read: {exc}"


def _titles() -> dict[str, str]:
    return {
        "LICENSE": "TunnelConnect (Apache-2.0)",
        "NOTICE": "Notice",
        "SOURCES.md": "Where the bundled code comes from",
        "xray-MPL-2.0.txt": "xray (MPL-2.0)",
        "sing-box-GPL-3.0-or-later.txt": "sing-box (GPL-3.0-or-later)",
        "GPL-3.0.txt": "GNU GPL version 3",
        "wintun-Prebuilt-Binaries-License.txt": "Wintun (Prebuilt Binaries License)",
        "cronet-BSD-3-Clause.txt": "Cronet (BSD-3-Clause)",
    }


def license_directories() -> list[Path]:
    """Where the texts live in this build, first choice first."""
    directories: list[Path] = []
    frozen_root = getattr(sys, "_MEIPASS", None)
    if frozen_root:
        directories.append(Path(frozen_root) / LICENSES_DIRNAME)
    try:
        executable = Path(sys.executable).resolve()
    except OSError:  # pragma: no cover - a deleted interpreter
        executable = None
    if executable is not None:
        directories.append(executable.parent / LICENSES_DIRNAME)
    for directory in bundled.bundled_dirs():
        directories.append(directory / LICENSES_DIRNAME)

    # A source checkout has no built folder: the texts are in the tree itself.
    for relative in (Path("packaging") / "licenses", Path(".")):
        candidate = Path(__file__).resolve().parents[2] / relative
        directories.append(candidate)

    seen: list[Path] = []
    for directory in directories:
        try:
            if directory.is_dir() and directory not in seen:
                seen.append(directory)
        except OSError:  # pragma: no cover - unreadable path
            continue
    return seen


def bundled_licenses() -> list[Licence]:
    """Every licence text this build carries, ours first, then by component."""
    found: dict[str, Path] = {}
    for directory in license_directories():
        for name in _ORDER:
            if name in found:
                continue
            candidate = directory / name
            try:
                if candidate.is_file():
                    found[name] = candidate
            except OSError:  # pragma: no cover - unreadable path
                continue
    titles = _titles()
    return [Licence(title=titles.get(name, name), path=path)
            for name, path in sorted(found.items(), key=lambda item: _ORDER.index(item[0]))]
