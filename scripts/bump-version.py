#!/usr/bin/env python3
"""Set the release version everywhere it is written down, in one command.

    python scripts/bump-version.py 1.2.0

The app's version and the codec's version are two separate packages, and the
AUR package carries a third copy for its own metadata, so a release bump used to
be three edits that could disagree. This does all of them at once and fails
loudly if one of them has moved, rather than leaving a build that reports one
version and installs another.

Everything else is derived: the wheel metadata, the AppImage name, the installer
name, the Windows version resource and the About dialog all read one of these
files. The workflow rewrites the AUR version again at tag time, which is
harmless: it sets the same value the tag carries.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

#: (path, pattern, replacement) where the pattern's first group is the version.
LOCATIONS: tuple[tuple[str, str], ...] = (
    ("src/tunnelconnect/__init__.py", r'^__version__ = "([^"]+)"'),
    ("src/tunnelcodec/src/tunnelcodec/__init__.py", r'^__version__ = "([^"]+)"'),
    ("packaging/aur/PKGBUILD", r"^pkgver=(.+)$"),
    # Example file names in the docs, which go stale the moment the version moves.
    ("README.md", r"TunnelConnect-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)-x86_64\.AppImage"),
    ("src/tunnelconnect/codec_cli.py", r"TunnelConnect-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)-x86_64\.AppImage"),
)

_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?$")


def current_versions() -> dict[str, str]:
    """What each location says today, so a mismatch can be reported."""
    found: dict[str, str] = {}
    for relative, pattern in LOCATIONS:
        text = (ROOT / relative).read_text(encoding="utf-8")
        match = re.search(pattern, text, re.MULTILINE)
        if match is not None:
            found[relative] = match.group(1)
    return found


def set_version(version: str) -> list[str]:
    """Rewrite every location and return the ones that changed."""
    changed: list[str] = []
    for relative, pattern in LOCATIONS:
        path = ROOT / relative
        text = path.read_text(encoding="utf-8")
        match = re.search(pattern, text, re.MULTILINE)
        if match is None:
            raise SystemExit(f"{relative} no longer has a line this script knows how to set")
        old = match.group(1)
        if old == version:
            continue
        replaced = text[: match.start(1)] + version + text[match.end(1) :]
        path.write_text(replaced, encoding="utf-8")
        changed.append(f"{relative}: {old} -> {version}")
    return changed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("version", help="the new version, for example 1.2.0")
    args = parser.parse_args(argv)
    if not _VERSION_RE.match(args.version):
        raise SystemExit(f"'{args.version}' does not look like a version (expected 1.2.0 or 1.2.0-rc1)")

    before = current_versions()
    drifted = {path: value for path, value in before.items() if value != next(iter(before.values()))}
    if drifted:
        print("warning: these disagreed before the bump, so the tree was already inconsistent:", file=sys.stderr)
        for path, value in drifted.items():
            print(f"  {path}: {value}", file=sys.stderr)

    changed = set_version(args.version)
    if not changed:
        print(f"every location already says {args.version}")
        return 0
    print("\n".join(changed))
    print(f"\n{len(changed)} location(s) updated to {args.version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
