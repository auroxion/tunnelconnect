"""Fail a build that cannot say which build it is.

Every pre-release asset has the same filename, so the one line the app prints at
the start of a session log is what ties a report to an artefact. The release
workflow writes the stamp before it builds; this runs the built app's own
``--selftest`` and refuses to publish a binary whose line has no commit in it.

Run from the workflow after each build, with the path to the built executable:

    python scripts/check-build-stamp.py dist/TunnelConnect/TunnelConnect
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

#: What the first line has to carry: the commit the build was made from.
COMMIT = re.compile(r"commit [0-9a-f]{7,40}\b")


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: check-build-stamp.py <path to the built executable>", file=sys.stderr)
        return 2
    executable = Path(argv[1])
    if not executable.is_file():
        print(f"there is no build at {executable}", file=sys.stderr)
        return 2
    try:
        result = subprocess.run(
            [str(executable.resolve()), "--selftest"],
            capture_output=True,
            text=True,
            timeout=300,
            cwd=str(executable.resolve().parent),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"could not run {executable} --selftest: {exc}", file=sys.stderr)
        return 2
    output = (result.stdout or "") + (result.stderr or "")
    first = output.strip().splitlines()[0] if output.strip() else ""
    print(f"build line: {first or '(nothing printed)'}")
    if result.returncode != 0:
        print(f"{executable} --selftest exited {result.returncode}; its output is above", file=sys.stderr)
        return 1
    if not COMMIT.search(first):
        print(
            "this build does not say which commit it was made from, so a log from it cannot be "
            "tied to an artefact. The build stamp was not written before the build.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
