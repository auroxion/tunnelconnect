"""The command line that does not need the window.

Three things have to work on a machine where the app will not start, or where
the person wants it gone: putting back what a crash left behind, installing the
job that does that at boot, and removing every system change this app made.

None of them import Qt, and none of them need the tunnel to exist.
"""

from __future__ import annotations

import json
import sys

from tunnelconnect import systemstate

USAGE = """\
TunnelConnect, without the window:

  tunnelconnect --recover             put back what a crash left behind
  tunnelconnect --install-boot        install the job that does it at boot
  tunnelconnect --uninstall           remove every system change this app made
  tunnelconnect --uninstall --dry-run list what would be removed, change nothing

  --json                              print the result as JSON
"""

#: The flags that make this a command-line run rather than a window.
COMMANDS = ("--recover", "--install-boot", "--uninstall")


def wanted(argv: list[str]) -> bool:
    return any(flag in argv for flag in COMMANDS)


def _print(steps: list[systemstate.Step], *, as_json: bool) -> int:
    if as_json:
        print(json.dumps([
            {"step": step.name, "ok": step.ok, "detail": step.detail, "changed": step.changed}
            for step in steps
        ], indent=2))
    else:
        for step in steps:
            mark = "ok  " if step.ok else "FAIL"
            print(f"{mark} {step.name}: {step.detail}")
    return 0 if all(step.ok for step in steps) else 1


def main(argv: list[str]) -> int:
    args = list(argv)
    as_json = "--json" in args
    dry_run = "--dry-run" in args

    if "--help" in args or "-h" in args:
        print(USAGE)
        return 0

    if "--install-boot" in args:
        steps = systemstate.install_boot()
        code = _print(steps, as_json=as_json)
        if not as_json:
            print("\nThe boot job runs 'tunnelconnect --recover' before the network comes up.")
        return code

    if "--uninstall" in args:
        if dry_run:
            steps = systemstate.uninstall(dry_run=True)
            code = _print(steps, as_json=as_json)
            if not as_json:
                print("\nNothing was changed. Run it without --dry-run to do it.")
            return code
        steps = systemstate.uninstall()
        code = _print(steps, as_json=as_json)
        if not as_json:
            print("\nYour profiles and settings were left alone: only system changes were undone.")
        return code

    if "--recover" in args:
        steps = systemstate.recover(boot="--boot" in args, dry_run=dry_run)
        return _print(steps, as_json=as_json)

    print(USAGE)
    return 2


if __name__ == "__main__":  # pragma: no cover - convenience only
    raise SystemExit(main(sys.argv[1:]))
