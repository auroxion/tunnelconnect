"""Report what a built artefact carries, without opening a window.

``TunnelConnect --selftest`` prints the interpreter, the Qt version, and the
exact core binaries this build would use, then exits non-zero if either core is
missing. The release workflow runs it against the frozen build on both
platforms, so a bundle that forgot a core fails the build instead of failing on
the user's machine.
"""

from __future__ import annotations

import platform
import shutil
import subprocess
import sys
from pathlib import Path

from tunnelconnect import build_info, bundled, winproc

#: Every core the app can drive. Missing ``xray`` means no v2ray-family config
#: can connect; missing ``sing-box`` means no full-device tunnel.
CORE_NAMES = ("xray", "sing-box")


def _version_line(binary: str) -> str:
    try:
        result = winproc.run([binary, "version"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as exc:
        return f"could not run it: {exc}"
    output = (result.stdout or result.stderr or "").strip().splitlines()
    return output[0] if output else f"exit {result.returncode}, no version output"


def main() -> int:
    added = bundled.install()
    frozen = bool(getattr(sys, "frozen", False))
    # The first line names the build, not just the version: every pre-release
    # asset has the same filename, so this is what ties a report to an artefact.
    # The release workflow runs this on the frozen build, which is how a build
    # that lost its stamp fails here instead of in a user's log.
    print(build_info.describe())
    print(f"python {platform.python_version()} on {sys.platform} ({platform.machine()})")
    print(f"frozen: {frozen}")
    print(f"executable: {sys.executable}")
    print(f"bundled directories first on PATH: {added or 'none'}")
    try:
        import PySide6

        print(f"PySide6 {PySide6.__version__}")
    except Exception as exc:  # noqa: BLE001 - a missing Qt is exactly what this reports
        print(f"PySide6: missing ({exc})")

    # A locked .ehi needs this, and it is an optional extra: a build that forgot
    # it can open plain .ehi files but not locked ones, which is worth saying in
    # the artefact's own report rather than discovering from a bug report.
    missing: list[str] = []
    try:
        import argon2

        print(f"argon2-cffi: {argon2.__version__} (locked .ehi files can open)")
    except Exception as exc:  # noqa: BLE001 - this is exactly what it reports
        print(f"argon2-cffi: MISSING ({exc}); locked .ehi files cannot open")
        missing.append("argon2-cffi")
    try:
        from tunnelconnect.qt.app import TRAY_STATE_COLOURS, _icon_candidates, tray_icon_candidates

        for candidate in _icon_candidates():
            if candidate.is_file():
                print(f"app icon: {candidate}")
                break
        else:
            print("app icon: NOT FOUND")
            missing.append("app icon")
        for state in TRAY_STATE_COLOURS:
            for candidate in tray_icon_candidates(state):
                if candidate.is_file():
                    print(f"tray icon ({state}): {candidate}")
                    break
            else:
                print(f"tray icon ({state}): NOT FOUND")
                missing.append(f"tray icon {state}")
    except Exception as exc:  # noqa: BLE001 - Qt missing is already reported above
        print(f"icons: not checked ({exc})")

    # The icon Windows shows for every config type this app claims. The installer
    # points the config ProgID at this name, so a build without it would install
    # a handler whose files have a blank icon.
    if sys.platform == "win32":
        config_icon = Path(sys.executable).parent / "dev.tunnelconnect.Config.ico"
        if config_icon.is_file():
            print(f"config icon: {config_icon}")
        else:
            print("config icon: NOT FOUND")
            missing.append("config icon")

    for name in CORE_NAMES:
        found = bundled.core_binary(name)
        if found is None:
            print(f"{name}: NOT FOUND")
            missing.append(name)
            continue
        print(f"{name}: {found} ({_version_line(found)})")
        if sys.platform == "win32" and name == "sing-box":
            wintun = Path(found).with_name("wintun.dll")
            print(f"wintun.dll next to sing-box: {'yes' if wintun.exists() else 'NO'}")
            if not wintun.exists():
                missing.append("wintun.dll")
    if missing:
        print(f"missing: {', '.join(missing)}")
        return 1
    return 0
