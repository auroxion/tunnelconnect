# -*- mode: python ; coding: utf-8 -*-
"""One PyInstaller spec for both releases.

    pyinstaller packaging/pyinstaller/tunnelconnect.spec

Produces a folder (``dist/TunnelConnect``) that runs on a machine with no
Python and no Qt: the interpreter, the Qt plugins and the Python packages are
all inside it. The bundled cores are copied in beside the executable as
``cores/``, which ``tunnelconnect.bundled`` puts first on PATH.

Two executables are built on Windows: the window, and the helper that carries
the administrator manifest. Only the helper is elevated, because Windows UIPI
stops an unelevated Explorer from dropping a config onto an elevated window.
"""

import shutil
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files

ROOT = Path(SPECPATH).resolve().parent.parent
ENTRY = ROOT / "packaging" / "entry"
ICONS = ROOT / "packaging" / "icons"
# The icon Explorer shows for every config type this app claims. The installer
# points the config ProgID's DefaultIcon at this name, so the two have to agree.
CONFIG_ICON = ICONS / "dev.tunnelconnect.Config.ico"
WINDOWS = sys.platform == "win32"
PLATFORM_KEY = "windows-x64" if WINDOWS else "linux-x64"
CORES = ROOT / "vendor" / "cores" / PLATFORM_KEY
APP_NAME = "TunnelConnect"

# The version resource the Windows executables carry. Without it, file properties
# show no version and support cannot tell two builds apart. It is written from
# src/tunnelconnect/__init__.py, so it cannot drift from what the app reports.
sys.path.insert(0, str(ROOT / "scripts"))
from version_info import read_version, write_version_file  # noqa: E402

VERSION = read_version(ROOT)

# Package data the app reads at run time: the format decoders' tables and the
# stylesheet. Without these the frozen app starts and then cannot open a config.
datas = collect_data_files("tunnelcodec") + collect_data_files("tunnelconnect")
if not CONFIG_ICON.is_file():
    raise SystemExit(f"the config file icon is missing: {CONFIG_ICON}")

# Nothing in a release is GTK any more; these stay out so a stray import in a
# dependency cannot pull PyGObject, typelibs and schemas into the artefact.
excludes = [
    "gi", "PyGObject", "tkinter", "pytest", "setuptools", "pip", "wheel",
    "mypy", "ruff", "unittest", "pydoc_data",
]

a = Analysis(
    [str(ENTRY / "window.py")],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=["tunnelconnect.qt", "tunnelcodec.cli", "paramiko", "cryptography", "msgpack",
                   "argon2"],
    hookspath=[],
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
)

pyz = PYZ(a.pure)

window = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name=APP_NAME,
    debug=False,
    strip=False,
    upx=False,
    console=False,
    icon=str(ICONS / "dev.tunnelconnect.App.ico") if WINDOWS else None,
    version=str(write_version_file(ROOT / "build" / "version-window.txt", VERSION)) if WINDOWS else None,
)

exes = [window]

if WINDOWS:
    helper_analysis = Analysis(
        [str(ENTRY / "helper.py")],
        pathex=[],
        binaries=[],
        datas=datas,
        hiddenimports=["tunnelconnect.privileged", "tunnelconnect.tun", "tunnelconnect.killswitch",
                       "tunnelconnect.lifetime", "tunnelconnect.resolver"],
        hookspath=[],
        runtime_hooks=[],
        excludes=excludes,
        noarchive=False,
    )
    exes.append(
        EXE(
            PYZ(helper_analysis.pure),
            helper_analysis.scripts,
            [],
            exclude_binaries=True,
            name="TunnelConnectHelper",
            debug=False,
            strip=False,
            upx=False,
            # No console: the helper reports through status.jsonl in the session
            # directory, not stdout, and a console build would put a black window
            # on screen for as long as the tunnel is up.
            console=False,
            icon=str(ICONS / "dev.tunnelconnect.App.ico"),
            manifest=str(ROOT / "packaging" / "windows" / "helper.manifest"),
            version=str(write_version_file(
                ROOT / "build" / "version-helper.txt",
                VERSION,
                description="TunnelConnect privileged helper",
                internal_name="TunnelConnectHelper",
                original_filename="TunnelConnectHelper.exe",
            )),
        )
    )

COLLECT(
    *exes,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name=APP_NAME,
)

# The cores belong beside the executable, not inside PyInstaller's own folder:
# that is where the window and the elevated helper both look first.
dist = Path(DISTPATH) / APP_NAME
# The window's own icon, for the taskbar and the tray: the source tree it would
# otherwise read from is not in a frozen build.
icons_src = ROOT / "packaging" / "icons"
icons_dst = dist / "icons"
if icons_dst.exists():
    shutil.rmtree(icons_dst)
shutil.copytree(icons_src, icons_dst)
# The config-file icon belongs beside the executable, not in PyInstaller's
# data folder: since 6.0 that folder is _internal/, and the installer's
# registry entry names {app}\dev.tunnelconnect.Config.ico.
shutil.copy2(CONFIG_ICON, dist / CONFIG_ICON.name)
if CORES.is_dir():
    target = dist / "cores"
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(CORES, target)
else:
    print(f"WARNING: no bundled cores at {CORES}; the release would need them on PATH")

# One folder a person can open from the About box: this project's licence and
# notice, the licence each bundled core shipped with, and the texts that belong
# to this tree rather than to an archive (the full GPL, Chromium's notice, and
# where each component's source is).
licenses_dst = dist / "licenses"
if licenses_dst.exists():
    shutil.rmtree(licenses_dst)
licenses_dst.mkdir()
for ours in (ROOT / "LICENSE", ROOT / "NOTICE"):
    shutil.copy2(ours, licenses_dst / ours.name)
for folder in (CORES / "licenses", ROOT / "packaging" / "licenses"):
    if folder.is_dir():
        for item in sorted(folder.iterdir()):
            if item.is_file():
                shutil.copy2(item, licenses_dst / item.name)
print(f"licences: {len(list(licenses_dst.iterdir()))} file(s) in {licenses_dst}")
