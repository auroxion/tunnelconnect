"""Run the codec's command line through the app's own executable.

A release ships one executable per platform, and a terminal is a reasonable
place to ask it what a config file holds::

    TunnelConnect decode profile.hc --compact
    ./TunnelConnect-1.1.2-x86_64.AppImage formats

Nothing here changes what a normal launch does. No arguments, an option the app
owns (``--smoke``, ``--selftest``, ``--privileged-helper``) or a path to a config
file all keep going to the window. Only a codec subcommand takes this path, and
only when the word is not the name of a file that is actually there.
"""

from __future__ import annotations

import sys
from collections.abc import Sequence
from pathlib import Path

from tunnelcodec import __version__ as _codec_version
from tunnelconnect import __version__

#: The codec's subcommands. Anything else is a file to open, or not ours.
COMMANDS = ("formats", "decode", "batch", "fronts", "profiles")


def _program_name() -> str:
    name = Path(sys.argv[0]).name
    return name or "tunnelconnect"


def _usage(prog: str) -> str:
    return (
        "TunnelConnect: open a config file in the window, or ask the codec about one.\n"
        "\n"
        f"  {prog} [FILE ...]        open the window and import these files (the default)\n"
        f"  {prog} decode FILE ...   print what a config file holds, as JSON\n"
        f"  {prog} formats           list the formats this build can read\n"
        f"  {prog} batch DIR         decode every config file in a directory\n"
        f"  {prog} fronts FILE ...    ask each config's front whether it carries the profile\n"
        f"  {prog} profiles          check every config already imported, one line each\n"
        "\n"
        f'Run "{prog} <command> --help" for that command\'s own options.\n'
    )


def _attach_console() -> None:
    """Give a frozen windowed build somewhere to print on Windows.

    The release executable is built without a console, so when it is started
    from cmd or PowerShell it has no stdout of its own. Attaching to the console
    that started it is what makes ``TunnelConnect decode ...`` print into that
    window instead of nowhere. On a double-click there is no console to attach
    to, and there is nothing to print for either.
    """
    if sys.platform != "win32":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        if not kernel32.AttachConsole(-1):  # ATTACH_PARENT_PROCESS
            return
        # The console's own code page is what turns these bytes into glyphs, and
        # a config file can be named in any script (Arabic is common here). Set
        # it to UTF-8, which is what the handles below are opened with, so a
        # name prints as itself instead of as question marks.
        try:
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
        except Exception:  # noqa: BLE001 - printing at all matters more than the page
            pass
        for name, mode, device in (
            ("stdin", "r", "CONIN$"),
            ("stdout", "w", "CONOUT$"),
            ("stderr", "w", "CONOUT$"),
        ):
            setattr(sys, name, open(device, mode, encoding="utf-8", errors="replace", buffering=1))
    except Exception:  # a console is a nicety, never a reason to fail
        return


def maybe_run(arguments: Sequence[str]) -> int | None:
    """Handle a codec command, or return None when the window should open.

    Returning None is the normal case: no arguments, an app option, or a config
    file all belong to the window.
    """
    first = arguments[0] if arguments else None
    if not first:
        return None

    prog = _program_name()

    if first in ("-h", "--help"):
        print(_usage(prog))
        return 0

    if first in ("-V", "--version"):
        print(f"TunnelConnect {__version__} (tunnelcodec {_codec_version})")
        return 0

    if first not in COMMANDS:
        return None

    if Path(first).exists():
        # A file that happens to be called "decode" is a file to open, not a command.
        return None

    _attach_console()

    if first == "profiles":
        from tunnelconnect.profiles_cli import main as profiles_main

        return profiles_main(list(arguments[1:]))

    if first == "fronts":
        from tunnelconnect.frontcheck import main as fronts_main

        return fronts_main(list(arguments[1:]))

    from tunnelcodec.cli import main as codec_main

    try:
        return codec_main(list(arguments), prog=prog)
    except SystemExit as exc:  # argparse: --help, or a usage error
        code = exc.code
        return code if isinstance(code, int) else 0
