"""Starting a child process without a console window appearing on Windows.

The app is a GUI program with no console of its own, and Windows gives a console
to every console-subsystem child unless the parent says otherwise. That console
is the black window that flashes on screen, and it was flashing a lot: once per
health probe, once per netsh or PowerShell call, once per core start, and for the
whole life of the elevated helper, which kept a stray terminal on screen that
nobody opened and nobody could close without ending the tunnel.

So every child this package starts goes through this module. On Windows it adds
``CREATE_NO_WINDOW`` and a ``STARTUPINFO`` with ``STARTF_USESHOWWINDOW`` and
``SW_HIDE``; anywhere else it adds nothing at all, so a Linux or macOS call is
byte for byte the call it was before.

Two things make that a rule instead of a habit:

* the module is the only place in the package allowed to call ``subprocess``
  directly, and a test fails if another module does;
* the Windows paths that used to need a program (``netsh`` for the adapter,
  PowerShell for the route) no longer start one: ``tun.py`` asks the IP Helper
  API instead, so the health probe costs no process at all.
"""

from __future__ import annotations

import subprocess
import sys

#: Windows process-creation flags, spelled out so a faked platform in a test can
#: still check the values without a Windows interpreter.
CREATE_NO_WINDOW = 0x08000000
STARTF_USESHOWWINDOW = 0x00000001
SW_HIDE = 0


def on_windows() -> bool:
    """Whether the console rules apply here. A function so a test can say so."""
    return sys.platform == "win32"


def hidden_window() -> dict[str, object]:
    """The extra ``subprocess`` keywords that keep a console from appearing.

    ``CREATE_NO_WINDOW`` is what actually stops the console being created.
    ``STARTUPINFO`` with ``STARTF_USESHOWWINDOW``/``SW_HIDE`` covers the programs
    that create their own window anyway, which is why both are passed together:
    one without the other leaves a visible case.

    Empty off Windows. The attribute lookups have defaults so this can be called
    on a machine without the Windows-only names, which is how it is tested.
    """
    if not on_windows():
        return {}
    options: dict[str, object] = {
        "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", CREATE_NO_WINDOW),
    }
    startup_info = getattr(subprocess, "STARTUPINFO", None)
    if startup_info is not None:
        info = startup_info()
        info.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", STARTF_USESHOWWINDOW)
        info.wShowWindow = getattr(subprocess, "SW_HIDE", SW_HIDE)
        options["startupinfo"] = info
    return options


def run(argv, **kwargs):
    """``subprocess.run`` with no console window on Windows."""
    return subprocess.run(argv, **{**hidden_window(), **kwargs})


def popen(argv, **kwargs):
    """``subprocess.Popen`` with no console window on Windows."""
    return subprocess.Popen(argv, **{**hidden_window(), **kwargs})
