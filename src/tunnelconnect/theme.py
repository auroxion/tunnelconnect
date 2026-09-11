"""Light/dark theme handling.

libadwaita's ``Adw.StyleManager`` already tracks the desktop's color-scheme
preference automatically (via the XDG desktop portal on Linux, and the
native equivalents on the GTK4 Windows/macOS backends) as long as the
application doesn't override it. ``Adw.ColorScheme.DEFAULT`` -- the
default value -- means exactly "follow the system", so no polling or
manual portal/DBus code is needed here; this module exists to make that
choice explicit and give the app a single place to change it later (e.g.
if a "force dark" setting is ever added).
"""

from __future__ import annotations

import gi

gi.require_version("Adw", "1")
from gi.repository import Adw  # noqa: E402


def apply_system_theme_following() -> None:
    """Ensure the app follows the system's light/dark preference.

    Safe to call multiple times; it only ever (re)asserts the default.
    """
    Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.DEFAULT)
