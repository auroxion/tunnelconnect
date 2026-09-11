"""Optional background/tray integration.

GTK4 deliberately removed Gtk.StatusIcon. On Linux desktops that provide an
AppIndicator/SNI host, use AyatanaAppIndicator3 if the GI typelib is present.
The application remains fully usable without it and falls back to normal
window behavior.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import gi


class TrayController:
    """Create a best-effort AppIndicator tray menu without making it required."""

    def __init__(self, *, on_show: Callable[[], None], on_quit: Callable[[], None]) -> None:
        self.available = False
        self._indicator: Any = None
        self._menu: Any = None
        self._on_show = on_show
        self._on_quit = on_quit
        try:
            gi.require_version("AyatanaAppIndicator3", "0.1")
            # Ayatana's menu API is GTK3-based. If GTK4 is already loaded by
            # the application, importing a second Gtk ABI is unsafe; in that
            # case the app still provides background support through its
            # application lifecycle and this adapter remains disabled.
            gi.require_version("Gtk", "3.0")
            from gi.repository import AyatanaAppIndicator3, Gtk  # type: ignore
        except (ImportError, ValueError, AttributeError):
            return

        self._indicator = AyatanaAppIndicator3.Indicator.new(
            "tunnelconnect", "network-vpn-symbolic", AyatanaAppIndicator3.IndicatorCategory.APPLICATION_STATUS
        )
        self._indicator.set_status(AyatanaAppIndicator3.IndicatorStatus.ACTIVE)
        self._menu = Gtk.Menu()
        show_item = Gtk.MenuItem(label="Show tunnelconnect")
        show_item.connect("activate", lambda *_args: self._on_show())
        self._menu.append(show_item)
        self._menu.append(Gtk.SeparatorMenuItem())
        quit_item = Gtk.MenuItem(label="Quit")
        quit_item.connect("activate", lambda *_args: self._on_quit())
        self._menu.append(quit_item)
        self._menu.show_all()
        self._indicator.set_menu(self._menu)
        self.available = True

    def hide_window_on_close(self) -> bool:
        """Return whether close should hide instead of terminating the app."""
        return self.available

    def dispose(self) -> None:
        if self._indicator is not None:
            try:
                from gi.repository import AyatanaAppIndicator3  # type: ignore

                self._indicator.set_status(AyatanaAppIndicator3.IndicatorStatus.PASSIVE)
            except (ImportError, AttributeError, TypeError):
                pass
            self._indicator = None
        self.available = False
