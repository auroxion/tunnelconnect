"""Application entry point."""

from __future__ import annotations

import logging
import os
import sys

# A number of Wayland environments expose EGL incompletely. GTK4 otherwise
# selects GL, logs "No EGL configuration available", and may fail to render
# popovers. Cairo is a reliable default; users can still explicitly select a
# renderer with GSK_RENDERER=gl or GSK_RENDERER=vulkan before launching.
os.environ.setdefault("GSK_RENDERER", "cairo")

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio  # noqa: E402

from tunnelconnect import theme  # noqa: E402
from tunnelconnect.tray import TrayController  # noqa: E402
from tunnelconnect.window import MainWindow  # noqa: E402

_APPLICATION_ID = "dev.tunnelconnect.App"
_APP_FLAGS = getattr(Gio.ApplicationFlags, "DEFAULT_FLAGS", Gio.ApplicationFlags.FLAGS_NONE)


class TunnelConnectApplication(Adw.Application):
    def __init__(self) -> None:
        super().__init__(application_id=_APPLICATION_ID, flags=_APP_FLAGS)
        self._tray: TrayController | None = None
        self._window: MainWindow | None = None

    def do_startup(self) -> None:
        Adw.Application.do_startup(self)
        self._install_application_actions()
        self._tray = TrayController(on_show=self._show_window, on_quit=self._quit_from_tray)
        if self._tray.available:
            self.hold()

    def _install_application_actions(self) -> None:
        show = Gio.SimpleAction.new("show", None)
        show.connect("activate", lambda *_args: self._show_window())
        self.add_action(show)

        quit_action = Gio.SimpleAction.new("quit", None)
        quit_action.connect("activate", lambda *_args: self._quit_from_tray())
        self.add_action(quit_action)

    def _show_window(self) -> None:
        window = self._window
        if window is None:
            window = MainWindow(self)
            self._window = window
        window.present()

    def _quit_from_tray(self) -> None:
        self.release() if self._tray is not None and self._tray.available else None
        self.quit()

    def do_activate(self) -> None:
        theme.apply_system_theme_following()
        self._show_window()

    def do_shutdown(self) -> None:
        if self._window is not None:
            self._window.shutdown()
        if self._tray is not None:
            self._tray.dispose()
            self._tray = None
        Adw.Application.do_shutdown(self)

    @property
    def tray_available(self) -> bool:
        return self._tray is not None and self._tray.available

    def should_hide_on_close(self) -> bool:
        return self._tray is not None and self._tray.hide_window_on_close()

    def quit_from_window(self) -> None:
        self._quit_from_tray()


def run(argv: list[str] | None = None) -> int:
    """Console-script entry point (``tunnelconnect``)."""
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    # Paramiko logs its worker-thread banner exception (including a full
    # traceback) before the connector can turn it into a concise, stage-aware
    # UI/terminal error. The connector owns that boundary, so keep the raw
    # third-party diagnostic out of the terminal.
    paramiko_logger = logging.getLogger("paramiko.transport")
    paramiko_logger.disabled = True
    app = TunnelConnectApplication()
    return app.run(argv if argv is not None else sys.argv)


if __name__ == "__main__":
    sys.exit(run())
