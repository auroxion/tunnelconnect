"""Entry point for the Qt frontend (``tunnelconnect`` / ``python -m tunnelconnect.qt``)."""

from __future__ import annotations

import logging
import sys

from collections.abc import Sequence
from pathlib import Path

from PySide6.QtCore import QObject, Qt, QTimer
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import QApplication, QMenu, QSystemTrayIcon

from tunnelconnect import __version__, bundled, codec_cli, i18n, lifetime, opening, recovery_cli
from tunnelconnect.qt.icons import (  # noqa: F401 - re-exported for callers and tests
    TRAY_SIZES,
    TRAY_STATE_COLOURS,
    _icon_candidates,
    _icon_roots,
    app_icon,
    app_icon_pixmap,
    tray_icon,
    tray_icon_candidates,
)
from tunnelconnect.qt.privilege import StartupPrivileges
from tunnelconnect.qt.session import SessionController
from tunnelconnect.qt.update import UpdatePrompt
from tunnelconnect.qt.widgets import tray_tooltip
from tunnelconnect.qt.window import MainWindow


def _set_windows_app_id() -> None:
    """Let Windows group the taskbar button under our own icon."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("dev.tunnelconnect.App")
    except Exception:  # noqa: BLE001 - cosmetic only
        pass


class SingleInstance(QObject):
    """One window per session: a second launch raises the one that is running.

    The window can be hidden while the tunnel stays up, so launching the app
    again is how it comes back. A local socket carries the request; Qt uses a
    named pipe for this on Windows, so the same code works on both.

    The same message carries a config file that was opened from Explorer, so a
    ``.tls`` double-clicked while the app sits in the tray lands in the window
    that is already running instead of being lost to a second copy.
    """

    def __init__(self, key: str = "tunnelconnect-window", parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.key = key
        self._server: QLocalServer | None = None
        self._connections: list[QLocalSocket] = []
        #: A message can arrive in pieces, so each connection is buffered until
        #: it is complete. Keyed by id(): the socket itself is not hashable.
        self._buffers: dict[int, bytes] = {}
        self.on_raise = lambda: None
        self.on_open = lambda _paths: None

    def acquire(self, paths: Sequence[str] = ()) -> bool:
        """True when this process owns the window, False when another one does.

        On the way out, a second launch hands the running window the files it
        was asked to open.
        """
        probe = QLocalSocket()
        probe.connectToServer(self.key)
        if probe.waitForConnected(500):
            probe.write(opening.message(paths))
            probe.flush()
            probe.waitForBytesWritten(500)
            probe.disconnectFromServer()
            return False
        # A socket left behind by a crash would block the listen, not just this.
        QLocalServer.removeServer(self.key)
        self._server = QLocalServer()
        self._server.newConnection.connect(self._accept)
        return self._server.listen(self.key)

    def _accept(self) -> None:
        server = self._server
        if server is None:
            return
        while server.hasPendingConnections():
            connection = server.nextPendingConnection()
            if connection is None:
                continue
            # Own the socket and use sender() in the handlers: a lambda that
            # captures it can fire after Qt has deleted it.
            self._connections.append(connection)
            connection.readyRead.connect(self._read)
            connection.disconnected.connect(self._forget)

    def _read(self) -> None:
        connection = self.sender()
        if not isinstance(connection, QLocalSocket):
            return
        key = id(connection)
        buffer = self._buffers.get(key, b"") + bytes(connection.readAll())
        if not opening.is_complete(buffer):
            self._buffers[key] = buffer
            return
        self._buffers.pop(key, None)
        raise_window, paths = opening.decode(buffer)
        if raise_window:
            self.on_raise()
        if paths:
            self.on_open(paths)

    def _forget(self) -> None:
        connection = self.sender()
        if isinstance(connection, QLocalSocket):
            self._buffers.pop(id(connection), None)
            if connection in self._connections:
                self._connections.remove(connection)
            connection.deleteLater()

    def close(self) -> None:
        for connection in list(self._connections):
            connection.close()
        self._connections.clear()
        self._buffers.clear()
        if self._server is not None:
            self._server.close()
            self._server = None
        QLocalServer.removeServer(self.key)


def _icon_candidates() -> list[Path]:
    """Where the app's own icon may live, best first.

    A frozen build carries the icons beside the executable (``icons/``), because
    the source tree is not there; a source checkout reads them from
    ``packaging/icons``. Without one of these the app falls back to a drawn
    stand-in, which is what a packaged build used to show in the taskbar.
    """
    roots: list[Path] = []
    try:
        roots.append(Path(sys.executable).resolve().parent)
    except OSError:  # pragma: no cover - a deleted interpreter
        pass
    frozen_root = getattr(sys, "_MEIPASS", None)
    if frozen_root:
        roots.append(Path(frozen_root))
    roots.append(Path(__file__).resolve().parents[3] / "packaging")
    candidates: list[Path] = []
    for root in roots:
        for base in (root / "icons", root / "packaging" / "icons"):
            for size in ("256x256", "128x128", "512x512", "64x64"):
                candidates.append(base / "hicolor" / size / "apps" / "dev.tunnelconnect.App.png")
            candidates.append(base / "dev.tunnelconnect.App.png")
    return candidates


def app_icon() -> QIcon:
    """The app's own icon: the tunnel portal the designer made.

    There is no drawn stand-in any more. If the files are missing the icon is
    empty, which shows the desktop's default rather than a mark the app invented.
    """
    for candidate in _icon_candidates():
        if candidate.is_file():
            icon = QIcon(str(candidate))
            if not icon.isNull():
                return icon
    return QIcon()


#: The tray mark per state. The designer baked the colour into each exported
#: file, so the state is the folder name and the app only picks one: nothing is
#: tinted or drawn at run time.
TRAY_STATE_COLOURS = {
    "idle": "#9AA3AE",
    "connecting": "#F0A32A",
    "connected": "#2FBF71",
    "failed": "#E5484D",
}
TRAY_SIZES = (16, 24, 32)


def install_tray(app: QApplication, window, controller, bring_to_front) -> QSystemTrayIcon | None:
    """The icon that brings the window back, shows the state, and can quit.

    The window hides while the tunnel runs, so the tray is the way back: a left
    click raises it, and the right-click menu offers the same two things that
    matter when the window is out of sight, Open app and Quit. Its disc is grey
    when idle, amber while connecting, green when the tunnel is up and red when
    a connect failed.
    """
    tray = QSystemTrayIcon(tray_icon("idle"), app)
    tray.setToolTip(tray_tooltip("idle"))
    menu = QMenu()
    open_action = QAction(i18n.tr("Open app"), menu)
    open_action.triggered.connect(bring_to_front)
    quit_action = QAction(i18n.tr("Quit"), menu)
    quit_action.triggered.connect(window.quit_app)
    menu.addAction(open_action)
    menu.addSeparator()
    menu.addAction(quit_action)
    tray.setContextMenu(menu)
    window._tray = tray          # keep both alive for as long as the window lives
    window._tray_menu = menu

    def show_state(state: str) -> None:
        tray.setIcon(tray_icon(state))
        tray.setToolTip(tray_tooltip(state))

    controller.stage.connect(lambda _step: show_state("connecting"))
    # A retry looks like connecting in the tray: amber, not red, because the app
    # is still working on it.
    controller.reconnecting.connect(lambda _attempt, _reason: show_state("connecting"))
    controller.connected.connect(lambda _latency: show_state("connected"))
    controller.failed.connect(lambda _short, _reason: show_state("failed"))
    controller.ready.connect(lambda _facts: show_state("idle"))

    tray.activated.connect(lambda reason: bring_to_front()
                           if reason in (QSystemTrayIcon.ActivationReason.Trigger,
                                         QSystemTrayIcon.ActivationReason.DoubleClick) else None)
    if not QSystemTrayIcon.isSystemTrayAvailable():
        controller.log_line("no system tray on this desktop; a second launch brings the window back")
        return None
    tray.show()
    return tray


def run(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else list(argv)[1:]
    if recovery_cli.wanted(arguments):
        # First of all, before the cores go on PATH and before anything Qt:
        # these run on a machine where the window will not open, and they should
        # act on the tools the person's own environment provides, not on ours.
        return recovery_cli.main(arguments)
    # Before anything looks a core up: the cores that shipped with this build
    # come first on PATH, so a release never needs one installed or fetched.
    bundled.install()
    if "--selftest" in arguments:
        from tunnelconnect.selftest import main as selftest

        return selftest()
    if "--session-acl-selftest" in arguments:
        # The one Windows behaviour a build can actually prove: the session
        # directory's ACL, read back from the filesystem after it is set.
        from tunnelconnect import winsession

        return winsession.selftest()
    if "--privileged-helper" in arguments:
        # Running as the elevated helper under pkexec on Linux. Skip the GUI
        # and run the privileged loop directly.
        idx = arguments.index("--privileged-helper")
        rest = arguments[idx + 1:]
        from tunnelconnect.privileged import main as helper_main

        return helper_main(rest)
    # The codec's command line travels with the executable: a terminal can ask
    # this build what a config file holds. Everything that is not a codec
    # subcommand - no arguments, an app option, a file path - still opens the
    # window exactly as before.
    codec_exit = codec_cli.maybe_run(arguments)
    if codec_exit is not None:
        return codec_exit
    # ``--smoke`` builds everything a launch builds and leaves immediately. It
    # exists because ``--selftest`` only inspects the bundle: it never
    # constructs the window, so a build that crashed on the first line of
    # startup still passed it. This is the cheap end-to-end a CI job can run.
    smoke = "--smoke" in arguments
    # A config handed to the app: a .tls double-clicked in Explorer, or
    # ``tunnelconnect some.tls`` in a terminal. Anything that is not one of the
    # app's own options is a file to import.
    paths = opening.config_paths(arguments)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("paramiko.transport").disabled = True
    _set_windows_app_id()

    app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName("TunnelConnect")
    app.setApplicationDisplayName("TunnelConnect")
    app.setApplicationVersion(__version__)
    app.setOrganizationName("TunnelConnect")
    app.setDesktopFileName("dev.tunnelconnect.App")

    # One window per session. A second launch just brings the running one back,
    # which is how a hidden window is recovered now that there is no tray icon,
    # and it hands over any config it was asked to open.
    instance = SingleInstance()
    if not instance.acquire(paths):
        return 0

    # Windows asks for privileges now, at launch, and elevates only the helper:
    # the window has to stay unelevated or Explorer could not drop a config on it.
    # Linux asks at the first connect instead. Either way it is asked once.
    controller = SessionController()
    if smoke:
        # Elevation is a prompt with a person in front of it, so a smoke run
        # says plainly that it skipped that step rather than pretending.
        print("smoke: skipping the elevation prompt; everything after it is built for real")
        startup = StartupPrivileges(detail="smoke run: privileges were not requested")
    else:
        startup = controller.start_privileges_at_launch()

    window = MainWindow(controller, blocked_reason=startup.blocked_reason)

    def bring_to_front() -> None:
        window.show()
        window.raise_()
        window.activateWindow()

    instance.on_raise = bring_to_front
    instance.on_open = window.open_configs
    window.show()
    # First launch asks which language to use; every launch after it reads the
    # answer from the settings and applies it before the window paints. A smoke
    # run is not a person at a keyboard, so it never waits on the question.
    if not smoke:
        window.ask_language_once()
    install_tray(app, window, controller, bring_to_front)

    # One quiet check per launch, after the window is up and never on the way
    # to a connect. It fails silent and it asks before it downloads anything.
    updates = UpdatePrompt(controller, window)
    window._update_prompt = updates          # keep it alive for as long as the window
    QTimer.singleShot(1500, updates.start)
    if paths:
        # After the window is up, so a file it cannot use has somewhere to say so.
        QTimer.singleShot(0, lambda: window.open_configs(paths))

    # A terminal Ctrl+C, a service stop, a closed terminal or a Windows console
    # break must tear the tunnel down, not orphan it. The helper watches this
    # process as well, so even a signal that kills the window outright takes the
    # tunnel with it. Which signals exist differs by platform, so they are
    # resolved by name in one place instead of being listed here.
    lifetime.install_handlers(lambda _name: app.quit())
    heartbeat = QTimer()
    heartbeat.start(200)
    heartbeat.timeout.connect(lambda: None)  # let Python signal handlers run

    app.aboutToQuit.connect(window.shutdown)
    if smoke:
        print(f"smoke: window built ({window.width()}x{window.height()}), handlers installed, exiting")
        QTimer.singleShot(0, app.quit)
    return app.exec()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(run())
