"""The 340x480 window: header, profile picker, power disc, two-line status.

Geometry comes straight from the approved frames (``s_gtk.py``): the header is
52 px, the dropdown sits at y=140, the disc is 124 px at y=204 and the status
word at y=356. Nothing here adds surface to that column.
"""

from __future__ import annotations

import logging
import os
import sys

from collections.abc import Sequence

from PySide6.QtCore import QUrl, QPoint, QRectF, Qt, QTimer
from PySide6.QtGui import QDesktopServices, QAction, QGuiApplication, QKeySequence, QPainter, QPen, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from tunnelconnect import __version__ as app_version
from tunnelconnect import i18n
from tunnelconnect import opening, retry, traffic
from tunnelconnect.qt import paint, theme
from tunnelconnect.qt.licenses_view import LicensesDialog
from tunnelconnect.qt.icons import app_icon_pixmap
from tunnelconnect.qt.profiles import ProfileManager
from tunnelconnect.qt.session import (
    SessionController,
    describe_prerequisites,
    endpoint_label,
    facts_line,
    kind_label,
)
from tunnelconnect.qt.widgets import (
    DiscButton,
    HeaderBar,
    ProfileDropdown,
    RowButton,
    StatusBlock,
    TrafficReadout,
    tray_tooltip,
)

#: The credit line and where it links. No personal name is stored here: the
#: handle is what he publishes under.
ABOUT_CREDIT_NAME = "AUROXION"
ABOUT_CREDIT_URL = "https://github.com/auroxion"


def _menu_style() -> str:
    return f"""
    QMenu {{
        background: {theme.CARD};
        border: 1px solid {theme.MENU_LINE};
        padding: 5px;
        color: {theme.TEXT};
    }}
    QMenu::item {{
        padding: 6px 26px 6px 14px;
        border-radius: 6px;
        color: {theme.TEXT};
    }}
    QMenu::item:selected {{ background: {theme.FIELD_HOVER}; }}
    QMenu::item:disabled {{ color: {theme.FAINT}; }}
    QMenu::separator {{ height: 1px; background: {theme.MENU_LINE}; margin: 5px 8px; }}
    QMenu::indicator {{ width: 0px; }}
    """


class MainPage(QWidget):
    """The approved column: dropdown, disc, status. Nothing else."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(theme.W, theme.PAGE_H)

        self.dropdown = ProfileDropdown(self)
        self.dropdown.move(theme.DD_X, theme.DD_Y - theme.HEADER_H)

        self.disc = DiscButton(self)
        self.disc.move(theme.DISC_X - DiscButton.INSET, theme.DISC_Y - theme.HEADER_H - DiscButton.INSET)

        self.traffic = TrafficReadout(self)
        self.traffic.move(theme.STATUS_X, theme.TRAFFIC_Y - theme.HEADER_H)

        self.status = StatusBlock(self)
        self.status.move(theme.STATUS_X, theme.STATUS_Y - theme.HEADER_H)

        # Tab order: header buttons, picker, disc.
        QWidget.setTabOrder(self.dropdown, self.disc)

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt API
        painter = QPainter(self)
        painter.fillRect(self.rect(), theme.color(theme.BODY))
        painter.end()


class AboutPage(QWidget):
    """The about sheet from the approved frames (08-about)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(theme.W, theme.PAGE_H)
        self.details_row = RowButton(i18n.tr("Details"), self)
        self.details_row.move(20, 300 - theme.HEADER_H)
        self.legal_row = RowButton(i18n.tr("Legal"), self)
        self.legal_row.move(20, 358 - theme.HEADER_H)

    def relabel(self) -> None:
        """Say the rows in the language the window is using now."""
        self.details_row.set_title(i18n.tr("Details"))
        self.legal_row.set_title(i18n.tr("Legal"))
        self.update()

    #: The credit line's box in page coordinates, so a click can be matched to it.
    CREDIT_RECT = QRectF(20, 216 - theme.HEADER_H, 300, 16)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt API
        """Open the credit link when its line is clicked."""
        if self.CREDIT_RECT.contains(event.position()):
            QDesktopServices.openUrl(QUrl(ABOUT_CREDIT_URL))
            return
        super().mouseReleaseEvent(event)

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt API
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.fillRect(self.rect(), theme.color(theme.BODY))

        # The app's own icon, through the same lookup the window and the tray
        # use, instead of a mark drawn here that could drift from the shipped one.
        icon = app_icon_pixmap(192)
        if not icon.isNull():
            painter.drawPixmap(QRectF(122, 64 - theme.HEADER_H, 96, 96).toRect(), icon)

        paint.draw_text(painter, "TunnelConnect", QRectF(20, 184 - theme.HEADER_H, 300, 26),
                        theme.font(21, 700), theme.color(theme.TEXT))
        # A link, so it is drawn in the accent colour and is clickable below.
        # The handle stays as it is published; the words around it do not.
        credit = i18n.tr("Made by: {name}").format(name=ABOUT_CREDIT_NAME)
        paint.draw_text(painter, credit, QRectF(20, 216 - theme.HEADER_H, 300, 16),
                        theme.font(11.5, 400), theme.color(theme.ACCENT))

        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(theme.color(theme.FIELD_HOVER))
        painter.drawRoundedRect(QRectF(140, 242 - theme.HEADER_H, 60, 24), 12, 12)
        paint.draw_text(painter, app_version, QRectF(140, 248 - theme.HEADER_H, 60, 14),
                        theme.font(10, 400, mono=True), theme.color("#9BA3B2"))
        painter.end()


class LogWindow(QDialog):
    """The log surface the terminal button opens; the window itself stays clean.

    One control: Copy, floating over the top corner of the log rather than in a
    row beneath it, so the log gets the whole window. There is no close button -
    the window manager draws one - and Escape closes the dialog like any other.
    """

    #: How long Copy says it copied before going back to its name.
    COPIED_MS = 3000

    def __init__(self, controller: SessionController, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(i18n.tr("TunnelConnect logs"))
        self.setFixedSize(460, 320)
        self.setStyleSheet(f"QDialog {{ background: {theme.BODY}; }}")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)
        self.text = QPlainTextEdit(self)
        self.text.setReadOnly(True)
        self.text.setStyleSheet(
            f"QPlainTextEdit {{ background: {theme.FIELD}; color: {theme.DIM};"
            f" border: 1px solid {theme.LINE}; border-radius: 8px; padding: 8px; }}"
        )
        font = theme.font(11, 400, mono=True)
        self.text.setFont(font)
        layout.addWidget(self.text)
        self._controller = controller
        self.text.setPlainText("\n".join(controller.log_history))

        # Floating, not in the layout: it sits over the log's top corner so the
        # text runs the full height of the window.
        self.copy_button = QPushButton(i18n.tr("Copy"), self)
        self.copy_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_button.setStyleSheet(
            f"QPushButton {{ background: {theme.BTN}; color: {theme.TEXT}; border: 1px solid {theme.LINE};"
            f" border-radius: 8px; padding: 4px 12px; }}"
            f"QPushButton:hover {{ background: {theme.BTN_HOVER}; }}"
        )
        self.copy_button.clicked.connect(self._copy)
        self._copy_timer = QTimer(self)
        self._copy_timer.setSingleShot(True)
        self._copy_timer.setInterval(self.COPIED_MS)
        self._copy_timer.timeout.connect(self._reset_copy)
        self._place_copy()

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt API
        super().resizeEvent(event)
        self._place_copy()

    def _place_copy(self) -> None:
        """Keep the button on the log's bottom edge, on the side the language reads from.

        The log scrolls to the newest line, which is at the bottom, so the space
        the button floats in is taken out of the text's viewport: it sits over
        the log without ever covering a line.
        """
        button = self.copy_button
        button.adjustSize()
        self.text.setViewportMargins(0, 0, 0, button.height() + 16)
        area = self.text.geometry()
        # Clear of the scrollbar, which keeps its own gutter whether it shows or not.
        edge = area.right() - self.text.verticalScrollBar().sizeHint().width()
        x = area.left() + 8 if i18n.is_rtl() else edge - button.width() - 8
        button.move(x, area.bottom() - button.height() - 8)
        button.raise_()

    def _copy(self) -> None:
        QGuiApplication.clipboard().setText("\n".join(self._controller.log_history))
        self.copy_button.setText(i18n.tr("Copied!"))
        self._place_copy()
        self._copy_timer.start()

    def _reset_copy(self) -> None:
        self.copy_button.setText(i18n.tr("Copy"))
        self._place_copy()

    def append(self, line: str) -> None:
        self.text.appendPlainText(line)


class MainWindow(QWidget):
    """The app window: frameless 340x480, drag-and-drop, four states, three interactions."""

    def __init__(self, controller: SessionController | None = None, *, blocked_reason: str = "") -> None:
        super().__init__()
        self.setWindowTitle("TunnelConnect")
        self.setWindowFlags(Qt.WindowType.Window | Qt.WindowType.FramelessWindowHint)
        self.setFixedSize(theme.W, theme.H)
        self.setAcceptDrops(True)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, False)
        # The window itself holds focus until someone tabs into a control, so the
        # idle state shows no focus ring anywhere.
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._set_window_icon()

        self.controller = controller or SessionController(self)
        if blocked_reason:
            self.controller.blocked_reason = blocked_reason
        self._state = "ready"
        self._facts = ""
        self._last_latency = 0.0
        self._degraded_reason = ""
        self._last_short = ""
        self._last_detail = ""
        self._quitting = False
        self._log_window: LogWindow | None = None
        self._profiles_window: ProfileManager | None = None
        self._traffic_meter = traffic.TrafficMeter()
        self._traffic_timer = QTimer(self)
        self._traffic_timer.setInterval(int(traffic.SAMPLE_SECONDS * 1000))
        self._traffic_timer.timeout.connect(self._tick_traffic)

        self.header = HeaderBar(self)
        self.header.move(0, 0)

        self.stack = QStackedWidget(self)
        self.stack.setGeometry(0, theme.HEADER_H, theme.W, theme.PAGE_H)
        self.main_page = MainPage(self.stack)
        self.about_page = AboutPage(self.stack)
        self.stack.addWidget(self.main_page)
        self.stack.addWidget(self.about_page)

        self.dropdown = self.main_page.dropdown
        self.disc = self.main_page.disc
        self.status = self.main_page.status
        self.traffic = self.main_page.traffic

        self.header.menu_clicked.connect(self._on_menu)
        self.header.logs_clicked.connect(self._show_logs)
        self.header.close_clicked.connect(self.close)

        self.dropdown.activated.connect(self._open_profile_popup)
        self.dropdown.chosen.connect(self._on_profile_chosen)
        self.disc.clicked.connect(self._on_disc)

        self.about_page.details_row.clicked.connect(self._show_details)
        self.about_page.legal_row.clicked.connect(self._show_legal)

        self.controller.ready.connect(self._on_ready)
        self.controller.stage.connect(self._on_stage)
        self.controller.connected.connect(self._on_connected)
        self.controller.degraded.connect(self._on_degraded)
        self.controller.failed.connect(self._on_failed)
        self.controller.reconnecting.connect(self._on_reconnecting)
        self.controller.profiles_changed.connect(self._sync_profiles)
        self.controller.load_failed.connect(self._on_load_failed)
        self.controller.needs_passphrase.connect(self._ask_passphrase)
        self.controller.passphrase_rejected.connect(self._on_passphrase_rejected)
        self.controller.log.connect(self._on_log)

        shortcut = QShortcut(QKeySequence("Ctrl+Return"), self)
        shortcut.activated.connect(self.controller.toggle)
        # Quit without hunting for the title bar: Ctrl+Q everywhere, Cmd+Q on macOS.
        for sequence in ("Ctrl+Q", "Meta+Q"):
            quit_shortcut = QShortcut(QKeySequence(sequence), self)
            quit_shortcut.activated.connect(self.close)
        escape = QShortcut(QKeySequence("Escape"), self)
        escape.activated.connect(self._on_escape)

        self.controller.restore()
        self._sync_profiles()
        self._on_ready(facts_line(self.controller.current()))
        self.controller.reclaim_leftovers()
        QTimer.singleShot(0, self._take_initial_focus)

    # -- window plumbing ------------------------------------------------------

    def _set_window_icon(self) -> None:
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
        for candidate in (
            os.path.join(here, "packaging", "icons", "hicolor", "256x256", "apps", "dev.tunnelconnect.App.png"),
            os.path.join(here, "packaging", "icons", "dev.tunnelconnect.App.png"),
        ):
            if os.path.exists(candidate):
                self.setWindowIcon(self.windowIcon().__class__(candidate))
                return

    def _take_initial_focus(self) -> None:
        self.setFocus(Qt.FocusReason.OtherFocusReason)

    def _on_escape(self) -> None:
        if self.stack.currentIndex() == 1:
            self._show_main()
        else:
            self.disc.setFocus(Qt.FocusReason.OtherFocusReason)

    # -- state rendering ------------------------------------------------------

    def _sync_profiles(self) -> None:
        rows = [(p.name, p.connect_host + (f":{p.connect_port}" if p.connect_port else ""))
                for p in self.controller.profiles]
        self.dropdown.set_profiles(rows, self.controller.selected)

    def _open_profile_popup(self) -> None:
        self.dropdown.show_popup()

    def _on_profile_chosen(self, index: int) -> None:
        self.controller.select(index)

    def _render(self, state: str, word: str, detail: str, detail_color: str = theme.SUB) -> None:
        self._state = state
        self._last_detail = detail
        self.disc.set_state(state)
        self.status.set_status(word, detail, self._word_color(state), detail_color)
        # The traffic line belongs to a tunnel that is up: it starts when the
        # tunnel does and goes away with it, so an idle window is unchanged.
        if state == "connected":
            self._start_traffic()
        else:
            self._stop_traffic()

    def _start_traffic(self) -> None:
        if not self._traffic_timer.isActive():
            self._traffic_meter.start()
            self.traffic.set_sample(None)
            self.traffic.setVisible(True)
            self._traffic_timer.start()

    def _stop_traffic(self) -> None:
        if self._traffic_timer.isActive():
            self._traffic_timer.stop()
        self._traffic_meter.stop()
        if self.traffic.isVisible():
            self.traffic.setVisible(False)

    def _tick_traffic(self) -> None:
        self.traffic.set_sample(self._traffic_meter.sample())

    def _word_color(self, state: str) -> str:
        return {
            "ready": theme.READY,
            "connecting": theme.LILAC,
            "connected": theme.MINT,
            "degraded": theme.AMBER,
            "failed": theme.RED,
        }.get(state, theme.READY)

    def _on_ready(self, detail: str) -> None:
        if self.controller.is_active():
            return
        self._facts = detail or facts_line(self.controller.current())
        if self.controller.blocked_reason:
            self._render("ready", i18n.tr("Limited"), self.controller.blocked_reason, theme.FAIL_DETAIL)
            return
        self._render("ready", i18n.tr("Ready"), self._facts)

    def _on_stage(self, text: str) -> None:
        if text == "disconnecting":
            self._render("connecting", i18n.tr("Disconnecting"),
                         self._facts or facts_line(self.controller.current()))
            return
        self._render("connecting", i18n.tr("Connecting"), text)

    def _on_connected(self, latency_ms: float) -> None:
        self._last_latency = latency_ms
        self._facts = facts_line(self.controller.current())
        healthy = i18n.tr("healthy")
        connected = i18n.tr("Connected")
        # The latency is Latin digits and a Latin unit: pinned left-to-right so
        # an Arabic status line does not reorder it into "ms 42". Left-to-right
        # languages get no marks at all, so their text stays exactly as written.
        measured = f"{latency_ms:.0f} ms"
        if i18n.is_rtl():
            measured = f"\u202a{measured}\u202c"
        word = f"{connected} · {measured} · {healthy}" if latency_ms else f"{connected} · {healthy}"
        self._render("connected", word, self._facts)

    #: The status block holds about four lines. A longer reason is cut at a word
    #: boundary and the full text stays in the log, which is one click away.
    DEGRADED_REASON_LIMIT = 170

    def _degraded_line(self, reason: str) -> str:
        text = " ".join(str(reason or "").split())
        if len(text) <= self.DEGRADED_REASON_LIMIT:
            return text
        cut = text[: self.DEGRADED_REASON_LIMIT].rsplit(" ", 1)[0].rstrip(",;:")
        return cut + "…"

    def _on_degraded(self, reason: str) -> None:
        """The tunnel is up and the resolver is not working.

        Its own state, not a failure and not "connected": the traffic goes
        through the tunnel, so tearing it down would take a working tunnel away,
        and saying "Connected" would claim a readiness that is not there. The
        reason line is the helper's own wording, so the window and the log agree
        about what is broken.
        """
        self._degraded_reason = reason
        self._facts = facts_line(self.controller.current())
        self._render(
            "degraded",
            f"{i18n.tr('Tunnel up')} · {i18n.tr('DNS not working')}",
            self._degraded_line(reason),
            theme.FAIL_DETAIL,
        )

    def _on_reconnecting(self, attempt: int, reason: str) -> None:
        """The app is coming back on its own: say so, and say what it costs.

        Retrying is not free here: the kill switch stays up, so while this goes
        on the machine has no internet of its own. After a few rounds the window
        says that plainly and puts itself in front of the person, with Disconnect
        as the way out - the app never gives up on its own.
        """
        if retry.says_plainly(attempt):
            if not self.isVisible():
                self.show()
                self.raise_()
                self.activateWindow()
            self._render(
                "connecting",
                f"{i18n.tr('Still reconnecting')} · {attempt}",
                i18n.tr("internet stays blocked until it connects or you disconnect") + " · " + reason,
                theme.FAIL_DETAIL,
            )
            return
        self._render("connecting", f"{i18n.tr('Reconnecting')} · {attempt}", reason)

    def _on_failed(self, short: str, reason: str) -> None:
        self._last_short = short
        if not self.isVisible():
            # A tunnel that breaks while the window is hidden has to say so.
            self.show()
            self.raise_()
            self.activateWindow()
        # The short label is one of a fixed set the session layer produces, so it
        # is translated for display here rather than inside the failure logic,
        # which also matches on it.
        self._render("failed", f"{i18n.tr('Failed')} · {i18n.tr(short)}", reason, theme.FAIL_DETAIL)

    def _on_log(self, line: str) -> None:
        if self._log_window is not None:
            self._log_window.append(line)

    def _on_disc(self) -> None:
        self.controller.toggle()

    # -- menus ----------------------------------------------------------------

    def _new_menu(self) -> QMenu:
        menu = QMenu(self)
        menu.setStyleSheet(_menu_style())
        return menu

    def _build_menu(self) -> QMenu:
        """The main menu: import, paste, connect, logs, minimise, about, quit.

        Everything the window can do lives here, so no action needs a second icon
        in the header to reach it.
        """
        menu = self._new_menu()
        import_action = QAction(i18n.tr("Import config…"), menu)
        import_action.triggered.connect(self._import_config)
        menu.addAction(import_action)
        paste_action = QAction(i18n.tr("Paste config"), menu)
        paste_action.triggered.connect(self._paste_config)
        menu.addAction(paste_action)
        if self.controller.current() is not None:
            delete_action = QAction(i18n.tr("Delete config…"), menu)
            delete_action.setEnabled(self.controller.can_delete())
            delete_action.triggered.connect(self._delete_current_config)
            menu.addAction(delete_action)
        # The manager exists for what one profile at a time cannot do: import a
        # folder, export, ping, sort, delete the ones that stopped answering.
        # Until this line there was no way to open it at all.
        profiles_action = QAction(f"{i18n.tr('Profiles')}…", menu)
        profiles_action.triggered.connect(self._show_profiles)
        menu.addAction(profiles_action)
        menu.addSeparator()

        if self.controller.is_active():
            disconnect_action = QAction(i18n.tr("Disconnect"), menu)
            disconnect_action.triggered.connect(self.controller.disconnect)
            menu.addAction(disconnect_action)
        else:
            connect_action = QAction(i18n.tr("Connect"), menu)
            connect_action.triggered.connect(self.controller.connect)
            menu.addAction(connect_action)
        copy_action = QAction(i18n.tr("Copy logs"), menu)
        copy_action.triggered.connect(self._copy_logs)
        menu.addAction(copy_action)
        minimize_action = QAction(i18n.tr("Minimize"), menu)
        minimize_action.triggered.connect(self.showMinimized)
        menu.addAction(minimize_action)
        menu.addSeparator()

        about_action = QAction(i18n.tr("About"), menu)
        about_action.triggered.connect(self._show_about)
        menu.addAction(about_action)
        # Not a switch: the automatic check cannot be turned off, so this asks
        # now and shows what it is doing.
        updates_action = QAction(i18n.tr("Check for updates"), menu)
        updates_action.triggered.connect(self._check_updates)
        menu.addAction(updates_action)
        language_menu = menu.addMenu(i18n.tr("Language"))
        for code, name in i18n.languages().items():
            language_action = QAction(name, language_menu)
            language_action.setCheckable(True)
            language_action.setChecked(code == i18n.current())
            language_action.triggered.connect(lambda _checked=False, chosen=code: self._set_language(chosen))
            language_menu.addAction(language_action)
        quit_action = QAction(i18n.tr("Quit"), menu)
        quit_action.triggered.connect(self.quit_app)
        menu.addAction(quit_action)
        return menu

    # -- language -------------------------------------------------------------

    def _set_language(self, code: str) -> None:
        i18n.set_language(code)
        self.controller.set_setting(i18n.SETTING, i18n.current())
        self._apply_language()
        self.controller.log_line(f"language: {i18n.current()}")

    def _apply_language(self) -> None:
        """Mirror the window and say everything again in the chosen language."""
        rtl = i18n.is_rtl()
        QApplication.setLayoutDirection(
            Qt.LayoutDirection.RightToLeft if rtl else Qt.LayoutDirection.LeftToRight
        )
        self.header.apply_direction()
        # The manager builds its own labels once, in the language it opened in.
        # Dropping it here means the next open speaks the new one rather than
        # sitting there half translated.
        if self._profiles_window is not None:
            self._profiles_window.close()
            self._profiles_window = None
        # The log window was built in the old language too, and it is cheap to
        # reopen: closing it here means the next open speaks the new one.
        if self._log_window is not None:
            self._log_window.close()
            self._log_window = None
        # Tooltips are set when a widget is built, so they do not follow a
        # language change on their own.
        self.disc.setToolTip(i18n.tr("Connect / disconnect"))
        self.about_page.relabel()
        tray = getattr(self, "_tray", None)
        if tray is not None:
            tray.setToolTip(tray_tooltip(self._state))
        self._relabel()
        self.update()

    def _relabel(self) -> None:
        """Re-render the state it is in, with the words of the new language."""
        if self._state == "connected":
            self._on_connected(self._last_latency)
            return
        if self._state == "ready":
            self._on_ready(self._facts)
            return
        if self._state == "degraded":
            self._on_degraded(getattr(self, "_degraded_reason", "") or self._last_detail)
            return
        if self._state == "failed":
            self._render("failed", f"{i18n.tr('Failed')} · {i18n.tr(self._last_short)}",
                         self._last_detail, theme.FAIL_DETAIL)
            return
        self._render("connecting", i18n.tr("Connecting"), self._last_detail)

    def ask_language_once(self) -> None:
        """Ask which language to use the first time, and only the first time.

        Skipping it (Escape, or closing the box) keeps whatever the desktop
        speaks when that is one of the four, and English otherwise, so a person
        who dismisses the question still gets a window they can read.
        """
        if self.controller.setting(i18n.SETTING):
            i18n.set_language(str(self.controller.setting(i18n.SETTING)))
            self._apply_language()
            return

        dialog = QDialog(self)
        dialog.setWindowTitle(i18n.tr("Choose your language"))
        dialog.setFixedSize(300, 240)
        dialog.setStyleSheet(f"QDialog {{ background: {theme.BODY}; }}")
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(18, 18, 18, 18)
        heading = QLabel(i18n.tr("Choose your language"), dialog)
        heading.setFont(theme.font(13, 600))
        heading.setStyleSheet(f"color: {theme.TEXT};")
        layout.addWidget(heading)
        hint = QLabel(i18n.tr("You can change this later from the menu."), dialog)
        hint.setWordWrap(True)
        hint.setFont(theme.font(11, 400))
        hint.setStyleSheet(f"color: {theme.DIM};")
        layout.addWidget(hint)

        chosen = {"code": i18n.system_default()}
        for code, name in i18n.languages().items():
            button = QPushButton(name, dialog)
            button.setStyleSheet(
                f"QPushButton {{ background: {theme.BTN}; color: {theme.TEXT}; border: 1px solid {theme.LINE};"
                f" border-radius: 8px; padding: 7px 12px; text-align: center; }}"
                f"QPushButton:hover {{ background: {theme.BTN_HOVER}; }}"
            )
            button.clicked.connect(lambda _checked=False, picked=code: (chosen.update(code=picked),
                                                                       dialog.accept()))
            layout.addWidget(button)
        layout.addStretch(1)
        dialog.exec()
        self._set_language(chosen["code"])

    def _check_updates(self) -> None:
        """The menu's check, handed to the prompt that owns the update flow."""
        prompt = getattr(self, "_update_prompt", None)
        if prompt is None:
            return
        prompt.check_now()

    def _on_menu(self) -> None:
        if self.stack.currentIndex() == 1:
            self._show_main()
            return
        menu = self._build_menu()
        # Under the button that opened it, on whichever side that button sits.
        # A fixed 12 put the list at the header's left edge, which in Arabic is
        # the far side of the window from the menu icon.
        button = self.header.menu_button
        if i18n.is_rtl():
            x = button.x() + button.width() - menu.sizeHint().width()
        else:
            x = button.x()
        menu.exec(self.header.mapToGlobal(QPoint(x, theme.HEADER_H - 6)))

    def _copy_logs(self) -> None:
        QGuiApplication.clipboard().setText("\n".join(self.controller.log_history))

    def _import_config(self) -> None:
        paths, _filter = QFileDialog.getOpenFileNames(
            self, i18n.tr("Import config"), "", opening.file_dialog_filter()
        )
        if paths:
            self.controller.load_files(paths)

    def open_configs(self, paths: Sequence[str]) -> None:
        """Import configs the app was handed instead of having them dragged in.

        A ``.tls`` double-clicked in Explorer, picked from "Open with", or given
        to a second launch that handed it over: the window comes forward and the
        files are imported. A path that cannot be imported says so on screen,
        because from the outside a double-click that does nothing looks like the
        app is broken.
        """
        self.show()
        self.raise_()
        self.activateWindow()
        accepted: list[str] = []
        problems: list[str] = []
        for path in paths:
            ok, reason = opening.openable(path)
            if ok:
                accepted.append(path)
            else:
                problems.append(reason)
        if accepted:
            self.controller.load_files(accepted)
        if problems:
            self._message(
                i18n.tr("Cannot open that file" if len(problems) == 1 else "Cannot open those files"),
                "\n\n".join(problems),
            )

    def _on_load_failed(self, reason: str) -> None:
        """Nothing usable came out of the file that was opened: say so, don't just log."""
        self._message(i18n.tr("Cannot open that file"), reason)

    def _ask_passphrase(self, path: str, name: str, problem: str = "") -> None:
        """Ask for a locked config's passphrase and hand it back to the loader.

        The field is masked and the dialog is modal: the file cannot be used
        without the passphrase, so there is nothing else to do until this is
        answered or dismissed.
        """
        dialog = QDialog(self)
        dialog.setWindowTitle(i18n.tr("This config is locked"))
        dialog.setFixedSize(340, 210)
        dialog.setStyleSheet(f"QDialog {{ background: {theme.BODY}; }}")
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        heading = QLabel(name, dialog)
        heading.setFont(theme.font(11.5, 600))
        heading.setStyleSheet(f"color: {theme.TEXT};")
        heading.setWordWrap(True)
        heading.setAlignment(
            Qt.AlignmentFlag.AlignRight if i18n.is_rtl() else Qt.AlignmentFlag.AlignLeft
        )
        layout.addWidget(heading)

        prompt = QLabel(i18n.tr("Enter the passphrase this config was exported with."), dialog)
        prompt.setWordWrap(True)
        prompt.setFont(theme.font(11.5, 400))
        prompt.setStyleSheet(f"color: {theme.DIM};")
        layout.addWidget(prompt)

        field = QLineEdit(dialog)
        field.setEchoMode(QLineEdit.EchoMode.Password)
        field.setStyleSheet(
            f"QLineEdit {{ background: {theme.BTN}; color: {theme.TEXT}; border: 1px solid {theme.LINE};"
            f" border-radius: 8px; padding: 6px 8px; }}"
        )
        layout.addWidget(field)

        if problem:
            wrong = QLabel(problem, dialog)
            wrong.setWordWrap(True)
            wrong.setFont(theme.font(11, 400))
            wrong.setStyleSheet(f"color: {theme.RED};")
            wrong.setAlignment(
                Qt.AlignmentFlag.AlignRight if i18n.is_rtl() else Qt.AlignmentFlag.AlignLeft
            )
            layout.addWidget(wrong)

        layout.addStretch(1)
        row = QHBoxLayout()
        cancel = QPushButton(i18n.tr("Cancel"), dialog)
        cancel.clicked.connect(dialog.reject)
        unlock = QPushButton(i18n.tr("Unlock"), dialog)
        unlock.setDefault(True)
        unlock.clicked.connect(dialog.accept)
        for button in (cancel, unlock):
            button.setStyleSheet(
                f"QPushButton {{ background: {theme.BTN}; color: {theme.TEXT}; border: 1px solid {theme.LINE};"
                f" border-radius: 8px; padding: 6px 16px; }}"
                f"QPushButton:hover {{ background: {theme.BTN_HOVER}; }}"
            )
        row.addWidget(cancel)
        row.addWidget(unlock)
        layout.addLayout(row)

        field.setFocus()
        if dialog.exec() != QDialog.DialogCode.Accepted:
            self.controller.log_line(f"{name}: left locked, no passphrase entered")
            return
        typed = field.text()
        if not typed:
            self.controller.log_line(f"{name}: left locked, no passphrase entered")
            return
        self.controller.load_files([path], passphrase=typed)

    def _on_passphrase_rejected(self, path: str, name: str, reason: str) -> None:
        """The passphrase was wrong: say so on the same dialog, don't start over."""
        self._ask_passphrase(
            path, name, problem=i18n.tr("That passphrase did not open this config. Try again.")
        )

    def _paste_config(self) -> None:
        text = QGuiApplication.clipboard().text()
        if text.strip():
            self.controller.load_text(text)

    def _delete_current_config(self) -> None:
        """Remove the selected config, after asking: there is no undo for it."""
        profile = self.controller.current()
        if profile is None:
            return
        if not self.controller.can_delete():
            self.controller.log_line("not deleting a config while the tunnel is up; disconnect first")
            return
        answer = QMessageBox.question(
            self,
            i18n.tr("Delete config"),
            i18n.tr('Delete "{name}" ({kind} · {endpoint})?').format(
                name=profile.name, kind=kind_label(profile), endpoint=endpoint_label(profile)
            )
            + "\n\n"
            + i18n.tr("It is removed from TunnelConnect. The file it was imported from stays where "
                      "it is, so you can import it again."),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.controller.delete_current()

    # -- pages ----------------------------------------------------------------

    def _show_about(self) -> None:
        self.header.set_title(i18n.tr("About"))
        self.header.set_back(True)
        self.stack.setCurrentIndex(1)

    def _show_main(self) -> None:
        self.header.set_title("TunnelConnect")
        self.header.set_back(False)
        self.stack.setCurrentIndex(0)

    def _show_profiles(self) -> None:
        if self._profiles_window is None:
            self._profiles_window = ProfileManager(self.controller, self)
        self._profiles_window.refresh()
        self._profiles_window.show()
        self._profiles_window.raise_()
        self._profiles_window.activateWindow()

    def _show_logs(self) -> None:
        if self._log_window is None:
            self._log_window = LogWindow(self.controller, self)
            self._log_window.finished.connect(self._on_logs_closed)
        self._log_window.show()
        self._log_window.raise_()

    def _on_logs_closed(self, _result: int) -> None:
        self._log_window = None

    def _show_details(self) -> None:
        profile = self.controller.current()
        def row(label: str, value: str) -> str:
            # A monospace block: the column is padded, so a longer word in another
            # language still lines up under the one above it.
            return f"{i18n.tr(label).ljust(10)}{value}"

        lines = [
            row("version", app_version),
            row("platform", sys.platform),
            row("profile", profile.name if profile else "-"),
            row("kind", kind_label(profile) if profile else "-"),
            row("endpoint", profile.connect_host + ":" + str(profile.connect_port) if profile else "-"),
            "",
            i18n.tr("full device needs:"),
            describe_prerequisites(),
        ]
        self._message(i18n.tr("Details"), "\n".join(lines))

    def _show_legal(self) -> None:
        # The licences are files in the build, not a paragraph: the About screen
        # opens the texts themselves, including the ones the bundled cores
        # shipped with.
        LicensesDialog(self).exec()

    def _message(self, title: str, body: str) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle(title)
        dialog.setFixedSize(340, 190)
        dialog.setStyleSheet(f"QDialog {{ background: {theme.BODY}; }}")
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(16, 16, 16, 16)
        label = QLabel(body, dialog)
        label.setWordWrap(True)
        label.setAlignment(
            Qt.AlignmentFlag.AlignRight if i18n.is_rtl() else Qt.AlignmentFlag.AlignLeft
        )
        label.setFont(theme.font(11.5, 400, mono=True))
        label.setStyleSheet(f"color: {theme.DIM};")
        layout.addWidget(label)
        close = QPushButton(i18n.tr("Close"), dialog)
        close.clicked.connect(dialog.accept)
        close.setStyleSheet(
            f"QPushButton {{ background: {theme.BTN}; color: {theme.TEXT}; border: 1px solid {theme.LINE};"
            f" border-radius: 8px; padding: 6px 16px; }}"
            f"QPushButton:hover {{ background: {theme.BTN_HOVER}; }}"
        )
        layout.addWidget(close, alignment=Qt.AlignmentFlag.AlignRight)
        dialog.exec()

    # -- drag and drop --------------------------------------------------------

    def dragEnterEvent(self, event) -> None:  # noqa: N802 - Qt API
        data = event.mimeData()
        if data.hasUrls() and any(url.isLocalFile() for url in data.urls()):
            event.acceptProposedAction()
            return
        event.ignore()

    def dropEvent(self, event) -> None:  # noqa: N802 - Qt API
        paths = [url.toLocalFile() for url in event.mimeData().urls() if url.isLocalFile()]
        if paths:
            self.controller.load_files(paths)
            event.acceptProposedAction()
            return
        event.ignore()

    # -- lifecycle ------------------------------------------------------------

    def shutdown(self) -> None:
        self.controller.shutdown()

    def quit_app(self) -> None:
        """Quit for real, even with the tunnel up (the menu's Quit)."""
        self._quitting = True
        self.close()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt API
        if not self._quitting and self.controller.is_active():
            # The tunnel is up: closing the window must not take it down. Hide
            # instead, and let a second launch bring the window back.
            event.ignore()
            self.hide()
            self.controller.log_line(
                "window hidden; the tunnel keeps running. Launch TunnelConnect again to bring the window back"
            )
            return
        # Closing must always complete: a failure while tearing the tunnel down
        # would otherwise leave a window that cannot be closed at all.
        try:
            self.shutdown()
        except Exception:  # noqa: BLE001
            logging.getLogger("tunnelconnect").exception("teardown during close failed")
        if self._log_window is not None:
            self._log_window.close()
            self._log_window = None
        event.accept()
        app = QApplication.instance()
        if app is not None:
            app.quit()


def main_window_for_tests(controller: SessionController) -> MainWindow:
    """Small seam for the screenshot harness and the geometry tests."""
    window = MainWindow(controller)
    window.show()
    return window


__all__ = ["MainWindow", "MainPage", "AboutPage", "LogWindow", "main_window_for_tests"]
