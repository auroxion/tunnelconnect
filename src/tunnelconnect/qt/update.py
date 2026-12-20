"""The update prompt: one question, then out of the way.

The check itself is in :mod:`tunnelconnect.update` and knows nothing about Qt.
This module owns the two things that need a window: the question, and the
download that only happens if the answer was yes.

Nothing here blocks the window. The check runs on a thread, the answer arrives
through a signal, and the dialog appears when the app is idle - never on top of
a connect that is already under way.
"""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QDialog,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

from tunnelconnect import __version__, i18n, update
from tunnelconnect.qt import theme

#: How long after the window appears before the check starts. Long enough that
#: the first paint is done and the check is not part of the launch.
_START_DELAY_MS = 1500


class UpdateDialog(QDialog):
    """Names the version, shows the notes, and asks. Two answers, no more."""

    def __init__(self, release: update.Release, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle(i18n.tr("Update available"))
        self.setFixedSize(340, 300)
        self.setStyleSheet(f"QDialog {{ background: {theme.BODY}; }}")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        headline = QLabel(
            i18n.tr("TunnelConnect {version} is available").format(version=release.version), self
        )
        headline.setFont(theme.font(13, 600))
        headline.setStyleSheet(f"color: {theme.TEXT};")
        headline.setWordWrap(True)
        layout.addWidget(headline)

        current = QLabel(i18n.tr("You have {version}").format(version=__version__), self)
        current.setFont(theme.font(10.5, 400))
        current.setStyleSheet(f"color: {theme.SUB};")
        layout.addWidget(current)

        notes = QPlainTextEdit(self)
        notes.setReadOnly(True)
        notes.setPlainText(
            release.notes.strip()
            or i18n.tr("No release notes were published for this version.")
        )
        notes.setFont(theme.font(10.5, 400, mono=True))
        notes.setStyleSheet(
            f"QPlainTextEdit {{ background: {theme.BTN}; color: {theme.DIM};"
            f" border: 1px solid {theme.LINE}; border-radius: 8px; padding: 6px; }}"
        )
        layout.addWidget(notes, 1)

        where = QLabel(
            i18n.tr("Downloads {asset} and opens it. Nothing is installed for you.").format(
                asset=release.asset_name),
            self,
        )
        where.setFont(theme.font(10, 400))
        where.setStyleSheet(f"color: {theme.SUB};")
        where.setWordWrap(True)
        layout.addWidget(where)

        buttons = QVBoxLayout()
        buttons.setSpacing(6)
        self.download_button = QPushButton(i18n.tr("Download"), self)
        self.download_button.setDefault(True)
        self.download_button.clicked.connect(self.accept)
        self.download_button.setStyleSheet(
            f"QPushButton {{ background: {theme.ACCENT}; color: #0B0D10; border: none;"
            f" border-radius: 8px; padding: 7px 16px; font-weight: 600; }}"
        )
        later = QPushButton(i18n.tr("Later"), self)
        later.clicked.connect(self.reject)
        later.setStyleSheet(
            f"QPushButton {{ background: {theme.BTN}; color: {theme.TEXT};"
            f" border: 1px solid {theme.LINE}; border-radius: 8px; padding: 6px 16px; }}"
            f"QPushButton:hover {{ background: {theme.BTN_HOVER}; }}"
        )
        buttons.addWidget(self.download_button)
        buttons.addWidget(later)
        layout.addLayout(buttons)

        # A right-to-left language reads from the right edge, so the three lines
        # of text are aligned there rather than left where the box begins.
        edge = Qt.AlignmentFlag.AlignRight if i18n.is_rtl() else Qt.AlignmentFlag.AlignLeft
        for label in (headline, current, where):
            label.setAlignment(edge)


class UpdatePrompt(QObject):
    """Asks GitHub once per launch, and only acts on a yes."""

    found = Signal(object)
    #: Emitted from the download thread, delivered on the window's thread.
    downloaded = Signal(object, object)
    failed = Signal(object, str)

    def __init__(self, controller, window) -> None:
        super().__init__(window)
        self.controller = controller
        self.window = window
        self._pending: update.Release | None = None
        self._asked = False
        self.found.connect(self._offer)
        self.downloaded.connect(self._open)
        self.failed.connect(self._tell_failed)

    # -- the check -----------------------------------------------------------

    def start(self) -> None:
        """Start the one check this launch gets, or explain why there is none."""
        if not self.controller.setting(update.SETTING_ENABLED, True):
            self.controller.log_line("update check is off (Settings: check_for_updates)")
            return
        if self.controller.is_active():
            # Never during a connect: the tunnel is the thing that matters.
            return
        threading.Thread(target=self._worker, daemon=True, name="tunnelconnect-update").start()

    def _worker(self) -> None:
        release = update.check()
        if release is not None:
            self.found.emit(release)

    # -- the question --------------------------------------------------------

    def _offer(self, release: update.Release) -> None:
        if self._asked:
            return
        if update.declined_today(self.controller.setting(update.SETTING_DECLINED), release):
            return
        if self.controller.is_active():
            # A dialog over a connect is worse than a late dialog: wait for idle.
            self._pending = release
            self.controller.ready.connect(self._offer_pending, Qt.ConnectionType.UniqueConnection)
            return
        self._ask(release)

    def _offer_pending(self, *_args) -> None:
        release, self._pending = self._pending, None
        try:
            self.controller.ready.disconnect(self._offer_pending)
        except (RuntimeError, TypeError):
            pass
        if release is not None:
            self._offer(release)

    def _ask(self, release: update.Release) -> None:
        self._asked = True
        dialog = UpdateDialog(release, self.window)
        answer = dialog.exec()
        if answer != QDialog.DialogCode.Accepted:
            self.controller.set_setting(update.SETTING_DECLINED, update.remember_declined(release))
            self.controller.log_line(f"update to {release.version} declined for today")
            return
        self.controller.log_line(f"downloading TunnelConnect {release.version} …")
        threading.Thread(target=self._download, args=(release,), daemon=True,
                         name="tunnelconnect-update-download").start()

    # -- the download --------------------------------------------------------

    def _download(self, release: update.Release) -> None:
        """Runs on a worker thread: it reaches the window through signals only."""
        try:
            path = update.download(release, update.downloads_directory())
        except Exception as exc:
            reason = str(exc)
            self.controller.log_line(f"could not download the update: {reason}")
            self.failed.emit(release, reason)
            return
        self.controller.log_line(f"saved the update to {path}")
        self.downloaded.emit(path, release)

    def _open(self, path: Path, release: update.Release) -> None:
        """Open it where that is what a person expects, and say where it is either way."""
        if sys.platform == "win32":
            try:
                os.startfile(str(path))  # the installer the person just said yes to
                self.window._message(
                    i18n.tr("Downloaded"),
                    i18n.tr("TunnelConnect {version} is saved to\n{path}\n\nThe installer is open.").format(
                        version=release.version, path=path),
                )
                return
            except OSError:
                pass
        elif sys.platform.startswith("linux"):
            try:
                path.chmod(0o755)
            except OSError:
                pass
        self.window._message(
            i18n.tr("Downloaded"),
            i18n.tr("TunnelConnect {version} is saved to\n{path}\n\nNothing was installed.").format(
                version=release.version, path=path),
        )
        QDesktopServices.openUrl(Path(path).parent.as_uri())

    def _tell_failed(self, release: update.Release, reason: str) -> None:
        self.window._message(
            i18n.tr("Update not downloaded"),
            f"{release.summary()}\n\n{reason}\n\nThe release page is {release.page_url}",
        )
