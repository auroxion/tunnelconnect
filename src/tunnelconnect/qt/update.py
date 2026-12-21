"""The update prompt: one question, then out of the way.

The check itself is in :mod:`tunnelconnect.update` and knows nothing about Qt.
This module owns the three things that need a window: the check somebody asked
for, the question, and the download that only happens if the answer was yes.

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
    QProgressBar,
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


class UpdateCheckDialog(QDialog):
    """The check a person asked for: it says it is working, and it can be stopped.

    The check at launch stays silent because nobody asked for it. This one opens
    from the menu, so it has to answer: a bar while it waits, a word when there
    is nothing newer, and Cancel that takes effect at once. Cancelling does not
    wait for the request to come back - the window changes state immediately and
    the reply, whenever it lands, is dropped.
    """

    #: The answer, carried from the worker thread to the window's thread.
    checked = Signal(object)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.outcome: update.CheckOutcome | None = None
        self.release: update.Release | None = None
        self.cancelled = False
        self._running = True

        self.setWindowTitle(i18n.tr("Check for updates"))
        self.setFixedSize(320, 120)
        self.setStyleSheet(f"QDialog {{ background: {theme.BODY}; }}")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(8)

        self.headline = QLabel(i18n.tr("Checking for updates…"), self)
        self.headline.setFont(theme.font(12, 600))
        self.headline.setStyleSheet(f"color: {theme.TEXT};")
        self.headline.setWordWrap(True)
        layout.addWidget(self.headline)

        self.bar = QProgressBar(self)
        self.bar.setRange(0, 0)          # busy, not a percentage: there is no total
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(6)
        self.bar.setStyleSheet(
            f"QProgressBar {{ background: {theme.BTN}; border: 1px solid {theme.LINE};"
            f" border-radius: 3px; }}"
            f"QProgressBar::chunk {{ background: {theme.ACCENT}; border-radius: 3px; }}"
        )
        layout.addWidget(self.bar)

        self.detail = QLabel("", self)
        self.detail.setFont(theme.font(10, 400))
        self.detail.setStyleSheet(f"color: {theme.SUB};")
        self.detail.setWordWrap(True)
        layout.addWidget(self.detail)
        layout.addStretch(1)

        self.button = QPushButton(i18n.tr("Cancel"), self)
        self.button.setStyleSheet(
            f"QPushButton {{ background: {theme.BTN}; color: {theme.TEXT};"
            f" border: 1px solid {theme.LINE}; border-radius: 8px; padding: 6px 16px; }}"
            f"QPushButton:hover {{ background: {theme.BTN_HOVER}; }}"
        )
        self.button.clicked.connect(self._on_button)
        edge = Qt.AlignmentFlag.AlignLeft if i18n.is_rtl() else Qt.AlignmentFlag.AlignRight
        layout.addWidget(self.button, 0, edge)

        self.checked.connect(self._finish)

    # -- the check -----------------------------------------------------------

    def start(self) -> None:
        """Begin the check. Returns at once; the answer arrives through a signal."""
        threading.Thread(
            target=self._worker, daemon=True, name="tunnelconnect-update-check"
        ).start()

    def _worker(self) -> None:
        self.checked.emit(update.check_outcome())

    def _finish(self, outcome: update.CheckOutcome) -> None:
        if not self._running:            # cancelled: the reply is no longer wanted
            return
        self._running = False
        self.outcome = outcome
        self.bar.hide()
        self.button.setText(i18n.tr("Close"))
        if outcome.release is not None:
            self.release = outcome.release
            self.accept()
            return
        if outcome.reason:
            self.headline.setText(i18n.tr("Could not check for updates"))
            self.detail.setText(outcome.reason)
            return
        self.headline.setText(i18n.tr("You are up to date"))
        self.detail.setText(
            i18n.tr("TunnelConnect {version} is the newest version.").format(version=__version__)
        )

    # -- stopping it ---------------------------------------------------------

    def _on_button(self) -> None:
        if not self._running:            # already answered: the button is Close
            self.reject()
            return
        self.cancelled = True
        self._stop()
        self.headline.setText(i18n.tr("Update check cancelled"))
        self.button.setText(i18n.tr("Close"))

    def _stop(self) -> None:
        """Stop expecting an answer, without waiting for the request to return."""
        self._running = False
        self.bar.hide()

    def reject(self) -> None:
        # Escape, the window's X and Close all mean the same thing: no answer
        # is wanted any more, so a late one must not reopen anything.
        if self._running:
            self.cancelled = True
            self._stop()
        super().reject()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt's spelling
        if self._running:
            self.cancelled = True
            self._stop()
        super().closeEvent(event)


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
        self._pending: tuple[update.Release, bool] | None = None
        self._asked = False
        self.found.connect(self._offer)
        self.downloaded.connect(self._open)
        self.failed.connect(self._tell_failed)

    # -- the check -----------------------------------------------------------

    def start(self) -> None:
        """Start the one automatic check this launch gets.

        There is no switch that turns it off. The check is quiet, it only speaks
        when there is a newer version, and "Later" is the answer for a person who
        does not want it today.
        """
        if self.controller.is_active():
            # Never during a connect: the tunnel is the thing that matters.
            return
        threading.Thread(target=self._worker, daemon=True, name="tunnelconnect-update").start()

    def _worker(self) -> None:
        release = update.check()
        if release is not None:
            self.found.emit(release)

    # -- the check a person asked for ----------------------------------------

    def check_now(self) -> None:
        """The menu's check: it shows what it is doing, and it can be stopped."""
        dialog = UpdateCheckDialog(self.window)
        dialog.start()
        dialog.exec()
        if dialog.cancelled:
            self.controller.log_line("update check cancelled")
            return
        if dialog.release is not None:
            self.controller.log_line(f"update check found {dialog.release.version}")
            # Somebody clicked, so today's "Later" does not silence this one.
            self._offer(dialog.release, ignore_declined=True)
            return
        reason = dialog.outcome.reason if dialog.outcome is not None else ""
        self.controller.log_line(f"update check: no answer ({reason})" if reason
                                 else "update check: nothing newer")

    # -- the question --------------------------------------------------------

    def _offer(self, release: update.Release, ignore_declined: bool = False) -> None:
        if self._asked:
            return
        if not ignore_declined and update.declined_today(
            self.controller.setting(update.SETTING_DECLINED), release
        ):
            return
        if self.controller.is_active():
            # A dialog over a connect is worse than a late dialog: wait for idle.
            self._pending = (release, ignore_declined)
            self.controller.ready.connect(self._offer_pending, Qt.ConnectionType.UniqueConnection)
            return
        self._ask(release)

    def _offer_pending(self, *_args) -> None:
        pending, self._pending = self._pending, None
        try:
            self.controller.ready.disconnect(self._offer_pending)
        except (RuntimeError, TypeError):
            pass
        if pending is not None:
            release, ignore_declined = pending
            self._offer(release, ignore_declined=ignore_declined)

    def _ask(self, release: update.Release) -> None:
        self._asked = True
        try:
            dialog = UpdateDialog(release, self.window)
            answer = dialog.exec()
        finally:
            # Answered, one way or the other. Left set, the second check in a
            # session - the menu's - closed its progress dialog and then did
            # nothing at all, because this guard was still up from the first.
            self._asked = False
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
            download = update.download(release, update.downloads_directory())
        except Exception as exc:
            reason = str(exc)
            self.controller.log_line(f"could not download the update: {reason}")
            self.failed.emit(release, reason)
            return
        self.controller.log_line(
            f"saved the update to {download.path}"
            + ("" if download.verified else " (no digest was published for it, so it is unverified)")
        )
        self.downloaded.emit(download, release)

    def _open(self, download: update.Download, release: update.Release) -> None:
        """Open it where that is what a person expects, and say where it is either way.

        Windows runs the installer, so it only does that for a file whose bytes
        matched the digest GitHub reports. An unverified file is left on disk
        and named: running a binary nobody checked is the one thing this path
        must not do.
        """
        path = download.path
        if not download.verified:
            self.window._message(
                i18n.tr("Downloaded"),
                i18n.tr(
                    "TunnelConnect {version} is saved to\n{path}\n\nIt could not be checked "
                    "against the digest GitHub reports, so it was not opened. Verify it before "
                    "running it."
                ).format(version=release.version, path=path),
            )
            QDesktopServices.openUrl(Path(path).parent.as_uri())
            return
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
