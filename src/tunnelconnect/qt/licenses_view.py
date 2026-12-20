"""The licences screen: every text this build carries, readable inside the app.

A release bundles xray, sing-box, Wintun and Cronet, and each of their licences
asks for the text to travel with the binary. Shipping the files is half of it;
the other half is that a person can open them without going hunting through the
installation folder, so the About screen has a row that opens this.

The list is whatever the build put in its ``licenses`` folder, so a component
added to a release shows up here without this file changing.
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tunnelconnect import __version__ as app_version
from tunnelconnect import i18n, licenses
from tunnelconnect.qt import theme


class LicensesDialog(QDialog):
    """A list of the licence texts on the left, the chosen one on the right."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(i18n.tr("Licences"))
        self.resize(560, 420)
        self.setStyleSheet(f"QDialog {{ background: {theme.BODY}; }}")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        headline = QLabel(f"TunnelConnect {app_version}", self)
        headline.setFont(theme.font(13, 600))
        headline.setStyleSheet(f"color: {theme.TEXT};")
        layout.addWidget(headline)

        line = QLabel(
            i18n.tr("TunnelConnect is licensed under Apache-2.0. The cores it carries keep their own "
                    "licences, and each text is below."),
            self,
        )
        line.setWordWrap(True)
        line.setFont(theme.font(10.5, 400))
        line.setStyleSheet(f"color: {theme.SUB};")
        line.setAlignment(
            Qt.AlignmentFlag.AlignRight if i18n.is_rtl() else Qt.AlignmentFlag.AlignLeft
        )
        layout.addWidget(line)

        self._texts = licenses.bundled_licenses()

        body = QHBoxLayout()
        body.setSpacing(10)
        self.list = QListWidget(self)
        self.list.setFixedWidth(210)
        # Long titles are elided rather than wrapped: a wrapped row makes the
        # list jump as the selection moves.
        self.list.setWordWrap(False)
        self.list.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.list.setStyleSheet(
            f"QListWidget {{ background: {theme.BTN}; color: {theme.TEXT};"
            f" border: 1px solid {theme.LINE}; border-radius: 8px; }}"
        )
        for licence in self._texts:
            self.list.addItem(licence.title)
        body.addWidget(self.list)

        self.view = QPlainTextEdit(self)
        self.view.setReadOnly(True)
        self.view.setFont(theme.font(9.5, 400, mono=True))
        self.view.setStyleSheet(
            f"QPlainTextEdit {{ background: {theme.BTN}; color: {theme.DIM};"
            f" border: 1px solid {theme.LINE}; border-radius: 8px; padding: 6px; }}"
        )
        body.addWidget(self.view, 1)
        layout.addLayout(body, 1)

        self.list.currentRowChanged.connect(self._show)
        if self._texts:
            self.list.setCurrentRow(0)
        else:
            self.view.setPlainText(i18n.tr("This build carries no licence files."))

        close = QPushButton(i18n.tr("Close"), self)
        close.clicked.connect(self.accept)
        close.setStyleSheet(
            f"QPushButton {{ background: {theme.BTN}; color: {theme.TEXT};"
            f" border: 1px solid {theme.LINE}; border-radius: 8px; padding: 6px 16px; }}"
            f"QPushButton:hover {{ background: {theme.BTN_HOVER}; }}"
        )
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(close)
        layout.addLayout(row)

    def _show(self, row: int) -> None:
        if 0 <= row < len(self._texts):
            self.view.setPlainText(self._texts[row].text())
            self.view.moveCursor(self.view.textCursor().MoveOperation.Start)

    def titles(self) -> list[str]:
        """What the list shows, for a test that does not want to read pixels."""
        return [self.list.item(index).text() for index in range(self.list.count())]


__all__ = ["LicensesDialog"]
