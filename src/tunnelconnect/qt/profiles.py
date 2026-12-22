"""The profile manager: batch actions over the configs the app holds.

The main window shows one config at a time, which is the right shape for
connecting and the wrong one for housekeeping. This window lists them all and
does the things that only make sense in bulk: import a folder's worth, export
what is here, test which servers answer, sort, and delete - including every
config whose server no longer answers.

It changes the controller, never the files a config came from: deleting here
forgets the app's copy, exactly as the menu's delete does.
"""

from __future__ import annotations

import json
import threading
from typing import Any

from PySide6.QtCore import QItemSelection, QItemSelectionModel, Qt, Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from tunnelconnect import i18n, opening, probe, storage
from tunnelconnect.profile import ConnectionProfile
from tunnelconnect.qt import theme
from tunnelconnect.qt.session import SessionController, endpoint_label, kind_label

_COLUMNS = ("Name", "Protocol", "Endpoint", "Test")


class ProfileManager(QDialog):
    """Every profile, with the batch actions the menu cannot offer."""

    #: One step of a running test: a result landed, or the next profile started.
    progress = Signal()

    def __init__(self, controller: SessionController, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(i18n.tr("Profiles"))
        self.setMinimumSize(640, 460)
        self.setStyleSheet(f"QDialog {{ background: {theme.BODY}; }}")
        self._controller = controller
        #: Last test per profile key: absent means "not asked yet", a result
        #: carries whether the profile actually connected and why not.
        #: "not asked yet". Kept here because it is a view of this window's work,
        #: not part of a profile.
        self._pings: dict[str, probe.ProbeResult] = {}
        #: Profiles in the running test: "testing" for the one being probed now,
        #: "queued" for the ones behind it. Cleared as each one finishes.
        self._queue: dict[str, str] = {}
        #: The worker thread writes both dicts while the window reads them.
        self._lock = threading.Lock()
        self._testing = False
        self.progress.connect(self._on_progress, Qt.ConnectionType.QueuedConnection)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        self.table = QTableWidget(0, len(_COLUMNS), self)
        self.table.setHorizontalHeaderLabels([i18n.tr(name) for name in _COLUMNS])
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.setStyleSheet(
            f"QTableWidget {{ background: {theme.CARD}; color: {theme.TEXT};"
            f" border: 1px solid {theme.LINE}; gridline-color: {theme.LINE}; }}"
            f"QHeaderView::section {{ background: {theme.HEAD}; color: {theme.DIM};"
            f" border: none; padding: 6px; }}"
            f"QTableWidget::item:selected {{ background: {theme.FIELD_HOVER}; color: {theme.TEXT}; }}"
        )
        layout.addWidget(self.table, 1)

        self.status = QLabel("", self)
        self.status.setStyleSheet(f"color: {theme.DIM};")
        layout.addWidget(self.status)

        # One row: the actions that change the list, then the sort. There is no
        # close button: the window manager already draws one, and Escape closes
        # this dialog like any other.
        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.import_button = self._button(i18n.tr("Import"), self._import)
        self.export_button = self._button(i18n.tr("Export"), self._export)
        self.test_button = self._button(i18n.tr("Test"), self._test)
        self.delete_button = self._button(i18n.tr("Delete selected"), self._delete_selected)
        self.delete_dead_button = self._button(i18n.tr("Delete dead"), self._delete_dead)
        for button in (self.import_button, self.export_button, self.test_button,
                       self.delete_button, self.delete_dead_button):
            actions.addWidget(button)
        actions.addStretch(1)
        self.sort_box = QComboBox(self)
        for label, key in ((i18n.tr("Name"), "name"), (i18n.tr("Protocol"), "protocol"),
                           (i18n.tr("Test"), "ping")):
            self.sort_box.addItem(label, key)
        self.sort_box.setStyleSheet(
            f"QComboBox {{ background: {theme.FIELD}; color: {theme.TEXT};"
            f" border: 1px solid {theme.LINE}; border-radius: 6px; padding: 5px 8px; }}"
        )
        self.sort_box.currentIndexChanged.connect(self._sort_changed)
        sort_label = QLabel(i18n.tr("Sort by"), self)
        sort_label.setStyleSheet(f"color: {theme.DIM};")
        actions.addWidget(sort_label)
        actions.addWidget(self.sort_box)
        layout.addLayout(actions)
        # Wide enough for every label in one row, in the longest of the four
        # languages: the sort control moved up here and nothing may clip.
        self.setMinimumWidth(760)

        self._controller.profiles_changed.connect(self.refresh)
        # Every way a row can become selected - a click, Ctrl+A, an arrow key,
        # or the selectRow() that puts the selection back after a refresh -
        # arrives as this one signal. Without it the buttons only followed the
        # selection when something else happened to refresh the list, so
        # "Delete selected" sat disabled with rows plainly selected.
        self.table.itemSelectionChanged.connect(self._update_buttons)
        # The tunnel starting or stopping changes whether deleting is allowed,
        # and that can happen while this window is open.
        self._controller.busy_changed.connect(self._update_buttons)
        self.refresh()

    # -- plumbing -------------------------------------------------------------

    def _button(self, text: str, slot) -> QPushButton:
        button = QPushButton(text, self)
        button.clicked.connect(slot)
        button.setStyleSheet(
            f"QPushButton {{ background: {theme.BTN}; color: {theme.TEXT}; border: 1px solid {theme.LINE};"
            f" border-radius: 7px; padding: 6px 12px; }}"
            f"QPushButton:hover {{ background: {theme.BTN_HOVER}; }}"
            f"QPushButton:disabled {{ color: {theme.SUB}; }}"
        )
        return button

    @staticmethod
    def _key(profile: ConnectionProfile) -> str:
        return storage.profile_key(profile)

    def _profile_at(self, row: int) -> ConnectionProfile | None:
        profiles = self._controller.profiles
        return profiles[row] if 0 <= row < len(profiles) else None

    def selected_profiles(self) -> list[ConnectionProfile]:
        rows = sorted({index.row() for index in self.table.selectedIndexes()})
        return [profile for profile in (self._profile_at(row) for row in rows) if profile is not None]

    def dead_profiles(self) -> list[ConnectionProfile]:
        """Profiles this window tested that could not carry a connection."""
        return [profile for profile in self._controller.profiles
                if self._pings.get(self._key(profile)) is not None
                and not self._pings[self._key(profile)].ok]

    # -- the list -------------------------------------------------------------

    def refresh(self) -> None:
        profiles = self._controller.profiles
        chosen = {self._key(profile) for profile in self.selected_profiles()}
        self.table.blockSignals(True)
        self.table.setRowCount(len(profiles))
        for row, profile in enumerate(profiles):
            self._fill_row(row, profile)
        self.table.blockSignals(False)
        # selectRow() clears what was selected before it, so putting a
        # multi-row selection back one row at a time kept only the last row:
        # every refresh silently shrank the selection, and a test run or a sort
        # would leave one row chosen where the person had chosen several.
        restore = [row for row, profile in enumerate(profiles) if self._key(profile) in chosen]
        if restore:
            selection = QItemSelection()
            for row in restore:
                selection.select(
                    self.table.model().index(row, 0),
                    self.table.model().index(row, self.table.columnCount() - 1),
                )
            self.table.selectionModel().select(
                selection,
                QItemSelectionModel.SelectionFlag.ClearAndSelect
                | QItemSelectionModel.SelectionFlag.Rows,
            )
        self._update_status()
        self._update_buttons()

    def _fill_row(self, row: int, profile: ConnectionProfile) -> None:
        key = self._key(profile)
        test_text = "—"
        detail = ""
        if key not in self._pings and key in self._queue:
            # The batch is running: say which one is being probed and which are
            # still behind it, in the column the result will land in.
            waiting = self._queue[key] == "testing"
            test_text = i18n.tr("testing…") if waiting else i18n.tr("queued")
        elif key in self._pings:
            result = self._pings[key]
            # The column says what happened, not just "no": a refused login and a
            # dead port are different problems and different fixes.
            test_text = tr_dead() if not result.ok else result.label()
            if result.ok and i18n.is_rtl():
                # "24 ms" is Latin digits and a Latin unit: keep it that way
                # instead of letting the Arabic row reorder it into "ms 24".
                test_text = f"\u202a{test_text}\u202c"
            detail = result.detail or result.reason
        values = (profile.name or "—", kind_label(profile), endpoint_label(profile), test_text)
        for column, value in enumerate(values):
            item = QTableWidgetItem(value)
            item.setFlags(Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsEnabled)
            if column == 3 and detail:
                item.setToolTip(detail)
            self.table.setItem(row, column, item)

    def _update_status(self) -> None:
        total = len(self._controller.profiles)
        dead = len(self.dead_profiles())
        text = i18n.tr("{count} profiles").format(count=total)
        if dead:
            text += f" · {dead} {i18n.tr('dead')}"
        self.status.setText(text if total else i18n.tr("No profiles yet"))

    def _update_buttons(self) -> None:
        has_rows = bool(self._controller.profiles)
        has_selection = bool(self.selected_profiles())
        busy = self._controller.is_active()
        self.export_button.setEnabled(has_rows)
        self.test_button.setEnabled(has_rows and not self._testing)
        self.test_button.setText(i18n.tr("Testing…") if self._testing else i18n.tr("Test"))
        self.delete_button.setEnabled(has_selection and not busy)
        self.delete_dead_button.setEnabled(bool(self.dead_profiles()) and not busy)
        self.delete_button.setToolTip(
            i18n.tr("Disconnect first: the tunnel is running on a config.") if busy else ""
        )

    # -- actions --------------------------------------------------------------

    def _import(self) -> None:
        paths, _filter = QFileDialog.getOpenFileNames(
            # The same filter the window uses, built from the codec's own list:
            # a hand-written second one drifts the moment a format is added.
            self, i18n.tr("Import config"), "", opening.file_dialog_filter()
        )
        if paths:
            self._controller.load_files(paths)

    def _export(self) -> None:
        chosen = self.selected_profiles() or list(self._controller.profiles)
        if not chosen:
            return
        path, _filter = QFileDialog.getSaveFileName(
            self, i18n.tr("Export"), "tunnelconnect-profiles.json", "JSON (*.json)"
        )
        if not path:
            return
        bundle: dict[str, Any] = storage.profiles_to_bundle(chosen)
        try:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(bundle, handle, indent=2, ensure_ascii=False)
        except OSError as exc:
            self.status.setText(str(exc))
            return
        self._controller.log_line(f"exported {len(chosen)} config(s) to {path}")

    def _test(self) -> None:
        """Probe every chosen profile, and show each answer as it lands.

        A batch over a dozen configs takes long enough that waiting for the last
        one looks like nothing is happening: the row being probed says so, the
        rows behind it say they are queued, and every result appears the moment
        its probe returns rather than when the batch ends.
        """
        chosen = self.selected_profiles() or list(self._controller.profiles)
        if not chosen or self._testing:
            return
        self._testing = True
        keys = [self._key(profile) for profile in chosen]
        with self._lock:
            for key in keys:
                # A rerun must not sit next to the answer from the run before it.
                self._pings.pop(key, None)
                self._queue[key] = "queued"
            self._queue[keys[0]] = "testing"
        self.refresh()

        def worker() -> None:
            for index, profile in enumerate(chosen):
                key = self._key(profile)
                with self._lock:
                    self._queue[key] = "testing"
                # Queued across threads: the window redraws on its own thread.
                self.progress.emit()
                result = probe.probe_profile(profile)
                with self._lock:
                    self._queue.pop(key, None)
                    self._pings[key] = result
                    if index + 1 < len(keys):
                        self._queue[keys[index + 1]] = "testing"
                self.progress.emit()
                line = f"test {profile.name or endpoint_label(profile)}: {result.label()}"
                if result.detail:
                    line += f" ({result.detail})"
                self._controller.log_line(line)
            self._testing = False
            self.progress.emit()

        threading.Thread(target=worker, daemon=True, name="tunnelconnect-ping").start()

    def _on_progress(self) -> None:
        """One step of the running test, on the window's own thread."""
        self.refresh()

    def _delete_selected(self) -> None:
        chosen = self.selected_profiles()
        if not chosen:
            return
        removed = self._controller.delete_profiles(chosen)
        for profile in chosen:
            self._pings.pop(self._key(profile), None)
        self._controller.log_line(f"{i18n.tr('Delete')}: {removed}")
        self.refresh()

    def _delete_dead(self) -> None:
        dead = self.dead_profiles()
        if not dead:
            return
        removed = self._controller.delete_profiles(dead)
        for profile in dead:
            self._pings.pop(self._key(profile), None)
        self._controller.log_line(f"{i18n.tr('Delete dead')}: {removed}")
        self.refresh()

    def _sort_changed(self, _index: int) -> None:
        # Sorting by result keeps what works at the top and what did not below.
        with self._lock:
            pings = {key: (result.milliseconds if result.ok else None)
                     for key, result in self._pings.items()}
        self._controller.sort_profiles(str(self.sort_box.currentData()), pings=pings)
        self.refresh()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 - Qt API
        self.accept()
        event.accept()


def tr_dead() -> str:
    return i18n.tr("dead")
