"""The icons that ship with the app, resolved in one place.

Three surfaces read these: the window's own icon, the About sheet, and the tray
mark per connection state. They all go through this module so none of them can
drift from the files the build actually carries.

A frozen build has the icons beside the executable (``icons/``); a source
checkout reads them from ``packaging/icons``.
"""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap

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


def _icon_roots() -> list[Path]:
    """Where the shipped icons may live, best first.

    A frozen build carries them beside the executable (``icons/``), because the
    source tree is not there; a source checkout reads them from
    ``packaging/icons``.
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
    return roots


def _icon_candidates() -> list[Path]:
    """The app's own icon (launcher, taskbar, window), best size first."""
    candidates: list[Path] = []
    for root in _icon_roots():
        for base in (root / "icons", root / "packaging" / "icons"):
            for size in ("256x256", "128x128", "512x512", "64x64"):
                candidates.append(base / "hicolor" / size / "apps" / "dev.tunnelconnect.App.png")
            candidates.append(base / "dev.tunnelconnect.App.png")
    return candidates


def app_icon() -> QIcon:
    """The app's own icon: the tunnel portal the designer made.

    There is no drawn stand-in. If the files are missing the icon is empty, which
    shows the desktop's default rather than a mark the app invented.
    """
    for candidate in _icon_candidates():
        if candidate.is_file():
            icon = QIcon(str(candidate))
            if not icon.isNull():
                return icon
    return QIcon()


def tray_icon_candidates(state: str) -> list[Path]:
    """The tray mark for one state, at the sizes a panel asks for."""
    candidates: list[Path] = []
    for root in _icon_roots():
        for base in (root / "icons", root / "packaging" / "icons"):
            for size in TRAY_SIZES:
                candidates.append(base / "tray" / state / f"icon-{size}.png")
    return candidates


def tray_icon(state: str) -> QIcon:
    """The tunnel portal in the colour of the state, as the designer exported it.

    Missing files fall back to a plain disc in the same colour, which still
    carries the state; nothing is drawn as a glyph, so the tray never shows a
    different mark from the one that was designed.
    """
    icon = QIcon()
    for path in tray_icon_candidates(state):
        if not path.is_file():
            continue
        pixmap = QPixmap(str(path))
        if not pixmap.isNull():
            icon.addPixmap(pixmap)
    if not icon.isNull():
        return icon

    colour = QColor(TRAY_STATE_COLOURS.get(state, TRAY_STATE_COLOURS["idle"]))
    for size in TRAY_SIZES:
        pixmap = QPixmap(size, size)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setBrush(colour)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(0, 0, size, size)
        painter.end()
        icon.addPixmap(pixmap)
    return icon



def app_icon_pixmap(size: int) -> QPixmap:
    """The app icon at ``size`` pixels, for anything that draws it itself.

    The About sheet uses this instead of painting a stand-in mark, so what it
    shows is the same file the launcher and the taskbar use.
    """
    best: QPixmap | None = None
    for candidate in _icon_candidates():
        if not candidate.is_file():
            continue
        pixmap = QPixmap(str(candidate))
        if pixmap.isNull():
            continue
        if pixmap.width() >= size:
            best = pixmap
            break
        best = best or pixmap
    if best is None:
        return QPixmap()
    return best.scaled(size, size, Qt.AspectRatioMode.KeepAspectRatio,
                       Qt.TransformationMode.SmoothTransformation)
