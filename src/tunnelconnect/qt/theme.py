"""Palette, metrics and type for the Qt window.

Every number below is lifted from the approved design source (``s_gtk.py``),
which is the geometry reference for this window: 340x480 fixed, 52 px header,
dropdown at y=140, 124 px disc at y=204, status word at y=356 and the facts
line at y=376.

The accent is deliberately a single constant. Switching the whole UI to the
GTK blue the user mentioned is one edit here and nothing else.
"""

from __future__ import annotations

from PySide6.QtGui import QColor, QFont, QFontDatabase

# -- window -------------------------------------------------------------------

W, H = 340, 480
HEADER_H = 52
PAGE_H = H - HEADER_H

# -- accent (the one value) ---------------------------------------------------

ACCENT = "#A78BFA"          # violet, as approved. His GTK build is #458BFA.

# -- surfaces -----------------------------------------------------------------

BODY = "#0B0D12"
HEAD = "#0A0C10"
BTN = "#171B24"
BTN_HOVER = "#1F2430"
LINE = "#1D222C"
FIELD = "#151922"
FIELD_HOVER = "#1A1F2A"
CARD = "#12151C"
CARD_HOVER = "#171B24"
MENU_LINE = "#2B3242"

# -- text ---------------------------------------------------------------------

TEXT = "#ECEEF3"
DIM = "#98A1B2"
FAINT = "#697285"
SUB = "#6B7383"
TITLE = "#D7DBE4"
ICON = "#C6CBD6"
CHEVRON = "#7C8496"
CHEVRON_HOVER = "#D7DBE4"

# -- state colours ------------------------------------------------------------

READY = "#9BA3B2"
LILAC = "#C4B5FD"
MINT = "#4ADE80"
RED = "#FB7185"
FAIL_DETAIL = "#F3B4BE"
#: The tunnel is up and something it needs is not working. Amber on purpose:
#: neither the green of a healthy tunnel nor the red of one that failed.
AMBER = "#FBBF24"
AMBER_HOVER = "#FCD34D"
FOCUS = "#DCE2FF"

ACCENT_HOVER = "#B9A2FB"
MINT_HOVER = "#6FE79B"
RED_HOVER = "#FC8B9C"

# -- metrics ------------------------------------------------------------------

DD_X, DD_Y, DD_W, DD_H = 20, 140, 300, 34
DD_RADIUS = 8
DD_TEXT_W = 238
DD_CHEVRON_X = 291
DD_CHEVRON_Y_OFF = 13

DISC_D = 124
DISC_X = (W - DISC_D) // 2          # 108
DISC_Y = 204

#: The live traffic line sits between the disc's sweep ring (which reaches 338)
#: and the status word, and is only drawn while the tunnel is up.
TRAFFIC_Y = 336
TRAFFIC_H = 16

STATUS_Y = 356
DETAIL_Y = 376
STATUS_X, STATUS_W = 20, 300
DETAIL_LINE_HEIGHT = 15.0

FOCUS_GAP = 6                        # px clear of the disc
RING_R = DISC_D / 2 + 10             # sweep ring radius, 72
RING_W = 3.2

# -- type ---------------------------------------------------------------------

_SANS = ("Noto Sans", "Inter", "Segoe UI Variable Text", "Segoe UI", "DejaVu Sans")
_MONO = ("DejaVu Sans Mono", "Consolas", "Menlo", "Noto Sans Mono")

_WEIGHTS = {
    400: QFont.Weight.Normal,
    500: QFont.Weight.Medium,
    600: QFont.Weight.DemiBold,
    700: QFont.Weight.Bold,
}

_families: dict[str, str] = {}


def _pick(candidates: tuple[str, ...], fallback: str) -> str:
    available = set(QFontDatabase.families())
    for name in candidates:
        if name in available:
            return name
    return fallback


def sans_family() -> str:
    if "sans" not in _families:
        _families["sans"] = _pick(_SANS, QFont().family())
    return _families["sans"]


def mono_family() -> str:
    if "mono" not in _families:
        _families["mono"] = _pick(_MONO, "monospace")
    return _families["mono"]


def font(size_px: float, weight: int = 400, mono: bool = False) -> QFont:
    f = QFont(mono_family() if mono else sans_family())
    f.setPixelSize(max(6, int(round(size_px))))
    f.setWeight(_WEIGHTS.get(weight, QFont.Weight.Normal))
    f.setHintingPreference(QFont.HintingPreference.PreferNoHinting)
    f.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)
    return f


def color(value: str, alpha: int | None = None) -> QColor:
    c = QColor(value)
    if alpha is not None:
        c.setAlpha(alpha)
    return c
