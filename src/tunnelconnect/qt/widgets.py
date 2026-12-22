"""The window's widgets: header bar, profile dropdown, power disc, status block.

Each widget owns its own painting so the geometry in :mod:`theme` lands exactly
where the approved frames put it, and each keeps the interaction states the
design calls for (hover, keyboard focus, motion).
"""

from __future__ import annotations

from PySide6.QtCore import (
    QEasingCurve,
    QPoint,
    QPointF,
    QRectF,
    QSize,
    Qt,
    QVariantAnimation,
    Signal,
)
from PySide6.QtGui import (
    QColor,
    QFont,
    QFontMetricsF,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QRadialGradient,
)
from PySide6.QtWidgets import QApplication, QWidget

from tunnelconnect import i18n, traffic
from tunnelconnect.qt import paint, theme


def _mix(a: QColor, b: QColor, t: float) -> QColor:
    t = max(0.0, min(1.0, t))
    return QColor(
        round(a.red() + (b.red() - a.red()) * t),
        round(a.green() + (b.green() - a.green()) * t),
        round(a.blue() + (b.blue() - a.blue()) * t),
        round(a.alpha() + (b.alpha() - a.alpha()) * t),
    )


class FocusRingMixin:
    """Shows the focus ring for keyboard focus only, never for a mouse click."""

    _focus_visible = False

    def focusInEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._focus_visible = event.reason() in (
            Qt.FocusReason.TabFocusReason,
            Qt.FocusReason.BacktabFocusReason,
            Qt.FocusReason.ShortcutFocusReason,
            Qt.FocusReason.OtherFocusReason,
        )
        self.update()
        super().focusInEvent(event)

    def focusOutEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._focus_visible = False
        self.update()
        super().focusOutEvent(event)

    def _focused(self) -> bool:
        return bool(self._focus_visible)


class GlyphButton(FocusRingMixin, QWidget):
    """A 28x26 icon button: rounded fill, centred 24-grid glyph, hover, focus."""

    clicked = Signal()

    def __init__(
        self,
        icon: str,
        parent: QWidget | None = None,
        *,
        size: QSize = QSize(28, 26),
        icon_size: float = 12.0,
        stroke: float = 2.0,
        fill: str | None = theme.BTN,
        hover_fill: str | None = theme.BTN_HOVER,
        radius: float = 7.0,
        icon_color: str = theme.ICON,
        tooltip: str = "",
    ) -> None:
        super().__init__(parent)
        self._icon = icon
        self._icon_size = icon_size
        self._stroke = stroke
        self._fill = fill
        self._hover_fill = hover_fill
        self._radius = radius
        self._icon_color = icon_color
        self._hover = False
        self._pressed = False
        self.setFixedSize(size)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        if tooltip:
            self.setToolTip(tooltip)

    def set_icon(self, icon: str) -> None:
        self._icon = icon
        self.update()

    def enterEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._hover = True
        self.update()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._hover = False
        self.update()
        super().leaveEvent(event)

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt API
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        fill = self._hover_fill if (self._hover or self._focused()) else self._fill
        if self._pressed and fill:
            fill = theme.color(fill).darker(125).name()
        if fill:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(theme.color(fill))
            painter.drawRoundedRect(QRectF(0, 0, self.width(), self.height()), self._radius, self._radius)
        if self._focused():
            pen = QPen(theme.color(theme.FOCUS))
            pen.setWidthF(2.0)
            painter.setPen(pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(QRectF(1, 1, self.width() - 2, self.height() - 2), self._radius, self._radius)
        if self._icon == "dots":
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(theme.color(self._icon_color))
            for i in range(3):
                painter.drawEllipse(QRectF(self.width() / 2 - 6.7 + i * 5, self.height() / 2 - 1.3, 2.6, 2.6))
        else:
            offset = (self.width() - self._icon_size) / 2
            paint.draw_icon(
                painter,
                self._icon,
                offset,
                (self.height() - self._icon_size) / 2,
                self._icon_size,
                theme.color(self._icon_color),
                self._stroke,
            )
        painter.end()

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt API
        # The press is accepted here and never propagated: a QWidget ignores it by
        # default, it would reach the header's window-drag handler, and a system
        # move takes the mouse away so the release (and the click) never arrives.
        if event.button() == Qt.MouseButton.LeftButton:
            self._pressed = True
            self.update()
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.button() == Qt.MouseButton.LeftButton:
            was_pressed = self._pressed
            self._pressed = False
            self.update()
            if was_pressed and self.rect().contains(event.position().toPoint()):
                self.clicked.emit()
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.clicked.emit()
            event.accept()
            return
        super().keyPressEvent(event)


#: What the tray's tooltip calls each state. The tray speaks the same words as
#: the window, so a person does not have to learn a second set.
TRAY_WORDS = {
    "idle": "Ready",
    "connecting": "Connecting",
    "connected": "Connected",
    "degraded": "Tunnel up, DNS not working",
    "failed": "Failed",
}


def tray_tooltip(state: str, detail: str = "") -> str:
    """The tray's tooltip, in the window's language.

    ``detail`` is the long reason, for the one state where the window shows a
    short line instead: someone hovering the tray is debugging, and there the
    full sentence is what they want.
    """
    word = i18n.tr(TRAY_WORDS.get(state, "Ready"))
    if detail:
        return f"TunnelConnect — {word}: {detail}"
    return f"TunnelConnect — {word}"


class HeaderBar(QWidget):
    """52 px header: menu/back, title, logs, close. Drags the window."""

    menu_clicked = Signal()
    logs_clicked = Signal()
    close_clicked = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(theme.W, theme.HEADER_H)
        self._title = "TunnelConnect"
        self._back = False
        self._drag_offset: QPoint | None = None

        self.menu_button = GlyphButton("menu", self, tooltip=i18n.tr("Menu"))
        self.menu_button.move(12, 13)
        self.menu_button.clicked.connect(self.menu_clicked)

        self.logs_button = GlyphButton("terminal", self, tooltip=i18n.tr("Logs"))
        self.logs_button.move(264, 13)
        self.logs_button.clicked.connect(self.logs_clicked)

        self.close_button = GlyphButton("close", self, icon_size=10.0, stroke=1.9, tooltip=i18n.tr("Close"))
        self.close_button.move(300, 13)
        self.close_button.clicked.connect(self.close_clicked)

    def apply_direction(self) -> None:
        """Put the menu and the close button on the side the language reads from.

        The window is a fixed column with its buttons placed by hand, so the
        mirroring is done here rather than left to Qt: in a right-to-left
        language the menu belongs on the right and close on the left.
        """
        rtl = QApplication.layoutDirection() == Qt.LayoutDirection.RightToLeft
        size = self.menu_button.width()

        def x(normal: int, width: int) -> int:
            return theme.W - normal - width if rtl else normal

        self.menu_button.move(x(12, size), 13)
        self.logs_button.move(x(264, size), 13)
        self.close_button.move(x(300, size), 13)
        self.menu_button.setToolTip(i18n.tr("Back" if self._back else "Menu"))
        self.logs_button.setToolTip(i18n.tr("Logs"))
        self.close_button.setToolTip(i18n.tr("Close"))

    def set_title(self, title: str) -> None:
        self._title = title
        self.update()

    def set_back(self, back: bool) -> None:
        self._back = back
        self.menu_button.set_icon("back" if back else "menu")
        self.menu_button.setToolTip(i18n.tr("Back" if back else "Menu"))
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt API
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.fillRect(self.rect(), theme.color(theme.HEAD))
        painter.fillRect(QRectF(0, theme.HEADER_H - 1, theme.W, 1), theme.color(theme.LINE))
        paint.draw_text(
            painter,
            self._title,
            QRectF(100, 19, 140, 16),
            theme.font(12, 600),
            theme.color(theme.TITLE),
            Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop,
        )
        painter.end()

    # -- window drag ----------------------------------------------------------

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.button() != Qt.MouseButton.LeftButton:
            super().mousePressEvent(event)
            return
        # A press that belongs to a button is the button's: starting a window move
        # here would take the mouse and the click would never be delivered.
        child = self.childAt(event.position().toPoint())
        if child is not None and child is not self:
            event.ignore()
            return
        window = self.window()
        handle = window.windowHandle() if window else None
        if handle is not None and handle.startSystemMove():
            event.accept()
            return
        self._drag_offset = event.globalPosition().toPoint() - window.frameGeometry().topLeft()
        event.accept()

    def mouseDoubleClickEvent(self, event) -> None:  # noqa: N802 - Qt API
        """Nothing to maximise: the window is the fixed 340x480 column by design."""
        child = self.childAt(event.position().toPoint())
        if child is not None and child is not self:
            event.ignore()
            return
        event.accept()

    def mouseMoveEvent(self, event) -> None:  # noqa: N802 - Qt API
        if self._drag_offset is not None and event.buttons() & Qt.MouseButton.LeftButton:
            self.window().move(event.globalPosition().toPoint() - self._drag_offset)
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._drag_offset = None
        super().mouseReleaseEvent(event)


class ProfilePopup(QWidget):
    """The profile list that drops out of the picker: dark rows, keyboard usable."""

    chosen = Signal(int)

    ROW_H = 34
    PAD = 6
    MAX_ROWS = 8

    def __init__(self, names: list[tuple[str, str]], current: int, parent: QWidget | None = None) -> None:
        super().__init__(parent, Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, False)
        self._names = names
        self._current = current
        self._hover = current if 0 <= current < len(names) else 0
        self._visible = min(self.MAX_ROWS, max(1, len(names)))
        # Open around the selected profile: with more profiles than rows, a
        # list that always started at the top hid the profile in use.
        self._top = max(0, min(self._hover - self._visible // 2, len(names) - self._visible))
        height = self._visible * self.ROW_H + self.PAD * 2
        self.setFixedSize(theme.DD_W, height)
        self.setMouseTracking(True)

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt API
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(QPen(theme.color(theme.MENU_LINE)))
        painter.setBrush(theme.color(theme.FIELD))
        painter.drawRoundedRect(QRectF(0.5, 0.5, self.width() - 1, self.height() - 1), 8, 8)
        painter.setPen(Qt.PenStyle.NoPen)
        for row in range(self._visible):
            index = self._top + row
            if index >= len(self._names):
                break
            y = self.PAD + row * self.ROW_H
            if index == self._hover:
                painter.setBrush(theme.color(theme.FIELD_HOVER))
                painter.drawRoundedRect(QRectF(5, y, self.width() - 10, self.ROW_H), 6, 6)
            if index == self._current:
                painter.setBrush(theme.color(theme.ACCENT))
                painter.drawRoundedRect(QRectF(9, y + 11, 2.5, self.ROW_H - 22), 1.2, 1.2)
            name, endpoint = self._names[index]
            font = theme.font(12, 500)
            mono = theme.font(10, 400, mono=True)
            endpoint_text = paint.elide(painter, endpoint, mono, 132)
            name_width = self.width() - 30 - 140
            text = paint.elide(painter, name, font, name_width)
            rtl = QApplication.layoutDirection() == Qt.LayoutDirection.RightToLeft
            name_align = Qt.AlignmentFlag.AlignRight if rtl else Qt.AlignmentFlag.AlignLeft
            endpoint_align = Qt.AlignmentFlag.AlignLeft if rtl else Qt.AlignmentFlag.AlignRight
            name_x = self.width() - 18 - name_width if rtl else 18
            endpoint_x = 14 if rtl else self.width() - 146
            paint.draw_text(painter, text, QRectF(name_x, y + 9, name_width, 18), font,
                            theme.color(theme.TEXT), name_align | Qt.AlignmentFlag.AlignTop)
            paint.draw_text(painter, endpoint_text, QRectF(endpoint_x, y + 11, 132, 16),
                            mono, theme.color(theme.FAINT),
                            endpoint_align | Qt.AlignmentFlag.AlignTop)
        if len(self._names) > self._visible:
            self._draw_scroll_hint(painter)
        painter.end()

    def _draw_scroll_hint(self, painter: QPainter) -> None:
        """Thin bar on the right edge: the profile list runs past the popup."""
        track_top = self.PAD + 4
        track_h = self.height() - self.PAD * 2 - 8
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(theme.color(theme.MENU_LINE))
        painter.drawRoundedRect(QRectF(self.width() - 5, track_top, 2, track_h), 1, 1)
        thumb_h = max(16.0, track_h * self._visible / len(self._names))
        max_top = len(self._names) - self._visible
        offset = (track_h - thumb_h) * (self._top / max_top) if max_top > 0 else 0.0
        painter.setBrush(theme.color(theme.FAINT))
        painter.drawRoundedRect(QRectF(self.width() - 5, track_top + offset, 2, thumb_h), 1, 1)

    def _row_at(self, pos: QPoint) -> int | None:
        if pos.y() < self.PAD:
            return None
        row = (pos.y() - self.PAD) // self.ROW_H
        if row < 0 or row >= self._visible:
            return None
        index = self._top + int(row)
        return index if index < len(self._names) else None

    def wheelEvent(self, event) -> None:  # noqa: N802 - Qt API
        steps = event.angleDelta().y()
        if steps:
            self._scroll(-1 if steps > 0 else 1)
            event.accept()
            return
        super().wheelEvent(event)

    def _scroll(self, delta: int) -> None:
        """Move the window over the profile list and keep the highlight in it."""
        top = max(0, min(self._top + delta, len(self._names) - self._visible))
        if top == self._top:
            return
        self._top = top
        if self._hover < self._top:
            self._hover = self._top
        elif self._hover >= self._top + self._visible:
            self._hover = self._top + self._visible - 1
        self.update()

    def mouseMoveEvent(self, event) -> None:  # noqa: N802 - Qt API
        row = self._row_at(event.position().toPoint())
        if row is not None and row != self._hover:
            self._hover = row
            self.update()
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt API
        row = self._row_at(event.position().toPoint())
        if row is not None:
            self.chosen.emit(row)
            self.close()
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.key() in (Qt.Key.Key_Down, Qt.Key.Key_Up):
            step = 1 if event.key() == Qt.Key.Key_Down else -1
            self._hover = max(0, min(len(self._names) - 1, self._hover + step))
            if self._hover < self._top:
                self._top = self._hover
            elif self._hover >= self._top + self._visible:
                self._top = self._hover - self._visible + 1
            self.update()
            event.accept()
            return
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.chosen.emit(self._hover)
            self.close()
            event.accept()
            return
        if event.key() == Qt.Key.Key_Escape:
            self.close()
            event.accept()
            return
        super().keyPressEvent(event)


class ProfileDropdown(FocusRingMixin, QWidget):
    """Full-width profile picker: name, chevron, hover fill, focus ring."""

    activated = Signal()
    chosen = Signal(int)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(theme.DD_W, theme.DD_H)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        self._name = ""
        self._profiles: list[tuple[str, str]] = []
        self._index = -1
        self._hover = False
        self._pressed = False
        self.setToolTip(i18n.tr("Choose a profile"))

    def set_profiles(self, profiles: list[tuple[str, str]], index: int) -> None:
        self._profiles = profiles
        self._index = index
        self._name = profiles[index][0] if 0 <= index < len(profiles) else ""
        self.update()

    @property
    def index(self) -> int:
        return self._index

    def enterEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._hover = True
        self.update()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._hover = False
        self._pressed = False
        self.update()
        super().leaveEvent(event)

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt API
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        fill = theme.FIELD_HOVER if (self._hover or self._pressed) else theme.FIELD
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(theme.color(fill))
        painter.drawRoundedRect(QRectF(0, 0, self.width(), self.height()), theme.DD_RADIUS, theme.DD_RADIUS)

        name = self._name or i18n.tr("No profile loaded")
        color = theme.TEXT if self._name else theme.FAINT
        font = theme.font(12.5, 600)
        rtl = QApplication.layoutDirection() == Qt.LayoutDirection.RightToLeft
        text = paint.elide(painter, name, font, theme.DD_TEXT_W)
        text_x = theme.DD_W - 14 - theme.DD_TEXT_W if rtl else 14
        align = Qt.AlignmentFlag.AlignRight if rtl else Qt.AlignmentFlag.AlignLeft
        paint.draw_text(painter, text, QRectF(text_x, 10, theme.DD_TEXT_W, 18), font, theme.color(color),
                        align | Qt.AlignmentFlag.AlignTop)

        chevron = theme.CHEVRON_HOVER if self._hover else theme.CHEVRON
        chevron_x = theme.DD_CHEVRON_X - theme.DD_X
        if rtl:
            chevron_x = theme.DD_W - chevron_x - 10
        paint.draw_icon(painter, "chevron", chevron_x,
                        theme.DD_CHEVRON_Y_OFF, 10, theme.color(chevron), 1.1)

        if self._focused():
            pen = QPen(theme.color(theme.FOCUS))
            pen.setWidthF(2.5)
            painter.setPen(pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(QRectF(1.25, 1.25, self.width() - 2.5, self.height() - 2.5),
                                    theme.DD_RADIUS - 1, theme.DD_RADIUS - 1)
        painter.end()

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.button() == Qt.MouseButton.LeftButton:
            self._pressed = True
            self.update()
            self.setFocus(Qt.FocusReason.MouseFocusReason)
            self.activated.emit()
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._pressed = False
        self.update()
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space, Qt.Key.Key_Down):
            self.activated.emit()
            event.accept()
            return
        super().keyPressEvent(event)

    def show_popup(self) -> ProfilePopup | None:
        if not self._profiles:
            return None
        popup = ProfilePopup(self._profiles, self._index, self)
        popup.chosen.connect(self._on_chosen)
        pos = self.mapToGlobal(QPoint(0, self.height() + 4))
        popup.move(pos)
        popup.show()
        popup.setFocus(Qt.FocusReason.PopupFocusReason)
        return popup

    def _on_chosen(self, index: int) -> None:
        self.set_profiles(self._profiles, index)
        self.chosen.emit(index)


class DiscButton(FocusRingMixin, QWidget):
    """The 124 px power disc: state colour, sweep motion, hover glow, focus ring."""

    clicked = Signal()

    INSET = 14                      # widget padding so the glow and shadow fit

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        size = theme.DISC_D + self.INSET * 2
        self.setFixedSize(size, size)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        self.setToolTip(i18n.tr("Connect / disconnect"))
        self._state = "ready"
        self._hover = False
        self._pressed = False
        self._base = QColor(theme.ACCENT)
        self._sweep = 0.0
        self._ring_opacity = 0.0

        self._sweep_anim = QVariantAnimation(self)
        self._sweep_anim.setStartValue(0.0)
        self._sweep_anim.setEndValue(360.0)
        self._sweep_anim.setDuration(1600)
        self._sweep_anim.setEasingCurve(QEasingCurve.Type.Linear)
        self._sweep_anim.setLoopCount(-1)
        self._sweep_anim.valueChanged.connect(self._on_sweep)

        self._color_anim = QVariantAnimation(self)
        self._color_anim.setDuration(180)
        self._color_anim.valueChanged.connect(self._on_color)

        self._ring_anim = QVariantAnimation(self)
        self._ring_anim.setDuration(200)
        self._ring_anim.valueChanged.connect(self._on_ring)

    # -- state ---------------------------------------------------------------

    @property
    def state(self) -> str:
        return self._state

    def set_state(self, state: str) -> None:
        if state == self._state and state != "connecting":
            return
        previous = self._state
        self._state = state
        target = QColor({
            "ready": theme.ACCENT,
            "connecting": theme.ACCENT,
            "connected": theme.MINT,
            "degraded": theme.AMBER,
            "failed": theme.RED,
        }.get(state, theme.ACCENT))

        if state == "connecting":
            self._ring_anim.stop()
            self._ring_opacity = 1.0
            if not self._sweep_anim.state() == QVariantAnimation.State.Running:
                self._sweep = 0.0
                self._sweep_anim.start()
        else:
            self._sweep_anim.stop()
            self._ring_anim.stop()
            self._ring_anim.setStartValue(self._ring_opacity)
            self._ring_anim.setEndValue(0.0)
            self._ring_anim.start()

        if previous != state:
            self._color_anim.stop()
            self._color_anim.setStartValue(self._base)
            self._color_anim.setEndValue(target)
            self._color_anim.start()
        self.update()

    def _on_sweep(self, value) -> None:
        self._sweep = float(value)
        self.update()

    def _on_color(self, value) -> None:
        self._base = value if isinstance(value, QColor) else QColor(value)
        self.update()

    def _on_ring(self, value) -> None:
        self._ring_opacity = float(value)
        self.update()

    # -- interaction ---------------------------------------------------------

    def enterEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._hover = True
        self.update()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._hover = False
        self.update()
        super().leaveEvent(event)

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.button() == Qt.MouseButton.LeftButton and self._disc_rect().contains(event.position()):
            self._pressed = True
            self.update()
            self.setFocus(Qt.FocusReason.MouseFocusReason)
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.button() == Qt.MouseButton.LeftButton:
            was_pressed = getattr(self, "_pressed", False)
            self._pressed = False
            self.update()
            if was_pressed and self._disc_rect().contains(event.position()):
                self.clicked.emit()
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.clicked.emit()
            event.accept()
            return
        super().keyPressEvent(event)

    # -- painting ------------------------------------------------------------

    def _disc_rect(self) -> QRectF:
        return QRectF(self.INSET, self.INSET, theme.DISC_D, theme.DISC_D)

    def _hover_color(self) -> QColor:
        if not self._hover:
            return self._base
        target = {
            "connected": theme.MINT_HOVER,
            "degraded": theme.AMBER_HOVER,
            "failed": theme.RED_HOVER,
        }.get(self._state, theme.ACCENT_HOVER)
        return _mix(self._base, QColor(target), 0.85)

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt API
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        disc = self._disc_rect()
        center = disc.center()
        color = self._hover_color()

        # Soft glow: state glow when connected, hover glow while the pointer is on it.
        glow_strength = 0.0
        if self._state == "connected":
            glow_strength = 0.18
        if self._hover:
            glow_strength = max(glow_strength, 0.24)
        if glow_strength > 0:
            glow = QRadialGradient(center, theme.DISC_D / 2 + 12)
            tint = QColor(theme.MINT if self._state == "connected" else theme.ACCENT)
            tint.setAlphaF(glow_strength)
            glow.setColorAt(0.72, tint)
            edge = QColor(tint)
            edge.setAlphaF(0.0)
            glow.setColorAt(1.0, edge)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(glow)
            painter.drawEllipse(center, theme.DISC_D / 2 + 12, theme.DISC_D / 2 + 12)

        # Drop shadow under the disc.
        shadow = QRadialGradient(QPointF(center.x(), center.y() + 5), theme.DISC_D / 2 + 10)
        shadow.setColorAt(0.78, QColor(0, 0, 0, 120))
        shadow.setColorAt(1.0, QColor(0, 0, 0, 0))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(shadow)
        painter.drawEllipse(QPointF(center.x(), center.y() + 5), theme.DISC_D / 2 + 10, theme.DISC_D / 2 + 10)

        # The disc itself, then the top-light gradient the frames carry.
        painter.setBrush(color)
        painter.drawEllipse(disc)
        highlight = QLinearGradient(QPointF(disc.left(), disc.top()), QPointF(disc.left(), disc.top() + theme.DISC_D * 0.6))
        highlight.setColorAt(0.0, QColor(255, 255, 255, 46))
        highlight.setColorAt(1.0, QColor(255, 255, 255, 0))
        painter.setBrush(highlight)
        painter.drawEllipse(disc)

        # Power glyph, 34 px, white.
        glyph = 34.0
        paint.draw_icon(painter, "power", center.x() - glyph / 2, center.y() - glyph / 2, glyph,
                        QColor("#FFFFFF"), 2.8)

        # Sweep ring while connecting: track, two trailing arcs, the 140 deg head.
        if self._ring_opacity > 0.004:
            painter.save()
            painter.translate(center)
            painter.rotate(self._sweep)
            radius = theme.RING_R
            track = QPen(QColor(255, 255, 255, int(255 * 0.07 * self._ring_opacity)))
            track.setWidthF(2.0)
            painter.setPen(track)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawEllipse(QPointF(0, 0), radius, radius)
            for start, sweep, alpha in ((-106.0, 20.0, 0.18), (-86.0, 26.0, 0.45), (-60.0, 140.0, 1.0)):
                pen = QPen(QColor(255, 255, 255, int(255 * alpha * self._ring_opacity)))
                pen.setWidthF(theme.RING_W)
                pen.setCapStyle(Qt.PenCapStyle.RoundCap)
                painter.setPen(pen)
                rect = QRectF(-radius, -radius, radius * 2, radius * 2)
                painter.drawArc(rect, int((90.0 - start) * 16), int(-sweep * 16))
            painter.restore()

        # Keyboard focus ring: 2.5 px, 6 px clear of the disc.
        if self._focused():
            pen = QPen(theme.color(theme.FOCUS))
            pen.setWidthF(2.5)
            painter.setPen(pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            gap = theme.FOCUS_GAP
            painter.drawEllipse(QRectF(disc.left() - gap, disc.top() - gap,
                                       theme.DISC_D + gap * 2, theme.DISC_D + gap * 2))
        painter.end()


class StatusBlock(QWidget):
    """Two lines: the state in colour, then the facts the dropdown cannot fit."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(theme.STATUS_W, theme.H - theme.STATUS_Y)
        self._word = "Ready"
        self._detail = ""
        self._word_color = theme.READY
        self._detail_color = theme.SUB

    def set_status(self, word: str, detail: str = "", word_color: str = theme.READY,
                   detail_color: str = theme.SUB) -> None:
        self._word = word
        self._detail = detail
        self._word_color = word_color
        self._detail_color = detail_color
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt API
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        paint.draw_text(painter, self._word, QRectF(0, 0, theme.STATUS_W, 17), theme.font(12.5, 600),
                        theme.color(self._word_color),
                        Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop)
        if self._detail:
            paint.draw_wrapped(painter, self._detail,
                               QRectF(0, theme.DETAIL_Y - theme.STATUS_Y, theme.STATUS_W, 60),
                               theme.font(11.5, 400), theme.color(self._detail_color),
                               theme.DETAIL_LINE_HEIGHT)
        painter.end()


class TrafficReadout(QWidget):
    """One line under the disc: what the tunnel is carrying right now.

    Hidden unless the tunnel is up, so the idle window keeps the approved
    layout exactly as it was.
    """

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(theme.STATUS_W, theme.TRAFFIC_H)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self._text = traffic.format_sample(None)
        self.setVisible(False)

    def set_sample(self, sample: traffic.TrafficSample | None) -> None:
        self._text = traffic.format_sample(sample)
        self.update()

    def text(self) -> str:
        return self._text

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt API
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        # Rates are numbers and Latin units: pinned left-to-right so an Arabic
        # window does not reorder them into "MB/s 94.1 ↑".
        text = self._text
        if i18n.is_rtl():
            text = "\u202a" + text + "\u202c"
        paint.draw_text(painter, text, QRectF(0, 0, theme.STATUS_W, theme.TRAFFIC_H),
                        theme.font(10.5, 400, mono=True), theme.color(theme.SUB),
                        Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter)
        painter.end()


class RowButton(FocusRingMixin, QWidget):
    """An about-page row: title, chevron, hover."""

    clicked = Signal()

    def __init__(self, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(300, 50)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        self._title = title
        self._hover = False
        self._pressed = False

    def set_title(self, title: str) -> None:
        """Say the row's name again, for a language that changed under it."""
        self._title = title
        self.update()

    def enterEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._hover = True
        self.update()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._hover = False
        self.update()
        super().leaveEvent(event)

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt API
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(QPen(theme.color(theme.LINE)))
        painter.setBrush(theme.color(theme.CARD_HOVER if self._hover else theme.CARD))
        painter.drawRoundedRect(QRectF(0.5, 0.5, self.width() - 1, self.height() - 1), 10, 10)
        if self._focused():
            painter.setPen(QPen(theme.color(theme.FOCUS), 2.0))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(QRectF(1.5, 1.5, self.width() - 3, self.height() - 3), 9, 9)
        paint.draw_text(painter, self._title, QRectF(16, 16, 240, 18), theme.font(12.5, 600),
                        theme.color(theme.TEXT), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        # The chevron points the way the language reads: out of the row, towards
        # the page it opens.
        if i18n.is_rtl():
            paint.draw_icon(painter, "chevron_left", 16, 19, 11, theme.color(theme.FAINT), 1.5)
        else:
            paint.draw_icon(painter, "chevron_right", 271, 19, 11, theme.color(theme.FAINT), 1.5)
        painter.end()

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt API
        # The press is accepted here and never propagated: a QWidget ignores it by
        # default, it would reach the header's window-drag handler, and a system
        # move takes the mouse away so the release (and the click) never arrives.
        if event.button() == Qt.MouseButton.LeftButton:
            self._pressed = True
            self.update()
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.button() == Qt.MouseButton.LeftButton:
            was_pressed = self._pressed
            self._pressed = False
            self.update()
            if was_pressed and self.rect().contains(event.position().toPoint()):
                self.clicked.emit()
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.clicked.emit()
            event.accept()
            return
        super().keyPressEvent(event)
