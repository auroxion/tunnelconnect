"""Painting primitives: a small SVG-path parser for the icon set, plus text.

The design's icons are 24-grid SVG paths drawn as stroked vectors. QtSvg would
pull a whole renderer in for six glyphs, so the subset actually used here is
parsed directly: M/L/H/V/C/A/Z in absolute and relative form.
"""

from __future__ import annotations

import math
import re

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QColor,
    QFont,
    QPainter,
    QPainterPath,
    QPen,
    QTextLayout,
    QTextOption,
)

_TOKEN = re.compile(r"[MmLlHhVvCcAaZz]|[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?")

# 24-grid paths, copied from the design source.
ICONS = {
    "power": "M18.36 6.64a9 9 0 1 1-12.73 0M12 2v10",
    "menu": "M4 7h16M4 12h16M4 17h16",
    "terminal": "M4 17l6-6-6-6M12 19h8",
    "close": "M18 6L6 18M6 6l12 12",
    "chevron": "M6 9l6 6 6-6",
    "chevron_right": "M9 6l6 6-6 6",
    "chevron_left": "M15 6l-6 6 6 6",
    "back": "M15 6l-6 6 6 6",
}

SHIELD = (
    "M12 2.6C14.6 4.2 17.2 5 20 5.4V12c0 5.4-3.7 9-8 10.2C7.7 21 4 17.4 4 12V5.4"
    "C6.8 5 9.4 4.2 12 2.6Z"
)


def _arc_to(path: QPainterPath, cur: QPointF, rx: float, ry: float, rot: float,
            large: bool, sweep: bool, end: QPointF) -> None:
    """Append an elliptical arc using the endpoint parameterisation of SVG."""
    if rx == 0 or ry == 0:
        path.lineTo(end)
        return
    rx, ry = abs(rx), abs(ry)
    phi = math.radians(rot)
    cos_phi, sin_phi = math.cos(phi), math.sin(phi)
    dx2 = (cur.x() - end.x()) / 2.0
    dy2 = (cur.y() - end.y()) / 2.0
    x1 = cos_phi * dx2 + sin_phi * dy2
    y1 = -sin_phi * dx2 + cos_phi * dy2
    lam = (x1 * x1) / (rx * rx) + (y1 * y1) / (ry * ry)
    if lam > 1:
        scale = math.sqrt(lam)
        rx *= scale
        ry *= scale
    num = rx * rx * ry * ry - rx * rx * y1 * y1 - ry * ry * x1 * x1
    den = rx * rx * y1 * y1 + ry * ry * x1 * x1
    factor = math.sqrt(max(0.0, num / den)) if den else 0.0
    if large == sweep:
        factor = -factor
    cx1 = factor * rx * y1 / ry
    cy1 = -factor * ry * x1 / rx
    cx = cos_phi * cx1 - sin_phi * cy1 + (cur.x() + end.x()) / 2.0
    cy = sin_phi * cx1 + cos_phi * cy1 + (cur.y() + end.y()) / 2.0

    def angle(ux: float, uy: float, vx: float, vy: float) -> float:
        dot = ux * vx + uy * vy
        norm = math.hypot(ux, uy) * math.hypot(vx, vy)
        if norm == 0:
            return 0.0
        value = max(-1.0, min(1.0, dot / norm))
        signed = -1.0 if ux * vy - uy * vx < 0 else 1.0
        return signed * math.acos(value)

    theta1 = angle(1, 0, (x1 - cx1) / rx, (y1 - cy1) / ry)
    delta = angle((x1 - cx1) / rx, (y1 - cy1) / ry, (-x1 - cx1) / rx, (-y1 - cy1) / ry)
    if not sweep and delta > 0:
        delta -= 2 * math.pi
    elif sweep and delta < 0:
        delta += 2 * math.pi

    steps = max(1, int(abs(delta) / (math.pi / 2)) + 1)
    for i in range(steps):
        a0 = theta1 + delta * i / steps
        a1 = theta1 + delta * (i + 1) / steps
        alpha = 4.0 / 3.0 * math.tan((a1 - a0) / 4.0)

        def point(a: float) -> tuple[float, float]:
            x = rx * math.cos(a)
            y = ry * math.sin(a)
            return cos_phi * x - sin_phi * y + cx, sin_phi * x + cos_phi * y + cy

        p0 = point(a0)
        p1 = point(a1)
        d0 = (-rx * math.sin(a0), ry * math.cos(a0))
        d1 = (-rx * math.sin(a1), ry * math.cos(a1))
        c0 = (p0[0] + alpha * (cos_phi * d0[0] - sin_phi * d0[1]),
              p0[1] + alpha * (sin_phi * d0[0] + cos_phi * d0[1]))
        c1 = (p1[0] - alpha * (cos_phi * d1[0] - sin_phi * d1[1]),
              p1[1] - alpha * (sin_phi * d1[0] + cos_phi * d1[1]))
        path.cubicTo(QPointF(*c0), QPointF(*c1), QPointF(*p1))


def svg_path(d: str) -> QPainterPath:
    """Parse an SVG path string into a QPainterPath in the path's own units."""
    tokens = _TOKEN.findall(d)
    path = QPainterPath()
    cur = QPointF(0, 0)
    start = QPointF(0, 0)
    command = ""
    i = 0

    def number() -> float:
        nonlocal i
        value = float(tokens[i])
        i += 1
        return value

    while i < len(tokens):
        token = tokens[i]
        if token.isalpha():
            command = token
            i += 1
            if command in "Zz":
                path.closeSubpath()
                cur = QPointF(start)
                continue
        relative = command.islower()
        kind = command.upper()
        if kind == "M":
            x, y = number(), number()
            if relative:
                x, y = cur.x() + x, cur.y() + y
            cur = QPointF(x, y)
            start = QPointF(x, y)
            path.moveTo(cur)
            command = "l" if relative else "L"
        elif kind == "L":
            x, y = number(), number()
            cur = QPointF(cur.x() + x, cur.y() + y) if relative else QPointF(x, y)
            path.lineTo(cur)
        elif kind == "H":
            x = number()
            cur = QPointF(cur.x() + x if relative else x, cur.y())
            path.lineTo(cur)
        elif kind == "V":
            y = number()
            cur = QPointF(cur.x(), cur.y() + y if relative else y)
            path.lineTo(cur)
        elif kind == "C":
            values = [number() for _ in range(6)]
            if relative:
                values = [values[0] + cur.x(), values[1] + cur.y(),
                          values[2] + cur.x(), values[3] + cur.y(),
                          values[4] + cur.x(), values[5] + cur.y()]
            path.cubicTo(QPointF(values[0], values[1]), QPointF(values[2], values[3]),
                         QPointF(values[4], values[5]))
            cur = QPointF(values[4], values[5])
        elif kind == "A":
            rx, ry, rot = number(), number(), number()
            large = bool(number())
            sweep = bool(number())
            x, y = number(), number()
            end = QPointF(cur.x() + x, cur.y() + y) if relative else QPointF(x, y)
            _arc_to(path, cur, rx, ry, rot, large, sweep, end)
            cur = end
        else:  # pragma: no cover - defensive: unknown command, skip a token
            i += 1
    return path


def draw_icon(painter: QPainter, name_or_path: str, x: float, y: float, size: float,
              color: QColor | str, stroke_px: float = 1.8, fill: QColor | str | None = None,
              grid: float = 24.0) -> None:
    """Draw one 24-grid icon into a ``size`` x ``size`` box at (x, y)."""
    d = ICONS.get(name_or_path, name_or_path)
    path = svg_path(d)
    scale = size / grid
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.translate(x, y)
    painter.scale(scale, scale)
    pen = QPen(QColor(color) if isinstance(color, str) else color)
    pen.setWidthF(stroke_px / scale)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)
    painter.setBrush(QColor(fill) if isinstance(fill, str) else (fill or Qt.BrushStyle.NoBrush))
    painter.drawPath(path)
    painter.restore()


def draw_text(painter: QPainter, text: str, rect: QRectF, font: QFont, color: QColor,
              align: Qt.AlignmentFlag = Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop) -> None:
    painter.save()
    painter.setFont(font)
    painter.setPen(color)
    painter.drawText(rect, int(align), text)
    painter.restore()


def draw_wrapped(painter: QPainter, text: str, rect: QRectF, font: QFont, color: QColor,
                 line_height: float, center: bool = True) -> float:
    """Draw word-wrapped text with an exact line height; returns the height used."""
    layout = QTextLayout(text, font)
    layout.setCacheEnabled(False)
    option = QTextOption()
    option.setAlignment(Qt.AlignmentFlag.AlignHCenter if center else Qt.AlignmentFlag.AlignLeft)
    option.setWrapMode(QTextOption.WrapMode.WordWrap)
    layout.setTextOption(option)
    layout.beginLayout()
    y = 0.0
    while True:
        line = layout.createLine()
        if not line.isValid():
            break
        line.setLineWidth(rect.width())
        line.setPosition(QPointF(0.0, y))
        y += line_height
    layout.endLayout()
    painter.save()
    painter.translate(rect.topLeft())
    painter.setPen(color)
    layout.draw(painter, QPointF(0.0, 0.0))
    painter.restore()
    return y


def elide(painter: QPainter, text: str, font: QFont, width: float) -> str:
    from PySide6.QtGui import QFontMetricsF

    metrics = QFontMetricsF(font)
    if metrics.horizontalAdvance(text) <= width:
        return text
    return metrics.elidedText(text, Qt.TextElideMode.ElideRight, width)
