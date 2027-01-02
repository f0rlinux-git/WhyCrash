"""Pure-PyQt6 QPainter Lucide-style vector icon factory for WhyCrash.

All icons are drawn with antialiased 1.75px rounded strokes on a 24x24 virtual
viewBox at 2x device pixel ratio for razor-sharp rendering on standard and
high-DPI displays with zero external dependencies.
"""

from __future__ import annotations

import math
from typing import Callable

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import (
    QBrush,
    QColor,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QRadialGradient,
)

from core.utils import resource_path

_ICON_CACHE: dict[tuple[str, str, int], QPixmap] = {}
_BRAND_CACHE: dict[int, QPixmap] = {}

_STROKE_WIDTH = 1.75
_VIEWBOX = 24.0


def _make_pen(color: QColor, width: float = _STROKE_WIDTH) -> QPen:
    pen = QPen(color, width, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    return pen


def _draw_overview(p: QPainter, color: QColor) -> None:
    """Four-tile dashboard grid (Lucide layout-grid)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(QRectF(3.0, 3.0, 7.5, 7.5), 1.8, 1.8)
    p.drawRoundedRect(QRectF(13.5, 3.0, 7.5, 7.5), 1.8, 1.8)
    p.drawRoundedRect(QRectF(3.0, 13.5, 7.5, 7.5), 1.8, 1.8)
    p.drawRoundedRect(QRectF(13.5, 13.5, 7.5, 7.5), 1.8, 1.8)


def _draw_events(p: QPainter, color: QColor) -> None:
    """Structured event log rows with indicator dots."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    for y in (6.5, 12.0, 17.5):
        p.drawLine(QPointF(9.0, y), QPointF(20.5, y))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(color)
    for y in (6.5, 12.0, 17.5):
        p.drawEllipse(QPointF(4.75, y), 1.35, 1.35)


def _draw_dumps(p: QPainter, color: QColor) -> None:
    """BSOD monitor silhouette with diagnostic cross."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    # Monitor frame
    p.drawRoundedRect(QRectF(2.5, 3.5, 19.0, 13.0), 2.2, 2.2)
    # Stand
    p.drawLine(QPointF(12.0, 16.5), QPointF(12.0, 20.5))
    p.drawLine(QPointF(8.0, 20.5), QPointF(16.0, 20.5))
    # Inner X mark
    p.drawLine(QPointF(9.5, 7.5), QPointF(14.5, 12.5))
    p.drawLine(QPointF(14.5, 7.5), QPointF(9.5, 12.5))


def _draw_scan(p: QPainter, color: QColor) -> None:
    """Circular refresh/scan arc with arrowheads (Lucide refresh-cw)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    rect = QRectF(4.0, 4.0, 16.0, 16.0)
    # Top-right arc sweeping clockwise
    p.drawArc(rect, 25 * 16, 135 * 16)
    # Bottom-left arc sweeping clockwise
    p.drawArc(rect, 205 * 16, 135 * 16)
    # Arrowhead at top-right
    path1 = QPainterPath()
    path1.moveTo(15.5, 4.2)
    path1.lineTo(19.6, 4.8)
    path1.lineTo(19.0, 8.9)
    p.drawPath(path1)
    # Arrowhead at bottom-left
    path2 = QPainterPath()
    path2.moveTo(8.5, 19.8)
    path2.lineTo(4.4, 19.2)
    path2.lineTo(5.0, 15.1)
    p.drawPath(path2)


def _draw_live(p: QPainter, color: QColor) -> None:
    """Live broadcast signal (Lucide radio)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    # Outer arcs
    outer = QRectF(3.0, 3.0, 18.0, 18.0)
    p.drawArc(outer, -45 * 16, 90 * 16)
    p.drawArc(outer, 135 * 16, 90 * 16)
    # Inner arcs
    inner = QRectF(6.8, 6.8, 10.4, 10.4)
    p.drawArc(inner, -45 * 16, 90 * 16)
    p.drawArc(inner, 135 * 16, 90 * 16)
    # Center pulse dot
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(color)
    p.drawEllipse(QPointF(12.0, 12.0), 2.1, 2.1)


def _draw_demo(p: QPainter, color: QColor) -> None:
    """Lab flask (Lucide flask-conical)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    # Neck rim
    p.drawLine(QPointF(9.0, 3.5), QPointF(15.0, 3.5))
    # Flask body
    path = QPainterPath()
    path.moveTo(10.0, 3.5)
    path.lineTo(10.0, 9.2)
    path.lineTo(4.7, 18.1)
    path.quadTo(4.0, 19.4, 5.4, 20.3)
    path.quadTo(5.8, 20.5, 6.4, 20.5)
    path.lineTo(17.6, 20.5)
    path.quadTo(19.1, 20.5, 19.3, 19.0)
    path.quadTo(19.3, 18.5, 19.0, 18.1)
    path.lineTo(14.0, 9.2)
    path.lineTo(14.0, 3.5)
    p.drawPath(path)
    # Liquid meniscus line
    p.drawLine(QPointF(7.4, 15.2), QPointF(16.6, 15.2))


def _draw_export(p: QPainter, color: QColor) -> None:
    """Download arrow into tray (Lucide download)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    # Arrow stem + head
    p.drawLine(QPointF(12.0, 3.5), QPointF(12.0, 14.5))
    head = QPainterPath()
    head.moveTo(7.5, 10.5)
    head.lineTo(12.0, 15.0)
    head.lineTo(16.5, 10.5)
    p.drawPath(head)
    # Tray
    tray = QPainterPath()
    tray.moveTo(4.0, 15.5)
    tray.lineTo(4.0, 18.5)
    tray.quadTo(4.0, 20.2, 5.7, 20.2)
    tray.lineTo(18.3, 20.2)
    tray.quadTo(20.0, 20.2, 20.0, 18.5)
    tray.lineTo(20.0, 15.5)
    p.drawPath(tray)


def _draw_ai(p: QPainter, color: QColor) -> None:
    """AI sparkles (Lucide sparkles)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    # Main 4-point star
    star = QPainterPath()
    star.moveTo(11.0, 3.0)
    star.quadTo(11.5, 9.5, 18.0, 10.5)
    star.quadTo(11.5, 11.5, 11.0, 18.5)
    star.quadTo(10.5, 11.5, 4.0, 10.5)
    star.quadTo(10.5, 9.5, 11.0, 3.0)
    star.closeSubpath()
    p.drawPath(star)
    # Secondary top-right sparkle
    p.drawLine(QPointF(19.0, 3.0), QPointF(19.0, 7.0))
    p.drawLine(QPointF(17.0, 5.0), QPointF(21.0, 5.0))
    # Small bottom-right sparkle
    p.drawLine(QPointF(18.5, 16.5), QPointF(18.5, 20.0))
    p.drawLine(QPointF(16.75, 18.25), QPointF(20.25, 18.25))


def _draw_sun(p: QPainter, color: QColor) -> None:
    """Sun rays and center disk (Lucide sun)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawEllipse(QPointF(12.0, 12.0), 4.0, 4.0)
    for i in range(8):
        ang = i * (math.pi / 4.0)
        p.drawLine(
            QPointF(12.0 + 6.9 * math.cos(ang), 12.0 + 6.9 * math.sin(ang)),
            QPointF(12.0 + 9.2 * math.cos(ang), 12.0 + 9.2 * math.sin(ang)),
        )


def _draw_moon(p: QPainter, color: QColor) -> None:
    """Crescent moon (Lucide moon)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    path = QPainterPath()
    path.moveTo(19.5, 14.2)
    path.cubicTo(17.8, 15.1, 15.8, 15.0, 14.0, 14.0)
    path.cubicTo(10.8, 12.1, 9.7, 8.0, 11.6, 4.8)
    path.cubicTo(11.9, 4.3, 12.3, 3.8, 12.8, 3.4)
    path.cubicTo(8.1, 3.2, 4.0, 6.9, 3.8, 11.6)
    path.cubicTo(3.6, 16.4, 7.3, 20.4, 12.1, 20.6)
    path.cubicTo(15.6, 20.8, 18.7, 18.6, 19.9, 15.4)
    path.quadTo(20.1, 14.7, 19.5, 14.2)
    path.closeSubpath()
    p.drawPath(path)


def _draw_globe(p: QPainter, color: QColor) -> None:
    """Globe with meridian and equator (Lucide globe)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawEllipse(QRectF(3.0, 3.0, 18.0, 18.0))
    p.drawEllipse(QRectF(8.0, 3.0, 8.0, 18.0))
    p.drawLine(QPointF(3.2, 12.0), QPointF(20.8, 12.0))


def _draw_shield(p: QPainter, color: QColor) -> None:
    """Protective shield with crisp checkmark (Lucide shield-check)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    path = QPainterPath()
    path.moveTo(12.0, 2.8)
    path.lineTo(19.5, 6.0)
    path.lineTo(19.5, 11.5)
    path.cubicTo(19.5, 16.2, 16.3, 19.4, 12.0, 21.2)
    path.cubicTo(7.7, 19.4, 4.5, 16.2, 4.5, 11.5)
    path.lineTo(4.5, 6.0)
    path.closeSubpath()
    p.drawPath(path)
    check = QPainterPath()
    check.moveTo(8.8, 12.0)
    check.lineTo(11.1, 14.3)
    check.lineTo(15.4, 9.7)
    p.drawPath(check)


def _draw_alert(p: QPainter, color: QColor) -> None:
    """Warning triangle with exclamation mark (Lucide alert-triangle)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    path = QPainterPath()
    path.moveTo(10.6, 4.2)
    path.lineTo(3.2, 17.5)
    path.quadTo(2.4, 19.0, 4.0, 19.8)
    path.quadTo(4.3, 20.0, 4.7, 20.0)
    path.lineTo(19.3, 20.0)
    path.quadTo(21.0, 20.0, 21.0, 18.3)
    path.quadTo(21.0, 17.9, 20.8, 17.5)
    path.lineTo(13.4, 4.2)
    path.quadTo(12.0, 2.4, 10.6, 4.2)
    path.closeSubpath()
    p.drawPath(path)
    p.drawLine(QPointF(12.0, 9.2), QPointF(12.0, 13.6))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(color)
    p.drawEllipse(QPointF(12.0, 16.6), 1.05, 1.05)


def _draw_link(p: QPainter, color: QColor) -> None:
    """Horizontal chain link (Lucide link-2)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    left = QPainterPath()
    left.moveTo(9.0, 7.5)
    left.lineTo(7.2, 7.5)
    left.cubicTo(4.6, 7.5, 2.5, 9.5, 2.5, 12.0)
    left.cubicTo(2.5, 14.5, 4.6, 16.5, 7.2, 16.5)
    left.lineTo(9.0, 16.5)
    p.drawPath(left)
    right = QPainterPath()
    right.moveTo(15.0, 7.5)
    right.lineTo(16.8, 7.5)
    right.cubicTo(19.4, 7.5, 21.5, 9.5, 21.5, 12.0)
    right.cubicTo(21.5, 14.5, 19.4, 16.5, 16.8, 16.5)
    right.lineTo(15.0, 16.5)
    p.drawPath(right)
    p.drawLine(QPointF(8.5, 12.0), QPointF(15.5, 12.0))


def _draw_copy(p: QPainter, color: QColor) -> None:
    """Layered clipboard/copy rectangles (Lucide copy)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(QRectF(8.5, 8.5, 12.0, 12.0), 2.0, 2.0)
    back = QPainterPath()
    back.moveTo(15.5, 8.5)
    back.lineTo(15.5, 5.5)
    back.quadTo(15.5, 3.5, 13.5, 3.5)
    back.lineTo(5.5, 3.5)
    back.quadTo(3.5, 3.5, 3.5, 5.5)
    back.lineTo(3.5, 13.5)
    back.quadTo(3.5, 15.5, 5.5, 15.5)
    back.lineTo(8.5, 15.5)
    p.drawPath(back)


def _draw_folder(p: QPainter, color: QColor) -> None:
    """Classic folder silhouette (Lucide folder)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    path = QPainterPath()
    path.moveTo(3.5, 7.2)
    path.quadTo(3.5, 5.2, 5.5, 5.2)
    path.lineTo(9.2, 5.2)
    path.lineTo(11.2, 7.6)
    path.lineTo(18.5, 7.6)
    path.quadTo(20.5, 7.6, 20.5, 9.6)
    path.lineTo(20.5, 17.3)
    path.quadTo(20.5, 19.3, 18.5, 19.3)
    path.lineTo(5.5, 19.3)
    path.quadTo(3.5, 19.3, 3.5, 17.3)
    path.closeSubpath()
    p.drawPath(path)


def _draw_check(p: QPainter, color: QColor) -> None:
    """Crisp checkmark (Lucide check)."""
    p.setPen(_make_pen(color, 2.0))
    p.setBrush(Qt.BrushStyle.NoBrush)
    path = QPainterPath()
    path.moveTo(4.8, 12.6)
    path.lineTo(9.5, 17.3)
    path.lineTo(19.2, 7.2)
    p.drawPath(path)


def _draw_search(p: QPainter, color: QColor) -> None:
    """Magnifying glass (Lucide search)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawEllipse(QPointF(10.8, 10.8), 6.3, 6.3)
    p.drawLine(QPointF(15.4, 15.4), QPointF(20.2, 20.2))


def _draw_code(p: QPainter, color: QColor) -> None:
    """Code brackets with slash (Lucide code-2)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    left = QPainterPath()
    left.moveTo(7.5, 8.0)
    left.lineTo(3.5, 12.0)
    left.lineTo(7.5, 16.0)
    p.drawPath(left)
    right = QPainterPath()
    right.moveTo(16.5, 8.0)
    right.lineTo(20.5, 12.0)
    right.lineTo(16.5, 16.0)
    p.drawPath(right)
    p.drawLine(QPointF(13.6, 5.5), QPointF(10.4, 18.5))


def _draw_chevron_down(p: QPainter, color: QColor) -> None:
    """Downward chevron (Lucide chevron-down)."""
    p.setPen(_make_pen(color, 1.9))
    p.setBrush(Qt.BrushStyle.NoBrush)
    path = QPainterPath()
    path.moveTo(6.0, 9.2)
    path.lineTo(12.0, 15.2)
    path.lineTo(18.0, 9.2)
    p.drawPath(path)


def _draw_x(p: QPainter, color: QColor) -> None:
    """Symmetric cross / close button (Lucide x)."""
    p.setPen(_make_pen(color, 1.9))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawLine(QPointF(6.2, 6.2), QPointF(17.8, 17.8))
    p.drawLine(QPointF(17.8, 6.2), QPointF(6.2, 17.8))


def _draw_heart(p: QPainter, color: QColor) -> None:
    """Smooth heart outline (Lucide heart)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    path = QPainterPath()
    path.moveTo(12.0, 20.0)
    path.cubicTo(6.0, 15.8, 3.0, 12.5, 3.0, 8.6)
    path.cubicTo(3.0, 5.7, 5.3, 3.8, 7.9, 3.8)
    path.cubicTo(9.7, 3.8, 11.2, 4.7, 12.0, 6.2)
    path.cubicTo(12.8, 4.7, 14.3, 3.8, 16.1, 3.8)
    path.cubicTo(18.7, 3.8, 21.0, 5.7, 21.0, 8.6)
    path.cubicTo(21.0, 12.5, 18.0, 15.8, 12.0, 20.0)
    path.closeSubpath()
    p.drawPath(path)


def _draw_camera(p: QPainter, color: QColor) -> None:
    """Minimal camera silhouette (Lucide camera)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    body = QPainterPath()
    body.moveTo(4.0, 8.0)
    body.lineTo(7.4, 8.0)
    body.lineTo(9.0, 5.5)
    body.lineTo(15.0, 5.5)
    body.lineTo(16.6, 8.0)
    body.lineTo(20.0, 8.0)
    body.quadTo(21.5, 8.0, 21.5, 9.6)
    body.lineTo(21.5, 18.0)
    body.quadTo(21.5, 19.6, 19.9, 19.6)
    body.lineTo(4.1, 19.6)
    body.quadTo(2.5, 19.6, 2.5, 18.0)
    body.lineTo(2.5, 9.6)
    body.quadTo(2.5, 8.0, 4.0, 8.0)
    body.closeSubpath()
    p.drawPath(body)
    p.drawEllipse(QPointF(12.0, 13.5), 3.3, 3.3)


def _draw_cloud(p: QPainter, color: QColor) -> None:
    """Soft cloud outline (Lucide cloud)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    path = QPainterPath()
    path.moveTo(6.5, 18.5)
    path.lineTo(17.8, 18.5)
    path.cubicTo(20.5, 18.5, 22.0, 16.7, 22.0, 14.4)
    path.cubicTo(22.0, 12.2, 20.4, 10.6, 18.3, 10.4)
    path.cubicTo(17.8, 7.2, 15.1, 5.0, 12.0, 5.0)
    path.cubicTo(8.5, 5.0, 5.8, 7.7, 5.7, 11.1)
    path.cubicTo(3.5, 11.5, 2.0, 13.1, 2.0, 15.0)
    path.cubicTo(2.0, 17.0, 3.9, 18.5, 6.5, 18.5)
    path.closeSubpath()
    p.drawPath(path)


def _draw_cluster(p: QPainter, color: QColor) -> None:
    """Connected incident nodes icon."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawLine(QPointF(8.3, 10.6), QPointF(15.7, 6.8))
    p.drawLine(QPointF(8.3, 13.4), QPointF(15.7, 17.2))
    p.drawEllipse(QPointF(6.0, 12.0), 2.7, 2.7)
    p.drawEllipse(QPointF(18.0, 5.8), 2.7, 2.7)
    p.drawEllipse(QPointF(18.0, 18.2), 2.7, 2.7)


def _draw_update(p: QPainter, color: QColor) -> None:
    """Circular refresh/update arrows icon."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    rect = QRectF(4.2, 4.2, 15.6, 15.6)
    p.drawArc(rect, 35 * 16, 130 * 16)
    p.drawArc(rect, 215 * 16, 130 * 16)
    top_arrow = QPainterPath()
    top_arrow.moveTo(19.6, 5.6)
    top_arrow.lineTo(19.6, 9.6)
    top_arrow.lineTo(15.6, 9.6)
    p.drawPath(top_arrow)
    bot_arrow = QPainterPath()
    bot_arrow.moveTo(4.4, 18.4)
    bot_arrow.lineTo(4.4, 14.4)
    bot_arrow.lineTo(8.4, 14.4)
    p.drawPath(bot_arrow)


def _draw_driver(p: QPainter, color: QColor) -> None:
    """Microchip / hardware driver icon."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(QRectF(6.5, 6.5, 11.0, 11.0), 2.0, 2.0)
    p.drawRoundedRect(QRectF(9.5, 9.5, 5.0, 5.0), 0.8, 0.8)
    for pos in (9.5, 14.5):
        p.drawLine(QPointF(pos, 3.2), QPointF(pos, 6.5))
        p.drawLine(QPointF(pos, 17.5), QPointF(pos, 20.8))
        p.drawLine(QPointF(3.2, pos), QPointF(6.5, pos))
        p.drawLine(QPointF(17.5, pos), QPointF(20.8, pos))


def _draw_external_link(p: QPainter, color: QColor) -> None:
    """Arrow exiting box icon."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    box = QPainterPath()
    box.moveTo(14.5, 4.5)
    box.lineTo(19.5, 4.5)
    box.lineTo(19.5, 9.5)
    p.drawPath(box)
    p.drawLine(QPointF(10.5, 13.5), QPointF(19.5, 4.5))
    frame = QPainterPath()
    frame.moveTo(11.0, 6.0)
    frame.lineTo(6.2, 6.0)
    frame.lineTo(6.2, 18.0)
    frame.lineTo(18.0, 18.0)
    frame.lineTo(18.0, 13.0)
    p.drawPath(frame)


def _draw_hardware(p: QPainter, color: QColor) -> None:
    """CPU / chip icon."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(QRectF(6.5, 6.5, 11.0, 11.0), 2.0, 2.0)
    p.drawRoundedRect(QRectF(9.5, 9.5, 5.0, 5.0), 1.0, 1.0)
    for pos in (9.5, 12.0, 14.5):
        p.drawLine(QPointF(pos, 3.2), QPointF(pos, 6.5))
        p.drawLine(QPointF(pos, 17.5), QPointF(pos, 20.8))
        p.drawLine(QPointF(3.2, pos), QPointF(6.5, pos))
        p.drawLine(QPointF(17.5, pos), QPointF(20.8, pos))


def _draw_disk(p: QPainter, color: QColor) -> None:
    """SSD / drive icon."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(QRectF(3.5, 6.0, 17.0, 12.0), 2.2, 2.2)
    p.drawLine(QPointF(3.5, 13.5), QPointF(20.5, 13.5))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(color)
    p.drawEllipse(QPointF(7.2, 15.8), 1.1, 1.1)
    p.drawEllipse(QPointF(10.6, 15.8), 1.1, 1.1)


def _draw_tool(p: QPainter, color: QColor) -> None:
    """Wrench diagnostic tool icon."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    path = QPainterPath()
    path.moveTo(14.8, 6.2)
    path.quadTo(17.8, 4.0, 19.6, 6.4)
    path.lineTo(17.2, 8.8)
    path.lineTo(15.2, 6.8)
    path.closeSubpath()
    p.drawPath(path)
    p.drawLine(QPointF(14.6, 9.4), QPointF(5.8, 18.2))
    p.drawEllipse(QPointF(5.2, 18.8), 1.8, 1.8)


def _draw_play(p: QPainter, color: QColor) -> None:
    """Run triangle icon."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    tri = QPainterPath()
    tri.moveTo(7.0, 5.2)
    tri.lineTo(19.0, 12.0)
    tri.lineTo(7.0, 18.8)
    tri.closeSubpath()
    p.drawPath(tri)


def _draw_terminal(p: QPainter, color: QColor) -> None:
    """Console / terminal prompt icon."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(QRectF(3.2, 4.8, 17.6, 14.4), 2.2, 2.2)
    chev = QPainterPath()
    chev.moveTo(7.2, 9.5)
    chev.lineTo(10.5, 12.0)
    chev.lineTo(7.2, 14.5)
    p.drawPath(chev)
    p.drawLine(QPointF(12.2, 14.6), QPointF(16.6, 14.6))


def _draw_diff(p: QPainter, color: QColor) -> None:
    """Split compare arrows icon."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawLine(QPointF(5.0, 8.5), QPointF(19.0, 8.5))
    top_arr = QPainterPath()
    top_arr.moveTo(15.5, 5.2)
    top_arr.lineTo(19.0, 8.5)
    top_arr.lineTo(15.5, 11.8)
    p.drawPath(top_arr)
    p.drawLine(QPointF(19.0, 15.5), QPointF(5.0, 15.5))
    bot_arr = QPainterPath()
    bot_arr.moveTo(8.5, 12.2)
    bot_arr.lineTo(5.0, 15.5)
    bot_arr.lineTo(8.5, 18.8)
    p.drawPath(bot_arr)


def _draw_mute(p: QPainter, color: QColor) -> None:
    """Muted bell slash icon."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    bell = QPainterPath()
    bell.moveTo(6.5, 15.8)
    bell.lineTo(7.4, 9.8)
    bell.quadTo(12.0, 3.8, 16.6, 9.8)
    bell.lineTo(17.5, 15.8)
    p.drawPath(bell)
    p.drawLine(QPointF(4.8, 15.8), QPointF(19.2, 15.8))
    p.drawLine(QPointF(10.2, 18.6), QPointF(13.8, 18.6))
    p.drawLine(QPointF(4.2, 4.2), QPointF(19.8, 19.8))


def _draw_zip(p: QPainter, color: QColor) -> None:
    """Archive box icon."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(QRectF(4.0, 5.2, 16.0, 14.0), 2.0, 2.0)
    p.drawLine(QPointF(4.0, 9.6), QPointF(20.0, 9.6))
    p.drawLine(QPointF(12.0, 9.6), QPointF(12.0, 15.6))
    p.drawLine(QPointF(10.2, 12.0), QPointF(13.8, 12.0))


def _draw_bell(p: QPainter, color: QColor) -> None:
    """Notification bell icon."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    bell = QPainterPath()
    bell.moveTo(5.8, 16.0)
    bell.lineTo(7.2, 9.6)
    bell.quadTo(12.0, 3.6, 16.8, 9.6)
    bell.lineTo(18.2, 16.0)
    p.drawPath(bell)
    p.drawLine(QPointF(4.8, 16.0), QPointF(19.2, 16.0))
    p.drawLine(QPointF(10.2, 18.8), QPointF(13.8, 18.8))


def _draw_trash(p: QPainter, color: QColor) -> None:
    """Clean trash can icon for safe delete / cleanup actions."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawLine(QPointF(4.5, 6.8), QPointF(19.5, 6.8))
    handle = QPainterPath()
    handle.moveTo(9.2, 6.8)
    handle.lineTo(9.2, 4.8)
    handle.quadTo(12.0, 3.8, 14.8, 4.8)
    handle.lineTo(14.8, 6.8)
    p.drawPath(handle)
    body = QPainterPath()
    body.moveTo(6.4, 6.8)
    body.lineTo(7.4, 19.2)
    body.quadTo(7.6, 20.2, 8.6, 20.2)
    body.lineTo(15.4, 20.2)
    body.quadTo(16.4, 20.2, 16.6, 19.2)
    body.lineTo(17.6, 6.8)
    p.drawPath(body)
    p.drawLine(QPointF(10.2, 10.6), QPointF(10.5, 16.6))
    p.drawLine(QPointF(13.8, 10.6), QPointF(13.5, 16.6))


def _draw_app_center(p: QPainter, color: QColor) -> None:
    """3D package / app-center cube icon (Lucide package)."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    # Outer hexagon
    hex_path = QPainterPath()
    hex_path.moveTo(12.0, 2.8)
    hex_path.lineTo(20.0, 7.3)
    hex_path.lineTo(20.0, 16.7)
    hex_path.lineTo(12.0, 21.2)
    hex_path.lineTo(4.0, 16.7)
    hex_path.lineTo(4.0, 7.3)
    hex_path.closeSubpath()
    p.drawPath(hex_path)
    # Inner Y creases
    p.drawLine(QPointF(4.0, 7.3), QPointF(12.0, 11.8))
    p.drawLine(QPointF(20.0, 7.3), QPointF(12.0, 11.8))
    p.drawLine(QPointF(12.0, 11.8), QPointF(12.0, 21.2))
    # Subtle top-lid seam
    p.drawLine(QPointF(8.0, 5.05), QPointF(16.0, 9.55))


def _draw_fallback(p: QPainter, color: QColor) -> None:
    """Minimal circular indicator for unknown icon names."""
    p.setPen(_make_pen(color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawEllipse(QPointF(12.0, 12.0), 7.5, 7.5)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(color)
    p.drawEllipse(QPointF(12.0, 12.0), 1.6, 1.6)


_ICON_DRAWERS: dict[str, Callable[[QPainter, QColor], None]] = {
    "overview": _draw_overview,
    "events": _draw_events,
    "dumps": _draw_dumps,
    "scan": _draw_scan,
    "live": _draw_live,
    "demo": _draw_demo,
    "export": _draw_export,
    "ai": _draw_ai,
    "sun": _draw_sun,
    "moon": _draw_moon,
    "globe": _draw_globe,
    "shield": _draw_shield,
    "alert": _draw_alert,
    "link": _draw_link,
    "copy": _draw_copy,
    "folder": _draw_folder,
    "check": _draw_check,
    "search": _draw_search,
    "code": _draw_code,
    "chevron_down": _draw_chevron_down,
    "x": _draw_x,
    "heart": _draw_heart,
    "camera": _draw_camera,
    "cloud": _draw_cloud,
    "cluster": _draw_cluster,
    "update": _draw_update,
    "driver": _draw_driver,
    "external_link": _draw_external_link,
    "hardware": _draw_hardware,
    "disk": _draw_disk,
    "tool": _draw_tool,
    "play": _draw_play,
    "terminal": _draw_terminal,
    "diff": _draw_diff,
    "mute": _draw_mute,
    "zip": _draw_zip,
    "bell": _draw_bell,
    "trash": _draw_trash,
    "app_center": _draw_app_center,
}


def make_pixmap(name: str, color: str = "#94a3b8", size: int = 18) -> QPixmap:
    """Render a crisp Lucide-style vector stroke icon as a high-DPI QPixmap."""
    px_size = max(8, int(size))
    key = (name, color, px_size)
    cached = _ICON_CACHE.get(key)
    if cached is not None and not cached.isNull():
        return cached

    dpr = 2.0
    pm = QPixmap(int(round(px_size * dpr)), int(round(px_size * dpr)))
    pm.setDevicePixelRatio(dpr)
    pm.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pm)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)

    scale = px_size / _VIEWBOX
    painter.scale(scale, scale)

    qcol = QColor(color)
    if not qcol.isValid():
        qcol = QColor("#94a3b8")

    drawer = _ICON_DRAWERS.get(name, _draw_fallback)
    drawer(painter, qcol)
    painter.end()

    _ICON_CACHE[key] = pm
    return pm


def make_icon(name: str, color: str = "#94a3b8", size: int = 18) -> QIcon:
    """Return a QIcon backed by a crisp vector stroke pixmap."""
    return QIcon(make_pixmap(name, color=color, size=size))


def make_brand_pixmap(size: int = 32) -> QPixmap:
    """Render the WhyCrash Black-Box Sentinel logo (loads assets/logo.png with vector fallback)."""
    px_size = max(16, int(size))
    cached = _BRAND_CACHE.get(px_size)
    if cached is not None and not cached.isNull():
        return cached

    dpr = 2.0
    target_px = int(round(px_size * dpr))

    logo_path = resource_path("assets/logo.png")
    if logo_path.exists():
        src = QPixmap(str(logo_path))
        if not src.isNull():
            scaled = src.scaled(
                target_px,
                target_px,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            scaled.setDevicePixelRatio(dpr)
            _BRAND_CACHE[px_size] = scaled
            return scaled

    pm = QPixmap(target_px, target_px)
    pm.setDevicePixelRatio(dpr)
    pm.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pm)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)

    scale = px_size / 32.0
    painter.scale(scale, scale)

    bg_grad = QLinearGradient(0.0, 0.0, 32.0, 32.0)
    bg_grad.setColorAt(0.0, QColor("#182238"))
    bg_grad.setColorAt(0.55, QColor("#0e1422"))
    bg_grad.setColorAt(1.0, QColor("#090d16"))

    border_grad = QLinearGradient(0.0, 0.0, 32.0, 32.0)
    border_grad.setColorAt(0.0, QColor("#38bdf8"))
    border_grad.setColorAt(0.55, QColor("#6366f1"))
    border_grad.setColorAt(1.0, QColor("#818cf8"))

    tile = QRectF(1.25, 1.25, 29.5, 29.5)
    painter.setBrush(QBrush(bg_grad))
    painter.setPen(QPen(QBrush(border_grad), 1.25))
    painter.drawRoundedRect(tile, 7.5, 7.5)

    ring_rect = QRectF(7.0, 7.0, 18.0, 18.0)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.setPen(QPen(QBrush(border_grad), 2.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap))
    for start_deg, span_deg in ((25, 58), (97, 76), (187, 78), (279, 56)):
        painter.drawArc(ring_rect, start_deg * 16, span_deg * 16)

    wave = QPainterPath()
    wave.moveTo(16.0, 16.0)
    wave.lineTo(18.8, 16.0)
    wave.lineTo(20.4, 12.2)
    wave.lineTo(22.4, 19.6)
    wave.lineTo(23.8, 16.0)
    wave.lineTo(26.8, 16.0)
    painter.setPen(
        QPen(QColor("#818cf8"), 1.65, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    )
    painter.drawPath(wave)

    peak = QPointF(18.2, 19.8)
    dot_halo = QRadialGradient(peak, 3.8)
    dot_halo.setColorAt(0.0, QColor(239, 68, 68, 150))
    dot_halo.setColorAt(1.0, QColor(239, 68, 68, 0))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QBrush(dot_halo))
    painter.drawEllipse(peak, 3.8, 3.8)
    painter.setBrush(QColor("#ef4444"))
    painter.drawEllipse(peak, 1.7, 1.7)

    painter.end()

    _BRAND_CACHE[px_size] = pm
    return pm
