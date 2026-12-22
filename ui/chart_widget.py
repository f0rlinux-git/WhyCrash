"""Custom antialiased QPainter grouped bar chart for daily event trends."""

from __future__ import annotations

import math
import re
from typing import Sequence

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import (
    QColor,
    QFont,
    QLinearGradient,
    QMouseEvent,
    QPainter,
    QPainterPath,
    QPen,
)
from PyQt6.QtWidgets import QToolTip, QWidget

from core.analyzer import DailyTrendPoint

_RGBA_RE = re.compile(
    r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(?:,\s*([0-9.]+)\s*)?\)",
    re.IGNORECASE,
)


def _parse_color(value: str, fallback: str = "#6366f1") -> QColor:
    """Parse hex or CSS rgb()/rgba() strings safely into a QColor."""
    raw = (value or "").strip()
    m = _RGBA_RE.fullmatch(raw)
    if m:
        r, g, b = (min(255, int(m.group(i))) for i in (1, 2, 3))
        a_str = m.group(4)
        alpha = int(round(max(0.0, min(1.0, float(a_str))) * 255)) if a_str is not None else 255
        return QColor(r, g, b, alpha)
    col = QColor(raw)
    return col if col.isValid() else QColor(fallback)


class DailyTrendChart(QWidget):
    """Zero-dependency antialiased grouped bar chart with gradients and hover callout."""

    def __init__(self, palette: dict[str, str], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._palette = palette
        self._points: list[DailyTrendPoint] = []
        self._hover_idx: int = -1
        self._title = "Daily Event Trend"
        self._lbl_critical = "Critical"
        self._lbl_error = "Error"
        self._lbl_warning = "Warning"
        self._empty_msg = "No data yet."

        self.setMinimumHeight(216)
        self.setMouseTracking(True)

    def set_data(self, points: Sequence[DailyTrendPoint]) -> None:
        self._points = list(points)
        self._hover_idx = -1
        self.update()

    def set_theme(self, palette: dict[str, str]) -> None:
        self._palette = palette
        self.update()

    def set_labels(
        self,
        title: str,
        critical: str,
        error: str,
        warning: str,
        empty_msg: str,
    ) -> None:
        self._title = title
        self._lbl_critical = critical
        self._lbl_error = error
        self._lbl_warning = warning
        self._empty_msg = empty_msg
        self.update()

    def _plot_rect(self) -> QRectF:
        return QRectF(48.0, 56.0, max(40.0, self.width() - 68.0), max(64.0, self.height() - 90.0))

    def _draw_rounded_bar(
        self,
        painter: QPainter,
        rect: QRectF,
        color: QColor,
        radius: float = 4.0,
    ) -> None:
        if rect.height() <= 0.5:
            return
        r = min(radius, rect.width() / 2.0, rect.height())
        path = QPainterPath()
        path.moveTo(rect.left(), rect.bottom())
        path.lineTo(rect.left(), rect.top() + r)
        path.quadTo(rect.left(), rect.top(), rect.left() + r, rect.top())
        path.lineTo(rect.right() - r, rect.top())
        path.quadTo(rect.right(), rect.top(), rect.right(), rect.top() + r)
        path.lineTo(rect.right(), rect.bottom())
        path.closeSubpath()

        top_col = QColor(color)
        top_col.setAlpha(255)
        bot_col = QColor(color)
        bot_col.setAlpha(191)  # 75% alpha at bottom

        grad = QLinearGradient(rect.left(), rect.top(), rect.left(), rect.bottom())
        grad.setColorAt(0.0, top_col)
        grad.setColorAt(1.0, bot_col)
        painter.fillPath(path, grad)

    def _draw_hover_pill(
        self,
        painter: QPainter,
        cx: float,
        col_w: float,
        top_y: float,
        total: int,
        text_col: QColor,
        border_col: QColor,
        bg_col: QColor,
    ) -> None:
        label = str(total)
        pill_font = QFont(self.font())
        pill_font.setPointSize(8)
        pill_font.setWeight(QFont.Weight.Bold)
        painter.setFont(pill_font)
        fm = painter.fontMetrics()
        pw = max(24.0, fm.horizontalAdvance(label) + 14.0)
        ph = 20.0
        px = cx + (col_w - pw) / 2.0
        px = max(6.0, min(self.width() - pw - 6.0, px))
        py = max(32.0, top_y - ph - 6.0)
        rect = QRectF(px, py, pw, ph)

        painter.setBrush(bg_col)
        painter.setPen(QPen(border_col, 1.0))
        painter.drawRoundedRect(rect, ph / 2.0, ph / 2.0)

        painter.setPen(text_col)
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, label)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)

        p = self._palette
        text_col = _parse_color(p.get("text", "#f1f5f9"), "#f1f5f9")
        muted_col = _parse_color(p.get("text_muted", "#94a3b8"), "#94a3b8")
        grid_col = _parse_color(p.get("grid", "#1e293b"), "#1e293b")
        border_col = _parse_color(p.get("border", "#24324d"), "#24324d")
        card_alt_col = _parse_color(p.get("card_alt", "#192338"), "#192338")
        primary_col = _parse_color(p.get("primary", p.get("accent", "#6366f1")), "#6366f1")
        hover_col = _parse_color(p.get("hover_col", "rgba(99, 102, 241, 0.10)"), "#6366f1")
        col_crit = _parse_color(p.get("critical", "#f87171"), "#f87171")
        col_err = _parse_color(p.get("high", "#fb923c"), "#fb923c")
        col_warn = _parse_color(p.get("warning", "#f59e0b"), "#f59e0b")

        # Legend items (top-right) measured first so title never overlaps
        tot_c = sum(pt.critical for pt in self._points)
        tot_e = sum(pt.error for pt in self._points)
        tot_w = sum(pt.warning for pt in self._points)
        legend_items = [
            (col_crit, self._lbl_critical, str(tot_c)),
            (col_err, self._lbl_error, str(tot_e)),
            (col_warn, self._lbl_warning, str(tot_w)),
        ]

        leg_font = QFont(self.font())
        leg_font.setPointSize(9)
        leg_font.setWeight(QFont.Weight.Medium)
        leg_bold = QFont(self.font())
        leg_bold.setPointSize(9)
        leg_bold.setWeight(QFont.Weight.Bold)

        painter.setFont(leg_font)
        fm_leg = painter.fontMetrics()
        painter.setFont(leg_bold)
        fm_num = painter.fontMetrics()

        x_cursor = float(self.width() - 18)
        for color, lbl, count_txt in reversed(legend_items):
            num_w = fm_num.horizontalAdvance(count_txt)
            lbl_w = fm_leg.horizontalAdvance(f"{lbl} ")
            # Count (high contrast)
            x_cursor -= num_w
            painter.setFont(leg_bold)
            painter.setPen(text_col)
            painter.drawText(
                QRectF(x_cursor, 12.0, num_w + 4.0, 22.0),
                Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                count_txt,
            )
            # Label
            x_cursor -= lbl_w
            painter.setFont(leg_font)
            painter.setPen(muted_col)
            painter.drawText(
                QRectF(x_cursor, 12.0, lbl_w + 4.0, 22.0),
                Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                f"{lbl} ",
            )
            # Rounded indicator dot
            x_cursor -= 14.0
            painter.setBrush(color)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawEllipse(QRectF(x_cursor, 19.0, 8.0, 8.0))
            x_cursor -= 16.0

        # Title (top-left, elided cleanly if width is constrained)
        title_font = QFont(self.font())
        title_font.setPointSize(11)
        title_font.setWeight(QFont.Weight.Bold)
        painter.setFont(title_font)
        painter.setPen(text_col)
        avail_title_w = max(80.0, x_cursor - 18.0)
        elided_title = painter.fontMetrics().elidedText(
            self._title,
            Qt.TextElideMode.ElideRight,
            int(avail_title_w),
        )
        painter.drawText(
            QRectF(16.0, 10.0, avail_title_w, 26.0),
            Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
            elided_title,
        )

        plot = self._plot_rect()
        if not self._points or all(pt.total == 0 for pt in self._points):
            painter.setFont(leg_font)
            painter.setPen(muted_col)
            painter.drawText(plot, Qt.AlignmentFlag.AlignCenter, self._empty_msg)
            painter.end()
            return

        max_val = max(
            max(pt.critical, pt.error, pt.warning)
            for pt in self._points
        )
        y_max = max(4, int(math.ceil(max_val / 4.0) * 4))
        steps = 4

        # Horizontal dashed grid lines + baseline + Y-axis labels
        axis_font = QFont(self.font())
        axis_font.setPointSize(8)
        axis_font.setWeight(QFont.Weight.Medium)
        painter.setFont(axis_font)

        dash_pen = QPen(grid_col, 1.0, Qt.PenStyle.CustomDashLine)
        dash_pen.setDashPattern([3.0, 4.0])
        base_pen = QPen(border_col, 1.0, Qt.PenStyle.SolidLine)

        for i in range(steps + 1):
            val = int(y_max * i / steps)
            y = plot.bottom() - (plot.height() * i / steps)
            painter.setPen(base_pen if i == 0 else dash_pen)
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(muted_col)
            painter.drawText(
                QRectF(4.0, y - 9.0, 36.0, 18.0),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                str(val),
            )

        n = len(self._points)
        col_w = plot.width() / n
        label_stride = max(1, math.ceil(n / 12))

        hover_pill_info: tuple[float, float, int] | None = None

        for idx, pt in enumerate(self._points):
            cx = plot.left() + idx * col_w
            is_hovered = idx == self._hover_idx

            # Subtle vertical accent column band on hover
            if is_hovered:
                band_rect = QRectF(cx + 2.0, plot.top() - 4.0, max(2.0, col_w - 4.0), plot.height() + 4.0)
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(hover_col)
                painter.drawRoundedRect(band_rect, 6.0, 6.0)

                accent_line = QColor(primary_col)
                accent_line.setAlpha(150)
                painter.setPen(QPen(accent_line, 1.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
                painter.drawLine(
                    QPointF(band_rect.left() + 6.0, band_rect.top()),
                    QPointF(band_rect.right() - 6.0, band_rect.top()),
                )

            # Group of 3 bars per day
            inner_w = min(col_w * 0.72, 42.0)
            bar_gap = 2.5
            bar_w = max(3.0, (inner_w - 2.0 * bar_gap) / 3.0)
            start_x = cx + (col_w - (3.0 * bar_w + 2.0 * bar_gap)) / 2.0

            col_top_y = plot.bottom()
            for j, (val, col) in enumerate(((pt.critical, col_crit), (pt.error, col_err), (pt.warning, col_warn))):
                if val <= 0:
                    continue
                h = max(4.0, (val / y_max) * plot.height())
                bx = start_x + j * (bar_w + bar_gap)
                top_y = plot.bottom() - h
                col_top_y = min(col_top_y, top_y)
                rect = QRectF(bx, top_y, bar_w, h)
                bar_col = col.lighter(108) if is_hovered else col
                self._draw_rounded_bar(painter, rect, bar_col, radius=4.0)

            if is_hovered:
                hover_pill_info = (cx, col_top_y, pt.total)

            # X-axis date label
            if idx % label_stride == 0 or idx == n - 1 or is_hovered:
                lbl = pt.day.strftime("%m/%d")
                lbl_font = QFont(axis_font)
                lbl_font.setWeight(QFont.Weight.Bold if is_hovered else QFont.Weight.Medium)
                painter.setFont(lbl_font)
                painter.setPen(text_col if is_hovered else muted_col)
                painter.drawText(
                    QRectF(cx - 14.0, plot.bottom() + 8.0, col_w + 28.0, 20.0),
                    Qt.AlignmentFlag.AlignCenter,
                    lbl,
                )

        # Floating total pill badge above hovered column
        if hover_pill_info is not None:
            hcx, htop, htotal = hover_pill_info
            self._draw_hover_pill(
                painter,
                cx=hcx,
                col_w=col_w,
                top_y=htop,
                total=htotal,
                text_col=text_col,
                border_col=primary_col,
                bg_col=card_alt_col,
            )

        painter.end()

    def mouseMoveEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        if not self._points:
            return
        plot = self._plot_rect()
        pos = event.position()
        if plot.contains(pos):
            idx = int((pos.x() - plot.left()) / (plot.width() / len(self._points)))
            idx = max(0, min(len(self._points) - 1, idx))
            if idx != self._hover_idx:
                self._hover_idx = idx
                self.update()
            pt = self._points[idx]
            p = self._palette
            c_hex = p.get("critical", "#f87171")
            e_hex = p.get("high", "#fb923c")
            w_hex = p.get("warning", "#f59e0b")
            muted_hex = p.get("text_muted", "#94a3b8")
            tip = (
                f"<div style='min-width:130px;'>"
                f"<div style='font-weight:700; margin-bottom:4px;'>{pt.day.strftime('%Y-%m-%d')}</div>"
                f"<table cellspacing='0' cellpadding='2'>"
                f"<tr><td style='color:{c_hex};'>&#9679;</td>"
                f"<td style='color:{muted_hex}; padding-right:10px;'>{self._lbl_critical}</td>"
                f"<td align='right'><b>{pt.critical}</b></td></tr>"
                f"<tr><td style='color:{e_hex};'>&#9679;</td>"
                f"<td style='color:{muted_hex}; padding-right:10px;'>{self._lbl_error}</td>"
                f"<td align='right'><b>{pt.error}</b></td></tr>"
                f"<tr><td style='color:{w_hex};'>&#9679;</td>"
                f"<td style='color:{muted_hex}; padding-right:10px;'>{self._lbl_warning}</td>"
                f"<td align='right'><b>{pt.warning}</b></td></tr>"
                f"<tr><td colspan='2' style='color:{muted_hex}; padding-top:4px;'>Total</td>"
                f"<td align='right' style='padding-top:4px;'><b>{pt.total}</b></td></tr>"
                f"</table></div>"
            )
            QToolTip.showText(event.globalPosition().toPoint(), tip, self)
        else:
            if self._hover_idx != -1:
                self._hover_idx = -1
                self.update()
            QToolTip.hideText()

    def leaveEvent(self, event) -> None:  # noqa: N802
        if self._hover_idx != -1:
            self._hover_idx = -1
            self.update()
        QToolTip.hideText()
        super().leaveEvent(event)
