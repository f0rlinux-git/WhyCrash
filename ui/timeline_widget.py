"""Unified dual-lane horizontal crash/change timeline widget for WhyCrash."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Iterable

from PyQt6.QtCore import QPointF, QRectF, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QMouseEvent, QPainter, QPen, QPolygonF
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from core.timeline_engine import (
    CausalityHint,
    TimelineItem,
    build_unified_timeline,
    find_causality_hints,
)
from ui.styles import get_palette

_FALLBACKS: dict[str, dict[str, str]] = {
    "timeline.title": {
        "en": "Unified Crash Timeline",
        "tr": "Birleşik Çökme Zaman Çizelgesi",
        "es": "Línea de Tiempo Unificada",
    },
    "timeline.subtitle": {
        "en": "System changes vs. crashes, WHEA, app faults & network resets",
        "tr": "Sistem değişiklikleri ile çökmeler, WHEA, uygulama ve ağ kesintileri",
        "es": "Cambios del sistema frente a fallos, WHEA, apps y cortes de red",
    },
    "timeline.days_7": {"en": "7d", "tr": "7g", "es": "7d"},
    "timeline.days_30": {"en": "30d", "tr": "30g", "es": "30d"},
    "timeline.lane_changes": {"en": "Changes", "tr": "Değişiklikler", "es": "Cambios"},
    "timeline.lane_incidents": {"en": "Incidents", "tr": "Olaylar", "es": "Incidentes"},
    "timeline.empty": {
        "en": "No changes or incidents recorded in the last {days} days.",
        "tr": "Son {days} günde kayıtlı değişiklik veya olay bulunamadı.",
        "es": "No hay cambios ni incidentes en los últimos {days} días.",
    },
    "timeline.hint_banner": {
        "en": "Possible trigger: {title} preceded {count} incident(s) within {hours:.1f}h. Click to inspect.",
        "tr": "Olası tetikleyici: {title} sonrası {hours:.1f} saat içinde {count} olay görüldü. İncelemek için tıklayın.",
        "es": "Posible causa: {title} precedió {count} incidente(s) en {hours:.1f}h. Haz clic para revisar.",
    },
    "timeline.cat.update": {"en": "Update", "tr": "Güncelleme", "es": "Actualización"},
    "timeline.cat.driver": {"en": "Driver", "tr": "Sürücü", "es": "Controlador"},
    "timeline.cat.app": {"en": "App", "tr": "Uygulama", "es": "Aplicación"},
    "timeline.cat.bsod": {"en": "BSOD", "tr": "BSOD", "es": "BSOD"},
    "timeline.cat.lkr": {"en": "GPU/LKR", "tr": "GPU/LKR", "es": "GPU/LKR"},
    "timeline.cat.whea": {"en": "WHEA", "tr": "WHEA", "es": "WHEA"},
    "timeline.cat.wer": {"en": "WER", "tr": "WER", "es": "WER"},
    "timeline.cat.network": {"en": "Network", "tr": "Ağ", "es": "Red"},
}


def _tr_text(translator: Any, key: str, **kwargs: Any) -> str:
    if translator is not None and hasattr(translator, "t"):
        res = translator.t(key, **kwargs)
        if res and res != key:
            return str(res)
    lang = str(getattr(translator, "language", "en") or "en").lower()
    if lang not in ("en", "tr", "es"):
        lang = "en"
    raw = _FALLBACKS.get(key, {}).get(lang) or _FALLBACKS.get(key, {}).get("en") or key
    if kwargs:
        try:
            return raw.format(**kwargs)
        except Exception:
            return raw
    return raw


class _TimelineCanvas(QWidget):
    """Custom QPainter dual-lane horizontal timeline with hover tooltips and hit-testing."""

    dot_clicked = pyqtSignal(object)  # emits TimelineItem

    def __init__(self, translator: Any = None, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = theme
        self._days = 30
        self._items: list[TimelineItem] = []
        self._hints: list[CausalityHint] = []
        self._ref_now: datetime = datetime.now()
        self._points: list[tuple[QPointF, TimelineItem]] = []
        self._hovered_idx: int = -1

        self.setMouseTracking(True)
        self.setMinimumSize(280, 162)
        self.setCursor(Qt.CursorShape.ArrowCursor)

    def sizeHint(self) -> QSize:
        return QSize(680, 168)

    def set_theme(self, theme: str) -> None:
        self._theme = theme
        self.update()

    def set_translator(self, translator: Any) -> None:
        self._tr = translator
        self.update()

    def set_items(
        self,
        items: list[TimelineItem],
        hints: list[CausalityHint],
        days: int,
        ref_now: datetime | None = None,
    ) -> None:
        self._items = list(items)
        self._hints = list(hints)
        self._days = max(1, int(days))
        self._ref_now = ref_now or (items[-1].timestamp if items else datetime.now())
        self._hovered_idx = -1
        self._recompute_points()
        self.update()

    def _category_color(self, item: TimelineItem, p: dict[str, str]) -> QColor:
        if item.lane == "change":
            if item.category == "update":
                return QColor(p["accent"])
            if item.category == "driver":
                return QColor(p["primary"])
            return QColor(p["healthy"])
        if item.severity == "critical":
            return QColor(p["critical"])
        if item.severity == "high":
            return QColor(p["high"])
        if item.category == "network":
            return QColor(p["low"])
        return QColor(p["medium"])

    def _plot_rect(self) -> QRectF:
        w = float(self.width())
        h = float(self.height())
        left = 86.0 if w >= 420 else 58.0
        right = w - 18.0
        return QRectF(left, 18.0, max(60.0, right - left), max(90.0, h - 46.0))

    def _recompute_points(self) -> None:
        self._points.clear()
        if not self._items:
            return

        rect = self._plot_rect()
        start = self._ref_now - timedelta(days=self._days)
        end = self._ref_now
        span_sec = max(1.0, (end - start).total_seconds())

        y_change = rect.top() + rect.height() * 0.28
        y_incident = rect.top() + rect.height() * 0.72

        # Slight vertical jitter on tightly clustered markers so dots stay clickable
        seen_x_change: list[float] = []
        seen_x_inc: list[float] = []

        for item in self._items:
            ratio = (item.timestamp - start).total_seconds() / span_sec
            ratio = max(0.0, min(1.0, ratio))
            x = rect.left() + ratio * rect.width()

            if item.lane == "change":
                near = sum(1 for px in seen_x_change if abs(px - x) < 12.0)
                seen_x_change.append(x)
                y_off = ((near % 3) - 1) * 10.0 if near else 0.0
                y = y_change + y_off
            else:
                near = sum(1 for px in seen_x_inc if abs(px - x) < 12.0)
                seen_x_inc.append(x)
                y_off = ((near % 3) - 1) * 11.0 if near else 0.0
                y = y_incident + y_off

            self._points.append((QPointF(x, y), item))

    def resizeEvent(self, event: Any) -> None:
        super().resizeEvent(event)
        self._recompute_points()

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        p = get_palette(self._theme)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)

        rect = self._plot_rect()
        y_axis = rect.center().y()
        y_change = rect.top() + rect.height() * 0.28
        y_incident = rect.top() + rect.height() * 0.72

        # Soft container surface
        painter.setPen(QPen(QColor(p["border"]), 1.0))
        painter.setBrush(QColor(p["card_alt"]))
        painter.drawRoundedRect(QRectF(0.5, 0.5, self.width() - 1.0, self.height() - 1.0), 10.0, 10.0)

        # Lane guide lines
        guide_pen = QPen(QColor(p["grid"]), 1.0, Qt.PenStyle.DotLine)
        painter.setPen(guide_pen)
        painter.drawLine(QPointF(rect.left(), y_change), QPointF(rect.right(), y_change))
        painter.drawLine(QPointF(rect.left(), y_incident), QPointF(rect.right(), y_incident))

        # Center axis line
        axis_pen = QPen(QColor(p["border"]), 1.4)
        painter.setPen(axis_pen)
        painter.drawLine(QPointF(rect.left(), y_axis), QPointF(rect.right(), y_axis))

        # Lane labels
        f_lane = QFont("Segoe UI", -1, QFont.Weight.DemiBold)
        f_lane.setPixelSize(10 if self.width() < 420 else 11)
        painter.setFont(f_lane)
        painter.setPen(QColor(p["accent"]))
        painter.drawText(
            QRectF(6.0, y_change - 12.0, rect.left() - 12.0, 24.0),
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
            _tr_text(self._tr, "timeline.lane_changes"),
        )
        painter.setPen(QColor(p["critical"]))
        painter.drawText(
            QRectF(6.0, y_incident - 12.0, rect.left() - 12.0, 24.0),
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
            _tr_text(self._tr, "timeline.lane_incidents"),
        )

        # Time ticks along bottom
        start = self._ref_now - timedelta(days=self._days)
        tick_count = 4 if self.width() < 460 else 6
        f_tick = QFont("Segoe UI", -1, QFont.Weight.Normal)
        f_tick.setPixelSize(10)
        painter.setFont(f_tick)
        for i in range(tick_count + 1):
            frac = i / float(tick_count)
            tx = rect.left() + frac * rect.width()
            dt = start + timedelta(days=self._days * frac)
            painter.setPen(QPen(QColor(p["grid"]), 1.0))
            painter.drawLine(QPointF(tx, rect.top()), QPointF(tx, rect.bottom()))
            painter.setPen(QColor(p["text_muted"]))
            lbl = dt.strftime("%m-%d")
            painter.drawText(
                QRectF(tx - 24.0, rect.bottom() + 4.0, 48.0, 18.0),
                Qt.AlignmentFlag.AlignCenter,
                lbl,
            )

        if not self._items:
            f_empty = QFont("Segoe UI", -1, QFont.Weight.Normal)
            f_empty.setPixelSize(12)
            painter.setFont(f_empty)
            painter.setPen(QColor(p["text_muted"]))
            painter.drawText(
                rect,
                Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap,
                _tr_text(self._tr, "timeline.empty", days=self._days),
            )
            painter.end()
            return

        # Causality connector lines (top 5 hints so canvas stays clean)
        pt_map: dict[int, QPointF] = {id(item): pt for pt, item in self._points}
        link_pen = QPen(QColor(p["warning"]), 1.2, Qt.PenStyle.DashLine)
        painter.setPen(link_pen)
        for hint in self._hints[:5]:
            cp = pt_map.get(id(hint.change_item))
            if cp is None:
                continue
            for inc in hint.incident_items[:3]:
                ip = pt_map.get(id(inc))
                if ip is not None:
                    painter.drawLine(cp, ip)

        # Draw markers (hovered marker drawn last on top)
        draw_order = list(range(len(self._points)))
        if 0 <= self._hovered_idx < len(self._points):
            draw_order.remove(self._hovered_idx)
            draw_order.append(self._hovered_idx)

        for idx in draw_order:
            pt, item = self._points[idx]
            col = self._category_color(item, p)
            is_hover = idx == self._hovered_idx
            r = 8.0 if is_hover else 5.8

            if is_hover:
                glow = QColor(col)
                glow.setAlpha(75)
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(glow)
                painter.drawEllipse(pt, r + 5.0, r + 5.0)

            painter.setBrush(col)
            painter.setPen(QPen(QColor(p["surface"]), 1.6))

            if item.lane == "change":
                # Crisp diamond marker for system changes
                poly = QPolygonF(
                    [
                        QPointF(pt.x(), pt.y() - r),
                        QPointF(pt.x() + r, pt.y()),
                        QPointF(pt.x(), pt.y() + r),
                        QPointF(pt.x() - r, pt.y()),
                    ]
                )
                painter.drawPolygon(poly)
            else:
                painter.drawEllipse(pt, r, r)

        painter.end()

    def _hit_test(self, pos: QPointF) -> int:
        best_idx = -1
        best_dist = 14.0
        for idx, (pt, _) in enumerate(self._points):
            dist = ((pos.x() - pt.x()) ** 2 + (pos.y() - pt.y()) ** 2) ** 0.5
            if dist <= best_dist:
                best_dist = dist
                best_idx = idx
        return best_idx

    def mouseMoveEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        idx = self._hit_test(event.position())
        if idx != self._hovered_idx:
            self._hovered_idx = idx
            self.setCursor(Qt.CursorShape.PointingHandCursor if idx >= 0 else Qt.CursorShape.ArrowCursor)
            self.update()
        if idx >= 0:
            _, item = self._points[idx]
            cat_lbl = _tr_text(self._tr, f"timeline.cat.{item.category}")
            tip = f"{item.timestamp.strftime('%Y-%m-%d %H:%M')}  •  {cat_lbl}\n{item.title}"
            if item.detail:
                tip += f"\n{item.detail}"
            QToolTip.showText(event.globalPosition().toPoint(), tip, self)
        else:
            QToolTip.hideText()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event: Any) -> None:  # noqa: N802
        if self._hovered_idx != -1:
            self._hovered_idx = -1
            self.setCursor(Qt.CursorShape.ArrowCursor)
            self.update()
        super().leaveEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton:
            idx = self._hit_test(event.position())
            if idx >= 0:
                self.dot_clicked.emit(self._points[idx][1])
        super().mouseReleaseEvent(event)


class UnifiedTimelineWidget(QFrame):
    """Card widget displaying the dual-lane horizontal timeline, causality banner, and compact list."""

    item_clicked = pyqtSignal(int, str)  # (target_tab, target_key)

    def __init__(
        self,
        translator: Any = None,
        theme: str = "dark",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setProperty("card", True)
        self.setMinimumWidth(300)

        self._tr = translator
        self._theme = theme
        self._days = 30
        self._report: Any = None
        self._network_resets: list[Any] | None = None
        self._items: list[TimelineItem] = []
        self._hints: list[CausalityHint] = []

        self._build_ui()
        self.apply_theme(theme)
        self.retranslate_ui()

        if self._tr is not None and hasattr(self._tr, "language_changed"):
            try:
                self._tr.language_changed.connect(lambda _lang: self.retranslate_ui())
            except Exception:
                pass

    @property
    def timeline_items(self) -> list[TimelineItem]:
        return list(self._items)

    @property
    def causality_hints(self) -> list[CausalityHint]:
        return list(self._hints)

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(8)

        # Header row: title + 7d / 30d pill toggle
        hdr = QHBoxLayout()
        hdr.setSpacing(8)

        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        self.title_lbl = QLabel()
        self.title_lbl.setStyleSheet("font-size: 14px; font-weight: 700;")
        self.subtitle_lbl = QLabel()
        self.subtitle_lbl.setStyleSheet("font-size: 11px;")
        self.subtitle_lbl.setWordWrap(True)
        title_col.addWidget(self.title_lbl)
        title_col.addWidget(self.subtitle_lbl)
        hdr.addLayout(title_col, 1)

        pill_wrap = QFrame()
        pill_wrap.setObjectName("segmentedFrame")
        pl = QHBoxLayout(pill_wrap)
        pl.setContentsMargins(2, 2, 2, 2)
        pl.setSpacing(2)

        self.btn_7d = QPushButton()
        self.btn_7d.setCheckable(True)
        self.btn_7d.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_7d.setMinimumWidth(42)
        self.btn_7d.clicked.connect(lambda: self.set_days(7))

        self.btn_30d = QPushButton()
        self.btn_30d.setCheckable(True)
        self.btn_30d.setChecked(True)
        self.btn_30d.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_30d.setMinimumWidth(46)
        self.btn_30d.clicked.connect(lambda: self.set_days(30))

        pl.addWidget(self.btn_7d)
        pl.addWidget(self.btn_30d)
        hdr.addWidget(pill_wrap, 0, Qt.AlignmentFlag.AlignTop)
        root.addLayout(hdr)

        # Compact causality banner (shown only when hints exist)
        self.hint_banner = QPushButton()
        self.hint_banner.setCursor(Qt.CursorShape.PointingHandCursor)
        self.hint_banner.setVisible(False)
        self.hint_banner.clicked.connect(self._on_banner_clicked)
        root.addWidget(self.hint_banner)

        # Custom-painted dual-lane canvas
        self.canvas = _TimelineCanvas(self._tr, self._theme, self)
        self.canvas.dot_clicked.connect(self._emit_item)
        root.addWidget(self.canvas)

        # Accessible compact list below
        self.list_widget = QListWidget()
        self.list_widget.setMaximumHeight(168)
        self.list_widget.setMinimumHeight(88)
        self.list_widget.setUniformItemSizes(False)
        self.list_widget.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.list_widget.setWordWrap(True)
        self.list_widget.itemClicked.connect(self._on_list_item_clicked)
        self.list_widget.itemActivated.connect(self._on_list_item_clicked)
        root.addWidget(self.list_widget)

    def set_data(self, report: Any, network_resets: Iterable[Any] | None = None) -> None:
        self._report = report
        self._network_resets = list(network_resets) if network_resets is not None else None
        self._rebuild()

    def set_days(self, days: int) -> None:
        target = 7 if int(days) <= 7 else 30
        self._days = target
        self.btn_7d.setChecked(target == 7)
        self.btn_30d.setChecked(target == 30)
        self._style_pills()
        self._rebuild()

    def _rebuild(self) -> None:
        if self._report is None:
            self._items = []
            self._hints = []
            ref_now = datetime.now()
        else:
            self._items = build_unified_timeline(
                self._report,
                days=self._days,
                network_resets=self._network_resets,
            )
            self._hints = find_causality_hints(self._items, max_hours=48)
            gen = getattr(self._report, "generated_at", None)
            ref_now = gen if isinstance(gen, datetime) else datetime.now()

        self.canvas.set_items(self._items, self._hints, self._days, ref_now=ref_now)
        self._refresh_banner()
        self._refresh_list()

    def _refresh_banner(self) -> None:
        if not self._hints:
            self.hint_banner.setVisible(False)
            return
        top = self._hints[0]
        msg = _tr_text(
            self._tr,
            "timeline.hint_banner",
            title=top.change_item.title,
            count=len(top.incident_items),
            hours=top.hours_delta,
        )
        self.hint_banner.setText(f"⚠  {msg}")
        self.hint_banner.setVisible(True)

    def _refresh_list(self) -> None:
        self.list_widget.clear()
        p = get_palette(self._theme)
        # Newest first so latest crashes appear immediately
        for item in reversed(self._items):
            cat_lbl = _tr_text(self._tr, f"timeline.cat.{item.category}")
            marker = "◆" if item.lane == "change" else "●"
            line = f"{marker}  {item.timestamp.strftime('%m-%d %H:%M')}  [{cat_lbl}]  {item.title}"
            li = QListWidgetItem(line)
            li.setData(Qt.ItemDataRole.UserRole, (item.target_tab, item.target_key))
            if item.detail:
                li.setToolTip(item.detail)
            if item.lane == "change":
                col = p["accent"] if item.category == "update" else p["primary"]
            elif item.severity == "critical":
                col = p["critical"]
            elif item.severity == "high":
                col = p["high"]
            elif item.category == "network":
                col = p["low"]
            else:
                col = p["medium"]
            li.setForeground(QColor(col))
            self.list_widget.addItem(li)

    def _emit_item(self, item: TimelineItem) -> None:
        self.item_clicked.emit(int(item.target_tab), str(item.target_key))

    def _on_list_item_clicked(self, list_item: QListWidgetItem) -> None:
        payload = list_item.data(Qt.ItemDataRole.UserRole)
        if isinstance(payload, tuple) and len(payload) == 2:
            self.item_clicked.emit(int(payload[0]), str(payload[1]))

    def _on_banner_clicked(self) -> None:
        if self._hints:
            ch = self._hints[0].change_item
            self.item_clicked.emit(int(ch.target_tab), str(ch.target_key))

    def _style_pills(self) -> None:
        p = get_palette(self._theme)
        active = (
            f"QPushButton {{ background: {p['primary']}; color: #ffffff; border: none; "
            f"border-radius: 6px; padding: 3px 10px; font-weight: 700; font-size: 11px; }}"
        )
        inactive = (
            f"QPushButton {{ background: transparent; color: {p['text_muted']}; border: none; "
            f"border-radius: 6px; padding: 3px 10px; font-weight: 600; font-size: 11px; }}"
            f"QPushButton:hover {{ color: {p['text']}; }}"
        )
        self.btn_7d.setStyleSheet(active if self._days == 7 else inactive)
        self.btn_30d.setStyleSheet(active if self._days == 30 else inactive)

    def apply_theme(self, theme: str) -> None:
        self._theme = theme
        p = get_palette(theme)
        self.title_lbl.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {p['text']};")
        self.subtitle_lbl.setStyleSheet(f"font-size: 11px; color: {p['text_muted']};")
        self.hint_banner.setStyleSheet(
            f"QPushButton {{ background: {p['banner_bg']}; color: {p['banner_text']}; "
            f"border: 1px solid {p['banner_border']}; border-left: 3px solid {p['banner_border']}; "
            f"border-radius: 7px; padding: 6px 10px; text-align: left; font-size: 11px; font-weight: 600; }}"
            f"QPushButton:hover {{ border-color: {p['accent']}; }}"
        )
        self.list_widget.setStyleSheet(
            f"QListWidget {{ background: {p['input_bg']}; border: 1px solid {p['border']}; "
            f"border-radius: 8px; padding: 3px; font-size: 11px; }}"
            f"QListWidget::item {{ padding: 4px 6px; border-radius: 5px; }}"
            f"QListWidget::item:hover {{ background: {p['hover_col']}; }}"
        )
        self._style_pills()
        self.canvas.set_theme(theme)
        self._refresh_list()

    def retranslate_ui(self) -> None:
        self.title_lbl.setText(_tr_text(self._tr, "timeline.title"))
        self.subtitle_lbl.setText(_tr_text(self._tr, "timeline.subtitle"))
        self.btn_7d.setText(_tr_text(self._tr, "timeline.days_7"))
        self.btn_30d.setText(_tr_text(self._tr, "timeline.days_30"))
        self.canvas.set_translator(self._tr)
        self._refresh_banner()
        self._refresh_list()
        self.canvas.update()
