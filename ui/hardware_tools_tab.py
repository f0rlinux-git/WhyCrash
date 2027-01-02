"""Hardware Profile, Live Telemetry, Disk/SMART Health, Startup Conflict Detector, and Repair Toolbox tab."""

from __future__ import annotations

from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QPointF, QRectF, QSize, Qt, QThread, QTimer, QUrl, pyqtSignal
from PyQt6.QtGui import (
    QAction,
    QColor,
    QDesktopServices,
    QFont,
    QHideEvent,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QShowEvent,
)
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.boot_battery_scanner import (
    BootBatteryScanWorker,
    SystemDiagnosticsExtras,
    generate_demo_boot_and_battery,
)
from core.demo_data import generate_demo_hardware
from core.hardware_scanner import (
    DiskHealthInfo,
    HardwareScanResult,
    evaluate_anticheat_readiness,
    format_disk_tbw,
    scan_disks_only,
)
from core.i18n import Translator
from core.live_telemetry import LiveTelemetryReader, LiveTelemetrySample
from core.network_power_scanner import (
    DualPingWorker,
    NetworkPowerReport,
    PingSample,
    generate_demo_network_power,
    scan_network_and_power,
)
from core.repair_runner import REPAIR_ACTIONS, RepairAction, RepairCommandWorker, get_repair_action
from core.startup_scanner import (
    ConflictFinding,
    StartupItem,
    detect_conflicts,
    generate_demo_conflicts,
    generate_demo_startup_items,
    scan_startup_items,
)
from core.stutter_monitor import (
    BlackBoxRecorder,
    BlackBoxSample,
    BlackBoxSnapshot,
    GamingStabilityInfo,
    StutterSample,
    StutterTelemetryReader,
    generate_demo_black_box,
    generate_demo_gaming_stability,
    generate_demo_stutter_sample,
    scan_gaming_stability,
)
from core.utils import format_bytes, is_admin
from ui.icons import make_icon, make_pixmap
from ui.styles import FlowLayout, get_palette, get_stylesheet


class SparklineWidget(QWidget):
    """Lightweight QPainter rolling sparkline chart (60-sample history)."""

    def __init__(
        self,
        max_points: int = 60,
        min_val: float = 0.0,
        max_val: float = 100.0,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._values: deque[float] = deque(maxlen=max(2, int(max_points)))
        self._min_val = float(min_val)
        self._max_val = float(max_val)
        self._line_color = QColor("#38bdf8")
        self._fill_color = QColor(56, 189, 248, 52)
        self._grid_color = QColor("#1e293b")
        self._bg_color = QColor("#0b1120")
        self._border_color = QColor("#24324d")
        self.setMinimumHeight(46)
        self.setMaximumHeight(62)

    @property
    def values(self) -> list[float]:
        return list(self._values)

    def set_colors(self, line_color: str, grid_color: str, bg_color: str, border_color: str) -> None:
        self._line_color = QColor(line_color)
        fill = QColor(line_color)
        fill.setAlpha(58)
        self._fill_color = fill
        self._grid_color = QColor(grid_color)
        self._bg_color = QColor(bg_color)
        self._border_color = QColor(border_color)
        self.update()

    def push_value(self, value: float) -> None:
        clamped = max(self._min_val, min(self._max_val, float(value)))
        self._values.append(clamped)
        self.update()

    def clear(self) -> None:
        self._values.clear()
        self.update()

    def paintEvent(self, _event: object) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(0.5, 0.5, max(1.0, self.width() - 1.0), max(1.0, self.height() - 1.0))

        # Rounded container background
        p.setPen(QPen(self._border_color, 1.0))
        p.setBrush(self._bg_color)
        p.drawRoundedRect(rect, 6.0, 6.0)

        inner = rect.adjusted(4.0, 5.0, -4.0, -5.0)
        if inner.width() <= 2 or inner.height() <= 2:
            p.end()
            return

        # Subtle horizontal grid guides (25%, 50%, 75%)
        grid_pen = QPen(self._grid_color, 1.0, Qt.PenStyle.DotLine)
        p.setPen(grid_pen)
        for frac in (0.25, 0.5, 0.75):
            y = inner.top() + inner.height() * frac
            p.drawLine(QPointF(inner.left(), y), QPointF(inner.right(), y))

        n = len(self._values)
        if n == 0:
            p.end()
            return

        span = max(1e-6, self._max_val - self._min_val)
        cap = max(2, self._values.maxlen or 60)
        step_x = inner.width() / float(cap - 1)
        start_x = inner.right() - step_x * float(n - 1)

        pts: list[QPointF] = []
        for idx, val in enumerate(self._values):
            x = start_x + idx * step_x
            norm = (val - self._min_val) / span
            y = inner.bottom() - norm * inner.height()
            pts.append(QPointF(x, y))

        if n == 1:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(self._line_color)
            p.drawEllipse(pts[0], 2.5, 2.5)
            p.end()
            return

        line_path = QPainterPath(pts[0])
        for pt in pts[1:]:
            line_path.lineTo(pt)

        fill_path = QPainterPath(line_path)
        fill_path.lineTo(QPointF(pts[-1].x(), inner.bottom()))
        fill_path.lineTo(QPointF(pts[0].x(), inner.bottom()))
        fill_path.closeSubpath()

        grad = QLinearGradient(0.0, inner.top(), 0.0, inner.bottom())
        top_c = QColor(self._fill_color)
        bot_c = QColor(self._fill_color)
        bot_c.setAlpha(6)
        grad.setColorAt(0.0, top_c)
        grad.setColorAt(1.0, bot_c)

        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(grad)
        p.drawPath(fill_path)

        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(self._line_color, 1.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        p.drawPath(line_path)

        # Latest point dot
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(self._line_color)
        p.drawEllipse(pts[-1], 2.6, 2.6)
        p.end()


_DETACHED_WORKERS: set[QThread] = set()


def _detach_running_worker(worker: QThread | None, wait_ms: int = 800) -> None:
    """Safely detach a running background QThread so widget destruction never aborts Qt."""
    if worker is None:
        return
    try:
        worker.blockSignals(True)
    except RuntimeError:
        return
    if worker.isRunning():
        if not worker.wait(wait_ms):
            worker.setParent(None)
            _DETACHED_WORKERS.add(worker)
            worker.finished.connect(lambda w=worker: (_DETACHED_WORKERS.discard(w), w.deleteLater()))
            return
    worker.setParent(None)
    worker.deleteLater()


class _DiskRefreshWorker(QThread):
    """Background worker that refreshes physical disk SMART metrics only."""

    finished_disks = pyqtSignal(list)

    def run(self) -> None:
        try:
            disks = scan_disks_only()
        except Exception:
            disks = []
        self.finished_disks.emit(disks)


class _NetPowerScanWorker(QThread):
    """Background read-only scanner for Network adapters, link resets, and power management."""

    finished_report = pyqtSignal(object)

    def __init__(self, days: int = 30, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._days = max(1, int(days))

    def run(self) -> None:
        try:
            rep = scan_network_and_power(days=self._days)
        except Exception:
            rep = NetworkPowerReport(scanned_days=self._days)
        self.finished_report.emit(rep)


class _GamingStabilityScanWorker(QThread):
    """Background read-only scanner for RAM channel, MPO, TDR, ReBAR, and Event 37 thermal throttles."""

    finished_info = pyqtSignal(object)

    def __init__(self, days: int = 30, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._days = max(1, int(days))

    def run(self) -> None:
        try:
            info = scan_gaming_stability(days=self._days)
        except Exception:
            info = GamingStabilityInfo(scanned_days=self._days)
        self.finished_info.emit(info)


class DualSparklineWidget(QWidget):
    """Compact dual-line QPainter sparkline for live Gateway vs. Internet ping latency (ms)."""

    def __init__(self, max_points: int = 30, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._gw: deque[float | None] = deque(maxlen=max(5, int(max_points)))
        self._isp: deque[float | None] = deque(maxlen=max(5, int(max_points)))
        self._gw_color = QColor("#38bdf8")
        self._isp_color = QColor("#f59e0b")
        self._loss_color = QColor("#ef4444")
        self._grid_color = QColor("#1e293b")
        self._bg_color = QColor("#0b1120")
        self._border_color = QColor("#24324d")
        self._text_color = QColor("#94a3b8")
        self.setMinimumHeight(56)
        self.setMaximumHeight(74)
        self.setMinimumWidth(180)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_colors(
        self,
        gw_color: str,
        isp_color: str,
        loss_color: str,
        grid_color: str,
        bg_color: str,
        border_color: str,
        text_color: str,
    ) -> None:
        self._gw_color = QColor(gw_color)
        self._isp_color = QColor(isp_color)
        self._loss_color = QColor(loss_color)
        self._grid_color = QColor(grid_color)
        self._bg_color = QColor(bg_color)
        self._border_color = QColor(border_color)
        self._text_color = QColor(text_color)
        self.update()

    def push_sample(self, gw_ms: float | None, isp_ms: float | None) -> None:
        self._gw.append(None if gw_ms is None else max(0.0, float(gw_ms)))
        self._isp.append(None if isp_ms is None else max(0.0, float(isp_ms)))
        self.update()

    def clear(self) -> None:
        self._gw.clear()
        self._isp.clear()
        self.update()

    def paintEvent(self, _event: object) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(0.5, 0.5, max(1.0, self.width() - 1.0), max(1.0, self.height() - 1.0))
        p.setPen(QPen(self._border_color, 1.0))
        p.setBrush(self._bg_color)
        p.drawRoundedRect(rect, 6.0, 6.0)

        inner = rect.adjusted(6.0, 6.0, -6.0, -6.0)
        if inner.width() <= 4 or inner.height() <= 4:
            p.end()
            return

        p.setPen(QPen(self._grid_color, 1.0, Qt.PenStyle.DotLine))
        for frac in (0.25, 0.5, 0.75):
            y = inner.top() + inner.height() * frac
            p.drawLine(QPointF(inner.left(), y), QPointF(inner.right(), y))

        n = max(len(self._gw), len(self._isp))
        if n == 0:
            p.end()
            return

        all_vals = [v for v in list(self._gw) + list(self._isp) if v is not None]
        y_max = max(40.0, (max(all_vals) * 1.15) if all_vals else 40.0)
        cap = max(5, self._gw.maxlen or 30)
        step_x = inner.width() / float(cap - 1)
        start_x = inner.right() - step_x * float(n - 1)

        def _draw_series(series: deque[float | None], color: QColor) -> None:
            pts: list[QPointF | None] = []
            for idx, val in enumerate(series):
                x = start_x + idx * step_x
                if val is None:
                    pts.append(None)
                    p.setPen(Qt.PenStyle.NoPen)
                    p.setBrush(self._loss_color)
                    p.drawEllipse(QPointF(x, inner.top() + 3.0), 2.4, 2.4)
                else:
                    norm = min(1.0, max(0.0, val / y_max))
                    y = inner.bottom() - norm * inner.height()
                    pts.append(QPointF(x, y))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(color, 1.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
            seg_path: QPainterPath | None = None
            last_pt: QPointF | None = None
            for pt in pts:
                if pt is None:
                    if seg_path is not None:
                        p.drawPath(seg_path)
                        seg_path = None
                else:
                    if seg_path is None:
                        seg_path = QPainterPath(pt)
                    else:
                        seg_path.lineTo(pt)
                    last_pt = pt
            if seg_path is not None:
                p.drawPath(seg_path)
            if last_pt is not None:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(color)
                p.drawEllipse(last_pt, 2.6, 2.6)

        _draw_series(self._isp, self._isp_color)
        _draw_series(self._gw, self._gw_color)

        p.setPen(self._text_color)
        f = QFont("Consolas", 8)
        p.setFont(f)
        p.drawText(QRectF(inner.left() + 2, inner.top(), 68, 12), Qt.AlignmentFlag.AlignLeft, f"{int(round(y_max))} ms")
        p.end()


class _BlackBoxSnapshotsDialog(QDialog):
    """Compact viewer for captured 60-second pre-incident Black Box telemetry snapshots."""

    def __init__(
        self,
        snapshots: list[BlackBoxSnapshot],
        translator: Translator,
        theme: str = "dark",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._snapshots = list(reversed(snapshots))
        self._tr = translator
        self._theme = "light" if theme == "light" else "dark"
        self.setWindowTitle(translator.t("blackbox.dlg_title"))
        self.setMinimumSize(620, 400)
        self.resize(760, 480)
        self.setStyleSheet(get_stylesheet(self._theme))
        self._build_ui()

    def _build_ui(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        top = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
        self.combo = QComboBox()
        self.combo.setMinimumWidth(260)
        self.combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        for snap in self._snapshots:
            ts_str = datetime.fromtimestamp(snap.captured_at).strftime("%Y-%m-%d %H:%M:%S") if snap.captured_at else "—"
            self.combo.addItem(f"{ts_str} — {snap.trigger_title or 'Snapshot'}")
        self.combo.currentIndexChanged.connect(self._render_selected)
        top.addWidget(self.combo)
        root.addLayout(top)

        self.meta_lbl = QLabel()
        self.meta_lbl.setWordWrap(True)
        self.meta_lbl.setStyleSheet("font-size: 12px; font-weight: 700;")
        root.addWidget(self.meta_lbl)

        self.peaks_lbl = QLabel()
        self.peaks_lbl.setWordWrap(True)
        self.peaks_lbl.setStyleSheet(f"color: {p['accent']}; font-family: Consolas, monospace; font-size: 11px;")
        root.addWidget(self.peaks_lbl)

        self.table = QTableWidget()
        self.table.setColumnCount(8)
        self.table.setHorizontalHeaderLabels([
            tr.t("blackbox.col_time"),
            tr.t("blackbox.col_cpu"),
            tr.t("blackbox.col_ram"),
            tr.t("blackbox.col_dpc"),
            tr.t("blackbox.col_int"),
            tr.t("blackbox.col_faults"),
            tr.t("blackbox.col_ping"),
            tr.t("blackbox.col_proc"),
        ])
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(26)
        self.table.setShowGrid(False)
        self.table.horizontalHeader().setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)
        root.addWidget(self.table, 1)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        close_btn = QPushButton("OK")
        close_btn.setProperty("variant", "primary")
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        root.addLayout(btn_row)

        self._render_selected()

    def _fmt(self, val: float | None, suffix: str = "") -> str:
        return "—" if val is None else f"{val:.1f}{suffix}"

    def _render_selected(self) -> None:
        if not self._snapshots:
            return
        idx = max(0, min(self.combo.currentIndex(), len(self._snapshots) - 1))
        snap = self._snapshots[idx]
        tr = self._tr
        ts_str = datetime.fromtimestamp(snap.captured_at).strftime("%Y-%m-%d %H:%M:%S") if snap.captured_at else "—"
        title = snap.trigger_title or tr.t("blackbox.manual_trigger")
        if snap.trigger_module:
            title = f"{title} ({snap.trigger_module})"
        self.meta_lbl.setText(tr.t("blackbox.dlg_trigger", title=title, ts=ts_str))
        self.peaks_lbl.setText(
            tr.t(
                "blackbox.dlg_peaks",
                cpu=self._fmt(snap.peak_cpu_pct, "%"),
                ram=self._fmt(snap.peak_ram_pct, "%"),
                dpc=self._fmt(snap.peak_dpc_pct, "%"),
                irq=self._fmt(snap.peak_interrupt_pct, "%"),
                hf=self._fmt(snap.peak_hard_faults, "/s"),
            )
        )
        self.table.setRowCount(len(snap.samples))
        for r, s in enumerate(snap.samples):
            t_txt = datetime.fromtimestamp(s.timestamp).strftime("%H:%M:%S") if s.timestamp else "—"
            ping_txt = f"{self._fmt(s.gateway_rtt_ms)} / {self._fmt(s.internet_rtt_ms)}"
            proc_txt = f"{s.top_process} ({s.top_process_cpu_pct:.1f}%)" if s.top_process and s.top_process_cpu_pct is not None else (s.top_process or "—")
            vals = (
                t_txt,
                self._fmt(s.cpu_pct, "%"),
                self._fmt(s.ram_pct, "%"),
                self._fmt(s.dpc_pct, "%"),
                self._fmt(s.interrupt_pct, "%"),
                self._fmt(s.hard_page_faults_per_sec),
                ping_txt,
                proc_txt,
            )
            for c, txt in enumerate(vals):
                item = QTableWidgetItem(txt)
                if c < 7:
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.table.setItem(r, c, item)
        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)


class HardwareToolsTabWidget(QWidget):
    """Displays Live Telemetry, CPU/RAM/BIOS/Security profile, Network/Power, Stutter/BlackBox, Disk SMART, Startup Conflicts, and Repair Toolbox."""

    export_cert_requested = pyqtSignal(str)
    network_report_updated = pyqtSignal(object)

    def __init__(self, translator: Translator, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = theme
        self._hw: HardwareScanResult | None = None
        self._is_demo = False
        self._worker: RepairCommandWorker | None = None
        self._disk_refresh_worker: _DiskRefreshWorker | None = None
        self._extras_worker: BootBatteryScanWorker | None = None
        self._extras: SystemDiagnosticsExtras | None = None
        self._net_power_worker: _NetPowerScanWorker | None = None
        self._net_power: NetworkPowerReport | None = None
        self._net_power_needs_scan = False
        self._dual_ping_worker: DualPingWorker | None = None
        self._last_ping_sample: PingSample | None = None
        self._gaming_worker: _GamingStabilityScanWorker | None = None
        self._gaming_stab: GamingStabilityInfo | None = None
        self._gaming_needs_scan = False
        self._stutter_reader = StutterTelemetryReader()
        self._last_stutter_sample: StutterSample | None = None
        self._stutter_demo_tick = 0
        self._black_box = BlackBoxRecorder(max_samples=30, max_snapshots=5)
        self._last_report_path: str = ""
        self._mono_font = QFont("Consolas", 10)
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)
        self._action_widgets: dict[str, dict[str, object]] = {}

        self._telemetry_reader = LiveTelemetryReader(load_nvml=True)
        self._last_sample: LiveTelemetrySample | None = None
        self._telemetry_timer = QTimer(self)
        self._telemetry_timer.setInterval(2000)
        self._telemetry_timer.timeout.connect(self._tick_telemetry)

        self._startup_items: list[StartupItem] = []
        self._conflicts: list[ConflictFinding] = []
        self._sec_badges: dict[str, QLabel] = {}
        self._focused_action_id = ""

        self._build_ui()
        self.retranslate_ui()
        self.apply_theme(theme)

    @property
    def network_power_report(self) -> NetworkPowerReport | None:
        return self._net_power

    @property
    def gaming_stability(self) -> GamingStabilityInfo | None:
        return self._gaming_stab

    @property
    def black_box_recorder(self) -> BlackBoxRecorder:
        return self._black_box

    def set_black_box_recorder(self, recorder: BlackBoxRecorder) -> None:
        self._black_box = recorder
        self._render_black_box_status()

    def get_network_power_report(self) -> NetworkPowerReport | None:
        return self._net_power

    def get_gaming_stability(self) -> GamingStabilityInfo | None:
        return self._gaming_stab

    def _tx(self, key: str, fallback: str, **kwargs: Any) -> str:
        val = self._tr.t(key, **kwargs)
        if val == key:
            return fallback.format(**kwargs) if kwargs else fallback
        return val

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        page = QWidget()
        page.setMinimumWidth(0)
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 6, 8)
        lay.setSpacing(12)

        # 0. Live System Monitor Card (zero-overhead ctypes + optional NVML)
        lay.addWidget(self._build_live_monitor_card())

        # 1. System Hardware Profile Card (+ XMP/EXPO & System Security/Stability badges)
        sys_card = QFrame()
        sys_card.setProperty("card", True)
        sl = QVBoxLayout(sys_card)
        sl.setContentsMargins(16, 12, 16, 14)
        sl.setSpacing(8)
        sh = QHBoxLayout()
        sh.setSpacing(7)
        self.sys_icon_lbl = QLabel()
        self.sys_icon_lbl.setFixedSize(16, 16)
        self.sys_title_lbl = QLabel()
        self.sys_title_lbl.setObjectName("sectionTitle")
        self.sys_title_lbl.setWordWrap(True)
        sh.addWidget(self.sys_icon_lbl)
        sh.addWidget(self.sys_title_lbl, 1)
        sl.addLayout(sh)

        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(6)
        self.cpu_k = QLabel()
        self.cpu_k.setObjectName("kpiLabel")
        self.cpu_k.setWordWrap(True)
        self.cpu_v = QLabel("—")
        self.cpu_v.setWordWrap(True)
        self.cpu_v.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.cpu_v.setStyleSheet("font-weight: 600;")

        self.ram_k = QLabel()
        self.ram_k.setObjectName("kpiLabel")
        self.ram_k.setWordWrap(True)
        ram_row = QWidget()
        ram_row.setMinimumWidth(0)
        ram_rl = FlowLayout(ram_row, margin=0, h_spacing=8, v_spacing=4)
        self.ram_v = QLabel("—")
        self.ram_v.setWordWrap(True)
        self.ram_v.setStyleSheet("font-weight: 600;")
        self.ram_xmp_badge = QLabel()
        self.ram_xmp_badge.setVisible(False)
        ram_rl.addWidget(self.ram_v)
        ram_rl.addWidget(self.ram_xmp_badge)

        self.board_k = QLabel()
        self.board_k.setObjectName("kpiLabel")
        self.board_k.setWordWrap(True)
        self.board_v = QLabel("—")
        self.board_v.setWordWrap(True)
        self.board_v.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

        self.bios_k = QLabel()
        self.bios_k.setObjectName("kpiLabel")
        self.bios_k.setWordWrap(True)
        self.bios_v = QLabel("—")
        self.bios_v.setWordWrap(True)
        self.bios_v.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

        grid.addWidget(self.cpu_k, 0, 0)
        grid.addWidget(self.cpu_v, 0, 1)
        grid.addWidget(self.ram_k, 0, 2)
        grid.addWidget(ram_row, 0, 3)
        grid.addWidget(self.board_k, 1, 0)
        grid.addWidget(self.board_v, 1, 1)
        grid.addWidget(self.bios_k, 1, 2)
        grid.addWidget(self.bios_v, 1, 3)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)
        sl.addLayout(grid)

        # System Security & Stability badge rows (FlowLayout for responsive wrapping)
        self.sec_row_frame = QFrame()
        self.sec_row_frame.setObjectName("secRowFrame")
        sec_vbox = QVBoxLayout(self.sec_row_frame)
        sec_vbox.setContentsMargins(0, 6, 0, 0)
        sec_vbox.setSpacing(5)

        ac_row = FlowLayout(margin=0, h_spacing=6, v_spacing=5)
        self.ac_row_title = QLabel()
        self.ac_row_title.setStyleSheet("font-size: 11px; font-weight: 700;")
        ac_row.addWidget(self.ac_row_title)
        for key in ("tpm", "secure_boot", "vbs", "hvci", "iommu"):
            badge = QLabel()
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self._sec_badges[key] = badge
            ac_row.addWidget(badge)
        self._test_signing_badge = QLabel()
        self._test_signing_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._test_signing_badge.setVisible(False)
        ac_row.addWidget(self._test_signing_badge)
        self.ac_ready_badge = QLabel()
        self.ac_ready_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.ac_ready_badge.setVisible(False)
        ac_row.addWidget(self.ac_ready_badge)
        sec_vbox.addLayout(ac_row)

        stab_row = FlowLayout(margin=0, h_spacing=6, v_spacing=5)
        self.sec_row_title = QLabel()
        self.sec_row_title.setStyleSheet("font-size: 11px; font-weight: 700;")
        stab_row.addWidget(self.sec_row_title)
        for key in ("fast_startup", "hags", "pagefile", "crash_dump"):
            badge = QLabel()
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self._sec_badges[key] = badge
            stab_row.addWidget(badge)
        sec_vbox.addLayout(stab_row)

        sl.addWidget(self.sec_row_frame)

        self.bios_hint_lbl = QLabel()
        self.bios_hint_lbl.setWordWrap(True)
        self.bios_hint_lbl.setVisible(False)
        sl.addWidget(self.bios_hint_lbl)
        lay.addWidget(sys_card)

        # 1b. Boot Performance, Battery Health & Wake Sources Card
        self.extras_card = QFrame()
        self.extras_card.setProperty("card", True)
        ex_l = QVBoxLayout(self.extras_card)
        ex_l.setContentsMargins(16, 12, 16, 12)
        ex_l.setSpacing(8)
        ex_hdr = QHBoxLayout()
        ex_hdr.setSpacing(7)
        self.extras_icon_lbl = QLabel()
        self.extras_icon_lbl.setFixedSize(16, 16)
        self.extras_title_lbl = QLabel()
        self.extras_title_lbl.setObjectName("sectionTitle")
        self.extras_title_lbl.setWordWrap(True)
        self.extras_title_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        ex_hdr.addWidget(self.extras_icon_lbl)
        ex_hdr.addWidget(self.extras_title_lbl, 1)
        ex_l.addLayout(ex_hdr)

        ex_cols = FlowLayout(margin=0, h_spacing=14, v_spacing=8)

        boot_col_w = QWidget()
        boot_col_w.setMinimumWidth(240)
        boot_col_w.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        boot_col = QVBoxLayout(boot_col_w)
        boot_col.setContentsMargins(0, 0, 0, 0)
        boot_col.setSpacing(6)
        self.boot_val_lbl = QLabel("—")
        self.boot_val_lbl.setWordWrap(True)
        self.boot_val_lbl.setStyleSheet("QLabel { font-size: 13px; font-weight: 700; }")

        boot_pills_row = FlowLayout(margin=0, h_spacing=6, v_spacing=4)
        self.boot_pill_bios = QLabel()
        self.boot_pill_main = QLabel()
        self.boot_pill_post = QLabel()
        for pl in (self.boot_pill_bios, self.boot_pill_main, self.boot_pill_post):
            pl.setVisible(False)
            boot_pills_row.addWidget(pl)

        self.boot_culprits_lbl = QLabel("—")
        self.boot_culprits_lbl.setWordWrap(True)
        self.boot_culprits_lbl.setStyleSheet("font-size: 11px;")
        boot_col.addWidget(self.boot_val_lbl)
        boot_col.addLayout(boot_pills_row)
        boot_col.addWidget(self.boot_culprits_lbl)
        ex_cols.addWidget(boot_col_w)

        bat_col_w = QWidget()
        bat_col_w.setMinimumWidth(240)
        bat_col_w.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        bat_col = QVBoxLayout(bat_col_w)
        bat_col.setContentsMargins(0, 0, 0, 0)
        bat_col.setSpacing(4)
        self.bat_val_lbl = QLabel("—")
        self.bat_val_lbl.setWordWrap(True)
        self.bat_val_lbl.setStyleSheet("QLabel { font-size: 13px; font-weight: 700; }")
        self.wake_val_lbl = QLabel("—")
        self.wake_val_lbl.setWordWrap(True)
        self.wake_val_lbl.setStyleSheet("font-size: 11px;")
        bat_col.addWidget(self.bat_val_lbl)
        bat_col.addWidget(self.wake_val_lbl)
        ex_cols.addWidget(bat_col_w)

        ex_l.addLayout(ex_cols)

        self.boot_explain_lbl = QLabel()
        self.boot_explain_lbl.setWordWrap(True)
        self.boot_explain_lbl.setVisible(False)
        ex_l.addWidget(self.boot_explain_lbl)

        lay.addWidget(self.extras_card)

        # 1c. Network / Lag Culprit Radar & Power Management Card (v2.0)
        lay.addWidget(self._build_net_power_card())

        # 1d. Stutter / DPC Latency, Gaming Stability & Black Box Card (v2.0)
        lay.addWidget(self._build_stutter_gaming_card())

        # 2. Disk & SMART Health Card
        disk_card = QFrame()
        disk_card.setProperty("card", True)
        dl = QVBoxLayout(disk_card)
        dl.setContentsMargins(16, 12, 16, 14)
        dl.setSpacing(8)
        dh = QHBoxLayout()
        dh.setSpacing(7)
        self.disk_icon_lbl = QLabel()
        self.disk_icon_lbl.setFixedSize(16, 16)
        self.disk_title_lbl = QLabel()
        self.disk_title_lbl.setObjectName("sectionTitle")
        self.disk_refresh_btn = QPushButton()
        self.disk_refresh_btn.setIconSize(QSize(13, 13))
        self.disk_refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.disk_refresh_btn.clicked.connect(self.refresh_disk_health)
        dh.addWidget(self.disk_icon_lbl)
        dh.addWidget(self.disk_title_lbl, 1)
        dh.addWidget(self.disk_refresh_btn)
        dl.addLayout(dh)

        self.disk_warn_banner = QFrame()
        self.disk_warn_banner.setObjectName("uacBanner")
        dwb = QHBoxLayout(self.disk_warn_banner)
        dwb.setContentsMargins(12, 7, 12, 7)
        self.disk_warn_lbl = QLabel()
        self.disk_warn_lbl.setWordWrap(True)
        dwb.addWidget(self.disk_warn_lbl, 1)
        self.disk_warn_banner.setVisible(False)
        dl.addWidget(self.disk_warn_banner)

        self.disk_table = QTableWidget()
        self.disk_table.setColumnCount(9)
        self.disk_table.setAlternatingRowColors(True)
        self.disk_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.disk_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.disk_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.disk_table.verticalHeader().setVisible(False)
        self.disk_table.verticalHeader().setDefaultSectionSize(32)
        self.disk_table.setShowGrid(False)
        self.disk_table.setMinimumHeight(110)
        self.disk_table.setMaximumHeight(200)
        self.disk_table.itemSelectionChanged.connect(self._render_selected_disk_detail)
        dl.addWidget(self.disk_table)

        self.disk_detail_bar = QFrame()
        self.disk_detail_bar.setObjectName("diskDetailBar")
        self._disk_detail_layout = FlowLayout(self.disk_detail_bar, margin=10, h_spacing=8, v_spacing=5)
        ddb = self._disk_detail_layout
        self.disk_detail_name = QLabel()
        self.disk_detail_name.setFont(self._bold_font)
        self.disk_pill_read = QLabel()
        self.disk_pill_written = QLabel()
        self.disk_pill_spare = QLabel()
        self.disk_pill_cycles = QLabel()
        self.disk_pill_unsafe = QLabel()
        self.disk_pill_uptime = QLabel()
        self.disk_detail_note = QLabel()
        self.disk_detail_note.setWordWrap(True)
        ddb.addWidget(self.disk_detail_name)
        for pill in (
            self.disk_pill_read,
            self.disk_pill_written,
            self.disk_pill_spare,
            self.disk_pill_cycles,
            self.disk_pill_unsafe,
            self.disk_pill_uptime,
        ):
            pill.setVisible(False)
            ddb.addWidget(pill)
        self.disk_detail_note.setVisible(False)
        ddb.addWidget(self.disk_detail_note)
        self.disk_detail_bar.setVisible(False)
        dl.addWidget(self.disk_detail_bar)

        lay.addWidget(disk_card)

        # 3. Startup & Conflict Detector Card
        lay.addWidget(self._build_startup_card())

        # 4. Safe Diagnostic & Repair Toolbox Card
        tools_card = QFrame()
        tools_card.setProperty("card", True)
        tools_card.setMinimumWidth(0)
        tl = QVBoxLayout(tools_card)
        tl.setContentsMargins(16, 12, 16, 14)
        tl.setSpacing(8)
        th = FlowLayout(margin=0, h_spacing=7, v_spacing=4)
        self.tools_icon_lbl = QLabel()
        self.tools_icon_lbl.setFixedSize(16, 16)
        self.tools_title_lbl = QLabel()
        self.tools_title_lbl.setObjectName("sectionTitle")
        self.tools_title_lbl.setWordWrap(True)
        self.tools_demo_lbl = QLabel()
        self.tools_demo_lbl.setWordWrap(True)
        self.tools_demo_lbl.setVisible(False)
        th.addWidget(self.tools_icon_lbl)
        th.addWidget(self.tools_title_lbl)
        th.addWidget(self.tools_demo_lbl)
        tl.addLayout(th)

        self.tools_sub_lbl = QLabel()
        self.tools_sub_lbl.setObjectName("mutedLabel")
        self.tools_sub_lbl.setWordWrap(True)
        tl.addWidget(self.tools_sub_lbl)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setMinimumHeight(340)
        splitter.setMinimumWidth(0)

        # Left: Action groups
        left_w = QWidget()
        left_w.setMinimumWidth(0)
        left_lay = QVBoxLayout(left_w)
        left_lay.setContentsMargins(0, 0, 6, 0)
        left_lay.setSpacing(8)

        self.group_ro_lbl = QLabel()
        self.group_ro_lbl.setStyleSheet("font-size: 11px; font-weight: 700; text-transform: uppercase;")
        left_lay.addWidget(self.group_ro_lbl)
        for act in REPAIR_ACTIONS:
            if act.safety == "readonly":
                left_lay.addWidget(self._make_action_row(act))

        left_lay.addSpacing(4)
        self.group_rep_lbl = QLabel()
        self.group_rep_lbl.setStyleSheet("font-size: 11px; font-weight: 700; text-transform: uppercase;")
        left_lay.addWidget(self.group_rep_lbl)
        for act in REPAIR_ACTIONS:
            if act.safety == "repair":
                left_lay.addWidget(self._make_action_row(act))
        left_lay.addStretch(1)
        splitter.addWidget(left_w)

        # Right: Live Console
        right_f = QFrame()
        right_f.setObjectName("inspectorCard")
        right_f.setMinimumWidth(0)
        rl = QVBoxLayout(right_f)
        rl.setContentsMargins(12, 10, 12, 10)
        rl.setSpacing(8)

        con_hdr = FlowLayout(margin=0, h_spacing=7, v_spacing=4)
        self.con_icon_lbl = QLabel()
        self.con_icon_lbl.setFixedSize(15, 15)
        self.con_title_lbl = QLabel()
        self.con_title_lbl.setObjectName("sectionTitle")
        self.con_status_lbl = QLabel("")
        self.con_status_lbl.setObjectName("mutedLabel")
        self.con_status_lbl.setStyleSheet("font-size: 11px;")
        con_hdr.addWidget(self.con_icon_lbl)
        con_hdr.addWidget(self.con_title_lbl)
        con_hdr.addWidget(self.con_status_lbl)
        rl.addLayout(con_hdr)

        self.console_edit = QPlainTextEdit()
        self.console_edit.setReadOnly(True)
        self.console_edit.setFont(self._mono_font)
        self.console_edit.setMinimumHeight(240)
        rl.addWidget(self.console_edit, 1)

        con_btns = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
        self.stop_btn = QPushButton()
        self.stop_btn.setIconSize(QSize(14, 14))
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._cancel_command)
        self.copy_out_btn = QPushButton()
        self.copy_out_btn.setIconSize(QSize(14, 14))
        self.copy_out_btn.clicked.connect(self._copy_output)
        self.open_rep_btn = QPushButton()
        self.open_rep_btn.setProperty("variant", "primary")
        self.open_rep_btn.setVisible(False)
        self.open_rep_btn.clicked.connect(self._open_html_report)
        con_btns.addWidget(self.stop_btn)
        con_btns.addWidget(self.copy_out_btn)
        con_btns.addWidget(self.open_rep_btn)
        rl.addLayout(con_btns)

        splitter.addWidget(right_f)
        splitter.setSizes([580, 460])
        tl.addWidget(splitter, 1)
        lay.addWidget(tools_card)

        scroll.setWidget(page)
        outer.addWidget(scroll)
        self._scroll_area = scroll

    def _build_live_monitor_card(self) -> QFrame:
        card = QFrame()
        card.setProperty("card", True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 12, 16, 14)
        lay.setSpacing(10)

        hdr = FlowLayout(margin=0, h_spacing=7, v_spacing=5)
        self.live_icon_lbl = QLabel()
        self.live_icon_lbl.setFixedSize(16, 16)
        self.live_title_lbl = QLabel()
        self.live_title_lbl.setObjectName("sectionTitle")
        self.live_badge_lbl = QLabel()
        self.live_hint_lbl = QLabel()
        self.live_hint_lbl.setObjectName("mutedLabel")
        self.live_hint_lbl.setStyleSheet("font-size: 11px;")
        hdr.addWidget(self.live_icon_lbl)
        hdr.addWidget(self.live_title_lbl)
        hdr.addWidget(self.live_badge_lbl)
        hdr.addWidget(self.live_hint_lbl)
        lay.addLayout(hdr)

        metrics = FlowLayout(margin=0, h_spacing=10, v_spacing=8)

        # CPU tile
        self.live_cpu_box = QFrame()
        self.live_cpu_box.setObjectName("liveMetricTile")
        self.live_cpu_box.setMinimumWidth(190)
        self.live_cpu_box.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        cl = QVBoxLayout(self.live_cpu_box)
        cl.setContentsMargins(10, 8, 10, 8)
        cl.setSpacing(4)
        c_top = QHBoxLayout()
        self.live_cpu_k = QLabel()
        self.live_cpu_k.setObjectName("kpiLabel")
        self.live_cpu_v = QLabel("—")
        self.live_cpu_v.setFont(self._bold_font)
        self.live_cpu_v.setStyleSheet("font-size: 16px;")
        c_top.addWidget(self.live_cpu_k)
        c_top.addStretch(1)
        c_top.addWidget(self.live_cpu_v)
        self.cpu_spark = SparklineWidget(max_points=60, min_val=0.0, max_val=100.0)
        self.live_cpu_sub = QLabel()
        self.live_cpu_sub.setStyleSheet("font-size: 10px;")
        cl.addLayout(c_top)
        cl.addWidget(self.cpu_spark)
        cl.addWidget(self.live_cpu_sub)
        metrics.addWidget(self.live_cpu_box)

        # RAM tile
        self.live_ram_box = QFrame()
        self.live_ram_box.setObjectName("liveMetricTile")
        self.live_ram_box.setMinimumWidth(190)
        self.live_ram_box.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        rl = QVBoxLayout(self.live_ram_box)
        rl.setContentsMargins(10, 8, 10, 8)
        rl.setSpacing(4)
        r_top = QHBoxLayout()
        self.live_ram_k = QLabel()
        self.live_ram_k.setObjectName("kpiLabel")
        self.live_ram_v = QLabel("—")
        self.live_ram_v.setFont(self._bold_font)
        self.live_ram_v.setStyleSheet("font-size: 16px;")
        r_top.addWidget(self.live_ram_k)
        r_top.addStretch(1)
        r_top.addWidget(self.live_ram_v)
        self.ram_spark = SparklineWidget(max_points=60, min_val=0.0, max_val=100.0)
        self.live_ram_sub = QLabel("—")
        self.live_ram_sub.setStyleSheet("font-size: 10px;")
        rl.addLayout(r_top)
        rl.addWidget(self.ram_spark)
        rl.addWidget(self.live_ram_sub)
        metrics.addWidget(self.live_ram_box)

        # GPU tile
        self.live_gpu_box = QFrame()
        self.live_gpu_box.setObjectName("liveMetricTile")
        self.live_gpu_box.setMinimumWidth(190)
        self.live_gpu_box.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        gl = QVBoxLayout(self.live_gpu_box)
        gl.setContentsMargins(10, 8, 10, 8)
        gl.setSpacing(4)
        g_top = QHBoxLayout()
        self.live_gpu_k = QLabel()
        self.live_gpu_k.setObjectName("kpiLabel")
        self.live_gpu_v = QLabel("N/A")
        self.live_gpu_v.setFont(self._bold_font)
        self.live_gpu_v.setStyleSheet("font-size: 16px;")
        g_top.addWidget(self.live_gpu_k)
        g_top.addStretch(1)
        g_top.addWidget(self.live_gpu_v)
        self.gpu_spark = SparklineWidget(max_points=60, min_val=0.0, max_val=100.0)
        self.live_gpu_sub = QLabel("N/A")
        self.live_gpu_sub.setStyleSheet("font-size: 10px;")
        gl.addLayout(g_top)
        gl.addWidget(self.gpu_spark)
        gl.addWidget(self.live_gpu_sub)
        metrics.addWidget(self.live_gpu_box)

        lay.addLayout(metrics)
        return card

    def _build_net_power_card(self) -> QFrame:
        card = QFrame()
        card.setProperty("card", True)
        self.net_power_card = card
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 12, 16, 14)
        lay.setSpacing(8)

        hdr = FlowLayout(margin=0, h_spacing=8, v_spacing=5)
        self.net_icon_lbl = QLabel()
        self.net_icon_lbl.setFixedSize(16, 16)
        self.net_title_lbl = QLabel()
        self.net_title_lbl.setObjectName("sectionTitle")
        self.net_diag_badge = QLabel()
        self.net_diag_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.net_ping_btn = QPushButton()
        self.net_ping_btn.setProperty("variant", "primary")
        self.net_ping_btn.setCheckable(True)
        self.net_ping_btn.setIconSize(QSize(13, 13))
        self.net_ping_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.net_ping_btn.toggled.connect(self._on_toggle_dual_ping)
        self.net_refresh_btn = QPushButton()
        self.net_refresh_btn.setIconSize(QSize(13, 13))
        self.net_refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.net_refresh_btn.clicked.connect(lambda: self.refresh_network_power(is_demo=self._is_demo))
        hdr.addWidget(self.net_icon_lbl)
        hdr.addWidget(self.net_title_lbl)
        hdr.addWidget(self.net_diag_badge)
        hdr.addWidget(self.net_ping_btn)
        hdr.addWidget(self.net_refresh_btn)
        lay.addLayout(hdr)

        self.net_sub_lbl = QLabel()
        self.net_sub_lbl.setObjectName("mutedLabel")
        self.net_sub_lbl.setWordWrap(True)
        self.net_sub_lbl.setStyleSheet("font-size: 11px;")
        lay.addWidget(self.net_sub_lbl)

        self.net_adapter_lbl = QLabel("—")
        self.net_adapter_lbl.setWordWrap(True)
        self.net_adapter_lbl.setStyleSheet("font-size: 12px; font-weight: 600;")
        lay.addWidget(self.net_adapter_lbl)

        pills_row = FlowLayout(margin=0, h_spacing=6, v_spacing=5)
        self.net_pill_speed = QLabel()
        self.net_pill_gw = QLabel()
        self.net_pill_eee = QLabel()
        self.net_pill_psave = QLabel()
        self.net_pill_resets = QLabel()
        self.net_pill_plan = QLabel()
        self.net_pill_standby = QLabel()
        self.net_pill_aspm = QLabel()
        self.net_pill_usb = QLabel()
        for pl in (
            self.net_pill_speed,
            self.net_pill_gw,
            self.net_pill_eee,
            self.net_pill_psave,
            self.net_pill_resets,
            self.net_pill_plan,
            self.net_pill_standby,
            self.net_pill_aspm,
            self.net_pill_usb,
        ):
            pl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            pills_row.addWidget(pl)
        lay.addLayout(pills_row)

        # Dual-Ping Live Strip
        ping_row = FlowLayout(margin=0, h_spacing=10, v_spacing=6)
        self.ping_spark = DualSparklineWidget(max_points=30)
        ping_row.addWidget(self.ping_spark)

        ping_stats_w = QWidget()
        ping_stats_w.setMinimumWidth(200)
        ping_stats_w.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        psl = QVBoxLayout(ping_stats_w)
        psl.setContentsMargins(0, 0, 0, 0)
        psl.setSpacing(3)
        self.ping_gw_lbl = QLabel("—")
        self.ping_gw_lbl.setFont(self._mono_font)
        self.ping_gw_lbl.setStyleSheet("font-size: 11px; font-weight: 700;")
        self.ping_isp_lbl = QLabel("—")
        self.ping_isp_lbl.setFont(self._mono_font)
        self.ping_isp_lbl.setStyleSheet("font-size: 11px; font-weight: 700;")
        self.ping_jl_lbl = QLabel("—")
        self.ping_jl_lbl.setStyleSheet("font-size: 10px;")
        self.ping_jl_lbl.setWordWrap(True)
        psl.addWidget(self.ping_gw_lbl)
        psl.addWidget(self.ping_isp_lbl)
        psl.addWidget(self.ping_jl_lbl)
        ping_row.addWidget(ping_stats_w)
        lay.addLayout(ping_row)
        return card

    def _build_stutter_gaming_card(self) -> QFrame:
        card = QFrame()
        card.setProperty("card", True)
        self.stutter_card = card
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 12, 16, 14)
        lay.setSpacing(8)

        hdr = FlowLayout(margin=0, h_spacing=8, v_spacing=5)
        self.stutter_icon_lbl = QLabel()
        self.stutter_icon_lbl.setFixedSize(16, 16)
        self.stutter_title_lbl = QLabel()
        self.stutter_title_lbl.setObjectName("sectionTitle")
        self.stutter_refresh_btn = QPushButton()
        self.stutter_refresh_btn.setIconSize(QSize(13, 13))
        self.stutter_refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.stutter_refresh_btn.clicked.connect(lambda: self.refresh_gaming_stability(is_demo=self._is_demo))

        self.hw_cert_btn = QPushButton()
        self.hw_cert_btn.setIconSize(QSize(13, 13))
        self.hw_cert_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.hw_cert_menu = QMenu(self)
        self.hw_cert_png_act = QAction(self)
        self.hw_cert_png_act.triggered.connect(lambda: self.export_cert_requested.emit("png"))
        self.hw_cert_pdf_act = QAction(self)
        self.hw_cert_pdf_act.triggered.connect(lambda: self.export_cert_requested.emit("pdf"))
        self.hw_cert_menu.addAction(self.hw_cert_png_act)
        self.hw_cert_menu.addAction(self.hw_cert_pdf_act)
        self.hw_cert_btn.setMenu(self.hw_cert_menu)

        hdr.addWidget(self.stutter_icon_lbl)
        hdr.addWidget(self.stutter_title_lbl)
        hdr.addWidget(self.stutter_refresh_btn)
        hdr.addWidget(self.hw_cert_btn)
        lay.addLayout(hdr)

        self.stutter_sub_lbl = QLabel()
        self.stutter_sub_lbl.setObjectName("mutedLabel")
        self.stutter_sub_lbl.setWordWrap(True)
        self.stutter_sub_lbl.setStyleSheet("font-size: 11px;")
        lay.addWidget(self.stutter_sub_lbl)

        # Live PDH Stutter Readout Pills
        live_row = FlowLayout(margin=0, h_spacing=6, v_spacing=5)
        self.st_pill_dpc = QLabel()
        self.st_pill_irq = QLabel()
        self.st_pill_faults = QLabel()
        self.st_pill_timer = QLabel()
        self.st_pill_top_proc = QLabel()
        for pl in (
            self.st_pill_dpc,
            self.st_pill_irq,
            self.st_pill_faults,
            self.st_pill_timer,
            self.st_pill_top_proc,
        ):
            pl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            live_row.addWidget(pl)
        lay.addLayout(live_row)

        # Gaming Stability Pitfalls Pills
        stab_row = FlowLayout(margin=0, h_spacing=6, v_spacing=5)
        self.gs_pill_ram = QLabel()
        self.gs_pill_mpo = QLabel()
        self.gs_pill_tdr = QLabel()
        self.gs_pill_rebar = QLabel()
        self.gs_pill_throttle = QLabel()
        for pl in (
            self.gs_pill_ram,
            self.gs_pill_mpo,
            self.gs_pill_tdr,
            self.gs_pill_rebar,
            self.gs_pill_throttle,
        ):
            pl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            stab_row.addWidget(pl)
        lay.addLayout(stab_row)

        # Black Box 60s Ring Buffer Strip
        self.blackbox_bar = QFrame()
        self.blackbox_bar.setObjectName("diskDetailBar")
        bb_lay = FlowLayout(self.blackbox_bar, margin=10, h_spacing=8, v_spacing=6)
        self.bb_title_lbl = QLabel()
        self.bb_title_lbl.setFont(self._bold_font)
        self.bb_status_lbl = QLabel("—")
        self.bb_status_lbl.setStyleSheet("font-size: 11px;")
        self.bb_freeze_btn = QPushButton()
        self.bb_freeze_btn.setProperty("variant", "primary")
        self.bb_freeze_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.bb_freeze_btn.clicked.connect(self._on_freeze_black_box)
        self.bb_view_btn = QPushButton()
        self.bb_view_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.bb_view_btn.clicked.connect(self._on_view_black_box_snapshots)
        bb_lay.addWidget(self.bb_title_lbl)
        bb_lay.addWidget(self.bb_status_lbl)
        bb_lay.addWidget(self.bb_freeze_btn)
        bb_lay.addWidget(self.bb_view_btn)
        lay.addWidget(self.blackbox_bar)
        return card

    def _build_startup_card(self) -> QFrame:
        card = QFrame()
        card.setProperty("card", True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 12, 16, 14)
        lay.setSpacing(8)

        hdr = FlowLayout(margin=0, h_spacing=7, v_spacing=5)
        self.startup_icon_lbl = QLabel()
        self.startup_icon_lbl.setFixedSize(16, 16)
        self.startup_title_lbl = QLabel()
        self.startup_title_lbl.setObjectName("sectionTitle")
        self.startup_badge_lbl = QLabel()
        self.startup_refresh_btn = QPushButton()
        self.startup_refresh_btn.setIconSize(QSize(13, 13))
        self.startup_refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.startup_refresh_btn.clicked.connect(self.refresh_startup_scan)
        hdr.addWidget(self.startup_icon_lbl)
        hdr.addWidget(self.startup_title_lbl)
        hdr.addWidget(self.startup_badge_lbl)
        hdr.addWidget(self.startup_refresh_btn)
        lay.addLayout(hdr)

        self.conflicts_container = QWidget()
        self.conflicts_layout = QVBoxLayout(self.conflicts_container)
        self.conflicts_layout.setContentsMargins(0, 0, 0, 0)
        self.conflicts_layout.setSpacing(6)
        lay.addWidget(self.conflicts_container)

        self.startup_table = QTableWidget()
        self.startup_table.setColumnCount(5)
        self.startup_table.setAlternatingRowColors(True)
        self.startup_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.startup_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.startup_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.startup_table.verticalHeader().setVisible(False)
        self.startup_table.verticalHeader().setDefaultSectionSize(28)
        self.startup_table.setShowGrid(False)
        self.startup_table.setMinimumHeight(130)
        self.startup_table.setMaximumHeight(240)
        lay.addWidget(self.startup_table)

        return card

    def _make_action_row(self, act: RepairAction) -> QFrame:
        row = QFrame()
        row.setMinimumWidth(0)
        rl = QHBoxLayout(row)
        rl.setContentsMargins(10, 7, 10, 7)
        rl.setSpacing(10)

        col = QVBoxLayout()
        col.setSpacing(3)
        title_lbl = QLabel()
        title_lbl.setWordWrap(True)
        title_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        title_lbl.setStyleSheet("font-size: 12px; font-weight: 700;")

        badges = FlowLayout(margin=0, h_spacing=6, v_spacing=3)
        safety_badge = QLabel()
        admin_badge = QLabel()
        admin_badge.setVisible(act.requires_admin)
        badges.addWidget(safety_badge)
        badges.addWidget(admin_badge)

        desc_lbl = QLabel()
        desc_lbl.setWordWrap(True)
        desc_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        desc_lbl.setStyleSheet("font-size: 11px;")
        cmd_lbl = QLabel(act.command_display)
        cmd_lbl.setWordWrap(True)
        cmd_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        cmd_lbl.setFont(self._mono_font)
        cmd_lbl.setStyleSheet("font-size: 10px;")

        col.addWidget(title_lbl)
        col.addLayout(badges)
        col.addWidget(desc_lbl)
        col.addWidget(cmd_lbl)
        rl.addLayout(col, 1)

        run_btn = QPushButton()
        run_btn.setProperty("variant", "primary" if act.safety == "readonly" else "")
        run_btn.setIconSize(QSize(13, 13))
        run_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        run_btn.setMinimumWidth(78)
        run_btn.clicked.connect(lambda _=False, aid=act.action_id: self._on_run_clicked(aid))
        rl.addWidget(run_btn, 0, Qt.AlignmentFlag.AlignVCenter)

        self._action_widgets[act.action_id] = {
            "row": row,
            "title": title_lbl,
            "desc": desc_lbl,
            "cmd": cmd_lbl,
            "safety": safety_badge,
            "admin": admin_badge,
            "btn": run_btn,
            "action": act,
        }
        return row

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802
        super().showEvent(event)
        if not self._telemetry_timer.isActive():
            self._tick_telemetry()
            self._telemetry_timer.start()
        if self._net_power_needs_scan and not self._is_demo:
            self._net_power_needs_scan = False
            self.refresh_network_power(is_demo=False)
        if self._gaming_needs_scan and not self._is_demo:
            self._gaming_needs_scan = False
            self.refresh_gaming_stability(is_demo=False)

    def hideEvent(self, event: QHideEvent) -> None:  # noqa: N802
        self._telemetry_timer.stop()
        self._stop_dual_ping()
        super().hideEvent(event)

    def _tick_telemetry(self) -> None:
        sample = self._telemetry_reader.demo_sample() if self._is_demo else self._telemetry_reader.sample()
        self._last_sample = sample
        self.cpu_spark.push_value(sample.cpu_pct)
        self.ram_spark.push_value(sample.ram_pct)
        if sample.gpu_util_pct is not None:
            self.gpu_spark.push_value(float(sample.gpu_util_pct))
        elif sample.gpu_temp_c is not None:
            self.gpu_spark.push_value(float(sample.gpu_temp_c))
        self._render_live_sample(sample)

        # Piggyback stutter/DPC live sample on the same 2s timer
        if self._is_demo:
            st = generate_demo_stutter_sample(self._stutter_demo_tick)
            self._stutter_demo_tick += 1
        else:
            try:
                st = self._stutter_reader.sample(include_top_process=True)
            except Exception:
                st = StutterSample()
        self._last_stutter_sample = st
        self._render_stutter_sample(st)

        # Feed Black Box 60s ring buffer
        ping = self._last_ping_sample
        self._black_box.record(
            BlackBoxSample(
                timestamp=st.timestamp or sample.timestamp,
                cpu_pct=sample.cpu_pct,
                ram_pct=sample.ram_pct,
                dpc_pct=st.dpc_pct,
                interrupt_pct=st.interrupt_pct,
                hard_page_faults_per_sec=st.hard_page_faults_per_sec,
                timer_current_ms=st.timer_current_ms,
                gateway_rtt_ms=ping.gateway_rtt_ms if ping else None,
                internet_rtt_ms=ping.internet_rtt_ms if ping else None,
                top_process=st.top_process,
                top_process_cpu_pct=st.top_process_cpu_pct,
            )
        )
        self._render_black_box_status()

    def _render_live_sample(self, sample: LiveTelemetrySample | None) -> None:
        p = get_palette(self._theme)
        if sample is None:
            self.live_cpu_v.setText("—")
            self.live_ram_v.setText("—")
            self.live_ram_sub.setText("—")
            self.live_gpu_v.setText("N/A")
            self.live_gpu_sub.setText(self._tx("hw.live_gpu_na", "N/A (No NVIDIA NVML)"))
            return

        self.live_cpu_v.setText(f"{sample.cpu_pct:.1f}%")
        self.live_cpu_v.setStyleSheet(
            f"font-size: 16px; background: transparent; border: none; color: {p['critical'] if sample.cpu_pct >= 90 else (p['warning'] if sample.cpu_pct >= 75 else p['accent'])};"
        )
        if sample.cpu_temp_c is not None:
            self.live_cpu_sub.setText(f"{self._tx('hw.live_temp', 'Temp')}: {sample.cpu_temp_c} °C")
        else:
            self.live_cpu_sub.setText(self._tx("hw.live_cpu_temp_na", "Temp: N/A (driverless)"))

        self.live_ram_v.setText(f"{sample.ram_pct:.1f}%")
        self.live_ram_v.setStyleSheet(
            f"font-size: 16px; background: transparent; border: none; color: {p['critical'] if sample.ram_pct >= 90 else (p['warning'] if sample.ram_pct >= 80 else p['primary'])};"
        )
        if sample.ram_total_bytes > 0:
            self.live_ram_sub.setText(
                f"{format_bytes(sample.ram_used_bytes)} / {format_bytes(sample.ram_total_bytes)}"
            )
        else:
            self.live_ram_sub.setText("—")

        has_gpu = bool(
            sample.gpu_name
            or sample.gpu_temp_c is not None
            or sample.gpu_util_pct is not None
            or sample.gpu_vram_total_mb is not None
        )
        if has_gpu:
            parts_top: list[str] = []
            if sample.gpu_temp_c is not None:
                parts_top.append(f"{sample.gpu_temp_c} °C")
            if sample.gpu_util_pct is not None:
                parts_top.append(f"{sample.gpu_util_pct}%")
            self.live_gpu_v.setText(" · ".join(parts_top) if parts_top else "—")
            gpu_color = p["healthy"]
            if sample.gpu_temp_c is not None and sample.gpu_temp_c >= 83:
                gpu_color = p["critical"]
            elif sample.gpu_temp_c is not None and sample.gpu_temp_c >= 75:
                gpu_color = p["warning"]
            self.live_gpu_v.setStyleSheet(f"font-size: 16px; background: transparent; border: none; color: {gpu_color};")

            sub_parts: list[str] = []
            if sample.gpu_name:
                sub_parts.append(sample.gpu_name)
            if sample.gpu_source == "PDH" and sample.gpu_temp_c is None:
                sub_parts.append(self._tx("hw.gpu_pdh_temp_na", "Temp: N/A (Windows PDH)"))
            if sample.gpu_vram_used_mb is not None and sample.gpu_vram_total_mb:
                sub_parts.append(
                    f"{self._tx('hw.live_vram', 'VRAM')}: {sample.gpu_vram_used_mb}/{sample.gpu_vram_total_mb} MB"
                )
            elif sample.gpu_vram_used_mb is not None:
                sub_parts.append(f"{self._tx('hw.live_vram', 'VRAM')}: {sample.gpu_vram_used_mb} MB")
            self.live_gpu_sub.setText(" · ".join(sub_parts) if sub_parts else "—")
        else:
            self.live_gpu_v.setText("N/A")
            self.live_gpu_v.setStyleSheet(f"font-size: 16px; background: transparent; border: none; color: {p['text_muted']};")
            self.live_gpu_sub.setText(self._tx("hw.live_gpu_na", "N/A (No NVIDIA NVML)"))

    def set_data(self, hw: HardwareScanResult | None, is_demo: bool = False) -> None:
        if is_demo != self._is_demo:
            self.cpu_spark.clear()
            self.ram_spark.clear()
            self.gpu_spark.clear()
            self.ping_spark.clear()
            self._stop_dual_ping()
        self._hw = hw
        self._is_demo = is_demo
        self.tools_demo_lbl.setVisible(is_demo)
        self._render_hardware()
        self.refresh_startup_scan()
        self.refresh_boot_battery(is_demo=is_demo)
        if is_demo or self.isVisible():
            self._net_power_needs_scan = False
            self._gaming_needs_scan = False
            self.refresh_network_power(is_demo=is_demo)
            self.refresh_gaming_stability(is_demo=is_demo)
        else:
            self._net_power_needs_scan = True
            self._gaming_needs_scan = True
        if is_demo and not self._black_box.get_snapshots():
            demo_snap = generate_demo_black_box()
            for bbs in demo_snap.samples:
                self._black_box.record(bbs)
            self._black_box.freeze_snapshot(
                trigger_title=demo_snap.trigger_title,
                trigger_module=demo_snap.trigger_module,
                detail=demo_snap.detail,
            )
        self._render_black_box_status()
        if self.isVisible():
            self._tick_telemetry()

    # ------------------------------------------------------------------
    # Network / Lag Culprit Radar & Power Management (v2.0)
    # ------------------------------------------------------------------
    def refresh_network_power(self, is_demo: bool = False) -> None:
        if is_demo:
            self._set_net_power_report(generate_demo_network_power())
            return
        if self._net_power_worker is not None and self._net_power_worker.isRunning():
            return
        self.net_refresh_btn.setEnabled(False)
        self.net_refresh_btn.setText(self._tx("net.scanning", "Scanning..."))
        self._net_power_worker = _NetPowerScanWorker(days=30, parent=self)
        self._net_power_worker.finished_report.connect(self._on_net_power_finished)
        self._net_power_worker.start()

    def _on_net_power_finished(self, rep: object) -> None:
        self._net_power_worker = None
        self.net_refresh_btn.setEnabled(True)
        self.net_refresh_btn.setText(self._tx("net.refresh", "Refresh"))
        if isinstance(rep, NetworkPowerReport):
            self._set_net_power_report(rep)

    def _set_net_power_report(self, rep: NetworkPowerReport) -> None:
        self._net_power = rep
        self._render_net_power()
        self.network_report_updated.emit(rep)

    def _on_toggle_dual_ping(self, checked: bool) -> None:
        if checked:
            self._start_dual_ping()
        else:
            self._stop_dual_ping()

    def _start_dual_ping(self) -> None:
        if self._dual_ping_worker is not None and self._dual_ping_worker.isRunning():
            return
        self.ping_spark.clear()
        gw = ""
        if self._net_power and self._net_power.primary_adapter:
            gw = self._net_power.primary_adapter.default_gateway
        self._dual_ping_worker = DualPingWorker(
            gateway_ip=gw,
            interval_sec=2.0,
            demo_mode=self._is_demo,
            parent=self,
        )
        self._dual_ping_worker.sample_ready.connect(self._on_ping_sample)
        self._dual_ping_worker.start()
        self.net_ping_btn.setText(self._tx("net.ping_stop", "Stop Dual-Ping"))

    def _stop_dual_ping(self) -> None:
        if self._dual_ping_worker is not None:
            self._dual_ping_worker.stop()
            self._dual_ping_worker.wait(1500)
            self._dual_ping_worker = None
        if self.net_ping_btn.isChecked():
            self.net_ping_btn.blockSignals(True)
            self.net_ping_btn.setChecked(False)
            self.net_ping_btn.blockSignals(False)
        self.net_ping_btn.setText(self._tx("net.ping_start", "Start Dual-Ping"))

    def _on_ping_sample(self, sample: object) -> None:
        if not isinstance(sample, PingSample):
            return
        self._last_ping_sample = sample
        self.ping_spark.push_sample(sample.gateway_rtt_ms, sample.internet_rtt_ms)
        self._render_ping_sample(sample)

    def _render_ping_sample(self, sample: PingSample | None) -> None:
        p = get_palette(self._theme)
        if sample is None:
            self.net_diag_badge.setText(self._tx("net.diag_idle", "Dual-Ping Idle"))
            self._style_pill(self.net_diag_badge, "muted")
            gw_ip = (
                self._net_power.primary_adapter.default_gateway
                if (self._net_power and self._net_power.primary_adapter and self._net_power.primary_adapter.default_gateway)
                else "—"
            )
            self.ping_gw_lbl.setText(f"{self._tx('net.ping_gw_lbl', 'Gateway ({ip})', ip=gw_ip)}: —")
            self.ping_isp_lbl.setText(f"{self._tx('net.ping_isp_lbl', 'Internet ({ip})', ip='1.1.1.1')}: —")
            self.ping_jl_lbl.setText("")
            return

        diag_key = f"net.diag_{sample.diagnosis}"
        self.net_diag_badge.setText(self._tx(diag_key, sample.diagnosis))
        lvl_map = {
            "stable": "good",
            "local_network_issue": "warn",
            "isp_issue": "warn",
            "offline": "crit",
        }
        self._style_pill(self.net_diag_badge, lvl_map.get(sample.diagnosis, "muted"))

        gw_txt = f"{sample.gateway_rtt_ms:.1f} ms" if sample.gateway_rtt_ms is not None else "Timeout"
        isp_txt = f"{sample.internet_rtt_ms:.1f} ms" if sample.internet_rtt_ms is not None else "Timeout"
        self.ping_gw_lbl.setText(
            f"{self._tx('net.ping_gw_lbl', 'Gateway ({ip})', ip=sample.gateway_ip or '—')}: {gw_txt}"
        )
        self.ping_gw_lbl.setStyleSheet(f"color: {p['accent']}; font-size: 11px; font-weight: 700;")
        self.ping_isp_lbl.setText(
            f"{self._tx('net.ping_isp_lbl', 'Internet ({ip})', ip=sample.internet_ip or '1.1.1.1')}: {isp_txt}"
        )
        self.ping_isp_lbl.setStyleSheet(f"color: {p['warning']}; font-size: 11px; font-weight: 700;")
        j_txt = f"{sample.internet_jitter_ms:.1f} ms" if sample.internet_jitter_ms is not None else "—"
        self.ping_jl_lbl.setText(
            self._tx(
                "net.ping_jitter_loss",
                "Jitter: {jitter} · Loss: {loss:.0f}%",
                jitter=j_txt,
                loss=sample.internet_loss_pct,
            )
        )
        self.ping_jl_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 10px;")

    def _render_net_power(self) -> None:
        rep = self._net_power
        if rep is None:
            self.net_adapter_lbl.setText(f"{self._tx('net.adapter', 'Active Adapter')}: —")
            for pl in (
                self.net_pill_speed,
                self.net_pill_gw,
                self.net_pill_eee,
                self.net_pill_psave,
                self.net_pill_resets,
                self.net_pill_plan,
                self.net_pill_standby,
                self.net_pill_aspm,
                self.net_pill_usb,
            ):
                pl.setVisible(False)
            self._render_ping_sample(self._last_ping_sample)
            return

        ad = rep.primary_adapter
        if ad is not None:
            media_tag = ad.media_type.upper() if ad.media_type else "NIC"
            desc = f"{ad.name} — {ad.description}".strip(" —")
            self.net_adapter_lbl.setText(f"{self._tx('net.adapter', 'Active Adapter')}: {desc} [{media_tag}]")

            if ad.link_speed_mbps is not None:
                spd_txt = (
                    f"{ad.link_speed_mbps / 1000.0:.1f} Gbps"
                    if ad.link_speed_mbps >= 1000.0
                    else f"{int(round(ad.link_speed_mbps))} Mbps"
                )
            else:
                spd_txt = "—"
            self.net_pill_speed.setText(f"{self._tx('net.speed', 'Link Speed')}: {spd_txt}")
            self._style_pill(self.net_pill_speed, "info")
            self.net_pill_speed.setVisible(True)

            self.net_pill_gw.setText(f"{self._tx('net.gateway', 'Gateway')}: {ad.default_gateway or '—'}")
            self._style_pill(self.net_pill_gw, "muted")
            self.net_pill_gw.setVisible(True)

            eee_val = self._tx(f"net.state_{ad.eee_status}", ad.eee_status)
            eee_lvl = "warn" if ad.eee_status == "enabled" else ("good" if ad.eee_status == "disabled" else "muted")
            self.net_pill_eee.setText(f"{self._tx('net.eee', 'EEE')}: {eee_val}")
            self._style_pill(self.net_pill_eee, eee_lvl)
            self.net_pill_eee.setVisible(True)

            ps_val = self._tx(f"net.state_{ad.power_saving_status}", ad.power_saving_status)
            ps_lvl = "warn" if ad.power_saving_status == "enabled" else ("good" if ad.power_saving_status == "disabled" else "muted")
            self.net_pill_psave.setText(f"{self._tx('net.power_save', 'NIC Power Save')}: {ps_val}")
            self._style_pill(self.net_pill_psave, ps_lvl)
            self.net_pill_psave.setVisible(True)
        else:
            self.net_adapter_lbl.setText(self._tx("net.no_adapter", "No active network adapter detected"))
            for pl in (self.net_pill_speed, self.net_pill_gw, self.net_pill_eee, self.net_pill_psave):
                pl.setVisible(False)

        rst_txt = self._tx("net.resets_val", "{d7} (7d) / {d30} (30d)", d7=rep.reset_count_7d, d30=rep.reset_count_30d)
        rst_lvl = "crit" if rep.reset_count_7d >= 3 else ("warn" if rep.reset_count_30d > 0 else "good")
        self.net_pill_resets.setText(f"{self._tx('net.resets', 'Link Resets')}: {rst_txt}")
        self._style_pill(self.net_pill_resets, rst_lvl)
        self.net_pill_resets.setVisible(True)

        pw = rep.power
        self.net_pill_plan.setText(f"{self._tx('net.power_plan', 'Power Plan')}: {pw.active_plan_name or '—'}")
        self._style_pill(self.net_pill_plan, "info")
        self.net_pill_plan.setVisible(True)

        st_map = {
            "s0_modern_standby": ("net.standby_s0", "warn"),
            "s3_classic": ("net.standby_s3", "good"),
            "hybrid": ("net.standby_hybrid", "info"),
            "unknown": ("net.standby_unknown", "muted"),
        }
        st_k, st_lvl = st_map.get(pw.standby_mode, ("net.standby_unknown", "muted"))
        self.net_pill_standby.setText(f"{self._tx('net.standby', 'Standby')}: {self._tx(st_k, pw.standby_mode)}")
        self._style_pill(self.net_pill_standby, st_lvl)
        self.net_pill_standby.setVisible(True)

        aspm_val = self._tx(f"net.aspm_{pw.pcie_aspm_ac}", pw.pcie_aspm_ac)
        aspm_lvl = "good" if pw.pcie_aspm_ac == "off" else ("warn" if pw.pcie_aspm_ac in ("moderate", "max") else "muted")
        self.net_pill_aspm.setText(f"{self._tx('net.pcie_aspm', 'PCIe ASPM')}: {aspm_val}")
        self._style_pill(self.net_pill_aspm, aspm_lvl)
        self.net_pill_aspm.setVisible(True)

        usb_val = self._tx(f"net.state_{pw.usb_selective_suspend_ac}", pw.usb_selective_suspend_ac)
        usb_lvl = "good" if pw.usb_selective_suspend_ac == "disabled" else ("warn" if pw.usb_selective_suspend_ac == "enabled" else "muted")
        self.net_pill_usb.setText(f"{self._tx('net.usb_suspend', 'USB Suspend')}: {usb_val}")
        self._style_pill(self.net_pill_usb, usb_lvl)
        self.net_pill_usb.setVisible(True)

        self._render_ping_sample(self._last_ping_sample)

    # ------------------------------------------------------------------
    # Stutter / DPC Latency, Gaming Stability & Black Box (v2.0)
    # ------------------------------------------------------------------
    def refresh_gaming_stability(self, is_demo: bool = False) -> None:
        if is_demo:
            self._gaming_stab = generate_demo_gaming_stability()
            self._render_gaming_stability()
            return
        if self._gaming_worker is not None and self._gaming_worker.isRunning():
            return
        self.stutter_refresh_btn.setEnabled(False)
        self._gaming_worker = _GamingStabilityScanWorker(days=30, parent=self)
        self._gaming_worker.finished_info.connect(self._on_gaming_stability_finished)
        self._gaming_worker.start()

    def _on_gaming_stability_finished(self, info: object) -> None:
        self._gaming_worker = None
        self.stutter_refresh_btn.setEnabled(True)
        if isinstance(info, GamingStabilityInfo):
            self._gaming_stab = info
            self._render_gaming_stability()

    def _render_stutter_sample(self, st: StutterSample | None) -> None:
        if st is None:
            for pl, k in (
                (self.st_pill_dpc, "stutter.dpc"),
                (self.st_pill_irq, "stutter.interrupt"),
                (self.st_pill_faults, "stutter.hard_faults"),
                (self.st_pill_timer, "stutter.timer_res"),
                (self.st_pill_top_proc, "stutter.top_proc"),
            ):
                pl.setText(f"{self._tx(k, k)}: —")
                self._style_pill(pl, "muted")
            return

        dpc_v = f"{st.dpc_pct:.2f}%" if st.dpc_pct is not None else "—"
        dpc_lvl = "crit" if (st.dpc_pct or 0) >= 5.0 else ("warn" if (st.dpc_pct or 0) >= 2.0 else "good")
        self.st_pill_dpc.setText(f"{self._tx('stutter.dpc', 'DPC Time')}: {dpc_v}")
        self._style_pill(self.st_pill_dpc, dpc_lvl if st.dpc_pct is not None else "muted")

        irq_v = f"{st.interrupt_pct:.2f}%" if st.interrupt_pct is not None else "—"
        irq_lvl = "crit" if (st.interrupt_pct or 0) >= 4.0 else ("warn" if (st.interrupt_pct or 0) >= 1.5 else "good")
        self.st_pill_irq.setText(f"{self._tx('stutter.interrupt', 'Interrupt')}: {irq_v}")
        self._style_pill(self.st_pill_irq, irq_lvl if st.interrupt_pct is not None else "muted")

        hf_v = f"{st.hard_page_faults_per_sec:.1f}/s" if st.hard_page_faults_per_sec is not None else "—"
        hf_lvl = "crit" if (st.hard_page_faults_per_sec or 0) >= 300 else ("warn" if (st.hard_page_faults_per_sec or 0) >= 80 else "good")
        self.st_pill_faults.setText(f"{self._tx('stutter.hard_faults', 'Hard Faults/s')}: {hf_v}")
        self._style_pill(self.st_pill_faults, hf_lvl if st.hard_page_faults_per_sec is not None else "muted")

        tm_v = f"{st.timer_current_ms:.2f} ms" if st.timer_current_ms is not None else "—"
        self.st_pill_timer.setText(f"{self._tx('stutter.timer_res', 'Timer Res')}: {tm_v}")
        self._style_pill(self.st_pill_timer, "info" if st.timer_current_ms is not None else "muted")

        if st.top_process:
            tp_v = f"{st.top_process} ({st.top_process_cpu_pct:.1f}%)" if st.top_process_cpu_pct is not None else st.top_process
            tp_lvl = "warn" if (st.top_process_cpu_pct or 0) >= 20.0 else "muted"
        else:
            tp_v, tp_lvl = "—", "muted"
        self.st_pill_top_proc.setText(f"{self._tx('stutter.top_proc', 'Top Spike')}: {tp_v}")
        self._style_pill(self.st_pill_top_proc, tp_lvl)

    def _render_gaming_stability(self) -> None:
        gs = self._gaming_stab
        if gs is None:
            for pl in (self.gs_pill_ram, self.gs_pill_mpo, self.gs_pill_tdr, self.gs_pill_rebar, self.gs_pill_throttle):
                pl.setText("—")
                self._style_pill(pl, "muted")
            return

        ram_map = {
            "single": ("stutter.ram_single", "warn"),
            "dual": ("stutter.ram_dual", "good"),
            "quad": ("stutter.ram_quad", "good"),
            "unknown": ("stutter.ram_unknown", "muted"),
        }
        rk, rlvl = ram_map.get(gs.ram_channel_mode, ("stutter.ram_unknown", "muted"))
        if gs.ram_channel_warning:
            rlvl = "crit"
        self.gs_pill_ram.setText(f"{self._tx('stutter.ram_ch', 'RAM Channel')}: {self._tx(rk, gs.ram_channel_mode)}")
        self._style_pill(self.gs_pill_ram, rlvl)

        mpo_val = self._tx(f"net.state_{gs.mpo_status}", gs.mpo_status)
        mpo_lvl = "info" if gs.mpo_status == "enabled" else ("good" if gs.mpo_status == "disabled" else "muted")
        self.gs_pill_mpo.setText(f"{self._tx('stutter.mpo', 'MPO')}: {mpo_val}")
        self._style_pill(self.gs_pill_mpo, mpo_lvl)

        if gs.tdr_customized and gs.tdr_delay is not None:
            tdr_val = self._tx("stutter.tdr_custom", "Custom ({sec}s)", sec=gs.tdr_delay)
            tdr_lvl = "info"
        else:
            tdr_val = self._tx("stutter.tdr_default", "Default (2s)")
            tdr_lvl = "good"
        self.gs_pill_tdr.setText(f"{self._tx('stutter.tdr', 'GPU TDR')}: {tdr_val}")
        self._style_pill(self.gs_pill_tdr, tdr_lvl)

        rb_val = self._tx(f"net.state_{gs.rebar_status}", gs.rebar_status)
        rb_lvl = "good" if gs.rebar_status == "enabled" else ("warn" if gs.rebar_status == "disabled" else "muted")
        self.gs_pill_rebar.setText(f"{self._tx('stutter.rebar', 'ReBAR')}: {rb_val}")
        self._style_pill(self.gs_pill_rebar, rb_lvl)

        th_val = self._tx(
            "stutter.throttle_val",
            "{d7} (7d) / {d30} (30d)",
            d7=gs.thermal_throttle_count_7d,
            d30=gs.thermal_throttle_count_30d,
        )
        th_lvl = "crit" if gs.thermal_throttle_count_7d >= 3 else ("warn" if gs.thermal_throttle_count_30d > 0 else "good")
        self.gs_pill_throttle.setText(f"{self._tx('stutter.throttle', 'Thermal Throttle (Ev 37)')}: {th_val}")
        self._style_pill(self.gs_pill_throttle, th_lvl)

    def _render_black_box_status(self) -> None:
        buf_cnt = len(self._black_box.get_buffer())
        snaps = self._black_box.get_snapshots()
        self.bb_status_lbl.setText(
            self._tx(
                "blackbox.status",
                "Buffer: {count}/30 samples · Snapshots: {snaps}",
                count=buf_cnt,
                snaps=len(snaps),
            )
        )
        self.bb_view_btn.setText(self._tx("blackbox.view_btn", "View Snapshots ({n})", n=len(snaps)))
        self.bb_view_btn.setEnabled(len(snaps) > 0)

    def _on_freeze_black_box(self) -> None:
        if not self._black_box.get_buffer():
            self._tick_telemetry()
        snap = self._black_box.freeze_snapshot(
            trigger_title=self._tx("blackbox.manual_trigger", "Manual Snapshot"),
            detail="Captured by user from Hardware & Tools tab.",
        )
        self._render_black_box_status()
        self.bb_status_lbl.setText(
            self._tx("blackbox.frozen_status", "Black Box snapshot captured ({n} samples).", n=len(snap.samples))
        )

    def _on_view_black_box_snapshots(self) -> None:
        snaps = self._black_box.get_snapshots()
        if not snaps:
            QMessageBox.information(
                self,
                self._tx("blackbox.dlg_title", "Black Box Snapshots"),
                self._tx("blackbox.empty", "No Black Box snapshots captured yet."),
            )
            return
        dlg = _BlackBoxSnapshotsDialog(snaps, self._tr, self._theme, self)
        dlg.exec()

    def set_boot_battery_data(self, extras: SystemDiagnosticsExtras | None) -> None:
        self._extras = extras
        self._render_boot_battery()

    def refresh_boot_battery(self, is_demo: bool = False) -> None:
        if is_demo:
            self.set_boot_battery_data(generate_demo_boot_and_battery())
            return
        if self._extras_worker is not None and self._extras_worker.isRunning():
            return
        self._extras_worker = BootBatteryScanWorker(demo_mode=False, parent=self)
        self._extras_worker.finished_ok.connect(self._on_extras_finished)
        self._extras_worker.start()

    def _on_extras_finished(self, extras: object) -> None:
        self._extras_worker = None
        if isinstance(extras, SystemDiagnosticsExtras):
            self.set_boot_battery_data(extras)

    def _render_boot_battery(self) -> None:
        p = get_palette(self._theme)
        tr = self._tr
        ex = self._extras
        if ex is None:
            self.boot_val_lbl.setText(f"{self._tx('hw.boot_label', 'Last Boot Time')}: —")
            self.boot_val_lbl.setToolTip("")
            for pl in (self.boot_pill_bios, self.boot_pill_main, self.boot_pill_post):
                pl.setVisible(False)
            self.boot_culprits_lbl.setText("")
            self.boot_culprits_lbl.setVisible(False)
            self.boot_explain_lbl.setVisible(False)
            self.bat_val_lbl.setText(f"{self._tx('hw.bat_title', 'Battery Health')}: —")
            self.wake_val_lbl.setText("")
            return

        # Boot performance
        boot = ex.boot
        sec = self._tx("hw.sec_short", "s")
        self.boot_val_lbl.setToolTip("")

        if boot.bios_post_ms is not None and boot.bios_post_ms > 0:
            self.boot_pill_bios.setText(tr.t("hw.boot_bios_post", bios=f"{boot.bios_post_ms / 1000.0:.1f}"))
            self._style_pill(self.boot_pill_bios, "info")
            self.boot_pill_bios.setVisible(True)
        else:
            self.boot_pill_bios.setVisible(False)

        if boot.available and boot.boot_time_ms > 0:
            tot_s = boot.boot_time_ms / 1000.0
            main_s = boot.main_path_ms / 1000.0
            post_s = boot.post_boot_ms / 1000.0
            deg_tag = f" ({self._tx('hw.boot_degraded', 'Slower than usual')})" if boot.is_degraded else ""
            if tot_s >= 90.0:
                b_col = p["critical"]
            elif tot_s >= 45.0 or boot.is_degraded:
                b_col = p["warning"]
            else:
                b_col = p["healthy"]
            self.boot_val_lbl.setText(f"{self._tx('hw.boot_label', 'Last Boot Time')}: {tot_s:.1f} {sec}{deg_tag}")
            self.boot_val_lbl.setStyleSheet(f"QLabel {{ font-size: 13px; font-weight: 700; color: {b_col}; }}")

            main_lvl = "warn" if main_s >= 45.0 else ("good" if main_s < 20.0 else "muted")
            self.boot_pill_main.setText(tr.t("hw.boot_pill_main", main=f"{main_s:.1f}"))
            self._style_pill(self.boot_pill_main, main_lvl)
            self.boot_pill_main.setVisible(True)

            post_lvl = "crit" if post_s >= 60.0 else ("warn" if post_s >= 30.0 else ("good" if post_s < 15.0 else "muted"))
            self.boot_pill_post.setText(tr.t("hw.boot_pill_post", post=f"{post_s:.1f}"))
            self._style_pill(self.boot_pill_post, post_lvl)
            self.boot_pill_post.setVisible(True)

            if boot.culprits:
                top_c = ", ".join(
                    f"{c.friendly_name} (+{c.degradation_ms / 1000.0:.1f} {sec})"
                    if c.degradation_ms > 0
                    else f"{c.friendly_name} ({c.total_ms / 1000.0:.1f} {sec})"
                    for c in boot.culprits[:5]
                )
                self.boot_culprits_lbl.setText(f"{self._tx('hw.boot_culprits', 'Top Startup Slowdowns')}: {top_c}")
                self.boot_culprits_lbl.setToolTip(
                    self._tx(
                        "hw.boot_culprits_tip",
                        "Windows Event 101 logs only apps/services that measurably slowed down boot over the last 30 days (top 5 shown).",
                    )
                )
                self.boot_culprits_lbl.setStyleSheet(f"font-size: 11px; color: {p['text_muted']};")
                self.boot_culprits_lbl.setVisible(True)
            else:
                self.boot_culprits_lbl.setText("")
                self.boot_culprits_lbl.setToolTip("")
                self.boot_culprits_lbl.setVisible(False)

            bios_s = (boot.bios_post_ms / 1000.0) if (boot.bios_post_ms is not None and boot.bios_post_ms > 0) else None
            fmt_kwargs: dict[str, str] = {
                "total": f"{tot_s:.1f}",
                "main": f"{main_s:.1f}",
                "post": f"{post_s:.1f}",
            }
            if bios_s is not None:
                fmt_kwargs["bios"] = f"{bios_s:.1f}"
            suffix = "" if bios_s is not None else "_nobios"
            if tot_s < 45.0 and post_s < 30.0:
                note_key = f"hw.boot_note_fast{suffix}"
                note_accent = p["healthy"]
                note_bg = p.get("healthy_soft", p["accent_soft"])
            elif post_s >= 30.0 and post_s >= main_s:
                note_key = f"hw.boot_note_post_heavy{suffix}"
                note_accent = p["warning"] if tot_s >= 60.0 else p["accent"]
                note_bg = p.get("medium_soft", p["accent_soft"]) if tot_s >= 60.0 else p["accent_soft"]
            elif main_s >= 45.0 and main_s > post_s:
                note_key = f"hw.boot_note_core_heavy{suffix}"
                note_accent = p["warning"]
                note_bg = p.get("medium_soft", p["accent_soft"])
            else:
                note_key = f"hw.boot_note_moderate{suffix}"
                note_accent = p["accent"]
                note_bg = p["accent_soft"]
            self.boot_explain_lbl.setText(tr.t(note_key, **fmt_kwargs))
            self.boot_explain_lbl.setStyleSheet(
                f"background:{note_bg}; color:{p['text']}; "
                f"border-left:3px solid {note_accent}; border-radius:4px; padding:6px 10px; font-size:11px;"
            )
            self.boot_explain_lbl.setVisible(True)
        else:
            self.boot_val_lbl.setText(f"{self._tx('hw.boot_label', 'Last Boot Time')}: —")
            self.boot_val_lbl.setStyleSheet(f"QLabel {{ font-size: 13px; font-weight: 700; color: {p['text_muted']}; }}")
            self.boot_pill_main.setVisible(False)
            self.boot_pill_post.setVisible(False)
            self.boot_culprits_lbl.setText(self._tx("hw.boot_unavailable", "No boot record available."))
            self.boot_culprits_lbl.setToolTip("")
            self.boot_culprits_lbl.setStyleSheet(f"font-size: 11px; color: {p['text_muted']};")
            self.boot_culprits_lbl.setVisible(True)
            self.boot_explain_lbl.setVisible(False)

        # Battery & Wake Sources
        bat = ex.battery
        if bat.present:
            parts: list[str] = []
            if bat.health_pct is not None:
                parts.append(tr.t("hw.bat_health", pct=bat.health_pct))
                bat_col = p["healthy"] if bat.health_pct >= 80 else (p["warning"] if bat.health_pct >= 60 else p["critical"])
            else:
                bat_col = p["text"]
            if bat.full_charge_capacity_mwh and bat.design_capacity_mwh:
                parts.append(tr.t("hw.bat_caps", full=bat.full_charge_capacity_mwh, design=bat.design_capacity_mwh))
            if bat.cycle_count is not None:
                parts.append(tr.t("hw.bat_cycles", cycles=bat.cycle_count))
            if bat.charge_pct is not None:
                chg = f" ({self._tx('hw.bat_charging', 'Charging')})" if bat.is_charging else ""
                parts.append(tr.t("hw.bat_charge", pct=bat.charge_pct) + chg)
            self.bat_val_lbl.setText(" · ".join(parts) if parts else self._tx("hw.bat_title", "Battery Health"))
            self.bat_val_lbl.setStyleSheet(f"QLabel {{ font-size: 13px; font-weight: 700; color: {bat_col}; }}")
        else:
            self.bat_val_lbl.setText(self._tx("hw.bat_desktop", "Desktop PC (No battery)"))
            self.bat_val_lbl.setStyleSheet(f"QLabel {{ font-size: 13px; font-weight: 700; color: {p['text_muted']}; }}")

        wake_none = self._tx("hw.wake_none", "None recorded")
        last_w = bat.last_wake_summary or wake_none
        if bat.wake_timers:
            first_t = bat.wake_timers[0].strip()
            if len(first_t) > 85:
                first_t = first_t[:84].rstrip() + "…"
            timers_txt = f"{len(bat.wake_timers)} — {first_t}"
            self.wake_val_lbl.setToolTip("\n".join(bat.wake_timers))
        else:
            timers_txt = wake_none
            self.wake_val_lbl.setToolTip("")
        self.wake_val_lbl.setText(
            f"{self._tx('hw.wake_last', 'Last Wake')}: {last_w}\n"
            f"{self._tx('hw.wake_timers', 'Wake Timers')}: {timers_txt}"
        )
        self.wake_val_lbl.setStyleSheet(f"font-size: 11px; color: {p['text_muted']};")

    def set_startup_data(self, items: list[StartupItem], conflicts: list[ConflictFinding]) -> None:
        """Explicitly set startup entries and conflicts (used by tests or custom scans)."""
        self._startup_items = list(items)
        self._conflicts = list(conflicts)
        self._render_startup()

    def refresh_startup_scan(self) -> None:
        """Scan startup items and background conflicts without PowerShell."""
        if self._is_demo:
            items = generate_demo_startup_items()
            conflicts = generate_demo_conflicts()
        else:
            items = scan_startup_items()
            conflicts = detect_conflicts(items)
        self.set_startup_data(items, conflicts)

    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        p = get_palette(self._theme)

        self.live_icon_lbl.setPixmap(make_pixmap("live", p["accent"], 16))
        self.sys_icon_lbl.setPixmap(make_pixmap("hardware", p["primary"], 16))
        self.extras_icon_lbl.setPixmap(make_pixmap("clock", p["accent"], 16))
        self.net_icon_lbl.setPixmap(make_pixmap("globe", p["accent"], 16))
        self.net_ping_btn.setIcon(make_icon("live", "#ffffff", 13))
        self.net_refresh_btn.setIcon(make_icon("scan", p["text"], 13))
        self.ping_spark.set_colors(p["accent"], p["warning"], p["critical"], p["grid"], p["code_bg"], p["border"], p["text_muted"])
        self.stutter_icon_lbl.setPixmap(make_pixmap("cluster", p["primary"], 16))
        self.stutter_refresh_btn.setIcon(make_icon("scan", p["text"], 13))
        self.hw_cert_btn.setIcon(make_icon("export", p["accent"], 13))
        self.blackbox_bar.setStyleSheet(
            f"QFrame#diskDetailBar {{ background:{p['input_bg']}; border:1px solid {p['border']}; border-radius:8px; }}"
        )
        self.bb_title_lbl.setStyleSheet(
            f"color:{p['text']}; font-size:11px; font-weight:700; border:none; background:transparent;"
        )
        self.bb_status_lbl.setStyleSheet(
            f"color:{p['text_muted']}; font-size:11px; border:none; background:transparent;"
        )
        self.disk_icon_lbl.setPixmap(make_pixmap("disk", p["accent"], 16))
        self.disk_refresh_btn.setIcon(make_icon("scan", p["text"], 13))
        self.disk_detail_bar.setStyleSheet(
            f"QFrame#diskDetailBar {{ background:{p['input_bg']}; border:1px solid {p['border']}; border-radius:8px; }}"
        )
        self.disk_detail_name.setStyleSheet(
            f"color:{p['text']}; font-size:11px; font-weight:700; border:none; background:transparent;"
        )
        self.disk_detail_note.setStyleSheet(
            f"color:{p['text_muted']}; font-size:11px; border:none; background:transparent;"
        )
        self.startup_icon_lbl.setPixmap(make_pixmap("shield", p["warning"], 16))
        self.startup_refresh_btn.setIcon(make_icon("scan", p["text"], 13))
        self.tools_icon_lbl.setPixmap(make_pixmap("tool", p["primary"], 16))
        self.con_icon_lbl.setPixmap(make_pixmap("terminal", p["accent"], 15))
        self.stop_btn.setIcon(make_icon("x", p["critical"], 13))
        self.copy_out_btn.setIcon(make_icon("copy", p["text"], 13))

        box_css = (
            f"QFrame#liveMetricTile {{ background:{p['input_bg']}; border:1px solid {p['border']}; border-radius:8px; }}"
        )
        for box in (self.live_cpu_box, self.live_ram_box, self.live_gpu_box):
            box.setStyleSheet(box_css)
        for lbl in (self.live_cpu_sub, self.live_ram_sub, self.live_gpu_sub):
            lbl.setStyleSheet(f"color:{p['text_muted']}; font-size:10px; border:none; background:transparent;")
        for klbl in (self.live_cpu_k, self.live_ram_k, self.live_gpu_k):
            klbl.setStyleSheet(
                f"color:{p['text_muted']}; font-size:11px; font-weight:700; border:none; background:transparent;"
            )
        for vlbl in (self.live_cpu_v, self.live_ram_v, self.live_gpu_v):
            vlbl.setStyleSheet("font-size:16px; border:none; background:transparent;")
        self.live_badge_lbl.setStyleSheet(
            f"background:{p['accent_soft']}; color:{p['accent']}; border:1px solid {p['accent']}; "
            "border-radius:8px; padding:1px 8px; font-size:10px; font-weight:700;"
        )

        self.cpu_spark.set_colors(p["accent"], p["grid"], p["code_bg"], p["border"])
        self.ram_spark.set_colors(p["primary"], p["grid"], p["code_bg"], p["border"])
        self.gpu_spark.set_colors(p["healthy"], p["grid"], p["code_bg"], p["border"])

        self.tools_demo_lbl.setStyleSheet(
            f"background:{p.get('medium_soft', p['accent_soft'])}; color:{p['warning']}; "
            f"border:1px solid {p['warning']}; border-radius:8px; padding:1px 8px; font-size:10px; font-weight:700;"
        )
        self.bios_hint_lbl.setStyleSheet(
            f"background:{p.get('medium_soft', p['accent_soft'])}; color:{p['warning']}; "
            f"border-left:3px solid {p['warning']}; border-radius:4px; padding:6px 10px; font-size:11px;"
        )
        self.ac_row_title.setStyleSheet(f"color:{p['text_muted']}; font-size:11px; font-weight:700;")
        self.sec_row_title.setStyleSheet(f"color:{p['text_muted']}; font-size:11px; font-weight:700;")

        for info in self._action_widgets.values():
            act: RepairAction = info["action"]  # type: ignore[assignment]
            row: QFrame = info["row"]  # type: ignore[assignment]
            desc: QLabel = info["desc"]  # type: ignore[assignment]
            cmd: QLabel = info["cmd"]  # type: ignore[assignment]
            s_badge: QLabel = info["safety"]  # type: ignore[assignment]
            a_badge: QLabel = info["admin"]  # type: ignore[assignment]
            btn: QPushButton = info["btn"]  # type: ignore[assignment]
            row.setStyleSheet(f"background:{p['input_bg']}; border:1px solid {p['border']}; border-radius:8px;")
            desc.setStyleSheet(f"color:{p['text_muted']}; font-size:11px; border:none;")
            cmd.setStyleSheet(f"color:{p['accent']}; font-size:10px; border:none;")
            info["title"].setStyleSheet("font-size: 12px; font-weight: 700; border:none;")  # type: ignore[attr-defined]
            if act.safety == "readonly":
                s_badge.setStyleSheet(
                    f"background:{p.get('healthy_soft', p['accent_soft'])}; color:{p['healthy']}; "
                    f"border:1px solid {p['healthy']}; border-radius:7px; padding:1px 6px; font-size:9px; font-weight:700;"
                )
                btn.setIcon(make_icon("play", "#ffffff", 12))
            else:
                s_badge.setStyleSheet(
                    f"background:{p.get('medium_soft', p['accent_soft'])}; color:{p['warning']}; "
                    f"border:1px solid {p['warning']}; border-radius:7px; padding:1px 6px; font-size:9px; font-weight:700;"
                )
                btn.setIcon(make_icon("play", p["text"], 12))
            a_badge.setStyleSheet(
                f"background:{p['card']}; color:{p['text_muted']}; border:1px solid {p['border']}; "
                "border-radius:7px; padding:1px 6px; font-size:9px; font-weight:700;"
            )

        self._render_live_sample(self._last_sample)
        self._render_hardware()
        self._render_boot_battery()
        self._render_net_power()
        self._render_stutter_sample(self._last_stutter_sample)
        self._render_gaming_stability()
        self._render_black_box_status()
        self._render_startup()

    def retranslate_ui(self) -> None:
        tr = self._tr
        self.live_title_lbl.setText(self._tx("hw.live_title", "Live System Monitor"))
        self.live_badge_lbl.setText(self._tx("hw.live_badge", "2s · 60s"))
        self.live_hint_lbl.setText(self._tx("hw.live_paused_hint", "Updates automatically while this tab is open."))
        self.live_cpu_k.setText(self._tx("hw.live_cpu", "CPU Load"))
        self.live_cpu_sub.setToolTip(
            self._tx(
                "hw.live_cpu_temp_tip",
                "CPU temperature requires a kernel driver (e.g. WinRing0), which WhyCrash avoids for anti-cheat & AV safety.",
            )
        )
        self.live_ram_k.setText(self._tx("hw.live_ram", "RAM Usage"))
        self.live_gpu_k.setText(self._tx("hw.live_gpu_any", "GPU (NVML / PDH)"))

        self.sys_title_lbl.setText(tr.t("hw.section_system"))
        self.extras_title_lbl.setText(self._tx("hw.boot_bat_title", "Boot Performance, Battery & Wake Sources"))
        self.net_title_lbl.setText(self._tx("net.section_title", "Network / Lag Culprit Radar & Power Management"))
        self.net_sub_lbl.setText(self._tx("net.section_sub", ""))
        self.net_refresh_btn.setText(
            self._tx("net.scanning", "Scanning...")
            if self._net_power_worker is not None
            else self._tx("net.refresh", "Refresh")
        )
        self.net_ping_btn.setText(
            self._tx("net.ping_stop", "Stop Dual-Ping")
            if self.net_ping_btn.isChecked()
            else self._tx("net.ping_start", "Start Dual-Ping")
        )
        self.stutter_title_lbl.setText(self._tx("stutter.section_title", "Stutter / DPC Latency & Gaming Stability"))
        self.stutter_sub_lbl.setText(self._tx("stutter.section_sub", ""))
        self.stutter_refresh_btn.setText(self._tx("stutter.refresh", "Refresh"))
        self.hw_cert_btn.setText(self._tx("cert.btn_short", "Health Certificate"))
        self.hw_cert_png_act.setText(self._tx("cert.menu_png", "Save PNG Image..."))
        self.hw_cert_pdf_act.setText(self._tx("cert.menu_pdf", "Save PDF Document..."))
        self.bb_title_lbl.setText(self._tx("blackbox.title", "Black Box (60s Ring Buffer)"))
        self.bb_freeze_btn.setText(self._tx("blackbox.freeze_btn", "Freeze Snapshot"))

        self.disk_title_lbl.setText(tr.t("hw.section_disks"))
        self.disk_refresh_btn.setText(
            tr.t("hw.disk_refreshing") if self._disk_refresh_worker is not None else tr.t("hw.disk_refresh")
        )
        self.cpu_k.setText(tr.t("hw.cpu"))
        self.ram_k.setText(tr.t("hw.ram"))
        self.board_k.setText(tr.t("hw.board"))
        self.bios_k.setText(tr.t("hw.bios"))
        self.bios_hint_lbl.setText(tr.t("hw.bios_old_hint"))
        self.ac_row_title.setText(self._tx("hw.ac_row_title", "System Security:"))
        self.sec_row_title.setText(self._tx("hw.sec_row_title", "System & Stability:"))

        self.disk_table.setHorizontalHeaderLabels([
            tr.t("hw.col_disk"),
            tr.t("hw.col_type"),
            tr.t("hw.col_size"),
            tr.t("hw.col_health"),
            tr.t("hw.col_temp"),
            tr.t("hw.col_wear"),
            tr.t("hw.col_written"),
            tr.t("hw.col_errors"),
            tr.t("hw.col_hours"),
        ])

        self.startup_title_lbl.setText(self._tx("startup.section_title", "Startup & Conflict Detector"))
        self.startup_refresh_btn.setText(self._tx("startup.refresh", "Refresh"))
        self.startup_table.setHorizontalHeaderLabels([
            self._tx("startup.col_name", "Name"),
            self._tx("startup.col_scope", "Scope"),
            self._tx("startup.col_publisher", "Publisher"),
            self._tx("startup.col_location", "Location"),
            self._tx("startup.col_command", "Command"),
        ])

        self.tools_title_lbl.setText(tr.t("tools.section_title"))
        self.tools_sub_lbl.setText(tr.t("tools.section_sub"))
        self.tools_demo_lbl.setText(tr.t("tools.demo_notice"))
        self.group_ro_lbl.setText(tr.t("tools.group_readonly"))
        self.group_rep_lbl.setText(tr.t("tools.group_repair"))
        self.con_title_lbl.setText(tr.t("tools.console_title"))
        self.console_edit.setPlaceholderText(tr.t("tools.console_placeholder"))
        self.stop_btn.setText(tr.t("tools.cancel"))
        self.copy_out_btn.setText(tr.t("tools.copy_output"))
        self.open_rep_btn.setText(tr.t("tools.open_report"))

        for info in self._action_widgets.values():
            act: RepairAction = info["action"]  # type: ignore[assignment]
            info["title"].setText(str(tr.pick(act.title)))  # type: ignore[attr-defined]
            info["desc"].setText(str(tr.pick(act.description)))  # type: ignore[attr-defined]
            info["safety"].setText(  # type: ignore[attr-defined]
                tr.t("tools.badge_readonly" if act.safety == "readonly" else "tools.badge_repair")
            )
            info["admin"].setText(tr.t("tools.badge_admin"))  # type: ignore[attr-defined]
            info["btn"].setText(tr.t("tools.run"))  # type: ignore[attr-defined]

        self._render_live_sample(self._last_sample)
        self._render_hardware()
        self._render_boot_battery()
        self._render_net_power()
        self._render_stutter_sample(self._last_stutter_sample)
        self._render_gaming_stability()
        self._render_black_box_status()
        self._render_startup()

    def _style_pill(self, lbl: QLabel, level: str) -> None:
        p = get_palette(self._theme)
        if level == "good":
            bg, fg, bd = p.get("healthy_soft", p["accent_soft"]), p["healthy"], p["healthy"]
        elif level == "warn":
            bg, fg, bd = p.get("medium_soft", p["accent_soft"]), p["warning"], p["warning"]
        elif level == "crit":
            bg, fg, bd = p.get("critical_soft", p["accent_soft"]), p["critical"], p["critical"]
        elif level == "info":
            bg, fg, bd = p["accent_soft"], p["accent"], p["accent"]
        else:
            bg, fg, bd = p["input_bg"], p["text_muted"], p["border"]
        lbl.setStyleSheet(
            f"background:{bg}; color:{fg}; border:1px solid {bd}; "
            "border-radius:8px; padding:1px 8px; font-size:10px; font-weight:700;"
        )

    def _render_security_badges(self, hw: HardwareScanResult | None) -> None:
        on_txt = self._tx("hw.sec_enabled", "On")
        off_txt = self._tx("hw.sec_disabled", "Off")
        na_txt = self._tx("hw.sec_unknown", "N/A")

        if hw is None:
            defaults = {
                "tpm": self._tx("hw.sec_tpm", "TPM"),
                "secure_boot": self._tx("hw.sec_secure_boot", "Secure Boot"),
                "vbs": self._tx("hw.sec_vbs", "VBS"),
                "hvci": self._tx("hw.sec_hvci", "HVCI"),
                "iommu": self._tx("hw.sec_iommu", "IOMMU"),
                "fast_startup": self._tx("hw.sec_fast_startup", "Fast Startup"),
                "hags": self._tx("hw.sec_hags", "HAGS"),
                "pagefile": self._tx("hw.sec_pagefile", "Pagefile"),
                "crash_dump": self._tx("hw.sec_crash_dump", "Crash Dump"),
            }
            for k, title in defaults.items():
                lbl = self._sec_badges[k]
                lbl.setText(f"{title}: {na_txt}")
                lbl.setToolTip("")
                self._style_pill(lbl, "muted")
            self._test_signing_badge.setVisible(False)
            self.ac_ready_badge.setVisible(False)
            return

        s = hw.system
        # TPM
        if s.tpm_status == "enabled":
            tpm_val = f"v{s.tpm_version}" if s.tpm_version else on_txt
            tpm_lvl = "good" if (not s.tpm_version or s.tpm_version.startswith("2")) else "warn"
        elif s.tpm_status == "disabled":
            tpm_val, tpm_lvl = off_txt, "warn"
        else:
            tpm_val, tpm_lvl = na_txt, "muted"
        self._sec_badges["tpm"].setText(f"{self._tx('hw.sec_tpm', 'TPM')}: {tpm_val}")
        self._sec_badges["tpm"].setToolTip(self._tx("hw.tip_tpm", ""))
        self._style_pill(self._sec_badges["tpm"], tpm_lvl)

        # Secure Boot
        if s.secure_boot == "enabled":
            sb_val, sb_lvl = on_txt, "good"
        elif s.secure_boot == "disabled":
            sb_val, sb_lvl = off_txt, "warn"
        elif s.secure_boot == "legacy":
            sb_val, sb_lvl = self._tx("hw.sec_legacy", "Legacy"), "warn"
        else:
            sb_val, sb_lvl = na_txt, "muted"
        self._sec_badges["secure_boot"].setText(f"{self._tx('hw.sec_secure_boot', 'Secure Boot')}: {sb_val}")
        self._sec_badges["secure_boot"].setToolTip(self._tx("hw.tip_secure_boot", ""))
        self._style_pill(self._sec_badges["secure_boot"], sb_lvl)

        # VBS
        if s.vbs_enabled is True:
            vbs_val, vbs_lvl = on_txt, "good"
        elif s.vbs_enabled is False:
            vbs_val, vbs_lvl = off_txt, "warn"
        else:
            vbs_val, vbs_lvl = na_txt, "muted"
        self._sec_badges["vbs"].setText(f"{self._tx('hw.sec_vbs', 'VBS')}: {vbs_val}")
        self._sec_badges["vbs"].setToolTip(self._tx("hw.tip_vbs", ""))
        self._style_pill(self._sec_badges["vbs"], vbs_lvl)

        # HVCI (Memory Integrity)
        if s.hvci_enabled is True:
            hvci_val, hvci_lvl = on_txt, "good"
        elif s.hvci_enabled is False:
            hvci_val, hvci_lvl = off_txt, "warn"
        else:
            hvci_val, hvci_lvl = na_txt, "muted"
        self._sec_badges["hvci"].setText(f"{self._tx('hw.sec_hvci', 'HVCI')}: {hvci_val}")
        self._sec_badges["hvci"].setToolTip(self._tx("hw.tip_hvci", ""))
        self._style_pill(self._sec_badges["hvci"], hvci_lvl)

        # IOMMU (Intel VT-d / AMD-Vi / Kernel DMA Protection)
        if s.iommu_enabled is True:
            iommu_val, iommu_lvl = on_txt, "good"
        elif s.iommu_enabled is False:
            iommu_val, iommu_lvl = off_txt, "warn"
        else:
            iommu_val, iommu_lvl = na_txt, "muted"
        iommu_tip = self._tx("hw.tip_iommu", "")
        if s.iommu_source or s.dma_protection_enabled is not None:
            dma_txt = (
                on_txt
                if s.dma_protection_enabled is True
                else (off_txt if s.dma_protection_enabled is False else na_txt)
            )
            src_txt = s.iommu_source or na_txt
            detail = self._tx("hw.tip_iommu_detail", "Detected: {src} · Kernel DMA Protection: {dma}")
            try:
                detail = detail.format(src=src_txt, dma=dma_txt)
            except Exception:
                pass
            iommu_tip = f"{iommu_tip}\n{detail}".strip()
        self._sec_badges["iommu"].setText(f"{self._tx('hw.sec_iommu', 'IOMMU')}: {iommu_val}")
        self._sec_badges["iommu"].setToolTip(iommu_tip)
        self._style_pill(self._sec_badges["iommu"], iommu_lvl)

        # Test Signing blocker badge (only visible when enabled)
        if s.test_signing_enabled is True:
            self._test_signing_badge.setText(f"{self._tx('hw.sec_test_signing', 'Test Signing')}: {on_txt}")
            self._test_signing_badge.setToolTip(self._tx("hw.tip_test_signing", ""))
            self._style_pill(self._test_signing_badge, "crit")
            self._test_signing_badge.setVisible(True)
        else:
            self._test_signing_badge.setVisible(False)

        # Aggregate System Security readiness badge (with FACEIT AC / Vanguard details in tooltip)
        ac = evaluate_anticheat_readiness(s)
        if ac["known"] > 0:
            if ac["ready"]:
                ac_tpl = self._tx("hw.ac_ready_ok", "Security: {passed}/{total} Ready")
                ac_lvl = "good"
            else:
                ac_tpl = self._tx("hw.ac_ready_partial", "Security: {passed}/{total}")
                ac_lvl = "crit" if (ac["passed"] == 0 or ac["test_signing_blocker"]) else "warn"
            try:
                ac_txt = ac_tpl.format(passed=ac["passed"], total=ac["total"])
            except Exception:
                ac_txt = f"Security: {ac['passed']}/{ac['total']}"
            self.ac_ready_badge.setText(ac_txt)
            self._style_pill(self.ac_ready_badge, ac_lvl)

            tip_lines = [self._tx("hw.tip_ac_header", "Anti-Cheat Requirements (FACEIT AC / Vanguard):")]
            labels = (
                ("tpm", "TPM 2.0"),
                ("secure_boot", self._tx("hw.sec_secure_boot", "Secure Boot")),
                ("vbs", self._tx("hw.sec_vbs", "VBS")),
                ("hvci", self._tx("hw.sec_hvci", "HVCI")),
                ("iommu", self._tx("hw.sec_iommu", "IOMMU")),
            )
            for ck_key, ck_lbl in labels:
                st = ac["checks"].get(ck_key)
                mark = "✓" if st is True else ("✗" if st is False else "?")
                tip_lines.append(f"{mark} {ck_lbl}")
            if ac["test_signing_blocker"]:
                tip_lines.append(f"✗ {self._tx('hw.tip_ac_test_signing_warn', '')}")
            self.ac_ready_badge.setToolTip("\n".join(tip_lines))
            self.ac_ready_badge.setVisible(True)
        else:
            self.ac_ready_badge.setVisible(False)

        # Fast Startup
        if s.fast_startup is True:
            fs_val, fs_lvl = on_txt, "warn"
        elif s.fast_startup is False:
            fs_val, fs_lvl = off_txt, "good"
        else:
            fs_val, fs_lvl = na_txt, "muted"
        self._sec_badges["fast_startup"].setText(f"{self._tx('hw.sec_fast_startup', 'Fast Startup')}: {fs_val}")
        self._style_pill(self._sec_badges["fast_startup"], fs_lvl)

        # HAGS
        if s.hags_enabled is True:
            hg_val, hg_lvl = on_txt, "info"
        elif s.hags_enabled is False:
            hg_val, hg_lvl = off_txt, "muted"
        else:
            hg_val, hg_lvl = na_txt, "muted"
        self._sec_badges["hags"].setText(f"{self._tx('hw.sec_hags', 'HAGS')}: {hg_val}")
        self._style_pill(self._sec_badges["hags"], hg_lvl)

        # Pagefile (warning/critical badge if disabled!)
        pf_map = {
            "system_managed": (self._tx("hw.pf_system", "Auto"), "good"),
            "custom": (self._tx("hw.pf_custom", "Custom"), "info"),
            "disabled": (self._tx("hw.pf_disabled", "Disabled!"), "crit"),
            "unknown": (na_txt, "muted"),
        }
        pf_val, pf_lvl = pf_map.get(s.pagefile_mode, (na_txt, "muted"))
        self._sec_badges["pagefile"].setText(f"{self._tx('hw.sec_pagefile', 'Pagefile')}: {pf_val}")
        self._style_pill(self._sec_badges["pagefile"], pf_lvl)

        # Crash Dump / Minidump (critical badge if disabled!)
        cd_map = {
            "automatic": (self._tx("hw.cd_automatic", "Auto"), "good"),
            "minidump": (self._tx("hw.cd_minidump", "Minidump"), "good"),
            "kernel": (self._tx("hw.cd_kernel", "Kernel"), "good"),
            "complete": (self._tx("hw.cd_complete", "Complete"), "info"),
            "disabled": (self._tx("hw.cd_disabled", "Disabled!"), "crit"),
            "unknown": (na_txt, "muted"),
        }
        cd_val, cd_lvl = cd_map.get(s.crash_dump_mode, (na_txt, "muted"))
        self._sec_badges["crash_dump"].setText(f"{self._tx('hw.sec_crash_dump', 'Crash Dump')}: {cd_val}")
        self._style_pill(self._sec_badges["crash_dump"], cd_lvl)

    def _render_hardware(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)
        hw = self._hw
        if hw is None:
            self.cpu_v.setText(tr.t("hw.no_data"))
            self.ram_v.setText("—")
            self.ram_xmp_badge.setVisible(False)
            self.board_v.setText("—")
            self.bios_v.setText("—")
            self.bios_hint_lbl.setVisible(False)
            self.disk_warn_banner.setVisible(False)
            self.disk_table.setRowCount(0)
            self.disk_detail_bar.setVisible(False)
            self._render_security_badges(None)
            return

        s = hw.system
        cpu_txt = s.cpu_name
        if s.cpu_cores > 0:
            cpu_txt += f" ({s.cpu_cores}C / {s.cpu_logical or s.cpu_cores}T)"
        self.cpu_v.setText(cpu_txt)

        if s.ram_total_bytes > 0:
            ram_txt = format_bytes(s.ram_total_bytes)
            if s.ram_type:
                ram_txt += f" {s.ram_type}"
            parts: list[str] = []
            if s.ram_sticks > 0:
                parts.append(f"{s.ram_sticks}x")
            eff_spd = s.ram_configured_speed_mhz or s.ram_speed_mhz
            if eff_spd:
                if s.ram_rated_speed_mhz and s.ram_rated_speed_mhz != eff_spd:
                    parts.append(f"{eff_spd}/{s.ram_rated_speed_mhz} MHz")
                else:
                    parts.append(f"{eff_spd} MHz")
            if s.ram_voltage_mv:
                parts.append(f"{s.ram_voltage_mv / 1000.0:.2f}V")
            if parts:
                ram_txt += f" ({', '.join(parts)})"
            self.ram_v.setText(ram_txt)

            if s.ram_slots_detail:
                self.ram_v.setToolTip("\n".join(s.ram_slots_detail))
            else:
                self.ram_v.setToolTip("")

            if s.ram_xmp_expo_status == "active":
                self.ram_xmp_badge.setText(self._tx("hw.xmp_active", "XMP/EXPO Active"))
                self._style_pill(self.ram_xmp_badge, "good")
                self.ram_xmp_badge.setVisible(True)
            elif s.ram_xmp_expo_status == "jedec":
                self.ram_xmp_badge.setText(self._tx("hw.xmp_jedec", "JEDEC Default"))
                self._style_pill(self.ram_xmp_badge, "warn")
                self.ram_xmp_badge.setVisible(True)
            else:
                self.ram_xmp_badge.setVisible(False)
        else:
            self.ram_v.setText("—")
            self.ram_xmp_badge.setVisible(False)

        self.board_v.setText(f"{s.board_manufacturer} {s.board_product}".strip() or "—")
        bios_dt = s.bios_date.strftime("%Y-%m-%d") if s.bios_date else "N/A"
        self.bios_v.setText(f"{s.bios_version or 'N/A'} ({bios_dt})")
        self.bios_hint_lbl.setVisible(s.bios_age_days > 1095)
        self._render_security_badges(hw)

        warn_cnt = hw.warning_disk_count + hw.unhealthy_disk_count
        self.disk_warn_banner.setVisible(warn_cnt > 0)
        if warn_cnt > 0:
            self.disk_warn_lbl.setText(tr.t("hw.disk_warning_banner", count=warn_cnt))

        prev_dev_id: str | None = None
        prev_row = self.disk_table.currentRow()
        if 0 <= prev_row < self.disk_table.rowCount():
            prev_item = self.disk_table.item(prev_row, 0)
            if prev_item is not None:
                prev_data = prev_item.data(Qt.ItemDataRole.UserRole)
                if prev_data is not None:
                    prev_dev_id = str(prev_data)

        self.disk_table.blockSignals(True)
        self.disk_table.setRowCount(len(hw.disks))
        color_map = {
            "healthy": p["healthy"],
            "warning": p["warning"],
            "unhealthy": p["critical"],
            "unknown": p["text_muted"],
        }
        for row, dk in enumerate(hw.disks):
            name_i = QTableWidgetItem(dk.friendly_name)
            name_i.setFont(self._bold_font)
            name_i.setData(Qt.ItemDataRole.UserRole, dk.device_id)
            type_i = QTableWidgetItem(dk.media_type)
            type_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            size_i = QTableWidgetItem(format_bytes(dk.size_bytes))
            size_i.setFont(self._mono_font)
            size_i.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            hp_i = QTableWidgetItem(tr.t("hw.status_" + dk.health_status))
            hp_i.setForeground(QColor(color_map.get(dk.health_status, p["text_muted"])))
            hp_i.setFont(self._bold_font)
            hp_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            temp_i = QTableWidgetItem(f"{dk.temperature_c} °C" if dk.temperature_c is not None else "—")
            temp_i.setFont(self._mono_font)
            temp_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if dk.temperature_c is not None and dk.temperature_c >= 70:
                temp_i.setForeground(QColor(p["critical"]))
            wear_i = QTableWidgetItem(f"{dk.wear_pct}%" if dk.wear_pct is not None else "—")
            wear_i.setFont(self._mono_font)
            wear_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if dk.wear_pct is not None and dk.wear_pct >= 85:
                wear_i.setForeground(QColor(p["warning"]))
            written_i = QTableWidgetItem(format_disk_tbw(dk.data_written_bytes))
            written_i.setFont(self._mono_font)
            written_i.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            err_txt = (
                f"{dk.read_errors or 0} / {dk.write_errors or 0}"
                if (dk.read_errors is not None or dk.write_errors is not None)
                else "—"
            )
            err_i = QTableWidgetItem(err_txt)
            err_i.setFont(self._mono_font)
            err_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if (dk.read_errors or 0) > 0 or (dk.write_errors or 0) > 0:
                err_i.setForeground(QColor(p["warning"]))
            hrs_i = QTableWidgetItem(f"{dk.power_on_hours:,}" if dk.power_on_hours is not None else "—")
            hrs_i.setFont(self._mono_font)
            hrs_i.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            row_items = (name_i, type_i, size_i, hp_i, temp_i, wear_i, written_i, err_i, hrs_i)
            has_nvme_extra = any(
                v is not None
                for v in (dk.data_written_bytes, dk.data_read_bytes, dk.power_cycles, dk.unsafe_shutdowns)
            )
            if has_nvme_extra:
                tip_key = "hw.disk_nvme_tooltip" if dk.media_type == "NVMe" else "hw.disk_sata_tooltip"
                tip = tr.t(
                    tip_key,
                    read=format_disk_tbw(dk.data_read_bytes),
                    written=format_disk_tbw(dk.data_written_bytes),
                    cycles=f"{dk.power_cycles:,}" if dk.power_cycles is not None else "—",
                    unsafe=f"{dk.unsafe_shutdowns:,}" if dk.unsafe_shutdowns is not None else "—",
                )
                for cell in row_items:
                    cell.setToolTip(tip)
            elif dk.media_type == "HDD":
                hdd_tip = tr.t("hw.disk_hdd_wear_tooltip")
                wear_i.setToolTip(hdd_tip)
                written_i.setToolTip(hdd_tip)

            for col_idx, cell in enumerate(row_items):
                self.disk_table.setItem(row, col_idx, cell)
        self.disk_table.resizeColumnsToContents()
        self.disk_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        if hw.disks:
            sel_row = -1
            if prev_dev_id is not None:
                for idx, dk in enumerate(hw.disks):
                    if dk.device_id == prev_dev_id:
                        sel_row = idx
                        break
            if sel_row < 0:
                for idx, dk in enumerate(hw.disks):
                    if dk.data_written_bytes is not None or dk.media_type == "NVMe":
                        sel_row = idx
                        break
            if sel_row < 0:
                sel_row = 0
            self.disk_table.selectRow(sel_row)
        self.disk_table.blockSignals(False)
        self._render_selected_disk_detail()

    def _format_uptime_badge(self, hours: int | None) -> str:
        if hours is None or hours < 0:
            return ""
        tr = self._tr
        if hours >= 8760:
            return tr.t("hw.disk_pill_uptime_yr", val=f"{hours / 8760.0:.1f}")
        if hours >= 720:
            return tr.t("hw.disk_pill_uptime_mo", val=f"{hours / 720.0:.1f}")
        if hours >= 24:
            return tr.t("hw.disk_pill_uptime_d", val=str(int(round(hours / 24.0))))
        return tr.t("hw.disk_pill_uptime_hr", val=str(hours))

    def _render_selected_disk_detail(self) -> None:
        hw = self._hw
        if hw is None or not hw.disks:
            self.disk_detail_bar.setVisible(False)
            return
        row = self.disk_table.currentRow()
        if row < 0 or row >= len(hw.disks):
            row = 0
        dk: DiskHealthInfo = hw.disks[row]
        tr = self._tr

        self.disk_detail_bar.setVisible(True)
        self.disk_detail_name.setText(f"{dk.friendly_name} ({dk.media_type})")

        if dk.data_read_bytes is not None:
            self.disk_pill_read.setText(tr.t("hw.disk_pill_read", val=format_disk_tbw(dk.data_read_bytes)))
            self._style_pill(self.disk_pill_read, "info")
            self.disk_pill_read.setVisible(True)
        else:
            self.disk_pill_read.setVisible(False)

        if dk.data_written_bytes is not None:
            self.disk_pill_written.setText(tr.t("hw.disk_pill_written", val=format_disk_tbw(dk.data_written_bytes)))
            self._style_pill(self.disk_pill_written, "info")
            self.disk_pill_written.setVisible(True)
        else:
            self.disk_pill_written.setVisible(False)

        if dk.available_spare_pct is not None:
            spare = dk.available_spare_pct
            thresh = dk.available_spare_threshold_pct
            if thresh is not None and spare < thresh:
                spare_lvl = "crit"
            elif spare <= 20:
                spare_lvl = "warn"
            else:
                spare_lvl = "good"
            self.disk_pill_spare.setText(tr.t("hw.disk_pill_spare", val=spare))
            self._style_pill(self.disk_pill_spare, spare_lvl)
            self.disk_pill_spare.setVisible(True)
        else:
            self.disk_pill_spare.setVisible(False)

        if dk.power_cycles is not None:
            self.disk_pill_cycles.setText(tr.t("hw.disk_pill_cycles", val=f"{dk.power_cycles:,}"))
            self._style_pill(self.disk_pill_cycles, "muted")
            self.disk_pill_cycles.setVisible(True)
        else:
            self.disk_pill_cycles.setVisible(False)

        if dk.unsafe_shutdowns is not None:
            self.disk_pill_unsafe.setText(tr.t("hw.disk_pill_unsafe", val=f"{dk.unsafe_shutdowns:,}"))
            self._style_pill(self.disk_pill_unsafe, "muted")
            self.disk_pill_unsafe.setVisible(True)
        else:
            self.disk_pill_unsafe.setVisible(False)

        uptime_txt = self._format_uptime_badge(dk.power_on_hours)
        if uptime_txt:
            self.disk_pill_uptime.setText(uptime_txt)
            self._style_pill(self.disk_pill_uptime, "muted")
            self.disk_pill_uptime.setVisible(True)
        else:
            self.disk_pill_uptime.setVisible(False)

        has_nvme_extra = any(
            v is not None
            for v in (
                dk.data_written_bytes,
                dk.data_read_bytes,
                dk.available_spare_pct,
                dk.power_cycles,
                dk.unsafe_shutdowns,
            )
        )
        if not has_nvme_extra:
            if dk.media_type == "HDD":
                note_key = "hw.disk_hdd_detail_note"
            elif dk.media_type == "NVMe":
                note_key = "hw.disk_nvme_detail_note"
            elif dk.media_type == "SSD" and not is_admin():
                note_key = "hw.disk_sata_admin_note"
            else:
                note_key = "hw.disk_sata_detail_note"
            self.disk_detail_note.setText(tr.t(note_key))
            self.disk_detail_note.setVisible(True)
        else:
            self.disk_detail_note.setVisible(False)

    def refresh_disk_health(self) -> None:
        """Refresh only physical disk SMART data in the background."""
        if self._disk_refresh_worker is not None:
            return
        if self._is_demo:
            if self._hw is not None:
                self._hw.disks = generate_demo_hardware().disks
                self._render_hardware()
            return
        worker = _DiskRefreshWorker(self)
        self._disk_refresh_worker = worker
        self.disk_refresh_btn.setEnabled(False)
        self.disk_refresh_btn.setText(self._tr.t("hw.disk_refreshing"))
        worker.finished_disks.connect(self._on_disk_refresh_done)
        worker.start()

    def _on_disk_refresh_done(self, disks: list) -> None:
        self._disk_refresh_worker = None
        self.disk_refresh_btn.setEnabled(True)
        self.disk_refresh_btn.setText(self._tr.t("hw.disk_refresh"))
        if disks and self._hw is not None:
            self._hw.disks = list(disks)
            self._render_hardware()

    def _render_startup(self) -> None:
        p = get_palette(self._theme)
        tr = self._tr

        # Clear previous conflict alert cards
        while self.conflicts_layout.count():
            child = self.conflicts_layout.takeAt(0)
            if child is not None:
                w = child.widget()
                if w is not None:
                    w.hide()
                    w.setParent(None)
                    w.deleteLater()

        warn_count = sum(1 for c in self._conflicts if c.severity == "warning")
        if warn_count > 0:
            self.startup_badge_lbl.setText(self._tx("startup.conflict_badge", "{count} conflict(s)", count=warn_count))
            self._style_pill(self.startup_badge_lbl, "warn")
        elif self._conflicts:
            note_cnt = len(self._conflicts)
            self.startup_badge_lbl.setText(
                str(
                    tr.pick(
                        {
                            "en": f"{note_cnt} note(s)",
                            "tr": f"{note_cnt} not",
                            "es": f"{note_cnt} nota(s)",
                        }
                    )
                )
            )
            self._style_pill(self.startup_badge_lbl, "info")
        else:
            self.startup_badge_lbl.setText(self._tx("startup.healthy_badge", "No conflicts detected"))
            self._style_pill(self.startup_badge_lbl, "good")

        if not self._conflicts:
            ok_lbl = QLabel(
                self._tx(
                    "startup.no_conflicts_detail",
                    "No conflicting overlays, anti-cheat/tuning pairs, or duplicate antivirus suites were detected.",
                )
            )
            ok_lbl.setWordWrap(True)
            ok_lbl.setStyleSheet(
                f"background:{p.get('healthy_soft', p['accent_soft'])}; color:{p['healthy']}; "
                f"border-left:3px solid {p['healthy']}; border-radius:4px; padding:6px 10px; font-size:11px;"
            )
            self.conflicts_layout.addWidget(ok_lbl)
        else:
            for c in self._conflicts:
                box = QFrame()
                box.setObjectName("conflictBox")
                is_warn = c.severity == "warning"
                accent = p["warning"] if is_warn else p["accent"]
                bg = p.get("medium_soft", p["accent_soft"]) if is_warn else p["accent_soft"]
                box.setStyleSheet(
                    f"QFrame#conflictBox {{ background:{bg}; border-left:3px solid {accent}; border-radius:5px; }}"
                )
                bl = QVBoxLayout(box)
                bl.setContentsMargins(10, 6, 10, 6)
                bl.setSpacing(2)
                t_lbl = QLabel(str(tr.pick(c.title)))
                t_lbl.setWordWrap(True)
                t_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
                t_lbl.setStyleSheet(f"color:{accent}; font-size:11px; font-weight:700; border:none; background:transparent;")
                d_lbl = QLabel(str(tr.pick(c.detail)))
                d_lbl.setWordWrap(True)
                d_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
                d_lbl.setStyleSheet(f"color:{p['text']}; font-size:11px; border:none; background:transparent;")
                bl.addWidget(t_lbl)
                bl.addWidget(d_lbl)
                self.conflicts_layout.addWidget(box)

        self.startup_table.setRowCount(len(self._startup_items))
        for row, item in enumerate(self._startup_items):
            name_i = QTableWidgetItem(item.name)
            name_i.setFont(self._bold_font)
            scope_txt = self._tx("startup.scope_user", "User") if item.scope == "User" else self._tx("startup.scope_machine", "Machine")
            scope_i = QTableWidgetItem(scope_txt)
            scope_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            pub_i = QTableWidgetItem(item.publisher_hint or "—")
            loc_i = QTableWidgetItem(item.location)
            loc_i.setFont(self._mono_font)
            cmd_i = QTableWidgetItem(item.command)
            cmd_i.setFont(self._mono_font)
            cmd_i.setToolTip(item.command)
            self.startup_table.setItem(row, 0, name_i)
            self.startup_table.setItem(row, 1, scope_i)
            self.startup_table.setItem(row, 2, pub_i)
            self.startup_table.setItem(row, 3, loc_i)
            self.startup_table.setItem(row, 4, cmd_i)
        self.startup_table.resizeColumnsToContents()
        self.startup_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)

    def _set_buttons_busy(self, busy: bool) -> None:
        for info in self._action_widgets.values():
            info["btn"].setEnabled(not busy)  # type: ignore[attr-defined]
        self.stop_btn.setEnabled(busy)

    def _on_run_clicked(self, action_id: str) -> None:
        if self._worker is not None:
            return
        act = get_repair_action(action_id)
        if act is None:
            return
        tr = self._tr
        if act.requires_admin and not is_admin() and not self._is_demo:
            QMessageBox.warning(
                self,
                tr.t("tools.admin_required_title"),
                tr.t("tools.admin_required_body", cmd=act.command_display),
            )
            return
        if act.safety == "repair":
            reply = QMessageBox.question(
                self,
                tr.t("tools.confirm_title"),
                tr.t(
                    "tools.confirm_body",
                    cmd=act.command_display,
                    warning=str(tr.pick(act.confirm_warning)),
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        worker = RepairCommandWorker(
            action_id,
            demo_mode=self._is_demo,
            lang=self._tr.language,
            parent=self,
        )
        self._last_report_path = ""
        self.open_rep_btn.setVisible(False)
        self.console_edit.clear()
        self.con_status_lbl.setText(tr.t("tools.running", cmd=act.action_id))
        self._set_buttons_busy(True)

        self._worker = worker
        self._worker.output_line.connect(self.console_edit.appendPlainText)
        self._worker.finished_command.connect(self._on_command_finished)
        self._worker.start()

    def _on_command_finished(self, ok: bool, return_code: int, detail: str) -> None:
        self._set_buttons_busy(False)
        self._worker = None
        if detail == "cancelled":
            self.con_status_lbl.setText(self._tr.t("tools.cancelled"))
            return
        if ok:
            self.con_status_lbl.setText(self._tr.t("tools.done_ok", code=return_code))
            if detail and Path(detail).exists():
                self._last_report_path = detail
                self.open_rep_btn.setVisible(True)
        else:
            self.con_status_lbl.setText(self._tr.t("tools.done_err", code=return_code))

    def _cancel_command(self) -> None:
        if self._worker is not None:
            self._worker.cancel()

    def _copy_output(self) -> None:
        txt = self.console_edit.toPlainText().strip()
        if txt:
            QApplication.clipboard().setText(txt)

    def _open_html_report(self) -> None:
        if self._last_report_path and Path(self._last_report_path).exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(self._last_report_path))

    def shutdown(self) -> None:
        self._telemetry_timer.stop()
        self._telemetry_reader.close()
        self._stutter_reader.close()
        self._stop_dual_ping()
        _detach_running_worker(self._net_power_worker)
        self._net_power_worker = None
        _detach_running_worker(self._gaming_worker)
        self._gaming_worker = None
        _detach_running_worker(self._disk_refresh_worker)
        self._disk_refresh_worker = None
        _detach_running_worker(self._extras_worker)
        self._extras_worker = None
        if self._worker is not None:
            self._worker.cancel()
            _detach_running_worker(self._worker, wait_ms=1500)
            self._worker = None

    def focus_action(self, action_id: str) -> bool:
        """Highlight and scroll to a specific repair action row without running it."""
        info = self._action_widgets.get(action_id)
        if info is None:
            return False
        self._focused_action_id = action_id
        p = get_palette(self._theme)
        for aid, w_info in self._action_widgets.items():
            row: QFrame = w_info["row"]  # type: ignore[assignment]
            if aid == action_id:
                row.setStyleSheet(
                    f"background:{p.get('primary_soft', p['accent_soft'])}; "
                    f"border:2px solid {p['primary']}; border-radius:8px;"
                )
            else:
                row.setStyleSheet(f"background:{p['input_bg']}; border:1px solid {p['border']}; border-radius:8px;")
        target_row: QFrame = info["row"]  # type: ignore[assignment]
        self._scroll_area.ensureWidgetVisible(target_row, 20, 60)
        return True
