"""Hardware Profile, Live Telemetry, Disk/SMART Health, Startup Conflict Detector, and Repair Toolbox tab."""

from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QPointF, QRectF, QSize, Qt, QThread, QTimer, QUrl, pyqtSignal
from PyQt6.QtGui import (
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
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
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
from core.hardware_scanner import DiskHealthInfo, HardwareScanResult, format_disk_tbw, scan_disks_only
from core.i18n import Translator
from core.live_telemetry import LiveTelemetryReader, LiveTelemetrySample
from core.repair_runner import REPAIR_ACTIONS, RepairAction, RepairCommandWorker, get_repair_action
from core.startup_scanner import (
    ConflictFinding,
    StartupItem,
    detect_conflicts,
    generate_demo_conflicts,
    generate_demo_startup_items,
    scan_startup_items,
)
from core.utils import format_bytes, is_admin
from ui.icons import make_icon, make_pixmap
from ui.styles import get_palette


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


class _DiskRefreshWorker(QThread):
    """Background worker that refreshes physical disk SMART metrics only."""

    finished_disks = pyqtSignal(list)

    def run(self) -> None:
        try:
            disks = scan_disks_only()
        except Exception:
            disks = []
        self.finished_disks.emit(disks)


class HardwareToolsTabWidget(QWidget):
    """Displays Live Telemetry, CPU/RAM/BIOS/Security profile, Disk SMART, Startup Conflicts, and Repair Toolbox."""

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
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 6, 8)
        lay.setSpacing(12)

        # 0. Live System Monitor Card (zero-overhead ctypes + optional NVML)
        lay.addWidget(self._build_live_monitor_card())

        # 1. System Hardware Profile Card (+ XMP/EXPO & Security/Stability badges)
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
        sh.addWidget(self.sys_icon_lbl)
        sh.addWidget(self.sys_title_lbl, 1)
        sl.addLayout(sh)

        grid = QGridLayout()
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(6)
        self.cpu_k = QLabel()
        self.cpu_k.setObjectName("kpiLabel")
        self.cpu_v = QLabel("—")
        self.cpu_v.setWordWrap(True)
        self.cpu_v.setStyleSheet("font-weight: 600;")

        self.ram_k = QLabel()
        self.ram_k.setObjectName("kpiLabel")
        ram_row = QWidget()
        ram_rl = QHBoxLayout(ram_row)
        ram_rl.setContentsMargins(0, 0, 0, 0)
        ram_rl.setSpacing(8)
        self.ram_v = QLabel("—")
        self.ram_v.setWordWrap(True)
        self.ram_v.setStyleSheet("font-weight: 600;")
        self.ram_xmp_badge = QLabel()
        self.ram_xmp_badge.setVisible(False)
        ram_rl.addWidget(self.ram_v, 0)
        ram_rl.addWidget(self.ram_xmp_badge, 0)
        ram_rl.addStretch(1)

        self.board_k = QLabel()
        self.board_k.setObjectName("kpiLabel")
        self.board_v = QLabel("—")
        self.board_v.setWordWrap(True)

        self.bios_k = QLabel()
        self.bios_k.setObjectName("kpiLabel")
        self.bios_v = QLabel("—")
        self.bios_v.setWordWrap(True)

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

        # Security & Stability Profile badge row
        self.sec_row_frame = QFrame()
        self.sec_row_frame.setObjectName("secRowFrame")
        sec_outer = QHBoxLayout(self.sec_row_frame)
        sec_outer.setContentsMargins(0, 4, 0, 0)
        sec_outer.setSpacing(6)
        self.sec_row_title = QLabel()
        self.sec_row_title.setStyleSheet("font-size: 11px; font-weight: 700;")
        sec_outer.addWidget(self.sec_row_title)
        for key in ("tpm", "secure_boot", "vbs", "fast_startup", "hags", "pagefile", "crash_dump"):
            badge = QLabel()
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self._sec_badges[key] = badge
            sec_outer.addWidget(badge)
        sec_outer.addStretch(1)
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
        ex_hdr.addWidget(self.extras_icon_lbl)
        ex_hdr.addWidget(self.extras_title_lbl, 1)
        ex_l.addLayout(ex_hdr)

        ex_cols = QHBoxLayout()
        ex_cols.setSpacing(18)

        boot_col = QVBoxLayout()
        boot_col.setSpacing(6)
        self.boot_val_lbl = QLabel("—")
        self.boot_val_lbl.setStyleSheet("QLabel { font-size: 13px; font-weight: 700; }")

        boot_pills_row = QHBoxLayout()
        boot_pills_row.setContentsMargins(0, 0, 0, 0)
        boot_pills_row.setSpacing(6)
        self.boot_pill_bios = QLabel()
        self.boot_pill_main = QLabel()
        self.boot_pill_post = QLabel()
        for pl in (self.boot_pill_bios, self.boot_pill_main, self.boot_pill_post):
            pl.setVisible(False)
            boot_pills_row.addWidget(pl)
        boot_pills_row.addStretch(1)

        self.boot_culprits_lbl = QLabel("—")
        self.boot_culprits_lbl.setWordWrap(True)
        self.boot_culprits_lbl.setStyleSheet("font-size: 11px;")
        boot_col.addWidget(self.boot_val_lbl)
        boot_col.addLayout(boot_pills_row)
        boot_col.addWidget(self.boot_culprits_lbl)
        ex_cols.addLayout(boot_col, 1)

        bat_col = QVBoxLayout()
        bat_col.setSpacing(4)
        self.bat_val_lbl = QLabel("—")
        self.bat_val_lbl.setStyleSheet("QLabel { font-size: 13px; font-weight: 700; }")
        self.wake_val_lbl = QLabel("—")
        self.wake_val_lbl.setWordWrap(True)
        self.wake_val_lbl.setStyleSheet("font-size: 11px;")
        bat_col.addWidget(self.bat_val_lbl)
        bat_col.addWidget(self.wake_val_lbl)
        ex_cols.addLayout(bat_col, 1)

        ex_l.addLayout(ex_cols)

        self.boot_explain_lbl = QLabel()
        self.boot_explain_lbl.setWordWrap(True)
        self.boot_explain_lbl.setVisible(False)
        ex_l.addWidget(self.boot_explain_lbl)

        lay.addWidget(self.extras_card)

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
        self._disk_detail_layout = QHBoxLayout(self.disk_detail_bar)
        ddb = self._disk_detail_layout
        ddb.setContentsMargins(12, 8, 12, 8)
        ddb.setSpacing(8)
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
        ddb.addWidget(self.disk_detail_note, 0)
        ddb.addStretch(1)
        self._disk_note_idx = ddb.count() - 2
        self._disk_tail_idx = ddb.count() - 1
        self.disk_detail_bar.setVisible(False)
        dl.addWidget(self.disk_detail_bar)

        lay.addWidget(disk_card)

        # 3. Startup & Conflict Detector Card
        lay.addWidget(self._build_startup_card())

        # 4. Safe Diagnostic & Repair Toolbox Card
        tools_card = QFrame()
        tools_card.setProperty("card", True)
        tl = QVBoxLayout(tools_card)
        tl.setContentsMargins(16, 12, 16, 14)
        tl.setSpacing(8)
        th = QHBoxLayout()
        th.setSpacing(7)
        self.tools_icon_lbl = QLabel()
        self.tools_icon_lbl.setFixedSize(16, 16)
        self.tools_title_lbl = QLabel()
        self.tools_title_lbl.setObjectName("sectionTitle")
        self.tools_demo_lbl = QLabel()
        self.tools_demo_lbl.setVisible(False)
        th.addWidget(self.tools_icon_lbl)
        th.addWidget(self.tools_title_lbl)
        th.addWidget(self.tools_demo_lbl)
        th.addStretch(1)
        tl.addLayout(th)

        self.tools_sub_lbl = QLabel()
        self.tools_sub_lbl.setObjectName("mutedLabel")
        self.tools_sub_lbl.setWordWrap(True)
        tl.addWidget(self.tools_sub_lbl)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setMinimumHeight(340)

        # Left: Action groups
        left_w = QWidget()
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
        rl = QVBoxLayout(right_f)
        rl.setContentsMargins(12, 10, 12, 10)
        rl.setSpacing(8)

        con_hdr = QHBoxLayout()
        con_hdr.setSpacing(7)
        self.con_icon_lbl = QLabel()
        self.con_icon_lbl.setFixedSize(15, 15)
        self.con_title_lbl = QLabel()
        self.con_title_lbl.setObjectName("sectionTitle")
        self.con_status_lbl = QLabel("")
        self.con_status_lbl.setObjectName("mutedLabel")
        self.con_status_lbl.setStyleSheet("font-size: 11px;")
        con_hdr.addWidget(self.con_icon_lbl)
        con_hdr.addWidget(self.con_title_lbl)
        con_hdr.addStretch(1)
        con_hdr.addWidget(self.con_status_lbl)
        rl.addLayout(con_hdr)

        self.console_edit = QPlainTextEdit()
        self.console_edit.setReadOnly(True)
        self.console_edit.setFont(self._mono_font)
        self.console_edit.setMinimumHeight(240)
        rl.addWidget(self.console_edit, 1)

        con_btns = QHBoxLayout()
        con_btns.setSpacing(8)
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
        con_btns.addStretch(1)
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

        hdr = QHBoxLayout()
        hdr.setSpacing(7)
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
        hdr.addStretch(1)
        hdr.addWidget(self.live_hint_lbl)
        lay.addLayout(hdr)

        metrics = QHBoxLayout()
        metrics.setSpacing(12)

        # CPU tile
        self.live_cpu_box = QFrame()
        self.live_cpu_box.setObjectName("liveMetricTile")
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
        metrics.addWidget(self.live_cpu_box, 1)

        # RAM tile
        self.live_ram_box = QFrame()
        self.live_ram_box.setObjectName("liveMetricTile")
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
        metrics.addWidget(self.live_ram_box, 1)

        # GPU tile
        self.live_gpu_box = QFrame()
        self.live_gpu_box.setObjectName("liveMetricTile")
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
        metrics.addWidget(self.live_gpu_box, 1)

        lay.addLayout(metrics)
        return card

    def _build_startup_card(self) -> QFrame:
        card = QFrame()
        card.setProperty("card", True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 12, 16, 14)
        lay.setSpacing(8)

        hdr = QHBoxLayout()
        hdr.setSpacing(7)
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
        hdr.addStretch(1)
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
        rl = QHBoxLayout(row)
        rl.setContentsMargins(10, 7, 10, 7)
        rl.setSpacing(10)

        col = QVBoxLayout()
        col.setSpacing(2)
        top = QHBoxLayout()
        top.setSpacing(6)
        title_lbl = QLabel()
        title_lbl.setStyleSheet("font-size: 12px; font-weight: 700;")
        safety_badge = QLabel()
        admin_badge = QLabel()
        admin_badge.setVisible(act.requires_admin)
        top.addWidget(title_lbl)
        top.addWidget(safety_badge)
        top.addWidget(admin_badge)
        top.addStretch(1)

        desc_lbl = QLabel()
        desc_lbl.setWordWrap(True)
        desc_lbl.setStyleSheet("font-size: 11px;")
        cmd_lbl = QLabel(act.command_display)
        cmd_lbl.setFont(self._mono_font)
        cmd_lbl.setStyleSheet("font-size: 10px;")

        col.addLayout(top)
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

    def hideEvent(self, event: QHideEvent) -> None:  # noqa: N802
        self._telemetry_timer.stop()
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
        self._hw = hw
        self._is_demo = is_demo
        self.tools_demo_lbl.setVisible(is_demo)
        self._render_hardware()
        self.refresh_startup_scan()
        self.refresh_boot_battery(is_demo=is_demo)
        if self.isVisible():
            self._tick_telemetry()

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
        self.disk_title_lbl.setText(tr.t("hw.section_disks"))
        self.disk_refresh_btn.setText(
            tr.t("hw.disk_refreshing") if self._disk_refresh_worker is not None else tr.t("hw.disk_refresh")
        )
        self.cpu_k.setText(tr.t("hw.cpu"))
        self.ram_k.setText(tr.t("hw.ram"))
        self.board_k.setText(tr.t("hw.board"))
        self.bios_k.setText(tr.t("hw.bios"))
        self.bios_hint_lbl.setText(tr.t("hw.bios_old_hint"))
        self.sec_row_title.setText(self._tx("hw.sec_row_title", "Security & Stability:"))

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
                "fast_startup": self._tx("hw.sec_fast_startup", "Fast Startup"),
                "hags": self._tx("hw.sec_hags", "HAGS"),
                "pagefile": self._tx("hw.sec_pagefile", "Pagefile"),
                "crash_dump": self._tx("hw.sec_crash_dump", "Crash Dump"),
            }
            for k, title in defaults.items():
                lbl = self._sec_badges[k]
                lbl.setText(f"{title}: {na_txt}")
                self._style_pill(lbl, "muted")
            return

        s = hw.system
        # TPM
        if s.tpm_status == "enabled":
            tpm_val = f"v{s.tpm_version}" if s.tpm_version else on_txt
            tpm_lvl = "good"
        elif s.tpm_status == "disabled":
            tpm_val, tpm_lvl = off_txt, "warn"
        else:
            tpm_val, tpm_lvl = na_txt, "muted"
        self._sec_badges["tpm"].setText(f"{self._tx('hw.sec_tpm', 'TPM')}: {tpm_val}")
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
        self._style_pill(self._sec_badges["secure_boot"], sb_lvl)

        # VBS
        if s.vbs_enabled is True:
            vbs_val, vbs_lvl = on_txt, "info"
        elif s.vbs_enabled is False:
            vbs_val, vbs_lvl = off_txt, "muted"
        else:
            vbs_val, vbs_lvl = na_txt, "muted"
        self._sec_badges["vbs"].setText(f"{self._tx('hw.sec_vbs', 'VBS')}: {vbs_val}")
        self._style_pill(self._sec_badges["vbs"], vbs_lvl)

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
            self._disk_detail_layout.setStretch(self._disk_note_idx, 1)
            self._disk_detail_layout.setStretch(self._disk_tail_idx, 0)
        else:
            self.disk_detail_note.setVisible(False)
            self._disk_detail_layout.setStretch(self._disk_note_idx, 0)
            self._disk_detail_layout.setStretch(self._disk_tail_idx, 1)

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
                t_lbl.setStyleSheet(f"color:{accent}; font-size:11px; font-weight:700; border:none; background:transparent;")
                d_lbl = QLabel(str(tr.pick(c.detail)))
                d_lbl.setWordWrap(True)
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
        if self._disk_refresh_worker is not None:
            self._disk_refresh_worker.wait(1500)
            self._disk_refresh_worker = None
        if self._extras_worker is not None:
            self._extras_worker.wait(1500)
            self._extras_worker = None
        if self._worker is not None:
            self._worker.cancel()
            self._worker.wait(1500)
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
