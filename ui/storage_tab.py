"""Storage Volumes, Disk Space Analyzer, and Installed Applications tab for WhyCrash."""

from __future__ import annotations

import os
from typing import Any

from PyQt6.QtCore import QRectF, QSize, Qt, QTimer, QUrl, pyqtSignal
from PyQt6.QtGui import QColor, QDesktopServices, QFont, QMouseEvent, QPainter, QPen
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.hardware_scanner import HardwareScanResult
from core.i18n import Translator
from core.storage_scanner import (
    DiskSpaceAnalysis,
    DiskSpaceScanWorker,
    DriveVolumeInfo,
    FolderUsageItem,
    InstalledAppInfo,
    StorageCategoryItem,
    format_drive_badge,
    generate_demo_installed_apps,
    generate_demo_space_analysis,
    get_logical_drive_mask,
    list_drive_volumes_safe,
    list_installed_apps,
)
from core.utils import format_bytes
from ui.icons import make_icon, make_pixmap
from ui.styles import get_palette

_CATEGORY_COLORS_DARK: dict[str, str] = {
    "games": "#8b5cf6",
    "apps": "#38bdf8",
    "videos": "#fb7185",
    "images": "#2dd4bf",
    "documents": "#facc15",
    "archives": "#c084fc",
    "temp_cache": "#fb923c",
    "windows_system": "#64748b",
    "other": "#94a3b8",
}

_CATEGORY_COLORS_LIGHT: dict[str, str] = {
    "games": "#7c3aed",
    "apps": "#0284c7",
    "videos": "#e11d48",
    "images": "#0d9488",
    "documents": "#d97706",
    "archives": "#9333ea",
    "temp_cache": "#ea580c",
    "windows_system": "#475569",
    "other": "#64748b",
}


def category_color(key: str, theme: str) -> str:
    cmap = _CATEGORY_COLORS_LIGHT if theme == "light" else _CATEGORY_COLORS_DARK
    return cmap.get(key, cmap["other"])


class _NumericTableItem(QTableWidgetItem):
    """QTableWidgetItem that sorts numerically by a stored float/int value."""

    def __init__(self, display: str, sort_value: float) -> None:
        super().__init__(display)
        self._sort_value = float(sort_value)

    def __lt__(self, other: object) -> bool:
        if isinstance(other, _NumericTableItem):
            return self._sort_value < other._sort_value
        return super().__lt__(other)


class DonutChartWidget(QWidget):
    """Pure-PyQt6 antialiased donut chart displaying storage categories and total size."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._segments: list[tuple[str, float, QColor]] = []
        self._total_text = "—"
        self._sub_text = ""
        self._track_color = QColor("#1e293b")
        self._text_color = QColor("#f1f5f9")
        self._muted_color = QColor("#94a3b8")
        self.setMinimumSize(196, 196)
        self.setMaximumSize(240, 240)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def set_theme_colors(self, track: str, text: str, muted: str) -> None:
        self._track_color = QColor(track)
        self._text_color = QColor(text)
        self._muted_color = QColor(muted)
        self.update()

    def set_data(
        self,
        segments: list[tuple[str, float, str]],
        total_text: str,
        sub_text: str = "",
    ) -> None:
        self._segments = [(lbl, max(0.0, float(val)), QColor(col)) for lbl, val, col in segments if val > 0]
        self._total_text = total_text
        self._sub_text = sub_text
        self.update()

    def paintEvent(self, _event: Any) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        side = min(self.width(), self.height())
        thickness = max(16.0, side * 0.145)
        margin = thickness * 0.65
        rect = QRectF(
            (self.width() - side) / 2.0 + margin,
            (self.height() - side) / 2.0 + margin,
            side - margin * 2.0,
            side - margin * 2.0,
        )

        # Base ring track
        track_pen = QPen(self._track_color, thickness, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap)
        painter.setPen(track_pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawEllipse(rect)

        total = sum(v for _, v, _ in self._segments)
        if total > 0:
            start_angle = 90.0 * 16.0
            gap_deg = 1.6 if len(self._segments) > 1 else 0.0
            for _lbl, val, col in self._segments:
                span_deg = (val / total) * 360.0
                draw_deg = max(0.8, span_deg - gap_deg)
                seg_pen = QPen(col, thickness, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap)
                painter.setPen(seg_pen)
                painter.drawArc(rect, int(round(start_angle)), int(round(-draw_deg * 16.0)))
                start_angle -= span_deg * 16.0

        # Center total readout
        inner = rect.adjusted(thickness * 0.65, thickness * 0.65, -thickness * 0.65, -thickness * 0.65)
        painter.setPen(self._text_color)
        total_font = QFont(self.font())
        total_font.setPointSize(14)
        total_font.setWeight(QFont.Weight.Bold)
        painter.setFont(total_font)
        if self._sub_text:
            top_r = QRectF(inner.left(), inner.center().y() - 20, inner.width(), 24)
            bot_r = QRectF(inner.left(), inner.center().y() + 3, inner.width(), 18)
            painter.drawText(top_r, Qt.AlignmentFlag.AlignCenter, self._total_text)
            painter.setPen(self._muted_color)
            sub_font = QFont(self.font())
            sub_font.setPointSize(8)
            sub_font.setWeight(QFont.Weight.DemiBold)
            painter.setFont(sub_font)
            painter.drawText(bot_r, Qt.AlignmentFlag.AlignCenter, self._sub_text)
        else:
            painter.drawText(inner, Qt.AlignmentFlag.AlignCenter, self._total_text)

        painter.end()


class _DriveCardWidget(QFrame):
    """Clickable summary card for a single drive volume."""

    clicked = pyqtSignal(str)

    def __init__(self, volume: DriveVolumeInfo, translator: Translator, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.volume = volume
        self._tr = translator
        self._selected = False
        self._theme = "dark"
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setMinimumWidth(210)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 11, 14, 11)
        lay.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(7)
        self._icon_lbl = QLabel()
        self._icon_lbl.setFixedSize(16, 16)
        self._letter_lbl = QLabel(f"{volume.letter}:")
        self._letter_lbl.setStyleSheet("font-size: 15px; font-weight: 800; border: none;")
        title_txt = volume.label or (
            translator.t("storage.usb_drive") if volume.is_removable else translator.t("storage.local_disk")
        )
        self._label_lbl = QLabel(title_txt)
        self._label_lbl.setStyleSheet("font-size: 12px; font-weight: 600; border: none;")

        self._badge_lbl = QLabel(format_drive_badge(volume))
        self._sys_badge = QLabel("OS")
        self._sys_badge.setVisible(volume.is_system)

        top.addWidget(self._icon_lbl)
        top.addWidget(self._letter_lbl)
        top.addWidget(self._label_lbl, 1)
        top.addWidget(self._sys_badge)
        top.addWidget(self._badge_lbl)
        lay.addLayout(top)

        self._bar = QProgressBar()
        self._bar.setRange(0, 1000)
        self._bar.setValue(int(round(volume.used_pct * 10)))
        self._bar.setTextVisible(False)
        self._bar.setFixedHeight(7)
        lay.addWidget(self._bar)

        bot = QHBoxLayout()
        bot.setSpacing(6)
        self._usage_lbl = QLabel(
            f"{format_bytes(volume.used_bytes)} / {format_bytes(volume.total_bytes)}"
        )
        self._usage_lbl.setStyleSheet("font-size: 11px; border: none;")
        self._free_lbl = QLabel(
            translator.t("storage.free_short", size=format_bytes(volume.free_bytes))
        )
        self._free_lbl.setStyleSheet("font-size: 11px; font-weight: 600; border: none;")
        bot.addWidget(self._usage_lbl, 1)
        bot.addWidget(self._free_lbl)
        lay.addLayout(bot)

        meta = QHBoxLayout()
        meta.setSpacing(6)
        self._fs_lbl = QLabel(f"{volume.fs_type} • {volume.used_pct:.1f}%")
        self._fs_lbl.setStyleSheet("font-size: 10px; border: none;")
        self._full_warn_lbl = QLabel(translator.t("storage.low_space_badge"))
        self._full_warn_lbl.setVisible(volume.used_pct >= 90.0)
        meta.addWidget(self._fs_lbl, 1)
        meta.addWidget(self._full_warn_lbl)
        lay.addLayout(meta)

    def set_selected(self, selected: bool) -> None:
        self._selected = selected
        self.apply_theme(self._theme)

    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        p = get_palette(self._theme)
        vol = self.volume
        is_full = vol.used_pct >= 90.0
        is_high = vol.used_pct >= 80.0

        if is_full:
            bar_col = p["critical"]
            border_col = p["primary"] if self._selected else p["critical"]
            bg_col = p["danger_bg"]
        elif self._selected:
            bar_col = p["warning"] if is_high else p["primary"]
            border_col = p["primary"]
            bg_col = p["primary_soft"]
        else:
            bar_col = p["warning"] if is_high else p["accent"]
            border_col = p["border"]
            bg_col = p["input_bg"]

        border_w = 2 if self._selected else 1
        self.setStyleSheet(
            f"_DriveCardWidget {{ background-color: {bg_col}; "
            f"border: {border_w}px solid {border_col}; border-radius: 10px; }}"
        )

        icon_color = p["critical"] if is_full else (p["accent"] if vol.is_removable else p["primary"])
        self._icon_lbl.setPixmap(make_pixmap("disk", icon_color, 16))
        self._usage_lbl.setStyleSheet(f"color:{p['text_muted']}; font-size:11px; border:none; background:transparent;")
        self._free_lbl.setStyleSheet(
            f"color:{p['critical'] if is_full else p['text']}; font-size:11px; font-weight:600; border:none; background:transparent;"
        )
        self._fs_lbl.setStyleSheet(f"color:{p['text_muted']}; font-size:10px; border:none; background:transparent;")
        self._letter_lbl.setStyleSheet(f"color:{p['text']}; font-size:15px; font-weight:800; border:none; background:transparent;")
        self._label_lbl.setStyleSheet(f"color:{p['text']}; font-size:12px; font-weight:600; border:none; background:transparent;")

        badge_color = p["accent"] if vol.is_removable else p["primary"]
        badge_bg = p["accent_soft"] if vol.is_removable else p["primary_soft"]
        self._badge_lbl.setStyleSheet(
            f"background:{badge_bg}; color:{badge_color}; border:1px solid {badge_color}; "
            "border-radius:6px; padding:1px 6px; font-size:9px; font-weight:700;"
        )
        self._sys_badge.setStyleSheet(
            f"background:{p['healthy_soft']}; color:{p['healthy']}; border:1px solid {p['healthy']}; "
            "border-radius:6px; padding:1px 5px; font-size:9px; font-weight:700;"
        )
        self._full_warn_lbl.setStyleSheet(
            f"background:{p['critical_soft']}; color:{p['critical']}; border:1px solid {p['critical']}; "
            "border-radius:6px; padding:1px 6px; font-size:9px; font-weight:700;"
        )
        self._bar.setStyleSheet(
            f"QProgressBar {{ background:{p['card']}; border:1px solid {p['border']}; border-radius:3px; }}"
            f"QProgressBar::chunk {{ background:{bar_col}; border-radius:2px; }}"
        )

    def mousePressEvent(self, event: QMouseEvent | None) -> None:
        if event is not None and event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit(self.volume.letter)
        super().mousePressEvent(event)


class StorageAppsTabWidget(QWidget):
    """Live Drives, Disk Space Category Analyzer, and Installed Applications tab."""

    def __init__(self, translator: Translator, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = "light" if theme == "light" else "dark"
        self._hw: HardwareScanResult | None = None
        self._is_demo = False
        self._volumes: list[DriveVolumeInfo] = []
        self._drive_cards: dict[str, _DriveCardWidget] = {}
        self._selected_drive: str = ""
        self._analysis_cache: dict[str, DiskSpaceAnalysis] = {}
        self._active_worker: DiskSpaceScanWorker | None = None
        self._scanning_drive: str = ""
        self._installed_apps: list[InstalledAppInfo] = []
        self._apps_loaded = False
        self._last_drive_mask: int = 0
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)
        self._mono_font = QFont("Consolas", 10)

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(3000)
        self._poll_timer.timeout.connect(self._check_drive_mask_poll)

        self._build_ui()
        self.retranslate_ui()
        self.apply_theme(self._theme)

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
        lay.setContentsMargins(0, 0, 6, 10)
        lay.setSpacing(12)

        # 1. Live Drives Card
        drives_card = QFrame()
        drives_card.setProperty("card", True)
        dl = QVBoxLayout(drives_card)
        dl.setContentsMargins(16, 12, 16, 14)
        dl.setSpacing(10)

        dh = QHBoxLayout()
        dh.setSpacing(7)
        self.drives_icon_lbl = QLabel()
        self.drives_icon_lbl.setFixedSize(16, 16)
        self.drives_title_lbl = QLabel()
        self.drives_title_lbl.setObjectName("sectionTitle")
        self.drives_count_badge = QLabel("0")
        self.drives_count_badge.setObjectName("badgePill")
        self.refresh_drives_btn = QPushButton()
        self.refresh_drives_btn.setIconSize(QSize(13, 13))
        self.refresh_drives_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_drives_btn.clicked.connect(self.refresh_drives)
        dh.addWidget(self.drives_icon_lbl)
        dh.addWidget(self.drives_title_lbl)
        dh.addWidget(self.drives_count_badge)
        dh.addStretch(1)
        dh.addWidget(self.refresh_drives_btn)
        dl.addLayout(dh)

        self.drives_grid = QGridLayout()
        self.drives_grid.setSpacing(10)
        dl.addLayout(self.drives_grid)

        self.drives_empty_lbl = QLabel()
        self.drives_empty_lbl.setObjectName("mutedLabel")
        self.drives_empty_lbl.setVisible(False)
        dl.addWidget(self.drives_empty_lbl)
        lay.addWidget(drives_card)

        # 2. Disk Space & Category Analysis Card
        space_card = QFrame()
        space_card.setProperty("card", True)
        sl = QVBoxLayout(space_card)
        sl.setContentsMargins(16, 12, 16, 14)
        sl.setSpacing(10)

        sh = QHBoxLayout()
        sh.setSpacing(8)
        self.space_icon_lbl = QLabel()
        self.space_icon_lbl.setFixedSize(16, 16)
        self.space_title_lbl = QLabel()
        self.space_title_lbl.setObjectName("sectionTitle")
        self.selected_drive_badge = QLabel("—")
        self.selected_drive_badge.setObjectName("badgePill")

        self.show_win_cb = QCheckBox()
        self.show_win_cb.setChecked(True)
        self.show_win_cb.toggled.connect(self._render_space_analysis)

        self.analyze_btn = QPushButton()
        self.analyze_btn.setProperty("variant", "primary")
        self.analyze_btn.setIconSize(QSize(13, 13))
        self.analyze_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.analyze_btn.clicked.connect(self._start_space_scan)

        self.stop_scan_btn = QPushButton()
        self.stop_scan_btn.setIconSize(QSize(13, 13))
        self.stop_scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.stop_scan_btn.setEnabled(False)
        self.stop_scan_btn.clicked.connect(self._cancel_space_scan)

        sh.addWidget(self.space_icon_lbl)
        sh.addWidget(self.space_title_lbl)
        sh.addWidget(self.selected_drive_badge)
        sh.addStretch(1)
        sh.addWidget(self.show_win_cb)
        sh.addWidget(self.analyze_btn)
        sh.addWidget(self.stop_scan_btn)
        sl.addLayout(sh)

        self.scan_status_lbl = QLabel()
        self.scan_status_lbl.setObjectName("mutedLabel")
        sl.addWidget(self.scan_status_lbl)

        chart_row = QHBoxLayout()
        chart_row.setSpacing(18)
        self.donut = DonutChartWidget()
        chart_row.addWidget(self.donut, 0, Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignHCenter)

        cats_wrap = QWidget()
        self.cats_layout = QVBoxLayout(cats_wrap)
        self.cats_layout.setContentsMargins(0, 4, 0, 4)
        self.cats_layout.setSpacing(7)
        chart_row.addWidget(cats_wrap, 1)
        sl.addLayout(chart_row)

        self.folders_title_lbl = QLabel()
        self.folders_title_lbl.setObjectName("kpiLabel")
        self.folders_hint_lbl = QLabel()
        self.folders_hint_lbl.setObjectName("mutedLabel")
        self.folders_hint_lbl.setStyleSheet("font-size: 11px;")
        fh = QHBoxLayout()
        fh.addWidget(self.folders_title_lbl)
        fh.addStretch(1)
        fh.addWidget(self.folders_hint_lbl)
        sl.addLayout(fh)

        self.folders_table = QTableWidget()
        self.folders_table.setColumnCount(4)
        self.folders_table.setAlternatingRowColors(True)
        self.folders_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.folders_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.folders_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.folders_table.verticalHeader().setVisible(False)
        self.folders_table.verticalHeader().setDefaultSectionSize(30)
        self.folders_table.setShowGrid(False)
        self.folders_table.setSortingEnabled(False)
        self.folders_table.setMinimumHeight(140)
        self.folders_table.setMaximumHeight(280)
        self.folders_table.cellDoubleClicked.connect(self._on_folder_double_clicked)
        sl.addWidget(self.folders_table)
        lay.addWidget(space_card)

        # 3. Installed Applications Card
        apps_card = QFrame()
        apps_card.setProperty("card", True)
        al = QVBoxLayout(apps_card)
        al.setContentsMargins(16, 12, 16, 14)
        al.setSpacing(10)

        ah = QHBoxLayout()
        ah.setSpacing(8)
        self.apps_icon_lbl = QLabel()
        self.apps_icon_lbl.setFixedSize(16, 16)
        self.apps_title_lbl = QLabel()
        self.apps_title_lbl.setObjectName("sectionTitle")
        self.apps_summary_badge = QLabel()
        self.apps_summary_badge.setObjectName("badgePill")
        ah.addWidget(self.apps_icon_lbl)
        ah.addWidget(self.apps_title_lbl)
        ah.addWidget(self.apps_summary_badge)
        ah.addStretch(1)
        al.addLayout(ah)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)
        self.apps_search_edit = QLineEdit()
        self.apps_search_edit.setClearButtonEnabled(True)
        self.apps_search_edit.textChanged.connect(self._render_apps_table)

        self.apps_drive_combo = QComboBox()
        self.apps_drive_combo.setMinimumWidth(130)
        self.apps_drive_combo.currentIndexChanged.connect(self._render_apps_table)

        self.refresh_apps_btn = QPushButton()
        self.refresh_apps_btn.setIconSize(QSize(13, 13))
        self.refresh_apps_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_apps_btn.clicked.connect(self._reload_apps)

        filter_row.addWidget(self.apps_search_edit, 1)
        filter_row.addWidget(self.apps_drive_combo)
        filter_row.addWidget(self.refresh_apps_btn)
        al.addLayout(filter_row)

        self.apps_table = QTableWidget()
        self.apps_table.setColumnCount(5)
        self.apps_table.setAlternatingRowColors(True)
        self.apps_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.apps_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.apps_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.apps_table.verticalHeader().setVisible(False)
        self.apps_table.verticalHeader().setDefaultSectionSize(30)
        self.apps_table.setShowGrid(False)
        self.apps_table.setSortingEnabled(True)
        self.apps_table.setMinimumHeight(240)
        self.apps_table.setMaximumHeight(420)
        al.addWidget(self.apps_table)
        lay.addWidget(apps_card)

        scroll.setWidget(page)
        outer.addWidget(scroll)

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        if not self._is_demo:
            self._last_drive_mask = get_logical_drive_mask()
            if not self._poll_timer.isActive():
                self._poll_timer.start()

    def hideEvent(self, event: Any) -> None:
        if self._poll_timer.isActive():
            self._poll_timer.stop()
        super().hideEvent(event)

    def set_data(self, hw: HardwareScanResult | None, is_demo: bool = False) -> None:
        mode_changed = is_demo != self._is_demo
        self._hw = hw
        self._is_demo = is_demo
        if mode_changed:
            self._cancel_space_scan()
            self._analysis_cache.clear()
            self._apps_loaded = False
            if is_demo:
                self._poll_timer.stop()
            elif self.isVisible():
                self._last_drive_mask = get_logical_drive_mask()
                self._poll_timer.start()

        self.refresh_drives()
        if is_demo or not self._apps_loaded:
            self._reload_apps()

    def refresh_drives(self) -> None:
        """Re-enumerate fixed and USB drives and update selectable drive cards."""
        self._volumes = list_drive_volumes_safe(hw=self._hw, is_demo=self._is_demo)
        if not self._is_demo:
            self._last_drive_mask = get_logical_drive_mask()

        valid_letters = {v.letter for v in self._volumes}
        if self._selected_drive not in valid_letters:
            self._selected_drive = self._volumes[0].letter if self._volumes else ""

        # If a scan is running on a drive that disappeared, cancel immediately.
        if self._active_worker is not None and self._scanning_drive and self._scanning_drive not in valid_letters:
            self._cancel_space_scan()
            self._analysis_cache.pop(self._scanning_drive, None)

        self._rebuild_drive_cards()
        self._update_selected_drive_badge()
        self._populate_drive_filter_combo()

        if self._is_demo and self._selected_drive and self._selected_drive not in self._analysis_cache:
            self._analysis_cache[self._selected_drive] = generate_demo_space_analysis(self._selected_drive)
        self._render_space_analysis()

    def on_device_change(self) -> None:
        """Handle WM_DEVICECHANGE (USB plug/unplug) safely."""
        if self._is_demo:
            return
        prev_letters = {v.letter for v in self._volumes}
        new_vols = list_drive_volumes_safe(hw=self._hw, is_demo=False)
        new_letters = {v.letter for v in new_vols}

        # Drop cached analysis for any removed drives.
        removed = prev_letters - new_letters
        for letter in removed:
            self._analysis_cache.pop(letter, None)

        if self._active_worker is not None and self._scanning_drive in removed:
            self._cancel_space_scan()

        self._volumes = new_vols
        self._last_drive_mask = get_logical_drive_mask()

        if self._selected_drive not in new_letters:
            self._selected_drive = self._volumes[0].letter if self._volumes else ""

        self._rebuild_drive_cards()
        self._update_selected_drive_badge()
        self._populate_drive_filter_combo()
        self._render_space_analysis()

    def _check_drive_mask_poll(self) -> None:
        if self._is_demo or not self.isVisible():
            return
        current = get_logical_drive_mask()
        if current != self._last_drive_mask:
            self._last_drive_mask = current
            self.on_device_change()

    def _rebuild_drive_cards(self) -> None:
        while self.drives_grid.count():
            item = self.drives_grid.takeAt(0)
            w = item.widget() if item is not None else None
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        self._drive_cards.clear()

        self.drives_count_badge.setText(str(len(self._volumes)))
        self.drives_empty_lbl.setVisible(not self._volumes)

        cols = 3
        for idx, vol in enumerate(self._volumes):
            card = _DriveCardWidget(vol, self._tr)
            card.set_selected(vol.letter == self._selected_drive)
            card.apply_theme(self._theme)
            card.clicked.connect(self._on_drive_selected)
            self.drives_grid.addWidget(card, idx // cols, idx % cols)
            self._drive_cards[vol.letter] = card

        for col in range(cols):
            self.drives_grid.setColumnStretch(col, 1 if col < max(1, min(cols, len(self._volumes))) else 0)

    def _on_drive_selected(self, letter: str) -> None:
        if letter == self._selected_drive:
            return
        self._selected_drive = letter
        for ltr, card in self._drive_cards.items():
            card.set_selected(ltr == letter)
        self._update_selected_drive_badge()
        if self._is_demo and letter not in self._analysis_cache:
            self._analysis_cache[letter] = generate_demo_space_analysis(letter)
        self._render_space_analysis()

    def _update_selected_drive_badge(self) -> None:
        vol = next((v for v in self._volumes if v.letter == self._selected_drive), None)
        if vol is None:
            self.selected_drive_badge.setText("—")
            self.analyze_btn.setEnabled(False)
            return
        lbl = vol.label or (
            self._tr.t("storage.usb_drive") if vol.is_removable else self._tr.t("storage.local_disk")
        )
        self.selected_drive_badge.setText(f"{vol.letter}: — {lbl}")
        self.analyze_btn.setEnabled(self._active_worker is None)

    def _start_space_scan(self) -> None:
        if not self._selected_drive or self._active_worker is not None:
            return
        if self._is_demo:
            self._analysis_cache[self._selected_drive] = generate_demo_space_analysis(self._selected_drive)
            self._render_space_analysis()
            return

        drive = self._selected_drive
        worker = DiskSpaceScanWorker(drive_letter=drive, parent=self)
        self._active_worker = worker
        self._scanning_drive = drive
        self.analyze_btn.setEnabled(False)
        self.stop_scan_btn.setEnabled(True)
        self.scan_status_lbl.setText(self._tr.t("storage.scan_starting", drive=f"{drive}:"))

        worker.progress_updated.connect(self._on_scan_progress)
        worker.scan_finished.connect(self._on_scan_finished)
        worker.start()

    def _cancel_space_scan(self) -> None:
        if self._active_worker is not None:
            worker = self._active_worker
            worker.cancel()
            worker.wait(1200)
            self._active_worker = None
            self._scanning_drive = ""
            self.stop_scan_btn.setEnabled(False)
            self.analyze_btn.setEnabled(bool(self._selected_drive))
            self.scan_status_lbl.setText(self._tr.t("storage.scan_cancelled"))

    def _on_scan_progress(self, files: int, bytes_scanned: int) -> None:
        self.scan_status_lbl.setText(
            self._tr.t(
                "storage.scan_progress",
                drive=f"{self._scanning_drive}:",
                files=f"{files:,}",
                size=format_bytes(bytes_scanned),
            )
        )

    def _on_scan_finished(self, result: object) -> None:
        self._active_worker = None
        self.stop_scan_btn.setEnabled(False)
        self.analyze_btn.setEnabled(bool(self._selected_drive))

        if not isinstance(result, DiskSpaceAnalysis):
            return
        self._scanning_drive = ""
        if result.error:
            self.scan_status_lbl.setText(result.error)
            return
        if result.cancelled:
            self.scan_status_lbl.setText(self._tr.t("storage.scan_cancelled"))
            if result.total_files > 0:
                self._analysis_cache[result.drive_letter] = result
                self._render_space_analysis()
            return

        self._analysis_cache[result.drive_letter] = result
        self._render_space_analysis()

    def _clear_categories_layout(self) -> None:
        while self.cats_layout.count():
            item = self.cats_layout.takeAt(0)
            w = item.widget() if item is not None else None
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()
            sub = item.layout() if item is not None else None
            if sub is not None:
                while sub.count():
                    si = sub.takeAt(0)
                    sw = si.widget() if si is not None else None
                    if sw is not None:
                        sw.hide()
                        sw.setParent(None)
                        sw.deleteLater()

    def _render_space_analysis(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)
        analysis = self._analysis_cache.get(self._selected_drive)
        show_win = self.show_win_cb.isChecked()
        self._clear_categories_layout()

        if analysis is None:
            self.donut.set_data([], "—", tr.t("storage.not_scanned"))
            if self._active_worker is None:
                self.scan_status_lbl.setText(tr.t("storage.scan_prompt"))
            hint = QLabel(tr.t("storage.scan_empty_hint"))
            hint.setObjectName("mutedLabel")
            hint.setWordWrap(True)
            self.cats_layout.addWidget(hint)
            self.cats_layout.addStretch(1)
            self.folders_table.setRowCount(0)
            return

        cats: list[StorageCategoryItem] = [
            c for c in analysis.categories if (show_win or not c.is_windows_system)
        ]
        total_bytes = sum(c.bytes_used for c in cats)
        total_files = sum(c.file_count for c in cats)

        if self._active_worker is None:
            self.scan_status_lbl.setText(
                tr.t(
                    "storage.scan_summary",
                    drive=f"{analysis.drive_letter}:",
                    files=f"{total_files:,}",
                    size=format_bytes(total_bytes),
                )
            )

        segments = [
            (tr.t(f"storage.cat_{c.key}"), float(c.bytes_used), category_color(c.key, self._theme))
            for c in cats
            if c.bytes_used > 0
        ]
        self.donut.set_data(
            segments,
            format_bytes(total_bytes) if total_bytes > 0 else "0 B",
            tr.t("storage.donut_sub"),
        )

        for cat in cats:
            col = category_color(cat.key, self._theme)
            pct = (cat.bytes_used / float(total_bytes) * 100.0) if total_bytes > 0 else 0.0

            row_w = QWidget()
            rl = QVBoxLayout(row_w)
            rl.setContentsMargins(0, 0, 0, 0)
            rl.setSpacing(3)

            top = QHBoxLayout()
            top.setSpacing(7)
            dot = QLabel()
            dot.setFixedSize(9, 9)
            dot.setStyleSheet(f"background:{col}; border-radius:4px;")
            name_lbl = QLabel(tr.t(f"storage.cat_{cat.key}"))
            name_lbl.setStyleSheet("font-size: 12px; font-weight: 600;")
            val_lbl = QLabel(f"{format_bytes(cat.bytes_used)}  ({pct:.1f}%)")
            val_lbl.setStyleSheet(f"color:{p['text_muted']}; font-size: 11px;")
            val_lbl.setFont(self._mono_font)
            top.addWidget(dot)
            top.addWidget(name_lbl)
            top.addStretch(1)
            top.addWidget(val_lbl)
            rl.addLayout(top)

            bar = QProgressBar()
            bar.setRange(0, 1000)
            bar.setValue(int(round(pct * 10)))
            bar.setTextVisible(False)
            bar.setFixedHeight(6)
            bar.setStyleSheet(
                f"QProgressBar {{ background:{p['input_bg']}; border:none; border-radius:3px; }}"
                f"QProgressBar::chunk {{ background:{col}; border-radius:3px; }}"
            )
            rl.addWidget(bar)
            self.cats_layout.addWidget(row_w)

        if not cats:
            empty_c = QLabel(tr.t("storage.no_categories"))
            empty_c.setObjectName("mutedLabel")
            self.cats_layout.addWidget(empty_c)
        self.cats_layout.addStretch(1)

        folders: list[FolderUsageItem] = (
            analysis.top_folders_all if show_win else analysis.top_folders_non_windows
        )
        self.folders_table.setRowCount(len(folders))
        for row, fld in enumerate(folders):
            name_i = QTableWidgetItem(fld.name)
            name_i.setFont(self._bold_font)
            name_i.setData(Qt.ItemDataRole.UserRole, fld.path)
            path_i = QTableWidgetItem(fld.path)
            path_i.setForeground(QColor(p["text_muted"]))
            path_i.setData(Qt.ItemDataRole.UserRole, fld.path)
            size_i = _NumericTableItem(format_bytes(fld.bytes_used), fld.bytes_used)
            size_i.setFont(self._mono_font)
            size_i.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            type_txt = tr.t("storage.folder_system") if fld.is_windows_system else tr.t("storage.folder_user")
            type_i = QTableWidgetItem(type_txt)
            type_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            type_i.setForeground(QColor(p["warning"] if fld.is_windows_system else p["accent"]))

            self.folders_table.setItem(row, 0, name_i)
            self.folders_table.setItem(row, 1, path_i)
            self.folders_table.setItem(row, 2, size_i)
            self.folders_table.setItem(row, 3, type_i)

        self.folders_table.resizeColumnsToContents()
        hdr = self.folders_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)

    def _on_folder_double_clicked(self, row: int, _col: int) -> None:
        item = self.folders_table.item(row, 0)
        if item is None:
            return
        path = str(item.data(Qt.ItemDataRole.UserRole) or "")
        if path and os.path.exists(path):
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def _reload_apps(self) -> None:
        if self._is_demo:
            self._installed_apps = generate_demo_installed_apps()
        else:
            self._installed_apps = list_installed_apps()
        self._apps_loaded = True
        self._populate_drive_filter_combo()
        self._render_apps_table()

    def _populate_drive_filter_combo(self) -> None:
        prev_data = self.apps_drive_combo.currentData()
        letters = sorted(
            {v.letter for v in self._volumes if v.letter}
            | {a.drive_letter for a in self._installed_apps if a.drive_letter}
        )
        self.apps_drive_combo.blockSignals(True)
        self.apps_drive_combo.clear()
        self.apps_drive_combo.addItem(self._tr.t("storage.all_drives"), "")
        for ltr in letters:
            self.apps_drive_combo.addItem(f"{ltr}:", ltr)
        if prev_data:
            idx = self.apps_drive_combo.findData(prev_data)
            if idx >= 0:
                self.apps_drive_combo.setCurrentIndex(idx)
        self.apps_drive_combo.blockSignals(False)

    def _render_apps_table(self) -> None:
        query = self.apps_search_edit.text().strip().lower()
        drive_filter = str(self.apps_drive_combo.currentData() or "")
        p = get_palette(self._theme)

        filtered: list[InstalledAppInfo] = []
        for app in self._installed_apps:
            if drive_filter and app.drive_letter != drive_filter:
                continue
            if query and query not in app.name.lower() and query not in app.publisher.lower():
                continue
            filtered.append(app)

        total_known = sum(a.size_bytes for a in filtered if a.size_bytes > 0)
        self.apps_summary_badge.setText(
            self._tr.t(
                "storage.apps_summary",
                count=len(filtered),
                size=format_bytes(total_known),
            )
        )

        sorting = self.apps_table.isSortingEnabled()
        self.apps_table.setSortingEnabled(False)
        self.apps_table.setRowCount(len(filtered))

        for row, app in enumerate(filtered):
            name_i = QTableWidgetItem(app.name)
            name_i.setFont(self._bold_font)
            if app.install_location:
                name_i.setToolTip(app.install_location)

            pub_i = QTableWidgetItem(app.publisher or "—")
            pub_i.setForeground(QColor(p["text_muted"]))

            ver_i = QTableWidgetItem(app.version or "—")
            ver_i.setFont(self._mono_font)
            ver_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            drv_i = QTableWidgetItem(f"{app.drive_letter}:" if app.drive_letter else "—")
            drv_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if app.drive_letter:
                drv_i.setForeground(QColor(p["accent"]))
                drv_i.setFont(self._bold_font)

            size_txt = format_bytes(app.size_bytes) if app.size_bytes > 0 else "—"
            size_i = _NumericTableItem(size_txt, app.size_bytes)
            size_i.setFont(self._mono_font)
            size_i.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            self.apps_table.setItem(row, 0, name_i)
            self.apps_table.setItem(row, 1, pub_i)
            self.apps_table.setItem(row, 2, ver_i)
            self.apps_table.setItem(row, 3, drv_i)
            self.apps_table.setItem(row, 4, size_i)

        self.apps_table.resizeColumnsToContents()
        hdr = self.apps_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.apps_table.setSortingEnabled(sorting)

    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        p = get_palette(self._theme)

        self.drives_icon_lbl.setPixmap(make_pixmap("disk", p["primary"], 16))
        self.space_icon_lbl.setPixmap(make_pixmap("cluster", p["accent"], 16))
        self.apps_icon_lbl.setPixmap(make_pixmap("folder", p["primary"], 16))

        self.refresh_drives_btn.setIcon(make_icon("scan", p["text"], 13))
        self.refresh_apps_btn.setIcon(make_icon("scan", p["text"], 13))
        self.analyze_btn.setIcon(make_icon("play", "#ffffff", 13))
        self.stop_scan_btn.setIcon(make_icon("x", p["critical"], 13))

        pill_style = (
            f"background:{p['primary_soft']}; color:{p['primary']}; "
            f"border:1px solid {p['primary']}; border-radius:10px; "
            "padding:2px 9px; font-size:11px; font-weight:700;"
        )
        accent_pill = (
            f"background:{p['accent_soft']}; color:{p['accent']}; "
            f"border:1px solid {p['accent']}; border-radius:10px; "
            "padding:2px 9px; font-size:11px; font-weight:700;"
        )
        self.drives_count_badge.setStyleSheet(pill_style)
        self.selected_drive_badge.setStyleSheet(accent_pill)
        self.apps_summary_badge.setStyleSheet(pill_style)

        self.donut.set_theme_colors(p["input_bg"], p["text"], p["text_muted"])
        for card in self._drive_cards.values():
            card.apply_theme(self._theme)

        self._render_space_analysis()
        self._render_apps_table()

    def retranslate_ui(self) -> None:
        tr = self._tr
        self.drives_title_lbl.setText(tr.t("storage.section_drives"))
        self.refresh_drives_btn.setText(tr.t("storage.refresh"))
        self.drives_empty_lbl.setText(tr.t("storage.no_drives"))

        self.space_title_lbl.setText(tr.t("storage.section_space"))
        self.show_win_cb.setText(tr.t("storage.show_windows").replace("&", "&&"))
        self.analyze_btn.setText(tr.t("storage.analyze"))
        self.stop_scan_btn.setText(tr.t("storage.stop"))

        self.folders_title_lbl.setText(tr.t("storage.top_folders"))
        self.folders_hint_lbl.setText(tr.t("storage.double_click_open"))
        self.folders_table.setHorizontalHeaderLabels([
            tr.t("storage.col_folder"),
            tr.t("storage.col_path"),
            tr.t("storage.col_size"),
            tr.t("storage.col_type"),
        ])

        self.apps_title_lbl.setText(tr.t("storage.section_apps"))
        self.apps_search_edit.setPlaceholderText(tr.t("storage.search_apps"))
        self.refresh_apps_btn.setText(tr.t("storage.refresh"))
        self.apps_table.setHorizontalHeaderLabels([
            tr.t("storage.col_app"),
            tr.t("storage.col_publisher"),
            tr.t("storage.col_version"),
            tr.t("storage.col_drive"),
            tr.t("storage.col_size"),
        ])

        self._populate_drive_filter_combo()
        self._update_selected_drive_badge()
        self._rebuild_drive_cards()
        self._render_space_analysis()
        self._render_apps_table()

    def shutdown(self) -> None:
        if self._poll_timer.isActive():
            self._poll_timer.stop()
        if self._active_worker is not None:
            self._active_worker.cancel()
            self._active_worker.wait(1500)
            self._active_worker = None
            self._scanning_drive = ""
