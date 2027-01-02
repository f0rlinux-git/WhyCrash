"""Dedicated read-only Ring 0 Kernel-Level Running Drivers view."""

from __future__ import annotations

import os
import subprocess
from typing import Any

from PyQt6.QtCore import QPoint, QSize, Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QColor, QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.i18n import Translator
from core.kernel_scanner import (
    KernelDriverInfo,
    KernelDriversScanWorker,
    build_virustotal_url,
    compute_file_sha256,
    generate_demo_kernel_drivers,
)
from ui.icons import make_icon, make_pixmap
from ui.styles import FlowLayout, get_palette

_CATEGORY_ORDER = (
    "all",
    "alerts",
    "anticheat",
    "hardware_oc",
    "security",
    "virtualization",
    "network_vpn",
    "driver_hw",
    "third_party",
    "microsoft",
)


class KernelDriversTabWidget(QWidget):
    """Full-height, read-only inspector for active Ring 0 kernel-mode (.sys) drivers."""

    search_events_requested = pyqtSignal(str)

    def __init__(self, translator: Translator, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = "light" if theme == "light" else "dark"
        self._is_demo = False
        self._drivers: list[KernelDriverInfo] = []
        self._filtered: list[KernelDriverInfo] = []
        self._worker: KernelDriversScanWorker | None = None
        self._mono_font = QFont("Consolas", 10)
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)

        self._build_ui()
        self.retranslate_ui()
        self.apply_theme(self._theme)

    def _tx(self, key: str, fallback: str, **kwargs: Any) -> str:
        val = self._tr.t(key, **kwargs)
        if val == key:
            return fallback.format(**kwargs) if kwargs else fallback
        return val

    def _build_kpi_card(self) -> tuple[QFrame, QLabel, QLabel]:
        card = QFrame()
        card.setProperty("card", True)
        card.setMinimumWidth(115)
        card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(12, 8, 12, 8)
        lay.setSpacing(2)
        val_lbl = QLabel("0")
        val_lbl.setStyleSheet("font-size: 20px; font-weight: 800; border: none; background: transparent;")
        lbl = QLabel()
        lbl.setWordWrap(True)
        lbl.setStyleSheet("font-size: 11px; font-weight: 600; border: none; background: transparent;")
        lay.addWidget(val_lbl)
        lay.addWidget(lbl)
        return card, val_lbl, lbl

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(10)

        # 1. KPI Summary Row (5 compact responsive cards)
        kpi_row = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
        self.kpi_tp_card, self.kpi_tp_val, self.kpi_tp_lbl = self._build_kpi_card()
        self.kpi_ac_card, self.kpi_ac_val, self.kpi_ac_lbl = self._build_kpi_card()
        self.kpi_alerts_card, self.kpi_alerts_val, self.kpi_alerts_lbl = self._build_kpi_card()
        self.kpi_lol_card, self.kpi_lol_val, self.kpi_lol_lbl = self._build_kpi_card()
        self.kpi_total_card, self.kpi_total_val, self.kpi_total_lbl = self._build_kpi_card()
        for c in (
            self.kpi_tp_card,
            self.kpi_ac_card,
            self.kpi_alerts_card,
            self.kpi_lol_card,
            self.kpi_total_card,
        ):
            kpi_row.addWidget(c)
        root.addLayout(kpi_row)

        # 2. Main Drivers Card
        card = QFrame()
        card.setProperty("card", True)
        clay = QVBoxLayout(card)
        clay.setContentsMargins(12, 10, 12, 10)
        clay.setSpacing(8)

        # Toolbar row (responsive wrap)
        bar = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
        self.title_icon_lbl = QLabel()
        self.title_icon_lbl.setFixedSize(16, 16)
        self.search_edit = QLineEdit()
        self.search_edit.setMinimumWidth(140)
        self.search_edit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._apply_filters)

        self.category_combo = QComboBox()
        self.category_combo.setMinimumWidth(125)
        for cat in _CATEGORY_ORDER:
            self.category_combo.addItem("", cat)
        self.category_combo.currentIndexChanged.connect(self._apply_filters)

        self.hide_ms_chk = QCheckBox()
        self.hide_ms_chk.setChecked(True)
        self.hide_ms_chk.toggled.connect(self._apply_filters)

        self.count_lbl = QLabel()

        self.refresh_btn = QPushButton()
        self.refresh_btn.setIconSize(QSize(13, 13))
        self.refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_btn.clicked.connect(self.refresh)

        bar.addWidget(self.title_icon_lbl)
        bar.addWidget(self.search_edit)
        bar.addWidget(self.category_combo)
        bar.addWidget(self.hide_ms_chk)
        bar.addWidget(self.count_lbl)
        bar.addWidget(self.refresh_btn)
        clay.addLayout(bar)

        # Full-height drivers table
        self.kernel_table = QTableWidget()
        self.kernel_table.setMinimumWidth(0)
        self.kernel_table.setColumnCount(7)
        self.kernel_table.setAlternatingRowColors(True)
        self.kernel_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.kernel_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.kernel_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.kernel_table.verticalHeader().setVisible(False)
        self.kernel_table.verticalHeader().setDefaultSectionSize(30)
        self.kernel_table.setShowGrid(False)
        self.kernel_table.setWordWrap(False)
        self.kernel_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.kernel_table.customContextMenuRequested.connect(self._on_context_menu)
        self.kernel_table.cellDoubleClicked.connect(self._on_double_clicked)
        self.kernel_table.itemSelectionChanged.connect(self._update_detail_bar)
        clay.addWidget(self.kernel_table, 1)

        # Bottom selected-driver action bar (responsive wrap)
        self.detail_bar = QFrame()
        self.detail_bar.setObjectName("kernelDetailBar")
        dlay = QVBoxLayout(self.detail_bar)
        dlay.setContentsMargins(10, 8, 10, 8)
        dlay.setSpacing(6)

        info_col = QVBoxLayout()
        info_col.setSpacing(2)
        self.detail_title_lbl = QLabel()
        self.detail_title_lbl.setWordWrap(True)
        self.detail_title_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.detail_path_lbl = QLabel()
        self.detail_path_lbl.setFont(self._mono_font)
        self.detail_path_lbl.setWordWrap(True)
        self.detail_path_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.detail_path_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        info_col.addWidget(self.detail_title_lbl)
        info_col.addWidget(self.detail_path_lbl)
        dlay.addLayout(info_col)

        dbtn_flow = FlowLayout(margin=0, h_spacing=6, v_spacing=6)
        self.open_loc_btn = QPushButton()
        self.open_loc_btn.setProperty("variant", "primary")
        self.open_loc_btn.setIconSize(QSize(13, 13))
        self.open_loc_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_loc_btn.clicked.connect(self._on_open_selected)

        self.copy_path_btn = QPushButton()
        self.copy_path_btn.setIconSize(QSize(13, 13))
        self.copy_path_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_path_btn.clicked.connect(self._on_copy_selected)

        self.copy_sha256_btn = QPushButton()
        self.copy_sha256_btn.setIconSize(QSize(13, 13))
        self.copy_sha256_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_sha256_btn.clicked.connect(self._on_copy_sha256_selected)

        self.virustotal_btn = QPushButton()
        self.virustotal_btn.setIconSize(QSize(13, 13))
        self.virustotal_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.virustotal_btn.clicked.connect(self._on_virustotal_selected)

        self.search_evts_btn = QPushButton()
        self.search_evts_btn.setIconSize(QSize(13, 13))
        self.search_evts_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.search_evts_btn.clicked.connect(self._on_search_events_selected)

        dbtn_flow.addWidget(self.open_loc_btn)
        dbtn_flow.addWidget(self.copy_path_btn)
        dbtn_flow.addWidget(self.copy_sha256_btn)
        dbtn_flow.addWidget(self.virustotal_btn)
        dbtn_flow.addWidget(self.search_evts_btn)
        dlay.addLayout(dbtn_flow)
        clay.addWidget(self.detail_bar)

        self.readonly_hint_lbl = QLabel()
        self.readonly_hint_lbl.setWordWrap(True)
        self.readonly_hint_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        clay.addWidget(self.readonly_hint_lbl)

        root.addWidget(card, 1)

    def _category_label(self, category: str) -> str:
        key_map = {
            "all": ("kernel.filter_all", "All Categories"),
            "alerts": ("kernel.filter_alerts", "Alerts / BYOVD"),
            "anticheat": ("kernel.cat_anticheat", "Anti-Cheat"),
            "security": ("kernel.cat_security", "Security / AV"),
            "hardware_oc": ("kernel.cat_hardware_oc", "OC / RGB / Sensor"),
            "virtualization": ("kernel.cat_virtualization", "Virtualization"),
            "network_vpn": ("kernel.cat_network_vpn", "VPN / Network"),
            "driver_hw": ("kernel.cat_driver_hw", "Hardware Driver"),
            "microsoft": ("kernel.cat_microsoft", "Microsoft"),
            "third_party": ("kernel.cat_third_party", "3rd-Party"),
        }
        k, fb = key_map.get(category, ("kernel.cat_third_party", "3rd-Party"))
        return self._tx(k, fb)

    def _format_uptime(self, seconds: int) -> str:
        secs = max(0, int(seconds))
        days, rem = divmod(secs, 86400)
        hours, rem = divmod(rem, 3600)
        mins = rem // 60
        ud = self._tx("kernel.unit_d", "d")
        uh = self._tx("kernel.unit_h", "h")
        um = self._tx("kernel.unit_m", "m")
        if days > 0:
            return f"{days}{ud} {hours}{uh}"
        if hours > 0:
            return f"{hours}{uh} {mins}{um}"
        return f"{max(1, mins)}{um}"

    def _risk_flag_note(self, flag: str) -> str:
        if flag == "unregistered_module":
            return self._tx(
                "kernel.flag_unregistered",
                "Loaded in kernel memory but missing from active SCM service list — investigate closely.",
            )
        if flag == "invalid_signature":
            return self._tx(
                "kernel.flag_invalid_sig",
                "Cryptographic signature verification failed — file may be modified or untrusted.",
            )
        if flag == "unsigned_driver":
            return self._tx(
                "kernel.flag_unsigned",
                "Driver has no valid embedded or Windows catalog digital signature.",
            )
        if flag == "unusual_path":
            return self._tx(
                "kernel.flag_unusual_path",
                "Unusual path (Temp/AppData/Users) — verify which software owns this driver.",
            )
        if flag == "missing_file":
            return self._tx(
                "kernel.flag_missing_file",
                "Driver file no longer exists on disk — could be a leftover or deleted module.",
            )
        if flag == "no_publisher":
            return self._tx(
                "kernel.flag_no_publisher",
                "No publisher metadata found outside System32 — check file location manually.",
            )
        return ""

    def _signature_label(self, status: str) -> str:
        if status == "signed":
            return self._tx("kernel.sig_signed", "Valid")
        if status == "unsigned":
            return self._tx("kernel.sig_unsigned", "Unsigned")
        if status == "invalid":
            return self._tx("kernel.sig_invalid", "Invalid")
        return "—"

    def _is_security_alert(self, drv: KernelDriverInfo) -> bool:
        return bool(
            drv.risk_flag
            or drv.is_unregistered
            or drv.signature_status in ("unsigned", "invalid")
        )

    def _runtime_label(self, drv: KernelDriverInfo) -> str:
        if drv.running_since_boot and drv.uptime_seconds:
            return self._tx(
                "kernel.since_boot",
                "Since boot · {uptime}",
                uptime=self._format_uptime(drv.uptime_seconds),
            )
        start_key_map = {
            "boot": ("kernel.start_boot", "Running (Boot)"),
            "system": ("kernel.start_system", "Running (System)"),
            "auto": ("kernel.start_auto", "Running (Auto)"),
            "manual": ("kernel.start_manual", "Running (On-demand)"),
        }
        sk, sfb = start_key_map.get(drv.start_type, ("kernel.start_unknown", "Running"))
        return self._tx(sk, sfb)

    def set_demo_mode(self, is_demo: bool) -> None:
        self._is_demo = bool(is_demo)
        self.refresh()

    def set_drivers(self, drivers: list[KernelDriverInfo]) -> None:
        self._drivers = list(drivers)
        self._apply_filters()

    def refresh(self) -> None:
        if self._is_demo:
            self.set_drivers(generate_demo_kernel_drivers())
            return
        if self._worker is not None and self._worker.isRunning():
            return
        self.refresh_btn.setEnabled(False)
        self._worker = KernelDriversScanWorker(demo_mode=False, parent=self)
        self._worker.finished_ok.connect(self._on_worker_done)
        self._worker.start()

    def _on_worker_done(self, drivers: list) -> None:
        self._worker = None
        self.refresh_btn.setEnabled(True)
        self.set_drivers(drivers)

    def _update_kpis(self) -> None:
        p = get_palette(self._theme)
        tp_cnt = sum(1 for d in self._drivers if not d.is_microsoft)
        ac_cnt = sum(1 for d in self._drivers if d.category == "anticheat")
        alert_cnt = sum(1 for d in self._drivers if self._is_security_alert(d))
        lol_cnt = sum(1 for d in self._drivers if d.is_loldriver)
        tot_cnt = len(self._drivers)

        self.kpi_tp_val.setText(str(tp_cnt))
        self.kpi_tp_val.setStyleSheet(f"font-size: 20px; font-weight: 800; color: {p['accent']}; border: none; background: transparent;")
        self.kpi_ac_val.setText(str(ac_cnt))
        self.kpi_ac_val.setStyleSheet(
            f"font-size: 20px; font-weight: 800; color: {p['primary'] if ac_cnt > 0 else p['healthy']}; border: none; background: transparent;"
        )
        self.kpi_alerts_val.setText(str(alert_cnt))
        self.kpi_alerts_val.setStyleSheet(
            f"font-size: 20px; font-weight: 800; color: {p['critical'] if alert_cnt > 0 else p['healthy']}; border: none; background: transparent;"
        )
        self.kpi_lol_val.setText(str(lol_cnt))
        self.kpi_lol_val.setStyleSheet(
            f"font-size: 20px; font-weight: 800; color: {p['warning'] if lol_cnt > 0 else p['healthy']}; border: none; background: transparent;"
        )
        self.kpi_total_val.setText(str(tot_cnt))
        self.kpi_total_val.setStyleSheet(f"font-size: 20px; font-weight: 800; color: {p['text']}; border: none; background: transparent;")

    def _apply_filters(self) -> None:
        p = get_palette(self._theme)
        query = self.search_edit.text().strip().lower()
        cat_filter = str(self.category_combo.currentData() or "all")
        hide_ms = self.hide_ms_chk.isChecked()

        filtered: list[KernelDriverInfo] = []
        for drv in self._drivers:
            if cat_filter == "alerts":
                if not (self._is_security_alert(drv) or drv.is_loldriver):
                    continue
            elif cat_filter != "all" and drv.category != cat_filter:
                continue
            if hide_ms and drv.is_microsoft and cat_filter not in ("microsoft", "alerts"):
                continue
            if query:
                blob = f"{drv.file_name} {drv.service_name} {drv.display_name} {drv.publisher} {drv.description} {drv.loldriver_note} {drv.file_path}".lower()
                if query not in blob:
                    continue
            filtered.append(drv)
        self._filtered = filtered

        self._update_kpis()
        tp_total = sum(1 for d in self._drivers if not d.is_microsoft)
        self.count_lbl.setText(
            self._tx(
                "kernel.count_label",
                "{shown} shown · {tp} 3rd-party / {total} total",
                shown=len(filtered),
                tp=tp_total,
                total=len(self._drivers),
            )
        )

        cat_colors = {
            "anticheat": p["critical"],
            "hardware_oc": p["warning"],
            "security": p["accent"],
            "virtualization": p["primary"],
            "network_vpn": p["primary"],
            "driver_hw": p["healthy"],
            "microsoft": p["text_muted"],
            "third_party": p["text"],
        }
        crit_flags = ("unregistered_module", "invalid_signature", "unsigned_driver", "unusual_path", "missing_file")

        self.kernel_table.setUpdatesEnabled(False)
        try:
            self.kernel_table.setRowCount(len(filtered))
            for row, drv in enumerate(filtered):
                flag_note = self._risk_flag_note(drv.risk_flag)
                lol_note = (
                    self._tx(
                        "kernel.loldriver_badge_note",
                        "Low-level hardware access driver ({name} / LOLDrivers) — normal if installed by your OC/RGB/monitoring app; verify otherwise.",
                        name=drv.loldriver_note or drv.file_name,
                    )
                    if drv.is_loldriver
                    else ""
                )
                prefix = "⚠ " if drv.risk_flag else ("ℹ " if drv.is_loldriver else "")
                name_i = QTableWidgetItem(f"{prefix}{drv.file_name}")
                name_i.setFont(self._bold_font)
                if drv.risk_flag in crit_flags:
                    name_i.setForeground(QColor(p["critical"]))
                elif drv.risk_flag == "no_publisher" or drv.is_loldriver:
                    name_i.setForeground(QColor(p["warning"]))
                tip_parts = []
                if flag_note:
                    tip_parts.append(f"⚠ {flag_note}")
                if lol_note:
                    tip_parts.append(f"ℹ {lol_note}")
                if drv.description:
                    tip_parts.append(drv.description)
                tip_parts.append(f"Service: {drv.service_name}")
                if drv.file_path:
                    tip_parts.append(drv.file_path)
                name_i.setToolTip("\n".join(tip_parts))

                cat_i = QTableWidgetItem(self._category_label(drv.category))
                cat_i.setForeground(QColor(cat_colors.get(drv.category, p["text"])))
                cat_i.setFont(self._bold_font)
                cat_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

                sig_i = QTableWidgetItem(self._signature_label(drv.signature_status))
                sig_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if drv.signature_status == "signed":
                    sig_i.setForeground(QColor(p["healthy"]))
                    sig_i.setFont(self._bold_font)
                elif drv.signature_status in ("unsigned", "invalid"):
                    sig_i.setForeground(QColor(p["critical"]))
                    sig_i.setFont(self._bold_font)
                else:
                    sig_i.setForeground(QColor(p["text_muted"]))

                owner_txt = drv.publisher if drv.publisher and drv.publisher != "—" else drv.description
                owner_i = QTableWidgetItem(owner_txt or "—")
                if drv.description and drv.description != owner_txt:
                    owner_i.setToolTip(f"{drv.publisher} — {drv.description}" if drv.publisher else drv.description)

                run_i = QTableWidgetItem(self._runtime_label(drv))
                date_i = QTableWidgetItem(drv.file_modified or "—")
                date_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

                path_i = QTableWidgetItem(drv.file_path or "—")
                path_i.setFont(self._mono_font)
                if drv.risk_flag in crit_flags:
                    path_i.setForeground(QColor(p["critical"]))
                elif drv.risk_flag == "no_publisher":
                    path_i.setForeground(QColor(p["warning"]))
                path_i.setToolTip(f"{flag_note}\n{drv.file_path}".strip() if flag_note else drv.file_path)

                self.kernel_table.setItem(row, 0, name_i)
                self.kernel_table.setItem(row, 1, cat_i)
                self.kernel_table.setItem(row, 2, sig_i)
                self.kernel_table.setItem(row, 3, owner_i)
                self.kernel_table.setItem(row, 4, run_i)
                self.kernel_table.setItem(row, 5, date_i)
                self.kernel_table.setItem(row, 6, path_i)

            self.kernel_table.resizeColumnsToContents()
            self.kernel_table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        finally:
            self.kernel_table.setUpdatesEnabled(True)
        self._update_detail_bar()

    def _selected_driver(self, row: int | None = None) -> KernelDriverInfo | None:
        idx = self.kernel_table.currentRow() if row is None else row
        if 0 <= idx < len(self._filtered):
            return self._filtered[idx]
        return None

    def _update_detail_bar(self) -> None:
        drv = self._selected_driver()
        has_drv = drv is not None
        has_path = has_drv and bool(drv.file_path if drv else False)
        self.open_loc_btn.setEnabled(has_path)
        self.copy_path_btn.setEnabled(has_path)
        self.copy_sha256_btn.setEnabled(has_path)
        self.virustotal_btn.setEnabled(has_path)
        self.search_evts_btn.setEnabled(has_drv and bool(drv.file_name if drv else False))

        if drv is None:
            self.detail_title_lbl.setText(
                self._tx("kernel.detail_empty", "Select a running driver to inspect its details and actions.")
            )
            self.detail_path_lbl.setText("")
            self.detail_path_lbl.setVisible(False)
            return

        svc_txt = self._tx("kernel.service_label", "Service: {name}", name=drv.service_name)
        desc = f" · {drv.description}" if drv.description else ""
        notes: list[str] = []
        flag_note = self._risk_flag_note(drv.risk_flag)
        if flag_note:
            notes.append(f"⚠ {flag_note}")
        if drv.is_loldriver:
            notes.append(
                "ℹ "
                + self._tx(
                    "kernel.loldriver_badge_note",
                    "Low-level hardware access driver ({name} / LOLDrivers) — normal if installed by your OC/RGB/monitoring app; verify otherwise.",
                    name=drv.loldriver_note or drv.file_name,
                )
            )
        extra = (" — " + " | ".join(notes)) if notes else ""
        self.detail_title_lbl.setText(f"{drv.file_name} ({svc_txt}){desc}{extra}")
        self.detail_path_lbl.setText(drv.file_path or "—")
        self.detail_path_lbl.setVisible(True)

    def _copy_driver_sha256(self, drv: KernelDriverInfo) -> str:
        if not drv.file_path:
            return ""
        if self._is_demo:
            QMessageBox.information(
                self,
                self._tx("nav.kernel", "Kernel (Ring 0)"),
                self._tx(
                    "kernel.vt_note_demo",
                    "Demo Mode: real file hash lookup disabled for simulated driver ({name}).",
                    name=drv.file_name,
                ),
            )
            return ""
        digest = compute_file_sha256(drv.file_path)
        if not digest:
            QMessageBox.warning(
                self,
                self._tx("nav.kernel", "Kernel (Ring 0)"),
                self._tx("kernel.file_not_found", "File not found on disk:\n{path}", path=drv.file_path),
            )
            return ""
        QApplication.clipboard().setText(digest)
        QMessageBox.information(
            self,
            self._tx("nav.kernel", "Kernel (Ring 0)"),
            self._tx("kernel.sha256_copied", "SHA-256 copied to clipboard:\n{hash}", hash=digest),
        )
        return digest

    def _open_driver_virustotal(self, drv: KernelDriverInfo) -> None:
        if not drv.file_path:
            return
        if self._is_demo:
            QMessageBox.information(
                self,
                self._tx("nav.kernel", "Kernel (Ring 0)"),
                self._tx(
                    "kernel.vt_note_demo",
                    "Demo Mode: real file hash lookup disabled for simulated driver ({name}).",
                    name=drv.file_name,
                ),
            )
            return
        digest = compute_file_sha256(drv.file_path)
        url = build_virustotal_url(digest)
        if not url:
            QMessageBox.warning(
                self,
                self._tx("nav.kernel", "Kernel (Ring 0)"),
                self._tx("kernel.file_not_found", "File not found on disk:\n{path}", path=drv.file_path),
            )
            return
        QDesktopServices.openUrl(QUrl(url))

    def _open_file_location(self, drv: KernelDriverInfo) -> None:
        if not drv.file_path:
            return
        if self._is_demo:
            QApplication.clipboard().setText(drv.file_path)
            QMessageBox.information(
                self,
                self._tx("nav.kernel", "Kernel (Ring 0)"),
                self._tx(
                    "kernel.demo_open_hint",
                    "Demo Mode: path copied instead of opening Explorer:\n{path}",
                    path=drv.file_path,
                ),
            )
            return
        norm = os.path.normpath(drv.file_path)
        if not os.path.exists(norm):
            QMessageBox.warning(
                self,
                self._tx("nav.kernel", "Kernel (Ring 0)"),
                self._tx("kernel.file_not_found", "File not found on disk:\n{path}", path=norm),
            )
            return
        subprocess.Popen(["explorer.exe", f"/select,{norm}"])

    def _on_open_selected(self) -> None:
        drv = self._selected_driver()
        if drv is not None:
            self._open_file_location(drv)

    def _on_copy_selected(self) -> None:
        drv = self._selected_driver()
        if drv is not None and drv.file_path:
            QApplication.clipboard().setText(drv.file_path)

    def _on_copy_sha256_selected(self) -> None:
        drv = self._selected_driver()
        if drv is not None:
            self._copy_driver_sha256(drv)

    def _on_virustotal_selected(self) -> None:
        drv = self._selected_driver()
        if drv is not None:
            self._open_driver_virustotal(drv)

    def _on_search_events_selected(self) -> None:
        drv = self._selected_driver()
        if drv is not None and drv.file_name:
            self.search_events_requested.emit(drv.file_name)

    def _on_double_clicked(self, row: int, _col: int) -> None:
        drv = self._selected_driver(row)
        if drv is not None:
            self._open_file_location(drv)

    def _on_context_menu(self, pos: QPoint) -> None:
        item = self.kernel_table.itemAt(pos)
        if item is None:
            return
        row = item.row()
        self.kernel_table.selectRow(row)
        drv = self._selected_driver(row)
        if drv is None:
            return
        menu = QMenu(self)
        act_open = menu.addAction(self._tx("kernel.ctx_open_location", "Open File Location"))
        act_copy = menu.addAction(self._tx("kernel.ctx_copy_path", "Copy File Path"))
        act_sha = menu.addAction(self._tx("kernel.ctx_copy_sha256", "Copy SHA-256 Hash"))
        act_vt = menu.addAction(self._tx("kernel.ctx_virustotal", "Check SHA-256 on VirusTotal"))
        act_events = menu.addAction(self._tx("kernel.ctx_search_events", "Search in Events"))
        chosen = menu.exec(self.kernel_table.viewport().mapToGlobal(pos))
        if chosen is act_open:
            self._open_file_location(drv)
        elif chosen is act_copy and drv.file_path:
            QApplication.clipboard().setText(drv.file_path)
        elif chosen is act_sha:
            self._copy_driver_sha256(drv)
        elif chosen is act_vt:
            self._open_driver_virustotal(drv)
        elif chosen is act_events and drv.file_name:
            self.search_events_requested.emit(drv.file_name)

    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        p = get_palette(self._theme)

        self.title_icon_lbl.setPixmap(make_pixmap("shield", p["accent"], 16))
        self.refresh_btn.setIcon(make_icon("scan", p["text"], 13))
        self.open_loc_btn.setIcon(make_icon("external_link", "#ffffff", 13))
        self.copy_path_btn.setIcon(make_icon("copy", p["text"], 13))
        self.copy_sha256_btn.setIcon(make_icon("shield", p["accent"], 13))
        self.virustotal_btn.setIcon(make_icon("external_link", p["accent"], 13))
        self.search_evts_btn.setIcon(make_icon("events", p["text"], 13))

        for lbl in (
            self.kpi_tp_lbl,
            self.kpi_ac_lbl,
            self.kpi_alerts_lbl,
            self.kpi_lol_lbl,
            self.kpi_total_lbl,
        ):
            lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 11px; font-weight: 600; border: none; background: transparent;")
        self.count_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 11px; font-weight: 700;")
        self.readonly_hint_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 11px;")
        self.detail_bar.setStyleSheet(
            f"QFrame#kernelDetailBar {{ background: {p['input_bg']}; border: 1px solid {p['border']}; border-radius: 8px; }}"
        )
        self.detail_title_lbl.setStyleSheet(
            f"color: {p['text']}; font-size: 12px; font-weight: 700; border: none; background: transparent;"
        )
        self.detail_path_lbl.setStyleSheet(
            f"color: {p['accent']}; font-size: 11px; border: none; background: transparent;"
        )
        self._apply_filters()

    def retranslate_ui(self) -> None:
        self.kpi_tp_lbl.setText(self._tx("kernel.kpi_third_party", "3rd-Party Kernel Drivers"))
        self.kpi_ac_lbl.setText(self._tx("kernel.kpi_anticheat", "Active Anti-Cheat"))
        self.kpi_alerts_lbl.setText(self._tx("kernel.kpi_alerts", "Security / Sig Alerts"))
        self.kpi_lol_lbl.setText(self._tx("kernel.kpi_loldrivers", "BYOVD / Low-Level"))
        self.kpi_total_lbl.setText(self._tx("kernel.kpi_total", "Total Active (.sys)"))

        self.search_edit.setPlaceholderText(
            self._tx("kernel.search_placeholder", "Filter driver (.sys), publisher, or path...")
        )
        prev_idx = self.category_combo.currentIndex()
        self.category_combo.blockSignals(True)
        for i, cat in enumerate(_CATEGORY_ORDER):
            self.category_combo.setItemText(i, self._category_label(cat))
        self.category_combo.setCurrentIndex(max(0, prev_idx))
        self.category_combo.blockSignals(False)

        self.hide_ms_chk.setText(self._tx("kernel.hide_microsoft", "Hide Microsoft Windows drivers"))
        self.refresh_btn.setText(self._tx("startup.refresh", "Refresh"))
        self.kernel_table.setHorizontalHeaderLabels([
            self._tx("kernel.col_driver", "Driver (.sys)"),
            self._tx("kernel.col_category", "Category"),
            self._tx("kernel.col_signature", "Signature"),
            self._tx("kernel.col_owner", "Owner / Publisher"),
            self._tx("kernel.col_runtime", "Start / Runtime"),
            self._tx("kernel.col_date", "File Date"),
            self._tx("kernel.col_path", "File Path"),
        ])
        self.open_loc_btn.setText(self._tx("kernel.btn_open_loc", "Open Location"))
        self.copy_path_btn.setText(self._tx("kernel.btn_copy_path", "Copy Path"))
        self.copy_sha256_btn.setText(self._tx("kernel.btn_copy_sha256", "Copy SHA-256"))
        self.virustotal_btn.setText(self._tx("kernel.btn_virustotal", "VirusTotal"))
        self.search_evts_btn.setText(self._tx("kernel.btn_search_events", "Search Events"))
        self.readonly_hint_lbl.setText(
            self._tx(
                "kernel.readonly_hint",
                "Read-only list of active kernel-mode (.sys) drivers. Double-click or right-click a row to open its location, copy path, or search Events.",
            )
        )
        self._apply_filters()

    def shutdown(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            self._worker.wait(1500)
            self._worker = None
