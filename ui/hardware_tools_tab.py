"""Hardware Profile, Disk/SMART Health, and Safe Diagnostic & Repair Toolbox tab."""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import QSize, Qt, QUrl
from PyQt6.QtGui import QColor, QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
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

from core.hardware_scanner import HardwareScanResult
from core.i18n import Translator
from core.repair_runner import (
    REPAIR_ACTIONS,
    RepairAction,
    RepairCommandWorker,
    get_repair_action,
    list_local_drives,
)
from core.utils import format_bytes, is_admin
from ui.icons import make_icon, make_pixmap
from ui.styles import get_palette


class HardwareToolsTabWidget(QWidget):
    """Displays CPU/RAM/BIOS profile, Disk SMART health, and curated safe repair commands."""

    def __init__(self, translator: Translator, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = theme
        self._hw: HardwareScanResult | None = None
        self._is_demo = False
        self._worker: RepairCommandWorker | None = None
        self._last_report_path: str = ""
        self._mono_font = QFont("Consolas", 10)
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)
        self._action_widgets: dict[str, dict[str, object]] = {}
        self._build_ui()
        self.retranslate_ui()
        self.apply_theme(theme)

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

        # 1. System Hardware Profile Card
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
        self.ram_v = QLabel("—")
        self.ram_v.setWordWrap(True)
        self.ram_v.setStyleSheet("font-weight: 600;")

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
        grid.addWidget(self.ram_v, 0, 3)
        grid.addWidget(self.board_k, 1, 0)
        grid.addWidget(self.board_v, 1, 1)
        grid.addWidget(self.bios_k, 1, 2)
        grid.addWidget(self.bios_v, 1, 3)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)
        sl.addLayout(grid)

        self.bios_hint_lbl = QLabel()
        self.bios_hint_lbl.setWordWrap(True)
        self.bios_hint_lbl.setVisible(False)
        sl.addWidget(self.bios_hint_lbl)
        lay.addWidget(sys_card)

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
        dh.addWidget(self.disk_icon_lbl)
        dh.addWidget(self.disk_title_lbl, 1)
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
        self.disk_table.setColumnCount(8)
        self.disk_table.setAlternatingRowColors(True)
        self.disk_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.disk_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.disk_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.disk_table.verticalHeader().setVisible(False)
        self.disk_table.verticalHeader().setDefaultSectionSize(32)
        self.disk_table.setShowGrid(False)
        self.disk_table.setMinimumHeight(110)
        self.disk_table.setMaximumHeight(200)
        dl.addWidget(self.disk_table)
        lay.addWidget(disk_card)

        # 3. Safe Diagnostic & Repair Toolbox Card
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
        self._focused_action_id = ""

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

        if act.action_id == "chkdsk_scan":
            self.drive_combo = QComboBox()
            self.drive_combo.setMinimumWidth(165)
            self.drive_combo.currentIndexChanged.connect(self._on_drive_changed)
            rl.addWidget(self.drive_combo, 0, Qt.AlignmentFlag.AlignVCenter)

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

    def _selected_drive_letter(self) -> str:
        combo = getattr(self, "drive_combo", None)
        if combo is None:
            return "C"
        data = combo.currentData()
        return str(data).strip().upper() if data else "C"

    def _populate_drives(self) -> None:
        combo = getattr(self, "drive_combo", None)
        if combo is None:
            return
        prev = combo.currentData()
        drives = (
            [("C", "Windows", True), ("D", "Data", False)]
            if self._is_demo
            else list_local_drives()
        )
        combo.blockSignals(True)
        combo.clear()
        select_idx = 0
        for idx, (ltr, label, is_sys) in enumerate(drives):
            if is_sys:
                text = f"{ltr}: ({self._tr.t('tools.drive_recommended')})"
            elif label:
                text = f"{ltr}: ({label})"
            else:
                text = f"{ltr}:"
            combo.addItem(text, ltr)
            if prev and prev == ltr:
                select_idx = idx
        combo.setCurrentIndex(select_idx)
        combo.blockSignals(False)
        self._on_drive_changed()

    def _on_drive_changed(self) -> None:
        info = self._action_widgets.get("chkdsk_scan")
        if info is None:
            return
        dl = self._selected_drive_letter()
        info["cmd"].setText(f"chkdsk {dl}: /scan")  # type: ignore[attr-defined]

    def set_data(self, hw: HardwareScanResult | None, is_demo: bool = False) -> None:
        self._hw = hw
        self._is_demo = is_demo
        self.tools_demo_lbl.setVisible(is_demo)
        self._populate_drives()
        self._render_hardware()

    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        p = get_palette(self._theme)
        self.sys_icon_lbl.setPixmap(make_pixmap("hardware", p["primary"], 16))
        self.disk_icon_lbl.setPixmap(make_pixmap("disk", p["accent"], 16))
        self.tools_icon_lbl.setPixmap(make_pixmap("tool", p["primary"], 16))
        self.con_icon_lbl.setPixmap(make_pixmap("terminal", p["accent"], 15))
        self.stop_btn.setIcon(make_icon("x", p["critical"], 13))
        self.copy_out_btn.setIcon(make_icon("copy", p["text"], 13))
        self.tools_demo_lbl.setStyleSheet(
            f"background:{p.get('medium_soft', p['accent_soft'])}; color:{p['warning']}; "
            f"border:1px solid {p['warning']}; border-radius:8px; padding:1px 8px; font-size:10px; font-weight:700;"
        )
        self.bios_hint_lbl.setStyleSheet(
            f"background:{p.get('medium_soft', p['accent_soft'])}; color:{p['warning']}; "
            f"border-left:3px solid {p['warning']}; border-radius:4px; padding:6px 10px; font-size:11px;"
        )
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
            info["title"].setStyleSheet("font-size:12px; font-weight:700; border:none;")  # type: ignore[attr-defined]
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
        self._render_hardware()

    def retranslate_ui(self) -> None:
        tr = self._tr
        self.sys_title_lbl.setText(tr.t("hw.section_system"))
        self.disk_title_lbl.setText(tr.t("hw.section_disks"))
        self.cpu_k.setText(tr.t("hw.cpu"))
        self.ram_k.setText(tr.t("hw.ram"))
        self.board_k.setText(tr.t("hw.board"))
        self.bios_k.setText(tr.t("hw.bios"))
        self.bios_hint_lbl.setText(tr.t("hw.bios_old_hint"))

        self.disk_table.setHorizontalHeaderLabels([
            tr.t("hw.col_disk"),
            tr.t("hw.col_type"),
            tr.t("hw.col_size"),
            tr.t("hw.col_health"),
            tr.t("hw.col_temp"),
            tr.t("hw.col_wear"),
            tr.t("hw.col_errors"),
            tr.t("hw.col_hours"),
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
        self._populate_drives()
        self._render_hardware()

    def _render_hardware(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)
        hw = self._hw
        if hw is None:
            self.cpu_v.setText(tr.t("hw.no_data"))
            self.ram_v.setText("—")
            self.board_v.setText("—")
            self.bios_v.setText("—")
            self.bios_hint_lbl.setVisible(False)
            self.disk_warn_banner.setVisible(False)
            self.disk_table.setRowCount(0)
            return

        s = hw.system
        cpu_txt = s.cpu_name
        if s.cpu_cores > 0:
            cpu_txt += f" ({s.cpu_cores}C / {s.cpu_logical or s.cpu_cores}T)"
        self.cpu_v.setText(cpu_txt)

        if s.ram_total_bytes > 0:
            ram_txt = format_bytes(s.ram_total_bytes)
            if s.ram_sticks > 0:
                ram_txt += f" ({s.ram_sticks}x"
                if s.ram_speed_mhz:
                    ram_txt += f", {s.ram_speed_mhz} MHz"
                ram_txt += ")"
            self.ram_v.setText(ram_txt)
        else:
            self.ram_v.setText("—")

        self.board_v.setText(f"{s.board_manufacturer} {s.board_product}".strip() or "—")
        bios_dt = s.bios_date.strftime("%Y-%m-%d") if s.bios_date else "N/A"
        self.bios_v.setText(f"{s.bios_version or 'N/A'} ({bios_dt})")
        self.bios_hint_lbl.setVisible(s.bios_age_days > 1095)

        warn_cnt = hw.warning_disk_count + hw.unhealthy_disk_count
        self.disk_warn_banner.setVisible(warn_cnt > 0)
        if warn_cnt > 0:
            self.disk_warn_lbl.setText(tr.t("hw.disk_warning_banner", count=warn_cnt))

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

            self.disk_table.setItem(row, 0, name_i)
            self.disk_table.setItem(row, 1, type_i)
            self.disk_table.setItem(row, 2, size_i)
            self.disk_table.setItem(row, 3, hp_i)
            self.disk_table.setItem(row, 4, temp_i)
            self.disk_table.setItem(row, 5, wear_i)
            self.disk_table.setItem(row, 6, err_i)
            self.disk_table.setItem(row, 7, hrs_i)
        self.disk_table.resizeColumnsToContents()
        self.disk_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)

    def _set_buttons_busy(self, busy: bool) -> None:
        for info in self._action_widgets.values():
            info["btn"].setEnabled(not busy)  # type: ignore[attr-defined]
        if hasattr(self, "drive_combo"):
            self.drive_combo.setEnabled(not busy)
        self.stop_btn.setEnabled(busy)

    def _on_run_clicked(self, action_id: str) -> None:
        if self._worker is not None:
            return
        act = get_repair_action(action_id)
        if act is None:
            return
        tr = self._tr
        drive_letter = self._selected_drive_letter() if action_id == "chkdsk_scan" else "C"
        cmd_display = f"chkdsk {drive_letter}: /scan" if action_id == "chkdsk_scan" else act.command_display
        if act.requires_admin and not is_admin() and not self._is_demo:
            QMessageBox.warning(
                self,
                tr.t("tools.admin_required_title"),
                tr.t("tools.admin_required_body", cmd=cmd_display),
            )
            return
        if act.safety == "repair":
            reply = QMessageBox.question(
                self,
                tr.t("tools.confirm_title"),
                tr.t(
                    "tools.confirm_body",
                    cmd=cmd_display,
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
            drive_letter=drive_letter,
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
