"""Unified Driver Command Center, GPU Health & PnP Driver Inventory tab."""

from __future__ import annotations

import html

from PyQt6.QtCore import QSize, Qt, QTimer, QUrl, pyqtSignal
from PyQt6.QtGui import QColor, QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.driver_scanner import (
    DriverRecord,
    DriverScanResult,
    extract_subsys_code,
    microsoft_catalog_exact_url,
    microsoft_catalog_url,
    resolve_driver_download_sources,
)
from core.driver_updater import (
    SystemDriverProfile,
    VendorToolRecommendation,
    WingetToolInstallWorker,
    WuaDriverUpdate,
    build_system_driver_profile,
    can_verify_bios_current,
    can_verify_driver_current,
    can_verify_gpu_current,
    detect_windows_os_label,
    filter_installable_wua_drivers,
    is_bios_verified_current,
    is_driver_verified_current,
    is_gpu_verified_current,
    load_verified_current_keys,
    make_verified_key,
    save_verified_current_keys,
)
from core.hardware_scanner import HardwareScanResult
from core.i18n import Translator
from core.update_analyzer import PendingUpdate
from core.utils import is_admin, relaunch_as_admin
from ui.driver_update_dialog import CatalogLookupDialog, DriverBackupDialog, DriverUpdateDialog
from ui.icons import make_icon, make_pixmap
from ui.styles import FlowLayout, get_palette


class DriversTabWidget(QWidget):
    """Displays Driver Command Center, GPU Health cards, and searchable PnP driver inventory."""

    drivers_changed = pyqtSignal()
    wua_pending_refresh_requested = pyqtSignal()

    def __init__(self, translator: Translator, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = theme
        self._scan: DriverScanResult | None = None
        self._hw_scan: HardwareScanResult | None = None
        self._is_demo: bool = False
        self._filtered: list[DriverRecord] = []
        self._pending_drivers: list[PendingUpdate] = []
        self._wua_updates: list[WuaDriverUpdate] = []
        self._firmware_alerts: list[WuaDriverUpdate] = []
        self._profile: SystemDriverProfile | None = None
        self._winget_worker: WingetToolInstallWorker | None = None
        self._current_detail_driver: DriverRecord | None = None
        self._current_vendor_url: str = ""
        self._current_oem_url: str = ""
        self._verified_keys: set[str] = load_verified_current_keys()
        self._demo_verified_keys: set[str] = set()
        self._mono_font = QFont("Consolas", 10)
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)
        self._copied_timer = QTimer(self)
        self._copied_timer.setSingleShot(True)
        self._copied_timer.timeout.connect(self._reset_copy_btn_label)
        self._build_ui()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        outer_scroll = QScrollArea()
        outer_scroll.setWidgetResizable(True)
        outer_scroll.setFrameShape(QFrame.Shape.NoFrame)
        outer_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        page = QWidget()
        page.setMinimumWidth(0)
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 6, 8)
        lay.setSpacing(10)

        # Driver Command Center Card
        self.cmd_card = QFrame()
        self.cmd_card.setProperty("card", True)
        cl = QVBoxLayout(self.cmd_card)
        cl.setContentsMargins(12, 10, 12, 10)
        cl.setSpacing(8)

        cmd_top = FlowLayout(margin=0, h_spacing=8, v_spacing=6)

        self.cmd_icon_lbl = QLabel()
        self.cmd_icon_lbl.setFixedSize(16, 16)
        cmd_top.addWidget(self.cmd_icon_lbl)

        self.cmd_title_lbl = QLabel()
        self.cmd_title_lbl.setObjectName("sectionTitle")
        self.cmd_title_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        cmd_top.addWidget(self.cmd_title_lbl)

        self.btn_reset_verified = QPushButton()
        self.btn_reset_verified.setProperty("variant", "secondary")
        self.btn_reset_verified.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_reset_verified.setVisible(False)
        self.btn_reset_verified.clicked.connect(self._on_reset_verified_clicked)
        cmd_top.addWidget(self.btn_reset_verified)

        self.btn_scan_updates = QPushButton()
        self.btn_scan_updates.setProperty("variant", "primary")
        self.btn_scan_updates.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_scan_updates.clicked.connect(self._open_update_dialog)
        cmd_top.addWidget(self.btn_scan_updates)

        self.btn_backup_restore = QPushButton()
        self.btn_backup_restore.setProperty("variant", "secondary")
        self.btn_backup_restore.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_backup_restore.clicked.connect(self._open_backup_dialog)
        cmd_top.addWidget(self.btn_backup_restore)

        cl.addLayout(cmd_top)

        # Row 2: System Profile + BIOS Status Pill + Official Support Page
        self.profile_row_widget = QWidget()
        profile_row = FlowLayout(self.profile_row_widget, margin=0, h_spacing=8, v_spacing=6)

        self.profile_badge = QLabel()
        self.profile_badge.setWordWrap(True)
        self.profile_badge.setVisible(False)
        profile_row.addWidget(self.profile_badge)

        self.bios_pill_btn = QPushButton()
        self.bios_pill_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.bios_pill_btn.setVisible(False)
        self.bios_pill_btn.clicked.connect(self._open_support_page)
        profile_row.addWidget(self.bios_pill_btn)

        self.btn_verify_bios = QPushButton()
        self.btn_verify_bios.setProperty("variant", "chip")
        self.btn_verify_bios.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_verify_bios.setVisible(False)
        self.btn_verify_bios.clicked.connect(self._toggle_bios_verified)
        profile_row.addWidget(self.btn_verify_bios)

        self.support_btn = QPushButton()
        self.support_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.support_btn.setVisible(False)
        self.support_btn.clicked.connect(self._open_support_page)
        profile_row.addWidget(self.support_btn)

        self.profile_row_widget.setVisible(False)
        cl.addWidget(self.profile_row_widget)

        self.legacy_banner_lbl = QLabel()
        self.legacy_banner_lbl.setWordWrap(True)
        self.legacy_banner_lbl.setVisible(False)
        cl.addWidget(self.legacy_banner_lbl)

        # Row 3: Official Vendor Tools (responsive wrap)
        self.tools_row_widget = QWidget()
        self.tools_row = QVBoxLayout(self.tools_row_widget)
        self.tools_row.setContentsMargins(0, 0, 0, 0)
        self.tools_row.setSpacing(6)
        self.tools_label = QLabel()
        self.tools_label.setStyleSheet("font-size: 11px; font-weight: 600;")
        self.tools_row.addWidget(self.tools_label)
        self.tools_buttons_layout = FlowLayout(margin=0, h_spacing=6, v_spacing=6)
        self.tools_row.addLayout(self.tools_buttons_layout)
        self.winget_status_lbl = QLabel()
        self.winget_status_lbl.setWordWrap(True)
        self.winget_status_lbl.setVisible(False)
        self.tools_row.addWidget(self.winget_status_lbl)
        self.tools_row_widget.setVisible(False)
        cl.addWidget(self.tools_row_widget)

        lay.addWidget(self.cmd_card)

        # Featured Graphic Drivers Section
        self.gpu_section_card = QFrame()
        self.gpu_section_card.setProperty("card", True)
        gl = QVBoxLayout(self.gpu_section_card)
        gl.setContentsMargins(12, 10, 12, 10)
        gl.setSpacing(8)
        gh = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
        self.gpu_icon_lbl = QLabel()
        self.gpu_icon_lbl.setFixedSize(16, 16)
        self.gpu_section_lbl = QLabel()
        self.gpu_section_lbl.setObjectName("sectionTitle")
        self.gpu_wu_badge = QLabel()
        self.gpu_wu_badge.setVisible(False)
        gh.addWidget(self.gpu_icon_lbl)
        gh.addWidget(self.gpu_section_lbl)
        gh.addWidget(self.gpu_wu_badge)
        gl.addLayout(gh)

        self.gpu_cards_row = FlowLayout(margin=0, h_spacing=10, v_spacing=8)
        gl.addLayout(self.gpu_cards_row)
        lay.addWidget(self.gpu_section_card)

        # Summary Pills + Filter Bar (responsive wrap)
        bar = QFrame()
        bar.setObjectName("filterBar")
        bl = FlowLayout(bar, margin=8, h_spacing=8, v_spacing=6)

        self.search_icon = QLabel()
        self.search_icon.setFixedSize(16, 16)
        bl.addWidget(self.search_icon)

        self.search_edit = QLineEdit()
        self.search_edit.setMinimumWidth(140)
        self.search_edit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._apply_filters)
        bl.addWidget(self.search_edit)

        self.status_filter = QComboBox()
        self.status_filter.setMinimumWidth(115)
        self.status_filter.currentIndexChanged.connect(self._apply_filters)
        bl.addWidget(self.status_filter)

        self.class_filter = QComboBox()
        self.class_filter.setMinimumWidth(115)
        self.class_filter.currentIndexChanged.connect(self._apply_filters)
        bl.addWidget(self.class_filter)

        self.chk_hide_inactive = QCheckBox()
        self.chk_hide_inactive.setChecked(True)
        self.chk_hide_inactive.toggled.connect(self._apply_filters)
        bl.addWidget(self.chk_hide_inactive)

        self.stat_total_lbl = QLabel("—")
        self.stat_missing_lbl = QLabel()
        self.stat_missing_lbl.setVisible(False)
        self.stat_prob_lbl = QLabel("—")
        bl.addWidget(self.stat_total_lbl)
        bl.addWidget(self.stat_missing_lbl)
        bl.addWidget(self.stat_prob_lbl)
        lay.addWidget(bar)

        # Drivers Table + Detail Inspector
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setMinimumHeight(250)

        self.table = QTableWidget()
        self.table.setMinimumWidth(0)
        self.table.setColumnCount(7)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(32)
        self.table.setWordWrap(False)
        self.table.setShowGrid(False)
        self.table.horizontalHeader().setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self.table.itemSelectionChanged.connect(self._on_selected)
        splitter.addWidget(self.table)

        scroll = QScrollArea()
        scroll.setMinimumWidth(0)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        insp = QWidget()
        insp.setMinimumWidth(0)
        il = QVBoxLayout(insp)
        il.setContentsMargins(6, 2, 8, 12)
        il.setSpacing(10)

        self.det_card = QFrame()
        self.det_card.setProperty("card", True)
        dl = QVBoxLayout(self.det_card)
        dl.setContentsMargins(14, 12, 14, 12)
        dl.setSpacing(8)
        self.det_badge = QLabel()
        self.det_badge.setVisible(False)
        dl.addWidget(self.det_badge, 0, Qt.AlignmentFlag.AlignLeft)
        self.det_title = QLabel()
        self.det_title.setStyleSheet("font-size: 14px; font-weight: 700;")
        self.det_title.setWordWrap(True)
        dl.addWidget(self.det_title)
        self.det_meta = QLabel()
        self.det_meta.setWordWrap(True)
        self.det_meta.setTextFormat(Qt.TextFormat.RichText)
        dl.addWidget(self.det_meta)

        self.det_outdated_note = QLabel()
        self.det_outdated_note.setWordWrap(True)
        self.det_outdated_note.setVisible(False)
        dl.addWidget(self.det_outdated_note)

        self.det_actions_col = QVBoxLayout()
        self.det_actions_col.setContentsMargins(0, 4, 0, 0)
        self.det_actions_col.setSpacing(6)
        self.btn_vendor_official = QPushButton()
        self.btn_vendor_official.setProperty("variant", "primary")
        self.btn_vendor_official.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_vendor_official.setVisible(False)
        self.btn_vendor_official.clicked.connect(self._open_current_vendor_url)
        self.btn_oem_official = QPushButton()
        self.btn_oem_official.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_oem_official.setVisible(False)
        self.btn_oem_official.clicked.connect(self._open_current_oem_url)
        self.btn_ms_catalog_inapp = QPushButton()
        self.btn_ms_catalog_inapp.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_ms_catalog_inapp.setVisible(False)
        self.btn_ms_catalog_inapp.clicked.connect(self._open_catalog_lookup_dialog)
        self.btn_verify_driver = QPushButton()
        self.btn_verify_driver.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_verify_driver.setVisible(False)
        self.btn_verify_driver.clicked.connect(self._toggle_current_driver_verified)
        self.btn_copy_hwid = QPushButton()
        self.btn_copy_hwid.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_copy_hwid.setVisible(False)
        self.btn_copy_hwid.clicked.connect(self._copy_current_hwid)
        self.btn_ms_catalog_exact = QPushButton()
        self.btn_ms_catalog_exact.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_ms_catalog_exact.setVisible(False)
        self.btn_ms_catalog_exact.clicked.connect(self._open_current_ms_catalog_exact)
        self.btn_ms_catalog = QPushButton()
        self.btn_ms_catalog.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_ms_catalog.setVisible(False)
        self.btn_ms_catalog.clicked.connect(self._open_current_ms_catalog)
        self.det_catalog_hint = QLabel()
        self.det_catalog_hint.setWordWrap(True)
        self.det_catalog_hint.setVisible(False)
        self.det_actions_col.addWidget(self.btn_vendor_official)
        self.det_actions_col.addWidget(self.btn_oem_official)
        self.det_actions_col.addWidget(self.btn_ms_catalog_inapp)
        self.det_actions_col.addWidget(self.btn_verify_driver)
        self.det_actions_col.addWidget(self.btn_copy_hwid)
        self.det_actions_col.addWidget(self.btn_ms_catalog_exact)
        self.det_actions_col.addWidget(self.btn_ms_catalog)
        self.det_actions_col.addWidget(self.det_catalog_hint)
        dl.addLayout(self.det_actions_col)

        il.addWidget(self.det_card)
        il.addStretch(1)

        scroll.setWidget(insp)
        splitter.addWidget(scroll)
        splitter.setSizes([720, 340])
        lay.addWidget(splitter, 1)

        outer_scroll.setWidget(page)
        outer.addWidget(outer_scroll)

    def _active_verified_keys(self) -> set[str]:
        return self._demo_verified_keys if self._is_demo else self._verified_keys

    def _toggle_verified_key(self, key: str) -> None:
        if not key:
            return
        store = self._active_verified_keys()
        if key in store:
            store.discard(key)
        else:
            store.add(key)
        if not self._is_demo:
            save_verified_current_keys(self._verified_keys)

    def _effective_driver_state(self, d: DriverRecord) -> str:
        if d.health_state == "missing" or d.is_missing:
            return "missing"
        if is_driver_verified_current(d, self._active_verified_keys()):
            return "verified"
        return d.health_state

    def _on_reset_verified_clicked(self) -> None:
        store = self._active_verified_keys()
        if not store:
            return
        ans = QMessageBox.question(
            self,
            self._tr.t("drv.reset_verified_title"),
            self._tr.t("drv.reset_verified_body", count=len(store)),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        store.clear()
        if not self._is_demo:
            save_verified_current_keys(self._verified_keys)
        self._rebuild_command_center()
        self._rebuild_gpu_cards()
        self._refresh_stats()
        self._apply_filters()

    def _toggle_bios_verified(self) -> None:
        prof = self._profile
        if prof is None or not can_verify_bios_current(prof.bios_status):
            return
        bios = prof.bios_status
        key = make_verified_key("bios", prof.device_label or bios.vendor, bios.current_version)
        self._toggle_verified_key(key)
        self._rebuild_command_center()

    def _toggle_gpu_verified(self, gpu) -> None:
        if not can_verify_gpu_current(gpu):
            return
        key = make_verified_key("gpu", gpu.name, gpu.driver_version)
        self._toggle_verified_key(key)
        self._rebuild_command_center()
        self._rebuild_gpu_cards()

    def _toggle_current_driver_verified(self) -> None:
        d = self._current_detail_driver
        if d is None or not can_verify_driver_current(d):
            return
        key = make_verified_key("pnp", d.hardware_id or d.device_name, d.driver_version)
        self._toggle_verified_key(key)
        self._rebuild_command_center()
        self._refresh_stats()
        self._apply_filters()

    def _health_color(self, state: str) -> str:
        p = get_palette(self._theme)
        return {
            "missing": p["critical"],
            "verified": p["healthy"],
            "healthy": p["healthy"],
            "attention": p["warning"],
            "outdated": p["warning"],
            "warning": p["high"],
            "error": p["critical"],
            "critical": p["critical"],
        }.get(state, p["text_muted"])

    def set_scan_result(self, scan: DriverScanResult | None) -> None:
        self._scan = scan
        self._rebuild_profile()
        self._rebuild_command_center()
        self._rebuild_class_filter()
        self._rebuild_gpu_cards()
        self._refresh_stats()
        self._apply_filters()

    def set_hardware_context(self, hw_scan: HardwareScanResult | None, is_demo: bool = False) -> None:
        self._hw_scan = hw_scan
        self._is_demo = bool(is_demo)
        self._rebuild_profile()
        self._rebuild_command_center()

    def set_wua_firmware_alerts(self, updates: list[WuaDriverUpdate]) -> None:
        self._wua_updates = list(updates)
        _installable, fw_alerts = filter_installable_wua_drivers(self._wua_updates)
        self._firmware_alerts = fw_alerts
        self._rebuild_profile()
        self._rebuild_command_center()
        self._refresh_wu_badges()

    def set_pending_driver_updates(self, pending_drivers: list[PendingUpdate]) -> None:
        self._pending_drivers = list(pending_drivers)
        if not self._is_demo and not pending_drivers:
            self._wua_updates = list(self._firmware_alerts)
        self._refresh_wu_badges()

    def _refresh_wu_badges(self) -> None:
        p = get_palette(self._theme)
        tr = self._tr
        pending_count = len(self._pending_drivers)
        if not pending_count and self._wua_updates:
            inst, _fw = filter_installable_wua_drivers(self._wua_updates)
            pending_count = len(inst)

        if pending_count > 0:
            self.gpu_wu_badge.setText(tr.t("drv.wu_driver_available", count=pending_count))
            self.gpu_wu_badge.setStyleSheet(
                f"background:{p['accent_soft']}; color:{p['accent']}; border-radius:8px; "
                "padding:2px 8px; font-size:11px; font-weight:600;"
            )
            self.gpu_wu_badge.setVisible(True)
            self.btn_scan_updates.setText(f"{tr.t('drv.btn_scan_updates')} ({pending_count})")
        else:
            self.gpu_wu_badge.setVisible(False)
            self.btn_scan_updates.setText(tr.t("drv.btn_scan_updates"))

    def _rebuild_profile(self) -> None:
        if self._hw_scan is None and self._scan is None:
            self._profile = None
            return
        self._profile = build_system_driver_profile(
            self._hw_scan,
            self._scan,
            firmware_alerts=self._firmware_alerts,
        )

    def _clear_tools_buttons(self) -> None:
        while self.tools_buttons_layout.count():
            item = self.tools_buttons_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()

    def _rebuild_command_center(self) -> None:
        p = get_palette(self._theme)
        tr = self._tr
        prof = self._profile

        self.cmd_icon_lbl.setPixmap(make_pixmap("shield", p["accent"], 16))
        self.cmd_title_lbl.setText(tr.t("drv.cmd_bar_title"))
        self.btn_scan_updates.setIcon(make_icon("update", "#ffffff", 13))
        self.btn_scan_updates.setIconSize(QSize(13, 13))
        self.btn_backup_restore.setText(tr.t("drv.btn_backup_restore"))
        self.btn_backup_restore.setIcon(make_icon("folder", p["text"], 13))
        self.btn_backup_restore.setIconSize(QSize(13, 13))
        self._refresh_wu_badges()

        self._clear_tools_buttons()

        active_keys = self._active_verified_keys()
        if active_keys:
            self.btn_reset_verified.setText(tr.t("drv.btn_reset_verified", count=len(active_keys)))
            self.btn_reset_verified.setToolTip(tr.t("drv.verified_safety_tip"))
            self.btn_reset_verified.setVisible(True)
        else:
            self.btn_reset_verified.setVisible(False)

        if prof is None:
            self.profile_row_widget.setVisible(False)
            self.profile_badge.setVisible(False)
            self.bios_pill_btn.setVisible(False)
            self.btn_verify_bios.setVisible(False)
            self.support_btn.setVisible(False)
            self.legacy_banner_lbl.setVisible(False)
            self.tools_row_widget.setVisible(False)
            return

        self.profile_row_widget.setVisible(True)

        if prof.is_legacy_platform:
            self.legacy_banner_lbl.setText(
                tr.t("drv.legacy_platform_banner", device=prof.device_label or tr.t("drv.profile_desktop"))
            )
            self.legacy_banner_lbl.setStyleSheet(
                f"background:{p['banner_bg']}; color:{p['banner_text']}; "
                f"border:1px solid {p['border']}; border-radius:8px; padding:6px 10px; font-size:11px;"
            )
            self.legacy_banner_lbl.setVisible(True)
        else:
            self.legacy_banner_lbl.setVisible(False)

        # System Profile Badge
        kind_lbl = tr.t("drv.profile_laptop") if prof.is_laptop else tr.t("drv.profile_desktop")
        label_txt = f"{kind_lbl}: {prof.device_label}" if prof.device_label else kind_lbl
        self.profile_badge.setText(label_txt)
        self.profile_badge.setStyleSheet(
            f"background:{p['card_alt']}; color:{p['text']}; border:1px solid {p['border']}; "
            "border-radius:8px; padding:3px 9px; font-size:11px; font-weight:600;"
        )
        self.profile_badge.setVisible(True)

        # BIOS Status Pill (click opens official vendor support page, NEVER flashes BIOS)
        bios = prof.bios_status
        bios_prefix = tr.t("drv.bios_status_label")
        bios_verified = is_bios_verified_current(prof, active_keys)
        bios_can_verify = can_verify_bios_current(bios)
        if bios_verified:
            bios_txt = f"{bios_prefix}: {tr.t('drv.bios_verified', ver=bios.current_version or '—')}"
            bfg, bbg, bbd = p["healthy"], p["healthy_soft"], p["healthy"]
        elif bios.status == "update_available":
            bios_txt = f"{bios_prefix}: {tr.t('drv.bios_update_available')}"
            bfg, bbg, bbd = p["critical"], p["critical_soft"], p["critical"]
        elif bios.status == "check_recommended":
            bios_txt = f"{bios_prefix}: {tr.t('drv.bios_check_recommended', age=max(0, bios.bios_age_days or 0))}"
            bfg, bbg, bbd = p["warning"], p["medium_soft"], p["warning"]
        elif bios.status == "up_to_date":
            bios_txt = f"{bios_prefix}: {tr.t('drv.bios_up_to_date', ver=bios.current_version or '—')}"
            bfg, bbg, bbd = p["healthy"], p["healthy_soft"], p["healthy"]
        else:
            bios_txt = f"{bios_prefix}: {bios.current_version or '—'}"
            bfg, bbg, bbd = p["text_muted"], p["card_alt"], p["border"]

        self.bios_pill_btn.setText(bios_txt)
        self.bios_pill_btn.setToolTip(tr.t("drv.btn_support_page"))
        self.bios_pill_btn.setStyleSheet(
            f"QPushButton {{ background:{bbg}; color:{bfg}; border:1px solid {bbd}; "
            "border-radius:9px; padding:3px 9px; font-size:11px; font-weight:700; }}"
            f"QPushButton:hover {{ background:{p['primary_soft']}; }}"
        )
        self.bios_pill_btn.setVisible(True)

        if bios_can_verify:
            self.btn_verify_bios.setText(
                tr.t("drv.btn_unverify_driver") if bios_verified else tr.t("drv.btn_verify_bios")
            )
            self.btn_verify_bios.setToolTip(tr.t("drv.verified_safety_tip"))
            self.btn_verify_bios.setVisible(True)
        else:
            self.btn_verify_bios.setVisible(False)

        # Official Support Page Button
        sup_url = (bios.support_url or prof.official_support_url or "").strip()
        self.support_btn.setText(tr.t("drv.btn_support_page"))
        self.support_btn.setIcon(make_icon("external_link", p["accent"], 12))
        self.support_btn.setIconSize(QSize(12, 12))
        self.support_btn.setVisible(bool(sup_url))

        # Second row: Official Vendor Tools
        tools = prof.recommended_tools
        if tools:
            self.tools_label.setText(tr.t("drv.tools_label"))
            self.tools_label.setStyleSheet(f"color:{p['text_muted']}; font-size:11px; font-weight:600;")
            for tool in tools:
                btn = QPushButton()
                btn.setProperty("variant", "chip")
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                desc_key = tool.description_key or ""
                if desc_key and not desc_key.startswith("drv."):
                    desc_key = f"drv.{desc_key}"
                desc = tr.t(desc_key) if desc_key else ""
                if tool.winget_id:
                    btn.setText(tr.t("drv.tool_install_btn", name=tool.name))
                    btn.setToolTip(f"{desc}\n({tool.winget_id})" if desc else tool.winget_id)
                    btn.setIcon(make_icon("tool", p["accent"], 12))
                    btn.setIconSize(QSize(12, 12))
                    btn.clicked.connect(lambda _=False, t=tool: self._on_vendor_tool_clicked(t))
                else:
                    btn.setText(tr.t("drv.tool_open_btn", name=tool.name))
                    btn.setToolTip(f"{desc}\n{tool.download_url}" if desc else tool.download_url)
                    btn.setIcon(make_icon("external_link", p["accent"], 12))
                    btn.setIconSize(QSize(12, 12))
                    btn.clicked.connect(
                        lambda _=False, url=tool.download_url: QDesktopServices.openUrl(QUrl(url))
                    )
                self.tools_buttons_layout.addWidget(btn)
            self.tools_row_widget.setVisible(True)
        else:
            self.tools_row_widget.setVisible(False)

    def _open_support_page(self) -> None:
        if self._profile is None:
            return
        url = (self._profile.bios_status.support_url or self._profile.official_support_url or "").strip()
        if url:
            QDesktopServices.openUrl(QUrl(url))

    def _open_update_dialog(self) -> None:
        prev_count = len(self._pending_drivers) or len(
            filter_installable_wua_drivers(self._wua_updates)[0]
        )
        initial = self._wua_updates if (self._is_demo and self._wua_updates) else None
        dlg = DriverUpdateDialog(
            translator=self._tr,
            theme=self._theme,
            profile=self._profile,
            initial_updates=initial,
            drv_scan=self._scan,
            is_demo=self._is_demo,
            parent=self,
        )
        dlg.exec()
        if dlg.changed:
            if not self._is_demo:
                self._pending_drivers = []
                self.set_wua_firmware_alerts(dlg.firmware_alerts)
            self.drivers_changed.emit()
        elif dlg.scan_completed:
            if not self._is_demo:
                self._pending_drivers = []
            self.set_wua_firmware_alerts(dlg.last_updates)
            if not self._is_demo and len(dlg.installable_updates) != prev_count:
                self.wua_pending_refresh_requested.emit()

    def _open_backup_dialog(self) -> None:
        dlg = DriverBackupDialog(
            translator=self._tr,
            theme=self._theme,
            drv_scan=self._scan,
            is_demo=self._is_demo,
            parent=self,
        )
        dlg.exec()
        if dlg.changed:
            if not self._is_demo:
                self._pending_drivers = []
                self.set_wua_firmware_alerts(list(self._firmware_alerts))
            self.drivers_changed.emit()

    def _on_vendor_tool_clicked(self, tool: VendorToolRecommendation) -> None:
        if not tool.winget_id:
            if tool.download_url:
                QDesktopServices.openUrl(QUrl(tool.download_url))
            return

        if self._winget_worker and self._winget_worker.isRunning():
            return

        if not self._is_demo and not is_admin():
            ans = QMessageBox.warning(
                self,
                self._tr.t("drv.admin_required_title"),
                self._tr.t("drv.admin_required_body"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans == QMessageBox.StandardButton.Yes:
                relaunch_as_admin()
            return

        body = self._tr.t("drv.winget_confirm_body", name=tool.name, winget_id=tool.winget_id)
        if self._is_demo:
            body += self._tr.t("drv.upd_demo_note")

        ans = QMessageBox.question(
            self,
            self._tr.t("drv.winget_confirm_title"),
            body,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        p = get_palette(self._theme)
        self.winget_status_lbl.setText(f"{tool.name}...")
        self.winget_status_lbl.setStyleSheet(f"color:{p['accent']}; font-size:11px; font-weight:600;")
        self.winget_status_lbl.setVisible(True)

        self._winget_worker = WingetToolInstallWorker(
            winget_id=tool.winget_id,
            demo_mode=self._is_demo,
            parent=self,
        )
        self._winget_worker.log_line.connect(
            lambda line: self.winget_status_lbl.setText(line[:110])
        )
        self._winget_worker.finished_result.connect(
            lambda res, name=tool.name: self._on_winget_finished(name, res)
        )
        self._winget_worker.start()

    def _on_winget_finished(self, tool_name: str, res: dict) -> None:
        self._winget_worker = None
        p = get_palette(self._theme)
        if res.get("ok"):
            self.winget_status_lbl.setText(self._tr.t("drv.winget_done_ok", name=tool_name))
            self.winget_status_lbl.setStyleSheet(f"color:{p['healthy']}; font-size:11px; font-weight:600;")
        else:
            err = str(res.get("error", "") or "Error")
            self.winget_status_lbl.setText(self._tr.t("drv.winget_done_err", name=tool_name, err=err))
            self.winget_status_lbl.setStyleSheet(f"color:{p['critical']}; font-size:11px; font-weight:600;")
        self.winget_status_lbl.setVisible(True)

    def _rebuild_class_filter(self) -> None:
        prev = self.class_filter.currentData()
        self.class_filter.blockSignals(True)
        self.class_filter.clear()
        self.class_filter.addItem(self._tr.t("drv.class_all"), "all")
        if self._scan:
            classes = sorted({d.device_class for d in self._scan.drivers if d.device_class})
            for cls_name in classes:
                self.class_filter.addItem(cls_name, cls_name)
        self.class_filter.setCurrentIndex(max(0, self.class_filter.findData(prev)))
        self.class_filter.blockSignals(False)

    def _clear_gpu_cards(self) -> None:
        while self.gpu_cards_row.count():
            item = self.gpu_cards_row.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()

    def _rebuild_gpu_cards(self) -> None:
        self._clear_gpu_cards()
        p = get_palette(self._theme)
        tr = self._tr
        gpus = self._scan.gpus if self._scan else []
        if not gpus:
            lbl = QLabel(tr.t("drv.no_gpu"))
            lbl.setObjectName("kpiSub")
            self.gpu_cards_row.addWidget(lbl)
            return

        vendor_colors = {"NVIDIA": "#22c55e", "AMD": "#ef4444", "Intel": "#38bdf8"}
        for gpu in gpus:
            card = QFrame()
            card.setProperty("card", True)
            card.setMinimumWidth(220)
            card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
            card.setStyleSheet(
                f"background:{p['input_bg']}; border:1px solid {p['border']}; border-radius:10px;"
            )
            cl = QVBoxLayout(card)
            cl.setContentsMargins(12, 10, 12, 10)
            cl.setSpacing(6)

            top = QHBoxLayout()
            top.setSpacing(6)
            vcol = vendor_colors.get(gpu.vendor, p["primary"])
            v_badge = QLabel(gpu.vendor)
            v_badge.setStyleSheet(
                f"background:{p['card']}; color:{vcol}; border:1px solid {vcol}; "
                "border-radius:6px; padding:1px 7px; font-size:10px; font-weight:700;"
            )
            top.addWidget(v_badge)

            active_keys = self._active_verified_keys()
            is_ver = is_gpu_verified_current(gpu, active_keys)
            can_ver = can_verify_gpu_current(gpu)
            eff_gpu_state = "verified" if is_ver else gpu.health_state
            if not is_ver and gpu.is_disabled:
                hcol = p["text_muted"]
                badge_txt = tr.t("drv.gpu_state_disabled").upper()
            elif not is_ver and not gpu.is_active_display and gpu.health_state == "healthy":
                hcol = p["text_muted"]
                badge_txt = tr.t("drv.gpu_state_inactive").upper()
            else:
                hcol = self._health_color(eff_gpu_state)
                badge_key = "drv.state_verified" if is_ver else f"drv.gpu_state_{gpu.health_state}"
                badge_txt = tr.t(badge_key).upper()
            h_badge = QLabel(badge_txt)
            h_badge.setStyleSheet(
                f"color:{hcol}; font-size:10px; font-weight:700; border:none;"
            )
            top.addWidget(h_badge)
            top.addStretch(1)
            cl.addLayout(top)

            name_lbl = QLabel(gpu.name)
            name_lbl.setStyleSheet("font-size:13px; font-weight:700; border:none;")
            name_lbl.setWordWrap(True)
            cl.addWidget(name_lbl)

            ver_txt = gpu.friendly_version
            if gpu.friendly_version != gpu.driver_version:
                ver_txt = f"{gpu.friendly_version} ({gpu.driver_version})"
            dt_txt = gpu.driver_date.strftime("%Y-%m-%d") if gpu.driver_date else "N/A"
            age_txt = f"{gpu.age_days} {tr.t('toolbar.days_suffix')}" if (gpu.age_days is not None and gpu.age_days >= 0) else "—"
            info_lbl = QLabel(
                f"<span style='color:{p['text_muted']}; font-size:11px;'>"
                f"{html.escape(tr.t('drv.version'))}: <b style='color:{p['text']};'>{html.escape(ver_txt)}</b><br/>"
                f"{html.escape(tr.t('col.date'))}: <b style='color:{p['text']};'>{html.escape(dt_txt)}</b> ({html.escape(age_txt)})<br/>"
                f"{html.escape(tr.t('drv.crashes'))}: <b style='color:{p['critical'] if gpu.crash_count else p['healthy']};'>{gpu.crash_count}</b>"
                f"</span>"
            )
            info_lbl.setStyleSheet("border:none;")
            info_lbl.setTextFormat(Qt.TextFormat.RichText)
            cl.addWidget(info_lbl)

            if gpu.download_url or can_ver:
                act_row = FlowLayout(margin=0, h_spacing=6, v_spacing=4)
                if gpu.download_url:
                    btn = QPushButton(tr.t("drv.official_page"))
                    btn.setIcon(make_icon("external_link", p["accent"], 13))
                    btn.setIconSize(QSize(13, 13))
                    btn.setCursor(Qt.CursorShape.PointingHandCursor)
                    btn.clicked.connect(lambda _=False, url=gpu.download_url: QDesktopServices.openUrl(QUrl(url)))
                    act_row.addWidget(btn)
                if can_ver:
                    vbtn = QPushButton(
                        tr.t("drv.btn_unverify_driver") if is_ver else tr.t("drv.btn_verify_gpu")
                    )
                    vbtn.setProperty("variant", "chip")
                    vbtn.setToolTip(tr.t("drv.verified_safety_tip"))
                    vbtn.setCursor(Qt.CursorShape.PointingHandCursor)
                    vbtn.clicked.connect(lambda _=False, g=gpu: self._toggle_gpu_verified(g))
                    act_row.addWidget(vbtn)
                cl.addLayout(act_row)

            self.gpu_cards_row.addWidget(card)

    def _refresh_stats(self) -> None:
        p = get_palette(self._theme)
        tr = self._tr
        drvs = self._scan.drivers if self._scan else []
        missing = sum(1 for d in drvs if self._effective_driver_state(d) == "missing")
        prob = sum(1 for d in drvs if self._effective_driver_state(d) in {"missing", "critical", "warning", "outdated"})
        self.stat_total_lbl.setText(f"{tr.t('drv.total')}: {len(drvs)}")
        self.stat_total_lbl.setStyleSheet(
            f"background:{p['card_alt']}; color:{p['text']}; border:1px solid {p['border']}; "
            "border-radius:8px; padding:3px 9px; font-size:11px; font-weight:600;"
        )
        if missing > 0:
            self.stat_missing_lbl.setText(f"{tr.t('drv.missing_count')}: {missing}")
            self.stat_missing_lbl.setStyleSheet(
                f"background:{p['critical_soft']}; color:{p['critical']}; border:1px solid {p['critical']}; "
                "border-radius:8px; padding:3px 9px; font-size:11px; font-weight:700;"
            )
            self.stat_missing_lbl.setVisible(True)
        else:
            self.stat_missing_lbl.setVisible(False)
        self.stat_prob_lbl.setText(f"{tr.t('drv.attention_count')}: {prob}")
        fg = p["warning"] if prob > 0 else p["healthy"]
        bg = p["medium_soft"] if prob > 0 else p["healthy_soft"]
        self.stat_prob_lbl.setStyleSheet(
            f"background:{bg}; color:{fg}; border-radius:8px; padding:3px 9px; font-size:11px; font-weight:600;"
        )

    def _apply_filters(self) -> None:
        p = get_palette(self._theme)
        tr = self._tr
        query = self.search_edit.text().strip().lower()
        st = self.status_filter.currentData() or "all"
        cls_f = self.class_filter.currentData() or "all"

        prev_driver = self._current_detail_driver
        prev_key = (
            (prev_driver.hardware_id or prev_driver.device_name, prev_driver.driver_version)
            if prev_driver is not None
            else None
        )

        filtered: list[DriverRecord] = []
        for d in (self._scan.drivers if self._scan else []):
            eff = self._effective_driver_state(d)
            if st == "missing" and eff != "missing":
                continue
            if st == "problematic" and eff not in {"missing", "critical", "warning"}:
                continue
            if st == "outdated" and eff != "outdated":
                continue
            if st == "unsigned" and d.is_signed:
                continue
            if st == "healthy" and eff not in {"healthy", "verified"}:
                continue
            if cls_f != "all" and d.device_class != cls_f:
                continue
            if (
                not query
                and self.chk_hide_inactive.isChecked()
                and eff not in {"missing", "critical", "warning"}
                and (d.is_disabled or not d.is_present or d.is_unused_aux)
            ):
                continue
            if query:
                hay = f"{d.device_name} {d.device_class} {d.manufacturer} {d.driver_version} {d.inf_name} {d.hardware_id} {d.hardware_vendor_hint}".lower()
                if query not in hay:
                    continue
            filtered.append(d)

        self._filtered = filtered
        self.table.blockSignals(True)
        self.table.setRowCount(len(filtered))
        for row, d in enumerate(filtered):
            eff_state = self._effective_driver_state(d)
            st_item = QTableWidgetItem(tr.t(f"drv.state_{eff_state}").upper())
            st_item.setForeground(QColor(self._health_color(eff_state)))
            st_item.setFont(self._bold_font)
            st_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            dev_item = QTableWidgetItem(d.device_name)
            cls_item = QTableWidgetItem(d.device_class)
            cls_item.setForeground(QColor(p["text_muted"]))
            ver_item = QTableWidgetItem(d.driver_version or "—")
            ver_item.setFont(self._mono_font)
            dt_txt = d.driver_date.strftime("%Y-%m-%d") if d.driver_date else "N/A"
            dt_item = QTableWidgetItem(dt_txt)
            dt_item.setForeground(QColor(p["text_muted"]))
            sig_item = QTableWidgetItem(tr.t("report.yes") if d.is_signed else tr.t("report.no"))
            sig_item.setForeground(QColor(p["healthy"] if d.is_signed else p["critical"]))
            sig_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            ev_item = QTableWidgetItem(str(d.related_events) if d.related_events else "—")
            ev_item.setFont(self._mono_font)
            ev_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if d.related_events > 0:
                ev_item.setForeground(QColor(p["high"]))

            self.table.setItem(row, 0, st_item)
            self.table.setItem(row, 1, dev_item)
            self.table.setItem(row, 2, cls_item)
            self.table.setItem(row, 3, ver_item)
            self.table.setItem(row, 4, dt_item)
            self.table.setItem(row, 5, sig_item)
            self.table.setItem(row, 6, ev_item)

        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.blockSignals(False)

        if filtered:
            target_row = 0
            if prev_key is not None:
                for idx, fd in enumerate(filtered):
                    if (fd.hardware_id or fd.device_name, fd.driver_version) == prev_key:
                        target_row = idx
                        break
            self.table.selectRow(target_row)
            self._show_detail(filtered[target_row])
        else:
            self._current_detail_driver = None
            self._current_vendor_url = ""
            self._current_oem_url = ""
            self.det_badge.setVisible(False)
            self.det_title.setText(tr.t("drv.empty"))
            self.det_meta.setText("")
            self.btn_vendor_official.setVisible(False)
            self.btn_oem_official.setVisible(False)
            self.btn_ms_catalog_inapp.setVisible(False)
            self.btn_verify_driver.setVisible(False)
            self.btn_copy_hwid.setVisible(False)
            self.btn_ms_catalog_exact.setVisible(False)
            self.btn_ms_catalog.setVisible(False)
            self.det_catalog_hint.setVisible(False)
            self.det_outdated_note.setVisible(False)

    def _on_selected(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._filtered):
            self._show_detail(self._filtered[idx])

    def _show_detail(self, d: DriverRecord) -> None:
        p = get_palette(self._theme)
        tr = self._tr
        self._current_detail_driver = d
        eff_state = self._effective_driver_state(d)
        col = self._health_color(eff_state)
        self.det_badge.setVisible(True)
        self.det_badge.setText(tr.t(f"drv.state_{eff_state}").upper())
        self.det_badge.setStyleSheet(
            f"background:{p['card_alt']}; color:{col}; border:1px solid {col}; "
            "border-radius:10px; padding:3px 10px; font-size:11px; font-weight:700;"
        )
        self.det_title.setText(d.device_name)
        dt_txt = d.driver_date.strftime("%Y-%m-%d") if d.driver_date else "N/A"
        age_txt = f"{d.age_days} {tr.t('toolbar.days_suffix')}" if (d.age_days is not None and d.age_days >= 0) else "—"
        rows = [
            (tr.t("drv.col_class"), d.device_class or "—"),
            (tr.t("drv.manufacturer"), d.manufacturer or "—"),
            (tr.t("drv.version"), d.driver_version or "—"),
            (tr.t("col.date"), f"{dt_txt} ({age_txt})"),
            (tr.t("drv.inf"), d.inf_name or "—"),
            (tr.t("drv.col_signed"), tr.t("report.yes") if d.is_signed else tr.t("report.no")),
            (tr.t("drv.signer"), d.signer or "—"),
            (tr.t("drv.error_code"), str(d.error_code) if d.error_code else "0 (OK)"),
            (tr.t("drv.col_events"), str(d.related_events)),
        ]
        if d.hardware_id:
            rows.append((tr.t("drv.hardware_id"), d.hardware_id))
        if d.hardware_vendor_hint:
            rows.append((tr.t("drv.vendor_hint"), d.hardware_vendor_hint))

        self.det_meta.setText(
            "<table style='font-size:12px;'>"
            + "".join(
                f"<tr><td style='color:{p['text_muted']}; padding:2px 8px 2px 0;'>{html.escape(k)}:</td>"
                f"<td style='color:{p['text']}; font-weight:600; padding:2px 0;'>{html.escape(v)}</td></tr>"
                for k, v in rows
            )
            + "</table>"
        )

        if d.is_unused_aux:
            self.det_outdated_note.setText(tr.t("drv.unused_aux_audio_note"))
            self.det_outdated_note.setStyleSheet(
                f"background:{p['card_alt']}; color:{p['text_muted']}; "
                f"border:1px solid {p['border']}; border-radius:8px; padding:6px 8px; font-size:11px;"
            )
            self.det_outdated_note.setVisible(True)
        elif d.is_disabled:
            self.det_outdated_note.setText(tr.t("drv.disabled_device_note"))
            self.det_outdated_note.setStyleSheet(
                f"background:{p['card_alt']}; color:{p['text_muted']}; "
                f"border:1px solid {p['border']}; border-radius:8px; padding:6px 8px; font-size:11px;"
            )
            self.det_outdated_note.setVisible(True)
        elif eff_state == "outdated" and d.error_code == 0 and d.related_events == 0:
            self.det_outdated_note.setText(tr.t("drv.outdated_no_error_note"))
            self.det_outdated_note.setStyleSheet(
                f"background:{p['accent_soft']}; color:{p['text']}; "
                f"border:1px solid {p['border']}; border-radius:8px; padding:6px 8px; font-size:11px;"
            )
            self.det_outdated_note.setVisible(True)
        else:
            self.det_outdated_note.setVisible(False)

        if can_verify_driver_current(d):
            is_ver = is_driver_verified_current(d, self._active_verified_keys())
            self.btn_verify_driver.setText(
                tr.t("drv.btn_unverify_driver") if is_ver else tr.t("drv.btn_verify_driver")
            )
            self.btn_verify_driver.setToolTip(tr.t("drv.verified_safety_tip"))
            self.btn_verify_driver.setVisible(True)
        else:
            self.btn_verify_driver.setVisible(False)

        self._copied_timer.stop()
        self.btn_copy_hwid.setText(tr.t("drv.btn_copy_hwid"))
        self.btn_copy_hwid.setIcon(make_icon("copy", p["text"], 12))
        self.btn_copy_hwid.setIconSize(QSize(12, 12))
        self.btn_copy_hwid.setVisible(bool(d.hardware_id))

        show_catalog = bool(d.hardware_id or d.device_name)
        os_lbl = (self._profile.os_label if (self._profile and self._profile.os_label) else detect_windows_os_label())
        subsys = extract_subsys_code(d.hardware_id)
        exact_url = microsoft_catalog_exact_url(d.hardware_id)

        oem_url = ""
        oem_label = ""
        if self._profile is not None:
            oem_url = (
                self._profile.bios_status.support_url
                if self._profile.bios_status and self._profile.bios_status.support_url
                else self._profile.official_support_url
            )
            oem_label = self._profile.device_label
        sources = resolve_driver_download_sources(
            d,
            oem_support_url=oem_url,
            oem_device_label=oem_label,
        )
        source_note = ""
        if sources:
            src0 = sources[0]
            self._current_vendor_url = src0.url
            key0 = "drv.btn_official_vendor" if src0.kind == "vendor" else "drv.btn_official_oem"
            self.btn_vendor_official.setText(tr.t(key0, vendor=src0.vendor))
            self.btn_vendor_official.setIcon(make_icon("external_link", "#ffffff", 12))
            self.btn_vendor_official.setIconSize(QSize(12, 12))
            self.btn_vendor_official.setToolTip(src0.url)
            self.btn_vendor_official.setVisible(True)
            if src0.note_key:
                source_note = tr.t(src0.note_key)
        else:
            self._current_vendor_url = ""
            self.btn_vendor_official.setVisible(False)

        if len(sources) >= 2:
            src1 = sources[1]
            self._current_oem_url = src1.url
            key1 = "drv.btn_official_vendor" if src1.kind == "vendor" else "drv.btn_official_oem"
            self.btn_oem_official.setText(tr.t(key1, vendor=src1.vendor))
            self.btn_oem_official.setIcon(make_icon("external_link", p["accent"], 12))
            self.btn_oem_official.setIconSize(QSize(12, 12))
            self.btn_oem_official.setToolTip(src1.url)
            self.btn_oem_official.setVisible(True)
        else:
            self._current_oem_url = ""
            self.btn_oem_official.setVisible(False)

        self.btn_ms_catalog_inapp.setText(tr.t("drv.btn_ms_catalog_inapp"))
        self.btn_ms_catalog_inapp.setIcon(make_icon("update", p["accent"], 12))
        self.btn_ms_catalog_inapp.setIconSize(QSize(12, 12))
        self.btn_ms_catalog_inapp.setVisible(show_catalog)

        if subsys and exact_url:
            self.btn_ms_catalog_exact.setText(tr.t("drv.btn_ms_catalog_exact", subsys=subsys))
            self.btn_ms_catalog_exact.setIcon(make_icon("search", p["accent"], 12))
            self.btn_ms_catalog_exact.setIconSize(QSize(12, 12))
            self.btn_ms_catalog_exact.setVisible(True)

            self.btn_ms_catalog.setText(tr.t("drv.btn_ms_catalog_generic"))
            self.btn_ms_catalog.setIcon(make_icon("search", p["text_muted"], 12))
            self.btn_ms_catalog.setIconSize(QSize(12, 12))
            self.btn_ms_catalog.setVisible(True)

            guide_txt = tr.t("drv.catalog_guide_subsys", os=os_lbl, subsys=subsys)
        else:
            self.btn_ms_catalog_exact.setVisible(False)
            self.btn_ms_catalog.setText(tr.t("drv.btn_ms_catalog"))
            self.btn_ms_catalog.setIcon(make_icon("search", p["accent"], 12))
            self.btn_ms_catalog.setIconSize(QSize(12, 12))
            self.btn_ms_catalog.setVisible(show_catalog)

            guide_txt = tr.t("drv.catalog_guide_generic", os=os_lbl)

        self.det_catalog_hint.setText(f"{source_note}\n\n{guide_txt}" if source_note else guide_txt)
        self.det_catalog_hint.setStyleSheet(f"color:{p['text_muted']}; font-size:11px; padding-top:2px;")
        self.det_catalog_hint.setVisible(show_catalog or bool(source_note))

    def _open_current_vendor_url(self) -> None:
        if self._current_vendor_url:
            QDesktopServices.openUrl(QUrl(self._current_vendor_url))

    def _open_current_oem_url(self) -> None:
        if self._current_oem_url:
            QDesktopServices.openUrl(QUrl(self._current_oem_url))

    def _open_catalog_lookup_dialog(self) -> None:
        d = self._current_detail_driver
        if d is None:
            return
        dlg = CatalogLookupDialog(
            driver=d,
            translator=self._tr,
            theme=self._theme,
            profile=self._profile,
            drv_scan=self._scan,
            is_demo=self._is_demo,
            parent=self,
        )
        dlg.exec()
        if dlg.changed:
            if not self._is_demo:
                self._pending_drivers = []
                self.set_wua_firmware_alerts(list(self._firmware_alerts))
            self.drivers_changed.emit()

    def _open_current_ms_catalog_exact(self) -> None:
        d = self._current_detail_driver
        if d is None:
            return
        url = microsoft_catalog_exact_url(d.hardware_id)
        if url:
            QDesktopServices.openUrl(QUrl(url))

    def _copy_current_hwid(self) -> None:
        if self._current_detail_driver is None or not self._current_detail_driver.hardware_id:
            return
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self._current_detail_driver.hardware_id)
        self.btn_copy_hwid.setText(self._tr.t("drv.btn_copied_hwid"))
        self._copied_timer.start(1800)

    def _reset_copy_btn_label(self) -> None:
        self.btn_copy_hwid.setText(self._tr.t("drv.btn_copy_hwid"))

    def _open_current_ms_catalog(self) -> None:
        d = self._current_detail_driver
        if d is None:
            return
        url = microsoft_catalog_url(d.hardware_id, d.device_name)
        if url:
            QDesktopServices.openUrl(QUrl(url))

    def apply_theme(self, theme: str) -> None:
        self._theme = theme
        p = get_palette(theme)
        self.gpu_icon_lbl.setPixmap(make_pixmap("driver", p["accent"], 16))
        self.search_icon.setPixmap(make_pixmap("search", p["text_muted"], 15))
        self.det_catalog_hint.setStyleSheet(f"color:{p['text_muted']}; font-size:11px; padding-top:2px;")
        self._rebuild_command_center()
        self._rebuild_gpu_cards()
        self._refresh_stats()
        self._apply_filters()

    def retranslate_ui(self) -> None:
        tr = self._tr
        self.gpu_section_lbl.setText(tr.t("drv.gpu_section"))
        self.search_edit.setPlaceholderText(tr.t("drv.search_placeholder"))
        self.chk_hide_inactive.setText(tr.t("drv.hide_inactive_chk"))

        prev_st = self.status_filter.currentData()
        self.status_filter.blockSignals(True)
        self.status_filter.clear()
        for k, tkey in (
            ("all", "drv.filter_all"),
            ("missing", "drv.filter_missing"),
            ("problematic", "drv.filter_problematic"),
            ("outdated", "drv.filter_outdated"),
            ("unsigned", "drv.filter_unsigned"),
            ("healthy", "drv.filter_healthy"),
        ):
            self.status_filter.addItem(tr.t(tkey), k)
        self.status_filter.setCurrentIndex(max(0, self.status_filter.findData(prev_st)))
        self.status_filter.blockSignals(False)

        self._rebuild_command_center()
        self._rebuild_class_filter()
        self.det_catalog_hint.setText(tr.t("drv.catalog_version_hint"))
        self.table.setHorizontalHeaderLabels(
            [
                tr.t("report.status"),
                tr.t("drv.col_device"),
                tr.t("drv.col_class"),
                tr.t("drv.version"),
                tr.t("col.date"),
                tr.t("drv.col_signed"),
                tr.t("drv.col_events"),
            ]
        )
        self._rebuild_gpu_cards()
        self._refresh_stats()
        self._apply_filters()
