"""Main window for WhyCrash: Modern 7-view App Shell orchestrating modular tab widgets."""

from __future__ import annotations

import ctypes
import json
import os
from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import QSettings, QSize, Qt, QTimer, QUrl
from PyQt6.QtGui import QAction, QDesktopServices, QDragEnterEvent, QDragMoveEvent, QDropEvent, QGuiApplication, QIcon
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from core.analyzer import (
    AnalysisReport,
    Analyzer,
    DiagnosticFinding,
    DumpFinding,
    FullScanWorker,
    detect_new_bsod_dumps,
)
from core.bsod_photo import SUPPORTED_IMAGE_SUFFIXES
from core.demo_data import (
    generate_demo_baseline_snapshot,
    generate_demo_dataset,
    generate_demo_drivers,
    generate_demo_hardware,
    generate_demo_pending_updates,
    generate_demo_updates,
    generate_demo_wer_crashes,
    generate_demo_wua_drivers,
)
from core.dump_scanner import (
    WINDBG_DOWNLOAD_URL,
    DumpScanResult,
    WinDbgInstallWorker,
    WinDbgWorker,
    find_cdb_exe,
    parse_minidump,
)
from core.event_reader import EventRecord, LiveWatchWorker, fetch_events_from_evtx
from core.hardware_scanner import format_hardware_summary
from core.i18n import Translator
from core.ignore_rules import IgnoreRule, load_ignore_rules, make_ignore_key, rules_to_key_set, save_ignore_rules
from core.incident_engine import CorrelatedIncident
from core.local_ai import (
    AIConfig,
    LocalAIWorker,
    build_dump_prompt,
    build_event_prompt,
    build_system_advisor_prompt,
)
from core.reporter import (
    export_pdf_report,
    export_support_bundle,
    generate_forum_summary,
    generate_html_report,
    generate_markdown_report,
)
from core.log_cleaner import (
    EventLogClearResult,
    EventLogClearWorker,
    delete_dump_file,
    delete_old_dumps,
    find_old_dumps,
    requires_admin_for_dump,
)
from core.snapshot_manager import build_snapshot, list_snapshots, save_snapshot
from core.update_analyzer import PendingUpdate, PendingUpdatesWorker
from core.utils import (
    APP_AUTHOR,
    APP_AUTHOR_URL,
    APP_NAME,
    APP_VERSION,
    anonymize_text,
    enable_uipi_file_drop,
    extract_wm_dropfiles,
    format_bytes,
    get_system_info,
    is_admin,
    is_startup_enabled,
    relaunch_as_admin,
    set_startup_enabled,
)

from core.app_center import is_app_profile_json
from core.health_certificate import export_health_certificate_pdf, export_health_certificate_png
from core.live_telemetry import LiveTelemetryReader
from core.network_power_scanner import NetworkPowerReport
from core.stutter_monitor import BlackBoxRecorder, BlackBoxSample, StutterTelemetryReader
from .ai_dialog import AISettingsDialog
from .app_center_tab import AppCenterTabWidget
from .app_update_dialog import AppUpdateDialog
from .bsod_photo_dialog import BSODPhotoDialog
from .bsod_tab import BsodTabWidget
from .clear_logs_dialog import ClearEventLogsDialog
from .diff_dialog import SnapshotDiffDialog
from .drivers_tab import DriversTabWidget
from .events_tab import EventsTabWidget
from .guide_dialog import WhyCrashGuideDialog
from .hardware_tools_tab import HardwareToolsTabWidget
from .icons import make_brand_pixmap, make_icon, make_pixmap
from .ignore_rules_dialog import IgnoreRulesDialog
from .incident_dialog import IncidentDetailDialog
from .kernel_tab import KernelDriversTabWidget
from .overview_tab import OverviewTabWidget
from .storage_tab import StorageAppsTabWidget
from .styles import FlowLayout, get_palette, get_stylesheet
from .updates_tab import UpdatesTabWidget


class MainWindow(QMainWindow):
    """Primary desktop window orchestrating scanning, live watch, AI analysis, tools, and reporting."""

    def __init__(
        self,
        translator: Translator,
        demo: bool = False,
        icon: QIcon | None = None,
        auto_scan: bool = True,
        start_in_tray: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tr = translator
        self._settings = QSettings(APP_NAME, APP_NAME)
        self._theme = self._settings.value("ui/theme", "dark", type=str) or "dark"
        self._ai_config = AIConfig.load()
        self._ignore_rules: list[IgnoreRule] = load_ignore_rules(self._settings)
        self._minimize_to_tray = bool(self._settings.value("ui/minimize_to_tray", False, type=bool))
        self._force_quit = False
        self._start_in_tray = bool(start_in_tray)
        self._tray_icon: QSystemTrayIcon | None = None
        self._tray_last_notif_tab = 0
        self._tray_last_notif_key = ""
        self._black_box = BlackBoxRecorder(max_samples=30, max_snapshots=5)
        self._bb_telemetry_reader: LiveTelemetryReader | None = None
        self._bb_stutter_reader: StutterTelemetryReader | None = None
        self._blackbox_timer = QTimer(self)
        self._blackbox_timer.setInterval(2000)
        self._blackbox_timer.timeout.connect(self._tick_background_blackbox)
        self._sidebar_width = 256
        self._report: AnalysisReport | None = None
        self._ai_notes: dict[tuple[str, str], str] = {}
        self._pending_updates: list[PendingUpdate] = []
        self._real_pending_updates: list[PendingUpdate] | None = None
        self._uac_dismissed = False
        self._export_anonymize = True
        self._current_view = 0
        self._dirty_theme_tabs: set[int] = set()
        self._dirty_report_tabs: set[int] = set()
        self._startup_bsod_checked = False
        prev_ts_raw = self._settings.value("startup/last_open_ts", "", type=str) or ""
        try:
            self._prev_open_ts: datetime | None = datetime.fromisoformat(prev_ts_raw) if prev_ts_raw else None
        except ValueError:
            self._prev_open_ts = None

        self._scan_worker: FullScanWorker | None = None
        self._live_worker: LiveWatchWorker | None = None
        self._ai_worker: LocalAIWorker | None = None
        self._windbg_worker: WinDbgWorker | None = None
        self._windbg_install_worker: WinDbgInstallWorker | None = None
        self._pending_worker: PendingUpdatesWorker | None = None
        self._clear_logs_worker: EventLogClearWorker | None = None
        self._pending_security_dismissed = False
        self._pending_updates_checked_once = False

        self._ai_target_id: str = ""
        self._ai_target_lang: str = ""
        self._ai_stream_buf: list[str] = []
        self._ai_set_text_cb = None
        self._ai_set_busy_cb = None

        self._demo_mode = bool(demo)
        self._device_change_timer = QTimer(self)
        self._device_change_timer.setSingleShot(True)
        self._device_change_timer.setInterval(400)
        self._device_change_timer.timeout.connect(self._on_debounced_device_change)
        self._uipi_enabled = False

        if icon is not None:
            self.setWindowIcon(icon)
        self.setMinimumSize(860, 540)
        init_w, init_h = 1340, 840
        screen = QGuiApplication.primaryScreen()
        if screen is not None:
            avail = screen.availableGeometry()
            if avail.width() > 0 and avail.height() > 0:
                init_w = min(init_w, max(860, avail.width() - 32))
                init_h = min(init_h, max(540, avail.height() - 48))
        self.resize(init_w, init_h)
        self.setAcceptDrops(True)

        self._build_ui()
        self._setup_tray(icon)
        self._tr.language_changed.connect(self.retranslate_ui)
        self.apply_theme(self._theme)
        self.retranslate_ui()
        self.switch_view(0)

        if self._demo_mode:
            self.demo_btn.blockSignals(True)
            self.demo_btn.setChecked(True)
            self.demo_btn.blockSignals(False)
            self._load_demo_data()
        elif auto_scan:
            QTimer.singleShot(120, self.start_scan)
        if self._start_in_tray and self.has_tray_icon():
            QTimer.singleShot(400, lambda: self.live_btn.setChecked(True))

    # ------------------------------------------------------------------
    # UI Construction (Modern App Shell)
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        shell = QHBoxLayout(central)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)

        self.sidebar = self._build_sidebar()
        shell.addWidget(self.sidebar)

        workspace = QWidget()
        ws_layout = QVBoxLayout(workspace)
        ws_layout.setContentsMargins(0, 0, 0, 0)
        ws_layout.setSpacing(0)

        self.top_bar = self._build_top_bar()
        ws_layout.addWidget(self.top_bar)

        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(14, 10, 14, 10)
        body_layout.setSpacing(12)
        ws_layout.addWidget(body, 1)

        # Smart UAC Banner
        self.uac_banner = QFrame()
        self.uac_banner.setObjectName("uacBanner")
        ub = QHBoxLayout(self.uac_banner)
        ub.setContentsMargins(14, 9, 10, 9)
        ub.setSpacing(10)
        self.uac_icon_lbl = QLabel()
        self.uac_icon_lbl.setFixedSize(18, 18)
        self.uac_label = QLabel()
        self.uac_label.setWordWrap(True)
        self.uac_relaunch_btn = QPushButton()
        self.uac_relaunch_btn.setProperty("variant", "primary")
        self.uac_relaunch_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.uac_relaunch_btn.clicked.connect(self._on_relaunch_admin)
        self.uac_dismiss_btn = QPushButton()
        self.uac_dismiss_btn.setFixedSize(28, 28)
        self.uac_dismiss_btn.setIconSize(QSize(14, 14))
        self.uac_dismiss_btn.setProperty("variant", "ghost")
        self.uac_dismiss_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.uac_dismiss_btn.clicked.connect(self._dismiss_uac_banner)
        ub.addWidget(self.uac_icon_lbl)
        ub.addWidget(self.uac_label, 1)
        ub.addWidget(self.uac_relaunch_btn)
        ub.addWidget(self.uac_dismiss_btn)
        body_layout.addWidget(self.uac_banner)
        self._update_uac_banner_visibility()

        # 6 Modular Stacked Views
        self.stack = QStackedWidget()
        self.overview_tab = OverviewTabWidget(self._tr, self._theme, self)
        self.overview_tab.switch_view_requested.connect(self.switch_view)
        self.overview_tab.timeline_item_requested.connect(self._on_timeline_item_clicked)
        self.overview_tab.export_cert_requested.connect(self._export_health_certificate)
        self.overview_tab.open_app_center_requested.connect(self._on_open_app_center_fix)
        self.overview_tab.incident_selected.connect(self._open_incident_dialog)
        self.overview_tab.top_issue_selected.connect(self._on_top_issue_selected)
        self.overview_tab.dismiss_security_banner_requested.connect(self._dismiss_security_banner)
        self.overview_tab.advisor_requested.connect(self._ask_ai_system_advisor)
        self.overview_tab.advisor_cancel_requested.connect(self._cancel_ai)
        self.overview_tab.copy_text_requested.connect(self._copy_text)

        self.events_tab = EventsTabWidget(self._tr, self._theme, self)
        self.events_tab.ask_ai_requested.connect(self._ask_ai_for_event)
        self.events_tab.cancel_ai_requested.connect(self._cancel_ai)
        self.events_tab.copy_text_requested.connect(self._copy_text)
        self.events_tab.copy_anonymized_requested.connect(self._copy_event_anonymized)
        self.events_tab.noise_filter_changed.connect(self._on_noise_filter_changed)
        self.events_tab.import_evtx_requested.connect(self._open_import_evtx)
        self.events_tab.manage_ignores_requested.connect(self._open_ignore_rules_dialog)
        self.events_tab.toggle_mute_requested.connect(self._toggle_mute_rule)
        self.events_tab.open_repair_tool_requested.connect(self._open_repair_tool)
        self.events_tab.clear_logs_requested.connect(self._on_clear_event_logs)

        self.dumps_tab = BsodTabWidget(self._tr, self._theme, self)
        self.dumps_tab.inspect_dump_requested.connect(self._open_manual_dump)
        self.dumps_tab.photo_bsod_requested.connect(lambda: self._open_bsod_photo_dialog(None))
        self.dumps_tab.install_windbg_requested.connect(self._install_windbg)
        self.dumps_tab.run_windbg_requested.connect(self._run_windbg_for_dump)
        self.dumps_tab.relaunch_admin_requested.connect(self._on_relaunch_admin)
        self.dumps_tab.ask_ai_requested.connect(self._ask_ai_for_dump)
        self.dumps_tab.cancel_ai_requested.connect(self._cancel_ai)
        self.dumps_tab.copy_text_requested.connect(self._copy_text)
        self.dumps_tab.open_repair_tool_requested.connect(self._open_repair_tool)
        self.dumps_tab.delete_dump_requested.connect(self._on_delete_selected_dump)
        self.dumps_tab.cleanup_old_dumps_requested.connect(self._on_cleanup_old_dumps)

        self.updates_tab = UpdatesTabWidget(self._tr, self._theme, self)
        self.updates_tab.check_pending_requested.connect(self._on_check_pending_updates)

        self.drivers_tab = DriversTabWidget(self._tr, self._theme, self)
        self.drivers_tab.drivers_changed.connect(self._on_drivers_changed)
        self.drivers_tab.wua_pending_refresh_requested.connect(self._on_check_pending_updates)
        self.hardware_tools_tab = HardwareToolsTabWidget(self._tr, self._theme, self)
        self.hardware_tools_tab.set_black_box_recorder(self._black_box)
        self.hardware_tools_tab.export_cert_requested.connect(self._export_health_certificate)
        self.hardware_tools_tab.network_report_updated.connect(self._on_network_report_updated)
        self.storage_tab = StorageAppsTabWidget(self._tr, self._theme, self)
        self.storage_tab.open_in_uninstaller_requested.connect(self._jump_to_uninstaller)
        self.kernel_tab = KernelDriversTabWidget(self._tr, self._theme, self)
        self.kernel_tab.search_events_requested.connect(self._jump_to_events_search)
        self.app_center_tab = AppCenterTabWidget(self._tr, self._theme, self)
        self.uninstaller_tab = self.app_center_tab.uninstaller_tab

        self.stack.addWidget(self.overview_tab)
        self.stack.addWidget(self.events_tab)
        self.stack.addWidget(self.dumps_tab)
        self.stack.addWidget(self.updates_tab)
        self.stack.addWidget(self.drivers_tab)
        self.stack.addWidget(self.hardware_tools_tab)
        self.stack.addWidget(self.storage_tab)
        self.stack.addWidget(self.kernel_tab)
        self.stack.addWidget(self.app_center_tab)
        self.stack.currentChanged.connect(self._on_stack_changed)
        body_layout.addWidget(self.stack, 1)

        shell.addWidget(workspace, 1)

        # Status Bar
        sb = self.statusBar()
        self.status_label = QLabel()
        sb.addWidget(self.status_label, 1)

        self.progress_bar = QProgressBar()
        self.progress_bar.setFixedWidth(140)
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(False)
        sb.addPermanentWidget(self.progress_bar)

        self.live_badge = QLabel()
        self.live_badge.setObjectName("badgePill")
        self.live_badge.setVisible(False)
        sb.addPermanentWidget(self.live_badge)

        self.demo_badge = QLabel()
        self.demo_badge.setObjectName("badgePill")
        self.demo_badge.setVisible(False)
        sb.addPermanentWidget(self.demo_badge)

        self.ai_badge = QLabel()
        self.ai_badge.setObjectName("badgePill")
        sb.addPermanentWidget(self.ai_badge)

        self.status_dev_lbl = QPushButton(f"{APP_NAME} v{APP_VERSION} • {APP_AUTHOR}")
        self.status_dev_lbl.setObjectName("statusDevLink")
        self.status_dev_lbl.setCursor(Qt.CursorShape.PointingHandCursor)
        self.status_dev_lbl.setToolTip(APP_AUTHOR_URL)
        self.status_dev_lbl.setFlat(True)
        self.status_dev_lbl.clicked.connect(self._open_author_github)
        self.status_dev_lbl.setContentsMargins(6, 0, 4, 0)
        sb.addPermanentWidget(self.status_dev_lbl)

    def _build_sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(256)

        lay = QVBoxLayout(sidebar)
        lay.setContentsMargins(12, 16, 12, 12)
        lay.setSpacing(8)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        self.brand_icon_lbl = QLabel()
        self.brand_icon_lbl.setFixedSize(34, 34)
        self.brand_icon_lbl.setPixmap(make_brand_pixmap(34))
        brand_row.addWidget(self.brand_icon_lbl, 0, Qt.AlignmentFlag.AlignTop)

        brand_text_col = QVBoxLayout()
        brand_text_col.setSpacing(1)
        self.brand_title = QLabel(APP_NAME)
        self.brand_title.setObjectName("brandTitle")
        self.brand_sub = QLabel()
        self.brand_sub.setObjectName("brandSub")
        self.brand_sub.setWordWrap(True)
        self.brand_sub.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        brand_text_col.addWidget(self.brand_title)
        brand_text_col.addWidget(self.brand_sub)
        brand_row.addLayout(brand_text_col, 1)
        lay.addLayout(brand_row)

        badge_row = QHBoxLayout()
        badge_row.setContentsMargins(0, 4, 0, 2)
        self.health_badge = QLabel()
        self.health_badge.setObjectName("badgePill")
        self.health_badge.setMinimumHeight(24)
        badge_row.addWidget(self.health_badge)
        badge_row.addStretch(1)
        lay.addLayout(badge_row)

        self._sidebar_dividers: list[QFrame] = []
        lay.addWidget(self._make_divider())

        # Scrollable middle section prevents nav/tool buttons from crushing at compact heights
        self.sidebar_scroll = QScrollArea()
        self.sidebar_scroll.setWidgetResizable(True)
        self.sidebar_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.sidebar_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.sidebar_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.sidebar_scroll.setStyleSheet(
            "QScrollArea { background: transparent; border: none; }"
            "QScrollArea > QWidget > QWidget { background: transparent; }"
        )
        mid_container = QWidget()
        mid_lay = QVBoxLayout(mid_container)
        mid_lay.setContentsMargins(0, 2, 2, 4)
        mid_lay.setSpacing(4)

        self.nav_section_lbl = QLabel()
        self.nav_section_lbl.setObjectName("mutedLabel")
        self.nav_section_lbl.setStyleSheet(
            "font-size: 10px; font-weight: 700; letter-spacing: 0.8px; padding: 4px 4px 2px 4px;"
        )
        mid_lay.addWidget(self.nav_section_lbl)

        self.nav_overview_btn = self._make_nav_button(0)
        self.nav_events_btn = self._make_nav_button(1)
        self.nav_dumps_btn = self._make_nav_button(2)
        self.nav_updates_btn = self._make_nav_button(3)
        self.nav_drivers_btn = self._make_nav_button(4)
        self.nav_hardware_btn = self._make_nav_button(5)
        self.nav_storage_btn = self._make_nav_button(6)
        self.nav_kernel_btn = self._make_nav_button(7)
        self.nav_uninstaller_btn = self._make_nav_button(8)
        self._nav_buttons = [
            self.nav_overview_btn,
            self.nav_events_btn,
            self.nav_dumps_btn,
            self.nav_updates_btn,
            self.nav_drivers_btn,
            self.nav_hardware_btn,
            self.nav_storage_btn,
            self.nav_kernel_btn,
            self.nav_uninstaller_btn,
        ]
        for btn in self._nav_buttons:
            mid_lay.addWidget(btn)

        mid_lay.addSpacing(4)
        mid_lay.addWidget(self._make_divider())

        self.tools_section_lbl = QLabel()
        self.tools_section_lbl.setObjectName("mutedLabel")
        self.tools_section_lbl.setStyleSheet(
            "font-size: 10px; font-weight: 700; letter-spacing: 0.8px; padding: 4px 4px 2px 4px;"
        )
        mid_lay.addWidget(self.tools_section_lbl)

        self.live_btn = QPushButton()
        self.live_btn.setCheckable(True)
        self.live_btn.setProperty("variant", "activeToggle")
        self.live_btn.setIconSize(QSize(16, 16))
        self.live_btn.setMinimumHeight(34)
        self.live_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.live_btn.setStyleSheet("text-align: left; padding: 6px 11px;")
        self.live_btn.toggled.connect(self._on_toggle_live_watch)
        mid_lay.addWidget(self.live_btn)

        self.demo_btn = QPushButton()
        self.demo_btn.setCheckable(True)
        self.demo_btn.setProperty("variant", "activeToggle")
        self.demo_btn.setIconSize(QSize(16, 16))
        self.demo_btn.setMinimumHeight(34)
        self.demo_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.demo_btn.setStyleSheet("text-align: left; padding: 6px 11px;")
        self.demo_btn.toggled.connect(self._on_toggle_demo)
        mid_lay.addWidget(self.demo_btn)

        self.ai_btn = QPushButton()
        self.ai_btn.setIconSize(QSize(16, 16))
        self.ai_btn.setMinimumHeight(34)
        self.ai_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ai_btn.setStyleSheet("text-align: left; padding: 6px 11px;")
        self.ai_btn.clicked.connect(self._open_ai_settings)
        mid_lay.addWidget(self.ai_btn)

        self.sidebar_ai_model_lbl = QLabel()
        self.sidebar_ai_model_lbl.setObjectName("mutedLabel")
        self.sidebar_ai_model_lbl.setWordWrap(True)
        self.sidebar_ai_model_lbl.setContentsMargins(6, 0, 4, 2)
        mid_lay.addWidget(self.sidebar_ai_model_lbl)

        mid_lay.addStretch(1)
        self.sidebar_scroll.setWidget(mid_container)
        lay.addWidget(self.sidebar_scroll, 1)

        seg = QFrame()
        seg.setObjectName("segmentedFrame")
        seg_lay = QHBoxLayout(seg)
        seg_lay.setContentsMargins(4, 4, 4, 4)
        seg_lay.setSpacing(4)

        self.theme_btn = QPushButton()
        self.theme_btn.setIconSize(QSize(15, 15))
        self.theme_btn.setMinimumHeight(30)
        self.theme_btn.setProperty("variant", "ghost")
        self.theme_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.theme_btn.clicked.connect(self._toggle_theme)
        seg_lay.addWidget(self.theme_btn, 1)

        self.lang_btn = QPushButton()
        self.lang_btn.setIconSize(QSize(15, 15))
        self.lang_btn.setMinimumHeight(30)
        self.lang_btn.setProperty("variant", "ghost")
        self.lang_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.lang_menu = QMenu(self)
        self.lang_actions: dict[str, QAction] = {}
        for code, label in (("en", "English (EN)"), ("tr", "Türkçe (TR)"), ("es", "Español (ES)")):
            act = QAction(label, self)
            act.setCheckable(True)
            act.triggered.connect(lambda _checked=False, lang_code=code: self._tr.set_language(lang_code))
            self.lang_menu.addAction(act)
            self.lang_actions[code] = act
        self.lang_btn.setMenu(self.lang_menu)
        seg_lay.addWidget(self.lang_btn, 0)
        lay.addWidget(seg)

        self.guide_btn = QPushButton()
        self.guide_btn.setProperty("variant", "ghost")
        self.guide_btn.setIconSize(QSize(14, 14))
        self.guide_btn.setMinimumHeight(28)
        self.guide_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.guide_btn.clicked.connect(self._open_guide_dialog)
        lay.addWidget(self.guide_btn)

        self.check_update_btn = QPushButton()
        self.check_update_btn.setProperty("variant", "ghost")
        self.check_update_btn.setIconSize(QSize(14, 14))
        self.check_update_btn.setMinimumHeight(28)
        self.check_update_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.check_update_btn.clicked.connect(self._open_app_update_dialog)
        lay.addWidget(self.check_update_btn)

        self.dev_credit_lbl = QPushButton()
        self.dev_credit_lbl.setObjectName("devBadge")
        self.dev_credit_lbl.setMinimumHeight(28)
        self.dev_credit_lbl.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dev_credit_lbl.setToolTip(APP_AUTHOR_URL)
        self.dev_credit_lbl.clicked.connect(self._open_author_github)
        lay.addWidget(self.dev_credit_lbl)

        return sidebar

    def _make_divider(self) -> QFrame:
        line = QFrame()
        line.setFrameShape(QFrame.Shape.NoFrame)
        line.setFixedHeight(1)
        line.setObjectName("sidebarDivider")
        self._sidebar_dividers.append(line)
        return line

    def _make_nav_button(self, index: int) -> QPushButton:
        btn = QPushButton()
        btn.setProperty("role", "nav")
        btn.setProperty("active", "true" if index == 0 else "false")
        btn.setIconSize(QSize(17, 17))
        btn.setMinimumHeight(34)
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.clicked.connect(lambda _checked=False, i=index: self.switch_view(i))
        return btn

    def _build_top_bar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("topBar")
        tb = FlowLayout(bar, margin=10, h_spacing=8, v_spacing=6)

        title_wrap = QWidget()
        title_wrap.setMinimumWidth(180)
        title_wrap.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        title_col = QVBoxLayout(title_wrap)
        title_col.setContentsMargins(6, 0, 6, 0)
        title_col.setSpacing(2)
        self.view_title_lbl = QLabel()
        self.view_title_lbl.setObjectName("viewTitle")
        self.view_title_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.view_subtitle_lbl = QLabel()
        self.view_subtitle_lbl.setObjectName("viewSubtitle")
        self.view_subtitle_lbl.setWordWrap(True)
        self.view_subtitle_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        title_col.addWidget(self.view_title_lbl)
        title_col.addWidget(self.view_subtitle_lbl)
        tb.addWidget(title_wrap)

        self.days_combo = QComboBox()
        for d in (3, 7, 14, 30):
            self.days_combo.addItem(f"{d} days", d)
        self.days_combo.setCurrentIndex(1)
        self.days_combo.setMinimumWidth(88)
        self.days_combo.currentIndexChanged.connect(self._on_days_changed)
        tb.addWidget(self.days_combo)

        self.scan_btn = QPushButton()
        self.scan_btn.setProperty("variant", "primary")
        self.scan_btn.setIconSize(QSize(16, 16))
        self.scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_btn.clicked.connect(self._on_manual_scan_clicked)
        tb.addWidget(self.scan_btn)

        self.compare_btn = QPushButton()
        self.compare_btn.setIconSize(QSize(15, 15))
        self.compare_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.compare_btn.clicked.connect(self._open_diff_dialog)
        tb.addWidget(self.compare_btn)

        self.export_btn = QPushButton()
        self.export_btn.setIconSize(QSize(16, 16))
        self.export_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.export_menu = QMenu(self)
        self.export_html_action = QAction(self)
        self.export_html_action.triggered.connect(lambda: self._export_report("html"))
        self.export_md_action = QAction(self)
        self.export_md_action.triggered.connect(lambda: self._export_report("md"))
        self.export_pdf_action = QAction(self)
        self.export_pdf_action.triggered.connect(lambda: self._export_report("pdf"))
        self.export_zip_action = QAction(self)
        self.export_zip_action.triggered.connect(lambda: self._export_report("zip"))
        self.export_cert_png_action = QAction(self)
        self.export_cert_png_action.triggered.connect(lambda: self._export_health_certificate("png"))
        self.export_cert_pdf_action = QAction(self)
        self.export_cert_pdf_action.triggered.connect(lambda: self._export_health_certificate("pdf"))
        self.export_forum_copy_action = QAction(self)
        self.export_forum_copy_action.triggered.connect(self._copy_forum_summary)
        self.export_anon_action = QAction(self)
        self.export_anon_action.setCheckable(True)
        self.export_anon_action.setChecked(True)
        self.export_anon_action.toggled.connect(lambda val: setattr(self, "_export_anonymize", val))
        self.export_menu.addAction(self.export_html_action)
        self.export_menu.addAction(self.export_md_action)
        self.export_menu.addAction(self.export_pdf_action)
        self.export_menu.addAction(self.export_zip_action)
        self.export_menu.addSeparator()
        self.export_menu.addAction(self.export_cert_png_action)
        self.export_menu.addAction(self.export_cert_pdf_action)
        self.export_menu.addSeparator()
        self.export_menu.addAction(self.export_forum_copy_action)
        self.export_menu.addSeparator()
        self.export_menu.addAction(self.export_anon_action)
        self.export_btn.setMenu(self.export_menu)
        tb.addWidget(self.export_btn)

        return bar

    # ------------------------------------------------------------------
    # View Switching
    # ------------------------------------------------------------------
    def switch_view(self, index: int) -> None:
        clamped = max(0, min(index, self.stack.count() - 1))
        if self.stack.currentIndex() != clamped:
            self.stack.setCurrentIndex(clamped)
        else:
            self._on_stack_changed(clamped)

    def _tab_widgets(self) -> tuple[QWidget, ...]:
        return (
            self.overview_tab,
            self.events_tab,
            self.dumps_tab,
            self.updates_tab,
            self.drivers_tab,
            self.hardware_tools_tab,
            self.storage_tab,
            self.kernel_tab,
            self.app_center_tab,
        )

    def _sync_tab_theme(self, index: int) -> None:
        tabs = self._tab_widgets()
        if not (0 <= index < len(tabs)):
            return
        if index in self._dirty_theme_tabs:
            self._dirty_theme_tabs.discard(index)
            tabs[index].apply_theme(self._theme)
        if index in self._dirty_report_tabs and self._report is not None:
            self._dirty_report_tabs.discard(index)
            self._render_single_report_tab(index)

    def _render_single_report_tab(self, index: int) -> None:
        rep = self._report
        if rep is None:
            return
        if index == 0:
            self.overview_tab.render_report(
                rep,
                hide_noise=self.events_tab.hide_noise,
                is_cloud=self._ai_config.is_cloud,
            )
        elif index == 1:
            self.events_tab.set_report(rep, ai_notes_lookup=self._ai_note_for)
        elif index == 2:
            self.dumps_tab.set_report(rep, ai_notes_lookup=self._ai_note_for)

    def _on_stack_changed(self, index: int) -> None:
        self._current_view = index
        self._sync_tab_theme(index)
        for i, btn in enumerate(self._nav_buttons):
            btn.setProperty("active", "true" if i == index else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
            btn.update()
        self._update_view_header()
        self._refresh_icons()

    def _update_view_header(self) -> None:
        tr = self._tr
        mapping = {
            0: ("tab.overview", "view.overview_sub"),
            1: ("tab.events", "view.events_sub"),
            2: ("tab.dumps", "view.dumps_sub"),
            3: ("tab.updates", "view.updates_sub"),
            4: ("tab.drivers", "view.drivers_sub"),
            5: ("tab.hardware_tools", "view.hardware_tools_sub"),
            6: ("page.storage_title", "page.storage_sub"),
            7: ("nav.kernel", "view.kernel_sub"),
            8: ("nav.app_center", "view.app_center_sub"),
        }
        title_key, sub_key = mapping.get(self._current_view, ("tab.overview", "view.overview_sub"))
        self.view_title_lbl.setText(tr.t(title_key))
        self.view_subtitle_lbl.setText(tr.t(sub_key))

    def _update_nav_labels(self) -> None:
        tr = self._tr
        ov_txt = tr.t("tab.overview").replace("&", "&&")
        ev_txt = tr.t("tab.events").replace("&", "&&")
        dm_txt = tr.t("tab.dumps").replace("&", "&&")
        up_txt = tr.t("tab.updates").replace("&", "&&")
        dr_txt = tr.t("tab.drivers").replace("&", "&&")
        hw_txt = tr.t("tab.hardware_tools").replace("&", "&&")
        st_txt = tr.t("nav.storage").replace("&", "&&")
        self.nav_overview_btn.setText(ov_txt)
        if self._report is not None:
            evt_cnt = len(self._report.actionable_findings)
            dmp_cnt = len(self._report.dump_findings)
            upd_cnt = len(self._report.update_entries)
            self.nav_events_btn.setText(f"{ev_txt} ({evt_cnt})")
            self.nav_dumps_btn.setText(f"{dm_txt} ({dmp_cnt})")
            self.nav_updates_btn.setText(f"{up_txt} ({upd_cnt})" if upd_cnt else up_txt)
        else:
            self.nav_events_btn.setText(ev_txt)
            self.nav_dumps_btn.setText(dm_txt)
            self.nav_updates_btn.setText(up_txt)
        self.nav_drivers_btn.setText(dr_txt)
        self.nav_hardware_btn.setText(hw_txt)
        self.nav_storage_btn.setText(st_txt)
        self.nav_kernel_btn.setText(tr.t("nav.kernel").replace("&", "&&"))
        self.nav_uninstaller_btn.setText(tr.t("nav.app_center").replace("&", "&&"))

    # ------------------------------------------------------------------
    # Theme, Icons & Live Localization
    # ------------------------------------------------------------------
    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        self._settings.setValue("ui/theme", self._theme)
        self.setUpdatesEnabled(False)
        try:
            self.setStyleSheet(get_stylesheet(self._theme))
            tabs = self._tab_widgets()
            self._dirty_theme_tabs = {i for i in range(len(tabs)) if i != self._current_view}
            if 0 <= self._current_view < len(tabs):
                tabs[self._current_view].apply_theme(self._theme)
            if self._report is not None:
                self._dirty_report_tabs = {0, 1, 2} - {self._current_view}
                if self._current_view in (0, 1, 2):
                    self._render_single_report_tab(self._current_view)
            self._update_theme_button()
            self._refresh_badges()
            self._refresh_icons()
        finally:
            self.setUpdatesEnabled(True)

    def _toggle_theme(self) -> None:
        self.apply_theme("light" if self._theme == "dark" else "dark")

    def _update_theme_button(self) -> None:
        label_key = "toolbar.theme_light" if self._theme == "dark" else "toolbar.theme_dark"
        self.theme_btn.setText(self._tr.t(label_key))

    def _refresh_icons(self) -> None:
        p = get_palette(self._theme)
        primary = p.get("primary", p["accent"])
        muted = p["text_muted"]
        text = p["text"]

        nav_specs = ("overview", "events", "dumps", "update", "driver", "hardware", "disk", "shield", "app_center")
        for i, (btn, icon_name) in enumerate(zip(self._nav_buttons, nav_specs)):
            col = primary if i == self._current_view else muted
            btn.setIcon(make_icon(icon_name, col, 17))

        live_col = p["healthy"] if self.live_btn.isChecked() else muted
        demo_col = p["warning"] if self.demo_btn.isChecked() else muted
        ai_col = p["accent"] if self._ai_config.is_configured else text
        self.live_btn.setIcon(make_icon("live", live_col, 16))
        self.demo_btn.setIcon(make_icon("demo", demo_col, 16))
        self.ai_btn.setIcon(make_icon("cloud" if self._ai_config.is_cloud else "ai", ai_col, 16))

        if self._theme == "dark":
            self.theme_btn.setIcon(make_icon("sun", p["warning"], 15))
        else:
            self.theme_btn.setIcon(make_icon("moon", primary, 15))
        self.lang_btn.setIcon(make_icon("globe", muted, 15))
        div_col = p.get("sidebar_border", p["border"])
        for div in self._sidebar_dividers:
            div.setStyleSheet(f"background-color: {div_col}; border: none;")

        self.scan_btn.setIcon(make_icon("scan", "#ffffff", 16))
        self.compare_btn.setIcon(make_icon("diff", text, 15))
        self.export_btn.setIcon(make_icon("export", text, 16))
        self.uac_icon_lbl.setPixmap(make_pixmap("shield", p["banner_border"], 18))
        self.uac_dismiss_btn.setIcon(make_icon("x", p["banner_text"], 14))

        health_status = self._report.health_status if self._report is not None else None
        self.overview_tab.refresh_icons(health_status, is_cloud=self._ai_config.is_cloud)
        self.events_tab.refresh_icons(is_cloud=self._ai_config.is_cloud)
        self.dumps_tab.refresh_icons(is_cloud=self._ai_config.is_cloud)

    def retranslate_ui(self, _lang: str | None = None) -> None:
        tr = self._tr
        self.setWindowTitle(f"{tr.t('app.title')} — {tr.t('app.subtitle')}")
        self.brand_title.setText(tr.t("app.title"))
        self.brand_sub.setText(tr.t("app.subtitle"))

        self.nav_section_lbl.setText(tr.t("nav.section"))
        self.tools_section_lbl.setText(tr.t("nav.tools"))
        self._update_nav_labels()
        self._update_view_header()

        self.dev_credit_lbl.setText(f"{tr.t('app.developer', author=APP_AUTHOR)}  •  v{APP_VERSION}")
        self.status_dev_lbl.setText(f"{APP_NAME} v{APP_VERSION} • {APP_AUTHOR}")
        self.guide_btn.setText(tr.t("guide.btn_label"))
        self.guide_btn.setIcon(make_icon("search", get_palette(self._theme)["accent"], 14))
        self.check_update_btn.setText(tr.t("upd_app.btn_sidebar"))
        self.check_update_btn.setIcon(make_icon("update", get_palette(self._theme)["accent"], 14))

        cur_days_idx = self.days_combo.currentIndex()
        self.days_combo.blockSignals(True)
        self.days_combo.clear()
        for d in (3, 7, 14, 30):
            self.days_combo.addItem(f"{d} {tr.t('toolbar.days_suffix')}", d)
        self.days_combo.setCurrentIndex(max(0, cur_days_idx))
        self.days_combo.blockSignals(False)

        scanning = bool(self._scan_worker and self._scan_worker.isRunning())
        self.scan_btn.setText(tr.t("toolbar.scanning" if scanning else "toolbar.scan"))
        self.live_btn.setText(
            tr.t("toolbar.live_watch_on" if self.live_btn.isChecked() else "toolbar.live_watch")
        )
        self.demo_btn.setText(tr.t("toolbar.demo"))
        self.compare_btn.setText(tr.t("toolbar.compare"))
        self.export_btn.setText(tr.t("toolbar.export"))
        self.export_html_action.setText(tr.t("toolbar.export_html"))
        self.export_md_action.setText(tr.t("toolbar.export_md"))
        self.export_pdf_action.setText(tr.t("toolbar.export_pdf"))
        self.export_zip_action.setText(tr.t("toolbar.export_zip"))
        self.export_cert_png_action.setText(tr.t("toolbar.export_cert_png"))
        self.export_cert_pdf_action.setText(tr.t("toolbar.export_cert_pdf"))
        self.export_forum_copy_action.setText(tr.t("export.copy_forum_summary"))
        self.export_anon_action.setText(tr.t("toolbar.export_anonymize"))
        self.ai_btn.setText(tr.t("toolbar.ai_settings"))
        self.lang_btn.setText(tr.t("toolbar.lang_toggle"))
        for code, act in self.lang_actions.items():
            act.setChecked(code == tr.language)
        self._update_theme_button()

        self.uac_label.setText(tr.t("uac.banner_text"))
        self.uac_relaunch_btn.setText(tr.t("uac.relaunch"))
        self.uac_dismiss_btn.setToolTip(tr.t("uac.dismiss"))

        self.overview_tab.retranslate_ui()
        self.overview_tab.update_security_banner(self._pending_updates, self._pending_security_dismissed)
        self.events_tab.retranslate_ui(is_cloud=self._ai_config.is_cloud)
        self.events_tab.set_muted_count(len(self._ignore_rules))
        self.dumps_tab.retranslate_ui(is_cloud=self._ai_config.is_cloud)
        self.updates_tab.retranslate_ui()
        self.drivers_tab.retranslate_ui()
        self.hardware_tools_tab.retranslate_ui()
        self.storage_tab.retranslate_ui()
        self.kernel_tab.retranslate_ui()
        self.app_center_tab.retranslate_ui()
        self._retranslate_tray()

        self._refresh_badges()
        self._refresh_icons()

        if self._report is not None:
            self._render_report()
            if self._demo_mode:
                self.status_label.setText(tr.t("status.demo_active"))
            elif not scanning:
                self.status_label.setText(
                    tr.t(
                        "status.scan_done",
                        events=len(self._report.raw_events),
                        groups=len(self._report.findings),
                        dumps=len(self._report.dump_findings),
                        hotfixes=len(self._report.hotfixes),
                    )
                )
        else:
            self.events_tab.evt_title_lbl.setText(tr.t("inspector.select_event"))
            self.dumps_tab.dmp_title_lbl.setText(tr.t("inspector.select_dump"))
            self.status_label.setText(tr.t("status.ready"))

        adv_cached = self._ai_note_for("sys:advisor")
        if self._ai_target_id != "sys:advisor" or self._ai_target_lang != tr.language:
            self.overview_tab.set_advisor_text(adv_cached)

    def _open_author_github(self) -> None:
        QDesktopServices.openUrl(QUrl(APP_AUTHOR_URL))

    def _open_guide_dialog(self) -> None:
        dlg = WhyCrashGuideDialog(
            translator=self._tr,
            theme=self._theme,
            parent=self,
        )
        dlg.exec()

    def _open_app_update_dialog(self) -> None:
        dlg = AppUpdateDialog(
            translator=self._tr,
            theme=self._theme,
            is_demo=self._demo_mode,
            auto_check=True,
            parent=self,
        )
        dlg.exec()

    def _refresh_badges(self) -> None:
        p = get_palette(self._theme)
        tr = self._tr

        if self._report is None:
            self.health_badge.setText(tr.t("health.none"))
            fg, bg, bd = p["text_muted"], p["card_alt"], p["border"]
        else:
            status = self._report.health_status
            self.health_badge.setText(tr.t(f"health.{status}"))
            if status == "healthy":
                fg, bg, bd = p["healthy"], p.get("healthy_soft", p["accent_soft"]), p["healthy"]
            elif status == "attention":
                fg, bg, bd = p["warning"], p.get("medium_soft", p["accent_soft"]), p["warning"]
            else:
                fg, bg, bd = p["critical"], p.get("critical_soft", p["accent_soft"]), p["critical"]
        self.health_badge.setStyleSheet(
            f"background-color: {bg}; color: {fg}; border: 1px solid {bd}; "
            f"border-radius: 11px; padding: 3px 10px; font-size: 11px; font-weight: 700;"
        )

        if self._ai_config.is_configured:
            badge_key = "ai.badge_cloud" if self._ai_config.is_cloud else "ai.badge_active"
            self.ai_badge.setText(tr.t(badge_key, model=self._ai_config.model))
            badge_col = (
                "#0284c7"
                if (self._ai_config.is_cloud and self._theme == "light")
                else ("#38bdf8" if self._ai_config.is_cloud else p["accent"])
            )
            self.ai_badge.setStyleSheet(
                f"background-color: {p['accent_soft']}; color: {badge_col}; "
                f"border-radius: 8px; padding: 2px 9px; font-size: 11px; font-weight: 700;"
            )
            self.sidebar_ai_model_lbl.setText(self._ai_config.model)
            self.sidebar_ai_model_lbl.setStyleSheet(
                f"color: {badge_col}; font-family: Consolas, monospace; font-size: 11px; padding-left: 6px;"
            )
        else:
            self.ai_badge.setText(tr.t("ai.badge_none"))
            self.ai_badge.setStyleSheet(
                f"background-color: {p['card_alt']}; color: {p['text_muted']}; "
                f"border-radius: 8px; padding: 2px 9px; font-size: 11px; font-weight: 600;"
            )
            self.sidebar_ai_model_lbl.setText(tr.t("sidebar.ai_none"))
            self.sidebar_ai_model_lbl.setStyleSheet(
                f"color: {p['text_muted']}; font-size: 11px; padding-left: 6px;"
            )

        self.live_badge.setText(tr.t("status.live_badge"))
        self.live_badge.setStyleSheet(
            f"background-color: {p.get('healthy_soft', p['healthy'])}; color: {p['healthy']}; "
            f"border: 1px solid {p['healthy']}; border-radius: 8px; padding: 2px 8px; font-size: 11px; font-weight: 700;"
        )
        self.demo_badge.setText(tr.t("status.demo_badge"))
        self.demo_badge.setStyleSheet(
            f"background-color: {p.get('medium_soft', p['warning'])}; color: {p['warning']}; "
            f"border: 1px solid {p['warning']}; border-radius: 8px; padding: 2px 8px; font-size: 11px; font-weight: 700;"
        )
        self.demo_badge.setVisible(self._demo_mode)

    def _update_uac_banner_visibility(self) -> None:
        show = (not is_admin()) and (not self._demo_mode) and (not self._uac_dismissed)
        self.uac_banner.setVisible(show)

    def _dismiss_uac_banner(self) -> None:
        self._uac_dismissed = True
        self._update_uac_banner_visibility()

    def _on_relaunch_admin(self) -> None:
        if relaunch_as_admin():
            self.close()

    # ------------------------------------------------------------------
    # Scanning, Demo Mode & Live Watch
    # ------------------------------------------------------------------
    def _selected_days(self) -> int:
        val = self.days_combo.currentData()
        return int(val) if val else 7

    def _on_days_changed(self) -> None:
        if self._demo_mode:
            self._load_demo_data()
        elif self._report is not None:
            self.start_scan()

    def _on_toggle_demo(self, checked: bool) -> None:
        self._demo_mode = checked
        self._update_uac_banner_visibility()
        self._refresh_icons()
        if checked:
            if self.live_btn.isChecked():
                self.live_btn.setChecked(False)
            self._load_demo_data()
            self._maybe_show_demo_warning()
        else:
            if self._real_pending_updates is not None:
                self._pending_updates = list(self._real_pending_updates)
                self.updates_tab.set_pending_results(self._pending_updates)
                self.drivers_tab.set_pending_driver_updates(
                    [u for u in self._pending_updates if u.category == "driver"]
                )
                self.drivers_tab.set_wua_firmware_alerts([])
                self.overview_tab.update_security_banner(
                    self._pending_updates, self._pending_security_dismissed
                )
            else:
                self._pending_updates = []
                self.updates_tab.clear_pending_results()
                self.drivers_tab.set_pending_driver_updates([])
                self.drivers_tab.set_wua_firmware_alerts([])
                self.overview_tab.update_security_banner([], self._pending_security_dismissed)
                self._pending_updates_checked_once = False
            self._refresh_badges()
            self.start_scan()

    def _maybe_show_demo_warning(self) -> None:
        if bool(self._settings.value("ui/hide_demo_warning", False, type=bool)):
            return
        tr = self._tr
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Information)
        box.setWindowTitle(tr.t("demo.popup_title"))
        box.setText(tr.t("demo.popup_body"))
        cb = QCheckBox(tr.t("demo.popup_dont_show"))
        box.setCheckBox(cb)
        box.setStandardButtons(QMessageBox.StandardButton.Ok)
        box.exec()
        if cb.isChecked():
            self._settings.setValue("ui/hide_demo_warning", True)

    def _on_debounced_device_change(self) -> None:
        if hasattr(self, "storage_tab"):
            self.storage_tab.on_device_change()

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        self._sync_responsive_sidebar()
        if not self._uipi_enabled and is_admin():
            self._uipi_enabled = True
            QTimer.singleShot(0, lambda: enable_uipi_file_drop(int(self.winId())))

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._sync_responsive_sidebar()

    def _sync_responsive_sidebar(self) -> None:
        if not hasattr(self, "sidebar"):
            return
        target_w = 224 if self.width() < 1100 else 256
        if target_w != self._sidebar_width:
            self._sidebar_width = target_w
            self.sidebar.setFixedWidth(target_w)

    def nativeEvent(self, eventType, message):  # noqa: N802, N803
        if os.name == "nt" and eventType in (b"windows_generic_MSG", "windows_generic_MSG"):
            try:
                import ctypes.wintypes

                addr = int(message)
                if addr:
                    msg = ctypes.wintypes.MSG.from_address(addr)
                    if msg.message == 0x0219 and msg.wParam in (0x8000, 0x8004, 0x0007):
                        self._device_change_timer.start()
                    elif msg.message == 0x0233 and msg.wParam:  # WM_DROPFILES
                        paths = extract_wm_dropfiles(int(msg.wParam))
                        if self._handle_dropped_paths(paths):
                            return True, 0
            except Exception:
                pass
        # Never call super().nativeEvent(...) on PyQt6 Windows 64-bit — it triggers 0xc0000005 in QtCore.pyd.
        return False, 0

    def _load_demo_data(self) -> None:
        days = self._selected_days()
        events, hotfixes, dump_result = generate_demo_dataset(days=days)
        demo_updates = generate_demo_updates(days=days)
        demo_drivers = generate_demo_drivers()
        demo_hw = generate_demo_hardware()
        demo_wer = generate_demo_wer_crashes()
        self._report = Analyzer().analyze(
            events=events,
            hotfixes=hotfixes,
            dump_result=dump_result,
            days=days,
            is_demo=True,
            update_entries=demo_updates,
            driver_scan=demo_drivers,
            hardware_scan=demo_hw,
            custom_ignores=rules_to_key_set(self._ignore_rules),
            app_crashes=demo_wer,
        )
        demo_pending = generate_demo_pending_updates()
        self._pending_updates = demo_pending
        self.updates_tab.set_pending_results(demo_pending)
        self.drivers_tab.set_pending_driver_updates([u for u in demo_pending if u.category == "driver"])
        self.drivers_tab.set_wua_firmware_alerts(generate_demo_wua_drivers())
        self.overview_tab.update_security_banner(demo_pending, self._pending_security_dismissed)
        self._refresh_badges()
        self._refresh_icons()
        self._render_report()
        self.status_label.setText(self._tr.t("status.demo_active"))

    def _dismiss_security_banner(self) -> None:
        self._pending_security_dismissed = True
        self.overview_tab.update_security_banner(self._pending_updates, True)

    def _on_check_pending_updates(self) -> None:
        if self._demo_mode:
            pending = generate_demo_pending_updates()
            self._pending_updates = pending
            self.updates_tab.set_pending_results(pending)
            self.drivers_tab.set_pending_driver_updates([u for u in pending if u.category == "driver"])
            self.overview_tab.update_security_banner(pending, self._pending_security_dismissed)
            return
        if self._pending_worker and self._pending_worker.isRunning():
            return
        self.updates_tab.set_pending_checking(True)
        self._pending_worker = PendingUpdatesWorker(timeout=35, parent=self)
        self._pending_worker.finished_check.connect(self._on_pending_check_finished)
        self._pending_worker.failed_check.connect(self._on_pending_check_failed)
        self._pending_worker.start()

    def _on_pending_check_finished(self, pending: list) -> None:
        self._pending_worker = None
        self._real_pending_updates = list(pending)
        if self._demo_mode:
            return
        self._pending_updates = list(pending)
        self.updates_tab.set_pending_results(pending)
        self.drivers_tab.set_pending_driver_updates([u for u in pending if u.category == "driver"])
        self.overview_tab.update_security_banner(pending, self._pending_security_dismissed)

    def _on_pending_check_failed(self, error: str) -> None:
        self._pending_worker = None
        self.updates_tab.set_pending_results([], error=error)

    def _on_manual_scan_clicked(self) -> None:
        if not self._demo_mode:
            self._pending_updates_checked_once = False
        self.start_scan()

    def _on_drivers_changed(self) -> None:
        if not self._demo_mode:
            self._pending_updates_checked_once = False
        self.start_scan()

    def start_scan(self) -> None:
        if self._demo_mode:
            self._load_demo_data()
            return
        if self._scan_worker and self._scan_worker.isRunning():
            return
        days = self._selected_days()
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText(self._tr.t("toolbar.scanning"))
        self.progress_bar.setVisible(True)

        self._scan_worker = FullScanWorker(
            days=days,
            custom_ignores=rules_to_key_set(self._ignore_rules),
            parent=self,
        )
        self._scan_worker.progress.connect(lambda key: self.status_label.setText(self._tr.t(key)))
        self._scan_worker.scan_finished.connect(self._on_scan_finished)
        self._scan_worker.scan_failed.connect(self._on_scan_failed)
        self._scan_worker.start()

    def _on_scan_finished(self, report: AnalysisReport) -> None:
        self._report = report
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText(self._tr.t("toolbar.scan"))
        self.progress_bar.setVisible(False)
        self._refresh_badges()
        self._refresh_icons()
        self._render_report()
        self.status_label.setText(
            self._tr.t(
                "status.scan_done",
                events=len(report.raw_events),
                groups=len(report.findings),
                dumps=len(report.dump_findings),
                hotfixes=len(report.hotfixes),
            )
        )
        if self._live_worker and self._live_worker.isRunning():
            self._live_worker.seed_seen(report.raw_events)
            self._live_worker.seed_seen_dumps([d.path for d in report.dump_result.dumps if not d.is_external])
            if report.hardware_scan and report.hardware_scan.disks:
                self._live_worker.seed_seen_disks(report.hardware_scan.disks)
        if not report.is_demo:
            try:
                save_snapshot(build_snapshot(report, label="", is_baseline=False))
            except Exception:
                pass
        if not report.is_demo and not self._startup_bsod_checked:
            self._startup_bsod_checked = True
            self._check_startup_new_dumps(report)
        if not report.is_demo and not self._pending_updates_checked_once:
            self._pending_updates_checked_once = True
            QTimer.singleShot(2500, self._on_check_pending_updates)

    def _check_startup_new_dumps(self, report: AnalysisReport) -> None:
        raw_seen = self._settings.value("startup/seen_dump_keys", "[]", type=str) or "[]"
        try:
            seen_list = json.loads(raw_seen)
            if not isinstance(seen_list, list):
                seen_list = []
        except ValueError:
            seen_list = []
        seen_set = {str(x) for x in seen_list}

        fresh = detect_new_bsod_dumps(report.dump_findings, self._prev_open_ts, seen_set)

        for df in report.dump_findings:
            if df.is_external or df.is_live_kernel:
                continue
            key = f"{df.dump.filename}|{int(df.dump.timestamp.timestamp())}"
            if key not in seen_set:
                seen_set.add(key)
                seen_list.append(key)
        self._settings.setValue("startup/seen_dump_keys", json.dumps(seen_list[-200:]))
        self._settings.setValue("startup/last_open_ts", datetime.now().isoformat())

        if fresh:
            QTimer.singleShot(150, lambda dumps=fresh: self._show_new_bsod_popup(dumps))

    def _show_new_bsod_popup(self, fresh: list[DumpFinding]) -> None:
        if not fresh:
            return
        tr = self._tr
        latest = fresh[0].dump
        msg = tr.t(
            "startup.new_bsod_body",
            count=len(fresh),
            filename=latest.filename,
            date=latest.timestamp.strftime("%Y-%m-%d %H:%M"),
            code=f"{latest.bugcheck_code} {latest.bugcheck_name}".strip() or "Unknown",
            driver=latest.suspected_driver or "—",
        )
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Warning)
        box.setWindowTitle(tr.t("startup.new_bsod_title"))
        box.setText(msg)
        inspect_btn = box.addButton(tr.t("startup.new_bsod_inspect"), QMessageBox.ButtonRole.AcceptRole)
        box.addButton(tr.t("startup.new_bsod_later"), QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() == inspect_btn:
            self.switch_view(2)
            self.dumps_tab.select_dump_by_id(fresh[0].finding_id, reset_filters=True)

    def _on_scan_failed(self, error: str) -> None:
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText(self._tr.t("toolbar.scan"))
        self.progress_bar.setVisible(False)
        self.status_label.setText(self._tr.t("status.scan_failed", error=error))

    def _on_toggle_live_watch(self, checked: bool) -> None:
        if checked:
            if self._demo_mode:
                self.demo_btn.setChecked(False)
            self._live_worker = LiveWatchWorker(interval_sec=5, demo_mode=self._demo_mode, parent=self)
            if self._report:
                self._live_worker.seed_seen(self._report.raw_events)
                self._live_worker.seed_seen_dumps([d.path for d in self._report.dump_result.dumps if not d.is_external])
                if self._report.hardware_scan and self._report.hardware_scan.disks:
                    self._live_worker.seed_seen_disks(self._report.hardware_scan.disks)
            self._live_worker.new_events.connect(self._on_live_events)
            self._live_worker.new_dumps.connect(self._on_live_dumps)
            self._live_worker.smart_alert.connect(self._on_live_smart_alert)
            self._live_worker.start()
            if not self._blackbox_timer.isActive():
                self._blackbox_timer.start()
            self.live_btn.setText(self._tr.t("toolbar.live_watch_on"))
            self.live_badge.setVisible(True)
            self.status_label.setText(self._tr.t("status.live_on"))
        else:
            self._stop_live_worker()
            self._blackbox_timer.stop()
            self.live_btn.setText(self._tr.t("toolbar.live_watch"))
            self.live_badge.setVisible(False)
            self.status_label.setText(self._tr.t("status.live_off"))
        self._refresh_icons()

    def _stop_live_worker(self) -> None:
        if self._live_worker and self._live_worker.isRunning():
            self._live_worker.stop()
            self._live_worker.wait(2500)
        self._live_worker = None

    def _tick_background_blackbox(self) -> None:
        # Hardware tab already feeds the shared BlackBoxRecorder every 2s when visible
        if self.isVisible() and self._current_view == 5:
            return
        if self._bb_telemetry_reader is None:
            self._bb_telemetry_reader = LiveTelemetryReader(load_nvml=False)
        if self._bb_stutter_reader is None:
            self._bb_stutter_reader = StutterTelemetryReader()
        try:
            t_sample = self._bb_telemetry_reader.sample()
            s_sample = self._bb_stutter_reader.sample(include_top_process=False)
            self._black_box.record(
                BlackBoxSample(
                    timestamp=s_sample.timestamp or t_sample.timestamp,
                    cpu_pct=t_sample.cpu_pct,
                    ram_pct=t_sample.ram_pct,
                    dpc_pct=s_sample.dpc_pct,
                    interrupt_pct=s_sample.interrupt_pct,
                    hard_page_faults_per_sec=s_sample.hard_page_faults_per_sec,
                    timer_current_ms=s_sample.timer_current_ms,
                )
            )
            self.hardware_tools_tab._render_black_box_status()
        except Exception:
            pass

    def _on_live_events(self, incoming: list[EventRecord]) -> None:
        if not incoming or self._report is None:
            return
        combined = incoming + self._report.raw_events
        self._report = Analyzer().analyze(
            events=combined,
            hotfixes=self._report.hotfixes,
            dump_result=self._report.dump_result,
            days=self._report.days,
            is_demo=False,
            update_entries=self._report.update_entries,
            driver_scan=self._report.driver_scan,
            hardware_scan=self._report.hardware_scan,
            custom_ignores=rules_to_key_set(self._ignore_rules),
            app_crashes=self._report.app_crashes,
        )
        self._refresh_badges()
        self._refresh_icons()
        self._render_report()
        self.status_label.setText(self._tr.t("status.live_new", count=len(incoming)))

        whea_events = [e for e in incoming if "whea" in (e.provider or "").lower()]
        crits = [e for e in incoming if e.level == 1]

        if whea_events:
            first_w = whea_events[0]
            self._black_box.freeze_snapshot(
                trigger_title=f"WHEA Event {first_w.event_id}",
                trigger_module=first_w.provider,
                detail=first_w.message[:240],
            )
            self.hardware_tools_tab._render_black_box_status()
            if not self.isVisible() or self.isMinimized():
                self._tray_notify(
                    self._tr.t("tray.notif_whea_title"),
                    self._tr.t(
                        "tray.notif_whea_body",
                        count=len(whea_events),
                        event_id=first_w.event_id,
                    ),
                    tab_index=1,
                    item_key=f"evt:{first_w.provider}:{first_w.event_id}",
                )
        elif crits:
            first_c = crits[0]
            self._black_box.freeze_snapshot(
                trigger_title=f"Critical Event {first_c.event_id}",
                trigger_module=first_c.provider,
                detail=first_c.message[:240],
            )
            self.hardware_tools_tab._render_black_box_status()
            if not self.isVisible() or self.isMinimized():
                self._tray_notify(
                    self._tr.t("tray.notif_crit_title"),
                    self._tr.t(
                        "tray.notif_crit_body",
                        count=len(crits),
                        provider=first_c.provider,
                        event_id=first_c.event_id,
                    ),
                    tab_index=1,
                    item_key=f"evt:{first_c.provider}:{first_c.event_id}",
                )

    def _on_live_dumps(self, incoming_dumps: list) -> None:
        if not incoming_dumps or self._report is None:
            return
        existing = {d.path.lower() for d in self._report.dump_result.dumps}
        added = [d for d in incoming_dumps if d.path.lower() not in existing]
        if not added:
            return
        self._report.dump_result.dumps = added + self._report.dump_result.dumps
        self._reanalyze_current()
        first = added[0]
        is_lkr = bool(getattr(first, "is_live_kernel", False))
        code_txt = f"{first.bugcheck_code} {first.bugcheck_name}".strip() or ("LiveKernel" if is_lkr else "Dump")
        self._black_box.freeze_snapshot(
            trigger_title=f"{'GPU TDR / LKR' if is_lkr else 'BSOD'}: {first.filename}",
            trigger_module=str(getattr(first, "suspected_driver", "") or ""),
            detail=code_txt,
        )
        self.hardware_tools_tab._render_black_box_status()

        if not self.isVisible() or self.isMinimized():
            if is_lkr:
                self._tray_notify(
                    self._tr.t("tray.notif_lkr_title"),
                    self._tr.t("tray.notif_lkr_body", filename=first.filename, code=code_txt),
                    tab_index=2,
                    item_key=f"dmp:lkr:{first.filename}",
                )
            else:
                self._tray_notify(
                    self._tr.t("tray.notif_dump_title"),
                    self._tr.t("tray.notif_dump_body", filename=first.filename, code=code_txt),
                    tab_index=2,
                    item_key=f"dmp:{first.filename}",
                )

    def _on_live_smart_alert(self, alert: dict) -> None:
        if not isinstance(alert, dict):
            return
        name = str(alert.get("name") or alert.get("device_id") or "Disk")
        status = str(alert.get("health_status") or "warning")
        temp = alert.get("temperature_c")
        temp_txt = f"{temp} °C" if temp is not None else "N/A"
        self._tray_notify(
            self._tr.t("tray.notif_smart_title"),
            self._tr.t("tray.notif_smart_body", name=name, status=status, temp=temp_txt),
            tab_index=5,
            item_key=str(alert.get("device_id") or ""),
        )

    def _reanalyze_current(self) -> None:
        if self._report is None:
            return
        r = self._report
        self._report = Analyzer().analyze(
            events=r.raw_events,
            hotfixes=r.hotfixes,
            dump_result=r.dump_result,
            days=r.days,
            is_demo=r.is_demo,
            update_entries=r.update_entries,
            driver_scan=r.driver_scan,
            hardware_scan=r.hardware_scan,
            custom_ignores=rules_to_key_set(self._ignore_rules),
            app_crashes=r.app_crashes,
        )
        self._refresh_badges()
        self._refresh_icons()
        self._render_report()

    # ------------------------------------------------------------------
    # Smart Repair Deep-Link, Ignore Rules, Snapshot Diff, External EVTX
    # ------------------------------------------------------------------
    def _open_repair_tool(self, action_id: str) -> None:
        self.switch_view(5)
        self.hardware_tools_tab.focus_action(action_id)

    def _jump_to_events_search(self, query: str) -> None:
        self.switch_view(1)
        self.events_tab.search_edit.setText(str(query or "").strip())

    def _jump_to_uninstaller(self, app_name: str) -> None:
        self.switch_view(8)
        self.app_center_tab.focus_uninstaller_app(str(app_name or "").strip())

    def _toggle_mute_rule(self, provider: str, event_id: int) -> None:
        key = make_ignore_key(provider, event_id)
        existing_idx = next(
            (i for i, r in enumerate(self._ignore_rules) if make_ignore_key(r.provider, r.event_id) == key),
            -1,
        )
        if existing_idx >= 0:
            self._ignore_rules.pop(existing_idx)
            status_msg = self._tr.t("ignore.unmuted_status", provider=provider, event_id=event_id)
        else:
            self._ignore_rules.append(IgnoreRule(provider=provider, event_id=event_id))
            status_msg = self._tr.t("ignore.muted_status", provider=provider, event_id=event_id)
        save_ignore_rules(self._ignore_rules, self._settings)
        self.events_tab.set_muted_count(len(self._ignore_rules))
        self._reanalyze_current()
        self.status_label.setText(status_msg)

    def _open_ignore_rules_dialog(self) -> None:
        dlg = IgnoreRulesDialog(self._ignore_rules, self._tr, self._theme, self)
        dlg.exec()
        if dlg.changed:
            self._ignore_rules = dlg.rules
            save_ignore_rules(self._ignore_rules, self._settings)
            self.events_tab.set_muted_count(len(self._ignore_rules))
            self._reanalyze_current()

    def _open_diff_dialog(self) -> None:
        if self._report is None:
            QMessageBox.information(self, APP_NAME, self._tr.t("export.no_data"))
            return
        current_snap = build_snapshot(self._report, label="Current Scan", is_baseline=False)
        if self._demo_mode:
            saved = [generate_demo_baseline_snapshot(self._report)]
            on_save = None
        else:
            saved = list_snapshots()

            def _save_base() -> dict | None:
                snap = build_snapshot(self._report, label="", is_baseline=True)
                try:
                    save_snapshot(snap)
                    return snap
                except Exception:
                    return None

            on_save = _save_base
        dlg = SnapshotDiffDialog(
            current_snapshot=current_snap,
            saved_snapshots=saved,
            translator=self._tr,
            theme=self._theme,
            on_save_baseline=on_save,
            parent=self,
        )
        dlg.exec()

    def _open_import_evtx(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(
            self,
            self._tr.t("evtx.dialog_title"),
            "",
            self._tr.t("evtx.dialog_filter"),
        )
        if paths:
            self._load_external_evtx([Path(p) for p in paths])

    def _load_external_evtx(self, paths: list[Path]) -> None:
        imported: list[EventRecord] = []
        for p in paths:
            try:
                recs = fetch_events_from_evtx(p, max_events=800)
                if not recs:
                    QMessageBox.information(self, APP_NAME, self._tr.t("evtx.empty_error", name=p.name))
                else:
                    imported.extend(recs)
            except Exception as exc:
                QMessageBox.warning(self, APP_NAME, self._tr.t("evtx.load_error", error=str(exc)))
        if not imported:
            return
        if self._report is None:
            self._report = Analyzer().analyze(
                events=imported,
                hotfixes=[],
                dump_result=DumpScanResult(),
                days=self._selected_days(),
                is_demo=False,
                custom_ignores=rules_to_key_set(self._ignore_rules),
            )
        else:
            self._report.raw_events = imported + self._report.raw_events
            self._reanalyze_current()
        self.switch_view(1)
        self._render_report()
        self.status_label.setText(self._tr.t("evtx.loaded_status", count=len(imported), name=paths[0].name))

    # ------------------------------------------------------------------
    # System Tray Sentinel
    # ------------------------------------------------------------------
    def has_tray_icon(self) -> bool:
        return self._tray_icon is not None

    def _setup_tray(self, icon: QIcon | None) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        tray_ico = icon if (icon is not None and not icon.isNull()) else QIcon(make_brand_pixmap(32))
        tray = QSystemTrayIcon(tray_ico, self)
        tray.setToolTip(APP_NAME)
        menu = QMenu(self)
        self._tray_open_act = QAction(self)
        self._tray_open_act.triggered.connect(self._restore_from_tray)
        self._tray_scan_act = QAction(self)
        self._tray_scan_act.triggered.connect(lambda: (self._restore_from_tray(), self._on_manual_scan_clicked()))
        self._tray_live_act = QAction(self)
        self._tray_live_act.setCheckable(True)
        self._tray_live_act.triggered.connect(lambda checked: self.live_btn.setChecked(checked))
        self._tray_min_close_act = QAction(self)
        self._tray_min_close_act.setCheckable(True)
        self._tray_min_close_act.setChecked(self._minimize_to_tray)
        self._tray_min_close_act.triggered.connect(self._toggle_minimize_to_tray)
        self._tray_startup_act = QAction(self)
        self._tray_startup_act.setCheckable(True)
        self._tray_startup_act.setChecked(is_startup_enabled())
        self._tray_startup_act.triggered.connect(self._toggle_start_with_windows)
        self._tray_quit_act = QAction(self)
        self._tray_quit_act.triggered.connect(self._quit_app)

        menu.addAction(self._tray_open_act)
        menu.addAction(self._tray_scan_act)
        menu.addAction(self._tray_live_act)
        menu.addSeparator()
        menu.addAction(self._tray_min_close_act)
        menu.addAction(self._tray_startup_act)
        menu.addSeparator()
        menu.addAction(self._tray_quit_act)
        tray.setContextMenu(menu)
        tray.activated.connect(self._on_tray_activated)
        tray.messageClicked.connect(
            lambda: self._restore_from_tray(self._tray_last_notif_tab, self._tray_last_notif_key)
        )
        tray.show()
        self._tray_icon = tray
        self._retranslate_tray()

    def _retranslate_tray(self) -> None:
        if self._tray_icon is None:
            return
        tr = self._tr
        self._tray_open_act.setText(tr.t("tray.open"))
        self._tray_scan_act.setText(tr.t("tray.scan_now"))
        self._tray_live_act.setText(tr.t("tray.live_watch"))
        self._tray_live_act.setChecked(self.live_btn.isChecked())
        self._tray_min_close_act.setText(tr.t("tray.minimize_on_close"))
        self._tray_startup_act.setText(tr.t("tray.start_with_windows"))
        self._tray_quit_act.setText(tr.t("tray.quit"))

    def _toggle_minimize_to_tray(self, checked: bool) -> None:
        self._minimize_to_tray = bool(checked)
        self._settings.setValue("ui/minimize_to_tray", self._minimize_to_tray)

    def _toggle_start_with_windows(self, checked: bool) -> None:
        ok = set_startup_enabled(bool(checked))
        if not ok:
            self._tray_startup_act.setChecked(is_startup_enabled())

    def _on_tray_activated(self, reason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.DoubleClick,
            QSystemTrayIcon.ActivationReason.Trigger,
        ):
            self._restore_from_tray()

    def _restore_from_tray(self, tab_index: int | None = None, item_key: str = "") -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()
        if tab_index is not None:
            self.switch_view(tab_index)
            if item_key:
                if tab_index == 1:
                    self.events_tab.select_finding_by_id(item_key, reset_filters=True)
                elif tab_index == 2:
                    self.dumps_tab.select_dump_by_id(item_key, reset_filters=True)

    def _tray_notify(self, title: str, message: str, tab_index: int = 0, item_key: str = "") -> None:
        self._tray_last_notif_tab = tab_index
        self._tray_last_notif_key = item_key
        if self._tray_icon is not None and self._tray_icon.isVisible():
            self._tray_icon.showMessage(title, message, QSystemTrayIcon.MessageIcon.Warning, 6000)

    def _quit_app(self) -> None:
        self._force_quit = True
        self.close()

    # ------------------------------------------------------------------
    # Rendering Views
    # ------------------------------------------------------------------
    def _render_report(self) -> None:
        rep = self._report
        if rep is None:
            return
        self._dirty_report_tabs.clear()
        self._update_nav_labels()
        self.hardware_tools_tab.set_data(rep.hardware_scan, is_demo=self._demo_mode)
        net_rep = self.hardware_tools_tab.get_network_power_report()
        net_resets = list(net_rep.reset_events) if net_rep is not None else []
        self.overview_tab.render_report(
            rep,
            hide_noise=self.events_tab.hide_noise,
            is_cloud=self._ai_config.is_cloud,
            network_resets=net_resets,
        )
        self.events_tab.set_report(rep, ai_notes_lookup=self._ai_note_for)
        self.dumps_tab.set_report(rep, ai_notes_lookup=self._ai_note_for)
        self.updates_tab.set_entries(rep.update_entries)
        self.drivers_tab.set_hardware_context(rep.hardware_scan, is_demo=self._demo_mode)
        self.drivers_tab.set_scan_result(rep.driver_scan)
        self.storage_tab.set_data(rep.hardware_scan, is_demo=self._demo_mode)
        self.kernel_tab.set_demo_mode(self._demo_mode)
        self.app_center_tab.set_demo_mode(self._demo_mode)

    def _on_network_report_updated(self, rep: object) -> None:
        if isinstance(rep, NetworkPowerReport):
            self.overview_tab.set_network_resets(list(rep.reset_events))

    def _on_timeline_item_clicked(self, target_tab: int, target_key: str) -> None:
        self.switch_view(target_tab)
        if not target_key:
            return
        if target_tab == 1:
            if not self.events_tab.select_finding_by_id(target_key, reset_filters=True):
                self.events_tab.search_edit.setText(target_key)
        elif target_tab == 2:
            self.dumps_tab.select_dump_by_id(target_key, reset_filters=True)

    def _on_open_app_center_fix(self, winget_id: str) -> None:
        self.switch_view(8)
        if winget_id and hasattr(self.app_center_tab, "catalog_search"):
            # Pre-fill search with concise token if available
            token = winget_id.split(".")[1] if "." in winget_id else winget_id
            self.app_center_tab.catalog_search.setText(token)

    def _on_noise_filter_changed(self, hide_noise: bool) -> None:
        if self._report is not None:
            self.overview_tab.render_report(
                self._report,
                hide_noise=hide_noise,
                is_cloud=self._ai_config.is_cloud,
            )

    def _on_top_issue_selected(self, finding_id: str) -> None:
        self.switch_view(1)
        self.events_tab.select_finding_by_id(finding_id, reset_filters=False)

    # ------------------------------------------------------------------
    # Incident Modal with AI Analysis
    # ------------------------------------------------------------------
    def _open_incident_dialog(self, inc: CorrelatedIncident) -> None:
        hw_summary = ""
        rel_updates: list = []
        rel_drivers: list[str] = []
        if self._report is not None:
            hw_summary = format_hardware_summary(self._report.hardware_scan, anonymize=self._ai_config.anonymize)
            rel_updates = self._report.update_entries[:5]
            if self._report.driver_scan:
                inc_drv_low = {d.lower() for d in inc.drivers}
                for g in self._report.driver_scan.gpus:
                    rel_drivers.append(f"{g.name} v{g.friendly_version} ({g.health_state})")
                for dr in self._report.driver_scan.drivers:
                    if any(tok in dr.device_name.lower() for tok in inc_drv_low) or dr.error_code != 0:
                        rel_drivers.append(f"{dr.device_name} v{dr.driver_version} (err={dr.error_code})")

        cache_key = f"inc:{inc.incident_id}"
        dlg = IncidentDetailDialog(
            inc,
            self._tr,
            self._theme,
            self,
            ai_config=self._ai_config,
            anonymize=self._ai_config.anonymize,
            hardware_summary=hw_summary,
            related_updates=rel_updates,
            related_drivers=rel_drivers,
            cached_ai_note=self._ai_note_for(cache_key),
        )
        dlg.navigate_to_finding.connect(self._navigate_from_incident)
        dlg.ai_note_generated.connect(self._on_incident_ai_note)
        dlg.open_repair_tool_requested.connect(self._open_repair_tool)
        dlg.exec()

    def _on_incident_ai_note(self, cache_key: str, full_text: str) -> None:
        if cache_key and full_text.strip():
            self._ai_notes[(cache_key, self._tr.language)] = full_text.strip()

    def _navigate_from_incident(self, finding_id: str, is_dump: bool) -> None:
        if is_dump:
            self.switch_view(2)
            self.dumps_tab.select_dump_by_id(finding_id, reset_filters=True)
        else:
            self.switch_view(1)
            self.events_tab.select_finding_by_id(finding_id, reset_filters=True)

    # ------------------------------------------------------------------
    # External Dumps, BSOD Photo & WinDbg
    # ------------------------------------------------------------------
    def _open_manual_dump(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(
            self,
            self._tr.t("dumps.dialog_title"),
            "",
            self._tr.t("dumps.dialog_filter"),
        )
        if paths:
            self._load_external_dumps([Path(p) for p in paths])

    def _load_external_dumps(self, paths: list[Path]) -> None:
        loaded: list = []
        for path in paths:
            try:
                info = parse_minidump(path)
                info.is_external = True
                info.dump_source = "External"
                loaded.append(info)
            except Exception as exc:
                QMessageBox.warning(self, APP_NAME, self._tr.t("dumps.parse_error", error=str(exc)))
        if not loaded:
            return

        if self._report is None:
            self._report = Analyzer().analyze(
                events=[],
                hotfixes=[],
                dump_result=DumpScanResult(dumps=loaded),
                days=self._selected_days(),
                is_demo=False,
            )
        else:
            analyzer = Analyzer()
            for info in reversed(loaded):
                existing = {d.path for d in self._report.dump_result.dumps}
                if info.path in existing:
                    continue
                kb_match = analyzer.kb.match_bugcheck(info.bugcheck_code, info.bugcheck_name)
                self._report.dump_result.dumps.insert(0, info)
                self._report.dump_findings.insert(0, DumpFinding(dump=info, kb_entry=kb_match, correlations=[]))

        self.switch_view(2)
        self._render_report()
        self.dumps_tab.dumps_table.selectRow(0)

    # ------------------------------------------------------------------
    # Safe Crash Dump Cleanup & Event Log Reset (System / Application)
    # ------------------------------------------------------------------
    def _prompt_relaunch_for_dump_delete(self) -> None:
        ans = QMessageBox.question(
            self,
            APP_NAME,
            self._tr.t("dumps.delete_admin_needed"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans == QMessageBox.StandardButton.Yes:
            self._on_relaunch_admin()

    def _on_delete_selected_dump(self, df: DumpFinding) -> None:
        if self._report is None or df is None:
            return
        d = df.dump
        target_path = Path(d.path)

        if df.is_external:
            self._report.dump_result.dumps = [
                item for item in self._report.dump_result.dumps if item.path != d.path
            ]
            self._reanalyze_current()
            self.status_label.setText(self._tr.t("dumps.remove_ext_status", filename=d.filename))
            return

        if self._demo_mode:
            ans = QMessageBox.question(
                self,
                self._tr.t("dumps.delete_confirm_title"),
                self._tr.t("dumps.delete_demo_body", filename=d.filename),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
            self._report.dump_result.dumps = [
                item for item in self._report.dump_result.dumps if item.path != d.path
            ]
            self._reanalyze_current()
            self.status_label.setText(
                self._tr.t("dumps.delete_ok_status", filename=d.filename, size=format_bytes(d.size_bytes))
            )
            return

        if requires_admin_for_dump(target_path) and not is_admin():
            self._prompt_relaunch_for_dump_delete()
            return

        ans = QMessageBox.question(
            self,
            self._tr.t("dumps.delete_confirm_title"),
            self._tr.t(
                "dumps.delete_confirm_body",
                filename=d.filename,
                size=format_bytes(d.size_bytes),
                path=d.path,
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        res = delete_dump_file(target_path, use_recycle_bin=True)
        if res.ok:
            self._report.dump_result.dumps = [
                item for item in self._report.dump_result.dumps if item.path != d.path
            ]
            self._reanalyze_current()
            self.status_label.setText(
                self._tr.t(
                    "dumps.delete_ok_status",
                    filename=d.filename,
                    size=format_bytes(res.bytes_freed or d.size_bytes),
                )
            )
        elif res.needs_admin:
            self._prompt_relaunch_for_dump_delete()
        else:
            QMessageBox.warning(
                self,
                APP_NAME,
                self._tr.t("dumps.delete_failed", filename=d.filename, error=res.error),
            )

    def _on_cleanup_old_dumps(self) -> None:
        if self._report is None:
            return
        old = find_old_dumps(self._report.dump_result.dumps, older_than_days=30)
        if not old:
            QMessageBox.information(self, APP_NAME, self._tr.t("dumps.cleanup_none"))
            return

        total_size = sum(d.size_bytes for d in old)
        ans = QMessageBox.question(
            self,
            self._tr.t("dumps.cleanup_confirm_title"),
            self._tr.t("dumps.cleanup_confirm_body", count=len(old), size=format_bytes(total_size)),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        if self._demo_mode:
            old_paths = {d.path for d in old}
            self._report.dump_result.dumps = [
                item for item in self._report.dump_result.dumps if item.path not in old_paths
            ]
            self._reanalyze_current()
            self.status_label.setText(
                self._tr.t("dumps.cleanup_ok_status", count=len(old), size=format_bytes(total_size))
            )
            return

        res = delete_old_dumps(old, older_than_days=30, use_recycle_bin=True)
        if res.deleted_paths:
            deleted_set = set(res.deleted_paths)
            self._report.dump_result.dumps = [
                item for item in self._report.dump_result.dumps if item.path not in deleted_set
            ]
            self._reanalyze_current()

        if res.needs_admin_paths and not res.deleted_paths:
            self._prompt_relaunch_for_dump_delete()
        elif res.needs_admin_paths:
            QMessageBox.information(
                self,
                APP_NAME,
                self._tr.t(
                    "dumps.cleanup_partial_admin",
                    deleted=len(res.deleted_paths),
                    size=format_bytes(res.total_bytes_freed),
                    skipped=len(res.needs_admin_paths),
                ),
            )
        elif res.failed_paths:
            first_path, first_err = res.failed_paths[0]
            QMessageBox.warning(
                self,
                APP_NAME,
                self._tr.t("dumps.delete_failed", filename=Path(first_path).name, error=first_err),
            )
        else:
            self.status_label.setText(
                self._tr.t(
                    "dumps.cleanup_ok_status",
                    count=len(res.deleted_paths),
                    size=format_bytes(res.total_bytes_freed),
                )
            )

    def _on_clear_event_logs(self) -> None:
        if self._clear_logs_worker is not None and self._clear_logs_worker.isRunning():
            return
        dlg = ClearEventLogsDialog(
            self._tr,
            self._theme,
            is_admin_mode=is_admin(),
            demo_mode=self._demo_mode,
            parent=self,
        )
        dlg.relaunch_admin_requested.connect(self._on_relaunch_admin)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        channels = dlg.selected_channels
        if not channels:
            return
        self.status_label.setText(self._tr.t("evlog.clearing_status"))
        self._clear_logs_worker = EventLogClearWorker(
            channels=channels,
            backup_dir=dlg.backup_dir,
            demo_mode=self._demo_mode,
            parent=self,
        )
        self._clear_logs_worker.finished_clear.connect(self._on_event_logs_cleared)
        self._clear_logs_worker.start()

    def _on_event_logs_cleared(self, res: EventLogClearResult) -> None:
        channels_str = ", ".join(res.cleared_channels)
        if res.simulated:
            if self._report is not None:
                cleared_set = set(res.cleared_channels)
                self._report.raw_events = [
                    ev for ev in self._report.raw_events if ev.log_name not in cleared_set
                ]
                self._reanalyze_current()
            QMessageBox.information(
                self,
                self._tr.t("evlog.cleared_title"),
                self._tr.t("evlog.cleared_demo_body", channels=channels_str),
            )
            return

        if res.ok:
            if res.backup_files:
                body = self._tr.t(
                    "evlog.cleared_body_backup",
                    channels=channels_str,
                    backups="\n".join(res.backup_files),
                )
            else:
                body = self._tr.t("evlog.cleared_body", channels=channels_str)
            QMessageBox.information(self, self._tr.t("evlog.cleared_title"), body)
            self.start_scan()
            return

        err_text = "\n".join(res.errors) or "Unknown error"
        QMessageBox.warning(
            self,
            APP_NAME,
            self._tr.t("evlog.clear_failed", error=err_text),
        )

    def _open_bsod_photo_dialog(self, initial_image: Path | None = None) -> None:
        def _open_settings_and_return() -> AIConfig:
            self._open_ai_settings()
            return self._ai_config

        dlg = BSODPhotoDialog(
            ai_config=self._ai_config,
            translator=self._tr,
            kb=Analyzer().kb,
            initial_image=initial_image,
            on_open_ai_settings=_open_settings_and_return,
            parent=self,
        )
        dlg.exec()

    def _install_windbg(self) -> None:
        if self._clear_logs_worker and self._clear_logs_worker.isRunning():
            self._clear_logs_worker.wait(1500)
        if self._windbg_install_worker and self._windbg_install_worker.isRunning():
            return
        self.dumps_tab.dmp_windbg_install_btn.setEnabled(False)
        self.dumps_tab.dmp_windbg_btn.setEnabled(False)
        self.dumps_tab.dmp_windbg_out.setPlainText(self._tr.t("dumps.windbg_installing"))
        self._windbg_install_worker = WinDbgInstallWorker(parent=self)
        self._windbg_install_worker.progress_line.connect(self._on_windbg_install_progress)
        self._windbg_install_worker.finished_install.connect(self._on_windbg_install_finished)
        self._windbg_install_worker.start()

    def _on_windbg_install_progress(self, line: str) -> None:
        out = self.dumps_tab.dmp_windbg_out
        lines = out.toPlainText().splitlines() if out.toPlainText() else []
        lines.append(line)
        out.setPlainText("\n".join(lines[-14:]))
        out.verticalScrollBar().setValue(out.verticalScrollBar().maximum())

    def _on_windbg_install_finished(self, ok: bool, msg: str) -> None:
        self._windbg_install_worker = None
        self.dumps_tab.dmp_windbg_install_btn.setEnabled(True)
        self.dumps_tab.dmp_windbg_btn.setEnabled(True)
        if ok:
            self.dumps_tab.dmp_windbg_install_btn.setVisible(False)
            self.dumps_tab.dmp_windbg_out.setPlainText(self._tr.t("dumps.windbg_installed_ok"))
            if self.dumps_tab.selected_dump is not None and find_cdb_exe() is not None:
                self._run_windbg_for_dump(self.dumps_tab.selected_dump)
            return
        if msg == "winget_missing":
            self.dumps_tab.dmp_windbg_out.setPlainText(self._tr.t("dumps.windbg_no_winget"))
            ans = QMessageBox.question(
                self,
                APP_NAME,
                self._tr.t("dumps.windbg_no_winget_prompt"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans == QMessageBox.StandardButton.Yes:
                QDesktopServices.openUrl(QUrl(WINDBG_DOWNLOAD_URL))
            return
        self.dumps_tab.dmp_windbg_out.setPlainText(self._tr.t("dumps.windbg_install_failed", error=msg))

    def _run_windbg_for_dump(self, dump_finding: DumpFinding) -> None:
        if dump_finding is None:
            return
        if find_cdb_exe() is None:
            self.dumps_tab.dmp_windbg_install_btn.setVisible(True)
            ans = QMessageBox.question(
                self,
                APP_NAME,
                self._tr.t("dumps.windbg_auto_install_prompt"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans == QMessageBox.StandardButton.Yes:
                self._install_windbg()
            else:
                self.dumps_tab.dmp_windbg_out.setPlainText(self._tr.t("dumps.windbg_missing"))
            return
        self.dumps_tab.dmp_windbg_install_btn.setVisible(False)
        if self._windbg_worker and self._windbg_worker.isRunning():
            return
        dump_path = Path(dump_finding.dump.path)
        self.dumps_tab.dmp_windbg_btn.setEnabled(False)
        self.dumps_tab.dmp_windbg_out.setPlainText(self._tr.t("dumps.windbg_running"))
        self._windbg_worker = WinDbgWorker(dump_path, parent=self)
        self._windbg_worker.finished_analysis.connect(self._on_windbg_finished)
        self._windbg_worker.start()

    def _on_windbg_finished(self, dump_path: str, ok: bool, output: str) -> None:
        self.dumps_tab.dmp_windbg_btn.setEnabled(True)
        self._windbg_worker = None
        if self._report is not None:
            for df in self._report.dump_findings:
                if df.dump.path == dump_path and ok:
                    df.dump.windbg_output = output
        sel = self.dumps_tab.selected_dump
        if sel and sel.dump.path == dump_path:
            self.dumps_tab.dmp_windbg_out.setPlainText(output)

    def _mime_has_supported_drop(self, mime) -> bool:
        if mime is not None and mime.hasUrls():
            for url in mime.urls():
                if url.isLocalFile():
                    suf = Path(url.toLocalFile()).suffix.lower()
                    if suf in (".dmp", ".evtx", ".json") or suf in SUPPORTED_IMAGE_SUFFIXES:
                        return True
        return False

    def _handle_dropped_paths(self, paths: list[Path]) -> bool:
        dmp_paths: list[Path] = []
        evtx_paths: list[Path] = []
        img_paths: list[Path] = []
        json_paths: list[Path] = []
        for p in paths:
            suf = p.suffix.lower()
            if suf == ".dmp":
                dmp_paths.append(p)
            elif suf == ".evtx":
                evtx_paths.append(p)
            elif suf == ".json":
                json_paths.append(p)
            elif suf in SUPPORTED_IMAGE_SUFFIXES:
                img_paths.append(p)

        if dmp_paths:
            self._load_external_dumps(dmp_paths)
            return True
        if evtx_paths:
            self._load_external_evtx(evtx_paths)
            return True
        if json_paths:
            for jp in json_paths:
                if is_app_profile_json(jp):
                    self.switch_view(8)
                    self.app_center_tab.import_profile_from_path(jp)
                    return True
            self.status_label.setText(self._tr.t("appcenter.drop_invalid_json"))
            return False
        if img_paths:
            self.switch_view(2)
            self._open_bsod_photo_dialog(img_paths[0])
            return True
        return False

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        if self._mime_has_supported_drop(event.mimeData()):
            event.acceptProposedAction()
            return
        event.ignore()

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:  # noqa: N802
        if self._mime_has_supported_drop(event.mimeData()):
            event.acceptProposedAction()
            return
        event.ignore()

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        paths = [Path(u.toLocalFile()) for u in event.mimeData().urls() if u.isLocalFile()]
        if self._handle_dropped_paths(paths):
            event.acceptProposedAction()
            return
        event.ignore()

    # ------------------------------------------------------------------
    # Local / Cloud AI Integration
    # ------------------------------------------------------------------
    def _ai_note_for(self, finding_id: str, lang: str | None = None) -> str:
        return self._ai_notes.get((finding_id, lang or self._tr.language), "")

    def _current_lang_ai_notes(self) -> dict[str, str]:
        lang = self._tr.language
        return {fid: text for (fid, l), text in self._ai_notes.items() if l == lang}

    def _open_ai_settings(self) -> None:
        dlg = AISettingsDialog(self._ai_config, self._tr, self)
        if dlg.exec() == AISettingsDialog.DialogCode.Accepted:
            self._ai_config = dlg.get_config()
            self._refresh_badges()
            self._refresh_icons()
            sec_key = "ai.section_title_cloud" if self._ai_config.is_cloud else "ai.section_title"
            self.events_tab.evt_ai_hdr.setText(self._tr.t(sec_key))
            self.dumps_tab.dmp_ai_hdr.setText(self._tr.t(sec_key))

    def _start_ai_request(
        self,
        finding_id: str,
        sys_prompt: str,
        user_prompt: str,
        set_text_cb,
        set_busy_cb,
    ) -> None:
        if not self._ai_config.is_configured:
            set_text_cb(self._tr.t("ai.not_configured"))
            self._open_ai_settings()
            return
        self._cancel_ai()

        self._ai_target_id = finding_id
        self._ai_target_lang = self._tr.language
        self._ai_set_text_cb = set_text_cb
        self._ai_set_busy_cb = set_busy_cb
        self._ai_stream_buf = []
        set_text_cb(self._tr.t("ai.thinking_cloud" if self._ai_config.is_cloud else "ai.thinking"))
        set_busy_cb(True)

        self._ai_worker = LocalAIWorker(self._ai_config, sys_prompt, user_prompt, parent=self)
        self._ai_worker.chunk_received.connect(self._on_ai_chunk)
        self._ai_worker.finished_text.connect(self._on_ai_finished)
        self._ai_worker.failed.connect(self._on_ai_failed)
        self._ai_worker.start()

    def _ask_ai_for_event(self, finding: DiagnosticFinding) -> None:
        if not finding:
            return
        sys_info = get_system_info(anonymize=self._ai_config.anonymize)
        hw_summary = (
            format_hardware_summary(self._report.hardware_scan, anonymize=self._ai_config.anonymize)
            if self._report
            else ""
        )
        sp, up = build_event_prompt(
            finding,
            sys_info,
            self._tr.language,
            anonymize=self._ai_config.anonymize,
            hardware_summary=hw_summary,
        )
        self._start_ai_request(
            finding.finding_id,
            sp,
            up,
            self.events_tab.set_ai_text,
            self.events_tab.set_ai_busy,
        )

    def _ask_ai_for_dump(self, dump_finding: DumpFinding) -> None:
        if not dump_finding:
            return
        sys_info = get_system_info(anonymize=self._ai_config.anonymize)
        hw_summary = (
            format_hardware_summary(self._report.hardware_scan, anonymize=self._ai_config.anonymize)
            if (self._report and not dump_finding.is_external)
            else ""
        )
        sp, up = build_dump_prompt(
            dump_finding,
            sys_info,
            self._tr.language,
            anonymize=self._ai_config.anonymize,
            hardware_summary=hw_summary,
        )
        self._start_ai_request(
            dump_finding.finding_id,
            sp,
            up,
            self.dumps_tab.set_ai_text,
            self.dumps_tab.set_ai_busy,
        )

    def _ask_ai_system_advisor(self) -> None:
        if self._report is None:
            self.overview_tab.set_advisor_text(self._tr.t("export.no_data"))
            return
        if not self._ai_config.is_configured:
            self.overview_tab.set_advisor_text(self._tr.t("advisor.not_configured"))
            self._open_ai_settings()
            return
        sys_info = get_system_info(anonymize=self._ai_config.anonymize)
        sp, up = build_system_advisor_prompt(
            self._report,
            sys_info,
            self._tr.language,
            anonymize=self._ai_config.anonymize,
        )
        self._start_ai_request(
            "sys:advisor",
            sp,
            up,
            self.overview_tab.set_advisor_text,
            self.overview_tab.set_advisor_busy,
        )

    def _on_ai_chunk(self, chunk: str) -> None:
        if self._ai_set_text_cb is None:
            return
        self._ai_stream_buf.append(chunk)
        self._ai_set_text_cb("".join(self._ai_stream_buf))

    def _on_ai_finished(self, full_text: str) -> None:
        if self._ai_set_busy_cb is not None:
            self._ai_set_busy_cb(False)
        if self._ai_target_id and self._ai_target_lang and full_text.strip():
            self._ai_notes[(self._ai_target_id, self._ai_target_lang)] = full_text.strip()
        self._ai_worker = None

    def _on_ai_failed(self, error: str) -> None:
        if self._ai_set_busy_cb is not None:
            self._ai_set_busy_cb(False)
        if self._ai_set_text_cb is not None:
            prefix = self._tr.t("ai.error_prefix_cloud" if self._ai_config.is_cloud else "ai.error_prefix")
            self._ai_set_text_cb(f"{prefix} {error}")
        self._ai_worker = None

    def _cancel_ai(self) -> None:
        if self._ai_worker and self._ai_worker.isRunning():
            self._ai_worker.cancel()
            self._ai_worker.wait(2000)
            if self._ai_set_text_cb is not None and not self._ai_stream_buf:
                self._ai_set_text_cb(self._tr.t("ai.cancelled"))
        self.overview_tab.set_advisor_busy(False)
        self.events_tab.set_ai_busy(False)
        self.dumps_tab.set_ai_busy(False)
        self._ai_worker = None

    # ------------------------------------------------------------------
    # Clipboard & Report Export
    # ------------------------------------------------------------------
    def _copy_text(self, text: str) -> None:
        if text:
            QGuiApplication.clipboard().setText(text)
            self.status_label.setText(self._tr.t("inspector.copied"))

    def _copy_event_anonymized(self, f: DiagnosticFinding) -> None:
        if not f:
            return
        displayed_msg = self.events_tab.evt_raw_edit.toPlainText().strip() or f.group.sample_message
        payload = (
            f"Provider: {f.group.provider}\n"
            f"Event ID: {f.group.event_id}\n"
            f"Log: {f.group.log_name}\n"
            f"Count: {f.group.count}\n"
            f"Message:\n{anonymize_text(displayed_msg)}"
        )
        self._copy_text(payload)

    def _copy_forum_summary(self) -> None:
        if self._report is None:
            QMessageBox.information(self, APP_NAME, self._tr.t("export.no_data"))
            return
        summary = generate_forum_summary(
            self._report,
            self._tr,
            anonymize=self._export_anonymize,
        )
        QGuiApplication.clipboard().setText(summary)
        self.status_label.setText(self._tr.t("export.forum_copied"))

    def _export_health_certificate(self, fmt: str, output_path: str | None = None) -> Path | None:
        if self._report is None:
            QMessageBox.information(self, APP_NAME, self._tr.t("export.no_data"))
            return None
        fmt_low = (fmt or "png").lower()
        is_pdf = fmt_low == "pdf"
        ext = "pdf" if is_pdf else "png"
        if output_path is None:
            default_name = f"WhyCrash_Health_Certificate_{self._report.generated_at.strftime('%Y%m%d_%H%M')}.{ext}"
            title_key = "cert.save_pdf_title" if is_pdf else "cert.save_png_title"
            flt = "PDF (*.pdf)" if is_pdf else "PNG (*.png)"
            out_path, _ = QFileDialog.getSaveFileName(self, self._tr.t(title_key), default_name, flt)
            if not out_path:
                return None
        else:
            out_path = str(output_path)

        try:
            net_power = self.hardware_tools_tab.get_network_power_report()
            gaming_stab = self.hardware_tools_tab.get_gaming_stability()
            if is_pdf:
                saved = export_health_certificate_pdf(
                    self._report,
                    self._tr,
                    out_path,
                    anonymize=self._export_anonymize,
                    net_power=net_power,
                    gaming_stab=gaming_stab,
                )
            else:
                saved = export_health_certificate_png(
                    self._report,
                    self._tr,
                    out_path,
                    anonymize=self._export_anonymize,
                    net_power=net_power,
                    gaming_stab=gaming_stab,
                )
            self.status_label.setText(self._tr.t("cert.saved_status", path=str(saved)))
            return saved
        except Exception as exc:
            QMessageBox.warning(self, APP_NAME, self._tr.t("export.failed", error=str(exc)))
            return None

    def _export_report(self, fmt: str) -> None:
        if self._report is None:
            QMessageBox.information(self, APP_NAME, self._tr.t("export.no_data"))
            return
        ext_map = {"html": "html", "md": "md", "pdf": "pdf", "zip": "zip"}
        title_map = {
            "html": "export.save_html_title",
            "md": "export.save_md_title",
            "pdf": "export.save_pdf_title",
            "zip": "export.save_zip_title",
        }
        filter_map = {
            "html": "HTML (*.html)",
            "md": "Markdown (*.md)",
            "pdf": "PDF (*.pdf)",
            "zip": "ZIP (*.zip)",
        }
        ext = ext_map.get(fmt, "html")
        prefix = "WhyCrash_Support_Bundle" if fmt == "zip" else "WhyCrash_Report"
        default_name = f"{prefix}_{self._report.generated_at.strftime('%Y%m%d_%H%M')}.{ext}"
        out_path, _ = QFileDialog.getSaveFileName(
            self,
            self._tr.t(title_map.get(fmt, "export.save_html_title")),
            default_name,
            filter_map.get(fmt, "HTML (*.html)"),
        )
        if not out_path:
            return
        try:
            hide_noise = self.events_tab.hide_noise
            lang_notes = self._current_lang_ai_notes()
            if fmt == "zip":
                export_support_bundle(
                    self._report,
                    self._tr,
                    out_path,
                    anonymize=self._export_anonymize,
                    hide_noise=hide_noise,
                    ai_notes=lang_notes,
                    include_pdf=True,
                )
                self.status_label.setText(self._tr.t("export.zip_done", path=out_path))
                return
            if fmt == "pdf":
                export_pdf_report(
                    self._report,
                    self._tr,
                    out_path,
                    anonymize=self._export_anonymize,
                    hide_noise=hide_noise,
                    ai_notes=lang_notes,
                )
            elif fmt == "html":
                content = generate_html_report(
                    self._report,
                    self._tr,
                    anonymize=self._export_anonymize,
                    hide_noise=hide_noise,
                    ai_notes=lang_notes,
                )
                Path(out_path).write_text(content, encoding="utf-8")
            else:
                content = generate_markdown_report(
                    self._report,
                    self._tr,
                    anonymize=self._export_anonymize,
                    hide_noise=hide_noise,
                    ai_notes=lang_notes,
                )
                Path(out_path).write_text(content, encoding="utf-8")
            self.status_label.setText(self._tr.t("export.done", path=out_path))
        except Exception as exc:
            QMessageBox.warning(self, APP_NAME, self._tr.t("export.failed", error=str(exc)))

    # ------------------------------------------------------------------
    # Clean Shutdown
    # ------------------------------------------------------------------
    def closeEvent(self, event) -> None:  # noqa: N802
        if (
            self._minimize_to_tray
            and not self._force_quit
            and self._tray_icon is not None
            and self._tray_icon.isVisible()
        ):
            event.ignore()
            self.hide()
            self._tray_icon.showMessage(
                self._tr.t("tray.minimized_title"),
                self._tr.t("tray.minimized_body"),
                QSystemTrayIcon.MessageIcon.Information,
                3500,
            )
            return

        self._settings.setValue("startup/last_open_ts", datetime.now().isoformat())
        self._stop_live_worker()
        self._blackbox_timer.stop()
        if self._bb_telemetry_reader is not None:
            self._bb_telemetry_reader.close()
            self._bb_telemetry_reader = None
        if self._bb_stutter_reader is not None:
            self._bb_stutter_reader.close()
            self._bb_stutter_reader = None
        self._cancel_ai()
        self._device_change_timer.stop()
        self.hardware_tools_tab.shutdown()
        self.storage_tab.shutdown()
        self.kernel_tab.shutdown()
        self.app_center_tab.shutdown()
        if self._clear_logs_worker and self._clear_logs_worker.isRunning():
            self._clear_logs_worker.wait(1500)
        if self._windbg_install_worker and self._windbg_install_worker.isRunning():
            self._windbg_install_worker.wait(1500)
        if self._windbg_worker and self._windbg_worker.isRunning():
            self._windbg_worker.wait(1500)
        if self._pending_worker and self._pending_worker.isRunning():
            self._pending_worker.wait(1500)
        if self._scan_worker and self._scan_worker.isRunning():
            self._scan_worker.wait(2500)
        if self._tray_icon is not None:
            self._tray_icon.hide()
        super().closeEvent(event)
