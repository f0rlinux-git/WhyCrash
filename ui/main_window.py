"""Main window for WhyCrash: Modern App Shell with Sidebar, Overview, Events, BSOD & Minidumps, Live Watch, Local AI, and Export."""

from __future__ import annotations

import html
import json
from datetime import datetime, timedelta
from pathlib import Path

from PyQt6.QtCore import QDate, QSettings, QSize, Qt, QTimer, QUrl
from PyQt6.QtGui import QAction, QColor, QDesktopServices, QDragEnterEvent, QDropEvent, QFont, QGuiApplication, QIcon
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDateEdit,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.analyzer import (
    AnalysisReport,
    Analyzer,
    DiagnosticFinding,
    DumpFinding,
    FullScanWorker,
    compute_daily_trends,
    correlate_hotfixes,
    detect_new_bsod_dumps,
)
from core.bsod_photo import SUPPORTED_IMAGE_SUFFIXES
from core.demo_data import (
    generate_demo_dataset,
    generate_demo_drivers,
    generate_demo_pending_updates,
    generate_demo_updates,
)
from core.dump_scanner import (
    WINDBG_DOWNLOAD_URL,
    DumpScanResult,
    WinDbgInstallWorker,
    WinDbgWorker,
    find_cdb_exe,
    parse_minidump,
)
from core.event_reader import EventRecord, LiveWatchWorker
from core.event_translator import translate_event_message
from core.i18n import Translator
from core.incident_engine import CorrelatedIncident
from core.local_ai import (
    AIConfig,
    LocalAIWorker,
    build_dump_prompt,
    build_event_prompt,
)
from core.reporter import export_pdf_report, generate_html_report, generate_markdown_report
from core.update_analyzer import PendingUpdate, PendingUpdatesWorker
from core.utils import (
    APP_AUTHOR,
    APP_AUTHOR_URL,
    APP_NAME,
    APP_VERSION,
    anonymize_text,
    format_bytes,
    get_system_info,
    is_admin,
    relaunch_as_admin,
)

from .ai_dialog import AISettingsDialog
from .bsod_photo_dialog import BSODPhotoDialog
from .chart_widget import DailyTrendChart
from .drivers_tab import DriversTabWidget
from .icons import make_brand_pixmap, make_icon, make_pixmap
from .incident_dialog import IncidentDetailDialog
from .styles import get_palette, get_stylesheet
from .updates_tab import UpdatesTabWidget


class MainWindow(QMainWindow):
    """Primary desktop window orchestrating scanning, live watch, AI analysis, and reporting."""

    def __init__(
        self,
        translator: Translator,
        demo: bool = False,
        icon: QIcon | None = None,
        auto_scan: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tr = translator
        self._settings = QSettings(APP_NAME, APP_NAME)
        self._theme = self._settings.value("ui/theme", "dark", type=str) or "dark"
        self._ai_config = AIConfig.load()
        self._report: AnalysisReport | None = None
        self._filtered_findings: list[DiagnosticFinding] = []
        self._filtered_dumps: list[DumpFinding] = []
        self._selected_finding: DiagnosticFinding | None = None
        self._selected_dump: DumpFinding | None = None
        self._ai_notes: dict[tuple[str, str], str] = {}
        self._uac_dismissed = False
        self._export_anonymize = True
        self._current_view = 0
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
        self._pending_security_dismissed = False
        self._pending_updates_checked_once = False
        self._ai_target_id: str = ""
        self._ai_target_lang: str = ""
        self._ai_target_widget: QTextEdit | None = None
        self._ai_stream_buf: list[str] = []

        self._demo_mode = bool(demo)

        self._mono_font = QFont("Consolas", 10)
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)

        if icon is not None:
            self.setWindowIcon(icon)
        self.resize(1340, 840)
        self.setMinimumSize(1040, 690)
        self.setAcceptDrops(True)

        self._build_ui()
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

    # ------------------------------------------------------------------
    # UI Construction (Modern App Shell)
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        shell = QHBoxLayout(central)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)

        # Left Navigation Sidebar (fixed 220px)
        self.sidebar = self._build_sidebar()
        shell.addWidget(self.sidebar)

        # Right Main Workspace
        workspace = QWidget()
        ws_layout = QVBoxLayout(workspace)
        ws_layout.setContentsMargins(0, 0, 0, 0)
        ws_layout.setSpacing(0)

        # Top Action Header
        self.top_bar = self._build_top_bar()
        ws_layout.addWidget(self.top_bar)

        # Content Body
        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(18, 14, 18, 12)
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

        # Stacked Views (Overview, Events, BSOD & Minidumps, Windows Updates, Drivers)
        self.stack = QStackedWidget()
        self.overview_tab = self._build_overview_tab()
        self.events_tab = self._build_events_tab()
        self.dumps_tab = self._build_dumps_tab()
        self.updates_tab = UpdatesTabWidget(self._tr, self._theme, self)
        self.updates_tab.check_pending_requested.connect(self._on_check_pending_updates)
        self.drivers_tab = DriversTabWidget(self._tr, self._theme, self)
        self.stack.addWidget(self.overview_tab)
        self.stack.addWidget(self.events_tab)
        self.stack.addWidget(self.dumps_tab)
        self.stack.addWidget(self.updates_tab)
        self.stack.addWidget(self.drivers_tab)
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
        sidebar.setFixedWidth(236)

        lay = QVBoxLayout(sidebar)
        lay.setContentsMargins(12, 16, 12, 12)
        lay.setSpacing(8)

        # Brand Block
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
        brand_text_col.addWidget(self.brand_title)
        brand_text_col.addWidget(self.brand_sub)
        brand_row.addLayout(brand_text_col, 1)
        lay.addLayout(brand_row)

        # Health Status Pill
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

        # Navigation Section
        self.nav_section_lbl = QLabel()
        self.nav_section_lbl.setObjectName("mutedLabel")
        self.nav_section_lbl.setStyleSheet(
            "font-size: 10px; font-weight: 700; letter-spacing: 0.8px; padding: 4px 4px 2px 4px;"
        )
        lay.addWidget(self.nav_section_lbl)

        self.nav_overview_btn = self._make_nav_button(0)
        self.nav_events_btn = self._make_nav_button(1)
        self.nav_dumps_btn = self._make_nav_button(2)
        self.nav_updates_btn = self._make_nav_button(3)
        self.nav_drivers_btn = self._make_nav_button(4)
        self._nav_buttons = [
            self.nav_overview_btn,
            self.nav_events_btn,
            self.nav_dumps_btn,
            self.nav_updates_btn,
            self.nav_drivers_btn,
        ]
        for btn in self._nav_buttons:
            lay.addWidget(btn)

        lay.addSpacing(6)
        lay.addWidget(self._make_divider())

        # Tools & Modes Section
        self.tools_section_lbl = QLabel()
        self.tools_section_lbl.setObjectName("mutedLabel")
        self.tools_section_lbl.setStyleSheet(
            "font-size: 10px; font-weight: 700; letter-spacing: 0.8px; padding: 4px 4px 2px 4px;"
        )
        lay.addWidget(self.tools_section_lbl)

        self.live_btn = QPushButton()
        self.live_btn.setCheckable(True)
        self.live_btn.setProperty("variant", "activeToggle")
        self.live_btn.setIconSize(QSize(16, 16))
        self.live_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.live_btn.setStyleSheet("text-align: left; padding: 8px 11px;")
        self.live_btn.toggled.connect(self._on_toggle_live_watch)
        lay.addWidget(self.live_btn)

        self.demo_btn = QPushButton()
        self.demo_btn.setCheckable(True)
        self.demo_btn.setProperty("variant", "activeToggle")
        self.demo_btn.setIconSize(QSize(16, 16))
        self.demo_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.demo_btn.setStyleSheet("text-align: left; padding: 8px 11px;")
        self.demo_btn.toggled.connect(self._on_toggle_demo)
        lay.addWidget(self.demo_btn)

        self.ai_btn = QPushButton()
        self.ai_btn.setIconSize(QSize(16, 16))
        self.ai_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ai_btn.setStyleSheet("text-align: left; padding: 8px 11px;")
        self.ai_btn.clicked.connect(self._open_ai_settings)
        lay.addWidget(self.ai_btn)

        self.sidebar_ai_model_lbl = QLabel()
        self.sidebar_ai_model_lbl.setObjectName("mutedLabel")
        self.sidebar_ai_model_lbl.setWordWrap(True)
        self.sidebar_ai_model_lbl.setContentsMargins(6, 0, 4, 2)
        lay.addWidget(self.sidebar_ai_model_lbl)

        lay.addStretch(1)

        # Bottom Segmented Theme + Language Bar
        seg = QFrame()
        seg.setObjectName("segmentedFrame")
        seg_lay = QHBoxLayout(seg)
        seg_lay.setContentsMargins(4, 4, 4, 4)
        seg_lay.setSpacing(4)

        self.theme_btn = QPushButton()
        self.theme_btn.setIconSize(QSize(15, 15))
        self.theme_btn.setProperty("variant", "ghost")
        self.theme_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.theme_btn.clicked.connect(self._toggle_theme)
        seg_lay.addWidget(self.theme_btn, 1)

        self.lang_btn = QPushButton()
        self.lang_btn.setIconSize(QSize(15, 15))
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

        # Subtle Clickable Developer Credit Footer
        self.dev_credit_lbl = QPushButton()
        self.dev_credit_lbl.setObjectName("devBadge")
        self.dev_credit_lbl.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dev_credit_lbl.setToolTip(APP_AUTHOR_URL)
        self.dev_credit_lbl.clicked.connect(self._open_author_github)
        lay.addWidget(self.dev_credit_lbl)

        return sidebar

    def _make_wrappable(self, lbl: QLabel) -> None:
        lbl.setWordWrap(True)
        lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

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
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.clicked.connect(lambda _checked=False, i=index: self.switch_view(i))
        return btn

    def _build_top_bar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("topBar")
        tb = QHBoxLayout(bar)
        tb.setContentsMargins(20, 12, 20, 12)
        tb.setSpacing(10)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        self.view_title_lbl = QLabel()
        self.view_title_lbl.setObjectName("viewTitle")
        self.view_subtitle_lbl = QLabel()
        self.view_subtitle_lbl.setObjectName("viewSubtitle")
        title_col.addWidget(self.view_title_lbl)
        title_col.addWidget(self.view_subtitle_lbl)
        tb.addLayout(title_col, 1)

        self.days_combo = QComboBox()
        for d in (3, 7, 14, 30):
            self.days_combo.addItem(f"{d} days", d)
        self.days_combo.setCurrentIndex(1)  # 7 days default
        self.days_combo.setMinimumWidth(108)
        self.days_combo.currentIndexChanged.connect(self._on_days_changed)
        tb.addWidget(self.days_combo)

        self.scan_btn = QPushButton()
        self.scan_btn.setProperty("variant", "primary")
        self.scan_btn.setIconSize(QSize(16, 16))
        self.scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_btn.clicked.connect(self.start_scan)
        tb.addWidget(self.scan_btn)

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
        self.export_anon_action = QAction(self)
        self.export_anon_action.setCheckable(True)
        self.export_anon_action.setChecked(True)
        self.export_anon_action.toggled.connect(lambda val: setattr(self, "_export_anonymize", val))
        self.export_menu.addAction(self.export_html_action)
        self.export_menu.addAction(self.export_md_action)
        self.export_menu.addAction(self.export_pdf_action)
        self.export_menu.addSeparator()
        self.export_menu.addAction(self.export_anon_action)
        self.export_btn.setMenu(self.export_menu)
        tb.addWidget(self.export_btn)

        return bar

    def _make_kpi_card(self) -> tuple[QFrame, QLabel, QLabel, QLabel, QLabel]:
        card = QFrame()
        card.setProperty("card", True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(6)

        top_row = QHBoxLayout()
        top_row.setSpacing(8)
        lbl = QLabel()
        lbl.setObjectName("kpiLabel")
        icon_badge = QLabel()
        icon_badge.setFixedSize(28, 28)
        icon_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        top_row.addWidget(lbl, 1)
        top_row.addWidget(icon_badge, 0, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        lay.addLayout(top_row)

        val = QLabel("—")
        val.setObjectName("kpiValue")
        sub = QLabel()
        sub.setObjectName("kpiSub")
        sub.setWordWrap(True)
        lay.addWidget(val)
        lay.addWidget(sub)
        return card, icon_badge, lbl, val, sub

    def _configure_table(self, table: QTableWidget, headers: list[str], row_height: int = 34) -> None:
        table.setColumnCount(len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setAlternatingRowColors(True)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(row_height)
        table.setWordWrap(False)
        table.setShowGrid(False)
        table.setIconSize(QSize(15, 15))
        table.horizontalHeader().setStretchLastSection(False)
        table.horizontalHeader().setHighlightSections(False)
        table.horizontalHeader().setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )

    def _build_overview_tab(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 6, 8)
        lay.setSpacing(12)

        # Pending Security Update Advisory Banner (Overview only, shown when detected)
        self.sec_banner = QFrame()
        self.sec_banner.setObjectName("uacBanner")
        sb_lay = QHBoxLayout(self.sec_banner)
        sb_lay.setContentsMargins(14, 9, 12, 9)
        sb_lay.setSpacing(10)
        self.sec_banner_icon = QLabel()
        self.sec_banner_icon.setFixedSize(18, 18)
        self.sec_banner_lbl = QLabel()
        self.sec_banner_lbl.setWordWrap(True)
        self.sec_banner_view_btn = QPushButton()
        self.sec_banner_view_btn.setProperty("variant", "primary")
        self.sec_banner_view_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.sec_banner_view_btn.clicked.connect(lambda: self.switch_view(3))
        self.sec_banner_dismiss_btn = QPushButton()
        self.sec_banner_dismiss_btn.setFlat(True)
        self.sec_banner_dismiss_btn.setFixedSize(26, 26)
        self.sec_banner_dismiss_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.sec_banner_dismiss_btn.clicked.connect(self._dismiss_security_banner)
        sb_lay.addWidget(self.sec_banner_icon)
        sb_lay.addWidget(self.sec_banner_lbl, 1)
        sb_lay.addWidget(self.sec_banner_view_btn)
        sb_lay.addWidget(self.sec_banner_dismiss_btn)
        self.sec_banner.setVisible(False)
        lay.addWidget(self.sec_banner)

        # KPI Row
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(12)
        c1, self.kpi_health_icon, self.kpi_health_lbl, self.kpi_health_val, self.kpi_health_sub = self._make_kpi_card()
        c2, self.kpi_crit_icon, self.kpi_crit_lbl, self.kpi_crit_val, self.kpi_crit_sub = self._make_kpi_card()
        c3, self.kpi_act_icon, self.kpi_act_lbl, self.kpi_act_val, self.kpi_act_sub = self._make_kpi_card()
        c4, self.kpi_upd_icon, self.kpi_upd_lbl, self.kpi_upd_val, self.kpi_upd_sub = self._make_kpi_card()
        for card in (c1, c2, c3, c4):
            kpi_row.addWidget(card, 1)
        lay.addLayout(kpi_row)

        # Category Health Breakdown Card (4 sub-scores)
        hb_card = QFrame()
        hb_card.setProperty("card", True)
        hb_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)
        hb_lay = QVBoxLayout(hb_card)
        hb_lay.setContentsMargins(16, 10, 16, 12)
        hb_lay.setSpacing(8)
        self.health_breakdown_lbl = QLabel()
        self.health_breakdown_lbl.setObjectName("kpiLabel")
        hb_lay.addWidget(self.health_breakdown_lbl)

        hb_row = QHBoxLayout()
        hb_row.setSpacing(18)
        self._cat_widgets: dict[str, tuple[QLabel, QLabel, QProgressBar, QLabel]] = {}
        for cat_key in ("stability", "drivers", "network", "apps"):
            col_w = QWidget()
            cl = QVBoxLayout(col_w)
            cl.setContentsMargins(0, 0, 0, 0)
            cl.setSpacing(4)

            top = QHBoxLayout()
            top.setSpacing(6)
            name_lbl = QLabel()
            name_lbl.setStyleSheet("font-size: 12px; font-weight: 600;")
            score_lbl = QLabel("—")
            score_lbl.setFont(self._mono_font)
            score_lbl.setStyleSheet("font-size: 12px; font-weight: 700;")
            top.addWidget(name_lbl, 1)
            top.addWidget(score_lbl, 0, Qt.AlignmentFlag.AlignRight)
            cl.addLayout(top)

            bar = QProgressBar()
            bar.setObjectName("healthMiniBar")
            bar.setRange(0, 100)
            bar.setValue(0)
            bar.setTextVisible(False)
            bar.setFixedHeight(6)
            cl.addWidget(bar)

            sub_lbl = QLabel("")
            sub_lbl.setObjectName("kpiSub")
            cl.addWidget(sub_lbl)

            self._cat_widgets[cat_key] = (name_lbl, score_lbl, bar, sub_lbl)
            hb_row.addWidget(col_w, 1)
        hb_lay.addLayout(hb_row)
        lay.addWidget(hb_card)

        # Correlated Incidents Card
        self.inc_card = QFrame()
        self.inc_card.setProperty("card", True)
        self.inc_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        inc_lay = QVBoxLayout(self.inc_card)
        inc_lay.setContentsMargins(14, 10, 14, 12)
        inc_lay.setSpacing(6)
        inc_hdr = QHBoxLayout()
        inc_hdr.setSpacing(7)
        self.inc_section_icon = QLabel()
        self.inc_section_icon.setFixedSize(16, 16)
        self.inc_section_lbl = QLabel()
        self.inc_section_lbl.setObjectName("sectionTitle")
        self.inc_count_lbl = QLabel("")
        self.inc_count_lbl.setObjectName("kpiSub")
        inc_hdr.addWidget(self.inc_section_icon)
        inc_hdr.addWidget(self.inc_section_lbl)
        inc_hdr.addWidget(self.inc_count_lbl, 1)
        inc_lay.addLayout(inc_hdr)

        self.inc_rows_container = QVBoxLayout()
        self.inc_rows_container.setSpacing(6)
        inc_lay.addLayout(self.inc_rows_container)
        self.inc_card.setVisible(False)
        lay.addWidget(self.inc_card)

        # Daily Trend Chart Card
        chart_card = QFrame()
        chart_card.setProperty("card", True)
        chart_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        ch_lay = QVBoxLayout(chart_card)
        ch_lay.setContentsMargins(10, 8, 10, 10)
        self.chart = DailyTrendChart(get_palette(self._theme))
        self.chart.setMinimumHeight(210)
        ch_lay.addWidget(self.chart)
        lay.addWidget(chart_card)

        # Bottom Splitter: Top Actionable Issues + Recent Windows Updates
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setMinimumHeight(240)

        issues_card = QFrame()
        issues_card.setProperty("card", True)
        ic_lay = QVBoxLayout(issues_card)
        ic_lay.setContentsMargins(14, 12, 14, 12)
        ic_lay.setSpacing(8)
        ic_hdr = QHBoxLayout()
        ic_hdr.setSpacing(7)
        self.top_issues_icon = QLabel()
        self.top_issues_icon.setFixedSize(16, 16)
        self.top_issues_lbl = QLabel()
        self.top_issues_lbl.setObjectName("sectionTitle")
        ic_hdr.addWidget(self.top_issues_icon)
        ic_hdr.addWidget(self.top_issues_lbl, 1)
        ic_lay.addLayout(ic_hdr)

        self.top_issues_table = QTableWidget()
        self._configure_table(self.top_issues_table, ["", "", "", "", ""], row_height=34)
        self.top_issues_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.top_issues_table.cellDoubleClicked.connect(self._on_top_issue_clicked)
        ic_lay.addWidget(self.top_issues_table, 1)

        upd_card = QFrame()
        upd_card.setProperty("card", True)
        uc_lay = QVBoxLayout(upd_card)
        uc_lay.setContentsMargins(14, 12, 14, 12)
        uc_lay.setSpacing(8)
        uc_hdr = QHBoxLayout()
        uc_hdr.setSpacing(7)
        self.recent_upd_icon = QLabel()
        self.recent_upd_icon.setFixedSize(16, 16)
        self.recent_upd_lbl = QLabel()
        self.recent_upd_lbl.setObjectName("sectionTitle")
        uc_hdr.addWidget(self.recent_upd_icon)
        uc_hdr.addWidget(self.recent_upd_lbl, 1)
        self.view_all_upd_btn = QPushButton()
        self.view_all_upd_btn.setFlat(True)
        self.view_all_upd_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.view_all_upd_btn.setStyleSheet("font-size: 11px; font-weight: 600;")
        self.view_all_upd_btn.clicked.connect(lambda: self.switch_view(3))
        uc_hdr.addWidget(self.view_all_upd_btn)
        uc_lay.addLayout(uc_hdr)

        self.updates_table = QTableWidget()
        self._configure_table(self.updates_table, ["", "", ""], row_height=34)
        self.updates_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        uc_lay.addWidget(self.updates_table, 1)

        splitter.addWidget(issues_card)
        splitter.addWidget(upd_card)
        splitter.setSizes([700, 380])
        lay.addWidget(splitter, 1)
        scroll.setWidget(page)
        return scroll

    def _build_events_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        # Filter Bar
        bar = QFrame()
        bar.setObjectName("filterBar")
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(14, 10, 14, 10)
        bl.setSpacing(10)

        self.search_icon_lbl = QLabel()
        self.search_icon_lbl.setFixedSize(16, 16)
        bl.addWidget(self.search_icon_lbl)

        self.search_edit = QLineEdit()
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._apply_event_filters)
        bl.addWidget(self.search_edit, 1)

        self.sev_filter = QComboBox()
        self.sev_filter.setMinimumWidth(140)
        self.sev_filter.currentIndexChanged.connect(self._apply_event_filters)
        bl.addWidget(self.sev_filter)

        self.log_filter = QComboBox()
        self.log_filter.setMinimumWidth(124)
        self.log_filter.currentIndexChanged.connect(self._apply_event_filters)
        bl.addWidget(self.log_filter)

        self.evt_date_filter = QComboBox()
        self.evt_date_filter.setMinimumWidth(132)
        self.evt_date_filter.currentIndexChanged.connect(self._on_evt_date_filter_changed)
        bl.addWidget(self.evt_date_filter)

        self.evt_date_from = QDateEdit()
        self.evt_date_from.setCalendarPopup(True)
        self.evt_date_from.setDisplayFormat("yyyy-MM-dd")
        self.evt_date_from.setDate(QDate.currentDate().addDays(-7))
        self.evt_date_from.setVisible(False)
        self.evt_date_from.dateChanged.connect(self._apply_event_filters)
        bl.addWidget(self.evt_date_from)

        self.evt_date_to = QDateEdit()
        self.evt_date_to.setCalendarPopup(True)
        self.evt_date_to.setDisplayFormat("yyyy-MM-dd")
        self.evt_date_to.setDate(QDate.currentDate())
        self.evt_date_to.setVisible(False)
        self.evt_date_to.dateChanged.connect(self._apply_event_filters)
        bl.addWidget(self.evt_date_to)

        self.hide_noise_check = QCheckBox()
        self.hide_noise_check.setChecked(True)
        self.hide_noise_check.toggled.connect(self._apply_event_filters)
        bl.addWidget(self.hide_noise_check)
        lay.addWidget(bar)

        # Table + Diagnostic Inspector Splitter
        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.events_table = QTableWidget()
        self._configure_table(self.events_table, ["", "", "", "", "", ""], row_height=34)
        self.events_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.events_table.itemSelectionChanged.connect(self._on_event_selected)
        splitter.addWidget(self.events_table)

        # Scrollable Diagnostic Inspector with Generous Padding & Structured Cards
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        insp_wrap = QWidget()
        insp_wrap.setMinimumWidth(0)
        il = QVBoxLayout(insp_wrap)
        il.setContentsMargins(6, 2, 8, 14)
        il.setSpacing(10)

        # 1. Header & Summary Card
        hdr_card = QFrame()
        hdr_card.setObjectName("inspectorCard")
        hc_lay = QVBoxLayout(hdr_card)
        hc_lay.setContentsMargins(16, 14, 16, 14)
        hc_lay.setSpacing(8)

        pill_row = QHBoxLayout()
        pill_row.setSpacing(8)
        self.evt_badge_lbl = QLabel()
        self.evt_badge_lbl.setObjectName("badgePill")
        self.evt_badge_lbl.setMinimumHeight(24)
        self.evt_match_lbl = QLabel()
        self.evt_match_lbl.setObjectName("badgePill")
        self.evt_match_lbl.setMinimumHeight(24)
        pill_row.addWidget(self.evt_badge_lbl)
        pill_row.addWidget(self.evt_match_lbl)
        pill_row.addStretch(1)
        hc_lay.addLayout(pill_row)

        self.evt_title_lbl = QLabel()
        self._make_wrappable(self.evt_title_lbl)
        self.evt_title_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.evt_title_lbl.setStyleSheet("font-size: 16px; font-weight: 700;")
        hc_lay.addWidget(self.evt_title_lbl)

        self.evt_meta_lbl = QLabel()
        self._make_wrappable(self.evt_meta_lbl)
        self.evt_meta_lbl.setTextFormat(Qt.TextFormat.RichText)
        self.evt_meta_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        hc_lay.addWidget(self.evt_meta_lbl)

        self.evt_summary_lbl = QLabel()
        self._make_wrappable(self.evt_summary_lbl)
        self.evt_summary_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        hc_lay.addWidget(self.evt_summary_lbl)
        il.addWidget(hdr_card)

        # 2. Update Correlation Alert Card
        self.evt_corr_box = QFrame()
        self.evt_corr_box.setObjectName("corrBox")
        ecb = QVBoxLayout(self.evt_corr_box)
        ecb.setContentsMargins(14, 10, 14, 10)
        ecb.setSpacing(5)
        ec_hdr = QHBoxLayout()
        ec_hdr.setSpacing(7)
        self.evt_corr_icon = QLabel()
        self.evt_corr_icon.setFixedSize(16, 16)
        self.evt_corr_title = QLabel()
        self.evt_corr_title.setStyleSheet("font-weight: 700;")
        ec_hdr.addWidget(self.evt_corr_icon)
        ec_hdr.addWidget(self.evt_corr_title, 1)
        self.evt_corr_body = QLabel()
        self._make_wrappable(self.evt_corr_body)
        ecb.addLayout(ec_hdr)
        ecb.addWidget(self.evt_corr_body)
        self.evt_corr_box.setVisible(False)
        il.addWidget(self.evt_corr_box)

        # 3. Drivers, Causes & Fixes Card
        diag_card = QFrame()
        diag_card.setObjectName("inspectorCard")
        dc_lay = QVBoxLayout(diag_card)
        dc_lay.setContentsMargins(16, 14, 16, 14)
        dc_lay.setSpacing(8)

        self.evt_drivers_hdr = QLabel()
        self.evt_drivers_hdr.setObjectName("sectionTitle")
        self.evt_drivers_lbl = QLabel()
        self._make_wrappable(self.evt_drivers_lbl)
        self.evt_drivers_lbl.setTextFormat(Qt.TextFormat.RichText)
        self.evt_drivers_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        dc_lay.addWidget(self.evt_drivers_hdr)
        dc_lay.addWidget(self.evt_drivers_lbl)

        dc_lay.addSpacing(2)
        self.evt_causes_hdr = QLabel()
        self.evt_causes_hdr.setObjectName("sectionTitle")
        self.evt_causes_lbl = QLabel()
        self._make_wrappable(self.evt_causes_lbl)
        self.evt_causes_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        dc_lay.addWidget(self.evt_causes_hdr)
        dc_lay.addWidget(self.evt_causes_lbl)

        dc_lay.addSpacing(2)
        self.evt_fixes_hdr = QLabel()
        self.evt_fixes_hdr.setObjectName("sectionTitle")
        self.evt_fixes_lbl = QLabel()
        self._make_wrappable(self.evt_fixes_lbl)
        self.evt_fixes_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        dc_lay.addWidget(self.evt_fixes_hdr)
        dc_lay.addWidget(self.evt_fixes_lbl)
        il.addWidget(diag_card)

        # 4. Local AI Deep Analysis Card
        ai_card = QFrame()
        ai_card.setObjectName("inspectorCard")
        ac_lay = QVBoxLayout(ai_card)
        ac_lay.setContentsMargins(16, 14, 16, 14)
        ac_lay.setSpacing(8)

        ai_hdr = QHBoxLayout()
        ai_hdr.setSpacing(7)
        self.evt_ai_icon = QLabel()
        self.evt_ai_icon.setFixedSize(16, 16)
        self.evt_ai_hdr = QLabel()
        self.evt_ai_hdr.setObjectName("sectionTitle")
        self._make_wrappable(self.evt_ai_hdr)
        ai_hdr.addWidget(self.evt_ai_icon)
        ai_hdr.addWidget(self.evt_ai_hdr, 1)
        ac_lay.addLayout(ai_hdr)

        ai_btn_row = QHBoxLayout()
        ai_btn_row.setSpacing(8)
        self.evt_ai_ask_btn = QPushButton()
        self.evt_ai_ask_btn.setProperty("variant", "primary")
        self.evt_ai_ask_btn.setIconSize(QSize(15, 15))
        self.evt_ai_ask_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.evt_ai_ask_btn.clicked.connect(self._ask_ai_for_event)
        self.evt_ai_cancel_btn = QPushButton()
        self.evt_ai_cancel_btn.setIconSize(QSize(14, 14))
        self.evt_ai_cancel_btn.setVisible(False)
        self.evt_ai_cancel_btn.clicked.connect(self._cancel_ai)
        self.evt_ai_copy_btn = QPushButton()
        self.evt_ai_copy_btn.setIconSize(QSize(14, 14))
        self.evt_ai_copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.evt_ai_copy_btn.clicked.connect(lambda: self._copy_text(self.evt_ai_out.toPlainText()))
        ai_btn_row.addWidget(self.evt_ai_ask_btn)
        ai_btn_row.addWidget(self.evt_ai_cancel_btn)
        ai_btn_row.addWidget(self.evt_ai_copy_btn)
        ai_btn_row.addStretch(1)
        ac_lay.addLayout(ai_btn_row)

        self.evt_ai_out = QTextEdit()
        self.evt_ai_out.setObjectName("aiOutput")
        self.evt_ai_out.setReadOnly(True)
        self.evt_ai_out.setMinimumHeight(104)
        self.evt_ai_out.setMaximumHeight(210)
        ac_lay.addWidget(self.evt_ai_out)
        il.addWidget(ai_card)

        # 5. Raw Event Details Card
        raw_card = QFrame()
        raw_card.setObjectName("inspectorCard")
        rc_lay = QVBoxLayout(raw_card)
        rc_lay.setContentsMargins(16, 14, 16, 14)
        rc_lay.setSpacing(8)

        raw_hdr = QHBoxLayout()
        raw_hdr.setSpacing(7)
        self.evt_raw_icon = QLabel()
        self.evt_raw_icon.setFixedSize(16, 16)
        self.evt_raw_hdr = QLabel()
        self.evt_raw_hdr.setObjectName("sectionTitle")
        self.evt_raw_lang_lbl = QLabel()
        self.evt_raw_lang_lbl.setObjectName("mutedLabel")
        self.evt_raw_lang_lbl.setStyleSheet("font-size: 11px;")
        self.evt_raw_lang_lbl.setVisible(False)
        self.evt_raw_orig_btn = QPushButton()
        self.evt_raw_orig_btn.setCheckable(True)
        self.evt_raw_orig_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.evt_raw_orig_btn.setVisible(False)
        self.evt_raw_orig_btn.toggled.connect(lambda _v: self._refresh_raw_event_display())
        self.evt_copy_anon_btn = QPushButton()
        self.evt_copy_anon_btn.setIconSize(QSize(14, 14))
        self.evt_copy_anon_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.evt_copy_anon_btn.clicked.connect(self._copy_event_anonymized)
        raw_hdr.addWidget(self.evt_raw_icon)
        raw_hdr.addWidget(self.evt_raw_hdr, 1)
        raw_hdr.addWidget(self.evt_raw_lang_lbl)
        raw_hdr.addWidget(self.evt_raw_orig_btn)
        raw_hdr.addWidget(self.evt_copy_anon_btn)
        rc_lay.addLayout(raw_hdr)

        self.evt_raw_edit = QTextEdit()
        self.evt_raw_edit.setReadOnly(True)
        self.evt_raw_edit.setMinimumHeight(104)
        self.evt_raw_edit.setMaximumHeight(195)
        rc_lay.addWidget(self.evt_raw_edit)
        il.addWidget(raw_card)

        il.addStretch(1)
        scroll.setWidget(insp_wrap)
        splitter.addWidget(scroll)
        splitter.setSizes([580, 520])
        lay.addWidget(splitter, 1)
        return page

    def _build_dumps_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        # Header Card
        hdr = QFrame()
        hdr.setObjectName("filterBar")
        hl = QHBoxLayout(hdr)
        hl.setContentsMargins(14, 10, 14, 10)
        hl.setSpacing(10)
        self.dumps_hdr_icon = QLabel()
        self.dumps_hdr_icon.setFixedSize(16, 16)
        self.dumps_hdr_lbl = QLabel()
        self.dumps_hdr_lbl.setObjectName("mutedLabel")
        self.photo_bsod_btn = QPushButton()
        self.photo_bsod_btn.setIconSize(QSize(15, 15))
        self.photo_bsod_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.photo_bsod_btn.clicked.connect(lambda: self._open_bsod_photo_dialog(None))
        self.inspect_dmp_btn = QPushButton()
        self.inspect_dmp_btn.setProperty("variant", "primary")
        self.inspect_dmp_btn.setIconSize(QSize(15, 15))
        self.inspect_dmp_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.inspect_dmp_btn.clicked.connect(self._open_manual_dump)
        hl.addWidget(self.dumps_hdr_icon)
        hl.addWidget(self.dumps_hdr_lbl, 1)
        hl.addWidget(self.photo_bsod_btn)
        hl.addWidget(self.inspect_dmp_btn)
        lay.addWidget(hdr)

        # BSOD Filter Bar
        dmp_bar = QFrame()
        dmp_bar.setObjectName("filterBar")
        dbl = QHBoxLayout(dmp_bar)
        dbl.setContentsMargins(14, 8, 14, 8)
        dbl.setSpacing(10)

        self.dmp_search_icon = QLabel()
        self.dmp_search_icon.setFixedSize(16, 16)
        dbl.addWidget(self.dmp_search_icon)

        self.dmp_search_edit = QLineEdit()
        self.dmp_search_edit.setClearButtonEnabled(True)
        self.dmp_search_edit.textChanged.connect(self._render_dumps_table)
        dbl.addWidget(self.dmp_search_edit, 1)

        self.dmp_date_filter = QComboBox()
        self.dmp_date_filter.setMinimumWidth(138)
        self.dmp_date_filter.currentIndexChanged.connect(self._on_dmp_date_filter_changed)
        dbl.addWidget(self.dmp_date_filter)

        self.dmp_date_from = QDateEdit()
        self.dmp_date_from.setCalendarPopup(True)
        self.dmp_date_from.setDisplayFormat("yyyy-MM-dd")
        self.dmp_date_from.setDate(QDate.currentDate().addDays(-30))
        self.dmp_date_from.setVisible(False)
        self.dmp_date_from.dateChanged.connect(self._render_dumps_table)
        dbl.addWidget(self.dmp_date_from)

        self.dmp_date_to = QDateEdit()
        self.dmp_date_to.setCalendarPopup(True)
        self.dmp_date_to.setDisplayFormat("yyyy-MM-dd")
        self.dmp_date_to.setDate(QDate.currentDate())
        self.dmp_date_to.setVisible(False)
        self.dmp_date_to.dateChanged.connect(self._render_dumps_table)
        dbl.addWidget(self.dmp_date_to)
        lay.addWidget(dmp_bar)

        # Access Denied Banner
        self.access_banner = QFrame()
        self.access_banner.setObjectName("accessBanner")
        ab = QHBoxLayout(self.access_banner)
        ab.setContentsMargins(14, 9, 12, 9)
        ab.setSpacing(10)
        self.access_icon_lbl = QLabel()
        self.access_icon_lbl.setFixedSize(18, 18)
        self.access_banner_lbl = QLabel()
        self.access_banner_lbl.setWordWrap(True)
        self.access_relaunch_btn = QPushButton()
        self.access_relaunch_btn.setProperty("variant", "primary")
        self.access_relaunch_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.access_relaunch_btn.clicked.connect(self._on_relaunch_admin)
        ab.addWidget(self.access_icon_lbl)
        ab.addWidget(self.access_banner_lbl, 1)
        ab.addWidget(self.access_relaunch_btn)
        self.access_banner.setVisible(False)
        lay.addWidget(self.access_banner)

        # Dumps Table + Inspector Splitter
        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.dumps_table = QTableWidget()
        self._configure_table(self.dumps_table, ["", "", "", "", ""], row_height=34)
        self.dumps_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.dumps_table.itemSelectionChanged.connect(self._on_dump_selected)
        splitter.addWidget(self.dumps_table)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        insp_wrap = QWidget()
        insp_wrap.setMinimumWidth(0)
        il = QVBoxLayout(insp_wrap)
        il.setContentsMargins(6, 2, 8, 14)
        il.setSpacing(10)

        # 1. Header & Summary Card
        hdr_card = QFrame()
        hdr_card.setObjectName("inspectorCard")
        hc_lay = QVBoxLayout(hdr_card)
        hc_lay.setContentsMargins(16, 14, 16, 14)
        hc_lay.setSpacing(8)

        dmp_pill_row = QHBoxLayout()
        dmp_pill_row.setSpacing(8)
        self.dmp_badge_lbl = QLabel()
        self.dmp_badge_lbl.setObjectName("badgePill")
        self.dmp_badge_lbl.setMinimumHeight(24)
        self.dmp_badge_lbl.setVisible(False)
        self.dmp_ext_badge_lbl = QLabel()
        self.dmp_ext_badge_lbl.setObjectName("badgePill")
        self.dmp_ext_badge_lbl.setMinimumHeight(24)
        self.dmp_ext_badge_lbl.setVisible(False)
        dmp_pill_row.addWidget(self.dmp_badge_lbl)
        dmp_pill_row.addWidget(self.dmp_ext_badge_lbl)
        dmp_pill_row.addStretch(1)
        hc_lay.addLayout(dmp_pill_row)

        self.dmp_title_lbl = QLabel()
        self._make_wrappable(self.dmp_title_lbl)
        self.dmp_title_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.dmp_title_lbl.setStyleSheet("font-size: 16px; font-weight: 700;")
        hc_lay.addWidget(self.dmp_title_lbl)

        self.dmp_summary_lbl = QLabel()
        self._make_wrappable(self.dmp_summary_lbl)
        self.dmp_summary_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        hc_lay.addWidget(self.dmp_summary_lbl)
        il.addWidget(hdr_card)

        # 2. Correlation Box
        self.dmp_corr_box = QFrame()
        self.dmp_corr_box.setObjectName("corrBox")
        dcb = QVBoxLayout(self.dmp_corr_box)
        dcb.setContentsMargins(14, 10, 14, 10)
        dcb.setSpacing(5)
        dc_hdr = QHBoxLayout()
        dc_hdr.setSpacing(7)
        self.dmp_corr_icon = QLabel()
        self.dmp_corr_icon.setFixedSize(16, 16)
        self.dmp_corr_title = QLabel()
        self.dmp_corr_title.setStyleSheet("font-weight: 700;")
        dc_hdr.addWidget(self.dmp_corr_icon)
        dc_hdr.addWidget(self.dmp_corr_title, 1)
        self.dmp_corr_body = QLabel()
        self._make_wrappable(self.dmp_corr_body)
        dcb.addLayout(dc_hdr)
        dcb.addWidget(self.dmp_corr_body)
        self.dmp_corr_box.setVisible(False)
        il.addWidget(self.dmp_corr_box)

        # 3. Metadata Table Card
        meta_card = QFrame()
        meta_card.setObjectName("inspectorCard")
        mc_lay = QVBoxLayout(meta_card)
        mc_lay.setContentsMargins(16, 14, 16, 14)
        mc_lay.setSpacing(8)
        self.dmp_meta_hdr = QLabel()
        self.dmp_meta_hdr.setObjectName("sectionTitle")
        self.dmp_meta_table = QTableWidget()
        self._configure_table(self.dmp_meta_table, ["Key", "Value"], row_height=28)
        self.dmp_meta_table.setWordWrap(False)
        self.dmp_meta_table.horizontalHeader().setVisible(False)
        self.dmp_meta_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.dmp_meta_table.setMinimumHeight(228)
        self.dmp_meta_table.setMaximumHeight(248)
        mc_lay.addWidget(self.dmp_meta_hdr)
        mc_lay.addWidget(self.dmp_meta_table)
        il.addWidget(meta_card)

        # 4. Fixes Card
        fixes_card = QFrame()
        fixes_card.setObjectName("inspectorCard")
        fc_lay = QVBoxLayout(fixes_card)
        fc_lay.setContentsMargins(16, 14, 16, 14)
        fc_lay.setSpacing(8)
        self.dmp_fixes_hdr = QLabel()
        self.dmp_fixes_hdr.setObjectName("sectionTitle")
        self.dmp_fixes_lbl = QLabel()
        self._make_wrappable(self.dmp_fixes_lbl)
        self.dmp_fixes_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        fc_lay.addWidget(self.dmp_fixes_hdr)
        fc_lay.addWidget(self.dmp_fixes_lbl)
        il.addWidget(fixes_card)

        # 5. Modules Card
        mod_card = QFrame()
        mod_card.setObjectName("inspectorCard")
        mod_lay = QVBoxLayout(mod_card)
        mod_lay.setContentsMargins(16, 14, 16, 14)
        mod_lay.setSpacing(8)
        self.dmp_mod_hdr = QLabel()
        self.dmp_mod_hdr.setObjectName("sectionTitle")
        self.dmp_mod_edit = QTextEdit()
        self.dmp_mod_edit.setReadOnly(True)
        self.dmp_mod_edit.setMinimumHeight(74)
        self.dmp_mod_edit.setMaximumHeight(118)
        mod_lay.addWidget(self.dmp_mod_hdr)
        mod_lay.addWidget(self.dmp_mod_edit)
        il.addWidget(mod_card)

        # 5b. Optional WinDbg Stack Analysis Card
        windbg_card = QFrame()
        windbg_card.setObjectName("inspectorCard")
        wd_lay = QVBoxLayout(windbg_card)
        wd_lay.setContentsMargins(16, 14, 16, 14)
        wd_lay.setSpacing(8)
        wd_hdr_row = QHBoxLayout()
        wd_hdr_row.setSpacing(8)
        self.dmp_windbg_hdr = QLabel()
        self.dmp_windbg_hdr.setObjectName("sectionTitle")
        self.dmp_windbg_install_btn = QPushButton()
        self.dmp_windbg_install_btn.setProperty("variant", "primary")
        self.dmp_windbg_install_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dmp_windbg_install_btn.clicked.connect(self._install_windbg)
        self.dmp_windbg_install_btn.setVisible(find_cdb_exe() is None)
        self.dmp_windbg_btn = QPushButton()
        self.dmp_windbg_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dmp_windbg_btn.clicked.connect(self._run_windbg_for_selected)
        wd_hdr_row.addWidget(self.dmp_windbg_hdr, 1)
        wd_hdr_row.addWidget(self.dmp_windbg_install_btn)
        wd_hdr_row.addWidget(self.dmp_windbg_btn)
        wd_lay.addLayout(wd_hdr_row)
        self.dmp_windbg_out = QTextEdit()
        self.dmp_windbg_out.setReadOnly(True)
        self.dmp_windbg_out.setMinimumHeight(68)
        self.dmp_windbg_out.setMaximumHeight(160)
        self.dmp_windbg_out.setFont(self._mono_font)
        wd_lay.addWidget(self.dmp_windbg_out)
        il.addWidget(windbg_card)

        # 6. Local AI Card
        ai_card = QFrame()
        ai_card.setObjectName("inspectorCard")
        dac_lay = QVBoxLayout(ai_card)
        dac_lay.setContentsMargins(16, 14, 16, 14)
        dac_lay.setSpacing(8)

        ai_hdr = QHBoxLayout()
        ai_hdr.setSpacing(7)
        self.dmp_ai_icon = QLabel()
        self.dmp_ai_icon.setFixedSize(16, 16)
        self.dmp_ai_hdr = QLabel()
        self.dmp_ai_hdr.setObjectName("sectionTitle")
        self._make_wrappable(self.dmp_ai_hdr)
        ai_hdr.addWidget(self.dmp_ai_icon)
        ai_hdr.addWidget(self.dmp_ai_hdr, 1)
        dac_lay.addLayout(ai_hdr)

        dmp_ai_btns = QHBoxLayout()
        dmp_ai_btns.setSpacing(8)
        self.dmp_ai_ask_btn = QPushButton()
        self.dmp_ai_ask_btn.setProperty("variant", "primary")
        self.dmp_ai_ask_btn.setIconSize(QSize(15, 15))
        self.dmp_ai_ask_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dmp_ai_ask_btn.clicked.connect(self._ask_ai_for_dump)
        self.dmp_ai_cancel_btn = QPushButton()
        self.dmp_ai_cancel_btn.setIconSize(QSize(14, 14))
        self.dmp_ai_cancel_btn.setVisible(False)
        self.dmp_ai_cancel_btn.clicked.connect(self._cancel_ai)
        self.dmp_ai_copy_btn = QPushButton()
        self.dmp_ai_copy_btn.setIconSize(QSize(14, 14))
        self.dmp_ai_copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dmp_ai_copy_btn.clicked.connect(lambda: self._copy_text(self.dmp_ai_out.toPlainText()))
        dmp_ai_btns.addWidget(self.dmp_ai_ask_btn)
        dmp_ai_btns.addWidget(self.dmp_ai_cancel_btn)
        dmp_ai_btns.addWidget(self.dmp_ai_copy_btn)
        dmp_ai_btns.addStretch(1)
        dac_lay.addLayout(dmp_ai_btns)

        self.dmp_ai_out = QTextEdit()
        self.dmp_ai_out.setObjectName("aiOutput")
        self.dmp_ai_out.setReadOnly(True)
        self.dmp_ai_out.setMinimumHeight(104)
        self.dmp_ai_out.setMaximumHeight(210)
        dac_lay.addWidget(self.dmp_ai_out)
        il.addWidget(ai_card)

        il.addStretch(1)
        scroll.setWidget(insp_wrap)
        splitter.addWidget(scroll)
        splitter.setStretchFactor(0, 6)
        splitter.setStretchFactor(1, 5)
        splitter.setSizes([660, 440])
        lay.addWidget(splitter, 1)
        return page

    # ------------------------------------------------------------------
    # View Switching
    # ------------------------------------------------------------------
    def switch_view(self, index: int) -> None:
        clamped = max(0, min(index, self.stack.count() - 1))
        if self.stack.currentIndex() != clamped:
            self.stack.setCurrentIndex(clamped)
        else:
            self._on_stack_changed(clamped)

    def _on_stack_changed(self, index: int) -> None:
        self._current_view = index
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
        self.nav_overview_btn.setText(ov_txt)
        if self._report is not None:
            evt_cnt = len(self._report.actionable_findings)
            dmp_cnt = len(self._report.dump_findings)
            upd_cnt = len(self._report.update_entries)
            self.nav_events_btn.setText(f"{ev_txt} ({evt_cnt})")
            self.nav_dumps_btn.setText(f"{dm_txt} ({dmp_cnt})")
            self.nav_updates_btn.setText(f"{up_txt} ({upd_cnt})" if upd_cnt else up_txt)
            self.nav_drivers_btn.setText(dr_txt)
        else:
            self.nav_events_btn.setText(ev_txt)
            self.nav_dumps_btn.setText(dm_txt)
            self.nav_updates_btn.setText(up_txt)
            self.nav_drivers_btn.setText(dr_txt)

    # ------------------------------------------------------------------
    # Theme, Icons & Live Localization
    # ------------------------------------------------------------------
    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        self._settings.setValue("ui/theme", self._theme)
        self.setStyleSheet(get_stylesheet(self._theme))
        self.chart.set_theme(get_palette(self._theme))
        self.updates_tab.apply_theme(self._theme)
        self.drivers_tab.apply_theme(self._theme)
        self._update_theme_button()
        self._refresh_badges()
        self._refresh_icons()
        if self._report is not None:
            self._render_report()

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

        # Sidebar Nav Icons
        nav_specs = ("overview", "events", "dumps", "update", "driver")
        for i, (btn, icon_name) in enumerate(zip(self._nav_buttons, nav_specs)):
            col = primary if i == self._current_view else muted
            btn.setIcon(make_icon(icon_name, col, 17))

        # Sidebar Tools Icons
        live_col = p["healthy"] if self.live_btn.isChecked() else muted
        demo_col = p["warning"] if self.demo_btn.isChecked() else muted
        ai_col = p["accent"] if self._ai_config.is_configured else muted
        self.live_btn.setIcon(make_icon("live", live_col, 16))
        self.demo_btn.setIcon(make_icon("demo", demo_col, 16))
        ai_col = p["accent"] if self._ai_config.is_configured else text
        self.ai_btn.setIcon(make_icon("cloud" if self._ai_config.is_cloud else "ai", ai_col, 16))

        # Sidebar Bottom Controls
        if self._theme == "dark":
            self.theme_btn.setIcon(make_icon("sun", p["warning"], 15))
        else:
            self.theme_btn.setIcon(make_icon("moon", primary, 15))
        self.lang_btn.setIcon(make_icon("globe", muted, 15))
        div_col = p.get("sidebar_border", p["border"])
        for div in self._sidebar_dividers:
            div.setStyleSheet(f"background-color: {div_col}; border: none;")

        # Top Bar Icons
        self.scan_btn.setIcon(make_icon("scan", "#ffffff", 16))
        self.export_btn.setIcon(make_icon("export", text, 16))

        # Banners
        self.uac_icon_lbl.setPixmap(make_pixmap("shield", p["banner_border"], 18))
        self.uac_dismiss_btn.setIcon(make_icon("x", p["banner_text"], 14))
        self.access_icon_lbl.setPixmap(make_pixmap("shield", p["danger_border"], 18))

        # Overview KPI Badges
        health_fg = p["healthy"]
        health_bg = p.get("healthy_soft", p["accent_soft"])
        if self._report is not None:
            if self._report.health_status == "attention":
                health_fg = p["warning"]
                health_bg = p.get("medium_soft", p["accent_soft"])
            elif self._report.health_status == "critical":
                health_fg = p["critical"]
                health_bg = p.get("critical_soft", p["accent_soft"])
        self._style_kpi_icon(self.kpi_health_icon, "heart", health_fg, health_bg)
        self._style_kpi_icon(self.kpi_crit_icon, "alert", p["critical"], p.get("critical_soft", p["accent_soft"]))
        self._style_kpi_icon(self.kpi_act_icon, "shield", p["high"], p.get("high_soft", p["accent_soft"]))
        self._style_kpi_icon(self.kpi_upd_icon, "link", p["accent"], p["accent_soft"])

        # Overview Section Headers
        self.top_issues_icon.setPixmap(make_pixmap("alert", p["high"], 16))
        self.recent_upd_icon.setPixmap(make_pixmap("link", p["accent"], 16))
        self.inc_section_icon.setPixmap(make_pixmap("cluster", primary, 16))
        self.sec_banner_icon.setPixmap(make_pixmap("shield", p["banner_border"], 18))
        self.sec_banner_dismiss_btn.setIcon(make_icon("x", p["banner_text"], 14))

        # Events & Dumps Tab Icons
        self.search_icon_lbl.setPixmap(make_pixmap("search", muted, 15))
        self.dmp_search_icon.setPixmap(make_pixmap("search", muted, 15))
        self.evt_corr_icon.setPixmap(make_pixmap("link", p["banner_border"], 16))
        self.evt_ai_icon.setPixmap(make_pixmap("cloud" if self._ai_config.is_cloud else "ai", primary, 16))
        self.evt_ai_ask_btn.setIcon(make_icon("ai", "#ffffff", 15))
        self.evt_ai_cancel_btn.setIcon(make_icon("x", text, 14))
        self.evt_ai_copy_btn.setIcon(make_icon("copy", text, 14))
        self.evt_raw_icon.setPixmap(make_pixmap("code", p["accent"], 16))
        self.evt_copy_anon_btn.setIcon(make_icon("copy", text, 14))

        # Dumps Tab Icons
        self.dumps_hdr_icon.setPixmap(make_pixmap("folder", p["accent"], 16))
        self.inspect_dmp_btn.setIcon(make_icon("folder", "#ffffff", 15))
        self.dmp_corr_icon.setPixmap(make_pixmap("link", p["banner_border"], 16))
        self.dmp_ai_icon.setPixmap(make_pixmap("cloud" if self._ai_config.is_cloud else "ai", primary, 16))
        self.dmp_ai_ask_btn.setIcon(make_icon("ai", "#ffffff", 15))
        self.dmp_ai_cancel_btn.setIcon(make_icon("x", text, 14))
        self.dmp_ai_copy_btn.setIcon(make_icon("copy", text, 14))
        self.photo_bsod_btn.setIcon(make_icon("camera", text, 15))

    def _style_kpi_icon(self, lbl: QLabel, icon_name: str, fg: str, bg: str) -> None:
        lbl.setPixmap(make_pixmap(icon_name, fg, 16))
        lbl.setStyleSheet(f"background-color: {bg}; border-radius: 8px;")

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
        self.export_btn.setText(tr.t("toolbar.export"))
        self.export_html_action.setText(tr.t("toolbar.export_html"))
        self.export_md_action.setText(tr.t("toolbar.export_md"))
        self.export_pdf_action.setText(tr.t("toolbar.export_pdf"))
        self.export_anon_action.setText(tr.t("toolbar.export_anonymize"))
        self.ai_btn.setText(tr.t("toolbar.ai_settings"))
        self.lang_btn.setText(tr.t("toolbar.lang_toggle"))
        for code, act in self.lang_actions.items():
            act.setChecked(code == tr.language)
        self._update_theme_button()

        self.uac_label.setText(tr.t("uac.banner_text"))
        self.uac_relaunch_btn.setText(tr.t("uac.relaunch"))
        self.uac_dismiss_btn.setToolTip(tr.t("uac.dismiss"))
        self.access_banner_lbl.setText(tr.t("dumps.access_denied"))
        self.access_relaunch_btn.setText(tr.t("uac.relaunch"))

        self.kpi_health_lbl.setText(tr.t("kpi.health_score"))
        self.kpi_crit_lbl.setText(tr.t("kpi.critical_bsod"))
        self.kpi_act_lbl.setText(tr.t("kpi.actionable"))
        self.kpi_upd_lbl.setText(tr.t("kpi.updates"))
        self.health_breakdown_lbl.setText(tr.t("health.breakdown_title"))
        for cat_key, (name_lbl, _score_lbl, _bar, _sub_lbl) in self._cat_widgets.items():
            name_lbl.setText(tr.t(f"health.cat_{cat_key}"))

        self.chart.set_labels(
            tr.t("chart.title"),
            tr.t("chart.critical"),
            tr.t("chart.error"),
            tr.t("chart.warning"),
            tr.t("chart.empty"),
        )

        self.top_issues_lbl.setText(tr.t("overview.top_issues"))
        self.recent_upd_lbl.setText(tr.t("overview.recent_updates"))
        self.view_all_upd_btn.setText(tr.t("upd.view_all"))
        self.inc_section_lbl.setText(tr.t("inc.section_title"))
        self.sec_banner_view_btn.setText(tr.t("upd.sec_banner_btn"))
        self.sec_banner_dismiss_btn.setToolTip(tr.t("uac.dismiss"))
        self.top_issues_table.setHorizontalHeaderLabels(
            [
                tr.t("col.severity"),
                tr.t("col.count"),
                tr.t("col.event_id"),
                tr.t("col.title"),
                tr.t("col.last_seen"),
            ]
        )
        self.updates_table.setHorizontalHeaderLabels(
            [tr.t("col.kb"), tr.t("col.description"), tr.t("col.installed_on")]
        )

        self.search_edit.setPlaceholderText(tr.t("filter.search_placeholder"))
        prev_sev = self.sev_filter.currentData()
        self.sev_filter.blockSignals(True)
        self.sev_filter.clear()
        self.sev_filter.addItem(tr.t("filter.all_severities"), "all")
        for s_key in ("critical", "high", "medium", "low"):
            self.sev_filter.addItem(tr.t(f"sev.{s_key}"), s_key)
        idx_s = self.sev_filter.findData(prev_sev)
        self.sev_filter.setCurrentIndex(max(0, idx_s))
        self.sev_filter.blockSignals(False)

        prev_log = self.log_filter.currentData()
        self.log_filter.blockSignals(True)
        self.log_filter.clear()
        self.log_filter.addItem(tr.t("filter.all_logs"), "all")
        self.log_filter.addItem("System", "System")
        self.log_filter.addItem("Application", "Application")
        idx_l = self.log_filter.findData(prev_log)
        self.log_filter.setCurrentIndex(max(0, idx_l))
        self.log_filter.blockSignals(False)

        prev_ed = self.evt_date_filter.currentData()
        self.evt_date_filter.blockSignals(True)
        self.evt_date_filter.clear()
        for dk, tkey in (
            ("all", "filter.date_all"),
            ("24h", "filter.date_24h"),
            ("7d", "filter.date_7d"),
            ("30d", "filter.date_30d"),
            ("custom", "filter.date_custom"),
        ):
            self.evt_date_filter.addItem(tr.t(tkey), dk)
        idx_ed = self.evt_date_filter.findData(prev_ed)
        self.evt_date_filter.setCurrentIndex(max(0, idx_ed))
        self.evt_date_filter.blockSignals(False)
        self.evt_date_from.setToolTip(tr.t("filter.date_from"))
        self.evt_date_to.setToolTip(tr.t("filter.date_to"))

        noise_cnt = self._report.noise_event_count if self._report else 0
        self.hide_noise_check.setText(tr.t("filter.hide_noise", count=noise_cnt))

        self.events_table.setHorizontalHeaderLabels(
            [
                tr.t("col.severity"),
                tr.t("col.count"),
                tr.t("col.event_id"),
                tr.t("col.provider"),
                tr.t("col.log"),
                tr.t("col.last_seen"),
            ]
        )

        self.evt_corr_title.setText(tr.t("inspector.correlation_title"))
        self.evt_drivers_hdr.setText(tr.t("inspector.drivers"))
        self.evt_causes_hdr.setText(tr.t("inspector.causes"))
        self.evt_fixes_hdr.setText(tr.t("inspector.fixes"))
        ai_sec_key = "ai.section_title_cloud" if self._ai_config.is_cloud else "ai.section_title"
        self.evt_ai_hdr.setText(tr.t(ai_sec_key))
        self.evt_ai_ask_btn.setText(tr.t("ai.ask_btn"))
        self.evt_ai_cancel_btn.setText(tr.t("ai.cancel_btn"))
        self.evt_ai_copy_btn.setText(tr.t("ai.copy_btn"))
        self.evt_ai_out.setPlaceholderText(tr.t("inspector.ai_placeholder"))
        self.evt_raw_hdr.setText(tr.t("inspector.raw"))
        self.evt_raw_orig_btn.setText(tr.t("inspector.raw_show_original"))
        self.evt_raw_lang_lbl.setText(tr.t("inspector.raw_auto_translated"))
        self.evt_raw_edit.setPlaceholderText(tr.t("inspector.raw_empty"))
        self.evt_copy_anon_btn.setText(tr.t("inspector.copy_anon"))

        self.dumps_hdr_lbl.setText(tr.t("dumps.header"))
        self.dmp_search_edit.setPlaceholderText(tr.t("filter.dumps_search_placeholder"))
        prev_dd = self.dmp_date_filter.currentData()
        self.dmp_date_filter.blockSignals(True)
        self.dmp_date_filter.clear()
        for dk, tkey in (
            ("all", "filter.date_all"),
            ("24h", "filter.date_24h"),
            ("7d", "filter.date_7d"),
            ("30d", "filter.date_30d"),
            ("90d", "filter.date_90d"),
            ("custom", "filter.date_custom"),
        ):
            self.dmp_date_filter.addItem(tr.t(tkey), dk)
        idx_dd = self.dmp_date_filter.findData(prev_dd)
        self.dmp_date_filter.setCurrentIndex(max(0, idx_dd))
        self.dmp_date_filter.blockSignals(False)
        self.dmp_date_from.setToolTip(tr.t("filter.date_from"))
        self.dmp_date_to.setToolTip(tr.t("filter.date_to"))
        self.photo_bsod_btn.setText(tr.t("dumps.photo_btn"))
        self.inspect_dmp_btn.setText(tr.t("dumps.inspect_btn"))
        self.dumps_table.setHorizontalHeaderLabels(
            [
                tr.t("col.file"),
                tr.t("col.date"),
                tr.t("col.bugcheck"),
                tr.t("col.driver"),
                tr.t("col.size"),
            ]
        )
        self.dmp_corr_title.setText(tr.t("inspector.correlation_title"))
        self.dmp_meta_hdr.setText(tr.t("inspector.metadata"))
        self.dmp_fixes_hdr.setText(tr.t("inspector.fixes"))
        self.dmp_mod_hdr.setText(tr.t("inspector.modules"))
        self.dmp_windbg_hdr.setText(tr.t("dumps.windbg_hdr"))
        self.dmp_windbg_install_btn.setText(tr.t("dumps.windbg_install_btn"))
        self.dmp_windbg_btn.setText(tr.t("dumps.windbg_btn"))
        self.dmp_windbg_out.setPlaceholderText(tr.t("dumps.windbg_placeholder"))
        self.dmp_ai_hdr.setText(tr.t(ai_sec_key))
        self.dmp_ai_ask_btn.setText(tr.t("ai.ask_btn"))
        self.dmp_ai_cancel_btn.setText(tr.t("ai.cancel_btn"))
        self.dmp_ai_copy_btn.setText(tr.t("ai.copy_btn"))
        self.dmp_ai_out.setPlaceholderText(tr.t("inspector.ai_placeholder"))

        self.updates_tab.retranslate_ui()
        self.drivers_tab.retranslate_ui()

        self._refresh_badges()
        self._refresh_icons()
        if self._report is not None:
            self._render_incidents(self._report.incidents)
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
            self.evt_title_lbl.setText(tr.t("inspector.select_event"))
            self.dmp_title_lbl.setText(tr.t("inspector.select_dump"))
            self.status_label.setText(tr.t("status.ready"))

    def _open_author_github(self) -> None:
        QDesktopServices.openUrl(QUrl(APP_AUTHOR_URL))

    def _refresh_badges(self) -> None:
        p = get_palette(self._theme)
        tr = self._tr

        # Health badge (soft pill with high contrast border)
        if self._report is None:
            self.health_badge.setText(tr.t("health.none"))
            fg = p["text_muted"]
            bg = p["card_alt"]
            bd = p["border"]
        else:
            status = self._report.health_status
            self.health_badge.setText(tr.t(f"health.{status}"))
            if status == "healthy":
                fg = p["healthy"]
                bg = p.get("healthy_soft", p["accent_soft"])
                bd = p["healthy"]
            elif status == "attention":
                fg = p["warning"]
                bg = p.get("medium_soft", p["accent_soft"])
                bd = p["warning"]
            else:
                fg = p["critical"]
                bg = p.get("critical_soft", p["accent_soft"])
                bd = p["critical"]
        self.health_badge.setStyleSheet(
            f"background-color: {bg}; color: {fg}; border: 1px solid {bd}; "
            f"border-radius: 11px; padding: 3px 10px; font-size: 11px; font-weight: 700;"
        )

        # AI badge (status bar + sidebar caption)
        if self._ai_config.is_configured:
            badge_key = "ai.badge_cloud" if self._ai_config.is_cloud else "ai.badge_active"
            self.ai_badge.setText(tr.t(badge_key, model=self._ai_config.model))
            badge_col = "#0284c7" if (self._ai_config.is_cloud and self._theme == "light") else ("#38bdf8" if self._ai_config.is_cloud else p["accent"])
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

        # Live badge
        self.live_badge.setText(tr.t("status.live_badge"))
        self.live_badge.setStyleSheet(
            f"background-color: {p.get('healthy_soft', p['healthy'])}; color: {p['healthy']}; "
            f"border: 1px solid {p['healthy']}; border-radius: 8px; padding: 2px 8px; font-size: 11px; font-weight: 700;"
        )

        # Demo badge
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
        else:
            self._refresh_badges()
            self.start_scan()

    def _load_demo_data(self) -> None:
        days = self._selected_days()
        events, hotfixes, dump_result = generate_demo_dataset(days=days)
        demo_updates = generate_demo_updates(days=days)
        demo_drivers = generate_demo_drivers()
        self._report = Analyzer().analyze(
            events=events,
            hotfixes=hotfixes,
            dump_result=dump_result,
            days=days,
            is_demo=True,
            update_entries=demo_updates,
            driver_scan=demo_drivers,
        )
        demo_pending = generate_demo_pending_updates()
        self.updates_tab.set_pending_results(demo_pending)
        self.drivers_tab.set_pending_driver_updates([u for u in demo_pending if u.category == "driver"])
        self._update_security_banner(demo_pending)
        self._refresh_badges()
        self._refresh_icons()
        self._render_report()
        self.status_label.setText(self._tr.t("status.demo_active"))

    def _dismiss_security_banner(self) -> None:
        self._pending_security_dismissed = True
        self.sec_banner.setVisible(False)

    def _update_security_banner(self, pending: list[PendingUpdate]) -> None:
        sec_list = [u for u in pending if u.category == "security"]
        if sec_list and not self._pending_security_dismissed:
            self.sec_banner_lbl.setText(self._tr.t("upd.sec_banner_text", count=len(sec_list)))
            self.sec_banner.setVisible(True)
        else:
            self.sec_banner.setVisible(False)

    def _on_check_pending_updates(self) -> None:
        if self._demo_mode:
            pending = generate_demo_pending_updates()
            self.updates_tab.set_pending_results(pending)
            self.drivers_tab.set_pending_driver_updates([u for u in pending if u.category == "driver"])
            self._update_security_banner(pending)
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
        self.updates_tab.set_pending_results(pending)
        self.drivers_tab.set_pending_driver_updates([u for u in pending if u.category == "driver"])
        self._update_security_banner(pending)

    def _on_pending_check_failed(self, error: str) -> None:
        self._pending_worker = None
        self.updates_tab.set_pending_results([], error=error)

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

        self._scan_worker = FullScanWorker(days=days, parent=self)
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

        # Persist current local dumps + current timestamp (cap list at 200)
        for df in report.dump_findings:
            if df.is_external:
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
            idx_all = self.dmp_date_filter.findData("all")
            if idx_all >= 0:
                self.dmp_date_filter.setCurrentIndex(idx_all)
            self.dmp_search_edit.clear()
            for r, df in enumerate(self._filtered_dumps):
                if df.finding_id == fresh[0].finding_id:
                    self.dumps_table.selectRow(r)
                    self._show_dump_detail(df)
                    break

    def _on_scan_failed(self, error: str) -> None:
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText(self._tr.t("toolbar.scan"))
        self.progress_bar.setVisible(False)
        self.status_label.setText(self._tr.t("status.scan_failed", error=error))

    def _on_toggle_live_watch(self, checked: bool) -> None:
        if checked:
            if self._demo_mode:
                self.demo_btn.setChecked(False)
            self._live_worker = LiveWatchWorker(interval_sec=5, parent=self)
            if self._report:
                self._live_worker.seed_seen(self._report.raw_events)
            self._live_worker.new_events.connect(self._on_live_events)
            self._live_worker.start()
            self.live_btn.setText(self._tr.t("toolbar.live_watch_on"))
            self.live_badge.setVisible(True)
            self.status_label.setText(self._tr.t("status.live_on"))
        else:
            self._stop_live_worker()
            self.live_btn.setText(self._tr.t("toolbar.live_watch"))
            self.live_badge.setVisible(False)
            self.status_label.setText(self._tr.t("status.live_off"))
        self._refresh_icons()

    def _stop_live_worker(self) -> None:
        if self._live_worker and self._live_worker.isRunning():
            self._live_worker.stop()
            self._live_worker.wait(2500)
        self._live_worker = None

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
        )
        self._refresh_badges()
        self._refresh_icons()
        self._render_report()
        self.status_label.setText(self._tr.t("status.live_new", count=len(incoming)))

    # ------------------------------------------------------------------
    # Rendering Views
    # ------------------------------------------------------------------
    def _sev_color(self, severity: str, is_noise: bool = False) -> QColor:
        p = get_palette(self._theme)
        if is_noise:
            return QColor(p["noise"])
        return QColor(p.get(severity, p["low"]))

    def _sev_tint(self, severity: str, is_noise: bool = False) -> QColor:
        c = self._sev_color(severity, is_noise)
        c.setAlpha(28 if self._theme == "dark" else 22)
        return c

    def _make_sev_item(self, label: str, severity: str, is_noise: bool = False) -> QTableWidgetItem:
        item = QTableWidgetItem(label)
        item.setForeground(self._sev_color(severity, is_noise))
        item.setBackground(self._sev_tint(severity, is_noise))
        item.setFont(self._bold_font)
        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        return item

    def _render_report(self) -> None:
        rep = self._report
        if rep is None:
            return
        tr = self._tr
        p = get_palette(self._theme)

        self._update_nav_labels()

        # KPI Cards
        hc = (
            p["healthy"]
            if rep.health_status == "healthy"
            else (p["warning"] if rep.health_status == "attention" else p["critical"])
        )
        self.kpi_health_val.setText(f"{rep.health_score}/100")
        self.kpi_health_val.setStyleSheet(f"color: {hc}; font-size: 26px; font-weight: 700;")
        self.kpi_health_sub.setText(tr.t(f"kpi.health_sub_{rep.health_status}"))

        self.kpi_crit_val.setText(f"{rep.critical_event_count} / {rep.bsod_dump_count}")
        if rep.app_dump_count > 0:
            self.kpi_crit_sub.setText(
                tr.t(
                    "kpi.critical_sub_with_app",
                    bsods=rep.bsod_dump_count,
                    app_dumps=rep.app_dump_count,
                    critical=rep.critical_event_count,
                )
            )
        else:
            self.kpi_crit_sub.setText(
                tr.t("kpi.critical_sub", bsods=rep.bsod_dump_count, critical=rep.critical_event_count)
            )

        self.kpi_act_val.setText(str(len(rep.actionable_findings)))
        self.kpi_act_sub.setText(tr.t("kpi.actionable_sub", noise=rep.noise_event_count))

        self.kpi_upd_val.setText(f"{len(rep.hotfixes)} ({rep.correlated_count})")
        self.kpi_upd_sub.setText(tr.t("kpi.updates_sub", correlated=rep.correlated_count))

        # Category Health Breakdown Bars
        cat_map = {c.key: c for c in rep.category_scores}
        status_color_map = {
            "healthy": p["healthy"],
            "attention": p["warning"],
            "critical": p["critical"],
        }
        for cat_key, (name_lbl, score_lbl, bar, sub_lbl) in self._cat_widgets.items():
            name_lbl.setText(tr.t(f"health.cat_{cat_key}"))
            ch = cat_map.get(cat_key)
            if ch is None:
                score_lbl.setText("—")
                bar.setValue(0)
                sub_lbl.setText("")
                continue
            ccol = status_color_map.get(ch.status, p["primary"])
            score_lbl.setText(f"{ch.score}/100")
            score_lbl.setStyleSheet(f"color: {ccol}; font-size: 12px; font-weight: 700;")
            bar.setValue(ch.score)
            bar.setStyleSheet(
                f"QProgressBar#healthMiniBar {{ background-color: {p['input_bg']}; border: none; border-radius: 3px; }}"
                f"QProgressBar#healthMiniBar::chunk {{ background-color: {ccol}; border-radius: 3px; }}"
            )
            if ch.issue_count > 0:
                sub_lbl.setText(tr.t("health.cat_issues", count=ch.issue_count))
            else:
                sub_lbl.setText(tr.t("health.cat_clean"))

        # Refresh KPI icon badge color for updated health state
        self._refresh_icons()

        # Noise checkbox count
        self.hide_noise_check.setText(tr.t("filter.hide_noise", count=rep.noise_event_count))

        # Chart
        trends = compute_daily_trends(
            rep.raw_events,
            days=rep.days,
            hide_noise=self.hide_noise_check.isChecked(),
            noise_keys=rep.noise_keys,
        )
        self.chart.set_data(trends)

        link_icon = make_icon("link", p["warning"], 15)

        # Top Actionable Issues Table
        top = rep.actionable_findings[:12]
        self.top_issues_table.setRowCount(len(top))
        for row, f in enumerate(top):
            sev_item = self._make_sev_item(tr.t(f"sev.{f.severity}").upper(), f.severity)
            cnt_item = QTableWidgetItem(str(f.group.count))
            cnt_item.setFont(self._mono_font)
            cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            id_item = QTableWidgetItem(str(f.group.event_id))
            id_item.setFont(self._mono_font)
            id_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            title = str(tr.pick(f.kb_entry["title"])) if f.kb_entry else f.group.provider
            title_item = QTableWidgetItem(title)
            title_item.setData(Qt.ItemDataRole.UserRole, f.finding_id)
            if f.correlations:
                title_item.setIcon(link_icon)
                title_item.setToolTip(tr.t("inspector.kb_tag"))
            ts_item = QTableWidgetItem(f.group.last_seen.strftime("%Y-%m-%d %H:%M"))
            ts_item.setForeground(QColor(p["text_muted"]))

            self.top_issues_table.setItem(row, 0, sev_item)
            self.top_issues_table.setItem(row, 1, cnt_item)
            self.top_issues_table.setItem(row, 2, id_item)
            self.top_issues_table.setItem(row, 3, title_item)
            self.top_issues_table.setItem(row, 4, ts_item)
        self.top_issues_table.resizeColumnsToContents()
        self.top_issues_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)

        # Recent Windows Updates Table
        self.updates_table.setRowCount(len(rep.hotfixes))
        for row, hf in enumerate(rep.hotfixes):
            kb_item = QTableWidgetItem(hf.hotfix_id)
            kb_item.setFont(self._mono_font)
            kb_item.setForeground(QColor(p["accent"]))
            desc_item = QTableWidgetItem(hf.description)
            dt_str = hf.installed_on.strftime("%Y-%m-%d") if hf.installed_on else "N/A"
            dt_item = QTableWidgetItem(dt_str)
            dt_item.setForeground(QColor(p["text_muted"]))
            self.updates_table.setItem(row, 0, kb_item)
            self.updates_table.setItem(row, 1, desc_item)
            self.updates_table.setItem(row, 2, dt_item)
        self.updates_table.resizeColumnsToContents()
        self.updates_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)

        # Events, Dumps, Updates & Drivers Views
        self._render_incidents(rep.incidents)
        self.updates_tab.set_entries(rep.update_entries)
        self.drivers_tab.set_scan_result(rep.driver_scan)
        self._apply_event_filters()
        self._render_dumps_table()

    def _render_incidents(self, incidents: list[CorrelatedIncident]) -> None:
        while self.inc_rows_container.count():
            item = self.inc_rows_container.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()
        if not incidents:
            self.inc_card.setVisible(False)
            return
        self.inc_card.setVisible(True)
        tr = self._tr
        p = get_palette(self._theme)
        self.inc_count_lbl.setText(f"({len(incidents)})")
        for inc in incidents[:3]:
            row_f = QFrame()
            row_f.setMinimumHeight(52)
            row_f.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
            row_f.setStyleSheet(
                f"background:{p['input_bg']}; border:1px solid {p['border']}; border-radius:8px;"
            )
            rl = QHBoxLayout(row_f)
            rl.setContentsMargins(10, 7, 10, 7)
            rl.setSpacing(10)

            sev_col = p.get(inc.severity, p["low"])
            sev_dot = QLabel("●")
            sev_dot.setStyleSheet(f"color:{sev_col}; font-size:12px; border:none;")
            rl.addWidget(sev_dot, 0, Qt.AlignmentFlag.AlignVCenter)

            info_col = QVBoxLayout()
            info_col.setSpacing(1)
            t_lbl = QLabel(str(tr.pick(inc.title)))
            t_lbl.setStyleSheet("font-size:12px; font-weight:700; border:none;")
            sub_lbl = QLabel(
                f"{inc.affected_hardware}  •  {tr.t('inc.related_events')}: {inc.related_event_count}  •  "
                f"{tr.t('inc.probable_cause')}: {tr.pick(inc.probable_cause)}"
            )
            sub_lbl.setStyleSheet(f"color:{p['text_muted']}; font-size:11px; border:none;")
            sub_lbl.setWordWrap(True)
            info_col.addWidget(t_lbl)
            info_col.addWidget(sub_lbl)
            rl.addLayout(info_col, 1)

            conf_col = p["healthy"] if inc.confidence == "high" else (p["warning"] if inc.confidence == "medium" else p["noise"])
            conf_pill = QLabel(tr.t("inc.conf_" + inc.confidence).upper())
            conf_pill.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            conf_pill.setStyleSheet(
                f"background:{p['card']}; color:{conf_col}; border:1px solid {conf_col}; "
                "border-radius:8px; padding:2px 7px; font-size:10px; font-weight:700;"
            )
            rl.addWidget(conf_pill, 0, Qt.AlignmentFlag.AlignVCenter)

            st_col = p["critical"] if inc.status == "critical" else (p["warning"] if inc.status == "investigate" else p["accent"])
            st_pill = QLabel(tr.t("inc.status_" + inc.status))
            st_pill.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            st_pill.setStyleSheet(
                f"background:{p['card']}; color:{st_col}; border:1px solid {st_col}; "
                "border-radius:8px; padding:2px 7px; font-size:10px; font-weight:700;"
            )
            rl.addWidget(st_pill, 0, Qt.AlignmentFlag.AlignVCenter)

            btn = QPushButton(tr.t("inc.view_details"))
            btn.setMinimumHeight(28)
            btn.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, target=inc: self._open_incident_dialog(target))
            rl.addWidget(btn, 0, Qt.AlignmentFlag.AlignVCenter)

            self.inc_rows_container.addWidget(row_f)

    def _open_incident_dialog(self, inc: CorrelatedIncident) -> None:
        dlg = IncidentDetailDialog(inc, self._tr, self._theme, self)
        dlg.navigate_to_finding.connect(self._navigate_from_incident)
        dlg.exec()

    def _navigate_from_incident(self, finding_id: str, is_dump: bool) -> None:
        if is_dump:
            self.switch_view(2)
            idx_all = self.dmp_date_filter.findData("all")
            if idx_all >= 0:
                self.dmp_date_filter.setCurrentIndex(idx_all)
            self.dmp_search_edit.clear()
            for r, df in enumerate(self._filtered_dumps):
                if df.finding_id == finding_id:
                    self.dumps_table.selectRow(r)
                    self._show_dump_detail(df)
                    return
        else:
            self.switch_view(1)
            idx_all = self.evt_date_filter.findData("all")
            if idx_all >= 0:
                self.evt_date_filter.setCurrentIndex(idx_all)
            self.search_edit.clear()
            for r, f in enumerate(self._filtered_findings):
                if f.finding_id == finding_id:
                    self.events_table.selectRow(r)
                    self._show_event_detail(f)
                    return

    def _on_top_issue_clicked(self, row: int, _col: int) -> None:
        item = self.top_issues_table.item(row, 3)
        if not item:
            return
        fid = item.data(Qt.ItemDataRole.UserRole)
        self.switch_view(1)
        for r, f in enumerate(self._filtered_findings):
            if f.finding_id == fid:
                self.events_table.selectRow(r)
                return

    def _on_evt_date_filter_changed(self) -> None:
        is_custom = self.evt_date_filter.currentData() == "custom"
        self.evt_date_from.setVisible(is_custom)
        self.evt_date_to.setVisible(is_custom)
        self._apply_event_filters()

    def _on_dmp_date_filter_changed(self) -> None:
        is_custom = self.dmp_date_filter.currentData() == "custom"
        self.dmp_date_from.setVisible(is_custom)
        self.dmp_date_to.setVisible(is_custom)
        self._render_dumps_table()

    @staticmethod
    def _matches_date_filter(ts: datetime, mode: str, d_from: QDate, d_to: QDate) -> bool:
        if mode == "all" or not mode:
            return True
        now = datetime.now()
        if mode == "24h":
            return ts >= now - timedelta(hours=24)
        if mode == "7d":
            return ts >= now - timedelta(days=7)
        if mode == "30d":
            return ts >= now - timedelta(days=30)
        if mode == "90d":
            return ts >= now - timedelta(days=90)
        if mode == "custom":
            start = datetime(d_from.year(), d_from.month(), d_from.day(), 0, 0, 0)
            end = datetime(d_to.year(), d_to.month(), d_to.day(), 23, 59, 59)
            return start <= ts <= end
        return True

    def _apply_event_filters(self) -> None:
        rep = self._report
        if rep is None:
            return
        p = get_palette(self._theme)
        tr = self._tr
        query = self.search_edit.text().strip().lower()
        sev = self.sev_filter.currentData() or "all"
        log_name = self.log_filter.currentData() or "all"
        date_mode = self.evt_date_filter.currentData() or "all"
        d_from = self.evt_date_from.date()
        d_to = self.evt_date_to.date()
        hide_noise = self.hide_noise_check.isChecked()

        # Keep trend chart synced with noise filter
        self.chart.set_data(
            compute_daily_trends(rep.raw_events, days=rep.days, hide_noise=hide_noise, noise_keys=rep.noise_keys)
        )

        filtered: list[DiagnosticFinding] = []
        for f in rep.findings:
            if hide_noise and f.is_noise:
                continue
            if sev != "all" and f.severity != sev:
                continue
            if log_name != "all" and f.group.log_name != log_name:
                continue
            if not self._matches_date_filter(f.group.last_seen, date_mode, d_from, d_to):
                continue
            if query:
                haystack = " ".join(
                    [
                        f.group.provider,
                        str(f.group.event_id),
                        f.group.sample_message,
                        " ".join(f.detected_drivers),
                        str(tr.pick(f.kb_entry["title"])) if f.kb_entry else "",
                    ]
                ).lower()
                if query not in haystack:
                    continue
            filtered.append(f)

        prev_id = self._selected_finding.finding_id if self._selected_finding else None
        self._filtered_findings = filtered
        link_icon = make_icon("link", p["warning"], 15)

        self.events_table.blockSignals(True)
        self.events_table.setRowCount(len(filtered))
        restore_row = -1
        for row, f in enumerate(filtered):
            label = tr.t("sev.noise" if f.is_noise else f"sev.{f.severity}").upper()
            sev_item = self._make_sev_item(label, f.severity, f.is_noise)
            cnt_item = QTableWidgetItem(str(f.group.count))
            cnt_item.setFont(self._mono_font)
            cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            id_item = QTableWidgetItem(str(f.group.event_id))
            id_item.setFont(self._mono_font)
            id_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            prov_item = QTableWidgetItem(f.group.provider)
            if f.correlations:
                prov_item.setIcon(link_icon)
                prov_item.setToolTip(tr.t("inspector.kb_tag"))
            log_item = QTableWidgetItem(f.group.log_name)
            log_item.setForeground(QColor(p["text_muted"]))
            ts_item = QTableWidgetItem(f.group.last_seen.strftime("%Y-%m-%d %H:%M"))
            ts_item.setForeground(QColor(p["text_muted"]))

            self.events_table.setItem(row, 0, sev_item)
            self.events_table.setItem(row, 1, cnt_item)
            self.events_table.setItem(row, 2, id_item)
            self.events_table.setItem(row, 3, prov_item)
            self.events_table.setItem(row, 4, log_item)
            self.events_table.setItem(row, 5, ts_item)
            if prev_id and f.finding_id == prev_id:
                restore_row = row
        self.events_table.resizeColumnsToContents()
        self.events_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.events_table.blockSignals(False)

        if restore_row >= 0:
            self.events_table.selectRow(restore_row)
            self._show_event_detail(filtered[restore_row])
        elif filtered:
            self.events_table.selectRow(0)
            self._show_event_detail(filtered[0])
        else:
            self._selected_finding = None
            self.evt_badge_lbl.setVisible(False)
            self.evt_match_lbl.setVisible(False)
            self.evt_title_lbl.setText(tr.t("overview.no_issues"))
            self.evt_summary_lbl.setText("")
            self.evt_meta_lbl.setText("")
            self.evt_corr_box.setVisible(False)
            self.evt_drivers_lbl.setText(f"<span style='color:{p['text_muted']};'>—</span>")
            self.evt_causes_lbl.setText("")
            self.evt_fixes_lbl.setText("")
            self.evt_raw_edit.setPlainText("")

    def _on_event_selected(self) -> None:
        rows = self.events_table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._filtered_findings):
            self._show_event_detail(self._filtered_findings[idx])

    def _format_meta_pills(self, items: list[tuple[str, str]]) -> str:
        p = get_palette(self._theme)
        chips: list[str] = []
        for k, v in items:
            chips.append(
                f"<span style='background:{p['input_bg']}; border:1px solid {p['border']}; "
                f"border-radius:5px; padding:1px 6px; color:{p['text_muted']}; font-size:11px;'>"
                f"{html.escape(k)}: <b style='color:{p['text']};'>{html.escape(v)}</b></span>"
            )
        return " ".join(chips)

    def _format_driver_chips(self, drivers: list[str]) -> str:
        p = get_palette(self._theme)
        if not drivers:
            return f"<span style='color:{p['text_muted']};'>{html.escape(self._tr.t('inspector.no_drivers'))}</span>"
        chips = [
            f"<span style='background:{p['input_bg']}; border:1px solid {p['border']}; "
            f"border-radius:6px; padding:1px 7px; font-family:Consolas, monospace; "
            f"font-size:12px; color:{p['accent']};'>{html.escape(d)}</span>"
            for d in drivers
        ]
        return " ".join(chips)

    def _show_event_detail(self, f: DiagnosticFinding) -> None:
        prev_id = self._selected_finding.finding_id if self._selected_finding else None
        self._selected_finding = f
        if prev_id != f.finding_id:
            self.evt_raw_orig_btn.blockSignals(True)
            self.evt_raw_orig_btn.setChecked(False)
            self.evt_raw_orig_btn.blockSignals(False)
        tr = self._tr
        p = get_palette(self._theme)
        col = self._sev_color(f.severity, f.is_noise).name()
        sev_txt = tr.t("sev.noise" if f.is_noise else f"sev.{f.severity}").upper()

        self.evt_badge_lbl.setVisible(True)
        self.evt_badge_lbl.setText(sev_txt)
        soft_map = {
            "critical": p.get("critical_soft", p["accent_soft"]),
            "high": p.get("high_soft", p["accent_soft"]),
            "medium": p.get("medium_soft", p["accent_soft"]),
            "low": p.get("low_soft", p["accent_soft"]),
        }
        soft_bg = p["card_alt"] if f.is_noise else soft_map.get(f.severity, p["accent_soft"])
        self.evt_badge_lbl.setStyleSheet(
            f"background-color: {soft_bg}; color: {col}; border: 1px solid {col}; "
            f"border-radius: 10px; padding: 3px 10px; font-size: 11px; font-weight: 700;"
        )

        self.evt_match_lbl.setVisible(True)
        if f.kb_entry:
            self.evt_match_lbl.setText(tr.t("inspector.kb_matched"))
            self.evt_match_lbl.setStyleSheet(
                f"background-color: {p.get('primary_soft', p['accent_soft'])}; "
                f"color: {p.get('primary', p['accent'])}; border-radius: 10px; "
                f"padding: 3px 10px; font-size: 11px; font-weight: 600;"
            )
            self.evt_title_lbl.setText(str(tr.pick(f.kb_entry.get("title", ""))))
            self.evt_summary_lbl.setText(str(tr.pick(f.kb_entry.get("summary", ""))))
            causes = tr.pick(f.kb_entry.get("causes", []))
            fixes = tr.pick(f.kb_entry.get("fixes", []))
            self.evt_causes_lbl.setText("\n".join(f"•  {c}" for c in causes) if causes else "—")
            self.evt_fixes_lbl.setText("\n".join(f"{i}.  {x}" for i, x in enumerate(fixes, 1)) if fixes else "—")
        else:
            self.evt_match_lbl.setText(tr.t("inspector.unmatched"))
            self.evt_match_lbl.setStyleSheet(
                f"background-color: {p['card_alt']}; color: {p['text_muted']}; "
                f"border-radius: 10px; padding: 3px 10px; font-size: 11px; font-weight: 600;"
            )
            self.evt_title_lbl.setText(f"{f.group.provider} (Event {f.group.event_id})")
            self.evt_summary_lbl.setText(tr.t("inspector.unmatched_summary"))
            self.evt_causes_lbl.setText(tr.t("inspector.unmatched_cause_fallback"))
            self.evt_fixes_lbl.setText(
                tr.t("inspector.event_fallback_fixes", provider=f.group.provider, event_id=f.group.event_id)
            )

        self.evt_meta_lbl.setText(
            self._format_meta_pills(
                [
                    (tr.t("col.provider"), f.group.provider),
                    (tr.t("col.event_id"), str(f.group.event_id)),
                    (tr.t("col.log"), f.group.log_name),
                    (tr.t("inspector.occurrences"), str(f.group.count)),
                    (tr.t("inspector.first_seen"), f.group.first_seen.strftime("%Y-%m-%d %H:%M")),
                    (tr.t("inspector.last_seen"), f.group.last_seen.strftime("%Y-%m-%d %H:%M")),
                ]
            )
        )

        if f.correlations:
            lines = [
                tr.t(
                    "inspector.correlation_body",
                    hours=c.hours_after,
                    kb=c.hotfix.hotfix_id,
                    desc=c.hotfix.description,
                )
                for c in f.correlations
            ]
            self.evt_corr_body.setText("\n".join(lines))
            self.evt_corr_box.setVisible(True)
        else:
            self.evt_corr_box.setVisible(False)

        self.evt_drivers_lbl.setText(self._format_driver_chips(f.detected_drivers))
        self._refresh_raw_event_display()

        if self._ai_target_id != f.finding_id or self._ai_target_lang != self._tr.language:
            self.evt_ai_out.setPlainText(self._ai_note_for(f.finding_id))

    def _refresh_raw_event_display(self) -> None:
        if self._selected_finding is None:
            return
        raw_msg = self._selected_finding.group.sample_message or ""
        translated, was_translated = translate_event_message(raw_msg, self._tr.language)
        self.evt_raw_orig_btn.setVisible(was_translated)
        self.evt_raw_lang_lbl.setVisible(was_translated and not self.evt_raw_orig_btn.isChecked())
        if was_translated and not self.evt_raw_orig_btn.isChecked():
            self.evt_raw_edit.setPlainText(translated)
        else:
            self.evt_raw_edit.setPlainText(raw_msg)

    def _render_dumps_table(self) -> None:
        rep = self._report
        if rep is None:
            return
        p = get_palette(self._theme)
        self.access_banner.setVisible(rep.dump_result.access_denied and not rep.is_demo)
        query = self.dmp_search_edit.text().strip().lower()
        date_mode = self.dmp_date_filter.currentData() or "all"
        d_from = self.dmp_date_from.date()
        d_to = self.dmp_date_to.date()

        dumps: list[DumpFinding] = []
        for df in rep.dump_findings:
            d = df.dump
            if not self._matches_date_filter(d.timestamp, date_mode, d_from, d_to):
                continue
            if query:
                hay = f"{d.filename} {d.bugcheck_code} {d.bugcheck_name} {d.suspected_driver}".lower()
                if query not in hay:
                    continue
            dumps.append(df)

        self._filtered_dumps = dumps
        prev_id = self._selected_dump.finding_id if self._selected_dump else None

        self.dumps_table.blockSignals(True)
        self.dumps_table.setRowCount(len(dumps))
        restore_row = -1
        for row, df in enumerate(dumps):
            d = df.dump
            display_name = f"{self._tr.t('dumps.external_tag')} {d.filename}" if df.is_external else d.filename
            file_item = QTableWidgetItem(display_name)
            file_item.setFont(self._mono_font)
            dt_item = QTableWidgetItem(d.timestamp.strftime("%Y-%m-%d %H:%M"))
            dt_item.setForeground(QColor(p["text_muted"]))
            code_txt = f"{d.bugcheck_code} {d.bugcheck_name}".strip()
            code_item = QTableWidgetItem(code_txt or "Unknown")
            code_item.setForeground(QColor(p["critical"]))
            code_item.setFont(self._bold_font)
            drv_item = QTableWidgetItem(d.suspected_driver or "—")
            drv_item.setFont(self._mono_font)
            drv_item.setForeground(QColor(p["accent"] if d.suspected_driver else p["text_muted"]))
            sz_item = QTableWidgetItem(format_bytes(d.size_bytes))
            sz_item.setForeground(QColor(p["text_muted"]))
            sz_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            self.dumps_table.setItem(row, 0, file_item)
            self.dumps_table.setItem(row, 1, dt_item)
            self.dumps_table.setItem(row, 2, code_item)
            self.dumps_table.setItem(row, 3, drv_item)
            self.dumps_table.setItem(row, 4, sz_item)
            if prev_id and df.finding_id == prev_id:
                restore_row = row
        self.dumps_table.resizeColumnsToContents()
        self.dumps_table.setColumnWidth(0, min(max(self.dumps_table.columnWidth(0), 148), 166))
        self.dumps_table.setColumnWidth(1, min(max(self.dumps_table.columnWidth(1), 118), 128))
        self.dumps_table.setColumnWidth(3, max(self.dumps_table.columnWidth(3), 112))
        self.dumps_table.setColumnWidth(4, min(max(self.dumps_table.columnWidth(4), 60), 72))
        self.dumps_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.dumps_table.blockSignals(False)

        if restore_row >= 0:
            self.dumps_table.selectRow(restore_row)
            self._show_dump_detail(dumps[restore_row])
        elif dumps:
            self.dumps_table.selectRow(0)
            self._show_dump_detail(dumps[0])
        else:
            self._selected_dump = None
            self.dmp_badge_lbl.setVisible(False)
            self.dmp_ext_badge_lbl.setVisible(False)
            self.dmp_title_lbl.setText(self._tr.t("dumps.empty"))
            self.dmp_summary_lbl.setText("")
            self.dmp_corr_box.setVisible(False)
            self.dmp_meta_table.setRowCount(0)
            self.dmp_fixes_lbl.setText("—")
            self.dmp_mod_edit.setPlainText("")
            self.dmp_windbg_out.setPlainText("")

    def _on_dump_selected(self) -> None:
        if self._report is None:
            return
        rows = self.dumps_table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._filtered_dumps):
            self._show_dump_detail(self._filtered_dumps[idx])

    def _show_dump_detail(self, df: DumpFinding) -> None:
        self._selected_dump = df
        tr = self._tr
        p = get_palette(self._theme)
        d = df.dump

        self.dmp_badge_lbl.setVisible(True)
        self.dmp_badge_lbl.setText(f"{d.bugcheck_code or 'DUMP'} • {d.dump_format}")
        self.dmp_badge_lbl.setStyleSheet(
            f"background-color: {p.get('critical_soft', p['accent_soft'])}; color: {p['critical']}; "
            f"border: 1px solid {p['critical']}; border-radius: 10px; padding: 3px 10px; "
            f"font-size: 11px; font-weight: 700;"
        )
        if df.is_external:
            self.dmp_ext_badge_lbl.setText(tr.t("dumps.external_badge"))
            self.dmp_ext_badge_lbl.setStyleSheet(
                "background-color: rgba(139, 92, 246, 0.16); color: #8b5cf6; "
                "border: 1px solid #8b5cf6; border-radius: 10px; padding: 3px 10px; "
                "font-size: 11px; font-weight: 700;"
            )
            self.dmp_ext_badge_lbl.setVisible(True)
        else:
            self.dmp_ext_badge_lbl.setVisible(False)

        if df.kb_entry:
            self.dmp_title_lbl.setText(str(tr.pick(df.kb_entry.get("title", ""))))
            self.dmp_summary_lbl.setText(str(tr.pick(df.kb_entry.get("summary", ""))))
            fixes = tr.pick(df.kb_entry.get("fixes", []))
            self.dmp_fixes_lbl.setText("\n".join(f"{i}.  {x}" for i, x in enumerate(fixes, 1)) if fixes else "—")
        else:
            self.dmp_title_lbl.setText(f"{d.bugcheck_code or 'DUMP'} — {d.bugcheck_name or d.filename}")
            self.dmp_summary_lbl.setText(d.parse_error or tr.t("inspector.unmatched_summary"))
            driver_hint = d.suspected_driver or "—"
            fallback_key = (
                "inspector.dump_fallback_fixes_mdmp"
                if "MDMP" in (d.dump_format or "").upper()
                else "inspector.dump_fallback_fixes_kernel"
            )
            self.dmp_fixes_lbl.setText(tr.t(fallback_key, driver=driver_hint))

        if df.correlations:
            lines = [
                tr.t(
                    "inspector.correlation_body",
                    hours=c.hours_after,
                    kb=c.hotfix.hotfix_id,
                    desc=c.hotfix.description,
                )
                for c in df.correlations
            ]
            self.dmp_corr_body.setText("\n".join(lines))
            self.dmp_corr_box.setVisible(True)
        else:
            self.dmp_corr_box.setVisible(False)

        meta_rows = [
            (tr.t("dumps.meta_type"), d.dump_format),
            (tr.t("dumps.meta_arch"), d.architecture),
            (tr.t("dumps.meta_os"), d.os_version),
            (tr.t("dumps.meta_code"), f"{d.bugcheck_code} ({d.bugcheck_name})"),
            (tr.t("dumps.meta_params"), ", ".join(d.parameters) or d.exception_address or "—"),
            (tr.t("col.driver"), d.suspected_driver or "—"),
            (tr.t("dumps.meta_size"), format_bytes(d.size_bytes)),
            (tr.t("dumps.meta_path"), d.path),
        ]
        self.dmp_meta_table.setRowCount(len(meta_rows))
        for r, (k, v) in enumerate(meta_rows):
            key_item = QTableWidgetItem(k)
            key_item.setForeground(QColor(p["text_muted"]))
            val_item = QTableWidgetItem(v)
            if r in (3, 4, 5, 7):
                val_item.setFont(self._mono_font)
            self.dmp_meta_table.setItem(r, 0, key_item)
            self.dmp_meta_table.setItem(r, 1, val_item)
        self.dmp_meta_table.resizeColumnsToContents()
        self.dmp_meta_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)

        self.dmp_mod_edit.setPlainText(", ".join(d.modules) if d.modules else tr.t("dumps.no_drivers"))
        self.dmp_windbg_out.setPlainText(d.windbg_output or "")
        if self._ai_target_id != df.finding_id or self._ai_target_lang != tr.language:
            self.dmp_ai_out.setPlainText(self._ai_note_for(df.finding_id))

    def _open_manual_dump(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(
            self,
            self._tr.t("dumps.dialog_title"),
            "",
            self._tr.t("dumps.dialog_filter"),
        )
        if not paths:
            return
        self._load_external_dumps([Path(p) for p in paths])

    def _load_external_dumps(self, paths: list[Path]) -> None:
        loaded: list = []
        for path in paths:
            try:
                info = parse_minidump(path)
                info.is_external = True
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
        self.dumps_table.selectRow(0)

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
        if self._windbg_install_worker and self._windbg_install_worker.isRunning():
            return
        self.dmp_windbg_install_btn.setEnabled(False)
        self.dmp_windbg_btn.setEnabled(False)
        self.dmp_windbg_out.setPlainText(self._tr.t("dumps.windbg_installing"))
        self._windbg_install_worker = WinDbgInstallWorker(parent=self)
        self._windbg_install_worker.progress_line.connect(self._on_windbg_install_progress)
        self._windbg_install_worker.finished_install.connect(self._on_windbg_install_finished)
        self._windbg_install_worker.start()

    def _on_windbg_install_progress(self, line: str) -> None:
        cur = self.dmp_windbg_out.toPlainText()
        lines = cur.splitlines() if cur else []
        lines.append(line)
        self.dmp_windbg_out.setPlainText("\n".join(lines[-14:]))
        sb = self.dmp_windbg_out.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _on_windbg_install_finished(self, ok: bool, msg: str) -> None:
        self._windbg_install_worker = None
        self.dmp_windbg_install_btn.setEnabled(True)
        self.dmp_windbg_btn.setEnabled(True)
        if ok:
            self.dmp_windbg_install_btn.setVisible(False)
            self.dmp_windbg_out.setPlainText(self._tr.t("dumps.windbg_installed_ok"))
            if self._selected_dump is not None and find_cdb_exe() is not None:
                self._run_windbg_for_selected()
            return
        if msg == "winget_missing":
            self.dmp_windbg_out.setPlainText(self._tr.t("dumps.windbg_no_winget"))
            ans = QMessageBox.question(
                self,
                APP_NAME,
                self._tr.t("dumps.windbg_no_winget_prompt"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans == QMessageBox.StandardButton.Yes:
                QDesktopServices.openUrl(QUrl(WINDBG_DOWNLOAD_URL))
            return
        self.dmp_windbg_out.setPlainText(self._tr.t("dumps.windbg_install_failed", error=msg))

    def _run_windbg_for_selected(self) -> None:
        if self._selected_dump is None:
            return
        if find_cdb_exe() is None:
            self.dmp_windbg_install_btn.setVisible(True)
            ans = QMessageBox.question(
                self,
                APP_NAME,
                self._tr.t("dumps.windbg_auto_install_prompt"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans == QMessageBox.StandardButton.Yes:
                self._install_windbg()
            else:
                self.dmp_windbg_out.setPlainText(self._tr.t("dumps.windbg_missing"))
            return
        self.dmp_windbg_install_btn.setVisible(False)
        if self._windbg_worker and self._windbg_worker.isRunning():
            return
        dump_path = Path(self._selected_dump.dump.path)
        self.dmp_windbg_btn.setEnabled(False)
        self.dmp_windbg_out.setPlainText(self._tr.t("dumps.windbg_running"))
        self._windbg_worker = WinDbgWorker(dump_path, parent=self)
        self._windbg_worker.finished_analysis.connect(self._on_windbg_finished)
        self._windbg_worker.start()

    def _on_windbg_finished(self, dump_path: str, ok: bool, output: str) -> None:
        self.dmp_windbg_btn.setEnabled(True)
        self._windbg_worker = None
        if self._report is not None:
            for df in self._report.dump_findings:
                if df.dump.path == dump_path and ok:
                    df.dump.windbg_output = output
        if self._selected_dump and self._selected_dump.dump.path == dump_path:
            self.dmp_windbg_out.setPlainText(output)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        if event.mimeData().hasUrls():
            for url in event.mimeData().urls():
                if url.isLocalFile():
                    suf = Path(url.toLocalFile()).suffix.lower()
                    if suf == ".dmp" or suf in SUPPORTED_IMAGE_SUFFIXES:
                        event.acceptProposedAction()
                        return
        event.ignore()

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        dmp_paths: list[Path] = []
        img_paths: list[Path] = []
        for url in event.mimeData().urls():
            if not url.isLocalFile():
                continue
            p = Path(url.toLocalFile())
            suf = p.suffix.lower()
            if suf == ".dmp":
                dmp_paths.append(p)
            elif suf in SUPPORTED_IMAGE_SUFFIXES:
                img_paths.append(p)

        if dmp_paths:
            self._load_external_dumps(dmp_paths)
            event.acceptProposedAction()
            return
        if img_paths:
            self.switch_view(2)
            self._open_bsod_photo_dialog(img_paths[0])
            event.acceptProposedAction()
            return
        event.ignore()

    # ------------------------------------------------------------------
    # Local AI Integration
    # ------------------------------------------------------------------
    def _ai_note_for(self, finding_id: str, lang: str | None = None) -> str:
        target_lang = lang or self._tr.language
        return self._ai_notes.get((finding_id, target_lang), "")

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
            self.evt_ai_hdr.setText(self._tr.t(sec_key))
            self.dmp_ai_hdr.setText(self._tr.t(sec_key))

    def _start_ai_request(
        self,
        finding_id: str,
        sys_prompt: str,
        user_prompt: str,
        output_widget: QTextEdit,
        ask_btn: QPushButton,
        cancel_btn: QPushButton,
    ) -> None:
        if not self._ai_config.is_configured:
            output_widget.setPlainText(self._tr.t("ai.not_configured"))
            self._open_ai_settings()
            return
        self._cancel_ai()

        self._ai_target_id = finding_id
        self._ai_target_lang = self._tr.language
        self._ai_target_widget = output_widget
        self._ai_stream_buf = []
        output_widget.setPlainText(
            self._tr.t("ai.thinking_cloud" if self._ai_config.is_cloud else "ai.thinking")
        )
        ask_btn.setEnabled(False)
        cancel_btn.setVisible(True)

        self._ai_worker = LocalAIWorker(self._ai_config, sys_prompt, user_prompt, parent=self)
        self._ai_worker.chunk_received.connect(self._on_ai_chunk)
        self._ai_worker.finished_text.connect(lambda full: self._on_ai_finished(full, ask_btn, cancel_btn))
        self._ai_worker.failed.connect(lambda err: self._on_ai_failed(err, ask_btn, cancel_btn))
        self._ai_worker.start()

    def _ask_ai_for_event(self) -> None:
        if not self._selected_finding:
            return
        sys_info = get_system_info(anonymize=self._ai_config.anonymize)
        sp, up = build_event_prompt(
            self._selected_finding,
            sys_info,
            self._tr.language,
            anonymize=self._ai_config.anonymize,
        )
        self._start_ai_request(
            self._selected_finding.finding_id,
            sp,
            up,
            self.evt_ai_out,
            self.evt_ai_ask_btn,
            self.evt_ai_cancel_btn,
        )

    def _ask_ai_for_dump(self) -> None:
        if not self._selected_dump:
            return
        sys_info = get_system_info(anonymize=self._ai_config.anonymize)
        sp, up = build_dump_prompt(
            self._selected_dump,
            sys_info,
            self._tr.language,
            anonymize=self._ai_config.anonymize,
        )
        self._start_ai_request(
            self._selected_dump.finding_id,
            sp,
            up,
            self.dmp_ai_out,
            self.dmp_ai_ask_btn,
            self.dmp_ai_cancel_btn,
        )

    def _on_ai_chunk(self, chunk: str) -> None:
        if self._ai_target_widget is None:
            return
        if not self._ai_stream_buf:
            self._ai_target_widget.clear()
        self._ai_stream_buf.append(chunk)
        self._ai_target_widget.setPlainText("".join(self._ai_stream_buf))
        sb = self._ai_target_widget.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _on_ai_finished(self, full_text: str, ask_btn: QPushButton, cancel_btn: QPushButton) -> None:
        ask_btn.setEnabled(True)
        cancel_btn.setVisible(False)
        if self._ai_target_id and self._ai_target_lang and full_text.strip():
            self._ai_notes[(self._ai_target_id, self._ai_target_lang)] = full_text.strip()
        self._ai_worker = None

    def _on_ai_failed(self, error: str, ask_btn: QPushButton, cancel_btn: QPushButton) -> None:
        ask_btn.setEnabled(True)
        cancel_btn.setVisible(False)
        if self._ai_target_widget is not None:
            prefix = self._tr.t("ai.error_prefix_cloud" if self._ai_config.is_cloud else "ai.error_prefix")
            self._ai_target_widget.setPlainText(f"{prefix} {error}")
        self._ai_worker = None

    def _cancel_ai(self) -> None:
        if self._ai_worker and self._ai_worker.isRunning():
            self._ai_worker.cancel()
            self._ai_worker.wait(2000)
            if self._ai_target_widget is not None and not self._ai_stream_buf:
                self._ai_target_widget.setPlainText(self._tr.t("ai.cancelled"))
        self.evt_ai_ask_btn.setEnabled(True)
        self.evt_ai_cancel_btn.setVisible(False)
        self.dmp_ai_ask_btn.setEnabled(True)
        self.dmp_ai_cancel_btn.setVisible(False)
        self._ai_worker = None

    # ------------------------------------------------------------------
    # Clipboard & Report Export
    # ------------------------------------------------------------------
    def _copy_text(self, text: str) -> None:
        if text:
            QGuiApplication.clipboard().setText(text)
            self.status_label.setText(self._tr.t("inspector.copied"))

    def _copy_event_anonymized(self) -> None:
        if not self._selected_finding:
            return
        f = self._selected_finding
        displayed_msg = self.evt_raw_edit.toPlainText().strip() or f.group.sample_message
        payload = (
            f"Provider: {f.group.provider}\n"
            f"Event ID: {f.group.event_id}\n"
            f"Log: {f.group.log_name}\n"
            f"Count: {f.group.count}\n"
            f"Message:\n{anonymize_text(displayed_msg)}"
        )
        self._copy_text(payload)

    def _export_report(self, fmt: str) -> None:
        if self._report is None:
            QMessageBox.information(self, APP_NAME, self._tr.t("export.no_data"))
            return
        ext_map = {"html": "html", "md": "md", "pdf": "pdf"}
        title_map = {
            "html": "export.save_html_title",
            "md": "export.save_md_title",
            "pdf": "export.save_pdf_title",
        }
        filter_map = {
            "html": "HTML (*.html)",
            "md": "Markdown (*.md)",
            "pdf": "PDF (*.pdf)",
        }
        ext = ext_map.get(fmt, "html")
        default_name = f"WhyCrash_Report_{self._report.generated_at.strftime('%Y%m%d_%H%M')}.{ext}"
        out_path, _ = QFileDialog.getSaveFileName(
            self,
            self._tr.t(title_map.get(fmt, "export.save_html_title")),
            default_name,
            filter_map.get(fmt, "HTML (*.html)"),
        )
        if not out_path:
            return
        try:
            hide_noise = self.hide_noise_check.isChecked()
            lang_notes = self._current_lang_ai_notes()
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
        self._settings.setValue("startup/last_open_ts", datetime.now().isoformat())
        self._stop_live_worker()
        self._cancel_ai()
        if self._windbg_install_worker and self._windbg_install_worker.isRunning():
            self._windbg_install_worker.wait(1500)
        if self._windbg_worker and self._windbg_worker.isRunning():
            self._windbg_worker.wait(1500)
        if self._pending_worker and self._pending_worker.isRunning():
            self._pending_worker.wait(1500)
        if self._scan_worker and self._scan_worker.isRunning():
            self._scan_worker.wait(2500)
        super().closeEvent(event)
