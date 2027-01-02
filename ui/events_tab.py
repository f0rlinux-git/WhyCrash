"""Windows Event Logs & Diagnostic Inspector tab."""

from __future__ import annotations

import html
from datetime import datetime, timedelta
from typing import Callable

from PyQt6.QtCore import QDate, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDateEdit,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.analyzer import AnalysisReport, DiagnosticFinding
from core.event_translator import translate_event_message
from core.i18n import Translator
from core.precision_diagnostics import analyze_finding_precision
from core.repair_runner import get_repair_action, recommend_actions_for_finding
from ui.icons import make_icon, make_pixmap
from ui.styles import FlowLayout, get_palette


class EventsTabWidget(QWidget):
    """Filterable Windows Event Log table with KB diagnostic inspector, AI card, and raw/translated view."""

    ask_ai_requested = pyqtSignal(object)
    cancel_ai_requested = pyqtSignal()
    copy_text_requested = pyqtSignal(str)
    copy_anonymized_requested = pyqtSignal(object)
    noise_filter_changed = pyqtSignal(bool)
    import_evtx_requested = pyqtSignal()
    manage_ignores_requested = pyqtSignal()
    toggle_mute_requested = pyqtSignal(str, int)
    open_repair_tool_requested = pyqtSignal(str)
    clear_logs_requested = pyqtSignal()

    def __init__(self, translator: Translator, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = theme
        self._report: AnalysisReport | None = None
        self._filtered_findings: list[DiagnosticFinding] = []
        self._selected_finding: DiagnosticFinding | None = None
        self._ai_notes_lookup: Callable[[str], str] = lambda _fid: ""
        self._mono_font = QFont("Consolas", 10)
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)
        self._build_ui()

    def _make_wrappable(self, lbl: QLabel) -> None:
        lbl.setWordWrap(True)
        lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

    def _configure_table(self, table: QTableWidget, headers: list[str], row_height: int = 34) -> None:
        table.setColumnCount(len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setAlternatingRowColors(True)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(row_height)
        table.horizontalHeader().setStretchLastSection(False)
        table.horizontalHeader().setHighlightSections(False)
        table.setShowGrid(False)
        table.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

    def _build_ui(self) -> None:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        bar = QFrame()
        bar.setObjectName("filterBar")
        bl = FlowLayout(bar, margin=10, h_spacing=8, v_spacing=6)

        self.search_icon_lbl = QLabel()
        self.search_icon_lbl.setFixedSize(16, 16)
        bl.addWidget(self.search_icon_lbl)

        self.search_edit = QLineEdit()
        self.search_edit.setMinimumWidth(140)
        self.search_edit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self.apply_filters)
        bl.addWidget(self.search_edit)

        self.sev_filter = QComboBox()
        self.sev_filter.setMinimumWidth(115)
        self.sev_filter.currentIndexChanged.connect(self.apply_filters)
        bl.addWidget(self.sev_filter)

        self.log_filter = QComboBox()
        self.log_filter.setMinimumWidth(100)
        self.log_filter.currentIndexChanged.connect(self.apply_filters)
        bl.addWidget(self.log_filter)

        self.evt_date_filter = QComboBox()
        self.evt_date_filter.setMinimumWidth(110)
        self.evt_date_filter.currentIndexChanged.connect(self._on_date_filter_changed)
        bl.addWidget(self.evt_date_filter)

        self.evt_date_from = QDateEdit()
        self.evt_date_from.setCalendarPopup(True)
        self.evt_date_from.setDisplayFormat("yyyy-MM-dd")
        self.evt_date_from.setDate(QDate.currentDate().addDays(-7))
        self.evt_date_from.setVisible(False)
        self.evt_date_from.dateChanged.connect(self.apply_filters)
        bl.addWidget(self.evt_date_from)

        self.evt_date_to = QDateEdit()
        self.evt_date_to.setCalendarPopup(True)
        self.evt_date_to.setDisplayFormat("yyyy-MM-dd")
        self.evt_date_to.setDate(QDate.currentDate())
        self.evt_date_to.setVisible(False)
        self.evt_date_to.dateChanged.connect(self.apply_filters)
        bl.addWidget(self.evt_date_to)

        self.hide_noise_check = QCheckBox()
        self.hide_noise_check.setChecked(True)
        self.hide_noise_check.toggled.connect(self._on_noise_toggled)
        bl.addWidget(self.hide_noise_check)

        self.muted_manage_btn = QPushButton()
        self.muted_manage_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.muted_manage_btn.clicked.connect(self.manage_ignores_requested.emit)
        bl.addWidget(self.muted_manage_btn)

        self.import_evtx_btn = QPushButton()
        self.import_evtx_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.import_evtx_btn.clicked.connect(self.import_evtx_requested.emit)
        bl.addWidget(self.import_evtx_btn)

        self.clear_logs_btn = QPushButton()
        self.clear_logs_btn.setProperty("variant", "danger")
        self.clear_logs_btn.setIconSize(QSize(14, 14))
        self.clear_logs_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_logs_btn.clicked.connect(self.clear_logs_requested.emit)
        bl.addWidget(self.clear_logs_btn)
        lay.addWidget(bar)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.events_table = QTableWidget()
        self.events_table.setMinimumWidth(0)
        self._configure_table(self.events_table, ["", "", "", "", "", ""], row_height=34)
        self.events_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.events_table.itemSelectionChanged.connect(self._on_event_selected)
        splitter.addWidget(self.events_table)

        scroll = QScrollArea()
        scroll.setMinimumWidth(0)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        insp_wrap = QWidget()
        insp_wrap.setMinimumWidth(0)
        il = QVBoxLayout(insp_wrap)
        il.setContentsMargins(6, 2, 8, 14)
        il.setSpacing(10)

        # Header Card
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
        self.evt_mute_btn = QPushButton()
        self.evt_mute_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.evt_mute_btn.setVisible(False)
        self.evt_mute_btn.clicked.connect(self._on_mute_clicked)
        pill_row.addWidget(self.evt_mute_btn)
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

        # Precision XML Diagnostics Box (Kernel-Power 41 / WHEA-Logger)
        self.evt_precision_box = QFrame()
        self.evt_precision_box.setObjectName("corrBox")
        epb = QVBoxLayout(self.evt_precision_box)
        epb.setContentsMargins(14, 10, 14, 10)
        epb.setSpacing(5)
        ep_hdr = QHBoxLayout()
        ep_hdr.setSpacing(7)
        self.evt_precision_icon = QLabel()
        self.evt_precision_icon.setFixedSize(16, 16)
        self.evt_precision_title = QLabel()
        self.evt_precision_title.setStyleSheet("font-weight: 700;")
        self.evt_precision_badge = QLabel()
        ep_hdr.addWidget(self.evt_precision_icon)
        ep_hdr.addWidget(self.evt_precision_title, 1)
        ep_hdr.addWidget(self.evt_precision_badge, 0, Qt.AlignmentFlag.AlignRight)
        self.evt_precision_body = QLabel()
        self._make_wrappable(self.evt_precision_body)
        self.evt_precision_chips = QLabel()
        self._make_wrappable(self.evt_precision_chips)
        self.evt_precision_chips.setTextFormat(Qt.TextFormat.RichText)
        epb.addLayout(ep_hdr)
        epb.addWidget(self.evt_precision_body)
        epb.addWidget(self.evt_precision_chips)
        self.evt_precision_box.setVisible(False)
        il.addWidget(self.evt_precision_box)

        # Correlation Box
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

        # Smart Repair Deep-Link Bar
        self.evt_rec_box = QFrame()
        self.evt_rec_box.setObjectName("inspectorCard")
        self.evt_rec_lay = QVBoxLayout(self.evt_rec_box)
        self.evt_rec_lay.setContentsMargins(14, 10, 14, 10)
        self.evt_rec_lay.setSpacing(6)
        self.evt_rec_box.setVisible(False)
        il.addWidget(self.evt_rec_box)

        # Drivers, Causes & Fixes Card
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

        # AI Card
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

        ai_btn_row = FlowLayout(margin=0, h_spacing=6, v_spacing=6)
        self.evt_ai_ask_btn = QPushButton()
        self.evt_ai_ask_btn.setProperty("variant", "primary")
        self.evt_ai_ask_btn.setIconSize(QSize(15, 15))
        self.evt_ai_ask_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.evt_ai_ask_btn.clicked.connect(
            lambda: self.ask_ai_requested.emit(self._selected_finding) if self._selected_finding else None
        )
        self.evt_ai_cancel_btn = QPushButton()
        self.evt_ai_cancel_btn.setIconSize(QSize(14, 14))
        self.evt_ai_cancel_btn.setVisible(False)
        self.evt_ai_cancel_btn.clicked.connect(self.cancel_ai_requested.emit)
        self.evt_ai_copy_btn = QPushButton()
        self.evt_ai_copy_btn.setIconSize(QSize(14, 14))
        self.evt_ai_copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.evt_ai_copy_btn.clicked.connect(lambda: self.copy_text_requested.emit(self.evt_ai_out.toPlainText()))
        ai_btn_row.addWidget(self.evt_ai_ask_btn)
        ai_btn_row.addWidget(self.evt_ai_cancel_btn)
        ai_btn_row.addWidget(self.evt_ai_copy_btn)
        ac_lay.addLayout(ai_btn_row)

        self.evt_ai_out = QTextEdit()
        self.evt_ai_out.setObjectName("aiOutput")
        self.evt_ai_out.setReadOnly(True)
        self.evt_ai_out.setMinimumHeight(104)
        self.evt_ai_out.setMaximumHeight(210)
        ac_lay.addWidget(self.evt_ai_out)
        il.addWidget(ai_card)

        # Raw Event Details Card
        raw_card = QFrame()
        raw_card.setObjectName("inspectorCard")
        rc_lay = QVBoxLayout(raw_card)
        rc_lay.setContentsMargins(16, 14, 16, 14)
        rc_lay.setSpacing(8)

        raw_hdr = FlowLayout(margin=0, h_spacing=6, v_spacing=6)
        self.evt_raw_icon = QLabel()
        self.evt_raw_icon.setFixedSize(16, 16)
        self.evt_raw_hdr = QLabel()
        self.evt_raw_hdr.setObjectName("sectionTitle")
        self.evt_raw_hdr.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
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
        self.evt_copy_anon_btn.clicked.connect(
            lambda: self.copy_anonymized_requested.emit(self._selected_finding) if self._selected_finding else None
        )
        raw_hdr.addWidget(self.evt_raw_icon)
        raw_hdr.addWidget(self.evt_raw_hdr)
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

    @property
    def selected_finding(self) -> DiagnosticFinding | None:
        return self._selected_finding

    @property
    def hide_noise(self) -> bool:
        return self.hide_noise_check.isChecked()

    def set_report(
        self,
        report: AnalysisReport | None,
        ai_notes_lookup: Callable[[str], str] | None = None,
    ) -> None:
        self._report = report
        if ai_notes_lookup is not None:
            self._ai_notes_lookup = ai_notes_lookup
        if report is not None:
            self.hide_noise_check.setText(self._tr.t("filter.hide_noise", count=report.noise_event_count))
        self.apply_filters()

    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"

    def refresh_icons(self, is_cloud: bool = False) -> None:
        p = get_palette(self._theme)
        primary = p.get("primary", p["accent"])
        muted = p["text_muted"]
        text = p["text"]
        self.search_icon_lbl.setPixmap(make_pixmap("search", muted, 15))
        self.evt_precision_icon.setPixmap(make_pixmap("shield", p["accent"], 16))
        self.evt_corr_icon.setPixmap(make_pixmap("link", p["banner_border"], 16))
        self.evt_ai_icon.setPixmap(make_pixmap("cloud" if is_cloud else "ai", primary, 16))
        self.evt_ai_ask_btn.setIcon(make_icon("ai", "#ffffff", 15))
        self.evt_ai_cancel_btn.setIcon(make_icon("x", text, 14))
        self.evt_ai_copy_btn.setIcon(make_icon("copy", text, 14))
        self.evt_raw_icon.setPixmap(make_pixmap("code", p["accent"], 16))
        self.evt_copy_anon_btn.setIcon(make_icon("copy", text, 14))
        self.clear_logs_btn.setIcon(make_icon("trash", "#ffffff", 14))

    def retranslate_ui(self, is_cloud: bool = False, provider_label: str = "") -> None:
        tr = self._tr
        self.search_edit.setPlaceholderText(tr.t("filter.search_placeholder"))
        prev_sev = self.sev_filter.currentData() or "all"
        self.sev_filter.blockSignals(True)
        self.sev_filter.clear()
        for code, key in (
            ("all", "filter.all_severities"),
            ("critical", "sev.critical"),
            ("high", "sev.high"),
            ("medium", "sev.medium"),
            ("low", "sev.low"),
        ):
            self.sev_filter.addItem(tr.t(key), code)
        idx = self.sev_filter.findData(prev_sev)
        self.sev_filter.setCurrentIndex(max(0, idx))
        self.sev_filter.blockSignals(False)

        prev_log = self.log_filter.currentData() or "all"
        self.log_filter.blockSignals(True)
        self.log_filter.clear()
        self.log_filter.addItem(tr.t("filter.all_logs"), "all")
        self.log_filter.addItem("System", "System")
        self.log_filter.addItem("Application", "Application")
        idx = self.log_filter.findData(prev_log)
        self.log_filter.setCurrentIndex(max(0, idx))
        self.log_filter.blockSignals(False)

        prev_date = self.evt_date_filter.currentData() or "all"
        self.evt_date_filter.blockSignals(True)
        self.evt_date_filter.clear()
        for code, key in (
            ("all", "filter.date_all"),
            ("24h", "filter.date_24h"),
            ("7d", "filter.date_7d"),
            ("30d", "filter.date_30d"),
            ("90d", "filter.date_90d"),
            ("custom", "filter.date_custom"),
        ):
            self.evt_date_filter.addItem(tr.t(key), code)
        idx = self.evt_date_filter.findData(prev_date)
        self.evt_date_filter.setCurrentIndex(max(0, idx))
        self.evt_date_filter.blockSignals(False)

        noise_cnt = self._report.noise_event_count if self._report else 0
        self.hide_noise_check.setText(tr.t("filter.hide_noise", count=noise_cnt))
        self.events_table.setHorizontalHeaderLabels([
            tr.t("col.severity"),
            tr.t("col.count"),
            tr.t("col.event_id"),
            tr.t("col.provider"),
            tr.t("col.log"),
            tr.t("col.last_seen"),
        ])
        self.evt_corr_title.setText(tr.t("inspector.correlation_title"))
        self.evt_precision_badge.setText(tr.t("prec.section_title"))
        self.evt_drivers_hdr.setText(tr.t("inspector.drivers"))
        self.evt_causes_hdr.setText(tr.t("inspector.causes"))
        self.evt_fixes_hdr.setText(tr.t("inspector.fixes"))
        hdr_key = "ai.section_title_cloud" if is_cloud else "ai.section_title"
        self.evt_ai_hdr.setText(tr.t(hdr_key))
        self.evt_ai_ask_btn.setText(tr.t("ai.ask_btn"))
        self.evt_ai_cancel_btn.setText(tr.t("ai.cancel_btn"))
        self.evt_ai_copy_btn.setText(tr.t("ai.copy_btn"))
        self.evt_ai_out.setPlaceholderText(tr.t("inspector.ai_placeholder"))
        self.evt_raw_hdr.setText(tr.t("inspector.raw"))
        self.evt_raw_lang_lbl.setText(tr.t("inspector.raw_auto_translated"))
        self.evt_raw_orig_btn.setText(tr.t("inspector.raw_show_original"))
        self.evt_raw_edit.setPlaceholderText(tr.t("inspector.raw_empty"))
        self.evt_copy_anon_btn.setText(tr.t("inspector.copy_anon"))
        self.import_evtx_btn.setText(tr.t("evtx.import_btn"))
        self.clear_logs_btn.setText(tr.t("evlog.clear_btn"))
        self.clear_logs_btn.setToolTip(tr.t("evlog.clear_tip"))
        self.set_muted_count(getattr(self, "_muted_count", 0))
        self.evt_mute_btn.setIcon(make_icon("mute", get_palette(self._theme)["text_muted"], 13))
        if self._selected_finding is not None:
            self.evt_mute_btn.setText(
                tr.t("ignore.unmute_btn" if self._selected_finding.is_custom_muted else "ignore.mute_btn")
            )

    def set_muted_count(self, count: int) -> None:
        self._muted_count = int(count)
        self.muted_manage_btn.setText(self._tr.t("ignore.manage_btn", count=self._muted_count))

    def _on_mute_clicked(self) -> None:
        if self._selected_finding is not None:
            self.toggle_mute_requested.emit(
                self._selected_finding.group.provider,
                int(self._selected_finding.group.event_id),
            )

    def _on_noise_toggled(self, checked: bool) -> None:
        self.apply_filters()
        self.noise_filter_changed.emit(checked)

    def _on_date_filter_changed(self) -> None:
        is_custom = self.evt_date_filter.currentData() == "custom"
        self.evt_date_from.setVisible(is_custom)
        self.evt_date_to.setVisible(is_custom)
        self.apply_filters()

    @staticmethod
    def matches_date_filter(ts: datetime, mode: str, d_from: QDate, d_to: QDate) -> bool:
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

    def _sev_color(self, severity: str, is_noise: bool = False) -> QColor:
        p = get_palette(self._theme)
        if is_noise:
            return QColor(p["noise"])
        return QColor(p.get(severity, p["low"]))

    def _sev_tint(self, severity: str, is_noise: bool = False) -> QColor:
        p = get_palette(self._theme)
        if is_noise:
            return QColor(p["card_alt"])
        return QColor(p.get(f"{severity}_soft", p["accent_soft"]))

    def _make_sev_item(self, label: str, severity: str, is_noise: bool = False) -> QTableWidgetItem:
        item = QTableWidgetItem(label)
        item.setForeground(self._sev_color(severity, is_noise))
        item.setBackground(self._sev_tint(severity, is_noise))
        item.setFont(self._bold_font)
        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        return item

    def apply_filters(self) -> None:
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

        filtered: list[DiagnosticFinding] = []
        for f in rep.findings:
            if hide_noise and f.is_noise:
                continue
            if sev != "all" and f.severity != sev:
                continue
            if log_name != "all" and f.group.log_name != log_name:
                continue
            if not self.matches_date_filter(f.group.last_seen, date_mode, d_from, d_to):
                continue
            if query:
                haystack = " ".join([
                    f.group.provider,
                    str(f.group.event_id),
                    f.group.sample_message,
                    " ".join(f.detected_drivers),
                    str(tr.pick(f.kb_entry["title"])) if f.kb_entry else "",
                ]).lower()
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
            self.evt_precision_box.setVisible(False)
            self.evt_corr_box.setVisible(False)
            self.evt_drivers_lbl.setText(f"<span style='color:{p['text_muted']};'>—</span>")
            self.evt_causes_lbl.setText("")
            self.evt_fixes_lbl.setText("")
            self.evt_raw_edit.setPlainText("")

    def select_finding_by_id(self, finding_id: str, reset_filters: bool = False) -> bool:
        if reset_filters:
            idx_all = self.evt_date_filter.findData("all")
            if idx_all >= 0:
                self.evt_date_filter.setCurrentIndex(idx_all)
            self.search_edit.clear()
        for r, f in enumerate(self._filtered_findings):
            if f.finding_id == finding_id:
                self.events_table.selectRow(r)
                self._show_event_detail(f)
                return True
        return False

    def _on_event_selected(self) -> None:
        rows = self.events_table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._filtered_findings):
            self._show_event_detail(self._filtered_findings[idx])

    def _format_meta_pills(self, items: list[tuple[str, str]]) -> str:
        p = get_palette(self._theme)
        return " ".join(
            f"<span style='background:{p['input_bg']}; border:1px solid {p['border']}; "
            f"border-radius:5px; padding:1px 6px; color:{p['text_muted']}; font-size:11px;'>"
            f"{html.escape(k)}: <b style='color:{p['text']};'>{html.escape(v)}</b></span>"
            for k, v in items
        )

    def _format_driver_chips(self, drivers: list[str]) -> str:
        p = get_palette(self._theme)
        if not drivers:
            return f"<span style='color:{p['text_muted']};'>{html.escape(self._tr.t('inspector.no_drivers'))}</span>"
        return " ".join(
            f"<span style='background:{p['input_bg']}; border:1px solid {p['border']}; "
            f"border-radius:6px; padding:1px 7px; font-family:Consolas, monospace; "
            f"font-size:12px; color:{p['accent']};'>{html.escape(d)}</span>"
            for d in drivers
        )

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
            self._format_meta_pills([
                (tr.t("col.provider"), f.group.provider),
                (tr.t("col.event_id"), str(f.group.event_id)),
                (tr.t("col.log"), f.group.log_name),
                (tr.t("inspector.occurrences"), str(f.group.count)),
                (tr.t("inspector.first_seen"), f.group.first_seen.strftime("%Y-%m-%d %H:%M")),
                (tr.t("inspector.last_seen"), f.group.last_seen.strftime("%Y-%m-%d %H:%M")),
            ])
        )

        insight = analyze_finding_precision(f)
        if insight is not None:
            p_col = self._sev_color(insight.severity, False).name()
            self.evt_precision_icon.setPixmap(make_pixmap("shield", p_col, 16))
            self.evt_precision_title.setText(tr.t(insight.title_key, **insight.params))
            self.evt_precision_title.setStyleSheet(f"font-weight: 700; color: {p_col};")
            self.evt_precision_badge.setText(tr.t("prec.section_title"))
            self.evt_precision_badge.setStyleSheet(
                f"background:{p['card_alt']}; color:{p['text_muted']}; border:1px solid {p['border']}; "
                "border-radius:6px; padding:1px 6px; font-size:10px; font-weight:600;"
            )
            self.evt_precision_body.setText(tr.t(insight.body_key, **insight.params))
            if insight.chips:
                sep = f" <span style='color:{p['text_muted']}; font-weight:700;'>·</span> "
                chip_html = sep.join(
                    f"<span style='background:{p['input_bg']}; border:1px solid {p['border']}; "
                    f"border-radius:5px; padding:1px 6px; font-family:Consolas, monospace; "
                    f"font-size:11px; color:{p['accent']};'>{html.escape(c)}</span>"
                    for c in insight.chips
                )
                self.evt_precision_chips.setText(chip_html)
                self.evt_precision_chips.setVisible(True)
            else:
                self.evt_precision_chips.setVisible(False)
            self.evt_precision_box.setVisible(True)
        else:
            self.evt_precision_box.setVisible(False)

        if f.correlations:
            lines = [
                tr.t("inspector.correlation_body", hours=c.hours_after, kb=c.hotfix.hotfix_id, desc=c.hotfix.description)
                for c in f.correlations
            ]
            self.evt_corr_body.setText("\n".join(lines))
            self.evt_corr_box.setVisible(True)
        else:
            self.evt_corr_box.setVisible(False)

        self.evt_mute_btn.setVisible(True)
        self.evt_mute_btn.setText(tr.t("ignore.unmute_btn" if f.is_custom_muted else "ignore.mute_btn"))
        self.evt_mute_btn.setIcon(make_icon("mute", p["warning"] if f.is_custom_muted else p["text_muted"], 13))

        while self.evt_rec_lay.count():
            it = self.evt_rec_lay.takeAt(0)
            w = it.widget()
            if w is not None:
                w.deleteLater()
        rec_ids = recommend_actions_for_finding(f)
        if rec_ids:
            pref_lbl = QLabel(f"<b>{tr.t('repair_link.prefix')}</b>")
            pref_lbl.setWordWrap(True)
            self.evt_rec_lay.addWidget(pref_lbl)
            for aid in rec_ids:
                act = get_repair_action(aid)
                if act is None:
                    continue
                btn = QPushButton(f"{tr.pick(act.title)} →")
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                btn.setIcon(make_icon("tool", p["primary"], 13))
                btn.clicked.connect(lambda _=False, target_id=aid: self.open_repair_tool_requested.emit(target_id))
                self.evt_rec_lay.addWidget(btn, alignment=Qt.AlignmentFlag.AlignLeft)
            self.evt_rec_box.setVisible(True)
        else:
            self.evt_rec_box.setVisible(False)

        self.evt_drivers_lbl.setText(self._format_driver_chips(f.detected_drivers))
        self._refresh_raw_event_display()
        self.evt_ai_out.setPlainText(self._ai_notes_lookup(f.finding_id))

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

    def set_ai_busy(self, busy: bool) -> None:
        self.evt_ai_ask_btn.setEnabled(not busy)
        self.evt_ai_cancel_btn.setVisible(busy)

    def set_ai_text(self, text: str) -> None:
        self.evt_ai_out.setPlainText(text)
