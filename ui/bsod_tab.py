"""BSOD, LiveKernelReports & Crash Minidumps tab."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Callable

from PyQt6.QtCore import QDate, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDateEdit,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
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

from core.analyzer import AnalysisReport, DumpFinding
from core.dump_scanner import find_cdb_exe
from core.i18n import Translator
from core.repair_runner import get_repair_action, recommend_actions_for_dump
from core.utils import format_bytes
from ui.icons import make_icon, make_pixmap
from ui.styles import FlowLayout, get_palette


class BsodTabWidget(QWidget):
    """Displays BSOD Minidumps, LiveKernelReports, App Crash Dumps, and external .dmp files."""

    inspect_dump_requested = pyqtSignal()
    photo_bsod_requested = pyqtSignal()
    install_windbg_requested = pyqtSignal()
    run_windbg_requested = pyqtSignal(object)
    relaunch_admin_requested = pyqtSignal()
    ask_ai_requested = pyqtSignal(object)
    cancel_ai_requested = pyqtSignal()
    copy_text_requested = pyqtSignal(str)
    open_repair_tool_requested = pyqtSignal(str)
    delete_dump_requested = pyqtSignal(object)
    cleanup_old_dumps_requested = pyqtSignal()

    def __init__(self, translator: Translator, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = theme
        self._report: AnalysisReport | None = None
        self._filtered_dumps: list[DumpFinding] = []
        self._selected_dump: DumpFinding | None = None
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

        hdr = QFrame()
        hdr.setObjectName("filterBar")
        hl = FlowLayout(hdr, margin=10, h_spacing=8, v_spacing=6)
        hdr_info_w = QWidget()
        hdr_info_w.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        hdr_info_w.setMinimumWidth(180)
        hi_lay = QHBoxLayout(hdr_info_w)
        hi_lay.setContentsMargins(0, 0, 0, 0)
        hi_lay.setSpacing(8)
        self.dumps_hdr_icon = QLabel()
        self.dumps_hdr_icon.setFixedSize(16, 16)
        self.dumps_hdr_lbl = QLabel()
        self.dumps_hdr_lbl.setObjectName("mutedLabel")
        self._make_wrappable(self.dumps_hdr_lbl)
        hi_lay.addWidget(self.dumps_hdr_icon, 0, Qt.AlignmentFlag.AlignTop)
        hi_lay.addWidget(self.dumps_hdr_lbl, 1)

        self.cleanup_old_btn = QPushButton()
        self.cleanup_old_btn.setIconSize(QSize(15, 15))
        self.cleanup_old_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cleanup_old_btn.clicked.connect(self.cleanup_old_dumps_requested.emit)
        self.photo_bsod_btn = QPushButton()
        self.photo_bsod_btn.setIconSize(QSize(15, 15))
        self.photo_bsod_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.photo_bsod_btn.clicked.connect(self.photo_bsod_requested.emit)
        self.inspect_dmp_btn = QPushButton()
        self.inspect_dmp_btn.setProperty("variant", "primary")
        self.inspect_dmp_btn.setIconSize(QSize(15, 15))
        self.inspect_dmp_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.inspect_dmp_btn.clicked.connect(self.inspect_dump_requested.emit)
        hl.addWidget(hdr_info_w)
        hl.addWidget(self.cleanup_old_btn)
        hl.addWidget(self.photo_bsod_btn)
        hl.addWidget(self.inspect_dmp_btn)
        lay.addWidget(hdr)

        dmp_bar = QFrame()
        dmp_bar.setObjectName("filterBar")
        dbl = FlowLayout(dmp_bar, margin=8, h_spacing=8, v_spacing=6)

        self.dmp_search_icon = QLabel()
        self.dmp_search_icon.setFixedSize(16, 16)
        dbl.addWidget(self.dmp_search_icon)

        self.dmp_search_edit = QLineEdit()
        self.dmp_search_edit.setMinimumWidth(140)
        self.dmp_search_edit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.dmp_search_edit.setClearButtonEnabled(True)
        self.dmp_search_edit.textChanged.connect(self.render_table)
        dbl.addWidget(self.dmp_search_edit)

        self.dmp_type_filter = QComboBox()
        self.dmp_type_filter.setMinimumWidth(120)
        self.dmp_type_filter.currentIndexChanged.connect(self.render_table)
        dbl.addWidget(self.dmp_type_filter)

        self.dmp_date_filter = QComboBox()
        self.dmp_date_filter.setMinimumWidth(115)
        self.dmp_date_filter.currentIndexChanged.connect(self._on_date_filter_changed)
        dbl.addWidget(self.dmp_date_filter)

        self.dmp_date_from = QDateEdit()
        self.dmp_date_from.setCalendarPopup(True)
        self.dmp_date_from.setDisplayFormat("yyyy-MM-dd")
        self.dmp_date_from.setDate(QDate.currentDate().addDays(-30))
        self.dmp_date_from.setVisible(False)
        self.dmp_date_from.dateChanged.connect(self.render_table)
        dbl.addWidget(self.dmp_date_from)

        self.dmp_date_to = QDateEdit()
        self.dmp_date_to.setCalendarPopup(True)
        self.dmp_date_to.setDisplayFormat("yyyy-MM-dd")
        self.dmp_date_to.setDate(QDate.currentDate())
        self.dmp_date_to.setVisible(False)
        self.dmp_date_to.dateChanged.connect(self.render_table)
        dbl.addWidget(self.dmp_date_to)
        lay.addWidget(dmp_bar)

        self.access_banner = QFrame()
        self.access_banner.setObjectName("accessBanner")
        ab = QHBoxLayout(self.access_banner)
        ab.setContentsMargins(14, 9, 12, 9)
        ab.setSpacing(10)
        self.access_icon_lbl = QLabel()
        self.access_icon_lbl.setFixedSize(18, 18)
        self.access_banner_lbl = QLabel()
        self._make_wrappable(self.access_banner_lbl)
        self.access_relaunch_btn = QPushButton()
        self.access_relaunch_btn.setProperty("variant", "primary")
        self.access_relaunch_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.access_relaunch_btn.clicked.connect(self.relaunch_admin_requested.emit)
        ab.addWidget(self.access_icon_lbl)
        ab.addWidget(self.access_banner_lbl, 1)
        ab.addWidget(self.access_relaunch_btn)
        self.access_banner.setVisible(False)
        lay.addWidget(self.access_banner)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.dumps_table = QTableWidget()
        self.dumps_table.setMinimumWidth(0)
        self._configure_table(self.dumps_table, ["", "", "", "", ""], row_height=34)
        self.dumps_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.dumps_table.itemSelectionChanged.connect(self._on_dump_selected)
        self.dumps_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.dumps_table.customContextMenuRequested.connect(self._on_dump_context_menu)
        self._delete_shortcut = QShortcut(QKeySequence(Qt.Key.Key_Delete), self.dumps_table)
        self._delete_shortcut.setContext(Qt.ShortcutContext.WidgetShortcut)
        self._delete_shortcut.activated.connect(
            lambda: self.delete_dump_requested.emit(self._selected_dump) if self._selected_dump else None
        )
        splitter.addWidget(self.dumps_table)

        scroll = QScrollArea()
        scroll.setMinimumWidth(0)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        insp_wrap = QWidget()
        insp_wrap.setMinimumWidth(0)
        self._insp_wrap = insp_wrap
        il = QVBoxLayout(insp_wrap)
        il.setContentsMargins(6, 2, 8, 14)
        il.setSpacing(10)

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
        self.dmp_lkr_badge_lbl = QLabel()
        self.dmp_lkr_badge_lbl.setObjectName("badgePill")
        self.dmp_lkr_badge_lbl.setMinimumHeight(24)
        self.dmp_lkr_badge_lbl.setVisible(False)
        self.dmp_ext_badge_lbl = QLabel()
        self.dmp_ext_badge_lbl.setObjectName("badgePill")
        self.dmp_ext_badge_lbl.setMinimumHeight(24)
        self.dmp_ext_badge_lbl.setVisible(False)
        dmp_pill_row.addWidget(self.dmp_badge_lbl)
        dmp_pill_row.addWidget(self.dmp_lkr_badge_lbl)
        dmp_pill_row.addWidget(self.dmp_ext_badge_lbl)
        dmp_pill_row.addStretch(1)
        self.dmp_delete_btn = QPushButton()
        self.dmp_delete_btn.setProperty("variant", "danger")
        self.dmp_delete_btn.setIconSize(QSize(13, 13))
        self.dmp_delete_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dmp_delete_btn.setVisible(False)
        self.dmp_delete_btn.clicked.connect(
            lambda: self.delete_dump_requested.emit(self._selected_dump) if self._selected_dump else None
        )
        dmp_pill_row.addWidget(self.dmp_delete_btn)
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

        # Smart Repair Deep-Link Bar
        self.dmp_rec_box = QFrame()
        self.dmp_rec_box.setObjectName("inspectorCard")
        self.dmp_rec_lay = QVBoxLayout(self.dmp_rec_box)
        self.dmp_rec_lay.setContentsMargins(14, 10, 14, 10)
        self.dmp_rec_lay.setSpacing(6)
        self.dmp_rec_box.setVisible(False)
        il.addWidget(self.dmp_rec_box)

        meta_card = QFrame()
        meta_card.setObjectName("inspectorCard")
        mc_lay = QVBoxLayout(meta_card)
        mc_lay.setContentsMargins(16, 14, 16, 14)
        mc_lay.setSpacing(8)
        self.dmp_meta_hdr = QLabel()
        self.dmp_meta_hdr.setObjectName("sectionTitle")
        self.dmp_meta_table = QTableWidget()
        self._configure_table(self.dmp_meta_table, ["Key", "Value"], row_height=28)
        self.dmp_meta_table.setMinimumWidth(0)
        self.dmp_meta_table.setWordWrap(False)
        self.dmp_meta_table.horizontalHeader().setVisible(False)
        self.dmp_meta_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.dmp_meta_table.setMinimumHeight(180)
        self.dmp_meta_table.setMaximumHeight(260)
        mc_lay.addWidget(self.dmp_meta_hdr)
        mc_lay.addWidget(self.dmp_meta_table)
        il.addWidget(meta_card)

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

        windbg_card = QFrame()
        windbg_card.setObjectName("inspectorCard")
        wd_lay = QVBoxLayout(windbg_card)
        wd_lay.setContentsMargins(16, 14, 16, 14)
        wd_lay.setSpacing(8)
        wd_hdr_row = FlowLayout(margin=0, h_spacing=6, v_spacing=6)
        self.dmp_windbg_hdr = QLabel()
        self.dmp_windbg_hdr.setObjectName("sectionTitle")
        self.dmp_windbg_hdr.setWordWrap(True)
        self.dmp_windbg_hdr.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.dmp_windbg_install_btn = QPushButton()
        self.dmp_windbg_install_btn.setProperty("variant", "primary")
        self.dmp_windbg_install_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dmp_windbg_install_btn.clicked.connect(self.install_windbg_requested.emit)
        self.dmp_windbg_install_btn.setVisible(find_cdb_exe() is None)
        self.dmp_windbg_btn = QPushButton()
        self.dmp_windbg_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dmp_windbg_btn.clicked.connect(
            lambda: self.run_windbg_requested.emit(self._selected_dump) if self._selected_dump else None
        )
        wd_hdr_row.addWidget(self.dmp_windbg_hdr)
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

        dmp_ai_btns = FlowLayout(margin=0, h_spacing=6, v_spacing=6)
        self.dmp_ai_ask_btn = QPushButton()
        self.dmp_ai_ask_btn.setProperty("variant", "primary")
        self.dmp_ai_ask_btn.setIconSize(QSize(15, 15))
        self.dmp_ai_ask_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dmp_ai_ask_btn.clicked.connect(
            lambda: self.ask_ai_requested.emit(self._selected_dump) if self._selected_dump else None
        )
        self.dmp_ai_cancel_btn = QPushButton()
        self.dmp_ai_cancel_btn.setIconSize(QSize(14, 14))
        self.dmp_ai_cancel_btn.setVisible(False)
        self.dmp_ai_cancel_btn.clicked.connect(self.cancel_ai_requested.emit)
        self.dmp_ai_copy_btn = QPushButton()
        self.dmp_ai_copy_btn.setIconSize(QSize(14, 14))
        self.dmp_ai_copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dmp_ai_copy_btn.clicked.connect(lambda: self.copy_text_requested.emit(self.dmp_ai_out.toPlainText()))
        dmp_ai_btns.addWidget(self.dmp_ai_ask_btn)
        dmp_ai_btns.addWidget(self.dmp_ai_cancel_btn)
        dmp_ai_btns.addWidget(self.dmp_ai_copy_btn)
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

    @property
    def selected_dump(self) -> DumpFinding | None:
        return self._selected_dump

    def set_report(
        self,
        report: AnalysisReport | None,
        ai_notes_lookup: Callable[[str], str] | None = None,
    ) -> None:
        self._report = report
        if ai_notes_lookup is not None:
            self._ai_notes_lookup = ai_notes_lookup
        self.render_table()

    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"

    def refresh_icons(self, is_cloud: bool = False) -> None:
        p = get_palette(self._theme)
        primary = p.get("primary", p["accent"])
        muted = p["text_muted"]
        text = p["text"]
        self.access_icon_lbl.setPixmap(make_pixmap("shield", p["danger_border"], 18))
        self.dmp_search_icon.setPixmap(make_pixmap("search", muted, 15))
        self.dumps_hdr_icon.setPixmap(make_pixmap("folder", p["accent"], 16))
        self.inspect_dmp_btn.setIcon(make_icon("folder", "#ffffff", 15))
        self.dmp_corr_icon.setPixmap(make_pixmap("link", p["banner_border"], 16))
        self.dmp_ai_icon.setPixmap(make_pixmap("cloud" if is_cloud else "ai", primary, 16))
        self.dmp_ai_ask_btn.setIcon(make_icon("ai", "#ffffff", 15))
        self.dmp_ai_cancel_btn.setIcon(make_icon("x", text, 14))
        self.dmp_ai_copy_btn.setIcon(make_icon("copy", text, 14))
        self.photo_bsod_btn.setIcon(make_icon("camera", text, 15))
        self.cleanup_old_btn.setIcon(make_icon("trash", text, 15))
        self.dmp_delete_btn.setIcon(make_icon("trash", "#ffffff", 13))

    def retranslate_ui(self, is_cloud: bool = False, provider_label: str = "") -> None:
        tr = self._tr
        self.dumps_hdr_lbl.setText(tr.t("dumps.header"))
        self.cleanup_old_btn.setText(tr.t("dumps.cleanup_30d_btn"))
        self.cleanup_old_btn.setToolTip(tr.t("dumps.cleanup_30d_tip"))
        self.photo_bsod_btn.setText(tr.t("dumps.photo_btn"))
        self.inspect_dmp_btn.setText(tr.t("dumps.inspect_btn"))
        if self._selected_dump is not None:
            self.dmp_delete_btn.setText(
                tr.t("dumps.remove_ext_btn" if self._selected_dump.is_external else "dumps.delete_btn")
            )
        self.dmp_search_edit.setPlaceholderText(tr.t("filter.dumps_search_placeholder"))

        prev_type = self.dmp_type_filter.currentData() or "all"
        self.dmp_type_filter.blockSignals(True)
        self.dmp_type_filter.clear()
        for code, key in (
            ("all", "dumps.type_all"),
            ("bsod", "dumps.type_bsod"),
            ("lkr", "dumps.type_lkr"),
            ("app", "dumps.type_app"),
        ):
            self.dmp_type_filter.addItem(tr.t(key), code)
        idx = self.dmp_type_filter.findData(prev_type)
        self.dmp_type_filter.setCurrentIndex(max(0, idx))
        self.dmp_type_filter.blockSignals(False)

        prev_date = self.dmp_date_filter.currentData() or "all"
        self.dmp_date_filter.blockSignals(True)
        self.dmp_date_filter.clear()
        for code, key in (
            ("all", "filter.date_all"),
            ("24h", "filter.date_24h"),
            ("7d", "filter.date_7d"),
            ("30d", "filter.date_30d"),
            ("90d", "filter.date_90d"),
            ("custom", "filter.date_custom"),
        ):
            self.dmp_date_filter.addItem(tr.t(key), code)
        idx = self.dmp_date_filter.findData(prev_date)
        self.dmp_date_filter.setCurrentIndex(max(0, idx))
        self.dmp_date_filter.blockSignals(False)

        self.access_banner_lbl.setText(tr.t("dumps.access_denied"))
        self.access_relaunch_btn.setText(tr.t("uac.relaunch"))
        self.dumps_table.setHorizontalHeaderLabels([
            tr.t("col.file"),
            tr.t("col.date"),
            tr.t("col.bugcheck"),
            tr.t("col.driver"),
            tr.t("col.size"),
        ])
        self.dmp_corr_title.setText(tr.t("inspector.correlation_title"))
        self.dmp_meta_hdr.setText(tr.t("inspector.metadata"))
        self.dmp_fixes_hdr.setText(tr.t("inspector.fixes"))
        self.dmp_mod_hdr.setText(tr.t("inspector.modules"))
        self.dmp_windbg_hdr.setText(tr.t("dumps.windbg_hdr"))
        self.dmp_windbg_install_btn.setText(tr.t("dumps.windbg_install_btn"))
        self.dmp_windbg_btn.setText(tr.t("dumps.windbg_btn"))
        self.dmp_windbg_out.setPlaceholderText(tr.t("dumps.windbg_placeholder"))
        hdr_key = "ai.section_title_cloud" if is_cloud else "ai.section_title"
        self.dmp_ai_hdr.setText(tr.t(hdr_key))
        self.dmp_ai_ask_btn.setText(tr.t("ai.ask_btn"))
        self.dmp_ai_cancel_btn.setText(tr.t("ai.cancel_btn"))
        self.dmp_ai_copy_btn.setText(tr.t("ai.copy_btn"))
        self.dmp_ai_out.setPlaceholderText(tr.t("inspector.ai_placeholder"))

    def _on_date_filter_changed(self) -> None:
        is_custom = self.dmp_date_filter.currentData() == "custom"
        self.dmp_date_from.setVisible(is_custom)
        self.dmp_date_to.setVisible(is_custom)
        self.render_table()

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

    def render_table(self) -> None:
        rep = self._report
        if rep is None:
            return
        p = get_palette(self._theme)
        self.access_banner.setVisible(rep.dump_result.access_denied and not rep.is_demo)
        query = self.dmp_search_edit.text().strip().lower()
        type_mode = self.dmp_type_filter.currentData() or "all"
        date_mode = self.dmp_date_filter.currentData() or "all"
        d_from = self.dmp_date_from.date()
        d_to = self.dmp_date_to.date()

        dumps: list[DumpFinding] = []
        for df in rep.dump_findings:
            d = df.dump
            if type_mode == "bsod" and (df.is_live_kernel or df.is_user_mode):
                continue
            if type_mode == "lkr" and not df.is_live_kernel:
                continue
            if type_mode == "app" and (not df.is_user_mode or df.is_live_kernel):
                continue
            if not self._matches_date_filter(d.timestamp, date_mode, d_from, d_to):
                continue
            if query:
                hay = f"{d.filename} {d.bugcheck_code} {d.bugcheck_name} {d.suspected_driver} {d.dump_source}".lower()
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
            prefixes: list[str] = []
            if df.is_external:
                prefixes.append(self._tr.t("dumps.external_tag"))
            if df.is_live_kernel:
                prefixes.append(self._tr.t("dumps.lkr_tag"))
            display_name = (" ".join(prefixes) + " " + d.filename) if prefixes else d.filename
            file_item = QTableWidgetItem(display_name)
            file_item.setFont(self._mono_font)
            dt_item = QTableWidgetItem(d.timestamp.strftime("%Y-%m-%d %H:%M"))
            dt_item.setForeground(QColor(p["text_muted"]))
            code_txt = f"{d.bugcheck_code} {d.bugcheck_name}".strip()
            code_item = QTableWidgetItem(code_txt or "Unknown")
            code_item.setForeground(QColor(p["accent"] if df.is_live_kernel else p["critical"]))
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
        self.dumps_table.setColumnWidth(0, min(max(self.dumps_table.columnWidth(0), 152), 186))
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
            self.dmp_lkr_badge_lbl.setVisible(False)
            self.dmp_ext_badge_lbl.setVisible(False)
            self.dmp_delete_btn.setVisible(False)
            self.dmp_title_lbl.setText(self._tr.t("dumps.empty"))
            self.dmp_summary_lbl.setText("")
            self.dmp_corr_box.setVisible(False)
            self.dmp_meta_table.setRowCount(0)
            self.dmp_fixes_lbl.setText("—")
            self.dmp_mod_edit.setPlainText("")
            self.dmp_windbg_out.setPlainText("")

    def select_dump_by_id(self, finding_id: str, reset_filters: bool = False) -> bool:
        if reset_filters:
            idx_t = self.dmp_type_filter.findData("all")
            if idx_t >= 0:
                self.dmp_type_filter.setCurrentIndex(idx_t)
            idx_all = self.dmp_date_filter.findData("all")
            if idx_all >= 0:
                self.dmp_date_filter.setCurrentIndex(idx_all)
            self.dmp_search_edit.clear()
        for r, df in enumerate(self._filtered_dumps):
            if df.finding_id == finding_id:
                self.dumps_table.blockSignals(True)
                self.dumps_table.selectRow(r)
                self.dumps_table.blockSignals(False)
                self._show_dump_detail(df)
                return True
        return False

    def _on_dump_context_menu(self, pos) -> None:
        item = self.dumps_table.itemAt(pos)
        if item is None:
            return
        row = item.row()
        if not (0 <= row < len(self._filtered_dumps)):
            return
        self.dumps_table.selectRow(row)
        df = self._filtered_dumps[row]
        menu = QMenu(self)
        act_text = self._tr.t("dumps.remove_ext_btn" if df.is_external else "dumps.delete_btn")
        delete_act = menu.addAction(
            make_icon("trash", get_palette(self._theme)["critical"], 14),
            act_text,
        )
        delete_act.triggered.connect(lambda _=False, target=df: self.delete_dump_requested.emit(target))
        menu.exec(self.dumps_table.viewport().mapToGlobal(pos))

    def _on_dump_selected(self) -> None:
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
        self.dmp_delete_btn.setText(tr.t("dumps.remove_ext_btn" if df.is_external else "dumps.delete_btn"))
        self.dmp_delete_btn.setVisible(True)
        self.dmp_badge_lbl.setText(f"{d.bugcheck_code or 'DUMP'} • {d.dump_format}")
        badge_fg = p["accent"] if df.is_live_kernel else p["critical"]
        badge_bg = p["accent_soft"] if df.is_live_kernel else p.get("critical_soft", p["accent_soft"])
        self.dmp_badge_lbl.setStyleSheet(
            f"background-color: {badge_bg}; color: {badge_fg}; "
            f"border: 1px solid {badge_fg}; border-radius: 10px; padding: 3px 10px; "
            f"font-size: 11px; font-weight: 700;"
        )

        if df.is_live_kernel:
            self.dmp_lkr_badge_lbl.setText(tr.t("dumps.lkr_badge"))
            self.dmp_lkr_badge_lbl.setStyleSheet(
                f"background-color: {p['accent_soft']}; color: {p['accent']}; "
                f"border: 1px solid {p['accent']}; border-radius: 10px; padding: 3px 10px; "
                f"font-size: 11px; font-weight: 700;"
            )
            self.dmp_lkr_badge_lbl.setVisible(True)
        else:
            self.dmp_lkr_badge_lbl.setVisible(False)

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
            summary_txt = str(tr.pick(df.kb_entry.get("summary", "")))
            if df.is_live_kernel:
                summary_txt = f"{tr.t('dumps.lkr_hint')}\n{summary_txt}"
            self.dmp_summary_lbl.setText(summary_txt)
            fixes = tr.pick(df.kb_entry.get("fixes", []))
            self.dmp_fixes_lbl.setText("\n".join(f"{i}.  {x}" for i, x in enumerate(fixes, 1)) if fixes else "—")
        else:
            self.dmp_title_lbl.setText(f"{d.bugcheck_code or 'DUMP'} — {d.bugcheck_name or d.filename}")
            summary_txt = d.parse_error or tr.t("inspector.unmatched_summary")
            if df.is_live_kernel:
                summary_txt = tr.t("dumps.lkr_hint")
            self.dmp_summary_lbl.setText(summary_txt)
            driver_hint = d.suspected_driver or "—"
            fallback_key = (
                "inspector.dump_fallback_fixes_mdmp"
                if "MDMP" in (d.dump_format or "").upper()
                else "inspector.dump_fallback_fixes_kernel"
            )
            self.dmp_fixes_lbl.setText(tr.t(fallback_key, driver=driver_hint))

        if df.correlations:
            lines = [
                tr.t("inspector.correlation_body", hours=c.hours_after, kb=c.hotfix.hotfix_id, desc=c.hotfix.description)
                for c in df.correlations
            ]
            self.dmp_corr_body.setText("\n".join(lines))
            self.dmp_corr_box.setVisible(True)
        else:
            self.dmp_corr_box.setVisible(False)

        while self.dmp_rec_lay.count():
            it = self.dmp_rec_lay.takeAt(0)
            w = it.widget()
            if w is not None:
                w.deleteLater()
        rec_ids = recommend_actions_for_dump(df)
        if rec_ids:
            pref_lbl = QLabel(f"<b>{tr.t('repair_link.prefix')}</b>")
            pref_lbl.setWordWrap(True)
            self.dmp_rec_lay.addWidget(pref_lbl)
            for aid in rec_ids:
                act = get_repair_action(aid)
                if act is None:
                    continue
                btn = QPushButton(f"{tr.pick(act.title)} →")
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                btn.setIcon(make_icon("tool", p["primary"], 13))
                btn.clicked.connect(lambda _=False, target_id=aid: self.open_repair_tool_requested.emit(target_id))
                self.dmp_rec_lay.addWidget(btn, alignment=Qt.AlignmentFlag.AlignLeft)
            self.dmp_rec_box.setVisible(True)
        else:
            self.dmp_rec_box.setVisible(False)

        meta_rows = [
            (tr.t("dumps.source_label"), d.dump_source or ("External" if df.is_external else "Minidump")),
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
            if r in (4, 5, 6, 8):
                val_item.setFont(self._mono_font)
            self.dmp_meta_table.setItem(r, 0, key_item)
            self.dmp_meta_table.setItem(r, 1, val_item)
        self.dmp_meta_table.resizeColumnsToContents()
        self.dmp_meta_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)

        self.dmp_mod_edit.setPlainText(", ".join(d.modules) if d.modules else tr.t("dumps.no_drivers"))
        self.dmp_windbg_out.setPlainText(d.windbg_output or "")
        self.dmp_ai_out.setPlainText(self._ai_notes_lookup(df.finding_id))

    def set_ai_busy(self, busy: bool) -> None:
        self.dmp_ai_ask_btn.setEnabled(not busy)
        self.dmp_ai_cancel_btn.setVisible(busy)

    def set_ai_text(self, text: str) -> None:
        self.dmp_ai_out.setPlainText(text)
