"""Overview dashboard tab: KPIs, Health Score v2, Incidents, System AI Advisor, Trend Chart, Top Issues."""

from __future__ import annotations

from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtGui import QAction, QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMenu,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.analyzer import AnalysisReport, compute_daily_trends
from core.i18n import Translator
from core.incident_engine import CorrelatedIncident
from core.stutter_monitor import ModuleDiagnosis, analyze_crash_module
from core.update_analyzer import PendingUpdate, translate_update_title
from ui.chart_widget import DailyTrendChart
from ui.icons import make_icon, make_pixmap
from ui.styles import FlowLayout, get_palette
from ui.timeline_widget import UnifiedTimelineWidget


class OverviewTabWidget(QWidget):
    """Main executive dashboard view."""

    switch_view_requested = pyqtSignal(int)
    timeline_item_requested = pyqtSignal(int, str)
    export_cert_requested = pyqtSignal(str)
    open_app_center_requested = pyqtSignal(str)
    incident_selected = pyqtSignal(object)
    top_issue_selected = pyqtSignal(str)
    dismiss_security_banner_requested = pyqtSignal()
    advisor_requested = pyqtSignal()
    advisor_cancel_requested = pyqtSignal()
    copy_text_requested = pyqtSignal(str)

    def __init__(self, translator: Translator, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = theme
        self._last_report: AnalysisReport | None = None
        self._network_resets: list = []
        self._mono_font = QFont("Consolas", 10)
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)
        self._build_ui()

    def _make_kpi_card(self) -> tuple[QFrame, QLabel, QLabel, QLabel, QLabel]:
        card = QFrame()
        card.setProperty("card", True)
        card.setMinimumWidth(170)
        card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(8)
        icon_lbl = QLabel()
        icon_lbl.setFixedSize(28, 28)
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title_lbl = QLabel()
        title_lbl.setObjectName("kpiLabel")
        title_lbl.setWordWrap(True)
        title_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        top.addWidget(icon_lbl)
        top.addWidget(title_lbl, 1)

        val_lbl = QLabel("—")
        val_lbl.setObjectName("kpiValue")
        sub_lbl = QLabel()
        sub_lbl.setObjectName("kpiSub")
        sub_lbl.setWordWrap(True)

        lay.addLayout(top)
        lay.addWidget(val_lbl)
        lay.addWidget(sub_lbl)
        return card, icon_lbl, title_lbl, val_lbl, sub_lbl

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
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._scroll = scroll

        page = QWidget()
        page.setMinimumWidth(0)
        self._page = page
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 6, 8)
        lay.setSpacing(12)

        # Pending Security Update Advisory Banner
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
        self.sec_banner_view_btn.clicked.connect(lambda: self.switch_view_requested.emit(3))
        self.sec_banner_dismiss_btn = QPushButton()
        self.sec_banner_dismiss_btn.setFlat(True)
        self.sec_banner_dismiss_btn.setFixedSize(26, 26)
        self.sec_banner_dismiss_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.sec_banner_dismiss_btn.clicked.connect(self.dismiss_security_banner_requested.emit)
        sb_lay.addWidget(self.sec_banner_icon)
        sb_lay.addWidget(self.sec_banner_lbl, 1)
        sb_lay.addWidget(self.sec_banner_view_btn)
        sb_lay.addWidget(self.sec_banner_dismiss_btn)
        self.sec_banner.setVisible(False)
        lay.addWidget(self.sec_banner)

        # KPI Row (FlowLayout wraps 4 cards to 2x2 on compact viewports, 1x4 on wide)
        kpi_row = FlowLayout(margin=0, h_spacing=10, v_spacing=8)
        c1, self.kpi_health_icon, self.kpi_health_lbl, self.kpi_health_val, self.kpi_health_sub = self._make_kpi_card()
        c2, self.kpi_crit_icon, self.kpi_crit_lbl, self.kpi_crit_val, self.kpi_crit_sub = self._make_kpi_card()
        c3, self.kpi_act_icon, self.kpi_act_lbl, self.kpi_act_val, self.kpi_act_sub = self._make_kpi_card()
        c4, self.kpi_upd_icon, self.kpi_upd_lbl, self.kpi_upd_val, self.kpi_upd_sub = self._make_kpi_card()
        for card in (c1, c2, c3, c4):
            kpi_row.addWidget(card)
        lay.addLayout(kpi_row)

        # Category Health Breakdown Card + Quick PC Health Certificate Button
        hb_card = QFrame()
        hb_card.setProperty("card", True)
        hb_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)
        hb_lay = QVBoxLayout(hb_card)
        hb_lay.setContentsMargins(16, 10, 16, 12)
        hb_lay.setSpacing(8)
        hb_top = FlowLayout(margin=0, h_spacing=8, v_spacing=4)
        self.health_breakdown_lbl = QLabel()
        self.health_breakdown_lbl.setObjectName("kpiLabel")
        self.health_breakdown_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.health_breakdown_lbl.setMinimumWidth(140)
        hb_top.addWidget(self.health_breakdown_lbl)

        self.cert_btn = QPushButton()
        self.cert_btn.setIconSize(QSize(14, 14))
        self.cert_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cert_menu = QMenu(self)
        self.cert_png_act = QAction(self)
        self.cert_png_act.triggered.connect(lambda: self.export_cert_requested.emit("png"))
        self.cert_pdf_act = QAction(self)
        self.cert_pdf_act.triggered.connect(lambda: self.export_cert_requested.emit("pdf"))
        self.cert_menu.addAction(self.cert_png_act)
        self.cert_menu.addAction(self.cert_pdf_act)
        self.cert_btn.setMenu(self.cert_menu)
        hb_top.addWidget(self.cert_btn)
        hb_lay.addLayout(hb_top)

        hb_row = FlowLayout(margin=0, h_spacing=12, v_spacing=8)
        self._cat_widgets: dict[str, tuple[QLabel, QLabel, QProgressBar, QLabel]] = {}
        for cat_key in ("stability", "drivers", "network", "apps"):
            col_w = QWidget()
            col_w.setMinimumWidth(140)
            col_w.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
            cl = QVBoxLayout(col_w)
            cl.setContentsMargins(0, 0, 0, 0)
            cl.setSpacing(4)

            top = QHBoxLayout()
            top.setSpacing(6)
            name_lbl = QLabel()
            name_lbl.setStyleSheet("font-size: 12px; font-weight: 600;")
            name_lbl.setWordWrap(True)
            name_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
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
            sub_lbl.setWordWrap(True)
            cl.addWidget(sub_lbl)

            self._cat_widgets[cat_key] = (name_lbl, score_lbl, bar, sub_lbl)
            hb_row.addWidget(col_w)
        hb_lay.addLayout(hb_row)
        lay.addWidget(hb_card)

        # Correlated Incidents Card
        self.inc_card = QFrame()
        self.inc_card.setProperty("card", True)
        self.inc_card.setMinimumWidth(0)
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
        self.inc_count_lbl.setWordWrap(True)
        self.inc_count_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        inc_hdr.addWidget(self.inc_section_icon)
        inc_hdr.addWidget(self.inc_section_lbl)
        inc_hdr.addWidget(self.inc_count_lbl, 1)
        inc_lay.addLayout(inc_hdr)

        self.inc_rows_container = QVBoxLayout()
        self.inc_rows_container.setSpacing(6)
        inc_lay.addLayout(self.inc_rows_container)
        self.inc_card.setVisible(False)
        lay.addWidget(self.inc_card)

        # Unified Crash & Change Timeline (v2.0)
        self.timeline_widget = UnifiedTimelineWidget(translator=self._tr, theme=self._theme, parent=self)
        self.timeline_widget.item_clicked.connect(self._on_timeline_item_clicked)
        lay.addWidget(self.timeline_widget)

        # System AI Advisor Card (NEW in v1.3.0)
        advisor_card = QFrame()
        advisor_card.setProperty("card", True)
        advisor_card.setMinimumWidth(0)
        adv_lay = QVBoxLayout(advisor_card)
        adv_lay.setContentsMargins(14, 10, 14, 12)
        adv_lay.setSpacing(8)
        adv_hdr = FlowLayout(margin=0, h_spacing=6, v_spacing=6)
        adv_title_w = QWidget()
        adv_title_w.setMinimumWidth(160)
        adv_title_w.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        adv_tl = QHBoxLayout(adv_title_w)
        adv_tl.setContentsMargins(0, 0, 0, 0)
        adv_tl.setSpacing(6)
        self.advisor_icon = QLabel()
        self.advisor_icon.setFixedSize(16, 16)
        self.advisor_title_lbl = QLabel()
        self.advisor_title_lbl.setObjectName("sectionTitle")
        self.advisor_title_lbl.setWordWrap(True)
        adv_tl.addWidget(self.advisor_icon)
        adv_tl.addWidget(self.advisor_title_lbl, 1)
        self.advisor_sub_lbl = QLabel()
        self.advisor_sub_lbl.setObjectName("kpiSub")
        self.advisor_sub_lbl.setWordWrap(True)
        adv_hdr.addWidget(adv_title_w)

        self.advisor_gen_btn = QPushButton()
        self.advisor_gen_btn.setProperty("variant", "primary")
        self.advisor_gen_btn.setIconSize(QSize(14, 14))
        self.advisor_gen_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.advisor_gen_btn.clicked.connect(self.advisor_requested.emit)
        self.advisor_cancel_btn = QPushButton()
        self.advisor_cancel_btn.setIconSize(QSize(13, 13))
        self.advisor_cancel_btn.setVisible(False)
        self.advisor_cancel_btn.clicked.connect(self.advisor_cancel_requested.emit)
        self.advisor_copy_btn = QPushButton()
        self.advisor_copy_btn.setIconSize(QSize(13, 13))
        self.advisor_copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.advisor_copy_btn.clicked.connect(
            lambda: self.copy_text_requested.emit(self.advisor_out.toPlainText())
        )
        adv_hdr.addWidget(self.advisor_gen_btn)
        adv_hdr.addWidget(self.advisor_cancel_btn)
        adv_hdr.addWidget(self.advisor_copy_btn)
        adv_lay.addLayout(adv_hdr)
        adv_lay.addWidget(self.advisor_sub_lbl)

        self.advisor_out = QPlainTextEdit()
        self.advisor_out.setObjectName("aiOutput")
        self.advisor_out.setReadOnly(True)
        self.advisor_out.setMinimumHeight(88)
        self.advisor_out.setMaximumHeight(175)
        adv_lay.addWidget(self.advisor_out)
        lay.addWidget(advisor_card)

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
        splitter.setMinimumWidth(0)

        issues_card = QFrame()
        issues_card.setProperty("card", True)
        issues_card.setMinimumWidth(0)
        ic_lay = QVBoxLayout(issues_card)
        ic_lay.setContentsMargins(14, 12, 14, 12)
        ic_lay.setSpacing(8)
        ic_hdr = QHBoxLayout()
        ic_hdr.setSpacing(7)
        self.top_issues_icon = QLabel()
        self.top_issues_icon.setFixedSize(16, 16)
        self.top_issues_lbl = QLabel()
        self.top_issues_lbl.setObjectName("sectionTitle")
        self.top_issues_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        ic_hdr.addWidget(self.top_issues_icon)
        ic_hdr.addWidget(self.top_issues_lbl, 1)
        ic_lay.addLayout(ic_hdr)

        self.top_issues_table = QTableWidget()
        self.top_issues_table.setMinimumWidth(0)
        self._configure_table(self.top_issues_table, ["", "", "", "", ""], row_height=34)
        self.top_issues_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.top_issues_table.cellDoubleClicked.connect(self._on_top_issue_double_click)
        ic_lay.addWidget(self.top_issues_table, 1)

        upd_card = QFrame()
        upd_card.setProperty("card", True)
        upd_card.setMinimumWidth(0)
        uc_lay = QVBoxLayout(upd_card)
        uc_lay.setContentsMargins(14, 12, 14, 12)
        uc_lay.setSpacing(8)
        uc_hdr = QHBoxLayout()
        uc_hdr.setSpacing(7)
        self.recent_upd_icon = QLabel()
        self.recent_upd_icon.setFixedSize(16, 16)
        self.recent_upd_lbl = QLabel()
        self.recent_upd_lbl.setObjectName("sectionTitle")
        self.recent_upd_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        uc_hdr.addWidget(self.recent_upd_icon)
        uc_hdr.addWidget(self.recent_upd_lbl, 1)
        self.view_all_upd_btn = QPushButton()
        self.view_all_upd_btn.setFlat(True)
        self.view_all_upd_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.view_all_upd_btn.setStyleSheet("font-size: 11px; font-weight: 600;")
        self.view_all_upd_btn.clicked.connect(lambda: self.switch_view_requested.emit(3))
        uc_hdr.addWidget(self.view_all_upd_btn)
        uc_lay.addLayout(uc_hdr)

        self.updates_table = QTableWidget()
        self.updates_table.setMinimumWidth(0)
        self._configure_table(self.updates_table, ["", "", ""], row_height=34)
        self.updates_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        uc_lay.addWidget(self.updates_table, 1)

        splitter.addWidget(issues_card)
        splitter.addWidget(upd_card)
        splitter.setSizes([700, 380])
        lay.addWidget(splitter, 1)

        # Compact Recent App Crashes (WER) + Module Detective Card
        self.wer_card = QFrame()
        self.wer_card.setProperty("card", True)
        self.wer_card.setMinimumWidth(0)
        wc_lay = QVBoxLayout(self.wer_card)
        wc_lay.setContentsMargins(14, 10, 14, 12)
        wc_lay.setSpacing(6)
        self.wer_hdr_lbl = QLabel()
        self.wer_hdr_lbl.setObjectName("sectionTitle")
        wc_lay.addWidget(self.wer_hdr_lbl)
        self.wer_table = QTableWidget()
        self.wer_table.setMinimumWidth(0)
        self._configure_table(self.wer_table, ["", "", "", "", "", ""], row_height=30)
        self.wer_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.wer_table.setMinimumHeight(96)
        self.wer_table.setMaximumHeight(180)
        wc_lay.addWidget(self.wer_table)
        self.wer_fixes_container = QWidget()
        self.wer_fixes_layout = FlowLayout(self.wer_fixes_container, margin=0, h_spacing=8, v_spacing=6)
        self.wer_fixes_container.setVisible(False)
        wc_lay.addWidget(self.wer_fixes_container)
        self.wer_card.setVisible(False)
        lay.addWidget(self.wer_card)

        scroll.setWidget(page)
        outer.addWidget(scroll)

    def _style_kpi_icon(self, lbl: QLabel, icon_name: str, fg: str, bg: str) -> None:
        lbl.setPixmap(make_pixmap(icon_name, fg, 16))
        lbl.setStyleSheet(f"background-color: {bg}; border-radius: 8px;")

    def _sev_color(self, severity: str) -> QColor:
        p = get_palette(self._theme)
        return QColor(p.get(severity, p["low"]))

    def _sev_tint(self, severity: str) -> QColor:
        p = get_palette(self._theme)
        return QColor(p.get(f"{severity}_soft", p["accent_soft"]))

    def _make_sev_item(self, label: str, severity: str) -> QTableWidgetItem:
        item = QTableWidgetItem(label)
        item.setForeground(self._sev_color(severity))
        item.setBackground(self._sev_tint(severity))
        item.setFont(self._bold_font)
        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        return item

    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        self.chart.set_theme(get_palette(self._theme))
        self.timeline_widget.apply_theme(self._theme)

    def refresh_icons(self, health_status: str | None = None, is_cloud: bool = False) -> None:
        p = get_palette(self._theme)
        primary = p.get("primary", p["accent"])
        health_fg = p["healthy"]
        health_bg = p.get("healthy_soft", p["accent_soft"])
        if health_status == "attention":
            health_fg = p["warning"]
            health_bg = p.get("medium_soft", p["accent_soft"])
        elif health_status == "critical":
            health_fg = p["critical"]
            health_bg = p.get("critical_soft", p["accent_soft"])

        self._style_kpi_icon(self.kpi_health_icon, "heart", health_fg, health_bg)
        self._style_kpi_icon(self.kpi_crit_icon, "alert", p["critical"], p.get("critical_soft", p["accent_soft"]))
        self._style_kpi_icon(self.kpi_act_icon, "shield", p["high"], p.get("high_soft", p["accent_soft"]))
        self._style_kpi_icon(self.kpi_upd_icon, "link", p["accent"], p["accent_soft"])

        self.top_issues_icon.setPixmap(make_pixmap("alert", p["high"], 16))
        self.recent_upd_icon.setPixmap(make_pixmap("link", p["accent"], 16))
        self.inc_section_icon.setPixmap(make_pixmap("cluster", primary, 16))
        self.advisor_icon.setPixmap(make_pixmap("cloud" if is_cloud else "ai", primary, 16))
        self.advisor_gen_btn.setIcon(make_icon("ai", "#ffffff", 14))
        self.advisor_cancel_btn.setIcon(make_icon("x", p["text"], 13))
        self.advisor_copy_btn.setIcon(make_icon("copy", p["text"], 13))
        self.cert_btn.setIcon(make_icon("export", p["accent"], 14))
        self.sec_banner_icon.setPixmap(make_pixmap("shield", p["banner_border"], 18))
        self.sec_banner_dismiss_btn.setIcon(make_icon("x", p["banner_text"], 14))

    def retranslate_ui(self) -> None:
        tr = self._tr
        self.kpi_health_lbl.setText(tr.t("kpi.health_score"))
        self.kpi_crit_lbl.setText(tr.t("kpi.critical_bsod"))
        self.kpi_act_lbl.setText(tr.t("kpi.actionable"))
        self.kpi_upd_lbl.setText(tr.t("kpi.updates"))
        self.health_breakdown_lbl.setText(tr.t("health.breakdown_title"))
        self.cert_btn.setText(tr.t("cert.btn_short"))
        self.cert_png_act.setText(tr.t("cert.menu_png"))
        self.cert_pdf_act.setText(tr.t("cert.menu_pdf"))
        for cat_key, (name_lbl, _s, _b, _sub) in self._cat_widgets.items():
            name_lbl.setText(tr.t(f"health.cat_{cat_key}"))
        self.timeline_widget.retranslate_ui()
        self.inc_section_lbl.setText(tr.t("inc.section_title"))
        self.advisor_title_lbl.setText(tr.t("advisor.title"))
        self.advisor_sub_lbl.setText(tr.t("advisor.subtitle"))
        self.advisor_gen_btn.setText(tr.t("advisor.generate"))
        self.advisor_cancel_btn.setText(tr.t("ai.cancel_btn"))
        self.advisor_copy_btn.setText(tr.t("advisor.copy"))
        self.advisor_out.setPlaceholderText(tr.t("advisor.placeholder"))
        self.sec_banner_view_btn.setText(tr.t("upd.sec_banner_btn"))
        self.sec_banner_dismiss_btn.setToolTip(tr.t("uac.dismiss"))
        self.top_issues_lbl.setText(tr.t("overview.top_issues"))
        self.recent_upd_lbl.setText(tr.t("overview.recent_updates"))
        self.view_all_upd_btn.setText(tr.t("upd.view_all"))
        self.top_issues_table.setHorizontalHeaderLabels([
            tr.t("col.severity"),
            tr.t("col.count"),
            tr.t("col.event_id"),
            tr.t("col.title"),
            tr.t("col.last_seen"),
        ])
        self.updates_table.setHorizontalHeaderLabels([
            tr.t("col.kb"),
            tr.t("col.description"),
            tr.t("col.installed_on"),
        ])
        self.chart.set_labels(
            tr.t("chart.title"),
            tr.t("chart.critical"),
            tr.t("chart.error"),
            tr.t("chart.warning"),
            tr.t("chart.empty"),
        )
        self.wer_hdr_lbl.setText(tr.t("wer.section_title"))
        self.wer_table.setHorizontalHeaderLabels([
            tr.t("wer.col_app"),
            tr.t("wer.col_module"),
            tr.t("wer.col_code"),
            tr.t("wer.col_count"),
            tr.t("wer.col_last_seen"),
            tr.t("mod.col_hint"),
        ])

    def _on_timeline_item_clicked(self, target_tab: int, target_key: str) -> None:
        self.timeline_item_requested.emit(int(target_tab), str(target_key or ""))

    def set_network_resets(self, network_resets: list | None) -> None:
        self._network_resets = list(network_resets or [])
        if self._last_report is not None:
            self.timeline_widget.set_data(self._last_report, network_resets=self._network_resets)

    def _pick_diag_text(self, diag: ModuleDiagnosis) -> tuple[str, str]:
        lang = str(getattr(self._tr, "language", "en") or "en").lower()
        if lang == "tr":
            return diag.summary_tr or diag.summary_en, diag.tip_tr or diag.tip_en
        if lang == "es":
            return diag.summary_es or diag.summary_en, diag.tip_es or diag.tip_en
        return diag.summary_en, diag.tip_en

    def update_security_banner(self, pending: list[PendingUpdate], dismissed: bool) -> None:
        sec_pending = [x for x in pending if x.category == "security"]
        if sec_pending and not dismissed:
            self.sec_banner_lbl.setText(self._tr.t("upd.sec_banner_text", count=len(sec_pending)))
            self.sec_banner.setVisible(True)
        else:
            self.sec_banner.setVisible(False)

    def render_report(
        self,
        rep: AnalysisReport,
        hide_noise: bool,
        is_cloud: bool = False,
        network_resets: list | None = None,
    ) -> None:
        self._last_report = rep
        if network_resets is not None:
            self._network_resets = list(network_resets)
        self.timeline_widget.set_data(rep, network_resets=self._network_resets)
        tr = self._tr
        p = get_palette(self._theme)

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
            sub_lbl.setText(
                tr.t("health.cat_issues", count=ch.issue_count) if ch.issue_count > 0 else tr.t("health.cat_clean")
            )

        self.refresh_icons(rep.health_status, is_cloud=is_cloud)

        trends = compute_daily_trends(
            rep.raw_events,
            days=rep.days,
            hide_noise=hide_noise,
            noise_keys=rep.noise_keys,
        )
        self.chart.set_data(trends)

        link_icon = make_icon("link", p["warning"], 15)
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

        self.updates_table.setRowCount(len(rep.hotfixes))
        for row, hf in enumerate(rep.hotfixes):
            kb_item = QTableWidgetItem(hf.hotfix_id)
            kb_item.setFont(self._mono_font)
            kb_item.setForeground(QColor(p["accent"]))
            desc_item = QTableWidgetItem(translate_update_title(hf.description, tr.language))
            dt_str = hf.installed_on.strftime("%Y-%m-%d") if hf.installed_on else "N/A"
            dt_item = QTableWidgetItem(dt_str)
            dt_item.setForeground(QColor(p["text_muted"]))
            self.updates_table.setItem(row, 0, kb_item)
            self.updates_table.setItem(row, 1, desc_item)
            self.updates_table.setItem(row, 2, dt_item)
        self.updates_table.resizeColumnsToContents()
        self.updates_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)

        self._render_incidents(rep.incidents)

        wer_list = getattr(rep, "app_crashes", None) or []
        while self.wer_fixes_layout.count():
            child = self.wer_fixes_layout.takeAt(0)
            if child is not None and child.widget() is not None:
                w = child.widget()
                w.hide()
                w.setParent(None)
                w.deleteLater()
        self.wer_fixes_container.setVisible(False)

        if not wer_list:
            self.wer_card.setVisible(False)
        else:
            self.wer_card.setVisible(True)
            self.wer_table.setRowCount(len(wer_list[:6]))
            shell_tag = tr.t("wer.shell_tag")
            seen_winget_ids: list[tuple[str, str]] = []
            for row, c in enumerate(wer_list[:6]):
                diag = analyze_crash_module(c.faulting_module, c.exception_code or "", c.app_name)
                summary_txt, tip_txt = self._pick_diag_text(diag)
                full_tip = f"{tr.t('mod.hint_prefix')} {summary_txt}\n{tip_txt}" if tip_txt else summary_txt

                app_txt = f"{c.app_name} {shell_tag}" if c.is_system_shell else c.app_name
                app_i = QTableWidgetItem(app_txt)
                app_i.setFont(self._bold_font if c.is_system_shell else self._mono_font)
                if c.is_system_shell:
                    app_i.setForeground(QColor(p["warning"]))
                mod_i = QTableWidgetItem(c.faulting_module)
                mod_i.setFont(self._mono_font)
                mod_i.setToolTip(full_tip)
                code_i = QTableWidgetItem(c.exception_code or "—")
                code_i.setFont(self._mono_font)
                code_i.setToolTip(full_tip)
                cnt_i = QTableWidgetItem(str(c.crash_count))
                cnt_i.setFont(self._mono_font)
                cnt_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                ts_i = QTableWidgetItem(c.last_seen.strftime("%Y-%m-%d %H:%M"))
                ts_i.setForeground(QColor(p["text_muted"]))

                hint_i = QTableWidgetItem(summary_txt)
                hint_i.setToolTip(full_tip)
                if diag.severity == "critical":
                    hint_i.setForeground(QColor(p["critical"]))
                elif diag.severity == "warning":
                    hint_i.setForeground(QColor(p["warning"]))
                else:
                    hint_i.setForeground(QColor(p["text_muted"]))

                self.wer_table.setItem(row, 0, app_i)
                self.wer_table.setItem(row, 1, mod_i)
                self.wer_table.setItem(row, 2, code_i)
                self.wer_table.setItem(row, 3, cnt_i)
                self.wer_table.setItem(row, 4, ts_i)
                self.wer_table.setItem(row, 5, hint_i)

                if diag.app_center_winget_id and all(wid != diag.app_center_winget_id for wid, _ in seen_winget_ids):
                    seen_winget_ids.append((diag.app_center_winget_id, c.faulting_module))

            self.wer_table.resizeColumnsToContents()
            self.wer_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)

            if seen_winget_ids:
                for winget_id, mod_name in seen_winget_ids[:3]:
                    fix_btn = QPushButton(f"{tr.t('mod.btn_app_center')}: {mod_name}")
                    fix_btn.setToolTip(winget_id)
                    fix_btn.setProperty("variant", "primary")
                    fix_btn.setCursor(Qt.CursorShape.PointingHandCursor)
                    fix_btn.setIcon(make_icon("app_center", "#ffffff", 13))
                    fix_btn.setIconSize(QSize(13, 13))
                    fix_btn.clicked.connect(lambda _=False, wid=winget_id: self._on_open_app_center_fix(wid))
                    self.wer_fixes_layout.addWidget(fix_btn)
                self.wer_fixes_container.setVisible(True)

    def _on_open_app_center_fix(self, winget_id: str) -> None:
        self.open_app_center_requested.emit(winget_id)
        self.switch_view_requested.emit(8)

    def _render_incidents(self, incidents: list[CorrelatedIncident]) -> None:
        while self.inc_rows_container.count():
            item = self.inc_rows_container.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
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
            row_f.setMinimumWidth(0)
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
            t_lbl.setWordWrap(True)
            t_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            sub_lbl = QLabel(
                f"{inc.affected_hardware}  •  {tr.t('inc.related_events')}: {inc.related_event_count}  •  "
                f"{tr.t('inc.probable_cause')}: {tr.pick(inc.probable_cause)}"
            )
            sub_lbl.setStyleSheet(f"color:{p['text_muted']}; font-size:11px; border:none;")
            sub_lbl.setWordWrap(True)
            sub_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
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
            btn.clicked.connect(lambda _=False, target=inc: self.incident_selected.emit(target))
            rl.addWidget(btn, 0, Qt.AlignmentFlag.AlignVCenter)

            self.inc_rows_container.addWidget(row_f)

    def _on_top_issue_double_click(self, row: int, _col: int) -> None:
        item = self.top_issues_table.item(row, 3)
        if item:
            fid = item.data(Qt.ItemDataRole.UserRole)
            if fid:
                self.top_issue_selected.emit(str(fid))

    def set_advisor_busy(self, busy: bool) -> None:
        self.advisor_gen_btn.setEnabled(not busy)
        self.advisor_cancel_btn.setVisible(busy)

    def set_advisor_text(self, text: str) -> None:
        self.advisor_out.setPlainText(text)
