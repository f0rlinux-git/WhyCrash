"""Unified Windows Updates tab: category filtering, before/after impact analysis, and pending update checks."""

from __future__ import annotations

import html
import os
import sys

from PyQt6.QtCore import QSize, Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QColor, QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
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
    QVBoxLayout,
    QWidget,
)

from core.i18n import Translator
from core.update_analyzer import PendingUpdate, UpdateEntry, translate_update_title
from core.utils import format_bytes
from ui.icons import make_icon, make_pixmap
from ui.styles import FlowLayout, get_palette


class UpdatesTabWidget(QWidget):
    """Displays Windows Update history, impact comparison, and optional pending update checks."""

    check_pending_requested = pyqtSignal()

    def __init__(self, translator: Translator, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = theme
        self._entries: list[UpdateEntry] = []
        self._filtered: list[UpdateEntry] = []
        self._pending: list[PendingUpdate] = []
        self._selected: UpdateEntry | None = None
        self._mono_font = QFont("Consolas", 10)
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)
        self._build_ui()

    def _build_ui(self) -> None:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        # Top KPI Summary + Actions Bar (responsive wrap)
        top_card = QFrame()
        top_card.setObjectName("filterBar")
        tl = FlowLayout(top_card, margin=10, h_spacing=8, v_spacing=6)

        self.kpi_installed_lbl = QLabel("—")
        self.kpi_security_lbl = QLabel("—")
        self.kpi_driver_lbl = QLabel("—")
        self.kpi_regression_lbl = QLabel("—")
        for lbl in (
            self.kpi_installed_lbl,
            self.kpi_security_lbl,
            self.kpi_driver_lbl,
            self.kpi_regression_lbl,
        ):
            lbl.setStyleSheet("font-size: 12px; font-weight: 600; padding: 3px 9px; border-radius: 8px;")
            tl.addWidget(lbl)

        self.check_pending_btn = QPushButton()
        self.check_pending_btn.setProperty("variant", "primary")
        self.check_pending_btn.setIconSize(QSize(15, 15))
        self.check_pending_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.check_pending_btn.clicked.connect(self.check_pending_requested.emit)
        tl.addWidget(self.check_pending_btn)

        self.open_wu_btn = QPushButton()
        self.open_wu_btn.setIconSize(QSize(15, 15))
        self.open_wu_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_wu_btn.clicked.connect(self._open_windows_update)
        tl.addWidget(self.open_wu_btn)
        lay.addWidget(top_card)

        # Pending Updates Panel (visible once checked)
        self.pending_panel = QFrame()
        self.pending_panel.setProperty("card", True)
        pl = QVBoxLayout(self.pending_panel)
        pl.setContentsMargins(14, 10, 14, 10)
        pl.setSpacing(6)
        ph = FlowLayout(margin=0, h_spacing=8, v_spacing=4)
        self.pending_icon = QLabel()
        self.pending_icon.setFixedSize(16, 16)
        self.pending_title_lbl = QLabel()
        self.pending_title_lbl.setObjectName("sectionTitle")
        self.pending_status_lbl = QLabel()
        self.pending_status_lbl.setObjectName("kpiSub")
        self.pending_status_lbl.setWordWrap(True)
        self.pending_status_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        ph.addWidget(self.pending_icon)
        ph.addWidget(self.pending_title_lbl)
        ph.addWidget(self.pending_status_lbl)
        pl.addLayout(ph)

        self.pending_list_lbl = QLabel()
        self.pending_list_lbl.setWordWrap(True)
        self.pending_list_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.pending_list_lbl.setTextFormat(Qt.TextFormat.RichText)
        pl.addWidget(self.pending_list_lbl)
        self.pending_panel.setVisible(False)
        lay.addWidget(self.pending_panel)

        # Filter Bar (responsive wrap)
        fbar = QFrame()
        fbar.setObjectName("filterBar")
        fl = FlowLayout(fbar, margin=8, h_spacing=8, v_spacing=6)

        self.search_icon = QLabel()
        self.search_icon.setFixedSize(16, 16)
        fl.addWidget(self.search_icon)

        self.search_edit = QLineEdit()
        self.search_edit.setMinimumWidth(140)
        self.search_edit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._apply_filters)
        fl.addWidget(self.search_edit)

        self.cat_filter = QComboBox()
        self.cat_filter.setMinimumWidth(115)
        self.cat_filter.currentIndexChanged.connect(self._apply_filters)
        fl.addWidget(self.cat_filter)

        self.impact_filter = QComboBox()
        self.impact_filter.setMinimumWidth(125)
        self.impact_filter.currentIndexChanged.connect(self._apply_filters)
        fl.addWidget(self.impact_filter)
        lay.addWidget(fbar)

        # Table + Impact Inspector Splitter
        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.table = QTableWidget()
        self.table.setMinimumWidth(0)
        self.table.setColumnCount(5)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(34)
        self.table.setWordWrap(False)
        self.table.setShowGrid(False)
        self.table.horizontalHeader().setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self.table.itemSelectionChanged.connect(self._on_selected)
        splitter.addWidget(self.table)

        # Impact Inspector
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

        hdr_card = QFrame()
        hdr_card.setProperty("card", True)
        hl = QVBoxLayout(hdr_card)
        hl.setContentsMargins(14, 12, 14, 12)
        hl.setSpacing(6)
        self.insp_cat_badge = QLabel()
        self.insp_cat_badge.setVisible(False)
        hl.addWidget(self.insp_cat_badge, 0, Qt.AlignmentFlag.AlignLeft)
        self.insp_title_lbl = QLabel()
        self.insp_title_lbl.setStyleSheet("font-size: 14px; font-weight: 700;")
        self.insp_title_lbl.setWordWrap(True)
        hl.addWidget(self.insp_title_lbl)
        self.insp_meta_lbl = QLabel()
        self.insp_meta_lbl.setWordWrap(True)
        self.insp_meta_lbl.setTextFormat(Qt.TextFormat.RichText)
        hl.addWidget(self.insp_meta_lbl)
        il.addWidget(hdr_card)

        # Before vs After 72h Impact Card
        imp_card = QFrame()
        imp_card.setProperty("card", True)
        iml = QVBoxLayout(imp_card)
        iml.setContentsMargins(14, 12, 14, 12)
        iml.setSpacing(8)
        self.insp_impact_hdr = QLabel()
        self.insp_impact_hdr.setObjectName("sectionTitle")
        iml.addWidget(self.insp_impact_hdr)

        ba_row = QHBoxLayout()
        ba_row.setSpacing(10)
        self.before_box = QFrame()
        self.before_box.setObjectName("codeCard")
        bbl = QVBoxLayout(self.before_box)
        bbl.setContentsMargins(10, 8, 10, 8)
        self.before_lbl = QLabel()
        self.before_lbl.setObjectName("kpiSub")
        self.before_val = QLabel("—")
        self.before_val.setStyleSheet("font-size: 20px; font-weight: 700;")
        bbl.addWidget(self.before_lbl)
        bbl.addWidget(self.before_val)

        self.after_box = QFrame()
        self.after_box.setObjectName("codeCard")
        abl = QVBoxLayout(self.after_box)
        abl.setContentsMargins(10, 8, 10, 8)
        self.after_lbl = QLabel()
        self.after_lbl.setObjectName("kpiSub")
        self.after_val = QLabel("—")
        self.after_val.setStyleSheet("font-size: 20px; font-weight: 700;")
        abl.addWidget(self.after_lbl)
        abl.addWidget(self.after_val)

        ba_row.addWidget(self.before_box, 1)
        ba_row.addWidget(self.after_box, 1)
        iml.addLayout(ba_row)

        self.impact_note_lbl = QLabel()
        self.impact_note_lbl.setWordWrap(True)
        self.impact_note_lbl.setObjectName("kpiSub")
        iml.addWidget(self.impact_note_lbl)
        il.addWidget(imp_card)

        # Resolved Issues Card
        res_card = QFrame()
        res_card.setProperty("card", True)
        rl = QVBoxLayout(res_card)
        rl.setContentsMargins(14, 12, 14, 12)
        rl.setSpacing(6)
        self.resolved_hdr = QLabel()
        self.resolved_hdr.setObjectName("sectionTitle")
        self.resolved_body = QLabel("—")
        self.resolved_body.setWordWrap(True)
        rl.addWidget(self.resolved_hdr)
        rl.addWidget(self.resolved_body)
        il.addWidget(res_card)

        # New Issues After Update Card
        new_card = QFrame()
        new_card.setProperty("card", True)
        nl = QVBoxLayout(new_card)
        nl.setContentsMargins(14, 12, 14, 12)
        nl.setSpacing(6)
        self.new_hdr = QLabel()
        self.new_hdr.setObjectName("sectionTitle")
        self.new_body = QLabel("—")
        self.new_body.setWordWrap(True)
        nl.addWidget(self.new_hdr)
        nl.addWidget(self.new_body)
        il.addWidget(new_card)

        il.addStretch(1)
        scroll.setWidget(insp)
        splitter.addWidget(scroll)
        splitter.setSizes([660, 400])
        lay.addWidget(splitter, 1)

    def _open_windows_update(self) -> None:
        if sys.platform == "win32":
            try:
                os.startfile("ms-settings:windowsupdate")  # type: ignore[attr-defined]
                return
            except OSError:
                pass
        QDesktopServices.openUrl(QUrl("https://support.microsoft.com/windows"))

    def set_entries(self, entries: list[UpdateEntry]) -> None:
        self._entries = list(entries)
        self._refresh_summary_pills()
        self._apply_filters()

    def set_pending_checking(self, checking: bool) -> None:
        self.check_pending_btn.setEnabled(not checking)
        self.check_pending_btn.setText(
            self._tr.t("upd.checking_pending" if checking else "upd.check_pending")
        )
        if checking:
            self.pending_panel.setVisible(True)
            self.pending_status_lbl.setText(self._tr.t("upd.checking_pending"))

    def clear_pending_results(self) -> None:
        self.set_pending_checking(False)
        self._pending = []
        self.pending_status_lbl.setText("")
        self.pending_list_lbl.setText("")
        self.pending_panel.setVisible(False)

    def set_pending_results(self, pending: list[PendingUpdate], error: str = "") -> None:
        self.set_pending_checking(False)
        self._pending = list(pending)
        p = get_palette(self._theme)
        tr = self._tr
        self.pending_panel.setVisible(True)
        if error:
            self.pending_status_lbl.setText(tr.t("upd.pending_failed", error=error))
            self.pending_list_lbl.setText("")
            return
        if not pending:
            self.pending_status_lbl.setText(tr.t("upd.pending_none"))
            self.pending_list_lbl.setText("")
            return
        sec_cnt = sum(1 for u in pending if u.category == "security")
        self.pending_status_lbl.setText(
            tr.t("upd.pending_found", count=len(pending), security=sec_cnt)
        )
        lines: list[str] = []
        for u in pending[:12]:
            cat_col = self._cat_color(u.category)
            sz_txt = f" ({format_bytes(u.size_bytes)})" if u.size_bytes > 0 else ""
            kb_txt = f" <code>{html.escape(u.kb_id)}</code>" if u.kb_id else ""
            disp_title = translate_update_title(u.title, tr.language)
            lines.append(
                f"<div style='margin:2px 0;'>"
                f"<span style='color:{cat_col}; font-weight:700;'>[{html.escape(tr.t('upd.cat_' + u.category).upper())}]</span> "
                f"{html.escape(disp_title)}{kb_txt}<span style='color:{p['text_muted']};'>{html.escape(sz_txt)}</span></div>"
            )
        self.pending_list_lbl.setText("".join(lines))

    def _cat_color(self, cat: str) -> str:
        p = get_palette(self._theme)
        return {
            "security": p["critical"],
            "driver": p["accent"],
            "optional": p["warning"],
            "normal": p["primary"],
        }.get(cat, p["text_muted"])

    def _refresh_summary_pills(self) -> None:
        p = get_palette(self._theme)
        tr = self._tr
        total = len(self._entries)
        sec = sum(1 for u in self._entries if u.category == "security")
        drv = sum(1 for u in self._entries if u.category == "driver")
        reg = sum(1 for u in self._entries if u.has_enough_window and u.after_error_count > u.before_error_count)

        self.kpi_installed_lbl.setText(f"{tr.t('upd.stat_installed')}: {total}")
        self.kpi_installed_lbl.setStyleSheet(
            f"background:{p['card_alt']}; color:{p['text']}; border:1px solid {p['border']}; border-radius:8px; padding:3px 10px; font-size:12px; font-weight:600;"
        )
        self.kpi_security_lbl.setText(f"{tr.t('upd.cat_security')}: {sec}")
        self.kpi_security_lbl.setStyleSheet(
            f"background:{p['critical_soft']}; color:{p['critical']}; border-radius:8px; padding:3px 10px; font-size:12px; font-weight:600;"
        )
        self.kpi_driver_lbl.setText(f"{tr.t('upd.cat_driver')}: {drv}")
        self.kpi_driver_lbl.setStyleSheet(
            f"background:{p['accent_soft']}; color:{p['accent']}; border-radius:8px; padding:3px 10px; font-size:12px; font-weight:600;"
        )
        self.kpi_regression_lbl.setText(f"{tr.t('upd.stat_regressions')}: {reg}")
        reg_bg = p["high_soft"] if reg > 0 else p["healthy_soft"]
        reg_fg = p["high"] if reg > 0 else p["healthy"]
        self.kpi_regression_lbl.setStyleSheet(
            f"background:{reg_bg}; color:{reg_fg}; border-radius:8px; padding:3px 10px; font-size:12px; font-weight:600;"
        )

    def _apply_filters(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)
        query = self.search_edit.text().strip().lower()
        cat = self.cat_filter.currentData() or "all"
        imp = self.impact_filter.currentData() or "all"

        filtered: list[UpdateEntry] = []
        for u in self._entries:
            if cat != "all" and u.category != cat:
                continue
            if imp == "with_data" and not u.has_enough_window:
                continue
            if imp == "regressions" and not (u.has_enough_window and u.after_error_count > u.before_error_count):
                continue
            if query:
                disp_q = translate_update_title(u.title, tr.language)
                if query not in f"{u.title} {disp_q} {u.kb_id} {u.category}".lower():
                    continue
            filtered.append(u)

        self._filtered = filtered
        self.table.blockSignals(True)
        self.table.setRowCount(len(filtered))
        for row, u in enumerate(filtered):
            dt_str = u.installed_on.strftime("%Y-%m-%d") if u.installed_on else "N/A"
            dt_item = QTableWidgetItem(dt_str)
            dt_item.setForeground(QColor(p["text_muted"]))

            kb_item = QTableWidgetItem(u.kb_id or "—")
            kb_item.setFont(self._mono_font)
            kb_item.setForeground(QColor(p["accent"] if u.kb_id else p["text_muted"]))

            cat_item = QTableWidgetItem(tr.t(f"upd.cat_{u.category}"))
            cat_item.setForeground(QColor(self._cat_color(u.category)))
            cat_item.setFont(self._bold_font)
            cat_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            disp_title = translate_update_title(u.title, tr.language)
            title_item = QTableWidgetItem(disp_title)
            title_item.setToolTip(disp_title)

            if u.has_enough_window:
                delta = u.after_error_count - u.before_error_count
                arrow_txt = f"{u.before_error_count} → {u.after_error_count}"
                imp_item = QTableWidgetItem(arrow_txt)
                imp_item.setFont(self._mono_font)
                imp_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if delta > 0:
                    imp_item.setForeground(QColor(p["high"]))
                elif delta < 0:
                    imp_item.setForeground(QColor(p["healthy"]))
                else:
                    imp_item.setForeground(QColor(p["text_muted"]))
            else:
                imp_item = QTableWidgetItem("—")
                imp_item.setForeground(QColor(p["text_muted"]))
                imp_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            self.table.setItem(row, 0, dt_item)
            self.table.setItem(row, 1, kb_item)
            self.table.setItem(row, 2, cat_item)
            self.table.setItem(row, 3, title_item)
            self.table.setItem(row, 4, imp_item)

        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.blockSignals(False)

        if filtered:
            self.table.selectRow(0)
            self._show_detail(filtered[0])
        else:
            self._selected = None
            self.insp_cat_badge.setVisible(False)
            self.insp_title_lbl.setText(tr.t("overview.no_updates"))
            self.insp_meta_lbl.setText("")
            self.before_val.setText("—")
            self.after_val.setText("—")
            self.impact_note_lbl.setText("")
            self.resolved_body.setText("—")
            self.new_body.setText("—")

    def _on_selected(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._filtered):
            self._show_detail(self._filtered[idx])

    def _show_detail(self, u: UpdateEntry) -> None:
        self._selected = u
        tr = self._tr
        p = get_palette(self._theme)

        ccol = self._cat_color(u.category)
        self.insp_cat_badge.setVisible(True)
        self.insp_cat_badge.setText(tr.t(f"upd.cat_{u.category}").upper())
        self.insp_cat_badge.setStyleSheet(
            f"background:{p['card_alt']}; color:{ccol}; border:1px solid {ccol}; "
            "border-radius:10px; padding:3px 10px; font-size:11px; font-weight:700;"
        )
        self.insp_title_lbl.setText(translate_update_title(u.title, tr.language))
        dt_str = u.installed_on.strftime("%Y-%m-%d %H:%M") if u.installed_on else "N/A"
        chips = [
            (tr.t("col.kb"), u.kb_id or "—"),
            (tr.t("col.installed_on"), dt_str),
            (tr.t("upd.source"), u.source),
            (tr.t("report.status"), u.result_status),
        ]
        self.insp_meta_lbl.setText(
            " ".join(
                f"<span style='background:{p['input_bg']}; border:1px solid {p['border']}; "
                f"border-radius:5px; padding:1px 6px; color:{p['text_muted']}; font-size:11px;'>"
                f"{html.escape(k)}: <b style='color:{p['text']};'>{html.escape(v)}</b></span>"
                for k, v in chips
            )
        )

        if u.has_enough_window:
            self.before_val.setText(str(u.before_error_count))
            self.after_val.setText(str(u.after_error_count))
            delta = u.after_error_count - u.before_error_count
            if delta > 0:
                self.after_val.setStyleSheet(f"color: {p['high']}; font-size: 20px; font-weight: 700;")
                self.impact_note_lbl.setText(tr.t("upd.impact_worse", delta=delta))
            elif delta < 0:
                self.after_val.setStyleSheet(f"color: {p['healthy']}; font-size: 20px; font-weight: 700;")
                self.impact_note_lbl.setText(tr.t("upd.impact_better", delta=abs(delta)))
            else:
                self.after_val.setStyleSheet(f"color: {p['text']}; font-size: 20px; font-weight: 700;")
                self.impact_note_lbl.setText(tr.t("upd.impact_neutral"))

            self.resolved_body.setText(
                "\n".join(f"•  {x}" for x in u.resolved_issues) if u.resolved_issues else tr.t("upd.none_list")
            )
            self.new_body.setText(
                "\n".join(f"•  {x}" for x in u.new_issues) if u.new_issues else tr.t("upd.none_list")
            )
        else:
            self.before_val.setText("—")
            self.after_val.setText("—")
            self.after_val.setStyleSheet(f"color: {p['text_muted']}; font-size: 20px; font-weight: 700;")
            self.impact_note_lbl.setText(tr.t("upd.outside_window"))
            self.resolved_body.setText("—")
            self.new_body.setText("—")

    def apply_theme(self, theme: str) -> None:
        self._theme = theme
        p = get_palette(theme)
        self.search_icon.setPixmap(make_pixmap("search", p["text_muted"], 15))
        self.pending_icon.setPixmap(make_pixmap("alert", p["warning"], 16))
        self.check_pending_btn.setIcon(make_icon("update", "#ffffff", 15))
        self.open_wu_btn.setIcon(make_icon("external_link", p["text"], 15))
        self._refresh_summary_pills()
        self._apply_filters()

    def retranslate_ui(self) -> None:
        tr = self._tr
        self.check_pending_btn.setText(tr.t("upd.check_pending"))
        self.open_wu_btn.setText(tr.t("upd.open_settings"))
        self.pending_title_lbl.setText(tr.t("upd.pending_title"))
        self.search_edit.setPlaceholderText(tr.t("upd.search_placeholder"))

        prev_cat = self.cat_filter.currentData()
        self.cat_filter.blockSignals(True)
        self.cat_filter.clear()
        self.cat_filter.addItem(tr.t("upd.cat_all"), "all")
        for ck in ("security", "driver", "normal", "optional"):
            self.cat_filter.addItem(tr.t(f"upd.cat_{ck}"), ck)
        self.cat_filter.setCurrentIndex(max(0, self.cat_filter.findData(prev_cat)))
        self.cat_filter.blockSignals(False)

        prev_imp = self.impact_filter.currentData()
        self.impact_filter.blockSignals(True)
        self.impact_filter.clear()
        self.impact_filter.addItem(tr.t("upd.imp_all"), "all")
        self.impact_filter.addItem(tr.t("upd.imp_with_data"), "with_data")
        self.impact_filter.addItem(tr.t("upd.imp_regressions"), "regressions")
        self.impact_filter.setCurrentIndex(max(0, self.impact_filter.findData(prev_imp)))
        self.impact_filter.blockSignals(False)

        self.table.setHorizontalHeaderLabels(
            [
                tr.t("col.installed_on"),
                tr.t("col.kb"),
                tr.t("report.category"),
                tr.t("col.description"),
                tr.t("upd.col_impact"),
            ]
        )
        self._refresh_summary_pills()
        self._apply_filters()
        if not self.pending_panel.isHidden():
            self.set_pending_results(self._pending)
        self.insp_impact_hdr.setText(tr.t("upd.impact_title"))
        self.before_lbl.setText(tr.t("upd.before_72h"))
        self.after_lbl.setText(tr.t("upd.after_72h"))
        self.resolved_hdr.setText(tr.t("upd.resolved_after"))
        self.new_hdr.setText(tr.t("upd.new_after"))
        self._refresh_summary_pills()
        self._apply_filters()
