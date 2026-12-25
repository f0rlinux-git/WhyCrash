"""Modal dialog displaying a correlated root-cause incident, its timeline, causes, and fixes."""

from __future__ import annotations

import html

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.i18n import Translator
from core.incident_engine import CorrelatedIncident
from core.local_ai import AIConfig, LocalAIWorker, build_incident_prompt
from core.repair_runner import get_repair_action, recommend_actions_for_incident
from core.utils import get_system_info
from ui.icons import make_icon, make_pixmap
from ui.styles import get_palette


class IncidentDetailDialog(QDialog):
    """Shows full correlated incident details with clickable timeline navigation and optional AI analysis."""

    navigate_to_finding = pyqtSignal(str, bool)  # (finding_id, is_dump)
    ai_note_generated = pyqtSignal(str, str)  # (cache_key, full_text)
    open_repair_tool_requested = pyqtSignal(str)  # (action_id)

    def __init__(
        self,
        incident: CorrelatedIncident,
        translator: Translator,
        theme: str = "dark",
        parent: QWidget | None = None,
        ai_config: AIConfig | None = None,
        anonymize: bool = True,
        hardware_summary: str = "",
        related_updates: list | None = None,
        related_drivers: list | None = None,
        cached_ai_note: str = "",
    ) -> None:
        super().__init__(parent)
        self._inc = incident
        self._tr = translator
        self._theme = theme
        self._ai_config = ai_config
        self._anonymize = anonymize
        self._hardware_summary = hardware_summary
        self._related_updates = related_updates or []
        self._related_drivers = related_drivers or []
        self._cached_ai_note = cached_ai_note
        self._ai_worker: LocalAIWorker | None = None
        self._ai_buffer: list[str] = []
        self._mono_font = QFont("Consolas", 10)
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)

        title = str(translator.pick(incident.title))
        self.setWindowTitle(f"{translator.t('inc.dialog_title')} — {title}")
        self.resize(860, 680)
        self.setMinimumSize(680, 500)
        self._build_ui()

    def _pill_style(self, fg: str, soft: str) -> str:
        return (
            f"background-color: {soft}; color: {fg}; border: 1px solid {fg}; "
            "border-radius: 10px; padding: 3px 10px; font-size: 11px; font-weight: 700;"
        )

    def _build_ui(self) -> None:
        p = get_palette(self._theme)
        tr = self._tr
        inc = self._inc

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 14)
        root.setSpacing(12)

        # Header Card
        hdr = QFrame()
        hdr.setProperty("card", True)
        hl = QVBoxLayout(hdr)
        hl.setContentsMargins(16, 14, 16, 14)
        hl.setSpacing(8)

        top_row = QHBoxLayout()
        top_row.setSpacing(8)
        icon_lbl = QLabel()
        icon_lbl.setFixedSize(20, 20)
        icon_lbl.setPixmap(make_pixmap("cluster", p["primary"], 18))
        top_row.addWidget(icon_lbl)

        title_lbl = QLabel(str(tr.pick(inc.title)))
        title_lbl.setStyleSheet("font-size: 16px; font-weight: 700;")
        title_lbl.setWordWrap(True)
        top_row.addWidget(title_lbl, 1)

        sev_color = p.get(inc.severity, p["low"])
        sev_soft = p.get(f"{inc.severity}_soft", p["accent_soft"])
        sev_pill = QLabel(tr.t(f"sev.{inc.severity}").upper())
        sev_pill.setStyleSheet(self._pill_style(sev_color, sev_soft))
        top_row.addWidget(sev_pill)

        conf_color = p["healthy"] if inc.confidence == "high" else (p["warning"] if inc.confidence == "medium" else p["noise"])
        conf_pill = QLabel(f"{tr.t('inc.confidence')}: {tr.t('inc.conf_' + inc.confidence)}")
        conf_pill.setStyleSheet(self._pill_style(conf_color, p["card_alt"]))
        top_row.addWidget(conf_pill)

        st_color = p["critical"] if inc.status == "critical" else (p["warning"] if inc.status == "investigate" else p["accent"])
        st_pill = QLabel(tr.t("inc.status_" + inc.status))
        st_pill.setStyleSheet(self._pill_style(st_color, p["card_alt"]))
        top_row.addWidget(st_pill)
        hl.addLayout(top_row)

        meta_items = [
            (tr.t("inc.hardware"), inc.affected_hardware),
            (tr.t("inc.related_events"), str(inc.related_event_count)),
            (tr.t("inc.sources"), str(inc.distinct_sources)),
            (tr.t("inc.window"), f"{inc.first_seen.strftime('%Y-%m-%d %H:%M')} → {inc.last_seen.strftime('%Y-%m-%d %H:%M')}"),
        ]
        if inc.drivers:
            meta_items.append((tr.t("inspector.drivers"), ", ".join(inc.drivers[:5])))
        chips = [
            f"<span style='background:{p['input_bg']}; border:1px solid {p['border']}; "
            f"border-radius:5px; padding:2px 7px; color:{p['text_muted']}; font-size:11px;'>"
            f"{html.escape(k)}: <b style='color:{p['text']};'>{html.escape(v)}</b></span>"
            for k, v in meta_items
        ]
        meta_lbl = QLabel(" ".join(chips))
        meta_lbl.setWordWrap(True)
        meta_lbl.setTextFormat(Qt.TextFormat.RichText)
        hl.addWidget(meta_lbl)

        cause_box = QLabel(
            f"<b>{html.escape(tr.t('inc.probable_cause'))}:</b> {html.escape(str(tr.pick(inc.probable_cause)))}"
        )
        cause_box.setWordWrap(True)
        cause_box.setStyleSheet(
            f"background:{p['input_bg']}; border:1px solid {p['border']}; border-radius:6px; padding:8px 10px; font-size:12px;"
        )
        hl.addWidget(cause_box)

        if inc.update_correlated:
            upd_lbl = QLabel(tr.t("inc.update_correlated_hint"))
            upd_lbl.setWordWrap(True)
            upd_lbl.setStyleSheet(
                f"background:{p['banner_bg']}; color:{p['banner_text']}; border-left:3px solid {p['banner_border']}; "
                "border-radius:4px; padding:6px 10px; font-size:11px; font-weight:600;"
            )
            hl.addWidget(upd_lbl)

        root.addWidget(hdr)

        # Scrollable Content: Timeline + Causes + Fixes
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        body = QWidget()
        bl = QVBoxLayout(body)
        bl.setContentsMargins(0, 0, 4, 0)
        bl.setSpacing(10)

        # Timeline Card
        tl_card = QFrame()
        tl_card.setProperty("card", True)
        tl_lay = QVBoxLayout(tl_card)
        tl_lay.setContentsMargins(14, 12, 14, 12)
        tl_lay.setSpacing(6)
        tl_hdr = QLabel(tr.t("inc.timeline_title"))
        tl_hdr.setObjectName("sectionTitle")
        tl_hint = QLabel(tr.t("inc.timeline_hint"))
        tl_hint.setObjectName("kpiSub")
        tl_lay.addWidget(tl_hdr)
        tl_lay.addWidget(tl_hint)

        self.timeline_table = QTableWidget()
        self.timeline_table.setColumnCount(5)
        self.timeline_table.setHorizontalHeaderLabels(
            [
                tr.t("col.date"),
                tr.t("col.severity"),
                tr.t("col.provider"),
                tr.t("col.count"),
                tr.t("col.title"),
            ]
        )
        self.timeline_table.setAlternatingRowColors(True)
        self.timeline_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.timeline_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.timeline_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.timeline_table.verticalHeader().setVisible(False)
        self.timeline_table.verticalHeader().setDefaultSectionSize(32)
        self.timeline_table.setShowGrid(False)
        self.timeline_table.setRowCount(len(inc.timeline))
        self.timeline_table.setMinimumHeight(min(220, max(110, 38 + len(inc.timeline) * 32)))
        for row, ev in enumerate(inc.timeline):
            ts_item = QTableWidgetItem(ev.timestamp.strftime("%Y-%m-%d %H:%M"))
            ts_item.setForeground(QColor(p["text_muted"]))
            sev_item = QTableWidgetItem(tr.t(f"sev.{ev.severity}").upper())
            sev_item.setForeground(QColor(p.get(ev.severity, p["low"])))
            sev_item.setFont(self._bold_font)
            sev_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            src_txt = ev.provider if ev.is_dump else f"{ev.provider} ({ev.event_id})"
            src_item = QTableWidgetItem(src_txt)
            src_item.setFont(self._mono_font)
            cnt_item = QTableWidgetItem(str(ev.count))
            cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            cnt_item.setFont(self._mono_font)
            title_item = QTableWidgetItem(ev.title)
            title_item.setData(Qt.ItemDataRole.UserRole, (ev.finding_id, ev.is_dump))
            self.timeline_table.setItem(row, 0, ts_item)
            self.timeline_table.setItem(row, 1, sev_item)
            self.timeline_table.setItem(row, 2, src_item)
            self.timeline_table.setItem(row, 3, cnt_item)
            self.timeline_table.setItem(row, 4, title_item)
        self.timeline_table.resizeColumnsToContents()
        self.timeline_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.timeline_table.cellDoubleClicked.connect(self._on_timeline_double_click)
        tl_lay.addWidget(self.timeline_table)
        bl.addWidget(tl_card)

        # Causes & Fixes Cards
        causes_list = tr.pick(inc.causes) or []
        fixes_list = tr.pick(inc.fixes) or []
        cf_row = QHBoxLayout()
        cf_row.setSpacing(10)

        c_card = QFrame()
        c_card.setProperty("card", True)
        cl = QVBoxLayout(c_card)
        cl.setContentsMargins(14, 12, 14, 12)
        cl.setSpacing(6)
        ch = QLabel(tr.t("inspector.causes"))
        ch.setObjectName("sectionTitle")
        cb = QLabel("\n".join(f"•  {x}" for x in causes_list) if causes_list else "—")
        cb.setWordWrap(True)
        cl.addWidget(ch)
        cl.addWidget(cb, 1)
        cf_row.addWidget(c_card, 1)

        f_card = QFrame()
        f_card.setProperty("card", True)
        fl = QVBoxLayout(f_card)
        fl.setContentsMargins(14, 12, 14, 12)
        fl.setSpacing(6)
        fh = QLabel(tr.t("inspector.fixes"))
        fh.setObjectName("sectionTitle")
        fb = QLabel("\n".join(f"{i}.  {x}" for i, x in enumerate(fixes_list, 1)) if fixes_list else "—")
        fb.setWordWrap(True)
        fl.addWidget(fh)
        fl.addWidget(fb, 1)
        cf_row.addWidget(f_card, 1)
        bl.addLayout(cf_row)

        # Smart Repair Deep-Link Row
        rec_ids = recommend_actions_for_incident(inc)
        if rec_ids:
            rec_card = QFrame()
            rec_card.setProperty("card", True)
            rl = QHBoxLayout(rec_card)
            rl.setContentsMargins(14, 9, 14, 9)
            rl.setSpacing(8)
            rl.addWidget(QLabel(f"<b>{html.escape(tr.t('repair_link.prefix'))}</b>"))
            for aid in rec_ids:
                act = get_repair_action(aid)
                if act is None:
                    continue
                btn = QPushButton(f"{tr.pick(act.title)} →")
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                btn.setIcon(make_icon("tool", p["primary"], 13))
                btn.clicked.connect(lambda _=False, target_id=aid: self._open_repair_tool(target_id))
                rl.addWidget(btn)
            rl.addStretch(1)
            bl.addWidget(rec_card)

        # AI Root-Cause Analysis Card
        ai_card = QFrame()
        ai_card.setProperty("card", True)
        al = QVBoxLayout(ai_card)
        al.setContentsMargins(14, 12, 14, 12)
        al.setSpacing(8)
        ai_hdr = QHBoxLayout()
        ai_hdr.setSpacing(7)
        ai_icon = QLabel()
        ai_icon.setFixedSize(16, 16)
        ai_icon.setPixmap(make_pixmap("cloud" if (self._ai_config and self._ai_config.is_cloud) else "ai", p["primary"], 16))
        ai_title = QLabel(tr.t("inc.ai_title"))
        ai_title.setObjectName("sectionTitle")
        ai_hdr.addWidget(ai_icon)
        ai_hdr.addWidget(ai_title, 1)
        self.ai_ask_btn = QPushButton(tr.t("inc.ai_ask"))
        self.ai_ask_btn.setProperty("variant", "primary")
        self.ai_ask_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ai_ask_btn.setIcon(make_icon("ai", "#ffffff", 14))
        self.ai_ask_btn.clicked.connect(self._on_ask_ai)
        self.ai_cancel_btn = QPushButton(tr.t("ai.cancel_btn"))
        self.ai_cancel_btn.setVisible(False)
        self.ai_cancel_btn.clicked.connect(self._cancel_ai)
        self.ai_copy_btn = QPushButton(tr.t("ai.copy_btn"))
        self.ai_copy_btn.setIcon(make_icon("copy", p["text"], 14))
        self.ai_copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ai_copy_btn.clicked.connect(self._on_copy_ai)
        ai_hdr.addWidget(self.ai_ask_btn)
        ai_hdr.addWidget(self.ai_cancel_btn)
        ai_hdr.addWidget(self.ai_copy_btn)
        al.addLayout(ai_hdr)

        self.ai_out = QPlainTextEdit()
        self.ai_out.setObjectName("aiOutput")
        self.ai_out.setReadOnly(True)
        self.ai_out.setMinimumHeight(110)
        self.ai_out.setPlaceholderText(tr.t("inc.ai_placeholder"))
        if self._cached_ai_note:
            self.ai_out.setPlainText(self._cached_ai_note)
        al.addWidget(self.ai_out)
        bl.addWidget(ai_card)

        scroll.setWidget(body)
        root.addWidget(scroll, 1)

        # Footer buttons
        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        close_btn = QPushButton(tr.t("inc.close"))
        close_btn.setProperty("variant", "primary")
        close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        root.addLayout(btn_row)

    def _on_ask_ai(self) -> None:
        if self._ai_config is None or not self._ai_config.is_configured:
            self.ai_out.setPlainText(self._tr.t("inc.ai_not_configured"))
            return
        self._cancel_ai()
        sys_info = get_system_info(anonymize=self._anonymize)
        sys_prompt, user_prompt = build_incident_prompt(
            incident=self._inc,
            system_info=sys_info,
            language=self._tr.language,
            anonymize=self._anonymize,
            hardware_summary=self._hardware_summary,
            related_updates=self._related_updates,
            related_drivers=self._related_drivers,
        )
        self._ai_buffer.clear()
        self.ai_out.setPlainText(self._tr.t("ai.thinking"))
        self.ai_ask_btn.setEnabled(False)
        self.ai_cancel_btn.setVisible(True)
        self._ai_worker = LocalAIWorker(self._ai_config, sys_prompt, user_prompt, parent=self)
        self._ai_worker.chunk_received.connect(self._on_ai_chunk)
        self._ai_worker.finished_text.connect(self._on_ai_finished)
        self._ai_worker.failed.connect(self._on_ai_failed)
        self._ai_worker.start()

    def _on_ai_chunk(self, chunk: str) -> None:
        if not self._ai_buffer:
            self.ai_out.clear()
        self._ai_buffer.append(chunk)
        self.ai_out.setPlainText("".join(self._ai_buffer))

    def _on_ai_finished(self, full_text: str) -> None:
        self.ai_ask_btn.setEnabled(True)
        self.ai_cancel_btn.setVisible(False)
        clean = full_text.strip()
        if clean:
            self.ai_out.setPlainText(clean)
            self.ai_note_generated.emit(f"inc:{self._inc.incident_id}", clean)
        self._ai_worker = None

    def _on_ai_failed(self, error: str) -> None:
        self.ai_ask_btn.setEnabled(True)
        self.ai_cancel_btn.setVisible(False)
        prefix = self._tr.t("ai.error_prefix_cloud" if (self._ai_config and self._ai_config.is_cloud) else "ai.error_prefix")
        self.ai_out.setPlainText(f"{prefix} {error}")
        self._ai_worker = None

    def _cancel_ai(self) -> None:
        if self._ai_worker is not None:
            try:
                self._ai_worker.cancel()
                self._ai_worker.wait(1500)
            except Exception:
                pass
            self._ai_worker = None
        if hasattr(self, "ai_ask_btn"):
            self.ai_ask_btn.setEnabled(True)
        if hasattr(self, "ai_cancel_btn"):
            self.ai_cancel_btn.setVisible(False)

    def _on_copy_ai(self) -> None:
        txt = self.ai_out.toPlainText().strip()
        if txt:
            QApplication.clipboard().setText(txt)

    def done(self, result: int) -> None:  # noqa: N802
        self._cancel_ai()
        super().done(result)

    def closeEvent(self, event) -> None:  # noqa: N802
        self._cancel_ai()
        super().closeEvent(event)

    def _open_repair_tool(self, action_id: str) -> None:
        self.open_repair_tool_requested.emit(action_id)
        self.accept()

    def _on_timeline_double_click(self, row: int, _col: int) -> None:
        item = self.timeline_table.item(row, 4)
        if not item:
            return
        data = item.data(Qt.ItemDataRole.UserRole)
        if isinstance(data, tuple) and len(data) == 2:
            self.navigate_to_finding.emit(str(data[0]), bool(data[1]))
            self.accept()
