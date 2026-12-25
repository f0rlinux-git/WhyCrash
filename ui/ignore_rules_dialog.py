"""Modal dialog for viewing and removing custom muted Provider + Event ID rules."""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.i18n import Translator
from core.ignore_rules import IgnoreRule
from ui.styles import get_palette


class IgnoreRulesDialog(QDialog):
    """Lets the user review, remove, or clear custom muted event rules."""

    def __init__(
        self,
        rules: list[IgnoreRule],
        translator: Translator,
        theme: str = "dark",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._rules = list(rules)
        self._tr = translator
        self._theme = theme
        self._changed = False
        self._mono_font = QFont("Consolas", 10)
        self.setWindowTitle(translator.t("ignore.dialog_title"))
        self.resize(560, 380)
        self.setMinimumSize(440, 300)
        self._build_ui()
        self._render_rows()

    @property
    def rules(self) -> list[IgnoreRule]:
        return list(self._rules)

    @property
    def changed(self) -> bool:
        return self._changed

    def _build_ui(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 14)
        root.setSpacing(10)

        sub = QLabel(tr.t("ignore.dialog_sub"))
        sub.setWordWrap(True)
        sub.setStyleSheet(f"color: {p['text_muted']}; font-size: 12px;")
        root.addWidget(sub)

        self.table = QTableWidget()
        self.table.setColumnCount(2)
        self.table.setHorizontalHeaderLabels([tr.t("ignore.col_provider"), tr.t("ignore.col_event_id")])
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(30)
        self.table.setShowGrid(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        root.addWidget(self.table, 1)

        self.empty_lbl = QLabel(tr.t("ignore.empty"))
        self.empty_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_lbl.setStyleSheet(f"color: {p['text_muted']}; padding: 8px;")
        root.addWidget(self.empty_lbl)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.remove_btn = QPushButton(tr.t("ignore.remove"))
        self.remove_btn.clicked.connect(self._remove_selected)
        self.clear_btn = QPushButton(tr.t("ignore.clear_all"))
        self.clear_btn.clicked.connect(self._clear_all)
        close_btn = QPushButton(tr.t("ignore.close"))
        close_btn.setProperty("variant", "primary")
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(self.remove_btn)
        btn_row.addWidget(self.clear_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(close_btn)
        root.addLayout(btn_row)

    def _render_rows(self) -> None:
        self.table.setRowCount(len(self._rules))
        for r, rule in enumerate(self._rules):
            prov_i = QTableWidgetItem(rule.provider)
            id_i = QTableWidgetItem(str(rule.event_id))
            id_i.setFont(self._mono_font)
            id_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.table.setItem(r, 0, prov_i)
            self.table.setItem(r, 1, id_i)
        has_rows = bool(self._rules)
        self.table.setVisible(has_rows)
        self.empty_lbl.setVisible(not has_rows)
        self.remove_btn.setEnabled(has_rows)
        self.clear_btn.setEnabled(has_rows)

    def _remove_selected(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._rules):
            self._rules.pop(idx)
            self._changed = True
            self._render_rows()

    def _clear_all(self) -> None:
        if self._rules:
            self._rules.clear()
            self._changed = True
            self._render_rows()
