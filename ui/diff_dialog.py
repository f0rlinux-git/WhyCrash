"""Modal dialog comparing the current scan against a saved baseline or previous snapshot."""

from __future__ import annotations

from typing import Callable

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from core.i18n import Translator
from core.snapshot_manager import SnapshotDiff, compute_snapshot_diff
from core.update_analyzer import translate_update_title
from ui.icons import make_pixmap
from ui.styles import get_palette


class SnapshotDiffDialog(QDialog):
    """Displays Health Score, category, update, driver, incident, dump, and disk deltas."""

    def __init__(
        self,
        current_snapshot: dict,
        saved_snapshots: list[dict],
        translator: Translator,
        theme: str = "dark",
        on_save_baseline: Callable[[], dict | None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._current = current_snapshot
        self._snapshots = list(saved_snapshots)
        self._tr = translator
        self._theme = theme
        self._on_save_baseline = on_save_baseline
        self._mono_font = QFont("Consolas", 10)
        self.setWindowTitle(translator.t("diff.dialog_title"))
        self.resize(760, 620)
        self.setMinimumSize(620, 460)
        self._build_ui()
        self._populate_combo()
        self._render_diff()

    def _build_ui(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 14)
        root.setSpacing(12)

        top = QFrame()
        top.setProperty("card", True)
        tl = QHBoxLayout(top)
        tl.setContentsMargins(14, 10, 14, 10)
        tl.setSpacing(10)
        ico = QLabel()
        ico.setFixedSize(18, 18)
        ico.setPixmap(make_pixmap("diff", p["primary"], 18))
        tl.addWidget(ico)
        tl.addWidget(QLabel(tr.t("diff.compare_with")))
        self.snap_combo = QComboBox()
        self.snap_combo.currentIndexChanged.connect(self._render_diff)
        tl.addWidget(self.snap_combo, 1)
        if self._on_save_baseline is not None:
            self.save_btn = QPushButton(tr.t("diff.save_baseline"))
            self.save_btn.setProperty("variant", "primary")
            self.save_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            self.save_btn.clicked.connect(self._handle_save_baseline)
            tl.addWidget(self.save_btn)
        root.addWidget(top)

        self.notice_lbl = QLabel("")
        self.notice_lbl.setVisible(False)
        self.notice_lbl.setStyleSheet(
            f"color: {p['healthy']}; font-size: 12px; font-weight: 600; padding-left: 4px;"
        )
        root.addWidget(self.notice_lbl)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.body = QWidget()
        self.body_lay = QVBoxLayout(self.body)
        self.body_lay.setContentsMargins(0, 0, 4, 0)
        self.body_lay.setSpacing(10)
        self.scroll.setWidget(self.body)
        root.addWidget(self.scroll, 1)

        footer = QHBoxLayout()
        footer.addStretch(1)
        close_btn = QPushButton(tr.t("ignore.close"))
        close_btn.setProperty("variant", "primary")
        close_btn.clicked.connect(self.accept)
        footer.addWidget(close_btn)
        root.addLayout(footer)

    def _populate_combo(self) -> None:
        self.snap_combo.blockSignals(True)
        self.snap_combo.clear()
        tag = self._tr.t("diff.baseline_tag")
        for snap in self._snapshots:
            ts = str(snap.get("created_at") or "")[:16].replace("T", " ")
            lbl = str(snap.get("label") or "").strip()
            score = snap.get("health_score", "?")
            prefix = f"{tag} " if snap.get("is_baseline") else ""
            text = f"{prefix}{lbl or ts}  ({score}/100)"
            self.snap_combo.addItem(text, snap)
        self.snap_combo.blockSignals(False)

    def _handle_save_baseline(self) -> None:
        if self._on_save_baseline is None:
            return
        saved = self._on_save_baseline()
        if saved is not None:
            self._snapshots.insert(0, saved)
            self._populate_combo()
            self.snap_combo.setCurrentIndex(0)
            self.notice_lbl.setText(self._tr.t("diff.baseline_saved"))
            self.notice_lbl.setVisible(True)
            self._render_diff()

    def _clear_body(self) -> None:
        while self.body_lay.count():
            item = self.body_lay.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()

    def _add_list_card(self, title: str, items: list[str], color: str) -> None:
        card = QFrame()
        card.setProperty("card", True)
        cl = QVBoxLayout(card)
        cl.setContentsMargins(14, 10, 14, 10)
        cl.setSpacing(5)
        hdr = QLabel(f"{title} ({len(items)})")
        hdr.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {color};")
        cl.addWidget(hdr)
        if not items:
            empty = QLabel(self._tr.t("diff.none"))
            empty.setObjectName("mutedLabel")
            cl.addWidget(empty)
        else:
            for line in items:
                lbl = QLabel(f"•  {line}")
                lbl.setWordWrap(True)
                cl.addWidget(lbl)
        self.body_lay.addWidget(card)

    def _render_diff(self) -> None:
        self._clear_body()
        tr = self._tr
        p = get_palette(self._theme)
        before = self.snap_combo.currentData()
        if not isinstance(before, dict):
            msg = QLabel(tr.t("diff.no_snapshots"))
            msg.setAlignment(Qt.AlignmentFlag.AlignCenter)
            msg.setObjectName("mutedLabel")
            msg.setWordWrap(True)
            self.body_lay.addWidget(msg)
            self.body_lay.addStretch(1)
            return

        diff: SnapshotDiff = compute_snapshot_diff(before, self._current)
        delta_sign = "+" if diff.health_delta > 0 else ""
        delta_col = (
            p["healthy"] if diff.health_delta > 0 else (p["critical"] if diff.health_delta < 0 else p["text_muted"])
        )

        hero = QFrame()
        hero.setProperty("card", True)
        hl = QVBoxLayout(hero)
        hl.setContentsMargins(16, 12, 16, 12)
        hl.setSpacing(6)
        hl_title = QLabel(tr.t("diff.health_change"))
        hl_title.setObjectName("kpiLabel")
        hl_val = QLabel(f"{diff.health_before}/100  →  {diff.health_after}/100   ({delta_sign}{diff.health_delta})")
        hl_val.setStyleSheet(f"font-size: 20px; font-weight: 700; color: {delta_col};")
        hl.addWidget(hl_title)
        hl.addWidget(hl_val)

        cat_row = QHBoxLayout()
        cat_row.setSpacing(14)
        for key in ("stability", "drivers", "network", "apps"):
            bv, av, d = diff.category_deltas[key]
            sg = "+" if d > 0 else ""
            cc = p["healthy"] if d > 0 else (p["critical"] if d < 0 else p["text_muted"])
            lbl = QLabel(f"<b>{tr.t('health.cat_' + key)}:</b> {bv}→{av} <span style='color:{cc};'>({sg}{d})</span>")
            lbl.setStyleSheet("font-size: 11px;")
            cat_row.addWidget(lbl)
        cat_row.addStretch(1)
        hl.addLayout(cat_row)
        self.body_lay.addWidget(hero)

        self._add_list_card(tr.t("diff.new_dumps"), diff.new_dumps, p["critical"])
        self._add_list_card(tr.t("diff.new_incidents"), diff.new_incidents, p["warning"])
        self._add_list_card(tr.t("diff.resolved_incidents"), diff.resolved_incidents, p["healthy"])
        upd_lines = [
            f"{kb.strip()} — {translate_update_title(ttl.strip(), tr.language)}"
            if " — " in line
            else translate_update_title(line, tr.language)
            for line in diff.new_updates
            for kb, ttl in ([line.split(" — ", 1)] if " — " in line else [("", line)])
        ]
        self._add_list_card(tr.t("diff.new_updates"), upd_lines, p["accent"])
        drv_lines = [f"{name}: {old} → {new}" for name, old, new in diff.changed_drivers]
        self._add_list_card(tr.t("diff.changed_drivers"), drv_lines, p["primary"])
        self._add_list_card(tr.t("diff.disk_changes"), diff.disk_changes, p["warning"])
        self.body_lay.addStretch(1)
