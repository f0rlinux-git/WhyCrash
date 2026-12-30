"""Grouped Leftover Preview & Safe Cleanup modal dialog."""

from __future__ import annotations

import os
import subprocess
from typing import Any

from PyQt6.QtCore import QSize, Qt
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.i18n import Translator
from core.uninstaller import CleanupResult, LeftoverCleanupWorker, LeftoverItem, get_backup_dir
from ui.icons import make_icon, make_pixmap
from ui.styles import get_palette, get_stylesheet

_CATEGORY_ORDER = ("game_leftover", "folder", "file", "registry", "shortcut", "startup", "task", "firewall", "service")


def _fmt_bytes(num_bytes: int) -> str:
    val = max(0, int(num_bytes))
    if val <= 0:
        return "—"
    if val < 1024:
        return f"{val} B"
    if val < 1024 * 1024:
        return f"{val / 1024.0:.1f} KB"
    if val < 1024 ** 3:
        return f"{val / (1024.0 ** 2):.1f} MB"
    return f"{val / (1024.0 ** 3):.2f} GB"


class LeftoverReviewDialog(QDialog):
    """Displays grouped leftover items with confidence levels before safe Recycle Bin + .reg cleanup."""

    def __init__(
        self,
        items: list[LeftoverItem],
        title_subject: str,
        translator: Translator,
        theme: str = "dark",
        is_demo: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._items = list(items)
        self._subject = title_subject or ""
        self._tr = translator
        self._theme = "light" if theme == "light" else "dark"
        self._is_demo = bool(is_demo)
        self._worker: LeftoverCleanupWorker | None = None
        self._leaf_widgets: list[tuple[QTreeWidgetItem, LeftoverItem]] = []
        self._group_widgets: list[tuple[QTreeWidgetItem, list[QTreeWidgetItem]]] = []
        self._updating_checks = False
        self.cleanup_result: CleanupResult | None = None

        self._mono_font = QFont("Consolas", 9)
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)

        self.setModal(True)
        self.resize(860, 580)
        self.setMinimumSize(700, 440)
        self.setStyleSheet(get_stylesheet(self._theme))
        self._build_ui()
        self._populate_tree()
        self._update_summary()

    def _tx(self, key: str, fallback: str, **kwargs: Any) -> str:
        val = self._tr.t(key, **kwargs)
        if val == key:
            return fallback.format(**kwargs) if kwargs else fallback
        return val

    def _cat_label(self, category: str) -> str:
        mapping = {
            "game_leftover": ("uninst.cat_game_leftover", "Uninstalled Game Leftovers (Steam / Epic)"),
            "folder": ("uninst.cat_folder", "Folders"),
            "file": ("uninst.cat_file", "Files"),
            "registry": ("uninst.cat_registry", "Registry Keys & Values"),
            "shortcut": ("uninst.cat_shortcut", "Broken Shortcuts (.lnk)"),
            "startup": ("uninst.cat_startup", "Startup Entries"),
            "task": ("uninst.cat_task", "Scheduled Tasks"),
            "firewall": ("uninst.cat_firewall", "Firewall Rules"),
            "service": ("uninst.cat_service", "Orphan Services"),
        }
        k, fb = mapping.get(category, ("uninst.cat_other", category.title()))
        return self._tx(k, fb)

    def _conf_label(self, conf: str, user_data: bool) -> str:
        if user_data:
            return self._tx("uninst.conf_caution_data", "Caution (User Data)")
        if conf == "high":
            return self._tx("uninst.conf_high", "High")
        if conf == "medium":
            return self._tx("uninst.conf_medium", "Medium")
        return self._tx("uninst.conf_low", "Low / Caution")

    def _localize_detail(self, detail: str) -> str:
        text = str(detail or "")
        exact_pairs = (
            ("Steam: uninstalled (not in appmanifest)", self._tx("uninst.reason_steam_uninst", "Steam: uninstalled (not in appmanifest)")),
            ("Epic Games: uninstalled", self._tx("uninst.reason_epic_uninst", "Epic Games: uninstalled")),
            ("Unmatched candidate", self._tx("uninst.reason_unmatched_dir", "Unmatched candidate")),
            ("Unmatched game data", self._tx("uninst.reason_unmatched_game_data", "Unmatched game data")),
            ("Unmatched registry key (HKCU\\Software)", self._tx("uninst.reason_unmatched_reg", "Unmatched registry key (HKCU\\Software)")),
            ("Ghost Uninstall entry (missing folder/uninstaller)", self._tx("uninst.reason_ghost_uninst", "Ghost Uninstall entry (missing folder/uninstaller)")),
            ("Broken target:", self._tx("uninst.reason_broken_target", "Broken target:")),
            ("Missing startup binary:", self._tx("uninst.reason_missing_startup", "Missing startup binary:")),
            ("Orphan firewall rule:", self._tx("uninst.reason_orphan_fw", "Orphan firewall rule:")),
            ("Missing task binary:", self._tx("uninst.reason_missing_task", "Missing task binary:")),
            ("Missing service binary:", self._tx("uninst.reason_missing_svc", "Missing service binary:")),
            ("App data match", self._tx("uninst.reason_appdata_match", "App data match")),
            ("Publisher subfolder", self._tx("uninst.reason_pub_subfolder", "Publisher subfolder")),
            ("User data / saves", self._tx("uninst.reason_user_data", "User data / saves")),
            ("Software key", self._tx("uninst.reason_software_key", "Software key")),
            ("Publisher app key", self._tx("uninst.reason_pub_app_key", "Publisher app key")),
            ("Publisher root", self._tx("uninst.reason_pub_root", "Publisher root")),
            ("Shell/AppCompat cache", self._tx("uninst.reason_shell_cache", "Shell/AppCompat cache")),
            ("InstallLocation", self._tx("uninst.reason_install_loc", "InstallLocation")),
            ("Uninstall entry", self._tx("uninst.reason_uninst_entry", "Uninstall entry")),
            ("Firewall rule:", self._tx("uninst.reason_fw_rule", "Firewall rule:")),
            ("Startup:", self._tx("uninst.reason_startup", "Startup:")),
            ("Task:", self._tx("uninst.reason_task", "Task:")),
            ("Target:", self._tx("uninst.reason_target", "Target:")),
        )
        for src, dst in exact_pairs:
            if src in text:
                text = text.replace(src, dst)
        return text

    def _build_ui(self) -> None:
        p = get_palette(self._theme)
        self.setWindowTitle(
            self._tx("uninst.review_title", "Review Leftovers — {subject}", subject=self._subject)
        )

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        # Header
        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        icon_lbl = QLabel()
        icon_lbl.setPixmap(make_pixmap("shield", p["accent"], 18))
        title_lbl = QLabel(
            self._tx("uninst.review_heading", "Leftovers found for: {subject}", subject=self._subject)
        )
        title_lbl.setStyleSheet(f"font-size: 15px; font-weight: 800; color: {p['text']};")
        hdr.addWidget(icon_lbl)
        hdr.addWidget(title_lbl, 1)
        root.addLayout(hdr)

        # Safety banner
        banner = QFrame()
        banner.setStyleSheet(
            f"background: {p.get('accent_soft', p['input_bg'])}; "
            f"border-left: 3px solid {p['accent']}; border-radius: 6px; padding: 8px 12px;"
        )
        bl = QVBoxLayout(banner)
        bl.setContentsMargins(4, 2, 4, 2)
        banner_lbl = QLabel(
            self._tx(
                "uninst.review_safety_banner",
                "Safety: Files and folders are moved to the Windows Recycle Bin. Registry entries are backed up to a .reg file first. Caution / User Data items (like Documents or game saves) are unchecked by default.",
            )
        )
        banner_lbl.setWordWrap(True)
        banner_lbl.setStyleSheet(f"color: {p['text']}; font-size: 11px; border: none; background: transparent;")
        bl.addWidget(banner_lbl)
        root.addWidget(banner)

        # Selection toolbar
        sel_bar = QHBoxLayout()
        sel_bar.setSpacing(8)
        self.btn_sel_safe = QPushButton(self._tx("uninst.btn_select_safe", "Select Safe (High/Medium)"))
        self.btn_sel_all = QPushButton(self._tx("uninst.btn_select_all", "Select All"))
        self.btn_sel_none = QPushButton(self._tx("uninst.btn_select_none", "Deselect All"))
        for b in (self.btn_sel_safe, self.btn_sel_all, self.btn_sel_none):
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            sel_bar.addWidget(b)
        self.btn_sel_safe.clicked.connect(self._select_safe)
        self.btn_sel_all.clicked.connect(lambda: self._set_all_checks(True))
        self.btn_sel_none.clicked.connect(lambda: self._set_all_checks(False))
        sel_bar.addStretch(1)
        self.summary_lbl = QLabel()
        self.summary_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 11px; font-weight: 700;")
        sel_bar.addWidget(self.summary_lbl)
        root.addLayout(sel_bar)

        # Tree widget
        self.tree = QTreeWidget()
        self.tree.setColumnCount(4)
        self.tree.setHeaderLabels([
            self._tx("uninst.col_item_path", "Item / Path"),
            self._tx("uninst.col_confidence", "Confidence"),
            self._tx("uninst.col_size", "Size"),
            self._tx("uninst.col_reason", "Reason"),
        ])
        self.tree.setAlternatingRowColors(True)
        self.tree.setRootIsDecorated(True)
        self.tree.setUniformRowHeights(True)
        self.tree.itemChanged.connect(self._on_item_changed)
        th = self.tree.header()
        th.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        th.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        th.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        th.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.tree.setColumnWidth(3, 210)
        root.addWidget(self.tree, 1)

        # Footer buttons
        footer = QHBoxLayout()
        footer.setSpacing(8)
        self.status_lbl = QLabel("")
        self.status_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 11px;")
        footer.addWidget(self.status_lbl, 1)

        self.cancel_btn = QPushButton(self._tx("uninst.btn_cancel", "Cancel"))
        self.cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cancel_btn.clicked.connect(self.reject)

        self.clean_btn = QPushButton(self._tx("uninst.btn_clean_selected", "Clean Selected"))
        self.clean_btn.setProperty("variant", "primary")
        self.clean_btn.setIcon(make_icon("trash", "#ffffff", 14))
        self.clean_btn.setIconSize(QSize(14, 14))
        self.clean_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clean_btn.clicked.connect(self._on_clean_clicked)

        footer.addWidget(self.cancel_btn)
        footer.addWidget(self.clean_btn)
        root.addLayout(footer)

    def _populate_tree(self) -> None:
        p = get_palette(self._theme)
        self._updating_checks = True
        self.tree.clear()
        self._leaf_widgets.clear()
        self._group_widgets.clear()

        grouped: dict[str, list[LeftoverItem]] = {}
        for item in self._items:
            grouped.setdefault(item.category, []).append(item)

        conf_colors = {
            "high": p["healthy"],
            "medium": p["warning"],
            "low": p["critical"],
        }

        for cat in _CATEGORY_ORDER:
            cat_items = grouped.get(cat)
            if not cat_items:
                continue
            grp_item = QTreeWidgetItem(self.tree)
            grp_item.setText(0, f"{self._cat_label(cat)} ({len(cat_items)})")
            grp_item.setFont(0, self._bold_font)
            grp_item.setFlags(grp_item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            grp_item.setExpanded(True)
            grp_size = sum(max(0, int(i.size_bytes)) for i in cat_items)
            grp_item.setText(2, _fmt_bytes(grp_size))
            grp_item.setTextAlignment(2, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            children: list[QTreeWidgetItem] = []
            for it in cat_items:
                leaf = QTreeWidgetItem(grp_item)
                label_txt = f"{it.target}  [{it.reg_value_name}]" if it.reg_value_name else it.target
                leaf.setText(0, label_txt)
                leaf.setToolTip(0, label_txt)
                leaf.setFont(0, self._mono_font)
                leaf.setText(1, self._conf_label(it.confidence, it.is_user_data_risk))
                leaf.setForeground(1, QColor(conf_colors.get(it.confidence, p["text_muted"])))
                leaf.setText(2, _fmt_bytes(it.size_bytes))
                leaf.setTextAlignment(2, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                reason_txt = self._localize_detail(it.detail)
                if it.needs_admin:
                    reason_txt = f"{reason_txt} · {self._tx('uninst.admin_tag', 'Admin')}"
                leaf.setText(3, reason_txt)
                leaf.setToolTip(3, reason_txt)
                leaf.setFlags(leaf.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                leaf.setCheckState(
                    0, Qt.CheckState.Checked if it.checked_by_default else Qt.CheckState.Unchecked
                )
                self._leaf_widgets.append((leaf, it))
                children.append(leaf)

            self._sync_group_check(grp_item, children)
            self._group_widgets.append((grp_item, children))

        self._updating_checks = False

    def _sync_group_check(self, grp_item: QTreeWidgetItem, children: list[QTreeWidgetItem]) -> None:
        checked = sum(1 for c in children if c.checkState(0) == Qt.CheckState.Checked)
        if checked == 0:
            grp_item.setCheckState(0, Qt.CheckState.Unchecked)
        elif checked == len(children):
            grp_item.setCheckState(0, Qt.CheckState.Checked)
        else:
            grp_item.setCheckState(0, Qt.CheckState.PartiallyChecked)

    def _on_item_changed(self, item: QTreeWidgetItem, col: int) -> None:
        if self._updating_checks or col != 0:
            return
        self._updating_checks = True
        try:
            for grp, children in self._group_widgets:
                if item is grp:
                    state = grp.checkState(0)
                    target = Qt.CheckState.Checked if state == Qt.CheckState.Checked else Qt.CheckState.Unchecked
                    for ch in children:
                        ch.setCheckState(0, target)
                    break
                if item in children:
                    self._sync_group_check(grp, children)
                    break
        finally:
            self._updating_checks = False
        self._update_summary()

    def _select_safe(self) -> None:
        self._updating_checks = True
        try:
            for leaf, it in self._leaf_widgets:
                safe = it.confidence in ("high", "medium") and not it.is_user_data_risk and it.checked_by_default
                leaf.setCheckState(0, Qt.CheckState.Checked if safe else Qt.CheckState.Unchecked)
            for grp, children in self._group_widgets:
                self._sync_group_check(grp, children)
        finally:
            self._updating_checks = False
        self._update_summary()

    def _set_all_checks(self, checked: bool) -> None:
        self._updating_checks = True
        try:
            state = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
            for leaf, _ in self._leaf_widgets:
                leaf.setCheckState(0, state)
            for grp, children in self._group_widgets:
                self._sync_group_check(grp, children)
        finally:
            self._updating_checks = False
        self._update_summary()

    def selected_items(self) -> list[LeftoverItem]:
        return [it for leaf, it in self._leaf_widgets if leaf.checkState(0) == Qt.CheckState.Checked]

    def _update_summary(self) -> None:
        sel = self.selected_items()
        fs_cnt = sum(1 for i in sel if i.category in ("folder", "file", "shortcut", "game_leftover"))
        reg_cnt = sum(1 for i in sel if i.category in ("registry", "startup", "firewall", "service"))
        task_cnt = sum(1 for i in sel if i.category == "task")
        tot_bytes = sum(max(0, int(i.size_bytes)) for i in sel)
        self.summary_lbl.setText(
            self._tx(
                "uninst.review_summary",
                "{count} selected · {size} → Recycle Bin ({fs}) · Registry ({reg}) · Tasks ({tasks})",
                count=len(sel),
                size=_fmt_bytes(tot_bytes),
                fs=fs_cnt,
                reg=reg_cnt,
                tasks=task_cnt,
            )
        )
        self.clean_btn.setEnabled(bool(sel))

    def _on_clean_clicked(self) -> None:
        sel = self.selected_items()
        if not sel:
            return
        msg = self._tx(
            "uninst.confirm_clean_body",
            "Clean {count} selected leftover item(s) for '{subject}'?\n\n• Files/folders go to Windows Recycle Bin.\n• Registry keys are backed up to a .reg file first.",
            count=len(sel),
            subject=self._subject,
        )
        btn = QMessageBox.question(
            self,
            self._tx("uninst.confirm_clean_title", "Confirm Safe Cleanup"),
            msg,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if btn != QMessageBox.StandardButton.Yes:
            return

        self.clean_btn.setEnabled(False)
        self.cancel_btn.setEnabled(False)
        self.status_lbl.setText(self._tx("uninst.cleaning_status", "Backing up registry and cleaning safely..."))
        self._worker = LeftoverCleanupWorker(
            sel,
            label=self._subject or "cleanup",
            demo_mode=self._is_demo,
            parent=self,
        )
        self._worker.finished_ok.connect(self._on_cleanup_done)
        self._worker.start()

    def _on_cleanup_done(self, res: CleanupResult) -> None:
        self._worker = None
        self.cleanup_result = res
        self.cancel_btn.setEnabled(True)

        parts = [
            self._tx(
                "uninst.cleanup_done_main",
                "Cleaned {count} item(s) ({size} freed).",
                count=res.removed_count,
                size=_fmt_bytes(res.bytes_freed),
            )
        ]
        if res.simulated:
            parts.append(self._tx("uninst.cleanup_demo_note", "Demo Mode: no real files or registry entries were modified."))
        elif res.backup_reg_path:
            parts.append(self._tx("uninst.cleanup_backup_note", "Registry backup saved to:\n{path}", path=res.backup_reg_path))
        if res.needs_admin_items:
            parts.append(
                self._tx(
                    "uninst.cleanup_admin_note",
                    "{count} item(s) require Administrator rights — relaunch as Admin to clean them.",
                    count=len(res.needs_admin_items),
                )
            )
        if res.skipped_blocked:
            parts.append(
                self._tx(
                    "uninst.cleanup_blocked_note",
                    "{count} item(s) were skipped by safety blocklists.",
                    count=len(res.skipped_blocked),
                )
            )
        if res.failed_items:
            parts.append(
                self._tx(
                    "uninst.cleanup_failed_note",
                    "{count} item(s) could not be removed (may be in use).",
                    count=len(res.failed_items),
                )
            )

        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Information)
        box.setWindowTitle(self._tx("uninst.cleanup_done_title", "Cleanup Complete"))
        box.setText("\n\n".join(parts))
        open_btn = None
        if not res.simulated and res.backup_reg_path and os.path.isfile(res.backup_reg_path):
            open_btn = box.addButton(
                self._tx("uninst.btn_open_backups", "Open Backups"), QMessageBox.ButtonRole.ActionRole
            )
        box.addButton(QMessageBox.StandardButton.Ok)
        box.exec()
        if open_btn is not None and box.clickedButton() is open_btn:
            try:
                subprocess.Popen(["explorer.exe", str(get_backup_dir())])
            except OSError:
                pass
        self.accept()

    def closeEvent(self, event: Any) -> None:  # noqa: N802
        if self._worker is not None and self._worker.isRunning():
            self._worker.wait(1500)
        super().closeEvent(event)
