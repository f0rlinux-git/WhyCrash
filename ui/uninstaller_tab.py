"""Dedicated 9th view: Deep Application Uninstaller & Orphan/Ghost Leftover Cleaner."""

from __future__ import annotations

import os
import subprocess
from typing import Any

from PyQt6.QtCore import QPoint, QSize, Qt, QTimer
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.i18n import Translator
from core.uninstaller import (
    InstalledAppsLoadWorker,
    LeftoverItem,
    LeftoverScanWorker,
    UninstallProcessWorker,
    UninstallableApp,
    generate_demo_uninstallable_apps,
    get_backup_dir,
    is_game_source,
    is_valid_custom_query,
)
from core.utils import is_admin
from ui.icons import make_icon, make_pixmap
from ui.leftover_review_dialog import LeftoverReviewDialog
from ui.styles import FlowLayout, get_palette

_FILTER_ORDER = ("all", "games", "win32_msi", "store", "large_500mb", "ghost")
_LARGE_BYTES = 500 * 1024 * 1024


class _NumericItem(QTableWidgetItem):
    def __init__(self, text: str, sort_value: int) -> None:
        super().__init__(text)
        self._sort_value = int(sort_value)

    def __lt__(self, other: QTableWidgetItem) -> bool:
        if isinstance(other, _NumericItem):
            return self._sort_value < other._sort_value
        return super().__lt__(other)


def _fmt_bytes(num_bytes: int) -> str:
    val = max(0, int(num_bytes))
    if val <= 0:
        return "—"
    if val < 1024 * 1024:
        return f"{val / 1024.0:.0f} KB"
    if val < 1024 ** 3:
        return f"{val / (1024.0 ** 2):.1f} MB"
    return f"{val / (1024.0 ** 3):.2f} GB"


class UninstallerTabWidget(QWidget):
    """Deep application uninstaller with 6-layer leftover scan, Recycle Bin & .reg backups."""

    def __init__(self, translator: Translator, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = "light" if theme == "light" else "dark"
        self._is_demo = False
        self._apps: list[UninstallableApp] = []
        self._filtered: list[UninstallableApp] = []
        self._loaded = False
        self._refresh_scheduled = False
        self._applied_theme: str | None = None
        self._last_cleaned_count = 0

        self._load_worker: InstalledAppsLoadWorker | None = None
        self._uninst_worker: UninstallProcessWorker | None = None
        self._scan_worker: LeftoverScanWorker | None = None
        self._pending_scan_subject = ""
        self._pending_scan_mode = "app"

        self._mono_font = QFont("Consolas", 10)
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)

        self._initializing = True
        self._build_ui()
        self.retranslate_ui()
        self._initializing = False
        self.apply_theme(self._theme)

    def _tx(self, key: str, fallback: str, **kwargs: Any) -> str:
        val = self._tr.t(key, **kwargs)
        if val == key:
            return fallback.format(**kwargs) if kwargs else fallback
        return val

    def _build_kpi_card(self) -> tuple[QFrame, QLabel, QLabel]:
        card = QFrame()
        card.setProperty("card", True)
        card.setMinimumWidth(130)
        card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(12, 8, 12, 8)
        lay.setSpacing(2)
        val_lbl = QLabel("0")
        val_lbl.setStyleSheet("font-size: 20px; font-weight: 800; border: none; background: transparent;")
        lbl = QLabel()
        lbl.setWordWrap(True)
        lbl.setStyleSheet("font-size: 11px; font-weight: 600; border: none; background: transparent;")
        lay.addWidget(val_lbl)
        lay.addWidget(lbl)
        return card, val_lbl, lbl

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(8)

        # 1. KPI Summary Row (4 responsive cards)
        kpi_row = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
        self.kpi_total_card, self.kpi_total_val, self.kpi_total_lbl = self._build_kpi_card()
        self.kpi_size_card, self.kpi_size_val, self.kpi_size_lbl = self._build_kpi_card()
        self.kpi_ghost_card, self.kpi_ghost_val, self.kpi_ghost_lbl = self._build_kpi_card()
        self.kpi_cleaned_card, self.kpi_cleaned_val, self.kpi_cleaned_lbl = self._build_kpi_card()
        for c in (self.kpi_total_card, self.kpi_size_card, self.kpi_ghost_card, self.kpi_cleaned_card):
            kpi_row.addWidget(c)
        root.addLayout(kpi_row)

        # 2. Main Card
        card = QFrame()
        card.setProperty("card", True)
        clay = QVBoxLayout(card)
        clay.setContentsMargins(12, 10, 12, 10)
        clay.setSpacing(8)

        # Toolbar Row 1: Search, Filter, Refresh (responsive wrap)
        r1 = FlowLayout(margin=0, h_spacing=6, v_spacing=6)
        self.title_icon_lbl = QLabel()
        self.title_icon_lbl.setFixedSize(16, 16)
        self.search_edit = QLineEdit()
        self.search_edit.setMinimumWidth(140)
        self.search_edit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._apply_filters)

        self.filter_combo = QComboBox()
        self.filter_combo.setMinimumWidth(130)
        for key in _FILTER_ORDER:
            self.filter_combo.addItem("", key)
        self.filter_combo.currentIndexChanged.connect(self._apply_filters)

        self.count_lbl = QLabel("")
        self.refresh_btn = QPushButton()
        self.refresh_btn.setIconSize(QSize(13, 13))
        self.refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_btn.clicked.connect(self.refresh)

        r1.addWidget(self.title_icon_lbl)
        r1.addWidget(self.search_edit)
        r1.addWidget(self.filter_combo)
        r1.addWidget(self.count_lbl)
        r1.addWidget(self.refresh_btn)
        clay.addLayout(r1)

        # Toolbar Row 2: Ghost / Orphan & Custom Search Tools (responsive wrap)
        r2 = FlowLayout(margin=0, h_spacing=6, v_spacing=6)
        self.ghost_scan_btn = QPushButton()
        self.ghost_scan_btn.setProperty("variant", "primary")
        self.ghost_scan_btn.setIconSize(QSize(13, 13))
        self.ghost_scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ghost_scan_btn.clicked.connect(self._on_scan_ghost_orphans)

        self.general_scan_btn = QPushButton()
        self.general_scan_btn.setIconSize(QSize(13, 13))
        self.general_scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.general_scan_btn.clicked.connect(self._on_scan_general_leftovers)

        self.custom_search_btn = QPushButton()
        self.custom_search_btn.setIconSize(QSize(13, 13))
        self.custom_search_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.custom_search_btn.clicked.connect(self._on_search_uninstalled_app)

        self.open_backups_btn = QPushButton()
        self.open_backups_btn.setIconSize(QSize(13, 13))
        self.open_backups_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_backups_btn.clicked.connect(self._on_open_backups)

        self.status_lbl = QLabel("")
        self.status_lbl.setWordWrap(True)
        r2.addWidget(self.ghost_scan_btn)
        r2.addWidget(self.general_scan_btn)
        r2.addWidget(self.custom_search_btn)
        r2.addWidget(self.open_backups_btn)
        r2.addWidget(self.status_lbl)
        clay.addLayout(r2)

        # Main Table (6 columns)
        self.apps_table = QTableWidget()
        self.apps_table.setMinimumWidth(0)
        self.apps_table.setColumnCount(6)
        self.apps_table.setAlternatingRowColors(True)
        self.apps_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.apps_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.apps_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.apps_table.setWordWrap(False)
        self.apps_table.setShowGrid(False)
        self.apps_table.setSortingEnabled(True)
        self.apps_table.verticalHeader().setVisible(False)
        self.apps_table.verticalHeader().setDefaultSectionSize(30)
        self.apps_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.apps_table.customContextMenuRequested.connect(self._on_context_menu)
        self.apps_table.itemSelectionChanged.connect(self._update_detail_bar)

        hdr = self.apps_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.apps_table.setColumnWidth(1, 165)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.apps_table.setColumnWidth(2, 92)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.apps_table.setColumnWidth(3, 78)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        self.apps_table.setColumnWidth(4, 86)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Interactive)
        self.apps_table.setColumnWidth(5, 92)
        clay.addWidget(self.apps_table, 1)

        # Bottom Detail & Action Bar
        self.detail_bar = QFrame()
        self.detail_bar.setObjectName("uninstDetailBar")
        dlay = QVBoxLayout(self.detail_bar)
        dlay.setContentsMargins(10, 8, 10, 8)
        dlay.setSpacing(6)

        dtext = QVBoxLayout()
        dtext.setSpacing(2)
        self.detail_title_lbl = QLabel()
        self.detail_title_lbl.setWordWrap(True)
        self.detail_title_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.detail_path_lbl = QLabel()
        self.detail_path_lbl.setFont(self._mono_font)
        self.detail_path_lbl.setWordWrap(True)
        self.detail_path_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.detail_path_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        dtext.addWidget(self.detail_title_lbl)
        dtext.addWidget(self.detail_path_lbl)
        dlay.addLayout(dtext)

        dbtn_flow = FlowLayout(margin=0, h_spacing=6, v_spacing=6)
        self.uninstall_btn = QPushButton()
        self.uninstall_btn.setProperty("variant", "primary")
        self.uninstall_btn.setIconSize(QSize(13, 13))
        self.uninstall_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.uninstall_btn.clicked.connect(self._on_uninstall_selected)

        self.scan_leftovers_btn = QPushButton()
        self.scan_leftovers_btn.setIconSize(QSize(13, 13))
        self.scan_leftovers_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_leftovers_btn.clicked.connect(self._on_scan_selected_leftovers)

        self.open_loc_btn = QPushButton()
        self.open_loc_btn.setIconSize(QSize(13, 13))
        self.open_loc_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_loc_btn.clicked.connect(self._on_open_selected_location)

        dbtn_flow.addWidget(self.uninstall_btn)
        dbtn_flow.addWidget(self.scan_leftovers_btn)
        dbtn_flow.addWidget(self.open_loc_btn)
        dlay.addLayout(dbtn_flow)
        clay.addWidget(self.detail_bar)

        self.hint_lbl = QLabel()
        self.hint_lbl.setWordWrap(True)
        self.hint_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        clay.addWidget(self.hint_lbl)
        root.addWidget(card, 1)

    def _filter_label(self, key: str) -> str:
        mapping = {
            "all": ("uninst.filter_all", "All Apps"),
            "games": ("uninst.filter_games", "Games (Steam / Epic / ...)"),
            "win32_msi": ("uninst.filter_win32_msi", "Classic (Win32 / MSI)"),
            "store": ("uninst.filter_store", "Microsoft Store"),
            "large_500mb": ("uninst.filter_large", "Large (500 MB+)"),
            "ghost": ("uninst.filter_ghost", "Ghost / Missing"),
        }
        k, fb = mapping.get(key, ("uninst.filter_all", "All Apps"))
        return self._tx(k, fb)

    def _source_label(self, source: str) -> str:
        labels = {
            "steam": "Steam",
            "epic": "Epic",
            "riot": "Riot",
            "ea": "EA",
            "ubisoft": "Ubisoft",
            "gog": "GOG",
            "battlenet": "Battle.net",
            "web_app": self._tx("uninst.src_web_app", "Web App"),
            "store": "Store",
            "msi": "MSI",
        }
        return labels.get((source or "").lower(), "Win32")

    def showEvent(self, event: Any) -> None:  # noqa: N802
        super().showEvent(event)
        if not self._loaded and not self._refresh_scheduled:
            self._refresh_scheduled = True
            QTimer.singleShot(0, self._deferred_initial_refresh)

    def _deferred_initial_refresh(self) -> None:
        self._refresh_scheduled = False
        if not self._loaded:
            self.refresh()

    def set_demo_mode(self, is_demo: bool) -> None:
        was = self._is_demo
        self._is_demo = bool(is_demo)
        if was != self._is_demo:
            self._loaded = False
            if self._is_demo:
                self.set_apps(generate_demo_uninstallable_apps())
            elif self.isVisible():
                self.refresh()
        elif self._is_demo and not self._loaded:
            self.set_apps(generate_demo_uninstallable_apps())

    def set_apps(self, apps: list[UninstallableApp]) -> None:
        self._apps = list(apps)
        self._loaded = True
        if not self._initializing:
            self._apply_filters()

    def focus_app(self, query: str) -> None:
        """Jump to this tab and pre-fill search with a specific application name."""
        if not self._loaded:
            self.refresh()
        self.filter_combo.setCurrentIndex(0)
        self.search_edit.setText((query or "").strip())
        if self.apps_table.rowCount() > 0:
            self.apps_table.selectRow(0)

    def refresh(self) -> None:
        if self._is_demo:
            self.set_apps(generate_demo_uninstallable_apps())
            return
        if self._load_worker is not None and self._load_worker.isRunning():
            return
        self.refresh_btn.setEnabled(False)
        self.status_lbl.setText(self._tx("uninst.loading", "Loading installed applications..."))
        self._load_worker = InstalledAppsLoadWorker(include_store=True, demo_mode=False, parent=self)
        self._load_worker.finished_ok.connect(self._on_apps_loaded)
        self._load_worker.start()

    def _on_apps_loaded(self, apps: list) -> None:
        self._load_worker = None
        self.refresh_btn.setEnabled(True)
        self.status_lbl.setText("")
        self.set_apps(apps)

    def _update_kpis(self) -> None:
        p = get_palette(self._theme)
        tot = len(self._apps)
        tot_size = sum(max(0, int(a.size_bytes)) for a in self._apps)
        ghosts = sum(1 for a in self._apps if a.is_ghost)

        self.kpi_total_val.setText(str(tot))
        self.kpi_total_val.setStyleSheet(f"font-size: 20px; font-weight: 800; color: {p['accent']}; border: none; background: transparent;")
        self.kpi_size_val.setText(_fmt_bytes(tot_size) if tot_size > 0 else "—")
        self.kpi_size_val.setStyleSheet(f"font-size: 20px; font-weight: 800; color: {p['text']}; border: none; background: transparent;")
        self.kpi_ghost_val.setText(str(ghosts))
        self.kpi_ghost_val.setStyleSheet(
            f"font-size: 20px; font-weight: 800; color: {p['warning'] if ghosts > 0 else p['healthy']}; border: none; background: transparent;"
        )
        self.kpi_cleaned_val.setText(str(self._last_cleaned_count))
        self.kpi_cleaned_val.setStyleSheet(
            f"font-size: 20px; font-weight: 800; color: {p['healthy'] if self._last_cleaned_count > 0 else p['text_muted']}; border: none; background: transparent;"
        )

    def _apply_filters(self) -> None:
        p = get_palette(self._theme)
        query = self.search_edit.text().strip().lower()
        flt = str(self.filter_combo.currentData() or "all")

        filtered: list[UninstallableApp] = []
        for app in self._apps:
            if flt == "games" and not is_game_source(app.source):
                continue
            elif flt == "win32_msi" and app.source not in ("win32", "msi"):
                continue
            elif flt == "store" and app.source != "store":
                continue
            elif flt == "large_500mb" and app.size_bytes < _LARGE_BYTES:
                continue
            elif flt == "ghost" and not app.is_ghost:
                continue
            if query:
                blob = f"{app.name} {app.publisher} {app.version} {app.install_location}".lower()
                if query not in blob:
                    continue
            filtered.append(app)
        self._filtered = filtered
        self._update_kpis()
        self.count_lbl.setText(
            self._tx("uninst.count_label", "{shown} / {total}", shown=len(filtered), total=len(self._apps))
        )

        c_warning = QColor(p["warning"])
        c_muted = QColor(p["text_muted"])
        c_healthy = QColor(p["healthy"])
        c_accent = QColor(p["accent"])
        c_primary = QColor(p["primary"])
        ghost_tip = self._tx("uninst.ghost_tooltip", "Ghost entry: install folder or uninstaller is missing on disk.")
        prot_tip = self._tx("uninst.protected_tooltip", "System runtime or GPU driver — uninstall with caution.")

        self.apps_table.setUpdatesEnabled(False)
        self.apps_table.setSortingEnabled(False)
        try:
            self.apps_table.setRowCount(len(filtered))
            for row, app in enumerate(filtered):
                prefix = ""
                if app.is_ghost:
                    prefix = "⚠ "
                elif app.is_protected:
                    prefix = "🛡 "
                name_i = QTableWidgetItem(f"{prefix}{app.name}")
                name_i.setFont(self._bold_font)
                name_i.setData(Qt.ItemDataRole.UserRole, app)
                if app.is_ghost:
                    name_i.setForeground(c_warning)
                    name_i.setToolTip(ghost_tip)
                elif app.is_protected:
                    name_i.setToolTip(prot_tip)

                pub_i = QTableWidgetItem(app.publisher or "—")
                pub_i.setForeground(c_muted)
                ver_i = QTableWidgetItem(app.version or "—")
                ver_i.setFont(self._mono_font)
                ver_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

                src_i = QTableWidgetItem(self._source_label(app.source))
                src_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if is_game_source(app.source):
                    src_i.setForeground(c_healthy)
                elif app.source == "store":
                    src_i.setForeground(c_accent)
                elif app.source == "msi":
                    src_i.setForeground(c_primary)
                else:
                    src_i.setForeground(c_muted)

                size_i = _NumericItem(_fmt_bytes(app.size_bytes), app.size_bytes)
                size_i.setFont(self._mono_font)
                size_i.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

                date_i = QTableWidgetItem(app.install_date or "—")
                date_i.setFont(self._mono_font)
                date_i.setForeground(c_muted)
                date_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

                self.apps_table.setItem(row, 0, name_i)
                self.apps_table.setItem(row, 1, pub_i)
                self.apps_table.setItem(row, 2, ver_i)
                self.apps_table.setItem(row, 3, src_i)
                self.apps_table.setItem(row, 4, size_i)
                self.apps_table.setItem(row, 5, date_i)
        finally:
            self.apps_table.setSortingEnabled(True)
            self.apps_table.setUpdatesEnabled(True)
        self._update_detail_bar()

    def _selected_app(self, row: int | None = None) -> UninstallableApp | None:
        if row is None:
            row = self.apps_table.currentRow()
        if row < 0:
            return None
        it = self.apps_table.item(row, 0)
        if it is None:
            return None
        data = it.data(Qt.ItemDataRole.UserRole)
        return data if isinstance(data, UninstallableApp) else None

    def _update_detail_bar(self) -> None:
        app = self._selected_app()
        if app is None:
            self.detail_title_lbl.setText(self._tx("uninst.select_prompt", "Select an application to inspect or uninstall."))
            self.detail_path_lbl.setText("")
            self.uninstall_btn.setEnabled(False)
            self.scan_leftovers_btn.setEnabled(False)
            self.open_loc_btn.setEnabled(False)
            return

        tag = ""
        if app.is_ghost:
            tag = f" · [{self._tx('uninst.badge_ghost', 'GHOST')}]"
        elif app.is_protected:
            tag = f" · [{self._tx('uninst.badge_protected', 'PROTECTED')}]"
        self.detail_title_lbl.setText(f"{app.name} ({self._source_label(app.source)}){tag}")
        self.detail_path_lbl.setText(app.install_location or app.full_registry_path or app.package_full_name or "—")
        busy = self._is_busy()
        self.uninstall_btn.setEnabled(not busy and not app.is_ghost)
        self.scan_leftovers_btn.setEnabled(not busy)
        self.open_loc_btn.setEnabled(bool(app.install_location))

    def _is_busy(self) -> bool:
        return bool(
            (self._uninst_worker is not None and self._uninst_worker.isRunning())
            or (self._scan_worker is not None and self._scan_worker.isRunning())
        )

    def _set_busy(self, busy: bool, status: str = "") -> None:
        self.ghost_scan_btn.setEnabled(not busy)
        self.general_scan_btn.setEnabled(not busy)
        self.custom_search_btn.setEnabled(not busy)
        self.refresh_btn.setEnabled(not busy)
        self.status_lbl.setText(status)
        self._update_detail_bar()

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def _on_uninstall_selected(self) -> None:
        app = self._selected_app()
        if app is None or app.is_ghost or self._is_busy():
            return

        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Warning if app.is_protected else QMessageBox.Icon.Question)
        box.setWindowTitle(self._tx("uninst.confirm_uninst_title", "Confirm Deep Uninstall"))
        body = self._tx(
            "uninst.confirm_uninst_body",
            "Run the official uninstaller for '{name}' and then scan for leftovers?\n\nNo leftovers are deleted until you review and approve them.",
            name=app.name,
        )
        if app.is_protected:
            body += "\n\n" + self._tx(
                "uninst.confirm_protected_warn",
                "⚠ WARNING: This looks like a shared runtime or GPU driver. Removing it may break games or apps.",
            )
        box.setText(body)
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        box.setDefaultButton(QMessageBox.StandardButton.No)

        rp_cb: QCheckBox | None = None
        if is_admin() or self._is_demo:
            rp_cb = QCheckBox(self._tx("uninst.chk_restore_point", "Create System Restore Point first (recommended)"))
            rp_cb.setChecked(False)
            box.setCheckBox(rp_cb)

        if box.exec() != int(QMessageBox.StandardButton.Yes):
            return

        create_rp = bool(rp_cb.isChecked()) if rp_cb is not None else False
        self._pending_scan_subject = app.name
        self._pending_scan_mode = "app"
        self._set_busy(
            True,
            self._tx("uninst.running_uninstaller", "Running official uninstaller for {name}...", name=app.name),
        )
        self._uninst_worker = UninstallProcessWorker(
            app,
            create_restore_point=create_rp,
            prefer_quiet=False,
            demo_mode=self._is_demo,
            parent=self,
        )
        self._uninst_worker.finished_ok.connect(lambda ok, msg, rp_ok, rp_msg, a=app: self._on_uninstaller_finished(a, ok, msg, rp_ok, rp_msg))
        self._uninst_worker.start()

    def _on_uninstaller_finished(
        self, app: UninstallableApp, ok: bool, msg: str, _rp_ok: bool, _rp_msg: str
    ) -> None:
        self._uninst_worker = None
        if not ok and msg == "admin_required":
            self._set_busy(False)
            QMessageBox.warning(
                self,
                self._tx("nav.uninstaller", "App Uninstaller"),
                self._tx("uninst.err_admin_required", "Administrator privileges are required to uninstall this application."),
            )
            return
        if not ok and msg == "no_uninstall_command":
            self._set_busy(False)
            QMessageBox.warning(
                self,
                self._tx("nav.uninstaller", "App Uninstaller"),
                self._tx("uninst.err_no_command", "No valid uninstall command was found. You can still use 'Scan Leftovers Only'."),
            )
            return
        if not ok:
            self._set_busy(False)
            ans = QMessageBox.question(
                self,
                self._tx("uninst.uninst_incomplete_title", "Uninstaller Did Not Finish"),
                self._tx(
                    "uninst.uninst_incomplete_body",
                    "The official uninstaller for '{name}' did not finish cleanly ({detail}) — it may have been cancelled or refused removal.\n\nDo you still want to scan for leftovers?",
                    name=app.name,
                    detail=msg or "unknown",
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return

        # Proceed directly to leftover scan so the user can review remnants
        self._start_leftover_scan(mode="app", app=app, subject=app.name)

    def _on_scan_selected_leftovers(self) -> None:
        app = self._selected_app()
        if app is None or self._is_busy():
            return
        self._start_leftover_scan(mode="app", app=app, subject=app.name)

    def _on_scan_ghost_orphans(self) -> None:
        if self._is_busy():
            return
        self._start_leftover_scan(
            mode="ghost",
            app=None,
            subject=self._tx("uninst.ghost_subject", "Orphan / Ghost Leftovers"),
        )

    def _on_scan_general_leftovers(self) -> None:
        if self._is_busy():
            return
        self._start_leftover_scan(
            mode="general",
            app=None,
            subject=self._tx("uninst.general_subject", "General Forgotten Leftovers"),
        )

    def _on_search_uninstalled_app(self) -> None:
        if self._is_busy():
            return
        query, ok = QInputDialog.getText(
            self,
            self._tx("uninst.custom_title", "Search Uninstalled App / Game"),
            self._tx(
                "uninst.custom_prompt",
                "Enter the exact name of an uninstalled app or game (min 4 chars, e.g. Valorant, Cyberpunk 2077):",
            ),
        )
        if not ok:
            return
        clean = query.strip()
        if not is_valid_custom_query(clean):
            QMessageBox.warning(
                self,
                self._tx("uninst.custom_title", "Search Uninstalled App / Game"),
                self._tx(
                    "uninst.custom_invalid",
                    "Query is too short or too generic. Enter a specific app/game name (at least 4 characters).",
                ),
            )
            return
        self._start_leftover_scan(mode="custom", app=None, custom_query=clean, subject=clean)

    def _start_leftover_scan(
        self,
        *,
        mode: str,
        app: UninstallableApp | None,
        subject: str,
        custom_query: str = "",
    ) -> None:
        self._pending_scan_subject = subject
        self._pending_scan_mode = mode
        self._set_busy(True, self._tx("uninst.scanning_leftovers", "Scanning leftover layers for {name}...", name=subject))
        self._scan_worker = LeftoverScanWorker(
            mode=mode,
            app=app,
            all_apps=self._apps,
            custom_query=custom_query,
            demo_mode=self._is_demo,
            parent=self,
        )
        self._scan_worker.finished_ok.connect(self._on_leftover_scan_done)
        self._scan_worker.start()

    def _on_leftover_scan_done(self, items: list[LeftoverItem]) -> None:
        self._scan_worker = None
        subject = self._pending_scan_subject
        self._set_busy(False)
        if not items:
            QMessageBox.information(
                self,
                self._tx("nav.uninstaller", "App Uninstaller"),
                self._tx("uninst.no_leftovers", "No leftover items found for '{name}'. Everything looks clean!", name=subject),
            )
            return

        dlg = LeftoverReviewDialog(
            items,
            subject,
            self._tr,
            theme=self._theme,
            is_demo=self._is_demo,
            parent=self,
        )
        dlg.exec()
        if dlg.cleanup_result is not None:
            self._last_cleaned_count += dlg.cleanup_result.removed_count
            self._update_kpis()
            if not self._is_demo and dlg.cleanup_result.removed_count > 0:
                self.refresh()

    def _on_open_selected_location(self) -> None:
        app = self._selected_app()
        if app is None or not app.install_location:
            return
        if self._is_demo:
            QApplication.clipboard().setText(app.install_location)
            QMessageBox.information(
                self,
                self._tx("nav.uninstaller", "App Uninstaller"),
                self._tx("kernel.demo_open_hint", "Demo Mode: path copied instead of opening Explorer:\n{path}", path=app.install_location),
            )
            return
        norm = os.path.normpath(app.install_location)
        if not os.path.exists(norm):
            QMessageBox.warning(
                self,
                self._tx("nav.uninstaller", "App Uninstaller"),
                self._tx("uninst.path_missing", "Folder no longer exists on disk:\n{path}", path=norm),
            )
            return
        subprocess.Popen(["explorer.exe", norm])

    def _on_open_backups(self) -> None:
        if self._is_demo:
            QMessageBox.information(
                self,
                self._tx("nav.uninstaller", "App Uninstaller"),
                self._tx("uninst.backups_demo_note", "Demo Mode: registry backups are disabled during simulated cleanups."),
            )
            return
        bdir = get_backup_dir()
        subprocess.Popen(["explorer.exe", str(bdir)])

    def _on_context_menu(self, pos: QPoint) -> None:
        item = self.apps_table.itemAt(pos)
        if item is None:
            return
        self.apps_table.selectRow(item.row())
        app = self._selected_app(item.row())
        if app is None:
            return
        menu = QMenu(self)
        act_uninst = menu.addAction(self._tx("uninst.btn_uninstall_scan", "Uninstall + Deep Scan"))
        act_uninst.setEnabled(not app.is_ghost and not self._is_busy())
        act_scan = menu.addAction(self._tx("uninst.btn_scan_leftovers", "Scan Leftovers Only"))
        act_open = menu.addAction(self._tx("uninst.btn_open_loc", "Open Location"))
        act_open.setEnabled(bool(app.install_location))
        act_copy_reg = menu.addAction(self._tx("uninst.ctx_copy_reg", "Copy Registry Key"))
        act_copy_reg.setEnabled(bool(app.full_registry_path))

        chosen = menu.exec(self.apps_table.viewport().mapToGlobal(pos))
        if chosen is act_uninst:
            self._on_uninstall_selected()
        elif chosen is act_scan:
            self._on_scan_selected_leftovers()
        elif chosen is act_open:
            self._on_open_selected_location()
        elif chosen is act_copy_reg and app.full_registry_path:
            QApplication.clipboard().setText(app.full_registry_path)

    # ------------------------------------------------------------------
    # Theme & Localization
    # ------------------------------------------------------------------
    def apply_theme(self, theme: str) -> None:
        target = "light" if theme == "light" else "dark"
        if self._applied_theme == target:
            return
        self._applied_theme = target
        self._theme = target
        p = get_palette(self._theme)
        self.title_icon_lbl.setPixmap(make_pixmap("trash", p["accent"], 16))
        self.refresh_btn.setIcon(make_icon("scan", p["text"], 13))
        self.ghost_scan_btn.setIcon(make_icon("search", "#ffffff", 13))
        self.general_scan_btn.setIcon(make_icon("cluster", p["accent"], 13))
        self.custom_search_btn.setIcon(make_icon("alert", p["warning"], 13))
        self.open_backups_btn.setIcon(make_icon("folder", p["text"], 13))
        self.uninstall_btn.setIcon(make_icon("trash", "#ffffff", 13))
        self.scan_leftovers_btn.setIcon(make_icon("search", p["accent"], 13))
        self.open_loc_btn.setIcon(make_icon("external_link", p["text"], 13))

        for lbl in (self.kpi_total_lbl, self.kpi_size_lbl, self.kpi_ghost_lbl, self.kpi_cleaned_lbl):
            lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 11px; font-weight: 600; border: none; background: transparent;")
        self.count_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 11px; font-weight: 700;")
        self.status_lbl.setStyleSheet(f"color: {p['accent']}; font-size: 11px; font-weight: 600;")
        self.hint_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 11px;")
        self.detail_bar.setStyleSheet(
            f"QFrame#uninstDetailBar {{ background: {p['input_bg']}; border: 1px solid {p['border']}; border-radius: 8px; }}"
        )
        self.detail_title_lbl.setStyleSheet(
            f"color: {p['text']}; font-size: 12px; font-weight: 700; border: none; background: transparent;"
        )
        self.detail_path_lbl.setStyleSheet(
            f"color: {p['accent']}; font-size: 11px; border: none; background: transparent;"
        )
        if not self._initializing:
            self._apply_filters()

    def retranslate_ui(self) -> None:
        self.kpi_total_lbl.setText(self._tx("uninst.kpi_total", "Installed Apps"))
        self.kpi_size_lbl.setText(self._tx("uninst.kpi_size", "Estimated Total Size"))
        self.kpi_ghost_lbl.setText(self._tx("uninst.kpi_ghosts", "Ghost / Missing Entries"))
        self.kpi_cleaned_lbl.setText(self._tx("uninst.kpi_cleaned", "Leftovers Cleaned"))

        self.search_edit.setPlaceholderText(self._tx("uninst.search_placeholder", "Filter app, publisher, or path..."))
        prev_idx = self.filter_combo.currentIndex()
        self.filter_combo.blockSignals(True)
        for i, key in enumerate(_FILTER_ORDER):
            self.filter_combo.setItemText(i, self._filter_label(key))
        self.filter_combo.setCurrentIndex(max(0, prev_idx))
        self.filter_combo.blockSignals(False)

        self.refresh_btn.setText(self._tx("startup.refresh", "Refresh"))
        self.ghost_scan_btn.setText(self._tx("uninst.btn_scan_ghosts", "Scan Ghost / Orphan Leftovers"))
        self.general_scan_btn.setText(self._tx("uninst.btn_general_scan", "Discover Forgotten Leftovers"))
        self.custom_search_btn.setText(self._tx("uninst.btn_search_uninstalled", "Search Uninstalled App / Game..."))
        self.open_backups_btn.setText(self._tx("uninst.btn_open_backups", "Open Backups"))

        self.apps_table.setHorizontalHeaderLabels([
            self._tx("uninst.col_app", "Application"),
            self._tx("uninst.col_publisher", "Publisher"),
            self._tx("uninst.col_version", "Version"),
            self._tx("uninst.col_source", "Source"),
            self._tx("uninst.col_size", "Size"),
            self._tx("uninst.col_date", "Install Date"),
        ])

        self.uninstall_btn.setText(self._tx("uninst.btn_uninstall_scan", "Uninstall + Deep Scan"))
        self.scan_leftovers_btn.setText(self._tx("uninst.btn_scan_leftovers", "Scan Leftovers Only"))
        self.open_loc_btn.setText(self._tx("uninst.btn_open_loc", "Open Location"))
        self.hint_lbl.setText(
            self._tx(
                "uninst.safety_hint",
                "Files go to the Windows Recycle Bin and registry entries are automatically backed up to .reg files before deletion. Protected runtimes & shared publisher folders are guarded.",
            )
        )
        if not self._initializing:
            self._apply_filters()

    def shutdown(self) -> None:
        for w in (self._load_worker, self._uninst_worker, self._scan_worker):
            if w is not None and w.isRunning():
                w.wait(1500)
        self._load_worker = None
        self._uninst_worker = None
        self._scan_worker = None
