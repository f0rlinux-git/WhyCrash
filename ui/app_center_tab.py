"""Unified 9th view: App Center (Bulk Install • Bulk Update • Uninstall & Leftovers)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt6.QtCore import QSize, Qt, QUrl
from PyQt6.QtGui import QColor, QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.app_center import (
    WINGET_STORE_URI,
    CatalogApp,
    CatalogCategory,
    CatalogPreset,
    QueueResultItem,
    WingetEnvScanWorker,
    WingetSearchWorker,
    WingetSourceRefreshWorker,
    WingetStatus,
    WingetUpgradeItem,
    WingetUpgradeScanWorker,
    build_powershell_install_script,
    export_app_profile,
    export_installed_pc_profile,
    import_app_profile,
    is_catalog_app_installed,
    load_app_catalog,
    match_registry_installed,
)
from core.i18n import Translator
from ui.app_queue_dialog import AppQueueDialog
from ui.icons import make_icon
from ui.styles import get_palette
from ui.uninstaller_tab import UninstallerTabWidget

_CAT_ALL = "__all__"
_CAT_CUSTOM = "__custom__"


class AppCenterTabWidget(QWidget):
    """Unified App Center housing Bulk Install, Bulk Update, and Deep Uninstaller."""

    def __init__(self, translator: Translator, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = "light" if theme == "light" else "dark"
        self._is_demo = False

        self._categories: list[CatalogCategory] = []
        self._presets: list[CatalogPreset] = []
        self._catalog_apps: list[CatalogApp] = []
        self._custom_apps: list[CatalogApp] = []
        self._categories, self._presets, self._catalog_apps = load_app_catalog()

        self._selected_ids: set[str] = set()
        self._installed_map: dict[str, str] = {}
        self._reg_apps: list[Any] = []
        self._winget_status = WingetStatus(available=True, version="")
        self._active_category = _CAT_ALL
        self._visible_apps: list[CatalogApp] = []
        self._env_scanned = False
        self._last_upgrade_err = ""
        self._uninstaller_theme_dirty = False
        self._update_theme_dirty = False
        self._install_theme_dirty = False

        # Update sub-tab state
        self._upgrades: list[WingetUpgradeItem] = []
        self._filtered_upgrades: list[WingetUpgradeItem] = []
        self._selected_upgrade_ids: set[str] = set()
        self._upgrades_scanned = False
        self._upgraded_session_count = 0

        # Background workers
        self._env_worker: WingetEnvScanWorker | None = None
        self._search_worker: WingetSearchWorker | None = None
        self._refresh_worker: WingetSourceRefreshWorker | None = None
        self._upgrade_worker: WingetUpgradeScanWorker | None = None

        self._preset_buttons: dict[str, QPushButton] = {}
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)
        self._mono_font = QFont("Consolas", 9)

        self._build_ui()
        self.retranslate_ui()
        self.apply_theme(self._theme)

    def _tx(self, key: str, fallback: str, **kwargs: Any) -> str:
        val = self._tr.t(key, **kwargs)
        if val == key:
            return fallback.format(**kwargs) if kwargs else fallback
        return val

    def _all_apps(self) -> list[CatalogApp]:
        by_low: set[str] = {a.id.lower() for a in self._catalog_apps}
        combined = list(self._catalog_apps)
        for c in self._custom_apps:
            if c.id.lower() not in by_low:
                by_low.add(c.id.lower())
                combined.append(c)
        return combined

    def _build_kpi_card(self) -> tuple[QFrame, QLabel, QLabel]:
        card = QFrame()
        card.setProperty("card", True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(2)
        val_lbl = QLabel("0")
        val_lbl.setStyleSheet("font-size: 20px; font-weight: 800; border: none; background: transparent;")
        lbl = QLabel()
        lbl.setStyleSheet("font-size: 11px; font-weight: 600; border: none; background: transparent;")
        lay.addWidget(val_lbl)
        lay.addWidget(lbl)
        return card, val_lbl, lbl

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(8)

        self.tabs = QTabWidget()
        self.tabs.currentChanged.connect(self._on_subtab_changed)

        self._install_page = QWidget()
        self._build_install_page(self._install_page)
        self.tabs.addTab(self._install_page, "")

        self._update_page = QWidget()
        self._build_update_page(self._update_page)
        self.tabs.addTab(self._update_page, "")

        self.uninstaller_tab = UninstallerTabWidget(self._tr, self._theme, self)
        self.tabs.addTab(self.uninstaller_tab, "")

        root.addWidget(self.tabs)

    def _build_install_page(self, page: QWidget) -> None:
        lay = QVBoxLayout(page)
        lay.setContentsMargins(2, 10, 2, 2)
        lay.setSpacing(10)

        # Winget missing/warning banner
        self.winget_banner = QFrame()
        self.winget_banner.setProperty("card", True)
        wb_lay = QHBoxLayout(self.winget_banner)
        wb_lay.setContentsMargins(12, 8, 12, 8)
        wb_lay.setSpacing(8)
        self.winget_banner_lbl = QLabel()
        self.winget_banner_lbl.setWordWrap(True)
        wb_lay.addWidget(self.winget_banner_lbl, 1)
        self.refresh_src_btn = QPushButton()
        self.refresh_src_btn.setProperty("variant", "secondary")
        self.refresh_src_btn.clicked.connect(self._on_refresh_sources)
        self.open_store_btn = QPushButton()
        self.open_store_btn.setProperty("variant", "primary")
        self.open_store_btn.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(WINGET_STORE_URI)))
        wb_lay.addWidget(self.refresh_src_btn)
        wb_lay.addWidget(self.open_store_btn)
        self.winget_banner.setVisible(False)
        lay.addWidget(self.winget_banner)

        # Quick-pick presets bar
        preset_frame = QFrame()
        preset_frame.setProperty("card", True)
        pf_lay = QHBoxLayout(preset_frame)
        pf_lay.setContentsMargins(12, 8, 12, 8)
        pf_lay.setSpacing(8)
        self.presets_lbl = QLabel()
        self.presets_lbl.setStyleSheet("font-size: 11px; font-weight: 700; border: none; background: transparent;")
        pf_lay.addWidget(self.presets_lbl)
        for preset in self._presets:
            btn = QPushButton()
            btn.setCheckable(True)
            btn.setProperty("variant", "chip")
            btn.setIconSize(QSize(14, 14))
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _chk=False, pid=preset.id: self._on_preset_clicked(pid))
            self._preset_buttons[preset.id] = btn
            pf_lay.addWidget(btn)
        pf_lay.addStretch(1)
        lay.addWidget(preset_frame)

        # Toolbar row
        tb = QHBoxLayout()
        tb.setSpacing(8)
        self.search_edit = QLineEdit()
        self.search_edit.setMinimumWidth(220)
        self.search_edit.textChanged.connect(self._apply_catalog_filters)
        self.search_edit.returnPressed.connect(self._on_live_winget_search)
        tb.addWidget(self.search_edit, 1)

        self.live_search_btn = QPushButton()
        self.live_search_btn.setProperty("variant", "secondary")
        self.live_search_btn.setIconSize(QSize(14, 14))
        self.live_search_btn.clicked.connect(self._on_live_winget_search)
        tb.addWidget(self.live_search_btn)

        self.hide_installed_chk = QCheckBox()
        self.hide_installed_chk.stateChanged.connect(self._apply_catalog_filters)
        tb.addWidget(self.hide_installed_chk)

        self.select_shown_btn = QPushButton()
        self.select_shown_btn.setProperty("variant", "ghost")
        self.select_shown_btn.clicked.connect(self._on_select_shown)
        tb.addWidget(self.select_shown_btn)

        self.clear_sel_btn = QPushButton()
        self.clear_sel_btn.setProperty("variant", "ghost")
        self.clear_sel_btn.clicked.connect(self._on_clear_selection)
        tb.addWidget(self.clear_sel_btn)

        # Export Profile Menu
        self.export_profile_btn = QPushButton()
        self.export_profile_btn.setProperty("variant", "secondary")
        self.export_profile_btn.setIconSize(QSize(14, 14))
        self.export_menu = QMenu(self)
        self.export_installed_action = self.export_menu.addAction("")
        self.export_installed_action.triggered.connect(self._on_export_installed_profile)
        self.export_selected_action = self.export_menu.addAction("")
        self.export_selected_action.triggered.connect(self._on_export_selected_profile)
        self.export_profile_btn.setMenu(self.export_menu)
        tb.addWidget(self.export_profile_btn)

        self.import_profile_btn = QPushButton()
        self.import_profile_btn.setProperty("variant", "secondary")
        self.import_profile_btn.setIconSize(QSize(14, 14))
        self.import_profile_btn.clicked.connect(self._on_import_profile_dialog)
        tb.addWidget(self.import_profile_btn)

        self.rescan_env_btn = QPushButton()
        self.rescan_env_btn.setProperty("variant", "ghost")
        self.rescan_env_btn.setIconSize(QSize(14, 14))
        self.rescan_env_btn.clicked.connect(self._start_env_scan)
        tb.addWidget(self.rescan_env_btn)
        lay.addLayout(tb)

        # Main splitter: Category sidebar + App table
        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.category_list = QListWidget()
        self.category_list.setMinimumWidth(190)
        self.category_list.setMaximumWidth(250)
        self.category_list.setIconSize(QSize(15, 15))
        self.category_list.currentItemChanged.connect(self._on_category_changed)
        splitter.addWidget(self.category_list)

        self.catalog_table = QTableWidget(0, 6)
        self.catalog_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.catalog_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.catalog_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.catalog_table.setAlternatingRowColors(True)
        self.catalog_table.verticalHeader().setVisible(False)
        ch = self.catalog_table.horizontalHeader()
        ch.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.catalog_table.setColumnWidth(0, 38)
        ch.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.catalog_table.setColumnWidth(1, 210)
        ch.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        ch.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        ch.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        ch.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.catalog_table.cellClicked.connect(self._on_catalog_cell_clicked)
        self.catalog_table.itemChanged.connect(self._on_catalog_item_changed)
        splitter.addWidget(self.catalog_table)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        lay.addWidget(splitter, 1)

        # Sticky bottom action bar
        action_bar = QFrame()
        action_bar.setProperty("card", True)
        ab_lay = QHBoxLayout(action_bar)
        ab_lay.setContentsMargins(14, 10, 14, 10)
        ab_lay.setSpacing(10)

        self.sel_summary_lbl = QLabel()
        self.sel_summary_lbl.setStyleSheet("font-size: 13px; font-weight: 700; border: none; background: transparent;")
        ab_lay.addWidget(self.sel_summary_lbl)

        self.winget_ver_lbl = QLabel()
        self.winget_ver_lbl.setObjectName("mutedLabel")
        self.winget_ver_lbl.setStyleSheet("font-size: 11px; border: none; background: transparent;")
        ab_lay.addWidget(self.winget_ver_lbl)
        ab_lay.addStretch(1)

        self.install_status_lbl = QLabel()
        self.install_status_lbl.setObjectName("mutedLabel")
        self.install_status_lbl.setStyleSheet("font-size: 11px; border: none; background: transparent;")
        ab_lay.addWidget(self.install_status_lbl)

        self.copy_ps_btn = QPushButton()
        self.copy_ps_btn.setProperty("variant", "secondary")
        self.copy_ps_btn.setIconSize(QSize(14, 14))
        self.copy_ps_btn.clicked.connect(self._on_copy_powershell)
        ab_lay.addWidget(self.copy_ps_btn)

        self.install_btn = QPushButton()
        self.install_btn.setProperty("variant", "primary")
        self.install_btn.setIconSize(QSize(15, 15))
        self.install_btn.setMinimumHeight(34)
        self.install_btn.clicked.connect(self._on_install_selected)
        ab_lay.addWidget(self.install_btn)
        lay.addWidget(action_bar)

    def _build_update_page(self, page: QWidget) -> None:
        lay = QVBoxLayout(page)
        lay.setContentsMargins(2, 10, 2, 2)
        lay.setSpacing(10)

        # KPI cards
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)
        c1, self.upd_kpi_avail_val, self.upd_kpi_avail_lbl = self._build_kpi_card()
        c2, self.upd_kpi_sel_val, self.upd_kpi_sel_lbl = self._build_kpi_card()
        c3, self.upd_kpi_done_val, self.upd_kpi_done_lbl = self._build_kpi_card()
        kpi_row.addWidget(c1)
        kpi_row.addWidget(c2)
        kpi_row.addWidget(c3)
        kpi_row.addStretch(1)
        lay.addLayout(kpi_row)

        # Toolbar
        tb = QHBoxLayout()
        tb.setSpacing(8)
        self.upd_scan_btn = QPushButton()
        self.upd_scan_btn.setProperty("variant", "secondary")
        self.upd_scan_btn.setIconSize(QSize(14, 14))
        self.upd_scan_btn.clicked.connect(self._start_upgrade_scan)
        tb.addWidget(self.upd_scan_btn)

        self.upd_search_edit = QLineEdit()
        self.upd_search_edit.textChanged.connect(self._apply_upgrade_filters)
        tb.addWidget(self.upd_search_edit, 1)

        self.upd_sel_all_btn = QPushButton()
        self.upd_sel_all_btn.setProperty("variant", "ghost")
        self.upd_sel_all_btn.clicked.connect(self._on_upgrade_select_all)
        tb.addWidget(self.upd_sel_all_btn)

        self.upd_clear_btn = QPushButton()
        self.upd_clear_btn.setProperty("variant", "ghost")
        self.upd_clear_btn.clicked.connect(self._on_upgrade_clear_selection)
        tb.addWidget(self.upd_clear_btn)

        self.upd_run_sel_btn = QPushButton()
        self.upd_run_sel_btn.setProperty("variant", "primary")
        self.upd_run_sel_btn.clicked.connect(lambda: self._on_run_upgrades(all_items=False))
        tb.addWidget(self.upd_run_sel_btn)

        self.upd_run_all_btn = QPushButton()
        self.upd_run_all_btn.setProperty("variant", "secondary")
        self.upd_run_all_btn.clicked.connect(lambda: self._on_run_upgrades(all_items=True))
        tb.addWidget(self.upd_run_all_btn)
        lay.addLayout(tb)

        self.upd_status_lbl = QLabel()
        self.upd_status_lbl.setObjectName("mutedLabel")
        self.upd_status_lbl.setStyleSheet("font-size: 12px; padding: 2px 4px;")
        lay.addWidget(self.upd_status_lbl)

        self.upd_table = QTableWidget(0, 6)
        self.upd_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.upd_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.upd_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.upd_table.setAlternatingRowColors(True)
        self.upd_table.verticalHeader().setVisible(False)
        uh = self.upd_table.horizontalHeader()
        uh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.upd_table.setColumnWidth(0, 38)
        uh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        uh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        uh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        uh.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        uh.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.upd_table.cellClicked.connect(self._on_upgrade_cell_clicked)
        self.upd_table.itemChanged.connect(self._on_upgrade_item_changed)
        lay.addWidget(self.upd_table, 1)

    # ------------------------------------------------------------------
    # Lifecycle, Demo Mode, Theme, Localization
    # ------------------------------------------------------------------
    def showEvent(self, event: Any) -> None:  # noqa: N802
        super().showEvent(event)
        if not self._env_scanned:
            self._start_env_scan()

    def _on_subtab_changed(self, index: int) -> None:
        if index == 0 and self._install_theme_dirty:
            self._install_theme_dirty = False
            self._rebuild_category_list()
            self._apply_catalog_filters()
        elif index == 1:
            if self._update_theme_dirty:
                self._update_theme_dirty = False
                self._apply_upgrade_filters()
            if not self._upgrades_scanned:
                self._start_upgrade_scan()
        elif index == 2 and self._uninstaller_theme_dirty:
            self._uninstaller_theme_dirty = False
            self.uninstaller_tab.apply_theme(self._theme)

    def set_demo_mode(self, is_demo: bool) -> None:
        changed = self._is_demo != bool(is_demo)
        self._is_demo = bool(is_demo)
        self.uninstaller_tab.set_demo_mode(self._is_demo)
        if changed or not self._env_scanned:
            self._env_scanned = False
            self._upgrades_scanned = False
            self._start_env_scan()
            if self.tabs.currentIndex() == 1:
                self._start_upgrade_scan()

    def focus_uninstaller_app(self, query: str) -> None:
        self.tabs.setCurrentIndex(2)
        self.uninstaller_tab.focus_app(query)

    def _category_label(self, cat_id: str) -> str:
        lang = self._tr.language
        if cat_id == _CAT_ALL:
            return self._tx("appcenter.cat_all", "All Categories")
        if cat_id == _CAT_CUSTOM:
            return self._tx("appcenter.cat_custom", "Custom / Imported")
        for c in self._categories:
            if c.id == cat_id:
                return c.label(lang)
        return cat_id

    def _category_icon(self, cat_id: str) -> str:
        if cat_id == _CAT_ALL:
            return "overview"
        if cat_id == _CAT_CUSTOM:
            return "search"
        for c in self._categories:
            if c.id == cat_id:
                return c.icon
        return "tool"

    def _refresh_env_status_label(self) -> None:
        if not self._env_scanned:
            return
        if self._winget_status.available:
            self.install_status_lbl.setText(
                self._tx("appcenter.status_installed_count", "{n} installed apps detected", n=len(self._installed_map))
            )
        else:
            self.install_status_lbl.setText("")

    def _refresh_upgrade_status_label(self) -> None:
        if not self._upgrades_scanned:
            return
        if self._last_upgrade_err:
            self.upd_status_lbl.setText(self._last_upgrade_err)
        elif not self._upgrades:
            self.upd_status_lbl.setText(self._tx("appcenter.upd_all_current", "All winget applications are up to date!"))
        else:
            self.upd_status_lbl.setText(
                self._tx("appcenter.upd_found_count", "{n} application update(s) available.", n=len(self._upgrades))
            )

    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        p = get_palette(self._theme)
        cur = self.tabs.currentIndex()

        self.live_search_btn.setIcon(make_icon("search", p["text"], 14))
        self.export_profile_btn.setIcon(make_icon("export", p["text"], 14))
        self.import_profile_btn.setIcon(make_icon("folder", p["text"], 14))
        self.rescan_env_btn.setIcon(make_icon("scan", p["text_muted"], 14))
        self.copy_ps_btn.setIcon(make_icon("copy", p["text"], 14))
        self.install_btn.setIcon(make_icon("export", "#ffffff", 15))
        self.upd_scan_btn.setIcon(make_icon("scan", p["text"], 14))

        self.tabs.setTabIcon(0, make_icon("app_center", p["primary"], 15))
        self.tabs.setTabIcon(1, make_icon("update", p["accent"], 15))
        self.tabs.setTabIcon(2, make_icon("trash", p["text_muted"], 15))

        for preset in self._presets:
            btn = self._preset_buttons.get(preset.id)
            if btn is not None:
                btn.setIcon(make_icon(preset.icon, p["primary"] if btn.isChecked() else p["text_muted"], 14))

        self.winget_banner.setStyleSheet(
            f"QFrame {{ background-color: {p['banner_bg']}; border: 1px solid {p['banner_border']}; border-radius: 10px; }}"
        )
        self.winget_banner_lbl.setStyleSheet(f"color: {p['banner_text']}; font-size: 12px; font-weight: 600; border: none; background: transparent;")
        self.upd_kpi_avail_val.setStyleSheet(f"font-size: 20px; font-weight: 800; color: {p['accent']}; border: none; background: transparent;")
        self.upd_kpi_sel_val.setStyleSheet(f"font-size: 20px; font-weight: 800; color: {p['primary']}; border: none; background: transparent;")
        self.upd_kpi_done_val.setStyleSheet(f"font-size: 20px; font-weight: 800; color: {p['healthy']}; border: none; background: transparent;")

        self._install_theme_dirty = cur != 0
        self._update_theme_dirty = cur != 1
        self._uninstaller_theme_dirty = cur != 2

        if cur == 0:
            self._rebuild_category_list()
            self._apply_catalog_filters()
        elif cur == 1:
            self._apply_upgrade_filters()
        elif cur == 2:
            self.uninstaller_tab.apply_theme(self._theme)

    def retranslate_ui(self) -> None:
        lang = self._tr.language
        self.tabs.setTabText(0, self._tx("appcenter.subtab_install", "Install"))
        self.tabs.setTabText(1, self._tx("appcenter.subtab_update", "Update"))
        self.tabs.setTabText(2, self._tx("appcenter.subtab_uninstall", "Uninstall"))

        self.presets_lbl.setText(self._tx("appcenter.presets_label", "Quick Picks:"))
        for preset in self._presets:
            btn = self._preset_buttons.get(preset.id)
            if btn is not None:
                btn.setText(f"{preset.label(lang)} ({len(preset.app_ids)})".replace("&", "&&"))
                btn.setToolTip(preset.description(lang))

        self.winget_banner_lbl.setText(
            self._tx(
                "appcenter.winget_missing",
                "Windows Package Manager (winget) is not available or needs updating. Install App Installer from Microsoft Store or refresh sources.",
            )
        )
        self.refresh_src_btn.setText(self._tx("appcenter.btn_refresh_sources", "Refresh Sources"))
        self.open_store_btn.setText(self._tx("appcenter.btn_open_store", "Open App Installer"))

        self.search_edit.setPlaceholderText(
            self._tx("appcenter.search_placeholder", "Filter catalog or press Enter for live winget search...")
        )
        self.live_search_btn.setText(self._tx("appcenter.btn_winget_search", "Search Winget"))
        self.hide_installed_chk.setText(self._tx("appcenter.hide_installed", "Hide installed"))
        self.select_shown_btn.setText(self._tx("appcenter.btn_select_shown", "Select Shown"))
        self.clear_sel_btn.setText(self._tx("appcenter.btn_clear_sel", "Clear"))
        self.export_profile_btn.setText(self._tx("appcenter.btn_export_profile", "Export Profile"))
        self.export_installed_action.setText(
            self._tx("appcenter.menu_export_installed", "Backup Installed PC Apps (.json)")
        )
        self.export_selected_action.setText(
            self._tx("appcenter.menu_export_selected", "Export Current Selection (.json)")
        )
        self.import_profile_btn.setText(self._tx("appcenter.btn_import_profile", "Import (.json)"))
        self.rescan_env_btn.setToolTip(self._tx("appcenter.btn_rescan_installed", "Re-scan installed winget apps"))
        self.copy_ps_btn.setText(self._tx("appcenter.btn_copy_ps", "Copy PowerShell"))

        self.catalog_table.setHorizontalHeaderLabels([
            "",
            self._tx("appcenter.col_app", "Application"),
            self._tx("appcenter.col_category", "Category"),
            self._tx("appcenter.col_desc", "Description"),
            self._tx("appcenter.col_id", "Winget ID"),
            self._tx("appcenter.col_status", "Status"),
        ])

        # Update sub-tab
        self.upd_kpi_avail_lbl.setText(self._tx("appcenter.upd_kpi_avail", "Available Updates"))
        self.upd_kpi_sel_lbl.setText(self._tx("appcenter.upd_kpi_sel", "Selected"))
        self.upd_kpi_done_lbl.setText(self._tx("appcenter.upd_kpi_done", "Updated This Session"))
        self.upd_scan_btn.setText(self._tx("appcenter.upd_btn_scan", "Scan Updates"))
        self.upd_search_edit.setPlaceholderText(self._tx("appcenter.upd_search_ph", "Filter updatable apps..."))
        self.upd_sel_all_btn.setText(self._tx("appcenter.btn_select_all", "Select All"))
        self.upd_clear_btn.setText(self._tx("appcenter.btn_clear_sel", "Clear"))
        self.upd_run_sel_btn.setText(self._tx("appcenter.upd_btn_selected", "Upgrade Selected"))
        self.upd_run_all_btn.setText(self._tx("appcenter.upd_btn_all", "Upgrade All"))
        self.upd_table.setHorizontalHeaderLabels([
            "",
            self._tx("appcenter.col_app", "Application"),
            self._tx("appcenter.col_id", "Winget ID"),
            self._tx("appcenter.col_installed_ver", "Installed"),
            self._tx("appcenter.col_available_ver", "Available"),
            self._tx("appcenter.col_source", "Source"),
        ])

        self._rebuild_category_list()
        self._apply_catalog_filters()
        self._update_selection_summary()
        self._refresh_env_status_label()
        self._update_upgrade_kpis()
        self._apply_upgrade_filters()
        self._refresh_upgrade_status_label()
        self.uninstaller_tab.retranslate_ui()

    # ------------------------------------------------------------------
    # Install Sub-tab Logic
    # ------------------------------------------------------------------
    def _start_env_scan(self) -> None:
        if self._env_worker is not None and self._env_worker.isRunning():
            return
        self.install_status_lbl.setText(self._tx("appcenter.status_scanning", "Checking winget & installed apps..."))
        self.rescan_env_btn.setEnabled(False)
        self._env_worker = WingetEnvScanWorker(demo_mode=self._is_demo, parent=self)
        self._env_worker.scan_finished.connect(self._on_env_scan_finished)
        self._env_worker.start()

    def _check_app_installed(self, app: CatalogApp) -> tuple[bool, str]:
        found, ver = is_catalog_app_installed(app.id, self._installed_map)
        if not found and self._reg_apps:
            found, ver = match_registry_installed(app, self._reg_apps)
        return found, ver

    def _on_env_scan_finished(
        self,
        status: WingetStatus,
        installed: dict[str, str],
        reg_apps: list[Any] | None = None,
    ) -> None:
        self._env_scanned = True
        self._env_worker = None
        self._winget_status = status
        self._installed_map = dict(installed)
        self._reg_apps = list(reg_apps or [])
        self.rescan_env_btn.setEnabled(True)

        self.winget_banner.setVisible(not status.available)
        if status.available:
            self.winget_ver_lbl.setText(f"winget {status.version}")
        else:
            self.winget_ver_lbl.setText("winget N/A")

        for app in self._all_apps():
            found, ver = self._check_app_installed(app)
            app.is_installed = found
            app.installed_version = ver

        self._refresh_env_status_label()
        self._rebuild_category_list()
        self._apply_catalog_filters()
        self._update_selection_summary()

    def _on_refresh_sources(self) -> None:
        if self._refresh_worker is not None and self._refresh_worker.isRunning():
            return
        self.refresh_src_btn.setEnabled(False)
        self.install_status_lbl.setText(self._tx("appcenter.status_refreshing", "Refreshing winget sources..."))
        self._refresh_worker = WingetSourceRefreshWorker(demo_mode=self._is_demo, parent=self)
        self._refresh_worker.refresh_finished.connect(self._on_refresh_sources_done)
        self._refresh_worker.start()

    def _on_refresh_sources_done(self, ok: bool, msg: str) -> None:
        self._refresh_worker = None
        self.refresh_src_btn.setEnabled(True)
        if ok:
            self._start_env_scan()
        else:
            self.install_status_lbl.setText(msg or self._tx("appcenter.status_refresh_fail", "Source refresh failed."))

    def _rebuild_category_list(self) -> None:
        p = get_palette(self._theme)
        all_apps = self._all_apps()
        counts: dict[str, int] = {}
        sel_counts: dict[str, int] = {}
        for a in all_apps:
            cat = _CAT_CUSTOM if a.is_custom else a.category
            counts[cat] = counts.get(cat, 0) + 1
            if a.id in self._selected_ids:
                sel_counts[cat] = sel_counts.get(cat, 0) + 1

        self.category_list.blockSignals(True)
        self.category_list.clear()

        def _add(cat_id: str, count: int, sel: int) -> None:
            label = f"{self._category_label(cat_id)} ({count})"
            if sel > 0:
                label += f"  [{sel}]"
            item = QListWidgetItem(make_icon(self._category_icon(cat_id), p["primary"] if cat_id == self._active_category else p["text_muted"], 15), label)
            item.setData(Qt.ItemDataRole.UserRole, cat_id)
            self.category_list.addItem(item)
            if cat_id == self._active_category:
                self.category_list.setCurrentItem(item)

        _add(_CAT_ALL, len(all_apps), len(self._selected_ids))
        if self._custom_apps:
            _add(_CAT_CUSTOM, len(self._custom_apps), sel_counts.get(_CAT_CUSTOM, 0))
        for c in self._categories:
            _add(c.id, counts.get(c.id, 0), sel_counts.get(c.id, 0))

        self.category_list.blockSignals(False)

    def _on_category_changed(self, current: QListWidgetItem | None, _prev: QListWidgetItem | None) -> None:
        if current is None:
            return
        cat_id = str(current.data(Qt.ItemDataRole.UserRole) or _CAT_ALL)
        self._active_category = cat_id
        self._apply_catalog_filters()

    def _apply_catalog_filters(self) -> None:
        lang = self._tr.language
        p = get_palette(self._theme)
        q = self.search_edit.text().strip().lower()
        hide_inst = self.hide_installed_chk.isChecked()

        filtered: list[CatalogApp] = []
        for a in self._all_apps():
            if self._active_category == _CAT_CUSTOM and not a.is_custom:
                continue
            if self._active_category not in (_CAT_ALL, _CAT_CUSTOM) and (a.is_custom or a.category != self._active_category):
                continue
            if hide_inst and a.is_installed:
                continue
            if q:
                hay = f"{a.name} {a.publisher} {a.id} {a.description(lang)}".lower()
                if q not in hay:
                    continue
            filtered.append(a)

        self._visible_apps = filtered
        self.catalog_table.blockSignals(True)
        self.catalog_table.setRowCount(len(filtered))

        for row, app in enumerate(filtered):
            chk_item = QTableWidgetItem()
            chk_item.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            chk_item.setCheckState(Qt.CheckState.Checked if app.id in self._selected_ids else Qt.CheckState.Unchecked)
            chk_item.setData(Qt.ItemDataRole.UserRole, app.id)
            self.catalog_table.setItem(row, 0, chk_item)

            name_text = app.name
            if app.publisher:
                name_item = QTableWidgetItem(f"{name_text}  —  {app.publisher}")
            else:
                name_item = QTableWidgetItem(name_text)
            name_item.setFont(self._bold_font)
            name_item.setToolTip(f"{app.name}\n{app.publisher}\n{app.id}")
            self.catalog_table.setItem(row, 1, name_item)

            cat_txt = self._category_label(_CAT_CUSTOM if app.is_custom else app.category)
            self.catalog_table.setItem(row, 2, QTableWidgetItem(cat_txt))

            desc_item = QTableWidgetItem(app.description(lang))
            desc_item.setToolTip(app.description(lang))
            self.catalog_table.setItem(row, 3, desc_item)

            id_item = QTableWidgetItem(app.id)
            id_item.setFont(self._mono_font)
            self.catalog_table.setItem(row, 4, id_item)

            if app.is_installed:
                st_txt = self._tx("appcenter.badge_installed", "Installed")
                if app.installed_version and app.installed_version != "Installed":
                    st_txt = f"{st_txt} ({app.installed_version})"
                st_item = QTableWidgetItem(st_txt)
                st_item.setForeground(QColor(p["healthy"]))
            elif app.is_custom:
                st_item = QTableWidgetItem(self._tx("appcenter.badge_custom", "Custom"))
                st_item.setForeground(QColor(p["accent"]))
            elif app.popular:
                st_item = QTableWidgetItem(self._tx("appcenter.badge_popular", "Popular"))
                st_item.setForeground(QColor(p["primary"]))
            else:
                st_item = QTableWidgetItem("—")
                st_item.setForeground(QColor(p["text_muted"]))
            self.catalog_table.setItem(row, 5, st_item)

        self.catalog_table.blockSignals(False)
        self._sync_preset_chip_states()

    def _on_catalog_cell_clicked(self, row: int, col: int) -> None:
        if col == 0:
            return
        chk_item = self.catalog_table.item(row, 0)
        if chk_item is None:
            return
        new_state = Qt.CheckState.Unchecked if chk_item.checkState() == Qt.CheckState.Checked else Qt.CheckState.Checked
        chk_item.setCheckState(new_state)

    def _on_catalog_item_changed(self, item: QTableWidgetItem) -> None:
        if item.column() != 0:
            return
        aid = str(item.data(Qt.ItemDataRole.UserRole) or "")
        if not aid:
            return
        if item.checkState() == Qt.CheckState.Checked:
            self._selected_ids.add(aid)
        else:
            self._selected_ids.discard(aid)
        self._update_selection_summary()
        self._rebuild_category_list()
        self._sync_preset_chip_states()

    def _sync_preset_chip_states(self) -> None:
        p = get_palette(self._theme)
        for preset in self._presets:
            btn = self._preset_buttons.get(preset.id)
            if btn is None:
                continue
            all_in = bool(preset.app_ids) and all(aid in self._selected_ids for aid in preset.app_ids)
            btn.blockSignals(True)
            btn.setChecked(all_in)
            btn.setIcon(make_icon(preset.icon, p["primary"] if all_in else p["text_muted"], 14))
            btn.blockSignals(False)

    def _on_preset_clicked(self, preset_id: str) -> None:
        preset = next((pr for pr in self._presets if pr.id == preset_id), None)
        if preset is None:
            return
        all_in = all(aid in self._selected_ids for aid in preset.app_ids)
        if all_in:
            for aid in preset.app_ids:
                self._selected_ids.discard(aid)
        else:
            for aid in preset.app_ids:
                self._selected_ids.add(aid)
        self._apply_catalog_filters()
        self._rebuild_category_list()
        self._update_selection_summary()

    def _on_select_shown(self) -> None:
        for app in self._visible_apps:
            self._selected_ids.add(app.id)
        self._apply_catalog_filters()
        self._rebuild_category_list()
        self._update_selection_summary()

    def _on_clear_selection(self) -> None:
        self._selected_ids.clear()
        self._apply_catalog_filters()
        self._rebuild_category_list()
        self._update_selection_summary()

    def _update_selection_summary(self) -> None:
        all_by_id = {a.id: a for a in self._all_apps()}
        total_sel = len(self._selected_ids)
        already = sum(1 for aid in self._selected_ids if all_by_id.get(aid) and all_by_id[aid].is_installed)
        self.sel_summary_lbl.setText(
            self._tx("appcenter.sel_summary", "{n} selected ({inst} already installed)", n=total_sel, inst=already)
        )
        self.install_btn.setText(self._tx("appcenter.btn_install_selected", "Install Selected ({n})", n=total_sel))
        self.install_btn.setEnabled(total_sel > 0)
        self.copy_ps_btn.setEnabled(total_sel > 0)

    def _on_live_winget_search(self) -> None:
        q = self.search_edit.text().strip()
        if len(q) < 2:
            self.install_status_lbl.setText(self._tx("appcenter.search_too_short", "Enter at least 2 characters to search winget."))
            return
        if self._search_worker is not None and self._search_worker.isRunning():
            return
        self.live_search_btn.setEnabled(False)
        self.install_status_lbl.setText(self._tx("appcenter.status_searching_winget", "Searching winget for '{q}'...", q=q))
        self._search_worker = WingetSearchWorker(q, demo_mode=self._is_demo, parent=self)
        self._search_worker.search_finished.connect(self._on_live_winget_search_done)
        self._search_worker.start()

    def _on_live_winget_search_done(self, items: list[CatalogApp], err: str) -> None:
        self._search_worker = None
        self.live_search_btn.setEnabled(True)
        if err:
            self.install_status_lbl.setText(err)
            return

        existing_low = {a.id.lower() for a in self._all_apps()}
        added = 0
        for item in items:
            if item.id.lower() not in existing_low:
                found, ver = self._check_app_installed(item)
                item.is_installed = found
                item.installed_version = ver
                self._custom_apps.append(item)
                existing_low.add(item.id.lower())
                added += 1

        self.install_status_lbl.setText(
            self._tx("appcenter.status_search_done", "Found {total} winget matches ({added} added to list)", total=len(items), added=added)
        )
        if added > 0:
            self._active_category = _CAT_CUSTOM
        self._rebuild_category_list()
        self._apply_catalog_filters()

    def _on_copy_powershell(self) -> None:
        if not self._selected_ids:
            return
        ordered_ids = [a.id for a in self._all_apps() if a.id in self._selected_ids]
        script = build_powershell_install_script(ordered_ids)
        cb = QApplication.clipboard()
        if cb is not None and script:
            cb.setText(script)
            self.install_status_lbl.setText(
                self._tx("appcenter.ps_copied", "Copied PowerShell script for {n} apps.", n=len(ordered_ids))
            )

    def _on_install_selected(self) -> None:
        if not self._selected_ids:
            return
        if not self._winget_status.available and not self._is_demo:
            QMessageBox.warning(
                self,
                self._tx("appcenter.winget_req_title", "winget Required"),
                self._tx("appcenter.winget_missing", "Windows Package Manager (winget) is not available on this system."),
            )
            return

        all_apps = [a for a in self._all_apps() if a.id in self._selected_ids]
        to_install = [(a.id, a.name) for a in all_apps if not a.is_installed]
        skipped_inst = len(all_apps) - len(to_install)

        if not to_install:
            reply = QMessageBox.question(
                self,
                self._tx("appcenter.all_installed_title", "Already Installed"),
                self._tx("appcenter.all_installed_body", "All {n} selected apps appear to be installed already. Run winget install anyway?", n=len(all_apps)),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
            to_install = [(a.id, a.name) for a in all_apps]
            skipped_inst = 0
        else:
            msg = self._tx("appcenter.confirm_install_body", "Install {n} selected application(s) silently via winget?", n=len(to_install))
            if skipped_inst > 0:
                msg += "\n" + self._tx("appcenter.confirm_install_skip", "({s} already-installed app(s) will be skipped.)", s=skipped_inst)
            reply = QMessageBox.question(
                self,
                self._tx("appcenter.confirm_install_title", "Confirm Bulk Install"),
                msg,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        dlg = AppQueueDialog(
            to_install,
            mode="install",
            translator=self._tr,
            theme=self._theme,
            demo_mode=self._is_demo,
            parent=self,
        )
        dlg.exec()
        self._apply_queue_results_to_catalog(dlg.results)
        self._start_env_scan()

    def _apply_queue_results_to_catalog(self, results: list[QueueResultItem]) -> None:
        if not results:
            return
        by_id = {a.id: a for a in self._all_apps()}
        for r in results:
            if r.status in ("installed", "reboot_required", "already_installed") and r.app_id in by_id:
                by_id[r.app_id].is_installed = True
                if not by_id[r.app_id].installed_version:
                    by_id[r.app_id].installed_version = "Installed"
        self._apply_catalog_filters()
        self._update_selection_summary()

    # ------------------------------------------------------------------
    # Profile Export / Import
    # ------------------------------------------------------------------
    def _on_export_selected_profile(self) -> None:
        selected = [a for a in self._all_apps() if a.id in self._selected_ids]
        if not selected:
            QMessageBox.information(
                self,
                self._tx("appcenter.btn_export_profile", "Export Profile"),
                self._tx("appcenter.export_empty_sel", "Select at least one app before exporting your selection."),
            )
            return
        default_name = "whycrash-selection-profile.json"
        out_path, _ = QFileDialog.getSaveFileName(
            self,
            self._tx("appcenter.menu_export_selected", "Export Current Selection (.json)"),
            default_name,
            "JSON Files (*.json)",
        )
        if not out_path:
            return
        ok, err = export_app_profile(Path(out_path), selected, profile_name="Selected Apps", source_mode="catalog_selection")
        if ok:
            self.install_status_lbl.setText(
                self._tx("appcenter.export_ok", "Exported {n} apps to profile JSON.", n=len(selected))
            )
        else:
            QMessageBox.warning(self, self._tx("appcenter.btn_export_profile", "Export Profile"), err)

    def _on_export_installed_profile(self) -> None:
        if not self._installed_map:
            QMessageBox.information(
                self,
                self._tx("appcenter.btn_export_profile", "Export Profile"),
                self._tx("appcenter.export_no_installed", "No installed winget packages detected yet. Wait for scan or click Refresh."),
            )
            return
        out_path, _ = QFileDialog.getSaveFileName(
            self,
            self._tx("appcenter.menu_export_installed", "Backup Installed PC Apps (.json)"),
            "whycrash-pc-backup-profile.json",
            "JSON Files (*.json)",
        )
        if not out_path:
            return
        ok, cnt, err = export_installed_pc_profile(Path(out_path), self._catalog_apps, self._installed_map)
        if ok:
            self.install_status_lbl.setText(
                self._tx("appcenter.export_ok", "Exported {n} apps to profile JSON.", n=cnt)
            )
            QMessageBox.information(
                self,
                self._tx("appcenter.btn_export_profile", "Export Profile"),
                self._tx(
                    "appcenter.export_backup_done",
                    "Pre-format backup saved ({n} apps).\nAfter reinstalling Windows, drop this .json file onto WhyCrash to restore everything!",
                    n=cnt,
                ),
            )
        else:
            QMessageBox.warning(self, self._tx("appcenter.btn_export_profile", "Export Profile"), err)

    def _on_import_profile_dialog(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            self._tx("appcenter.btn_import_profile", "Import Profile (.json)"),
            "",
            "JSON Files (*.json)",
        )
        if path_str:
            self.import_profile_from_path(Path(path_str))

    def import_profile_from_path(self, path: Path) -> bool:
        """Import a WhyCrash profile JSON or winget export JSON and auto-select matched apps."""
        self.tabs.setCurrentIndex(0)
        res = import_app_profile(path, self._catalog_apps)
        if not res.ok:
            QMessageBox.warning(
                self,
                self._tx("appcenter.btn_import_profile", "Import Profile"),
                res.error or self._tx("appcenter.import_failed", "Could not read profile JSON."),
            )
            return False

        existing_custom = {a.id.lower() for a in self._custom_apps}
        for app in res.custom_apps:
            if app.id.lower() not in existing_custom:
                found, ver = self._check_app_installed(app)
                app.is_installed = found
                app.installed_version = ver
                self._custom_apps.append(app)
                existing_custom.add(app.id.lower())

        for aid in res.matched_catalog_ids:
            self._selected_ids.add(aid)
        for app in res.custom_apps:
            self._selected_ids.add(app.id)

        self._active_category = _CAT_ALL
        self._rebuild_category_list()
        self._apply_catalog_filters()
        self._update_selection_summary()

        total_loaded = len(res.matched_catalog_ids) + len(res.custom_apps)
        self.install_status_lbl.setText(
            self._tx(
                "appcenter.import_ok",
                "Imported '{name}': {m} catalog + {c} custom ({s} skipped)",
                name=res.profile_name,
                m=len(res.matched_catalog_ids),
                c=len(res.custom_apps),
                s=res.skipped_count,
            )
        )
        if total_loaded == 0:
            return False
        return True

    # ------------------------------------------------------------------
    # Update Sub-tab Logic
    # ------------------------------------------------------------------
    def _start_upgrade_scan(self) -> None:
        if self._upgrade_worker is not None and self._upgrade_worker.isRunning():
            return
        self.upd_scan_btn.setEnabled(False)
        self.upd_status_lbl.setText(self._tx("appcenter.upd_scanning", "Checking winget for available updates..."))
        self._upgrade_worker = WingetUpgradeScanWorker(demo_mode=self._is_demo, parent=self)
        self._upgrade_worker.upgrades_loaded.connect(self._on_upgrades_loaded)
        self._upgrade_worker.start()

    def _on_upgrades_loaded(self, items: list[WingetUpgradeItem], err: str) -> None:
        self._upgrades_scanned = True
        self._upgrade_worker = None
        self.upd_scan_btn.setEnabled(True)
        self._last_upgrade_err = err or ""
        if err:
            self._upgrades = []
        else:
            self._upgrades = list(items)
            valid_ids = {u.id for u in self._upgrades}
            self._selected_upgrade_ids &= valid_ids
        self._refresh_upgrade_status_label()
        self._update_upgrade_kpis()
        self._apply_upgrade_filters()

    def _update_upgrade_kpis(self) -> None:
        self.upd_kpi_avail_val.setText(str(len(self._upgrades)))
        self.upd_kpi_sel_val.setText(str(len(self._selected_upgrade_ids)))
        self.upd_kpi_done_val.setText(str(self._upgraded_session_count))
        self.upd_run_sel_btn.setEnabled(len(self._selected_upgrade_ids) > 0)
        self.upd_run_all_btn.setEnabled(len(self._upgrades) > 0)

    def _apply_upgrade_filters(self) -> None:
        p = get_palette(self._theme)
        q = self.upd_search_edit.text().strip().lower()
        rows: list[WingetUpgradeItem] = []
        for u in self._upgrades:
            if q and q not in f"{u.name} {u.id}".lower():
                continue
            rows.append(u)
        self._filtered_upgrades = rows

        self.upd_table.blockSignals(True)
        self.upd_table.setRowCount(len(rows))
        for r, u in enumerate(rows):
            chk = QTableWidgetItem()
            chk.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            chk.setCheckState(Qt.CheckState.Checked if u.id in self._selected_upgrade_ids else Qt.CheckState.Unchecked)
            chk.setData(Qt.ItemDataRole.UserRole, u.id)
            self.upd_table.setItem(r, 0, chk)

            name_it = QTableWidgetItem(u.name)
            name_it.setFont(self._bold_font)
            self.upd_table.setItem(r, 1, name_it)

            id_it = QTableWidgetItem(u.id)
            id_it.setFont(self._mono_font)
            self.upd_table.setItem(r, 2, id_it)

            self.upd_table.setItem(r, 3, QTableWidgetItem(u.installed_version))

            av_it = QTableWidgetItem(u.available_version)
            av_it.setForeground(QColor(p["healthy"]))
            av_it.setFont(self._bold_font)
            self.upd_table.setItem(r, 4, av_it)

            self.upd_table.setItem(r, 5, QTableWidgetItem(u.source))
        self.upd_table.blockSignals(False)

    def _on_upgrade_cell_clicked(self, row: int, col: int) -> None:
        if col == 0:
            return
        chk = self.upd_table.item(row, 0)
        if chk is not None:
            chk.setCheckState(Qt.CheckState.Unchecked if chk.checkState() == Qt.CheckState.Checked else Qt.CheckState.Checked)

    def _on_upgrade_item_changed(self, item: QTableWidgetItem) -> None:
        if item.column() != 0:
            return
        uid = str(item.data(Qt.ItemDataRole.UserRole) or "")
        if not uid:
            return
        if item.checkState() == Qt.CheckState.Checked:
            self._selected_upgrade_ids.add(uid)
        else:
            self._selected_upgrade_ids.discard(uid)
        self._update_upgrade_kpis()

    def _on_upgrade_select_all(self) -> None:
        for u in self._filtered_upgrades:
            self._selected_upgrade_ids.add(u.id)
        self._apply_upgrade_filters()
        self._update_upgrade_kpis()

    def _on_upgrade_clear_selection(self) -> None:
        self._selected_upgrade_ids.clear()
        self._apply_upgrade_filters()
        self._update_upgrade_kpis()

    def _on_run_upgrades(self, all_items: bool) -> None:
        targets = (
            [(u.id, u.name) for u in self._upgrades]
            if all_items
            else [(u.id, u.name) for u in self._upgrades if u.id in self._selected_upgrade_ids]
        )
        if not targets:
            return
        reply = QMessageBox.question(
            self,
            self._tx("appcenter.upd_confirm_title", "Confirm Bulk Upgrade"),
            self._tx("appcenter.upd_confirm_body", "Upgrade {n} application(s) silently via winget?", n=len(targets)),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        dlg = AppQueueDialog(
            targets,
            mode="upgrade",
            translator=self._tr,
            theme=self._theme,
            demo_mode=self._is_demo,
            parent=self,
        )
        dlg.exec()
        done_ids = {r.app_id for r in dlg.results if r.status in ("upgraded", "reboot_required")}
        self._upgraded_session_count += len(done_ids)
        if done_ids:
            self._upgrades = [u for u in self._upgrades if u.id not in done_ids]
            self._selected_upgrade_ids -= done_ids
        self._update_upgrade_kpis()
        self._apply_upgrade_filters()
        if not self._is_demo:
            self._start_upgrade_scan()

    # ------------------------------------------------------------------
    # Clean Shutdown
    # ------------------------------------------------------------------
    def shutdown(self) -> None:
        for worker in (self._env_worker, self._search_worker, self._refresh_worker, self._upgrade_worker):
            if worker is not None and worker.isRunning():
                worker.quit()
                worker.wait(2500)
        self.uninstaller_tab.shutdown()
