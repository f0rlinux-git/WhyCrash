"""Themed modal dialogs for the WhyCrash Driver Command Center.

Includes:
- DriverUpdateDialog: scans/displays official WHQL Windows Update drivers,
  shows a strictly READ-ONLY banner for any BIOS/UEFI firmware alerts
  (never installable here), and requires explicit confirmation before install.
- DriverBackupDialog: exports third-party drivers (Essential vs Full) or
  restores/installs .inf packages from a folder via pnputil.exe with explicit
  confirmation before every mutating action.
"""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import QSize, Qt, QUrl
from PyQt6.QtGui import QColor, QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QCheckBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.driver_scanner import (
    DriverRecord,
    DriverScanResult,
    catalog_search_query,
    extract_subsys_code,
    microsoft_catalog_exact_url,
    microsoft_catalog_url,
    resolve_driver_download_sources,
)
from core.driver_updater import (
    CatalogDriverEntry,
    CatalogInstallWorker,
    CatalogSearchWorker,
    DriverBackupEstimate,
    DriverBackupWorker,
    SystemDriverProfile,
    WuaDriverInstallWorker,
    WuaDriverScanWorker,
    WuaDriverUpdate,
    annotate_wua_updates_against_installed,
    detect_windows_os_label,
    estimate_driver_backup,
    filter_installable_wua_drivers,
)
from core.i18n import Translator
from core.utils import format_bytes, is_admin, relaunch_as_admin
from ui.icons import make_icon, make_pixmap
from ui.styles import get_palette, get_stylesheet


def _prompt_admin_relaunch(parent: QWidget, tr: Translator) -> None:
    """Warn the user that Administrator privileges are required and offer relaunch."""
    ans = QMessageBox.warning(
        parent,
        tr.t("drv.admin_required_title"),
        tr.t("drv.admin_required_body"),
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No,
    )
    if ans == QMessageBox.StandardButton.Yes:
        relaunch_as_admin()


class DriverUpdateDialog(QDialog):
    """Modal dialog for reviewing and installing official WHQL Windows Update drivers."""

    def __init__(
        self,
        translator: Translator,
        theme: str = "dark",
        profile: SystemDriverProfile | None = None,
        initial_updates: list[WuaDriverUpdate] | None = None,
        drv_scan: DriverScanResult | None = None,
        is_demo: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = "light" if theme == "light" else "dark"
        self._profile = profile
        self._drv_scan = drv_scan
        self._is_demo = bool(is_demo)
        self._installable: list[WuaDriverUpdate] = []
        self._firmware_alerts: list[WuaDriverUpdate] = []
        self._scan_worker: WuaDriverScanWorker | None = None
        self._install_worker: WuaDriverInstallWorker | None = None
        self._mono_font = QFont("Consolas", 10)
        self.changed = False
        self.last_updates: list[WuaDriverUpdate] = []
        self.scan_completed: bool = False

        self.setWindowTitle(translator.t("drv.upd_dlg_title"))
        self.setModal(True)
        self.resize(780, 590)
        self.setMinimumSize(640, 480)
        self.setStyleSheet(get_stylesheet(self._theme))
        self._build_ui()

        if initial_updates is not None:
            self._populate_updates(list(initial_updates))
        else:
            self._start_scan()

    @property
    def firmware_alerts(self) -> list[WuaDriverUpdate]:
        return list(self._firmware_alerts)

    @property
    def installable_updates(self) -> list[WuaDriverUpdate]:
        return list(self._installable)

    def _support_url(self) -> str:
        if self._profile is None:
            return ""
        if self._profile.bios_status and self._profile.bios_status.support_url:
            return self._profile.bios_status.support_url
        return self._profile.official_support_url or ""

    def _build_ui(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(10)

        # Header
        hdr = QHBoxLayout()
        hdr.setSpacing(10)
        ico = QLabel()
        ico.setFixedSize(22, 22)
        ico.setPixmap(make_pixmap("update", p["accent"], 20))
        hdr.addWidget(ico)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title_lbl = QLabel(tr.t("drv.upd_dlg_title"))
        title_lbl.setStyleSheet("font-size: 16px; font-weight: 700;")
        sub_lbl = QLabel(tr.t("drv.upd_dlg_subtitle"))
        sub_lbl.setWordWrap(True)
        sub_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 12px;")
        title_col.addWidget(title_lbl)
        title_col.addWidget(sub_lbl)
        hdr.addLayout(title_col, 1)
        root.addLayout(hdr)

        # Demo notice
        if self._is_demo:
            demo_box = QFrame()
            demo_box.setObjectName("corrBox")
            dl = QHBoxLayout(demo_box)
            dl.setContentsMargins(12, 8, 12, 8)
            dl.setSpacing(8)
            d_ico = QLabel()
            d_ico.setFixedSize(16, 16)
            d_ico.setPixmap(make_pixmap("demo", p["accent"], 16))
            d_lbl = QLabel(tr.t("drv.upd_demo_note").strip())
            d_lbl.setWordWrap(True)
            dl.addWidget(d_ico)
            dl.addWidget(d_lbl, 1)
            root.addWidget(demo_box)

        # Read-only BIOS/UEFI Firmware Alert Banner (NEVER installable)
        self.firmware_banner = QFrame()
        self.firmware_banner.setObjectName("uacBanner")
        self.firmware_banner.setVisible(False)
        fbl = QHBoxLayout(self.firmware_banner)
        fbl.setContentsMargins(12, 10, 12, 10)
        fbl.setSpacing(10)
        fw_ico = QLabel()
        fw_ico.setFixedSize(18, 18)
        fw_ico.setPixmap(make_pixmap("alert", p["banner_border"], 18))
        fbl.addWidget(fw_ico, 0, Qt.AlignmentFlag.AlignTop)

        fw_col = QVBoxLayout()
        fw_col.setSpacing(4)
        self.fw_banner_lbl = QLabel()
        self.fw_banner_lbl.setWordWrap(True)
        self.fw_banner_lbl.setStyleSheet("font-weight: 600; font-size: 12px;")
        self.fw_titles_lbl = QLabel()
        self.fw_titles_lbl.setWordWrap(True)
        self.fw_titles_lbl.setStyleSheet("font-size: 11px;")
        fw_col.addWidget(self.fw_banner_lbl)
        fw_col.addWidget(self.fw_titles_lbl)
        fbl.addLayout(fw_col, 1)

        self.fw_support_btn = QPushButton(tr.t("drv.btn_support_page"))
        self.fw_support_btn.setIcon(make_icon("external_link", p["banner_text"], 13))
        self.fw_support_btn.setIconSize(QSize(13, 13))
        self.fw_support_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.fw_support_btn.clicked.connect(self._open_support_page)
        fbl.addWidget(self.fw_support_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        root.addWidget(self.firmware_banner)

        # Selection toolbar
        sel_bar = QHBoxLayout()
        sel_bar.setSpacing(8)
        self.select_all_btn = QPushButton(tr.t("drv.upd_select_all"))
        self.select_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.select_all_btn.clicked.connect(lambda: self._set_all_checked(True))
        self.clear_all_btn = QPushButton(tr.t("drv.upd_clear_all"))
        self.clear_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_all_btn.clicked.connect(lambda: self._set_all_checked(False))
        self.rescan_btn = QPushButton(tr.t("drv.upd_rescan"))
        self.rescan_btn.setIcon(make_icon("scan", p["text"], 13))
        self.rescan_btn.setIconSize(QSize(13, 13))
        self.rescan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rescan_btn.clicked.connect(self._start_scan)
        sel_bar.addWidget(self.select_all_btn)
        sel_bar.addWidget(self.clear_all_btn)
        sel_bar.addStretch(1)
        sel_bar.addWidget(self.rescan_btn)
        root.addLayout(sel_bar)

        # Installable driver updates table
        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels([
            "",
            tr.t("drv.col_device"),
            tr.t("drv.col_class"),
            tr.t("drv.manufacturer"),
            tr.t("col.date"),
            tr.t("storage.col_size"),
        ])
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(32)
        self.table.setShowGrid(False)
        self.table.horizontalHeader().setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self.table.itemChanged.connect(self._on_item_changed)
        root.addWidget(self.table, 1)

        self.empty_lbl = QLabel(tr.t("drv.upd_none_found"))
        self.empty_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_lbl.setStyleSheet(f"color: {p['text_muted']}; padding: 20px; font-size: 13px;")
        self.empty_lbl.setVisible(False)
        root.addWidget(self.empty_lbl)

        # Restore point checkbox
        self.chk_restore_point = QCheckBox(tr.t("drv.upd_restore_point_chk"))
        self.chk_restore_point.setChecked(True)
        root.addWidget(self.chk_restore_point)

        # Progress bar + status banner + log view
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(False)
        root.addWidget(self.progress_bar)

        self.status_banner = QLabel()
        self.status_banner.setWordWrap(True)
        self.status_banner.setVisible(False)
        root.addWidget(self.status_banner)

        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setFont(self._mono_font)
        self.log_view.setMaximumHeight(130)
        self.log_view.setVisible(False)
        root.addWidget(self.log_view)

        # Footer buttons
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        btn_row.addStretch(1)
        self.close_btn = QPushButton(tr.t("drv.close"))
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.accept)
        self.install_btn = QPushButton(tr.t("drv.upd_install_selected", count=0))
        self.install_btn.setProperty("variant", "primary")
        self.install_btn.setIcon(make_icon("update", "#ffffff", 14))
        self.install_btn.setIconSize(QSize(14, 14))
        self.install_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.install_btn.setEnabled(False)
        self.install_btn.clicked.connect(self._on_install_clicked)
        btn_row.addWidget(self.close_btn)
        btn_row.addWidget(self.install_btn)
        root.addLayout(btn_row)

    def _open_support_page(self) -> None:
        from PyQt6.QtCore import QUrl
        from PyQt6.QtGui import QDesktopServices

        url = self._support_url()
        if url:
            QDesktopServices.openUrl(QUrl(url))

    def _set_status(self, text: str, kind: str = "info") -> None:
        p = get_palette(self._theme)
        color_map = {
            "info": (p["accent_soft"], p["accent"]),
            "ok": (p["healthy_soft"], p["healthy"]),
            "warn": (p["banner_bg"], p["banner_text"]),
            "error": (p["danger_bg"], p["danger_text"]),
        }
        bg, fg = color_map.get(kind, color_map["info"])
        self.status_banner.setText(text)
        self.status_banner.setStyleSheet(
            f"background:{bg}; color:{fg}; border-radius:8px; padding:8px 12px; font-size:12px; font-weight:600;"
        )
        self.status_banner.setVisible(bool(text))

    def _start_scan(self) -> None:
        if (self._scan_worker and self._scan_worker.isRunning()) or (
            self._install_worker and self._install_worker.isRunning()
        ):
            return
        self.table.setRowCount(0)
        self.table.setVisible(False)
        self.empty_lbl.setText(self._tr.t("drv.upd_scanning"))
        self.empty_lbl.setVisible(True)
        self.firmware_banner.setVisible(False)
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(True)
        self.rescan_btn.setEnabled(False)
        self.select_all_btn.setEnabled(False)
        self.clear_all_btn.setEnabled(False)
        self.install_btn.setEnabled(False)
        self.status_banner.setVisible(False)

        self._scan_worker = WuaDriverScanWorker(demo_mode=self._is_demo, parent=self)
        self._scan_worker.finished_ok.connect(self._on_scan_ok)
        self._scan_worker.failed.connect(self._on_scan_failed)
        self._scan_worker.start()

    def _on_scan_ok(self, updates: list) -> None:
        self._scan_worker = None
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(False)
        self.rescan_btn.setEnabled(True)
        self._populate_updates(list(updates))

    def _on_scan_failed(self, err: str) -> None:
        self._scan_worker = None
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setVisible(False)
        self.rescan_btn.setEnabled(True)
        self.empty_lbl.setText(self._tr.t("drv.upd_none_found"))
        self.empty_lbl.setVisible(True)
        self.table.setVisible(False)
        self._set_status(err, kind="error")
        self._update_install_btn()

    def _populate_updates(self, updates: list[WuaDriverUpdate]) -> None:
        tr = self._tr
        p = get_palette(self._theme)
        self.last_updates = list(updates)
        self.scan_completed = True
        installable, fw_alerts = filter_installable_wua_drivers(updates)
        annotate_wua_updates_against_installed(installable, self._drv_scan)
        self._installable = installable
        self._firmware_alerts = fw_alerts

        # Strictly READ-ONLY firmware banner
        if fw_alerts:
            self.fw_banner_lbl.setText(tr.t("drv.bios_readonly_banner", count=len(fw_alerts)))
            titles_text = "\n".join(f"• {fw.title}" for fw in fw_alerts)
            self.fw_titles_lbl.setText(titles_text)
            self.fw_support_btn.setVisible(bool(self._support_url()))
            self.firmware_banner.setVisible(True)
        else:
            self.firmware_banner.setVisible(False)

        # Installable WHQL drivers ONLY
        self.table.blockSignals(True)
        self.table.setRowCount(len(installable))
        for row, upd in enumerate(installable):
            chk_item = QTableWidgetItem()
            chk_item.setFlags(
                Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
            )
            is_older = bool(upd.is_older_than_installed)
            chk_item.setCheckState(Qt.CheckState.Unchecked if is_older else Qt.CheckState.Checked)
            chk_item.setData(Qt.ItemDataRole.UserRole, upd.update_id)
            chk_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            title_item = QTableWidgetItem(upd.title)
            cls_item = QTableWidgetItem(upd.driver_class or "—")
            cls_item.setForeground(QColor(p["text_muted"]))
            mfg_item = QTableWidgetItem(upd.driver_manufacturer or "—")
            if is_older:
                dt_label = f"{upd.driver_ver_date or '—'} ({tr.t('drv.wua_older_tag')})"
                dt_item = QTableWidgetItem(dt_label)
                dt_item.setForeground(QColor(p["warning"]))
                tip = tr.t(
                    "drv.wua_older_tip",
                    installed_ver=upd.installed_version or "—",
                    installed_date=upd.installed_date or "—",
                )
                title_item.setToolTip(tip)
                dt_item.setToolTip(tip)
            else:
                dt_item = QTableWidgetItem(upd.driver_ver_date or "—")
                dt_item.setForeground(QColor(p["text_muted"]))
            sz_txt = format_bytes(upd.size_bytes) if upd.size_bytes > 0 else "—"
            sz_item = QTableWidgetItem(sz_txt)
            sz_item.setFont(self._mono_font)
            sz_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            self.table.setItem(row, 0, chk_item)
            self.table.setItem(row, 1, title_item)
            self.table.setItem(row, 2, cls_item)
            self.table.setItem(row, 3, mfg_item)
            self.table.setItem(row, 4, dt_item)
            self.table.setItem(row, 5, sz_item)

        self.table.resizeColumnsToContents()
        self.table.setColumnWidth(0, 38)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.blockSignals(False)

        has_rows = bool(installable)
        self.table.setVisible(has_rows)
        self.empty_lbl.setText(tr.t("drv.upd_none_found"))
        self.empty_lbl.setVisible(not has_rows)
        self.select_all_btn.setEnabled(has_rows)
        self.clear_all_btn.setEnabled(has_rows)
        self._update_install_btn()

    def _selected_update_ids(self) -> list[str]:
        ids: list[str] = []
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item is not None and item.checkState() == Qt.CheckState.Checked:
                uid = str(item.data(Qt.ItemDataRole.UserRole) or "")
                if uid:
                    ids.append(uid)
        return ids

    def _set_all_checked(self, checked: bool) -> None:
        state = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
        self.table.blockSignals(True)
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item is not None:
                item.setCheckState(state)
        self.table.blockSignals(False)
        self._update_install_btn()

    def _on_item_changed(self, _item: QTableWidgetItem) -> None:
        self._update_install_btn()

    def _update_install_btn(self) -> None:
        ids = self._selected_update_ids()
        running = (self._scan_worker is not None and self._scan_worker.isRunning()) or (
            self._install_worker is not None and self._install_worker.isRunning()
        )
        self.install_btn.setText(self._tr.t("drv.upd_install_selected", count=len(ids)))
        self.install_btn.setEnabled((not running) and bool(ids))

    def _on_install_clicked(self) -> None:
        ids = self._selected_update_ids()
        if not ids:
            return
        if not self._is_demo and not is_admin():
            _prompt_admin_relaunch(self, self._tr)
            return

        rp_on = self.chk_restore_point.isChecked()
        rp_txt = self._tr.t("report.yes") if rp_on else self._tr.t("report.no")
        body = self._tr.t("drv.upd_confirm_body", count=len(ids), rp=rp_txt)
        if self._is_demo:
            body += self._tr.t("drv.upd_demo_note")

        ans = QMessageBox.question(
            self,
            self._tr.t("drv.upd_confirm_title"),
            body,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self.log_view.clear()
        self.log_view.setVisible(True)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(5)
        self.progress_bar.setVisible(True)
        self.status_banner.setVisible(False)
        self.install_btn.setEnabled(False)
        self.rescan_btn.setEnabled(False)
        self.select_all_btn.setEnabled(False)
        self.clear_all_btn.setEnabled(False)
        self.chk_restore_point.setEnabled(False)
        self.table.setEnabled(False)
        self.close_btn.setEnabled(False)

        self._install_worker = WuaDriverInstallWorker(
            update_ids=ids,
            create_restore_point=rp_on,
            demo_mode=self._is_demo,
            parent=self,
        )
        self._install_worker.log_line.connect(self.log_view.appendPlainText)
        self._install_worker.progress_pct.connect(self.progress_bar.setValue)
        self._install_worker.finished_result.connect(self._on_install_finished)
        self._install_worker.start()

    def _on_install_finished(self, res: dict) -> None:
        self._install_worker = None
        self.progress_bar.setValue(100)
        self.rescan_btn.setEnabled(True)
        self.select_all_btn.setEnabled(bool(self._installable))
        self.clear_all_btn.setEnabled(bool(self._installable))
        self.chk_restore_point.setEnabled(True)
        self.table.setEnabled(True)
        self.close_btn.setEnabled(True)
        self._update_install_btn()

        installed = int(res.get("installed_count", 0))
        failed = int(res.get("failed_count", 0))
        err = str(res.get("error", "") or "")
        reboot = bool(res.get("reboot_required", False))
        ok = bool(res.get("ok", False))

        if ok and installed > 0:
            self.changed = True
            if reboot:
                self._set_status(self._tr.t("drv.upd_done_reboot", installed=installed), kind="warn")
            else:
                self._set_status(self._tr.t("drv.upd_done_ok", installed=installed), kind="ok")
        elif ok:
            self._set_status(self._tr.t("drv.upd_done_ok", installed=installed), kind="ok")
        else:
            if installed > 0:
                self.changed = True
            self._set_status(
                self._tr.t("drv.upd_done_err", installed=installed, failed=failed, err=err),
                kind="error",
            )

    def reject(self) -> None:
        if self._install_worker and self._install_worker.isRunning():
            return
        if self._scan_worker and self._scan_worker.isRunning():
            self._scan_worker.wait(1500)
        super().reject()

    def closeEvent(self, event) -> None:  # type: ignore[override]
        if self._install_worker and self._install_worker.isRunning():
            event.ignore()
            return
        if self._scan_worker and self._scan_worker.isRunning():
            self._scan_worker.wait(1500)
        super().closeEvent(event)


class DriverBackupDialog(QDialog):
    """Modal dialog for exporting (Essential/Full) and restoring third-party drivers."""

    def __init__(
        self,
        translator: Translator,
        theme: str = "dark",
        drv_scan: DriverScanResult | None = None,
        is_demo: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = "light" if theme == "light" else "dark"
        self._drv_scan = drv_scan
        self._is_demo = bool(is_demo)
        self._estimate: DriverBackupEstimate = estimate_driver_backup(drv_scan)
        self._worker: DriverBackupWorker | None = None
        self._current_action: str = ""
        self._mono_font = QFont("Consolas", 10)
        self.changed = False

        self.setWindowTitle(translator.t("drv.bkp_dlg_title"))
        self.setModal(True)
        self.resize(670, 640)
        self.setMinimumSize(560, 540)
        self.setAcceptDrops(True)
        self.setStyleSheet(get_stylesheet(self._theme))
        self._build_ui()

    def _build_ui(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)
        est = self._estimate

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        # Header
        hdr = QHBoxLayout()
        hdr.setSpacing(10)
        ico = QLabel()
        ico.setFixedSize(20, 20)
        ico.setPixmap(make_pixmap("folder", p["accent"], 20))
        hdr.addWidget(ico)
        title_lbl = QLabel(tr.t("drv.bkp_dlg_title"))
        title_lbl.setStyleSheet("font-size: 16px; font-weight: 700;")
        hdr.addWidget(title_lbl, 1)
        root.addLayout(hdr)

        if self._is_demo:
            demo_box = QFrame()
            demo_box.setObjectName("corrBox")
            dl = QHBoxLayout(demo_box)
            dl.setContentsMargins(12, 8, 12, 8)
            dl.setSpacing(8)
            d_ico = QLabel()
            d_ico.setFixedSize(16, 16)
            d_ico.setPixmap(make_pixmap("demo", p["accent"], 16))
            d_lbl = QLabel(tr.t("drv.upd_demo_note").strip())
            d_lbl.setWordWrap(True)
            dl.addWidget(d_ico)
            dl.addWidget(d_lbl, 1)
            root.addWidget(demo_box)

        # Section 1: Export Backup
        exp_card = QFrame()
        exp_card.setObjectName("inspectorCard")
        el = QVBoxLayout(exp_card)
        el.setContentsMargins(14, 12, 14, 12)
        el.setSpacing(8)
        exp_title = QLabel(tr.t("drv.bkp_section_export"))
        exp_title.setObjectName("sectionTitle")
        el.addWidget(exp_title)

        self.mode_group = QButtonGroup(self)
        self.rb_essential = QRadioButton(
            tr.t(
                "drv.bkp_mode_essential",
                count=est.essential_count,
                size=format_bytes(est.essential_estimated_bytes),
            )
        )
        self.rb_essential.setChecked(True)
        self.rb_full = QRadioButton(
            tr.t(
                "drv.bkp_mode_full",
                count=est.total_third_party_count,
                size=format_bytes(est.total_estimated_bytes),
            )
        )
        self.mode_group.addButton(self.rb_essential)
        self.mode_group.addButton(self.rb_full)
        el.addWidget(self.rb_essential)
        el.addWidget(self.rb_full)

        hint_lbl = QLabel(tr.t("drv.bkp_mode_hint"))
        hint_lbl.setWordWrap(True)
        hint_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 11px;")
        el.addWidget(hint_lbl)

        exp_row = QHBoxLayout()
        exp_row.setSpacing(8)
        self.export_dir_edit = QLineEdit()
        self.export_dir_edit.setPlaceholderText(tr.t("drv.bkp_folder_placeholder"))
        self.export_browse_btn = QPushButton(tr.t("drv.bkp_browse"))
        self.export_browse_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.export_browse_btn.clicked.connect(self._browse_export_dir)
        self.export_btn = QPushButton(tr.t("drv.bkp_start_btn"))
        self.export_btn.setProperty("variant", "primary")
        self.export_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.export_btn.clicked.connect(self._on_export_clicked)
        exp_row.addWidget(self.export_dir_edit, 1)
        exp_row.addWidget(self.export_browse_btn)
        exp_row.addWidget(self.export_btn)
        el.addLayout(exp_row)
        root.addWidget(exp_card)

        # Section 2: Restore / Install from Folder (.inf)
        res_card = QFrame()
        res_card.setObjectName("inspectorCard")
        rl = QVBoxLayout(res_card)
        rl.setContentsMargins(14, 12, 14, 12)
        rl.setSpacing(8)
        res_title = QLabel(tr.t("drv.bkp_section_restore"))
        res_title.setObjectName("sectionTitle")
        rl.addWidget(res_title)

        res_row = QHBoxLayout()
        res_row.setSpacing(8)
        self.restore_dir_edit = QLineEdit()
        self.restore_dir_edit.setPlaceholderText(tr.t("drv.bkp_restore_placeholder"))
        self.restore_browse_btn = QPushButton(tr.t("drv.bkp_browse"))
        self.restore_browse_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.restore_browse_btn.clicked.connect(self._browse_restore_dir)
        self.restore_btn = QPushButton(tr.t("drv.bkp_restore_btn"))
        self.restore_btn.setProperty("variant", "secondary")
        self.restore_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.restore_btn.clicked.connect(self._on_restore_clicked)
        res_row.addWidget(self.restore_dir_edit, 1)
        res_row.addWidget(self.restore_browse_btn)
        res_row.addWidget(self.restore_btn)
        rl.addLayout(res_row)
        root.addWidget(res_card)

        # Section 3: Install Driver Package (.cab / .zip)
        arc_card = QFrame()
        arc_card.setObjectName("inspectorCard")
        al = QVBoxLayout(arc_card)
        al.setContentsMargins(14, 12, 14, 12)
        al.setSpacing(8)
        arc_title = QLabel(tr.t("drv.bkp_section_archive"))
        arc_title.setObjectName("sectionTitle")
        al.addWidget(arc_title)

        arc_row = QHBoxLayout()
        arc_row.setSpacing(8)
        self.archive_file_edit = QLineEdit()
        self.archive_file_edit.setPlaceholderText(tr.t("drv.bkp_archive_placeholder"))
        self.archive_browse_btn = QPushButton(tr.t("drv.bkp_browse"))
        self.archive_browse_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.archive_browse_btn.clicked.connect(self._browse_archive_file)
        self.archive_install_btn = QPushButton(tr.t("drv.bkp_archive_btn"))
        self.archive_install_btn.setProperty("variant", "secondary")
        self.archive_install_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.archive_install_btn.clicked.connect(self._on_archive_clicked)
        arc_row.addWidget(self.archive_file_edit, 1)
        arc_row.addWidget(self.archive_browse_btn)
        arc_row.addWidget(self.archive_install_btn)
        al.addLayout(arc_row)

        arc_hint = QLabel(tr.t("drv.bkp_archive_hint"))
        arc_hint.setWordWrap(True)
        arc_hint.setStyleSheet(f"color: {p['text_muted']}; font-size: 11px;")
        al.addWidget(arc_hint)
        root.addWidget(arc_card)

        # Progress + Status + Logs
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(False)
        root.addWidget(self.progress_bar)

        self.status_banner = QLabel()
        self.status_banner.setWordWrap(True)
        self.status_banner.setVisible(False)
        root.addWidget(self.status_banner)

        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setFont(self._mono_font)
        self.log_view.setVisible(False)
        root.addWidget(self.log_view, 1)

        root.addStretch(0)

        # Footer
        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self.close_btn = QPushButton(tr.t("drv.close"))
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.accept)
        btn_row.addWidget(self.close_btn)
        root.addLayout(btn_row)

    def _browse_export_dir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self,
            self._tr.t("drv.bkp_folder_placeholder"),
            self.export_dir_edit.text().strip(),
        )
        if chosen:
            self.export_dir_edit.setText(chosen)

    def _browse_restore_dir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self,
            self._tr.t("drv.bkp_restore_placeholder"),
            self.restore_dir_edit.text().strip(),
        )
        if chosen:
            self.restore_dir_edit.setText(chosen)

    def _browse_archive_file(self) -> None:
        chosen, _filter = QFileDialog.getOpenFileName(
            self,
            self._tr.t("drv.bkp_archive_placeholder"),
            self.archive_file_edit.text().strip(),
            "Driver Packages (*.cab *.zip)",
        )
        if chosen:
            self.archive_file_edit.setText(chosen)

    def _set_controls_enabled(self, enabled: bool) -> None:
        self.rb_essential.setEnabled(enabled)
        self.rb_full.setEnabled(enabled)
        self.export_dir_edit.setEnabled(enabled)
        self.export_browse_btn.setEnabled(enabled)
        self.export_btn.setEnabled(enabled)
        self.restore_dir_edit.setEnabled(enabled)
        self.restore_browse_btn.setEnabled(enabled)
        self.restore_btn.setEnabled(enabled)
        self.archive_file_edit.setEnabled(enabled)
        self.archive_browse_btn.setEnabled(enabled)
        self.archive_install_btn.setEnabled(enabled)
        self.close_btn.setEnabled(enabled)

    def _set_status(self, text: str, kind: str = "info") -> None:
        p = get_palette(self._theme)
        color_map = {
            "info": (p["accent_soft"], p["accent"]),
            "ok": (p["healthy_soft"], p["healthy"]),
            "error": (p["danger_bg"], p["danger_text"]),
        }
        bg, fg = color_map.get(kind, color_map["info"])
        self.status_banner.setText(text)
        self.status_banner.setStyleSheet(
            f"background:{bg}; color:{fg}; border-radius:8px; padding:8px 12px; font-size:12px; font-weight:600;"
        )
        self.status_banner.setVisible(bool(text))

    def _on_export_clicked(self) -> None:
        if self._worker and self._worker.isRunning():
            return
        folder = self.export_dir_edit.text().strip()
        if not folder:
            self._browse_export_dir()
            folder = self.export_dir_edit.text().strip()
            if not folder:
                return

        if not self._is_demo and not is_admin():
            _prompt_admin_relaunch(self, self._tr)
            return

        include_gpu = self.rb_full.isChecked()
        est = self._estimate
        mode_lbl = (
            self._tr.t("drv.bkp_mode_full", count=est.total_third_party_count, size=format_bytes(est.total_estimated_bytes))
            if include_gpu
            else self._tr.t("drv.bkp_mode_essential", count=est.essential_count, size=format_bytes(est.essential_estimated_bytes))
        )
        size_lbl = format_bytes(est.total_estimated_bytes if include_gpu else est.essential_estimated_bytes)
        body = self._tr.t("drv.bkp_confirm_body", mode=mode_lbl, size=size_lbl, folder=folder)
        if self._is_demo:
            body += self._tr.t("drv.upd_demo_note")

        ans = QMessageBox.question(
            self,
            self._tr.t("drv.bkp_confirm_title"),
            body,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self._run_worker("export", folder, include_gpu=include_gpu)

    def _on_restore_clicked(self) -> None:
        if self._worker and self._worker.isRunning():
            return
        folder = self.restore_dir_edit.text().strip()
        if not folder:
            self._browse_restore_dir()
            folder = self.restore_dir_edit.text().strip()
            if not folder:
                return
        if not self._is_demo and not Path(folder).is_dir():
            self._set_status("Source folder does not exist.", kind="error")
            return

        if not self._is_demo and not is_admin():
            _prompt_admin_relaunch(self, self._tr)
            return

        body = self._tr.t("drv.bkp_restore_confirm_body", folder=folder)
        if self._is_demo:
            body += self._tr.t("drv.upd_demo_note")

        ans = QMessageBox.warning(
            self,
            self._tr.t("drv.bkp_restore_confirm_title"),
            body,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self._run_worker("restore", folder, include_gpu=False)

    def _on_archive_clicked(self) -> None:
        if self._worker and self._worker.isRunning():
            return
        archive = self.archive_file_edit.text().strip()
        if not archive:
            self._browse_archive_file()
            archive = self.archive_file_edit.text().strip()
            if not archive:
                return

        arc_path = Path(archive)
        if arc_path.suffix.lower() not in {".cab", ".zip"} or (not self._is_demo and not arc_path.is_file()):
            self._set_status(self._tr.t("drv.bkp_archive_invalid"), kind="error")
            return

        if not self._is_demo and not is_admin():
            _prompt_admin_relaunch(self, self._tr)
            return

        body = self._tr.t("drv.bkp_archive_confirm_body", archive=arc_path.name)
        if self._is_demo:
            body += self._tr.t("drv.upd_demo_note")

        ans = QMessageBox.warning(
            self,
            self._tr.t("drv.bkp_archive_confirm_title"),
            body,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self._run_worker("install_archive", archive, include_gpu=False)

    def _extract_dropped_archive(self, event) -> str:
        md = event.mimeData()
        if md and md.hasUrls():
            for url in md.urls():
                if url.isLocalFile():
                    local = url.toLocalFile()
                    if Path(local).suffix.lower() in {".cab", ".zip"}:
                        return local
        return ""

    def dragEnterEvent(self, event) -> None:  # type: ignore[override]
        if self._extract_dropped_archive(event):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event) -> None:  # type: ignore[override]
        local = self._extract_dropped_archive(event)
        if local:
            self.archive_file_edit.setText(local)
            event.acceptProposedAction()
        else:
            event.ignore()

    def _run_worker(self, action: str, folder: str, include_gpu: bool) -> None:
        self._current_action = action
        self.log_view.clear()
        self.log_view.setVisible(True)
        self.progress_bar.setVisible(True)
        self.status_banner.setVisible(False)
        self._set_controls_enabled(False)

        self._worker = DriverBackupWorker(
            action=action,
            target_dir=folder,
            include_gpu=include_gpu,
            drv_scan=self._drv_scan,
            demo_mode=self._is_demo,
            parent=self,
        )
        self._worker.log_line.connect(self.log_view.appendPlainText)
        self._worker.finished_result.connect(self._on_worker_finished)
        self._worker.start()

    def _on_worker_finished(self, res: dict) -> None:
        action = self._current_action
        self._worker = None
        self.progress_bar.setVisible(False)
        self._set_controls_enabled(True)

        ok = bool(res.get("ok", False))
        if ok:
            if action == "export":
                count = int(res.get("exported_count", 0))
                target = str(res.get("target_dir", ""))
                self._set_status(self._tr.t("drv.bkp_done_ok", count=count, folder=target), kind="ok")
            elif action == "install_archive":
                self.changed = True
                arc_name = Path(str(res.get("archive_path", ""))).name
                self._set_status(self._tr.t("drv.bkp_archive_done_ok", archive=arc_name), kind="ok")
            else:
                self.changed = True
                src = str(res.get("source_dir", ""))
                self._set_status(self._tr.t("drv.bkp_restore_done_ok", folder=src), kind="ok")
        else:
            if res.get("hardware_mismatch"):
                err = self._tr.t("drv.bkp_archive_mismatch")
            elif res.get("firmware_blocked"):
                err = self._tr.t("drv.bkp_archive_firmware_blocked")
            else:
                err = str(res.get("error", "") or "Operation failed.")
            self._set_status(err, kind="error")

    def reject(self) -> None:
        if self._worker and self._worker.isRunning():
            return
        super().reject()

    def closeEvent(self, event) -> None:  # type: ignore[override]
        if self._worker and self._worker.isRunning():
            event.ignore()
            return
        super().closeEvent(event)


class CatalogLookupDialog(QDialog):
    """In-app Microsoft Update Catalog search sorted newest-first with direct .cab install."""

    def __init__(
        self,
        driver: DriverRecord,
        translator: Translator,
        theme: str = "dark",
        profile: SystemDriverProfile | None = None,
        drv_scan: DriverScanResult | None = None,
        is_demo: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._driver = driver
        self._tr = translator
        self._theme = "light" if theme == "light" else "dark"
        self._profile = profile
        self._drv_scan = drv_scan
        self._is_demo = bool(is_demo)
        self._os_label = (
            profile.os_label if (profile and profile.os_label) else detect_windows_os_label()
        )
        self._subsys = extract_subsys_code(driver.hardware_id)
        self._exact_query = catalog_search_query(driver.hardware_id, exact_subsys=True)
        self._generic_query = catalog_search_query(
            driver.hardware_id, device_name=driver.device_name, exact_subsys=False
        )
        self._use_exact = bool(self._exact_query)
        self._fallback_attempted = False
        self._fallback_used = False

        self._entries: list[CatalogDriverEntry] = []
        self._visible_entries: list[CatalogDriverEntry] = []
        self._search_worker: CatalogSearchWorker | None = None
        self._install_worker: CatalogInstallWorker | None = None
        self._mono_font = QFont("Consolas", 10)
        self._bold_font = QFont()
        self._bold_font.setBold(True)
        self.changed = False

        oem_url = ""
        oem_label = ""
        if profile is not None:
            oem_url = (
                profile.bios_status.support_url
                if profile.bios_status and profile.bios_status.support_url
                else profile.official_support_url
            )
            oem_label = profile.device_label
        sources = resolve_driver_download_sources(
            driver,
            oem_support_url=oem_url,
            oem_device_label=oem_label,
        )
        self._primary_source = sources[0] if sources else None

        self.setWindowTitle(translator.t("drv.cat_dlg_title"))
        self.setModal(True)
        self.resize(860, 610)
        self.setMinimumSize(680, 480)
        self.setStyleSheet(get_stylesheet(self._theme))
        self._build_ui()
        self._start_search(use_exact=self._use_exact)

    def _build_ui(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(10)

        # Header
        hdr = QHBoxLayout()
        hdr.setSpacing(10)
        ico = QLabel()
        ico.setFixedSize(22, 22)
        ico.setPixmap(make_pixmap("search", p["accent"], 20))
        hdr.addWidget(ico)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title_lbl = QLabel(tr.t("drv.cat_dlg_title"))
        title_lbl.setStyleSheet("font-size: 16px; font-weight: 700;")
        dt_txt = self._driver.driver_date.strftime("%Y-%m-%d") if self._driver.driver_date else "N/A"
        sub_lbl = QLabel(
            tr.t(
                "drv.cat_dlg_subtitle",
                device=self._driver.device_name,
                ver=self._driver.driver_version or "—",
                date=dt_txt,
                os=self._os_label,
            )
        )
        sub_lbl.setWordWrap(True)
        sub_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 12px;")
        title_col.addWidget(title_lbl)
        title_col.addWidget(sub_lbl)
        hdr.addLayout(title_col, 1)
        root.addLayout(hdr)

        # Demo notice
        if self._is_demo:
            demo_box = QFrame()
            demo_box.setObjectName("corrBox")
            dl = QHBoxLayout(demo_box)
            dl.setContentsMargins(12, 8, 12, 8)
            dl.setSpacing(8)
            d_ico = QLabel()
            d_ico.setFixedSize(16, 16)
            d_ico.setPixmap(make_pixmap("demo", p["accent"], 16))
            d_lbl = QLabel(tr.t("drv.upd_demo_note").strip())
            d_lbl.setWordWrap(True)
            dl.addWidget(d_ico)
            dl.addWidget(d_lbl, 1)
            root.addWidget(demo_box)

        # Query Mode & Filter Bar
        mode_bar = QHBoxLayout()
        mode_bar.setSpacing(8)
        self.radio_exact: QRadioButton | None = None
        self.radio_generic: QRadioButton | None = None
        if self._exact_query and self._subsys:
            self._mode_group = QButtonGroup(self)
            self.radio_exact = QRadioButton(tr.t("drv.cat_mode_exact", subsys=self._subsys))
            self.radio_generic = QRadioButton(tr.t("drv.cat_mode_generic"))
            self.radio_exact.setChecked(self._use_exact)
            self.radio_generic.setChecked(not self._use_exact)
            self._mode_group.addButton(self.radio_exact)
            self._mode_group.addButton(self.radio_generic)
            self.radio_exact.toggled.connect(self._on_mode_toggled)
            mode_bar.addWidget(self.radio_exact)
            mode_bar.addWidget(self.radio_generic)

        self.chk_only_newer = QCheckBox(tr.t("drv.cat_filter_only_newer"))
        self.chk_only_newer.setChecked(False)
        self.chk_only_newer.toggled.connect(self._render_table)
        mode_bar.addStretch(1)
        mode_bar.addWidget(self.chk_only_newer)

        self.rescan_btn = QPushButton(tr.t("drv.upd_rescan"))
        self.rescan_btn.setIcon(make_icon("scan", p["text"], 13))
        self.rescan_btn.setIconSize(QSize(13, 13))
        self.rescan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rescan_btn.clicked.connect(lambda: self._start_search(use_exact=self._use_exact, reset_fallback=True))
        mode_bar.addWidget(self.rescan_btn)
        root.addLayout(mode_bar)

        # Fallback notice (when Exact Match returns 0 rows and auto-switches to Generic)
        self.fallback_lbl = QLabel(tr.t("drv.cat_fallback_notice"))
        self.fallback_lbl.setWordWrap(True)
        self.fallback_lbl.setStyleSheet(
            f"background:{p['accent_soft']}; color:{p['text']}; "
            f"border:1px solid {p['border']}; border-radius:8px; padding:6px 10px; font-size:11px;"
        )
        self.fallback_lbl.setVisible(False)
        root.addWidget(self.fallback_lbl)

        # Comparison Summary Banner
        self.summary_banner = QLabel()
        self.summary_banner.setWordWrap(True)
        self.summary_banner.setVisible(False)
        root.addWidget(self.summary_banner)

        # Results Table
        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels([
            tr.t("drv.cat_col_status"),
            tr.t("drv.cat_col_title"),
            tr.t("drv.cat_col_version"),
            tr.t("drv.cat_col_date"),
            tr.t("drv.cat_col_os"),
            tr.t("drv.cat_col_size"),
        ])
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(32)
        self.table.setShowGrid(False)
        self.table.horizontalHeader().setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self.table.itemSelectionChanged.connect(self._update_install_btn)
        root.addWidget(self.table, 1)

        self.empty_lbl = QLabel()
        self.empty_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_lbl.setStyleSheet(f"color: {p['text_muted']}; padding: 20px; font-size: 13px;")
        self.empty_lbl.setVisible(False)
        root.addWidget(self.empty_lbl)

        # Progress bar + status banner + log view
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(False)
        root.addWidget(self.progress_bar)

        self.status_banner = QLabel()
        self.status_banner.setWordWrap(True)
        self.status_banner.setVisible(False)
        root.addWidget(self.status_banner)

        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setFont(self._mono_font)
        self.log_view.setMaximumHeight(120)
        self.log_view.setVisible(False)
        root.addWidget(self.log_view)

        # Footer buttons
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        if self._primary_source is not None:
            btn_key = (
                "drv.btn_official_vendor"
                if self._primary_source.kind == "vendor"
                else "drv.btn_official_oem"
            )
            self.vendor_btn = QPushButton(tr.t(btn_key, vendor=self._primary_source.vendor))
            self.vendor_btn.setIcon(make_icon("external_link", p["accent"], 13))
            self.vendor_btn.setIconSize(QSize(13, 13))
            self.vendor_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            self.vendor_btn.clicked.connect(
                lambda _=False, url=self._primary_source.url: QDesktopServices.openUrl(QUrl(url))
            )
            btn_row.addWidget(self.vendor_btn)

        self.open_browser_btn = QPushButton(tr.t("drv.cat_btn_open_browser"))
        self.open_browser_btn.setIcon(make_icon("external_link", p["text_muted"], 13))
        self.open_browser_btn.setIconSize(QSize(13, 13))
        self.open_browser_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_browser_btn.clicked.connect(self._open_in_browser)
        btn_row.addWidget(self.open_browser_btn)

        btn_row.addStretch(1)
        self.close_btn = QPushButton(tr.t("drv.close"))
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.accept)

        self.install_btn = QPushButton(tr.t("drv.cat_btn_download_install"))
        self.install_btn.setProperty("variant", "primary")
        self.install_btn.setIcon(make_icon("update", "#ffffff", 14))
        self.install_btn.setIconSize(QSize(14, 14))
        self.install_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.install_btn.setEnabled(False)
        self.install_btn.clicked.connect(self._on_install_clicked)

        btn_row.addWidget(self.close_btn)
        btn_row.addWidget(self.install_btn)
        root.addLayout(btn_row)

    def _on_mode_toggled(self, checked: bool) -> None:
        if self._search_worker and self._search_worker.isRunning():
            return
        self._start_search(use_exact=checked, reset_fallback=True)

    def _current_query(self) -> str:
        if self._use_exact and self._exact_query:
            return self._exact_query
        return self._generic_query

    def _current_browser_url(self) -> str:
        if self._use_exact and self._exact_query:
            url = microsoft_catalog_exact_url(self._driver.hardware_id)
            if url:
                return url
        return microsoft_catalog_url(self._driver.hardware_id, self._driver.device_name)

    def _open_in_browser(self) -> None:
        url = self._current_browser_url()
        if url:
            QDesktopServices.openUrl(QUrl(url))

    def _set_status(self, text: str, kind: str = "info") -> None:
        p = get_palette(self._theme)
        color_map = {
            "info": (p["accent_soft"], p["accent"]),
            "ok": (p["healthy_soft"], p["healthy"]),
            "warn": (p["banner_bg"], p["banner_text"]),
            "error": (p["danger_bg"], p["danger_text"]),
        }
        bg, fg = color_map.get(kind, color_map["info"])
        self.status_banner.setText(text)
        self.status_banner.setStyleSheet(
            f"background:{bg}; color:{fg}; border-radius:8px; padding:8px 12px; font-size:12px; font-weight:600;"
        )
        self.status_banner.setVisible(bool(text))

    def _set_summary(self, text: str, kind: str = "info") -> None:
        p = get_palette(self._theme)
        color_map = {
            "newer": (p["healthy_soft"], p["healthy"]),
            "up_to_date": (p["accent_soft"], p["text"]),
            "empty": (p["medium_soft"], p["warning"]),
        }
        bg, fg = color_map.get(kind, color_map["up_to_date"])
        self.summary_banner.setText(text)
        self.summary_banner.setStyleSheet(
            f"background:{bg}; color:{fg}; border-radius:8px; padding:8px 12px; font-size:12px; font-weight:600;"
        )
        self.summary_banner.setVisible(bool(text))

    def _start_search(self, use_exact: bool, reset_fallback: bool = False) -> None:
        if self._install_worker and self._install_worker.isRunning():
            return
        if self._search_worker and self._search_worker.isRunning():
            return
        if reset_fallback:
            self._fallback_attempted = False
            self._fallback_used = False
        self._use_exact = bool(use_exact and self._exact_query)
        query = self._current_query()

        self.table.setRowCount(0)
        self.table.setVisible(False)
        self.empty_lbl.setText(self._tr.t("drv.cat_scanning"))
        self.empty_lbl.setVisible(True)
        self.summary_banner.setVisible(False)
        self.fallback_lbl.setVisible(self._fallback_used)
        self.status_banner.setVisible(False)
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(True)
        self.rescan_btn.setEnabled(False)
        self.install_btn.setEnabled(False)

        self._search_worker = CatalogSearchWorker(
            query=query,
            installed_ver=self._driver.driver_version or "",
            installed_dt=self._driver.driver_date,
            os_label=self._os_label,
            demo_mode=self._is_demo,
            parent=self,
        )
        self._search_worker.finished_ok.connect(self._on_search_ok)
        self._search_worker.failed.connect(self._on_search_failed)
        self._search_worker.start()

    def _on_search_ok(self, entries: list) -> None:
        self._search_worker = None
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(False)
        self.rescan_btn.setEnabled(True)

        rows: list[CatalogDriverEntry] = list(entries)
        if not rows and self._use_exact and not self._fallback_attempted and self._generic_query:
            self._fallback_attempted = True
            self._fallback_used = True
            if self.radio_generic is not None:
                self.radio_generic.blockSignals(True)
                self.radio_generic.setChecked(True)
                self.radio_generic.blockSignals(False)
            self._start_search(use_exact=False, reset_fallback=False)
            return

        self._entries = rows
        self.fallback_lbl.setVisible(self._fallback_used)
        self._update_summary_banner()
        self._render_table()

    def _on_search_failed(self, err: str) -> None:
        self._search_worker = None
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setVisible(False)
        self.rescan_btn.setEnabled(True)
        self._entries = []
        self._visible_entries = []
        self.table.setVisible(False)
        self.empty_lbl.setText(self._tr.t("drv.cat_summary_empty"))
        self.empty_lbl.setVisible(True)
        self._set_status(err, kind="error")
        self._update_install_btn()

    def _update_summary_banner(self) -> None:
        tr = self._tr
        valid = [e for e in self._entries if not e.is_firmware and e.os_compatible]
        newer = [e for e in valid if e.version_relation == "newer"]
        if newer:
            top = newer[0]
            self._set_summary(
                tr.t(
                    "drv.cat_summary_newer",
                    count=len(newer),
                    ver=top.version or "—",
                    date=top.last_updated or "—",
                ),
                kind="newer",
            )
        elif valid:
            dt_txt = self._driver.driver_date.strftime("%Y-%m-%d") if self._driver.driver_date else "N/A"
            self._set_summary(
                tr.t(
                    "drv.cat_summary_up_to_date",
                    ver=self._driver.driver_version or "—",
                    date=dt_txt,
                ),
                kind="up_to_date",
            )
        else:
            self._set_summary(tr.t("drv.cat_summary_empty"), kind="empty")

    def _render_table(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)
        only_newer = self.chk_only_newer.isChecked()
        visible = [
            e for e in self._entries
            if (not only_newer) or (not e.is_firmware and e.version_relation == "newer")
        ]
        self._visible_entries = visible

        self.table.blockSignals(True)
        self.table.setRowCount(len(visible))
        for row, entry in enumerate(visible):
            if entry.is_firmware:
                rel_txt = tr.t("drv.cat_rel_firmware")
                rel_col = p["critical"]
            elif entry.version_relation == "newer":
                rel_txt = tr.t("drv.cat_rel_newer")
                rel_col = p["healthy"]
            elif entry.version_relation == "same":
                rel_txt = tr.t("drv.cat_rel_same")
                rel_col = p["accent"]
            elif entry.version_relation == "older":
                rel_txt = tr.t("drv.cat_rel_older")
                rel_col = p["text_muted"]
            else:
                rel_txt = tr.t("drv.cat_rel_unknown")
                rel_col = p["text_muted"]

            st_item = QTableWidgetItem(rel_txt.upper())
            st_item.setForeground(QColor(rel_col))
            st_item.setFont(self._bold_font)
            st_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            title_item = QTableWidgetItem(entry.title)
            title_item.setToolTip(entry.title)
            ver_item = QTableWidgetItem(entry.version or "—")
            ver_item.setFont(self._mono_font)
            dt_item = QTableWidgetItem(entry.last_updated or "—")
            dt_item.setForeground(QColor(p["text_muted"]))

            prod_short = entry.products[:60] + ("…" if len(entry.products) > 60 else "")
            os_item = QTableWidgetItem(prod_short or "—")
            os_item.setToolTip(entry.products)
            if not entry.os_compatible:
                os_item.setForeground(QColor(p["warning"]))

            sz_item = QTableWidgetItem(entry.size_display or (format_bytes(entry.size_bytes) if entry.size_bytes > 0 else "—"))
            sz_item.setFont(self._mono_font)
            sz_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            self.table.setItem(row, 0, st_item)
            self.table.setItem(row, 1, title_item)
            self.table.setItem(row, 2, ver_item)
            self.table.setItem(row, 3, dt_item)
            self.table.setItem(row, 4, os_item)
            self.table.setItem(row, 5, sz_item)

        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.blockSignals(False)

        has_rows = bool(visible)
        self.table.setVisible(has_rows)
        self.empty_lbl.setText(tr.t("drv.cat_summary_empty"))
        self.empty_lbl.setVisible(not has_rows)
        if has_rows:
            self.table.selectRow(0)
        self._update_install_btn()

    def _selected_entry(self) -> CatalogDriverEntry | None:
        sel = self.table.selectionModel()
        if sel is None:
            return None
        rows = sel.selectedRows()
        if not rows:
            return None
        idx = rows[0].row()
        if 0 <= idx < len(self._visible_entries):
            return self._visible_entries[idx]
        return None

    def _update_install_btn(self) -> None:
        running = (self._search_worker is not None and self._search_worker.isRunning()) or (
            self._install_worker is not None and self._install_worker.isRunning()
        )
        entry = self._selected_entry()
        can_install = (not running) and (entry is not None) and (not entry.is_firmware)
        self.install_btn.setEnabled(can_install)

    def _on_install_clicked(self) -> None:
        entry = self._selected_entry()
        if entry is None or entry.is_firmware:
            return
        if not self._is_demo and not is_admin():
            _prompt_admin_relaunch(self, self._tr)
            return

        body = self._tr.t(
            "drv.cat_confirm_body",
            title=entry.title,
            ver=entry.version or "—",
            date=entry.last_updated or "—",
        )
        if entry.version_relation in {"older", "same"}:
            body += "\n\n" + self._tr.t("drv.cat_older_confirm_warn")
        if self._is_demo:
            body += self._tr.t("drv.upd_demo_note")

        ans = QMessageBox.question(
            self,
            self._tr.t("drv.cat_confirm_title"),
            body,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self.log_view.clear()
        self.log_view.setVisible(True)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(5)
        self.progress_bar.setVisible(True)
        self.status_banner.setVisible(False)
        self.install_btn.setEnabled(False)
        self.rescan_btn.setEnabled(False)
        self.table.setEnabled(False)
        self.close_btn.setEnabled(False)

        self._install_worker = CatalogInstallWorker(
            entry=entry,
            drv_scan=self._drv_scan,
            demo_mode=self._is_demo,
            parent=self,
        )
        self._install_worker.log_line.connect(self.log_view.appendPlainText)
        self._install_worker.progress_pct.connect(self.progress_bar.setValue)
        self._install_worker.finished_result.connect(
            lambda res, ent=entry: self._on_install_finished(ent, res)
        )
        self._install_worker.start()

    def _on_install_finished(self, entry: CatalogDriverEntry, res: dict) -> None:
        self._install_worker = None
        self.progress_bar.setValue(100)
        self.rescan_btn.setEnabled(True)
        self.table.setEnabled(True)
        self.close_btn.setEnabled(True)
        self._update_install_btn()

        if res.get("ok"):
            self.changed = True
            if res.get("reboot_required"):
                self._set_status(self._tr.t("drv.cat_done_reboot", title=entry.title), kind="warn")
            else:
                self._set_status(self._tr.t("drv.cat_done_ok", title=entry.title), kind="ok")
        elif res.get("non_cab_only") and res.get("direct_urls"):
            direct = str(res["direct_urls"][0])
            self._set_status(self._tr.t("drv.cat_non_cab_notice"), kind="warn")
            QDesktopServices.openUrl(QUrl(direct))
        elif res.get("hardware_mismatch"):
            self._set_status(self._tr.t("drv.bkp_archive_mismatch"), kind="error")
        elif res.get("firmware_blocked"):
            self._set_status(self._tr.t("drv.bkp_archive_firmware_blocked"), kind="error")
        else:
            err = str(res.get("error", "") or "Operation failed.")
            self._set_status(err, kind="error")

    def reject(self) -> None:
        if self._install_worker and self._install_worker.isRunning():
            return
        if self._search_worker and self._search_worker.isRunning():
            self._search_worker.wait(1500)
        super().reject()

    def closeEvent(self, event) -> None:  # type: ignore[override]
        if self._install_worker and self._install_worker.isRunning():
            event.ignore()
            return
        if self._search_worker and self._search_worker.isRunning():
            self._search_worker.wait(1500)
        super().closeEvent(event)
