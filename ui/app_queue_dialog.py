"""Modal live queue execution dialog for winget bulk install and upgrade."""

from __future__ import annotations

from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.app_center import (
    QueueResultItem,
    WingetQueueWorker,
    build_powershell_command_for_items,
    order_queue_items,
)
from core.i18n import Translator
from ui.styles import get_palette, get_stylesheet


class AppQueueDialog(QDialog):
    """Sequential silent winget install/upgrade runner with live row statuses, guidance & retry."""

    def __init__(
        self,
        items: list[tuple[str, str]],
        mode: str,
        translator: Translator,
        theme: str = "dark",
        demo_mode: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = "light" if theme == "light" else "dark"
        self._mode = "upgrade" if mode == "upgrade" else "install"
        self._demo = bool(demo_mode)
        self._items = order_queue_items(list(items))
        self.results: list[QueueResultItem] = []
        self._results_by_id: dict[str, QueueResultItem] = {}
        self._all_log_lines: list[str] = []
        self._filtered_log_id: str | None = None
        self._finished = False
        self._cancelled = False
        self._row_by_id: dict[str, int] = {}
        self._worker: WingetQueueWorker | None = None

        self.setModal(True)
        self.resize(840, 610)
        self.setMinimumSize(650, 480)

        self._build_ui()
        self._apply_theme()
        self._populate_rows()
        self._start_worker(self._items)

    def _tx(self, key: str, fallback: str, **kwargs: Any) -> str:
        val = self._tr.t(key, **kwargs)
        if val == key:
            return fallback.format(**kwargs) if kwargs else fallback
        return val

    def _build_ui(self) -> None:
        title_key = "appcenter.queue_title_upgrade" if self._mode == "upgrade" else "appcenter.queue_title_install"
        title_fb = "Bulk Upgrade Queue" if self._mode == "upgrade" else "Bulk Install Queue"
        self.setWindowTitle(self._tx(title_key, title_fb))

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(10)

        # Header
        hdr_row = QHBoxLayout()
        hdr_col = QVBoxLayout()
        hdr_col.setSpacing(2)
        self.title_lbl = QLabel(self._tx(title_key, title_fb))
        self.title_lbl.setStyleSheet("font-size: 17px; font-weight: 800;")
        self.subtitle_lbl = QLabel(self._tx("appcenter.queue_preparing", "Preparing queue..."))
        self.subtitle_lbl.setObjectName("mutedLabel")
        hdr_col.addWidget(self.title_lbl)
        hdr_col.addWidget(self.subtitle_lbl)
        hdr_row.addLayout(hdr_col, 1)

        if self._demo:
            demo_pill = QLabel("DEMO")
            demo_pill.setObjectName("badgePill")
            demo_pill.setStyleSheet("font-size: 10px; font-weight: 800; padding: 3px 10px; border-radius: 10px;")
            hdr_row.addWidget(demo_pill, 0, Qt.AlignmentFlag.AlignTop)
        root.addLayout(hdr_row)

        # Progress bar
        self.progress = QProgressBar()
        self.progress.setRange(0, max(1, len(self._items)))
        self.progress.setValue(0)
        self.progress.setTextVisible(True)
        self.progress.setMinimumHeight(18)
        root.addWidget(self.progress)

        # Summary pills
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)
        self.ok_lbl = self._make_pill()
        self.skip_lbl = self._make_pill()
        self.user_scope_lbl = self._make_pill()
        self.fail_lbl = self._make_pill()
        kpi_row.addWidget(self.ok_lbl)
        kpi_row.addWidget(self.skip_lbl)
        kpi_row.addWidget(self.user_scope_lbl)
        kpi_row.addWidget(self.fail_lbl)
        kpi_row.addStretch(1)
        root.addLayout(kpi_row)

        # Contextual guidance banner (hidden until needed)
        self.hint_banner = QFrame()
        self.hint_banner.setProperty("card", True)
        hb_lay = QHBoxLayout(self.hint_banner)
        hb_lay.setContentsMargins(12, 8, 12, 8)
        self.hint_lbl = QLabel()
        self.hint_lbl.setWordWrap(True)
        self.hint_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        hb_lay.addWidget(self.hint_lbl, 1)
        self.hint_banner.setVisible(False)
        root.addWidget(self.hint_banner)

        # Table
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels([
            self._tx("appcenter.col_app", "Application"),
            self._tx("appcenter.col_id", "Winget ID"),
            self._tx("appcenter.col_status", "Status"),
            self._tx("appcenter.col_duration", "Duration"),
        ])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table.cellClicked.connect(self._on_row_clicked)
        root.addWidget(self.table, 3)

        # Live log viewer header
        log_hdr_row = QHBoxLayout()
        self.log_lbl = QLabel(self._tx("appcenter.queue_log_label", "Live winget output"))
        self.log_lbl.setStyleSheet("font-size: 11px; font-weight: 700;")
        log_hdr_row.addWidget(self.log_lbl)
        log_hdr_row.addStretch(1)
        self.show_all_logs_btn = QPushButton(self._tx("appcenter.btn_show_all_logs", "Show All Logs"))
        self.show_all_logs_btn.setProperty("variant", "ghost")
        self.show_all_logs_btn.setVisible(False)
        self.show_all_logs_btn.clicked.connect(self._on_show_all_logs)
        log_hdr_row.addWidget(self.show_all_logs_btn)
        root.addLayout(log_hdr_row)

        self.log_edit = QPlainTextEdit()
        self.log_edit.setReadOnly(True)
        self.log_edit.setFont(QFont("Consolas", 9))
        self.log_edit.setMaximumBlockCount(1800)
        self.log_edit.setMinimumHeight(115)
        root.addWidget(self.log_edit, 1)

        # Footer buttons
        btn_row = QHBoxLayout()
        self.copy_user_cmd_btn = QPushButton(self._tx("appcenter.btn_copy_user_cmd", "Copy User-Scope Command"))
        self.copy_user_cmd_btn.setProperty("variant", "secondary")
        self.copy_user_cmd_btn.setVisible(False)
        self.copy_user_cmd_btn.clicked.connect(self._on_copy_user_scope_command)
        btn_row.addWidget(self.copy_user_cmd_btn)

        self.retry_failed_btn = QPushButton(self._tx("appcenter.btn_retry_failed", "Retry Failed"))
        self.retry_failed_btn.setProperty("variant", "secondary")
        self.retry_failed_btn.setVisible(False)
        self.retry_failed_btn.clicked.connect(self._on_retry_failed)
        btn_row.addWidget(self.retry_failed_btn)

        btn_row.addStretch(1)
        self.cancel_btn = QPushButton(self._tx("appcenter.btn_cancel", "Cancel"))
        self.cancel_btn.setProperty("variant", "danger")
        self.cancel_btn.clicked.connect(self._on_cancel)
        self.close_btn = QPushButton(self._tx("appcenter.btn_close", "Close"))
        self.close_btn.setProperty("variant", "primary")
        self.close_btn.setEnabled(False)
        self.close_btn.clicked.connect(self.accept)
        btn_row.addWidget(self.cancel_btn)
        btn_row.addWidget(self.close_btn)
        root.addLayout(btn_row)

        self._update_pills()

    def _make_pill(self) -> QLabel:
        lbl = QLabel()
        lbl.setFrameShape(QFrame.Shape.NoFrame)
        lbl.setStyleSheet("font-size: 12px; font-weight: 700; padding: 4px 10px; border-radius: 8px;")
        return lbl

    def _apply_theme(self) -> None:
        self.setStyleSheet(get_stylesheet(self._theme))
        p = get_palette(self._theme)
        self.ok_lbl.setStyleSheet(
            f"font-size: 12px; font-weight: 700; padding: 4px 10px; border-radius: 8px;"
            f" background-color: {p['card']}; border: 1px solid {p['border']}; color: {p['healthy']};"
        )
        self.skip_lbl.setStyleSheet(
            f"font-size: 12px; font-weight: 700; padding: 4px 10px; border-radius: 8px;"
            f" background-color: {p['card']}; border: 1px solid {p['border']}; color: {p['text_muted']};"
        )
        self.user_scope_lbl.setStyleSheet(
            f"font-size: 12px; font-weight: 700; padding: 4px 10px; border-radius: 8px;"
            f" background-color: {p['card']}; border: 1px solid {p['border']}; color: {p['warning']};"
        )
        self.fail_lbl.setStyleSheet(
            f"font-size: 12px; font-weight: 700; padding: 4px 10px; border-radius: 8px;"
            f" background-color: {p['card']}; border: 1px solid {p['border']}; color: {p['critical']};"
        )
        self.hint_banner.setStyleSheet(
            f"QFrame {{ background-color: {p['banner_bg']}; border: 1px solid {p['banner_border']}; border-radius: 9px; }}"
        )
        self.hint_lbl.setStyleSheet(
            f"color: {p['banner_text']}; font-size: 12px; font-weight: 600; border: none; background: transparent;"
        )

    def _populate_rows(self) -> None:
        self.table.setRowCount(len(self._items))
        queued_txt = self._tx("appcenter.qstatus_queued", "Queued")
        mono = QFont("Consolas", 9)
        for row, (pkg_id, name) in enumerate(self._items):
            self._row_by_id[pkg_id] = row
            self.table.setItem(row, 0, QTableWidgetItem(name))
            id_item = QTableWidgetItem(pkg_id)
            id_item.setFont(mono)
            self.table.setItem(row, 1, id_item)
            self.table.setItem(row, 2, QTableWidgetItem(queued_txt))
            self.table.setItem(row, 3, QTableWidgetItem("—"))

    def _start_worker(self, run_items: list[tuple[str, str]]) -> None:
        self._finished = False
        self._cancelled = False
        self.cancel_btn.setEnabled(True)
        self.close_btn.setEnabled(False)
        self.copy_user_cmd_btn.setVisible(False)
        self.retry_failed_btn.setVisible(False)
        self.progress.setRange(0, max(1, len(run_items)))
        self.progress.setValue(0)
        self._run_done_count = 0

        self._worker = WingetQueueWorker(
            run_items,
            mode=self._mode,
            demo_mode=self._demo,
            parent=self,
        )
        self._worker.item_started.connect(self._on_item_started)
        self._worker.log_line.connect(self._on_log_line)
        self._worker.item_finished.connect(self._on_item_finished)
        self._worker.queue_finished.connect(self._on_queue_finished)
        self._worker.start()

    def _counts(self) -> tuple[int, int, int, int]:
        ok = skip = user_scope = fail = 0
        for r in self._results_by_id.values():
            if r.status in ("installed", "upgraded", "reboot_required"):
                ok += 1
            elif r.status == "already_installed":
                skip += 1
            elif r.status == "needs_user_scope":
                user_scope += 1
            elif r.status == "failed":
                fail += 1
        return ok, skip, user_scope, fail

    def _update_pills(self) -> None:
        ok, skip, user_scope, fail = self._counts()
        self.ok_lbl.setText(self._tx("appcenter.kpi_succeeded", "Succeeded: {n}", n=ok))
        self.skip_lbl.setText(self._tx("appcenter.kpi_already", "Already installed: {n}", n=skip))
        self.user_scope_lbl.setText(self._tx("appcenter.kpi_user_scope", "Non-Admin: {n}", n=user_scope))
        self.user_scope_lbl.setVisible(user_scope > 0)
        self.fail_lbl.setText(self._tx("appcenter.kpi_failed", "Failed: {n}", n=fail))

    def _status_text_and_color(self, status: str) -> tuple[str, str]:
        p = get_palette(self._theme)
        mapping = {
            "installed": (self._tx("appcenter.qstatus_installed", "Installed"), p["healthy"]),
            "upgraded": (self._tx("appcenter.qstatus_upgraded", "Upgraded"), p["healthy"]),
            "reboot_required": (self._tx("appcenter.qstatus_reboot", "Done (Reboot needed)"), p["accent"]),
            "already_installed": (self._tx("appcenter.qstatus_already", "Already installed"), p["text_muted"]),
            "needs_user_scope": (self._tx("appcenter.qstatus_user_scope", "Non-Admin Required"), p["warning"]),
            "failed": (self._tx("appcenter.qstatus_failed", "Failed"), p["critical"]),
            "cancelled": (self._tx("appcenter.qstatus_cancelled", "Cancelled"), p["text_muted"]),
        }
        return mapping.get(status, (status, p["text"]))

    def _show_hint_for_result(self, res: QueueResultItem) -> None:
        p = get_palette(self._theme)
        if res.status == "needs_user_scope":
            txt = self._tx(
                "appcenter.hint_user_scope",
                "'{name}' is installed for your user account only. Windows winget blocks updating user-scope apps from an Administrator window.\n"
                "How to fix: 1) Click 'Copy User-Scope Command' below → 2) Open a normal (non-Admin) PowerShell → 3) Paste and press Enter.",
                name=res.name,
            )
            self.hint_banner.setStyleSheet(
                f"QFrame {{ background-color: {p['banner_bg']}; border: 1px solid {p['banner_border']}; border-radius: 9px; }}"
            )
            self.hint_lbl.setStyleSheet(
                f"color: {p['banner_text']}; font-size: 12px; font-weight: 600; border: none; background: transparent;"
            )
            self.hint_lbl.setText(txt)
            self.hint_banner.setVisible(True)
        elif res.status == "reboot_required":
            txt = self._tx(
                "appcenter.hint_reboot",
                "'{name}' completed successfully. Restart Windows when convenient to finalize this update.",
                name=res.name,
            )
            self.hint_banner.setStyleSheet(
                f"QFrame {{ background-color: {p['accent_soft']}; border: 1px solid {p['accent']}; border-radius: 9px; }}"
            )
            self.hint_lbl.setStyleSheet(
                f"color: {p['text']}; font-size: 12px; font-weight: 600; border: none; background: transparent;"
            )
            self.hint_lbl.setText(txt)
            self.hint_banner.setVisible(True)
        elif res.status == "failed":
            txt = self._tx(
                "appcenter.hint_failed",
                "'{name}' failed: {msg}\nClick 'Retry Failed' to try again, or inspect this package's output below.",
                name=res.name,
                msg=res.message or f"exit {res.exit_code}",
            )
            self.hint_banner.setStyleSheet(
                f"QFrame {{ background-color: {p['danger_bg']}; border: 1px solid {p['danger_border']}; border-radius: 9px; }}"
            )
            self.hint_lbl.setStyleSheet(
                f"color: {p['danger_text']}; font-size: 12px; font-weight: 600; border: none; background: transparent;"
            )
            self.hint_lbl.setText(txt)
            self.hint_banner.setVisible(True)

    def _on_item_started(self, idx: int, total: int, pkg_id: str, name: str) -> None:
        key = "appcenter.queue_upgrading" if self._mode == "upgrade" else "appcenter.queue_installing"
        fb = "Upgrading {cur}/{tot}: {name}" if self._mode == "upgrade" else "Installing {cur}/{tot}: {name}"
        self.subtitle_lbl.setText(self._tx(key, fb, cur=idx + 1, tot=total, name=name))
        row = self._row_by_id.get(pkg_id)
        if row is not None:
            p = get_palette(self._theme)
            st_item = self.table.item(row, 2)
            if st_item is not None:
                st_item.setText(self._tx("appcenter.qstatus_running", "Running..."))
                st_item.setForeground(QColor(p["primary"]))
            self.table.scrollToItem(self.table.item(row, 0))

    def _on_log_line(self, line: str) -> None:
        self._all_log_lines.append(line)
        if self._filtered_log_id is None:
            self.log_edit.appendPlainText(line)

    def _on_item_finished(self, res: QueueResultItem) -> None:
        self._results_by_id[res.app_id] = res
        self.results = list(self._results_by_id.values())
        self._run_done_count += 1
        row = self._row_by_id.get(res.app_id)
        label, color = self._status_text_and_color(res.status)
        self._update_pills()

        if row is not None:
            st_item = self.table.item(row, 2)
            dur_item = self.table.item(row, 3)
            if st_item is not None:
                st_item.setText(label)
                st_item.setForeground(QColor(color))
                if res.message:
                    st_item.setToolTip(res.message)
            if dur_item is not None:
                dur_item.setText(f"{res.duration_sec:.1f}s")
        self.progress.setValue(min(self.progress.maximum(), self._run_done_count))

    def _on_queue_finished(self, _results: list[QueueResultItem], cancelled: bool) -> None:
        self._finished = True
        self._cancelled = cancelled
        self._worker = None
        self.results = list(self._results_by_id.values())
        self.cancel_btn.setEnabled(False)
        self.close_btn.setEnabled(True)

        ok, skip, user_scope, fail = self._counts()
        self.copy_user_cmd_btn.setVisible(user_scope > 0)
        self.retry_failed_btn.setVisible(fail > 0)

        if user_scope > 0:
            first_us = next(r for r in self.results if r.status == "needs_user_scope")
            self._show_hint_for_result(first_us)
        elif fail > 0:
            first_fail = next(r for r in self.results if r.status == "failed")
            self._show_hint_for_result(first_fail)
        elif any(r.status == "reboot_required" for r in self.results):
            first_rb = next(r for r in self.results if r.status == "reboot_required")
            self._show_hint_for_result(first_rb)

        if cancelled:
            self.subtitle_lbl.setText(
                self._tx("appcenter.queue_done_cancelled", "Cancelled ({done}/{tot} completed)", done=self._run_done_count, tot=self.progress.maximum())
            )
        else:
            self.subtitle_lbl.setText(
                self._tx(
                    "appcenter.queue_done",
                    "Completed: {ok} succeeded, {skip} skipped, {fail} failed",
                    ok=ok,
                    skip=skip,
                    fail=fail + user_scope,
                )
            )

    def _on_row_clicked(self, row: int, _col: int) -> None:
        id_item = self.table.item(row, 1)
        if id_item is None:
            return
        pkg_id = id_item.text().strip()
        res = self._results_by_id.get(pkg_id)
        if res is None:
            return
        if res.log_lines:
            self._filtered_log_id = pkg_id
            self.log_lbl.setText(
                self._tx("appcenter.log_filtered_for", "Output for: {id}", id=pkg_id)
            )
            self.show_all_logs_btn.setVisible(True)
            self.log_edit.setPlainText("\n".join(res.log_lines))
        if res.status in ("needs_user_scope", "failed", "reboot_required"):
            self._show_hint_for_result(res)

    def _on_show_all_logs(self) -> None:
        self._filtered_log_id = None
        self.log_lbl.setText(self._tx("appcenter.queue_log_label", "Live winget output"))
        self.show_all_logs_btn.setVisible(False)
        self.log_edit.setPlainText("\n".join(self._all_log_lines))

    def _on_copy_user_scope_command(self) -> None:
        ids = [r.app_id for r in self.results if r.status == "needs_user_scope"]
        cmd = build_powershell_command_for_items(ids, mode=self._mode)
        cb = QApplication.clipboard()
        if cb is not None and cmd:
            cb.setText(cmd)
            self.subtitle_lbl.setText(
                self._tx(
                    "appcenter.user_cmd_copied",
                    "Copied non-Admin PowerShell command for {n} package(s). Paste into a normal PowerShell window.",
                    n=len(ids),
                )
            )

    def _on_retry_failed(self) -> None:
        if not self._finished or (self._worker is not None and self._worker.isRunning()):
            return
        failed_items = [(r.app_id, r.name) for r in self.results if r.status == "failed"]
        if not failed_items:
            return
        self._on_show_all_logs()
        queued_txt = self._tx("appcenter.qstatus_queued", "Queued")
        p = get_palette(self._theme)
        for pkg_id, _name in failed_items:
            self._results_by_id.pop(pkg_id, None)
            row = self._row_by_id.get(pkg_id)
            if row is not None:
                st = self.table.item(row, 2)
                if st is not None:
                    st.setText(queued_txt)
                    st.setForeground(QColor(p["text"]))
                dur = self.table.item(row, 3)
                if dur is not None:
                    dur.setText("—")
        self._update_pills()
        self.hint_banner.setVisible(False)
        self._start_worker(failed_items)

    def _on_cancel(self) -> None:
        if self._finished or self._worker is None:
            return
        self.cancel_btn.setEnabled(False)
        self.subtitle_lbl.setText(self._tx("appcenter.queue_cancelling", "Stopping after current process..."))
        self._worker.request_cancel()

    def closeEvent(self, event: Any) -> None:  # noqa: N802
        if not self._finished and self._worker is not None and self._worker.isRunning():
            reply = QMessageBox.question(
                self,
                self._tx("appcenter.queue_close_title", "Operation in Progress"),
                self._tx("appcenter.queue_close_body", "Stop the running winget queue and close this window?"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self._worker.request_cancel()
            self._worker.wait(5000)
        super().closeEvent(event)
