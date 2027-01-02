"""Modal live queue execution dialog for winget bulk install and upgrade."""

from __future__ import annotations

from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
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

from core.app_center import QueueResultItem, WingetQueueWorker
from core.i18n import Translator
from ui.styles import get_palette, get_stylesheet


class AppQueueDialog(QDialog):
    """Sequential silent winget install/upgrade runner with live row statuses and log viewer."""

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
        self._items = list(items)
        self.results: list[QueueResultItem] = []
        self._finished = False
        self._cancelled = False
        self._row_by_id: dict[str, int] = {}

        self._ok_count = 0
        self._skip_count = 0
        self._fail_count = 0

        self.setModal(True)
        self.resize(780, 560)
        self.setMinimumSize(620, 440)

        self._build_ui()
        self._apply_theme()
        self._populate_rows()

        self._worker = WingetQueueWorker(
            self._items,
            mode=self._mode,
            demo_mode=self._demo,
            parent=self,
        )
        self._worker.item_started.connect(self._on_item_started)
        self._worker.log_line.connect(self._on_log_line)
        self._worker.item_finished.connect(self._on_item_finished)
        self._worker.queue_finished.connect(self._on_queue_finished)
        self._worker.start()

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
        root.setSpacing(12)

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
        self.fail_lbl = self._make_pill()
        kpi_row.addWidget(self.ok_lbl)
        kpi_row.addWidget(self.skip_lbl)
        kpi_row.addWidget(self.fail_lbl)
        kpi_row.addStretch(1)
        root.addLayout(kpi_row)
        self._update_pills()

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
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        root.addWidget(self.table, 3)

        # Live log viewer
        log_lbl = QLabel(self._tx("appcenter.queue_log_label", "Live winget output"))
        log_lbl.setStyleSheet("font-size: 11px; font-weight: 700;")
        root.addWidget(log_lbl)

        self.log_edit = QPlainTextEdit()
        self.log_edit.setReadOnly(True)
        self.log_edit.setFont(QFont("Consolas", 9))
        self.log_edit.setMaximumBlockCount(1200)
        self.log_edit.setMinimumHeight(110)
        root.addWidget(self.log_edit, 1)

        # Footer buttons
        btn_row = QHBoxLayout()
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
            f" background-color: {p['card']}; border: 1px solid {p['border']}; color: {p['warning']};"
        )
        self.fail_lbl.setStyleSheet(
            f"font-size: 12px; font-weight: 700; padding: 4px 10px; border-radius: 8px;"
            f" background-color: {p['card']}; border: 1px solid {p['border']}; color: {p['critical']};"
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

    def _update_pills(self) -> None:
        self.ok_lbl.setText(self._tx("appcenter.kpi_succeeded", "Succeeded: {n}", n=self._ok_count))
        self.skip_lbl.setText(self._tx("appcenter.kpi_already", "Already installed: {n}", n=self._skip_count))
        self.fail_lbl.setText(self._tx("appcenter.kpi_failed", "Failed: {n}", n=self._fail_count))

    def _status_text_and_color(self, status: str) -> tuple[str, str]:
        p = get_palette(self._theme)
        mapping = {
            "installed": (self._tx("appcenter.qstatus_installed", "Installed"), p["healthy"]),
            "upgraded": (self._tx("appcenter.qstatus_upgraded", "Upgraded"), p["healthy"]),
            "already_installed": (self._tx("appcenter.qstatus_already", "Already installed"), p["warning"]),
            "failed": (self._tx("appcenter.qstatus_failed", "Failed"), p["critical"]),
            "cancelled": (self._tx("appcenter.qstatus_cancelled", "Cancelled"), p["text_muted"]),
        }
        return mapping.get(status, (status, p["text"]))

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
        self.log_edit.appendPlainText(line)

    def _on_item_finished(self, res: QueueResultItem) -> None:
        self.results.append(res)
        row = self._row_by_id.get(res.app_id)
        label, color = self._status_text_and_color(res.status)
        if res.status in ("installed", "upgraded"):
            self._ok_count += 1
        elif res.status == "already_installed":
            self._skip_count += 1
        elif res.status == "failed":
            self._fail_count += 1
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
        self.progress.setValue(min(self.progress.maximum(), len(self.results)))

    def _on_queue_finished(self, results: list[QueueResultItem], cancelled: bool) -> None:
        self._finished = True
        self._cancelled = cancelled
        self.results = list(results)
        self.cancel_btn.setEnabled(False)
        self.close_btn.setEnabled(True)
        if cancelled:
            self.subtitle_lbl.setText(
                self._tx("appcenter.queue_done_cancelled", "Cancelled ({done}/{tot} completed)", done=len(results), tot=len(self._items))
            )
        else:
            self.subtitle_lbl.setText(
                self._tx(
                    "appcenter.queue_done",
                    "Completed: {ok} succeeded, {skip} skipped, {fail} failed",
                    ok=self._ok_count,
                    skip=self._skip_count,
                    fail=self._fail_count,
                )
            )

    def _on_cancel(self) -> None:
        if self._finished:
            return
        self.cancel_btn.setEnabled(False)
        self.subtitle_lbl.setText(self._tx("appcenter.queue_cancelling", "Stopping after current process..."))
        self._worker.request_cancel()

    def closeEvent(self, event: Any) -> None:  # noqa: N802
        if not self._finished and self._worker.isRunning():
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
