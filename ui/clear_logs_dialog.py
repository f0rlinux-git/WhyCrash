"""Confirmation dialog for safely clearing Windows System / Application Event Logs."""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.i18n import Translator
from core.log_cleaner import default_event_backup_dir
from ui.icons import make_icon, make_pixmap
from ui.styles import get_palette, get_stylesheet


class ClearEventLogsDialog(QDialog):
    """Lets the user safely clear System and/or Application event logs with optional .evtx backup."""

    relaunch_admin_requested = pyqtSignal()

    def __init__(
        self,
        translator: Translator,
        theme: str = "dark",
        is_admin_mode: bool = False,
        demo_mode: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = "light" if theme == "light" else "dark"
        self._is_admin = bool(is_admin_mode)
        self._demo_mode = bool(demo_mode)

        self.setWindowTitle(translator.t("evlog.dialog_title"))
        self.setModal(True)
        self.resize(560, 460)
        self.setMinimumSize(480, 410)
        self.setStyleSheet(get_stylesheet(self._theme))
        self._build_ui()
        self._update_controls()

    @property
    def selected_channels(self) -> list[str]:
        channels: list[str] = []
        if self.chk_system.isChecked():
            channels.append("System")
        if self.chk_application.isChecked():
            channels.append("Application")
        return channels

    @property
    def backup_dir(self) -> Path | None:
        if not self.chk_backup.isChecked():
            return None
        raw = self.backup_dir_edit.text().strip()
        return Path(raw) if raw else None

    def _build_ui(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 16)
        root.setSpacing(12)

        title = QLabel(tr.t("evlog.dialog_title"))
        title.setStyleSheet("font-size: 16px; font-weight: 700;")
        root.addWidget(title)

        sub = QLabel(tr.t("evlog.dialog_subtitle"))
        sub.setWordWrap(True)
        sub.setStyleSheet(f"color: {p['text_muted']}; font-size: 12px;")
        root.addWidget(sub)

        if self._demo_mode:
            demo_box = QFrame()
            demo_box.setObjectName("corrBox")
            dl = QHBoxLayout(demo_box)
            dl.setContentsMargins(12, 9, 12, 9)
            dl.setSpacing(8)
            d_ico = QLabel()
            d_ico.setFixedSize(16, 16)
            d_ico.setPixmap(make_pixmap("demo", p["accent"], 16))
            d_lbl = QLabel(tr.t("evlog.demo_notice"))
            d_lbl.setWordWrap(True)
            dl.addWidget(d_ico)
            dl.addWidget(d_lbl, 1)
            root.addWidget(demo_box)
        elif not self._is_admin:
            admin_box = QFrame()
            admin_box.setObjectName("accessBanner")
            al = QHBoxLayout(admin_box)
            al.setContentsMargins(12, 9, 12, 9)
            al.setSpacing(10)
            a_ico = QLabel()
            a_ico.setFixedSize(18, 18)
            a_ico.setPixmap(make_pixmap("shield", p["danger_border"], 18))
            a_lbl = QLabel(tr.t("evlog.admin_required"))
            a_lbl.setWordWrap(True)
            self.relaunch_btn = QPushButton(tr.t("uac.relaunch"))
            self.relaunch_btn.setProperty("variant", "primary")
            self.relaunch_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            self.relaunch_btn.clicked.connect(self._on_relaunch_clicked)
            al.addWidget(a_ico)
            al.addWidget(a_lbl, 1)
            al.addWidget(self.relaunch_btn)
            root.addWidget(admin_box)

        ch_card = QFrame()
        ch_card.setObjectName("inspectorCard")
        cl = QVBoxLayout(ch_card)
        cl.setContentsMargins(14, 12, 14, 12)
        cl.setSpacing(8)
        ch_hdr = QLabel(tr.t("evlog.channels_label"))
        ch_hdr.setObjectName("sectionTitle")
        cl.addWidget(ch_hdr)

        self.chk_system = QCheckBox(tr.t("evlog.channel_system"))
        self.chk_system.setChecked(True)
        self.chk_system.toggled.connect(self._update_controls)
        cl.addWidget(self.chk_system)

        self.chk_application = QCheckBox(tr.t("evlog.channel_application"))
        self.chk_application.setChecked(True)
        self.chk_application.toggled.connect(self._update_controls)
        cl.addWidget(self.chk_application)
        root.addWidget(ch_card)

        safe_box = QFrame()
        safe_box.setObjectName("inspectorCard")
        sl = QHBoxLayout(safe_box)
        sl.setContentsMargins(12, 9, 12, 9)
        sl.setSpacing(8)
        s_ico = QLabel()
        s_ico.setFixedSize(16, 16)
        s_ico.setPixmap(make_pixmap("shield", p.get("success", p["accent"]), 16))
        s_lbl = QLabel(tr.t("evlog.security_safe_note"))
        s_lbl.setWordWrap(True)
        s_lbl.setStyleSheet(f"color: {p['text']}; font-size: 12px;")
        sl.addWidget(s_ico)
        sl.addWidget(s_lbl, 1)
        root.addWidget(safe_box)

        bk_card = QFrame()
        bk_card.setObjectName("inspectorCard")
        bl = QVBoxLayout(bk_card)
        bl.setContentsMargins(14, 12, 14, 12)
        bl.setSpacing(8)
        self.chk_backup = QCheckBox(tr.t("evlog.backup_check"))
        self.chk_backup.setChecked(True)
        self.chk_backup.toggled.connect(self._update_controls)
        bl.addWidget(self.chk_backup)

        dir_row = QHBoxLayout()
        dir_row.setSpacing(8)
        dir_lbl = QLabel(tr.t("evlog.backup_dir_label"))
        dir_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 12px;")
        self.backup_dir_edit = QLineEdit(str(default_event_backup_dir()))
        self.browse_btn = QPushButton(tr.t("evlog.backup_browse"))
        self.browse_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.browse_btn.clicked.connect(self._browse_backup_dir)
        dir_row.addWidget(dir_lbl)
        dir_row.addWidget(self.backup_dir_edit, 1)
        dir_row.addWidget(self.browse_btn)
        bl.addLayout(dir_row)
        root.addWidget(bk_card)

        wer_note = QLabel(tr.t("evlog.wer_separate_note"))
        wer_note.setWordWrap(True)
        wer_note.setStyleSheet(f"color: {p['text_muted']}; font-size: 11px;")
        root.addWidget(wer_note)

        warn_lbl = QLabel(tr.t("evlog.irreversible_warning"))
        warn_lbl.setWordWrap(True)
        warn_lbl.setStyleSheet(f"color: {p['warning']}; font-size: 11px;")
        root.addWidget(warn_lbl)

        root.addStretch(1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        btn_row.addStretch(1)
        self.cancel_btn = QPushButton(tr.t("ai.cancel_btn"))
        self.cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cancel_btn.clicked.connect(self.reject)
        self.clear_btn = QPushButton(tr.t("evlog.confirm_btn"))
        self.clear_btn.setProperty("variant", "danger")
        self.clear_btn.setIcon(make_icon("trash", "#ffffff", 14))
        self.clear_btn.setIconSize(QSize(14, 14))
        self.clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_btn.clicked.connect(self.accept)
        btn_row.addWidget(self.cancel_btn)
        btn_row.addWidget(self.clear_btn)
        root.addLayout(btn_row)

    def _update_controls(self) -> None:
        can_run = self._is_admin or self._demo_mode
        has_channel = bool(self.selected_channels)
        backup_on = self.chk_backup.isChecked()
        self.backup_dir_edit.setEnabled(backup_on)
        self.browse_btn.setEnabled(backup_on)
        has_valid_dir = (not backup_on) or bool(self.backup_dir_edit.text().strip())
        self.clear_btn.setEnabled(can_run and has_channel and has_valid_dir)

    def _browse_backup_dir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self,
            self._tr.t("evlog.backup_dir_label"),
            self.backup_dir_edit.text().strip() or str(default_event_backup_dir()),
        )
        if chosen:
            self.backup_dir_edit.setText(chosen)
            self._update_controls()

    def _on_relaunch_clicked(self) -> None:
        self.relaunch_admin_requested.emit()
        self.reject()
