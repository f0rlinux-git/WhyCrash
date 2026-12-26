"""Modal dialog for GitHub release updates (SHA-256 verified download) and trilingual What's New history."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtGui import QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from core.i18n import Translator
from core.updater import (
    ReleaseUpdateInfo,
    UpdateCheckWorker,
    UpdateDownloadWorker,
    load_local_changelog,
)
from core.utils import APP_VERSION, format_bytes
from ui.icons import make_icon, make_pixmap
from ui.styles import get_palette

_PILL_BASE_QSS = "padding: 2px 9px; border-radius: 9px; font-size: 11px; font-weight: 700;"

_FALLBACKS: dict[str, str] = {
    "app_updates.dialog_title": "App Updates & What's New",
    "app_updates.dialog_subtitle": "Check GitHub Releases with SHA-256 verification and review release history.",
    "app_updates.card_title": "APP UPDATES",
    "app_updates.current_version": "Current: v{version}",
    "app_updates.check_btn": "Check for Updates",
    "app_updates.checking": "Checking GitHub Releases...",
    "app_updates.idle_status": "Click 'Check for Updates' to check GitHub for a newer release.",
    "app_updates.up_to_date": "You are up to date (v{version}).",
    "app_updates.update_available": "New version available: v{version}",
    "app_updates.check_failed": "Update check failed: {error}",
    "app_updates.download_btn": "Download & Verify (SHA-256)",
    "app_updates.cancel_btn": "Cancel",
    "app_updates.downloading": "Downloading update... {pct}%",
    "app_updates.download_verified": "Download complete and SHA-256 verified.",
    "app_updates.download_done_no_checksum": "Download complete (SHA-256: {sha}...). No checksum file was attached to this release.",
    "app_updates.download_failed": "Download failed: {error}",
    "app_updates.sha_mismatch": "SHA-256 verification failed! The downloaded file was deleted for safety.",
    "app_updates.download_cancelled": "Download cancelled.",
    "app_updates.open_folder_btn": "Open Folder",
    "app_updates.open_github_btn": "Open on GitHub",
    "app_updates.remote_notes_label": "Release Notes (GitHub)",
    "app_updates.no_exe_asset": "No Windows .exe asset found in this release. Use 'Open on GitHub'.",
    "app_updates.history_title": "WHAT'S NEW / RELEASE HISTORY",
    "app_updates.latest_badge": "LATEST",
    "app_updates.close_btn": "Close",
    "app_updates.sha_label": "SHA-256: {sha}",
    "app_updates.asset_meta": "Published: {date} · Size: {size}",
}


class AppUpdatesDialog(QDialog):
    """Displays GitHub update checker (Option B safe download + SHA-256) and local changelog."""

    def __init__(
        self,
        translator: Translator,
        theme: str = "dark",
        current_version: str = APP_VERSION,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = theme
        self._current_version = str(current_version or APP_VERSION)
        self._check_worker: UpdateCheckWorker | None = None
        self._download_worker: UpdateDownloadWorker | None = None
        self._latest_release: ReleaseUpdateInfo | None = None
        self._downloaded_path: Path | None = None
        self._downloaded_sha: str = ""
        self._status_state: tuple[str, str, dict[str, Any]] = ("idle", "app_updates.idle_status", {})
        self._mono_font = QFont("Consolas", 9)

        self.setModal(True)
        self.resize(740, 650)
        self.setMinimumSize(620, 480)
        self._build_ui()
        self.retranslate_ui()
        self._render_changelog()

    def _t(self, key: str, **kwargs: Any) -> str:
        val = self._tr.t(key, **kwargs)
        if val == key and key in _FALLBACKS:
            tpl = _FALLBACKS[key]
            try:
                return tpl.format(**kwargs)
            except Exception:
                return tpl
        return val

    def _build_ui(self) -> None:
        p = get_palette(self._theme)
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(13)

        # Header
        header_row = QHBoxLayout()
        header_row.setSpacing(12)

        icon_box = QFrame()
        icon_box.setFixedSize(40, 40)
        icon_box.setObjectName("inspectorCard")
        icon_layout = QHBoxLayout(icon_box)
        icon_layout.setContentsMargins(0, 0, 0, 0)
        self.header_icon_lbl = QLabel()
        self.header_icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.header_icon_lbl.setPixmap(make_pixmap("update", p["primary"], 20))
        icon_layout.addWidget(self.header_icon_lbl)
        header_row.addWidget(icon_box, 0, Qt.AlignmentFlag.AlignTop)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        self.title_lbl = QLabel()
        self.title_lbl.setObjectName("brandTitle")
        self.subtitle_lbl = QLabel()
        self.subtitle_lbl.setObjectName("mutedLabel")
        self.subtitle_lbl.setWordWrap(True)
        title_col.addWidget(self.title_lbl)
        title_col.addWidget(self.subtitle_lbl)
        header_row.addLayout(title_col, 1)
        root.addLayout(header_row)

        # Top App Updates Card
        self.update_card = QFrame()
        self.update_card.setProperty("card", True)
        ul = QVBoxLayout(self.update_card)
        ul.setContentsMargins(16, 14, 16, 14)
        ul.setSpacing(10)

        top_bar = QHBoxLayout()
        top_bar.setSpacing(10)
        self.card_title_lbl = QLabel()
        self.card_title_lbl.setObjectName("sectionTitle")
        top_bar.addWidget(self.card_title_lbl)

        self.current_badge = QLabel()
        self.current_badge.setObjectName("badgePill")
        self.current_badge.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.current_badge.setStyleSheet(
            f"{_PILL_BASE_QSS} background-color: {p['primary_soft']}; color: {p['primary']}; "
            f"border: 1px solid {p['primary']};"
        )
        top_bar.addWidget(self.current_badge, 0, Qt.AlignmentFlag.AlignVCenter)
        top_bar.addStretch(1)

        self.check_btn = QPushButton()
        self.check_btn.setProperty("variant", "primary")
        self.check_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.check_btn.setIcon(make_icon("scan", "#ffffff", 15))
        self.check_btn.clicked.connect(self.start_update_check)
        top_bar.addWidget(self.check_btn)
        ul.addLayout(top_bar)

        self.status_lbl = QLabel()
        self.status_lbl.setWordWrap(True)
        self.status_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 12px;")
        ul.addWidget(self.status_lbl)

        # Release Details Panel (revealed when a newer release is found)
        self.release_panel = QFrame()
        self.release_panel.setObjectName("inspectorCard")
        self.release_panel.setVisible(False)
        rl = QVBoxLayout(self.release_panel)
        rl.setContentsMargins(12, 10, 12, 10)
        rl.setSpacing(8)

        rel_hdr = QHBoxLayout()
        rel_hdr.setSpacing(8)
        self.release_title_lbl = QLabel()
        self.release_title_lbl.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {p['text']};")
        rel_hdr.addWidget(self.release_title_lbl)

        self.release_tag_badge = QLabel()
        self.release_tag_badge.setObjectName("badgePill")
        self.release_tag_badge.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.release_tag_badge.setStyleSheet(
            f"{_PILL_BASE_QSS} background-color: {p['healthy_soft']}; color: {p['healthy']}; "
            f"border: 1px solid {p['healthy']};"
        )
        rel_hdr.addWidget(self.release_tag_badge, 0, Qt.AlignmentFlag.AlignVCenter)
        rel_hdr.addStretch(1)
        rl.addLayout(rel_hdr)

        self.release_meta_lbl = QLabel()
        self.release_meta_lbl.setObjectName("mutedLabel")
        rl.addWidget(self.release_meta_lbl)

        self.remote_notes_hdr = QLabel()
        self.remote_notes_hdr.setObjectName("sectionTitle")
        self.remote_notes_hdr.setVisible(False)
        rl.addWidget(self.remote_notes_hdr)

        self.remote_notes_lbl = QLabel()
        self.remote_notes_lbl.setWordWrap(True)
        self.remote_notes_lbl.setVisible(False)
        self.remote_notes_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.remote_notes_lbl.setStyleSheet(
            f"color: {p['text']}; font-size: 12px; background-color: {p['input_bg']}; "
            f"border: 1px solid {p['border']}; border-radius: 6px; padding: 8px;"
        )
        rl.addWidget(self.remote_notes_lbl)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setFixedHeight(18)
        self.progress_bar.setVisible(False)
        rl.addWidget(self.progress_bar)

        self.progress_detail_lbl = QLabel()
        self.progress_detail_lbl.setObjectName("mutedLabel")
        self.progress_detail_lbl.setFont(self._mono_font)
        self.progress_detail_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.progress_detail_lbl.setVisible(False)
        rl.addWidget(self.progress_detail_lbl)

        act_row = QHBoxLayout()
        act_row.setSpacing(8)

        self.download_btn = QPushButton()
        self.download_btn.setProperty("variant", "primary")
        self.download_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.download_btn.setIcon(make_icon("export", "#ffffff", 15))
        self.download_btn.clicked.connect(self.start_download)
        act_row.addWidget(self.download_btn)

        self.cancel_btn = QPushButton()
        self.cancel_btn.setProperty("variant", "danger")
        self.cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cancel_btn.setVisible(False)
        self.cancel_btn.clicked.connect(self._cancel_download)
        act_row.addWidget(self.cancel_btn)

        self.open_folder_btn = QPushButton()
        self.open_folder_btn.setProperty("variant", "secondary")
        self.open_folder_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_folder_btn.setIcon(make_icon("folder", p["text"], 15))
        self.open_folder_btn.setVisible(False)
        self.open_folder_btn.clicked.connect(self._open_downloaded_folder)
        act_row.addWidget(self.open_folder_btn)

        act_row.addStretch(1)

        self.open_github_btn = QPushButton()
        self.open_github_btn.setProperty("variant", "secondary")
        self.open_github_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_github_btn.setIcon(make_icon("external_link", p["text"], 14))
        self.open_github_btn.clicked.connect(self._open_github_release)
        act_row.addWidget(self.open_github_btn)

        rl.addLayout(act_row)
        ul.addWidget(self.release_panel)
        root.addWidget(self.update_card)

        # Bottom Changelog Header
        self.history_title_lbl = QLabel()
        self.history_title_lbl.setObjectName("sectionTitle")
        root.addWidget(self.history_title_lbl)

        self.changelog_scroll = QScrollArea()
        self.changelog_scroll.setWidgetResizable(True)
        self.changelog_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.changelog_container = QWidget()
        self.changelog_layout = QVBoxLayout(self.changelog_container)
        self.changelog_layout.setContentsMargins(0, 0, 6, 4)
        self.changelog_layout.setSpacing(10)
        self.changelog_scroll.setWidget(self.changelog_container)
        root.addWidget(self.changelog_scroll, 1)

        # Footer
        footer = QHBoxLayout()
        footer.addStretch(1)
        self.close_btn = QPushButton()
        self.close_btn.setProperty("variant", "secondary")
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.accept)
        footer.addWidget(self.close_btn)
        root.addLayout(footer)

    def _set_status(self, tone: str, key: str, **kwargs: Any) -> None:
        self._status_state = (tone, key, kwargs)
        p = get_palette(self._theme)
        color_map = {
            "idle": p["text_muted"],
            "info": p["accent"],
            "ok": p["healthy"],
            "warn": p["warning"],
            "error": p["critical"],
        }
        col = color_map.get(tone, p["text_muted"])
        weight = "600" if tone in ("ok", "warn", "error", "info") else "400"
        self.status_lbl.setStyleSheet(f"color: {col}; font-size: 12px; font-weight: {weight};")
        self.status_lbl.setText(self._t(key, **kwargs))

    def retranslate_ui(self) -> None:
        self.setWindowTitle(self._t("app_updates.dialog_title"))
        self.title_lbl.setText(self._t("app_updates.dialog_title"))
        self.subtitle_lbl.setText(self._t("app_updates.dialog_subtitle"))
        self.card_title_lbl.setText(self._t("app_updates.card_title"))
        self.current_badge.setText(self._t("app_updates.current_version", version=self._current_version))
        self.check_btn.setText(self._t("app_updates.check_btn"))
        self.download_btn.setText(self._t("app_updates.download_btn").replace("&", "&&"))
        self.cancel_btn.setText(self._t("app_updates.cancel_btn"))
        self.open_folder_btn.setText(self._t("app_updates.open_folder_btn"))
        self.open_github_btn.setText(self._t("app_updates.open_github_btn"))
        self.remote_notes_hdr.setText(self._t("app_updates.remote_notes_label"))
        self.history_title_lbl.setText(self._t("app_updates.history_title"))
        self.close_btn.setText(self._t("app_updates.close_btn"))

        tone, key, kwargs = self._status_state
        self._set_status(tone, key, **kwargs)
        self._refresh_release_meta()
        self._render_changelog()

    def apply_theme(self, theme: str) -> None:
        self._theme = theme
        p = get_palette(theme)
        self.header_icon_lbl.setPixmap(make_pixmap("update", p["primary"], 20))
        self.current_badge.setStyleSheet(
            f"{_PILL_BASE_QSS} background-color: {p['primary_soft']}; color: {p['primary']}; "
            f"border: 1px solid {p['primary']};"
        )
        self.release_title_lbl.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {p['text']};")
        self.release_tag_badge.setStyleSheet(
            f"{_PILL_BASE_QSS} background-color: {p['healthy_soft']}; color: {p['healthy']}; "
            f"border: 1px solid {p['healthy']};"
        )
        self.remote_notes_lbl.setStyleSheet(
            f"color: {p['text']}; font-size: 12px; background-color: {p['input_bg']}; "
            f"border: 1px solid {p['border']}; border-radius: 6px; padding: 8px;"
        )
        self.open_folder_btn.setIcon(make_icon("folder", p["text"], 15))
        self.open_github_btn.setIcon(make_icon("external_link", p["text"], 14))
        tone, key, kwargs = self._status_state
        self._set_status(tone, key, **kwargs)
        self._render_changelog()

    def _clear_changelog(self) -> None:
        while self.changelog_layout.count():
            item = self.changelog_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.hide()
                widget.setParent(None)
                widget.deleteLater()

    def _render_changelog(self) -> None:
        self._clear_changelog()
        p = get_palette(self._theme)
        entries = load_local_changelog()
        lang = self._tr.language

        for idx, entry in enumerate(entries):
            ver = str(entry.get("version") or "").strip()
            date = str(entry.get("date") or "").strip()
            title_map = entry.get("title") or {}
            title = title_map.get(lang) or title_map.get("en") or ""
            hl_map = entry.get("highlights") or {}
            highlights = hl_map.get(lang) or hl_map.get("en") or []

            card = QFrame()
            card.setProperty("card", True)
            if idx == 0:
                card.setStyleSheet(
                    f"QFrame[card=\"true\"] {{ background-color: {p['card']}; "
                    f"border: 1px solid {p['primary']}; border-radius: 10px; }}"
                )
            cl = QVBoxLayout(card)
            cl.setContentsMargins(14, 12, 14, 12)
            cl.setSpacing(6)

            hdr = QHBoxLayout()
            hdr.setSpacing(8)

            ver_lbl = QLabel(f"v{ver}")
            ver_lbl.setObjectName("badgePill")
            ver_lbl.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            if idx == 0:
                ver_lbl.setStyleSheet(
                    f"{_PILL_BASE_QSS} background-color: {p['primary']}; color: #ffffff; border: none;"
                )
            else:
                ver_lbl.setStyleSheet(
                    f"{_PILL_BASE_QSS} background-color: {p['card_alt']}; color: {p['text']}; "
                    f"border: 1px solid {p['border']};"
                )
            hdr.addWidget(ver_lbl, 0, Qt.AlignmentFlag.AlignTop)

            if idx == 0:
                latest_badge = QLabel(self._t("app_updates.latest_badge"))
                latest_badge.setObjectName("badgePill")
                latest_badge.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
                latest_badge.setStyleSheet(
                    f"{_PILL_BASE_QSS} background-color: {p['accent_soft']}; color: {p['accent']}; "
                    f"border: 1px solid {p['accent']};"
                )
                hdr.addWidget(latest_badge, 0, Qt.AlignmentFlag.AlignTop)

            title_lbl = QLabel(str(title))
            title_lbl.setWordWrap(True)
            title_lbl.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {p['text']};")
            hdr.addWidget(title_lbl, 1, Qt.AlignmentFlag.AlignTop)

            if date:
                date_lbl = QLabel(date)
                date_lbl.setObjectName("mutedLabel")
                date_lbl.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
                hdr.addWidget(date_lbl, 0, Qt.AlignmentFlag.AlignTop)
            cl.addLayout(hdr)

            for bullet in highlights:
                b_lbl = QLabel(f"•  {bullet}")
                b_lbl.setWordWrap(True)
                b_lbl.setStyleSheet(f"color: {p['text']}; font-size: 12px; padding-left: 6px;")
                cl.addWidget(b_lbl)

            self.changelog_layout.addWidget(card)

        self.changelog_layout.addStretch(1)

    def _refresh_release_meta(self) -> None:
        info = self._latest_release
        if info is None:
            return
        date_str = info.published_at[:10] if info.published_at else "—"
        size_str = format_bytes(info.exe_size) if info.exe_size > 0 else "—"
        self.release_meta_lbl.setText(self._t("app_updates.asset_meta", date=date_str, size=size_str))

    def start_update_check(self) -> None:
        if self._check_worker is not None and self._check_worker.isRunning():
            return
        self.check_btn.setEnabled(False)
        self._set_status("info", "app_updates.checking")
        self._check_worker = UpdateCheckWorker(current_version=self._current_version, parent=self)
        self._check_worker.check_finished.connect(self._on_check_finished)
        self._check_worker.start()

    def _on_check_finished(self, info: ReleaseUpdateInfo | None, error: str) -> None:
        self.check_btn.setEnabled(True)
        if error or info is None:
            self.release_panel.setVisible(False)
            self._set_status("error", "app_updates.check_failed", error=error or "Unknown error")
            return

        self._latest_release = info
        self._downloaded_path = None
        self._downloaded_sha = ""
        self.open_folder_btn.setVisible(False)
        self.progress_bar.setVisible(False)
        self.progress_detail_lbl.setVisible(False)

        if not info.is_newer:
            self.release_panel.setVisible(False)
            self._set_status("ok", "app_updates.up_to_date", version=self._current_version)
            return

        self._set_status("ok", "app_updates.update_available", version=info.version)
        self.release_title_lbl.setText(info.name or f"v{info.version}")
        self.release_tag_badge.setText(info.tag or f"v{info.version}")
        self._refresh_release_meta()

        snippet = info.body.strip()
        if len(snippet) > 600:
            snippet = snippet[:597].rstrip() + "..."
        self.remote_notes_hdr.setVisible(bool(snippet))
        self.remote_notes_lbl.setVisible(bool(snippet))
        self.remote_notes_lbl.setText(snippet)

        has_exe = bool(info.exe_url)
        self.download_btn.setVisible(True)
        self.download_btn.setEnabled(has_exe)
        self.open_github_btn.setEnabled(bool(info.html_url))
        if not has_exe:
            self._set_status("warn", "app_updates.no_exe_asset")

        self.release_panel.setVisible(True)

    def start_download(self) -> None:
        if self._latest_release is None or not self._latest_release.exe_url:
            return
        if self._download_worker is not None and self._download_worker.isRunning():
            return

        self._downloaded_path = None
        self._downloaded_sha = ""
        self.download_btn.setEnabled(False)
        self.check_btn.setEnabled(False)
        self.cancel_btn.setVisible(True)
        self.open_folder_btn.setVisible(False)
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(True)
        self.progress_detail_lbl.setText("")
        self.progress_detail_lbl.setVisible(True)
        self._set_status("info", "app_updates.downloading", pct=0)

        self._download_worker = UpdateDownloadWorker(self._latest_release, parent=self)
        self._download_worker.progress.connect(self._on_download_progress)
        self._download_worker.download_finished.connect(self._on_download_finished)
        self._download_worker.start()

    def _cancel_download(self) -> None:
        if self._download_worker is not None and self._download_worker.isRunning():
            self._download_worker.cancel()

    def _on_download_progress(self, pct: int, downloaded: int, total: int) -> None:
        self.progress_bar.setValue(max(0, min(100, pct)))
        self._set_status("info", "app_updates.downloading", pct=pct)
        if total > 0:
            self.progress_detail_lbl.setText(f"{format_bytes(downloaded)} / {format_bytes(total)}")
        else:
            self.progress_detail_lbl.setText(format_bytes(downloaded))

    def _on_download_finished(self, ok: bool, file_path: str, payload: str) -> None:
        self.check_btn.setEnabled(True)
        self.cancel_btn.setVisible(False)
        self.download_btn.setEnabled(bool(self._latest_release and self._latest_release.exe_url))

        if not ok:
            self.progress_bar.setVisible(False)
            self.progress_detail_lbl.setVisible(False)
            if payload == "SHA-256 mismatch":
                self._set_status("error", "app_updates.sha_mismatch")
            elif payload == "Download cancelled":
                self._set_status("warn", "app_updates.download_cancelled")
            else:
                self._set_status("error", "app_updates.download_failed", error=payload)
            return

        self._downloaded_path = Path(file_path)
        self._downloaded_sha = payload
        self.progress_bar.setValue(100)
        self.progress_detail_lbl.setVisible(True)
        self.progress_detail_lbl.setText(self._t("app_updates.sha_label", sha=payload))
        self.open_folder_btn.setVisible(True)

        if self._latest_release and self._latest_release.checksums_url:
            self._set_status("ok", "app_updates.download_verified")
        else:
            self._set_status("ok", "app_updates.download_done_no_checksum", sha=payload[:12])

    def _open_downloaded_folder(self) -> None:
        if self._downloaded_path is None:
            return
        if os.name == "nt" and self._downloaded_path.exists():
            try:
                subprocess.Popen(["explorer", f"/select,{self._downloaded_path}"])
                return
            except Exception:
                pass
        folder = self._downloaded_path.parent
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    def _open_github_release(self) -> None:
        if self._latest_release and self._latest_release.html_url:
            QDesktopServices.openUrl(QUrl(self._latest_release.html_url))

    def _stop_workers(self) -> None:
        if self._download_worker is not None and self._download_worker.isRunning():
            self._download_worker.cancel()
            self._download_worker.wait(2500)
        if self._check_worker is not None and self._check_worker.isRunning():
            self._check_worker.wait(2000)

    def reject(self) -> None:
        self._stop_workers()
        super().reject()

    def closeEvent(self, event) -> None:  # noqa: N802
        self._stop_workers()
        super().closeEvent(event)
