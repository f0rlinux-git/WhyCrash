"""Privacy-first manual GitHub Releases update checker dialog."""

from __future__ import annotations

import re

from PyQt6.QtCore import QSize, Qt, QUrl
from PyQt6.QtGui import QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from core.app_updater import AppUpdateCheckWorker, AppUpdateInfo, extract_localized_release_notes
from core.i18n import Translator
from core.utils import APP_REPO_URL, APP_VERSION, format_bytes
from ui.icons import make_icon, make_pixmap
from ui.styles import get_palette, get_stylesheet


class AppUpdateDialog(QDialog):
    """Modal dialog for explicit, user-initiated WhyCrash update checks."""

    def __init__(
        self,
        translator: Translator,
        theme: str = "dark",
        is_demo: bool = False,
        auto_check: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = "light" if theme == "light" else "dark"
        self._is_demo = bool(is_demo)
        self._worker: AppUpdateCheckWorker | None = None
        self._last_info: AppUpdateInfo | None = None
        self._release_url = f"{APP_REPO_URL}/releases"

        self.setWindowTitle(translator.t("upd_app.title"))
        self.setModal(True)
        self.resize(650, 520)
        self.setMinimumSize(520, 420)
        self.setStyleSheet(get_stylesheet(self._theme))
        self._build_ui()
        if auto_check:
            self._start_check()

    def _build_ui(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        hdr = QHBoxLayout()
        hdr.setSpacing(10)
        ico = QLabel()
        ico.setFixedSize(20, 20)
        ico.setPixmap(make_pixmap("update", p["accent"], 20))
        title_lbl = QLabel(tr.t("upd_app.title"))
        title_lbl.setStyleSheet("font-size: 16px; font-weight: 700;")
        hdr.addWidget(ico)
        hdr.addWidget(title_lbl, 1)
        root.addLayout(hdr)

        # Privacy notice banner
        priv_box = QFrame()
        priv_box.setObjectName("corrBox")
        pl = QHBoxLayout(priv_box)
        pl.setContentsMargins(12, 8, 12, 8)
        pl.setSpacing(8)
        p_ico = QLabel()
        p_ico.setFixedSize(16, 16)
        p_ico.setPixmap(make_pixmap("shield", p["accent"], 16))
        priv_lbl = QLabel(tr.t("upd_app.privacy_note"))
        priv_lbl.setWordWrap(True)
        priv_lbl.setStyleSheet("font-size: 11px;")
        pl.addWidget(p_ico)
        pl.addWidget(priv_lbl, 1)
        root.addWidget(priv_box)

        self.status_banner = QLabel()
        self.status_banner.setWordWrap(True)
        self.status_banner.setVisible(False)
        root.addWidget(self.status_banner)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(False)
        root.addWidget(self.progress_bar)

        self.notes_header_lbl = QLabel()
        self.notes_header_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 11px; font-weight: 700;")
        self.notes_header_lbl.setVisible(False)
        root.addWidget(self.notes_header_lbl)

        self.notes_browser = QTextBrowser()
        self.notes_browser.setOpenExternalLinks(True)
        self.notes_browser.setFont(QFont("Segoe UI", 10))
        self.notes_browser.setStyleSheet(
            f'QTextBrowser {{ font-family: "Segoe UI", Arial, sans-serif; font-size: 12px; '
            f"padding: 8px 10px; background: {p['input_bg']}; border: 1px solid {p['border']}; "
            "border-radius: 8px; }"
        )
        self.notes_browser.setPlaceholderText(tr.t("upd_app.notes_placeholder"))
        root.addWidget(self.notes_browser, 1)

        self.assets_lbl = QLabel()
        self.assets_lbl.setWordWrap(True)
        self.assets_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 11px;")
        self.assets_lbl.setVisible(False)
        root.addWidget(self.assets_lbl)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.recheck_btn = QPushButton(tr.t("upd_app.btn_check"))
        self.recheck_btn.setProperty("variant", "secondary")
        self.recheck_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.recheck_btn.clicked.connect(self._start_check)

        self.open_btn = QPushButton(tr.t("upd_app.btn_open_releases"))
        self.open_btn.setProperty("variant", "primary")
        self.open_btn.setIcon(make_icon("external_link", "#ffffff", 13))
        self.open_btn.setIconSize(QSize(13, 13))
        self.open_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_btn.clicked.connect(self._open_releases)

        self.close_btn = QPushButton(tr.t("drv.close"))
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.accept)

        btn_row.addWidget(self.recheck_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(self.open_btn)
        btn_row.addWidget(self.close_btn)
        root.addLayout(btn_row)

    def _set_status(self, text: str, kind: str = "info") -> None:
        p = get_palette(self._theme)
        cmap = {
            "info": (p["accent_soft"], p["accent"]),
            "ok": (p["healthy_soft"], p["healthy"]),
            "update": (p["primary_soft"], p["primary"]),
            "error": (p["danger_bg"], p["danger_text"]),
        }
        bg, fg = cmap.get(kind, cmap["info"])
        self.status_banner.setText(text)
        self.status_banner.setStyleSheet(
            f"background:{bg}; color:{fg}; border-radius:8px; padding:8px 12px; font-size:12px; font-weight:700;"
        )
        self.status_banner.setVisible(bool(text))

    def _start_check(self) -> None:
        if self._worker and self._worker.isRunning():
            return
        self.recheck_btn.setEnabled(False)
        self.progress_bar.setVisible(True)
        self._set_status(self._tr.t("upd_app.checking"), kind="info")
        self._worker = AppUpdateCheckWorker(
            current_version=APP_VERSION,
            demo_mode=self._is_demo,
            parent=self,
        )
        self._worker.finished_ok.connect(self.apply_update_info)
        self._worker.failed.connect(self._on_check_failed)
        self._worker.start()

    def apply_update_info(self, info: AppUpdateInfo) -> None:
        self._worker = None
        self._last_info = info
        self.progress_bar.setVisible(False)
        self.recheck_btn.setEnabled(True)
        self._release_url = info.release_url or f"{APP_REPO_URL}/releases"

        if info.is_update_available:
            self._set_status(
                self._tr.t(
                    "upd_app.update_available",
                    latest=info.latest_version,
                    current=info.current_version,
                ),
                kind="update",
            )
        else:
            self._set_status(
                self._tr.t("upd_app.up_to_date", current=info.current_version),
                kind="ok",
            )

        self.notes_header_lbl.setText(
            self._tr.t("upd_app.notes_header", latest=info.latest_version)
        )
        self.notes_header_lbl.setVisible(bool(info.latest_version))

        localized = extract_localized_release_notes(info.notes_markdown, self._tr.language)
        if localized:
            localized = re.sub(
                r"^\s*#{1,3}\s*(?:türkçe|turkish|english|ingilizce|español|spanish)\s*\r?\n+",
                "",
                localized,
                flags=re.IGNORECASE,
            ).strip()
            self.notes_browser.setMarkdown(localized)
        else:
            self.notes_browser.setPlainText(info.release_name or info.latest_version)

        if info.assets:
            summary = " · ".join(
                f"{a['name']} ({format_bytes(int(a.get('size') or 0))})"
                for a in info.assets[:6]
                if a.get("name")
            )
            self.assets_lbl.setText(self._tr.t("upd_app.assets_label", assets=summary))
            self.assets_lbl.setVisible(bool(summary))
        else:
            self.assets_lbl.setVisible(False)

    def _on_check_failed(self, err: str) -> None:
        self._worker = None
        self.progress_bar.setVisible(False)
        self.recheck_btn.setEnabled(True)
        self._set_status(self._tr.t("upd_app.check_failed", err=err), kind="error")

    def _open_releases(self) -> None:
        QDesktopServices.openUrl(QUrl(self._release_url))

    def closeEvent(self, event) -> None:  # type: ignore[override]
        if self._worker and self._worker.isRunning():
            self._worker.wait(1000)
        super().closeEvent(event)
