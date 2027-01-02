"""BSOD photo analyzer dialog combining native Windows OCR with optional Vision LLM analysis."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Callable

from PyQt6.QtCore import QEvent, QMimeData, QSize, Qt, QTimer
from PyQt6.QtGui import (
    QDragEnterEvent,
    QDragLeaveEvent,
    QDragMoveEvent,
    QDropEvent,
    QGuiApplication,
    QImage,
    QKeyEvent,
    QKeySequence,
    QPixmap,
)
from PyQt6.QtWidgets import (
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.analyzer import KnowledgeBase
from core.bsod_photo import (
    SUPPORTED_IMAGE_SUFFIXES,
    BSODPhotoAnalysis,
    BSODPhotoOCRWorker,
    parse_bsod_ocr_text,
)
from core.i18n import Translator
from core.local_ai import AIConfig, LocalAIWorker, build_bsod_photo_prompt
from core.utils import enable_uipi_file_drop, extract_wm_dropfiles, is_admin
from ui.icons import make_icon, make_pixmap
from ui.styles import FlowLayout


class BSODPhotoDialog(QDialog):
    """Modal dialog for inspecting Blue Screen photographs locally via OCR and optionally with AI Vision."""

    def __init__(
        self,
        ai_config: AIConfig,
        translator: Translator,
        kb: KnowledgeBase,
        initial_image: Path | None = None,
        on_open_ai_settings: Callable[[], AIConfig] | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._ai_config = ai_config
        self._tr = translator
        self._kb = kb
        self._on_open_ai_settings = on_open_ai_settings
        self._image_path: Path | None = None
        self._analysis: BSODPhotoAnalysis | None = None
        self._ocr_worker: BSODPhotoOCRWorker | None = None
        self._ai_worker: LocalAIWorker | None = None
        self._ai_stream_buf: list[str] = []
        self._temp_images: list[Path] = []
        self._uipi_enabled = False

        self.setMinimumSize(700, 480)
        self.resize(960, 640)
        self.setAcceptDrops(True)
        self._build_ui()
        self._update_ai_header()

        if initial_image is not None and initial_image.exists():
            self.load_image(initial_image)

    def _is_light(self) -> bool:
        try:
            return self.palette().window().color().lightness() > 128
        except Exception:
            return False

    def _build_ui(self) -> None:
        tr = self._tr
        is_light = self._is_light()
        primary = "#4f46e5" if is_light else "#818cf8"
        muted = "#475569" if is_light else "#94a3b8"
        text = "#0f172a" if is_light else "#e2e8f0"

        self.setWindowTitle(tr.t("photo.dialog_title"))

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        # Header row
        hdr_row = QHBoxLayout()
        hdr_row.setSpacing(12)
        icon_box = QFrame()
        icon_box.setFixedSize(40, 40)
        icon_box.setObjectName("inspectorCard")
        il = QHBoxLayout(icon_box)
        il.setContentsMargins(0, 0, 0, 0)
        icon_lbl = QLabel()
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_lbl.setPixmap(make_pixmap("camera", primary, 20))
        il.addWidget(icon_lbl)
        hdr_row.addWidget(icon_box, 0, Qt.AlignmentFlag.AlignTop)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title = QLabel(tr.t("photo.dialog_title"))
        title.setObjectName("brandTitle")
        sub = QLabel(tr.t("photo.dialog_subtitle"))
        sub.setObjectName("mutedLabel")
        sub.setWordWrap(True)
        title_col.addWidget(title)
        title_col.addWidget(sub)
        hdr_row.addLayout(title_col, 1)

        self.pick_btn = QPushButton(tr.t("photo.pick_btn"))
        self.pick_btn.setProperty("variant", "primary")
        self.pick_btn.setIcon(make_icon("folder", "#ffffff", 15))
        self.pick_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.pick_btn.clicked.connect(self._on_pick_image)
        hdr_row.addWidget(self.pick_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        root.addLayout(hdr_row)

        # Main splitter: Left preview | Right OCR + KB + Vision AI
        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left preview panel
        left_card = QFrame()
        left_card.setObjectName("inspectorCard")
        left_card.setMinimumWidth(0)
        left_lay = QVBoxLayout(left_card)
        left_lay.setContentsMargins(14, 14, 14, 14)
        left_lay.setSpacing(8)

        self.preview_lbl = QLabel(tr.t("photo.drop_hint"))
        self.preview_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.preview_lbl.setWordWrap(True)
        self.preview_lbl.setMinimumSize(200, 180)
        self.preview_lbl.setCursor(Qt.CursorShape.PointingHandCursor)
        self.preview_lbl.installEventFilter(self)
        self._set_drop_highlight(False)
        left_lay.addWidget(self.preview_lbl, 1)

        self.file_info_lbl = QLabel("")
        self.file_info_lbl.setObjectName("mutedLabel")
        self.file_info_lbl.setWordWrap(True)
        left_lay.addWidget(self.file_info_lbl)

        self.ocr_status_lbl = QLabel("")
        self.ocr_status_lbl.setObjectName("mutedLabel")
        self.ocr_status_lbl.setWordWrap(True)
        left_lay.addWidget(self.ocr_status_lbl)

        splitter.addWidget(left_card)

        # Right scrollable results panel
        scroll = QScrollArea()
        scroll.setMinimumWidth(0)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        right_wrap = QWidget()
        right_wrap.setMinimumWidth(0)
        rl = QVBoxLayout(right_wrap)
        rl.setContentsMargins(6, 0, 4, 8)
        rl.setSpacing(10)

        # 1. Local OCR + KB card
        kb_card = QFrame()
        kb_card.setObjectName("inspectorCard")
        kl = QVBoxLayout(kb_card)
        kl.setContentsMargins(14, 12, 14, 12)
        kl.setSpacing(8)

        kb_hdr = QLabel(tr.t("photo.ocr_section_title"))
        kb_hdr.setObjectName("sectionTitle")
        kl.addWidget(kb_hdr)

        pills_row = QHBoxLayout()
        pills_row.setSpacing(8)
        self.code_pill = QLabel()
        self.code_pill.setObjectName("badgePill")
        self.code_pill.setVisible(False)
        self.driver_pill = QLabel()
        self.driver_pill.setObjectName("badgePill")
        self.driver_pill.setVisible(False)
        pills_row.addWidget(self.code_pill)
        pills_row.addWidget(self.driver_pill)
        pills_row.addStretch(1)
        kl.addLayout(pills_row)

        self.kb_title_lbl = QLabel(tr.t("photo.no_result_yet"))
        self.kb_title_lbl.setWordWrap(True)
        self.kb_title_lbl.setStyleSheet("font-size: 14px; font-weight: 700;")
        kl.addWidget(self.kb_title_lbl)

        self.kb_summary_lbl = QLabel("")
        self.kb_summary_lbl.setWordWrap(True)
        kl.addWidget(self.kb_summary_lbl)

        self.kb_fixes_lbl = QLabel("")
        self.kb_fixes_lbl.setWordWrap(True)
        self.kb_fixes_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        kl.addWidget(self.kb_fixes_lbl)

        ocr_lbl_row = QHBoxLayout()
        ocr_text_hdr = QLabel(tr.t("photo.ocr_text_label"))
        ocr_text_hdr.setObjectName("mutedLabel")
        self.rematch_btn = QPushButton(tr.t("photo.rematch_btn"))
        self.rematch_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rematch_btn.clicked.connect(self._on_rematch_ocr)
        ocr_lbl_row.addWidget(ocr_text_hdr, 1)
        ocr_lbl_row.addWidget(self.rematch_btn)
        kl.addLayout(ocr_lbl_row)

        self.ocr_edit = QTextEdit()
        self.ocr_edit.setAcceptDrops(False)
        self.ocr_edit.setMinimumHeight(88)
        self.ocr_edit.setMaximumHeight(130)
        self.ocr_edit.setPlaceholderText(tr.t("photo.ocr_placeholder"))
        kl.addWidget(self.ocr_edit)

        rl.addWidget(kb_card)

        # 2. Optional Vision AI card
        ai_card = QFrame()
        ai_card.setObjectName("inspectorCard")
        al = QVBoxLayout(ai_card)
        al.setContentsMargins(14, 12, 14, 12)
        al.setSpacing(8)

        ai_hdr_row = QHBoxLayout()
        ai_hdr_row.setSpacing(7)
        self.ai_icon_lbl = QLabel()
        self.ai_icon_lbl.setFixedSize(16, 16)
        self.ai_hdr_lbl = QLabel()
        self.ai_hdr_lbl.setObjectName("sectionTitle")
        self.ai_hdr_lbl.setWordWrap(True)
        ai_hdr_row.addWidget(self.ai_icon_lbl)
        ai_hdr_row.addWidget(self.ai_hdr_lbl, 1)
        al.addLayout(ai_hdr_row)

        ai_btns = FlowLayout(margin=0, h_spacing=6, v_spacing=6)
        self.ai_ask_btn = QPushButton(tr.t("photo.ask_ai_btn"))
        self.ai_ask_btn.setProperty("variant", "primary")
        self.ai_ask_btn.setIcon(make_icon("ai", "#ffffff", 15))
        self.ai_ask_btn.setIconSize(QSize(15, 15))
        self.ai_ask_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ai_ask_btn.clicked.connect(self._on_ask_ai)

        self.ai_cancel_btn = QPushButton(tr.t("ai.cancel_btn"))
        self.ai_cancel_btn.setIcon(make_icon("x", text, 14))
        self.ai_cancel_btn.setVisible(False)
        self.ai_cancel_btn.clicked.connect(self._cancel_ai)

        self.ai_copy_btn = QPushButton(tr.t("ai.copy_btn"))
        self.ai_copy_btn.setIcon(make_icon("copy", text, 14))
        self.ai_copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ai_copy_btn.clicked.connect(self._on_copy_ai)

        ai_btns.addWidget(self.ai_ask_btn)
        ai_btns.addWidget(self.ai_cancel_btn)
        ai_btns.addWidget(self.ai_copy_btn)
        al.addLayout(ai_btns)

        self.ai_out = QTextEdit()
        self.ai_out.setAcceptDrops(False)
        self.ai_out.setObjectName("aiOutput")
        self.ai_out.setReadOnly(True)
        self.ai_out.setMinimumHeight(140)
        self.ai_out.setPlaceholderText(tr.t("photo.ai_placeholder"))
        al.addWidget(self.ai_out, 1)

        rl.addWidget(ai_card, 1)
        scroll.setWidget(right_wrap)
        splitter.addWidget(scroll)
        splitter.setStretchFactor(0, 4)
        splitter.setStretchFactor(1, 6)
        splitter.setSizes([380, 620])
        root.addWidget(splitter, 1)

        # Footer close button
        footer = QHBoxLayout()
        footer.addStretch(1)
        close_btn = QPushButton(tr.t("photo.close_btn"))
        close_btn.clicked.connect(self.accept)
        footer.addWidget(close_btn)
        root.addLayout(footer)

    def _update_ai_header(self) -> None:
        tr = self._tr
        is_light = self._is_light()
        primary = "#4f46e5" if is_light else "#818cf8"
        cloud_col = "#0284c7" if is_light else "#38bdf8"
        if self._ai_config.is_cloud:
            self.ai_icon_lbl.setPixmap(make_pixmap("cloud", cloud_col, 16))
            self.ai_hdr_lbl.setText(tr.t("ai.section_title_cloud"))
        else:
            self.ai_icon_lbl.setPixmap(make_pixmap("ai", primary, 16))
            self.ai_hdr_lbl.setText(tr.t("ai.section_title"))

    def _set_drop_highlight(self, active: bool) -> None:
        is_light = self._is_light()
        primary = "#4f46e5" if is_light else "#818cf8"
        muted = "#475569" if is_light else "#94a3b8"
        if active:
            bg = "rgba(79, 70, 229, 0.08)" if is_light else "rgba(129, 140, 248, 0.12)"
            self.preview_lbl.setStyleSheet(
                f"border: 2px dashed {primary}; border-radius: 8px; padding: 16px; "
                f"color: {primary}; background-color: {bg};"
            )
        else:
            self.preview_lbl.setStyleSheet(
                f"border: 1px dashed {muted}; border-radius: 8px; padding: 16px; color: {muted};"
            )

    def _mime_has_image(self, mime: QMimeData | None) -> bool:
        if mime is None:
            return False
        if mime.hasUrls():
            for url in mime.urls():
                if url.isLocalFile() and Path(url.toLocalFile()).suffix.lower() in SUPPORTED_IMAGE_SUFFIXES:
                    return True
        if mime.hasImage():
            return True
        return False

    def _save_temp_image(self, img: QImage) -> Path | None:
        if img.isNull():
            return None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix="whycrash_drop_", suffix=".png")
            os.close(fd)
            tmp_path = Path(tmp_name)
            if img.save(str(tmp_path), "PNG"):
                self._temp_images.append(tmp_path)
                return tmp_path
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        return None

    def _extract_supported_image_from_mime(self, mime: QMimeData | None) -> Path | None:
        if mime is None:
            return None
        if mime.hasUrls():
            for url in mime.urls():
                if url.isLocalFile():
                    p = Path(url.toLocalFile())
                    if p.suffix.lower() in SUPPORTED_IMAGE_SUFFIXES and p.exists():
                        return p
        if mime.hasImage():
            img_data = mime.imageData()
            img = img_data if isinstance(img_data, QImage) else QImage()
            if img.isNull() and isinstance(img_data, QPixmap):
                img = img_data.toImage()
            if not img.isNull():
                return self._save_temp_image(img)
        return None

    def _cleanup_temp_images(self) -> None:
        while self._temp_images:
            p = self._temp_images.pop()
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        if not self._uipi_enabled and is_admin():
            self._uipi_enabled = True
            QTimer.singleShot(0, lambda: enable_uipi_file_drop(int(self.winId())))

    def nativeEvent(self, eventType, message):  # noqa: N802, N803
        if os.name == "nt" and eventType in (b"windows_generic_MSG", "windows_generic_MSG"):
            try:
                import ctypes.wintypes

                addr = int(message)
                if addr:
                    msg = ctypes.wintypes.MSG.from_address(addr)
                    if msg.message == 0x0233 and msg.wParam:  # WM_DROPFILES
                        paths = extract_wm_dropfiles(int(msg.wParam))
                        for p in paths:
                            if p.suffix.lower() in SUPPORTED_IMAGE_SUFFIXES and p.exists():
                                self.load_image(p)
                                return True, 0
                        return True, 0
            except Exception:
                pass
        # Never call super().nativeEvent(...) on PyQt6 Windows 64-bit — it triggers 0xc0000005 in QtCore.pyd.
        return False, 0

    def eventFilter(self, obj, event) -> bool:  # noqa: N802
        if (
            obj is self.preview_lbl
            and event.type() == QEvent.Type.MouseButtonRelease
            and getattr(event, "button", lambda: None)() == Qt.MouseButton.LeftButton
            and self._image_path is None
        ):
            self._on_pick_image()
            return True
        return super().eventFilter(obj, event)

    def keyPressEvent(self, event: QKeyEvent) -> None:  # noqa: N802
        if event.matches(QKeySequence.StandardKey.Paste):
            clip = QGuiApplication.clipboard()
            mime = clip.mimeData() if clip is not None else None
            if self._mime_has_image(mime):
                img_path = self._extract_supported_image_from_mime(mime)
                if img_path is not None:
                    self.load_image(img_path)
                    event.accept()
                    return
        super().keyPressEvent(event)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        if self._mime_has_image(event.mimeData()):
            self._set_drop_highlight(True)
            event.acceptProposedAction()
            return
        event.ignore()

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:  # noqa: N802
        if self._mime_has_image(event.mimeData()):
            event.acceptProposedAction()
            return
        event.ignore()

    def dragLeaveEvent(self, event: QDragLeaveEvent) -> None:  # noqa: N802
        self._set_drop_highlight(False)
        event.accept()

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        self._set_drop_highlight(False)
        img_path = self._extract_supported_image_from_mime(event.mimeData())
        if img_path is not None:
            self.load_image(img_path)
            event.acceptProposedAction()
            return
        event.ignore()

    def _on_pick_image(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            self._tr.t("photo.dialog_title"),
            "",
            self._tr.t("photo.dialog_filter"),
        )
        if path_str:
            self.load_image(Path(path_str))

    def load_image(self, path: Path) -> None:
        self._cancel_ai()
        self._image_path = path
        self.file_info_lbl.setText(path.name)

        pix = QPixmap(str(path))
        if not pix.isNull():
            scaled = pix.scaled(360, 320, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
            self.preview_lbl.setPixmap(scaled)
            self.preview_lbl.setText("")
        else:
            self.preview_lbl.setPixmap(QPixmap())
            self.preview_lbl.setText(path.name)

        self.ocr_status_lbl.setText(self._tr.t("photo.ocr_running"))
        self.ocr_edit.clear()
        self.code_pill.setVisible(False)
        self.driver_pill.setVisible(False)
        self.kb_title_lbl.setText(self._tr.t("photo.ocr_running"))
        self.kb_summary_lbl.setText("")
        self.kb_fixes_lbl.setText("")

        if self._ocr_worker and self._ocr_worker.isRunning():
            self._ocr_worker.wait(1000)
        self._ocr_worker = BSODPhotoOCRWorker(path, self._kb, self)
        self._ocr_worker.finished_ocr.connect(self._on_ocr_done)
        self._ocr_worker.start()

    def _on_ocr_done(self, result: BSODPhotoAnalysis) -> None:
        self._analysis = result
        if result.ocr_error:
            self.ocr_status_lbl.setText(self._tr.t("photo.ocr_failed", error=result.ocr_error))
            self.kb_title_lbl.setText(self._tr.t("photo.ocr_no_match"))
            return
        self.ocr_status_lbl.setText(self._tr.t("photo.ocr_done"))
        self.ocr_edit.setPlainText(result.ocr_text)
        self._render_kb_match(result.stop_code_hex, result.stop_code_name, result.failed_driver, result.kb_entry)

    def _on_rematch_ocr(self) -> None:
        text = self.ocr_edit.toPlainText()
        stop_hex, stop_name, failed_driver, kb_entry = parse_bsod_ocr_text(text, self._kb)
        if self._analysis is None:
            self._analysis = BSODPhotoAnalysis(image_path=str(self._image_path or ""))
        self._analysis.ocr_text = text
        self._analysis.stop_code_hex = stop_hex
        self._analysis.stop_code_name = stop_name
        self._analysis.failed_driver = failed_driver
        self._analysis.kb_entry = kb_entry
        self._render_kb_match(stop_hex, stop_name, failed_driver, kb_entry)

    def _render_kb_match(
        self,
        stop_hex: str,
        stop_name: str,
        failed_driver: str,
        kb_entry: dict | None,
    ) -> None:
        tr = self._tr
        if stop_hex or stop_name:
            self.code_pill.setText(f"{stop_hex} {stop_name}".strip())
            self.code_pill.setStyleSheet(
                "background-color: rgba(239, 68, 68, 0.16); color: #ef4444; "
                "border: 1px solid #ef4444; border-radius: 10px; padding: 2px 9px; font-size: 11px; font-weight: 700;"
            )
            self.code_pill.setVisible(True)
        else:
            self.code_pill.setVisible(False)

        if failed_driver:
            self.driver_pill.setText(failed_driver)
            self.driver_pill.setStyleSheet(
                "background-color: rgba(99, 102, 241, 0.16); color: #818cf8; "
                "border: 1px solid #6366f1; border-radius: 10px; padding: 2px 9px; font-size: 11px; font-weight: 700;"
            )
            self.driver_pill.setVisible(True)
        else:
            self.driver_pill.setVisible(False)

        if kb_entry:
            self.kb_title_lbl.setText(str(tr.pick(kb_entry.get("title", ""))))
            self.kb_summary_lbl.setText(str(tr.pick(kb_entry.get("summary", ""))))
            fixes = tr.pick(kb_entry.get("fixes", []))
            if fixes:
                self.kb_fixes_lbl.setText("\n".join(f"{i}.  {x}" for i, x in enumerate(fixes, 1)))
            else:
                self.kb_fixes_lbl.setText("")
        elif stop_hex or stop_name or failed_driver:
            self.kb_title_lbl.setText(f"{stop_hex} {stop_name}".strip() or failed_driver)
            self.kb_summary_lbl.setText(tr.t("inspector.unmatched_summary"))
            self.kb_fixes_lbl.setText("")
        else:
            self.kb_title_lbl.setText(tr.t("photo.ocr_no_match"))
            self.kb_summary_lbl.setText("")
            self.kb_fixes_lbl.setText("")

    def _on_ask_ai(self) -> None:
        if not self._ai_config.is_configured:
            self.ai_out.setPlainText(self._tr.t("ai.not_configured"))
            if self._on_open_ai_settings is not None:
                self._ai_config = self._on_open_ai_settings()
                self._update_ai_header()
            if not self._ai_config.is_configured:
                return

        if self._image_path is None and not self.ocr_edit.toPlainText().strip():
            self.ai_out.setPlainText(self._tr.t("photo.drop_hint"))
            return

        self._cancel_ai()
        ocr_text = self.ocr_edit.toPlainText()
        stop_hex = self._analysis.stop_code_hex if self._analysis else ""
        stop_name = self._analysis.stop_code_name if self._analysis else ""
        failed_driver = self._analysis.failed_driver if self._analysis else ""
        img_str = str(self._image_path) if self._image_path and self._image_path.exists() else None

        sp, up = build_bsod_photo_prompt(
            ocr_text=ocr_text,
            stop_code_hex=stop_hex,
            stop_code_name=stop_name,
            failed_driver=failed_driver,
            language=self._tr.language,
            anonymize=self._ai_config.anonymize,
            has_image=bool(img_str),
        )

        self._ai_stream_buf = []
        self.ai_out.setPlainText(
            self._tr.t("ai.thinking_cloud" if self._ai_config.is_cloud else "ai.thinking")
        )
        self.ai_ask_btn.setEnabled(False)
        self.ai_cancel_btn.setVisible(True)

        self._ai_worker = LocalAIWorker(
            self._ai_config,
            sp,
            up,
            image_path=img_str,
            parent=self,
        )
        self._ai_worker.chunk_received.connect(self._on_ai_chunk)
        self._ai_worker.finished_text.connect(self._on_ai_finished)
        self._ai_worker.failed.connect(self._on_ai_failed)
        self._ai_worker.start()

    def _on_ai_chunk(self, chunk: str) -> None:
        if not self._ai_stream_buf:
            self.ai_out.clear()
        self._ai_stream_buf.append(chunk)
        self.ai_out.setPlainText("".join(self._ai_stream_buf))
        sb = self.ai_out.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _on_ai_finished(self, _full: str) -> None:
        self.ai_ask_btn.setEnabled(True)
        self.ai_cancel_btn.setVisible(False)
        self._ai_worker = None

    def _on_ai_failed(self, err: str) -> None:
        self.ai_ask_btn.setEnabled(True)
        self.ai_cancel_btn.setVisible(False)
        prefix = self._tr.t("ai.error_prefix_cloud" if self._ai_config.is_cloud else "ai.error_prefix")
        self.ai_out.setPlainText(f"{prefix} {err}")
        self._ai_worker = None

    def _cancel_ai(self) -> None:
        if self._ai_worker and self._ai_worker.isRunning():
            self._ai_worker.cancel()
            self._ai_worker.wait(2000)
            if not self._ai_stream_buf:
                self.ai_out.setPlainText(self._tr.t("ai.cancelled"))
        self.ai_ask_btn.setEnabled(True)
        self.ai_cancel_btn.setVisible(False)
        self._ai_worker = None

    def _on_copy_ai(self) -> None:
        txt = self.ai_out.toPlainText()
        if txt:
            QGuiApplication.clipboard().setText(txt)

    def done(self, result: int) -> None:
        self._cancel_ai()
        if self._ocr_worker and self._ocr_worker.isRunning():
            self._ocr_worker.wait(1500)
        self._cleanup_temp_images()
        super().done(result)

    def closeEvent(self, event) -> None:  # noqa: N802
        self._cancel_ai()
        if self._ocr_worker and self._ocr_worker.isRunning():
            self._ocr_worker.wait(1500)
        self._cleanup_temp_images()
        super().closeEvent(event)
