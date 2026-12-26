"""Tests for BSOD photo dialog and MainWindow drag-and-drop (including UIPI safety)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QMimeData, QPointF, Qt, QUrl
from PyQt6.QtGui import QDragEnterEvent, QDragMoveEvent, QDropEvent, QImage
from PyQt6.QtWidgets import QApplication

from core.analyzer import KnowledgeBase
from core.bsod_photo import SUPPORTED_IMAGE_SUFFIXES
from core.i18n import Translator
from core.local_ai import AIConfig
from core.utils import enable_uipi_file_drop, extract_wm_dropfiles
from ui.bsod_photo_dialog import BSODPhotoDialog
from ui.main_window import MainWindow

_QAPP: QApplication | None = None


def _get_qapp() -> QApplication:
    global _QAPP
    inst = QApplication.instance()
    if inst is not None:
        return inst  # type: ignore[return-value]
    _QAPP = QApplication([])
    return _QAPP


class TestBSODPhotoDragAndDrop(unittest.TestCase):
    def setUp(self) -> None:
        _get_qapp()
        self.tr = Translator("tr")
        self.kb = KnowledgeBase()

    def test_uipi_helpers_safe_on_zero_hwnd_and_hdrop(self) -> None:
        self.assertFalse(enable_uipi_file_drop(0))
        self.assertEqual(extract_wm_dropfiles(0), [])

    def test_supported_image_suffixes_include_jfif_and_tiff(self) -> None:
        for ext in (".png", ".jpg", ".jpeg", ".jfif", ".bmp", ".webp", ".tif", ".tiff"):
            self.assertIn(ext, SUPPORTED_IMAGE_SUFFIXES)

    def test_dialog_disables_child_textedit_drops_and_accepts_urls(self) -> None:
        dlg = BSODPhotoDialog(AIConfig(), self.tr, self.kb)
        try:
            self.assertTrue(dlg.acceptDrops())
            self.assertFalse(dlg.ocr_edit.acceptDrops())
            self.assertFalse(dlg.ai_out.acceptDrops())
            self.assertEqual(dlg.nativeEvent(b"windows_generic_MSG", 0), (False, 0))

            with tempfile.TemporaryDirectory() as td:
                for ext in (".png", ".jpg", ".jfif", ".webp"):
                    img_path = Path(td) / f"bsod{ext}"
                    img = QImage(32, 32, QImage.Format.Format_RGB32)
                    img.fill(Qt.GlobalColor.blue)
                    self.assertTrue(img.save(str(img_path), "PNG"))

                    mime = QMimeData()
                    mime.setUrls([QUrl.fromLocalFile(str(img_path))])

                    enter_ev = QDragEnterEvent(
                        dlg.rect().center(),
                        Qt.DropAction.CopyAction,
                        mime,
                        Qt.MouseButton.LeftButton,
                        Qt.KeyboardModifier.NoModifier,
                    )
                    dlg.dragEnterEvent(enter_ev)
                    self.assertTrue(enter_ev.isAccepted(), f"dragEnterEvent rejected {ext}")

                    move_ev = QDragMoveEvent(
                        dlg.rect().center(),
                        Qt.DropAction.CopyAction,
                        mime,
                        Qt.MouseButton.LeftButton,
                        Qt.KeyboardModifier.NoModifier,
                    )
                    dlg.dragMoveEvent(move_ev)
                    self.assertTrue(move_ev.isAccepted(), f"dragMoveEvent rejected {ext}")

                    with mock.patch.object(dlg, "load_image") as mock_load:
                        drop_ev = QDropEvent(
                            QPointF(dlg.rect().center()),
                            Qt.DropAction.CopyAction,
                            mime,
                            Qt.MouseButton.LeftButton,
                            Qt.KeyboardModifier.NoModifier,
                        )
                        dlg.dropEvent(drop_ev)
                        self.assertTrue(drop_ev.isAccepted(), f"dropEvent rejected {ext}")
                        mock_load.assert_called_once_with(img_path)
        finally:
            dlg.close()

    def test_dialog_accepts_in_memory_image_drop_and_cleans_temp_file(self) -> None:
        dlg = BSODPhotoDialog(AIConfig(), self.tr, self.kb)
        img = QImage(24, 24, QImage.Format.Format_RGB32)
        img.fill(Qt.GlobalColor.darkBlue)
        mime = QMimeData()
        mime.setImageData(img)

        loaded_paths: list[Path] = []
        with mock.patch.object(dlg, "load_image", side_effect=lambda p: loaded_paths.append(p)):
            drop_ev = QDropEvent(
                QPointF(dlg.rect().center()),
                Qt.DropAction.CopyAction,
                mime,
                Qt.MouseButton.LeftButton,
                Qt.KeyboardModifier.NoModifier,
            )
            dlg.dropEvent(drop_ev)
            self.assertTrue(drop_ev.isAccepted())
        self.assertEqual(len(loaded_paths), 1)
        temp_file = loaded_paths[0]
        self.assertTrue(temp_file.exists())

        dlg.close()
        self.assertFalse(temp_file.exists())

    def test_main_window_drag_move_and_handle_dropped_paths(self) -> None:
        win = MainWindow(translator=self.tr, auto_scan=False, demo=True)
        try:
            with tempfile.TemporaryDirectory() as td:
                for name in ("crash.dmp", "System.evtx", "phone_bsod.jfif"):
                    p = Path(td) / name
                    p.write_bytes(b"test")
                    mime = QMimeData()
                    mime.setUrls([QUrl.fromLocalFile(str(p))])
                    move_ev = QDragMoveEvent(
                        win.rect().center(),
                        Qt.DropAction.CopyAction,
                        mime,
                        Qt.MouseButton.LeftButton,
                        Qt.KeyboardModifier.NoModifier,
                    )
                    win.dragMoveEvent(move_ev)
                    self.assertTrue(move_ev.isAccepted(), f"MainWindow dragMoveEvent rejected {name}")

                img_p = Path(td) / "phone_bsod.jfif"
                with mock.patch.object(win, "_open_bsod_photo_dialog") as mock_open:
                    handled = win._handle_dropped_paths([img_p])
                    self.assertTrue(handled)
                    mock_open.assert_called_once_with(img_p)
        finally:
            win.close()


if __name__ == "__main__":
    unittest.main()
