"""Headless PyQt6 integration tests for WhyCrash v1.4.0 MainWindow wiring."""

from __future__ import annotations

import os
import unittest
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QSettings
from PyQt6.QtWidgets import QApplication, QMessageBox

from core.i18n import Translator
from core.utils import APP_VERSION
from ui.main_window import MainWindow


class TestV14Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def _make_window(self, demo: bool = True) -> MainWindow:
        tr = Translator("en")
        win = MainWindow(tr, demo=demo, auto_scan=False)
        return win

    def test_app_version_and_demo_hardware_fields(self) -> None:
        self.assertEqual(APP_VERSION, "2.0.0")
        win = self._make_window(demo=True)
        try:
            self.assertIsNotNone(win._report)
            hw = win._report.hardware_scan.system
            self.assertEqual(hw.ram_type, "DDR5")
            self.assertEqual(hw.ram_rated_speed_mhz, 6000)
            self.assertEqual(hw.ram_configured_speed_mhz, 6000)
            self.assertEqual(hw.ram_voltage_mv, 1350)
            self.assertEqual(hw.ram_xmp_expo_status, "active")
            self.assertEqual(len(hw.ram_slots_detail), 2)
            self.assertEqual(hw.tpm_status, "enabled")
            self.assertEqual(hw.tpm_version, "2.0")
            self.assertEqual(hw.secure_boot, "enabled")
            self.assertTrue(hw.vbs_enabled)
            self.assertTrue(hw.hvci_enabled)
            self.assertTrue(hw.iommu_enabled)
            self.assertEqual(hw.iommu_source, "IVRS+DMA")
            self.assertFalse(hw.test_signing_enabled)
            self.assertFalse(hw.fast_startup)
            self.assertTrue(hw.hags_enabled)
            self.assertEqual(hw.pagefile_mode, "system_managed")
            self.assertEqual(hw.crash_dump_mode, "minidump")
            tab = win.hardware_tools_tab
            self.assertIn("5/5", tab.ac_ready_badge.text())
            dt = tab.disk_table
            self.assertEqual(dt.columnCount(), 9)
            self.assertEqual(dt.item(0, 6).text(), "24.8 TB")
            self.assertIn("38.4 TB", dt.item(0, 6).toolTip())
            self.assertEqual(dt.item(1, 6).text(), "—")
            self.assertFalse(tab.disk_detail_bar.isHidden())
            self.assertEqual(tab.disk_pill_read.text(), "Read: 38.4 TB")
            self.assertEqual(tab.disk_pill_spare.text(), "Spare: 100%")
        finally:
            win.close()

    def test_seven_views_trilingual_and_both_themes(self) -> None:
        win = self._make_window(demo=True)
        settings: QSettings = win._settings
        prev_theme = settings.value("ui/theme", None)
        prev_lang = settings.value("ui/language", None)
        try:
            self.assertEqual(len(win._nav_buttons), 9)
            self.assertEqual(win.stack.count(), 9)
            self.assertIs(win.stack.widget(6), win.storage_tab)
            self.assertIs(win.stack.widget(7), win.kernel_tab)
            self.assertIs(win.stack.widget(8), win.app_center_tab)
            self.assertIs(win.app_center_tab.uninstaller_tab, win.uninstaller_tab)

            for lang in ("en", "tr", "es"):
                win._tr.set_language(lang)
                for theme in ("dark", "light"):
                    win.apply_theme(theme)
                    for idx in range(9):
                        win.switch_view(idx)
                        self.assertEqual(win.stack.currentIndex(), idx)
                        self.assertTrue(bool(win.view_title_lbl.text().strip()))
                        self.assertTrue(bool(win.view_subtitle_lbl.text().strip()))
        finally:
            if prev_theme is None:
                settings.remove("ui/theme")
            else:
                settings.setValue("ui/theme", prev_theme)
            if prev_lang is None:
                settings.remove("ui/language")
            else:
                settings.setValue("ui/language", prev_lang)
            win.close()

    def test_native_event_returns_false_zero_safely(self) -> None:
        win = self._make_window(demo=True)
        try:
            self.assertEqual(win.nativeEvent(b"windows_generic_MSG", 0), (False, 0))
            self.assertEqual(win.nativeEvent(b"other_event", 0), (False, 0))
        finally:
            win.close()

    def test_maybe_show_demo_warning_respects_qsettings(self) -> None:
        win = self._make_window(demo=True)
        settings: QSettings = win._settings
        prev_val = settings.value("ui/hide_demo_warning", None)
        try:
            settings.setValue("ui/hide_demo_warning", False)

            with patch.object(QMessageBox, "exec", return_value=int(QMessageBox.StandardButton.Ok)) as mock_exec:
                win._maybe_show_demo_warning()
                self.assertEqual(mock_exec.call_count, 1)

            # Saving the preference suppresses subsequent dialogs
            settings.setValue("ui/hide_demo_warning", True)
            with patch.object(QMessageBox, "exec", return_value=int(QMessageBox.StandardButton.Ok)) as mock_exec2:
                win._maybe_show_demo_warning()
                self.assertEqual(mock_exec2.call_count, 0)

            # When checkbox is ticked on dismiss, setting persists as True
            settings.setValue("ui/hide_demo_warning", False)
            real_set_cb = QMessageBox.setCheckBox

            def _tick_checkbox(self_box, cb):
                real_set_cb(self_box, cb)
                cb.setChecked(True)

            with patch.object(QMessageBox, "setCheckBox", _tick_checkbox), patch.object(
                QMessageBox, "exec", return_value=int(QMessageBox.StandardButton.Ok)
            ):
                win._maybe_show_demo_warning()
            self.assertTrue(bool(settings.value("ui/hide_demo_warning", False, type=bool)))
        finally:
            if prev_val is None:
                settings.remove("ui/hide_demo_warning")
            else:
                settings.setValue("ui/hide_demo_warning", prev_val)
            win.close()

    def test_storage_on_device_change_and_clean_shutdown(self) -> None:
        win = self._make_window(demo=True)
        try:
            # In demo mode it must return cleanly without touching physical drives
            win.storage_tab.on_device_change()
            # Also verify non-demo debounce handler doesn't raise when mocked
            win._device_change_timer.stop()
            with patch.object(win.storage_tab, "on_device_change", MagicMock()) as mock_cb:
                win._on_debounced_device_change()
                mock_cb.assert_called_once()
        finally:
            win.close()

    def test_compact_window_layout_no_crushing_or_horizontal_clip(self) -> None:
        tr = Translator("tr")
        win = MainWindow(tr, demo=True, auto_scan=False)
        try:
            win.resize(1040, 690)
            win.show()
            for _ in range(10):
                self._app.processEvents()
            self.assertTrue(hasattr(win, "sidebar_scroll"))
            for btn in win._nav_buttons:
                self.assertGreaterEqual(btn.height(), 32, f"Nav button crushed: {btn.text()} height={btn.height()}")
            self.assertLessEqual(
                win.overview_tab._page.width(),
                win.overview_tab._scroll.viewport().width() + 2,
                "Overview page overflows viewport horizontally at 1040x690",
            )
        finally:
            win.close()


if __name__ == "__main__":
    unittest.main()
