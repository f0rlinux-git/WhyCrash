"""Headless PyQt6 integration tests for WhyCrash v2.0.0 full-shell wiring."""

from __future__ import annotations

import ast
import json
import os
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QSettings
from PyQt6.QtWidgets import QApplication

from core.dump_scanner import MinidumpInfo
from core.event_reader import EventRecord
from core.i18n import Translator
from core.utils import APP_VERSION
from core.wer_scanner import AppCrashSummary
from ui.guide_dialog import WhyCrashGuideDialog
from ui.main_window import MainWindow


class TestV20Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def _make_window(self, lang: str = "en", demo: bool = True) -> MainWindow:
        tr = Translator(lang)
        win = MainWindow(tr, demo=demo, auto_scan=False)
        self._app.processEvents()
        return win

    def test_version_and_locale_three_way_parity(self) -> None:
        self.assertEqual(APP_VERSION, "2.0.0")
        en = json.loads(Path("locales/en.json").read_text(encoding="utf-8"))
        tr = json.loads(Path("locales/tr.json").read_text(encoding="utf-8"))
        es = json.loads(Path("locales/es.json").read_text(encoding="utf-8"))
        self.assertEqual(set(en.keys()), set(tr.keys()))
        self.assertEqual(set(en.keys()), set(es.keys()))
        # Verify explicit user naming rule in all 3 locales
        self.assertEqual(en["hw.ac_row_title"], "System Security:")
        self.assertEqual(tr["hw.ac_row_title"], "Sistem Güvenliği:")
        self.assertEqual(es["hw.ac_row_title"], "Seguridad del Sistema:")
        for d in (en, tr, es):
            for k in ("hw.ac_row_title", "hw.ac_ready_ok", "hw.ac_ready_partial"):
                self.assertNotIn("anti-cheat", d[k].lower())

    def test_security_badge_neutral_naming_across_languages(self) -> None:
        win = self._make_window(lang="en", demo=True)
        settings: QSettings = win._settings
        prev_lang = settings.value("ui/language", None)
        try:
            tab = win.hardware_tools_tab
            for lang, expected_row, expected_badge in (
                ("en", "System Security:", "Security: 5/5 Ready"),
                ("tr", "Sistem Güvenliği:", "Güvenlik: 5/5 Tam"),
                ("es", "Seguridad del Sistema:", "Seguridad: 5/5 Listo"),
            ):
                win._tr.set_language(lang)
                self._app.processEvents()
                self.assertEqual(tab.ac_row_title.text(), expected_row)
                self.assertEqual(tab.ac_ready_badge.text(), expected_badge)
                self.assertNotIn("anti-cheat", tab.ac_row_title.text().lower())
                self.assertNotIn("anti-cheat", tab.ac_ready_badge.text().lower())
                self.assertNotIn("Anti-Cheat 5/5 Hazır", tab.ac_ready_badge.text())
                # FACEIT AC / Vanguard compatibility info remains inside tooltip
                self.assertIn("FACEIT", tab.ac_ready_badge.toolTip())
        finally:
            if prev_lang is not None:
                settings.setValue("ui/language", prev_lang)
            win.close()

    def test_responsive_viewports_all_tabs_themes_and_languages(self) -> None:
        win = self._make_window(lang="en", demo=True)
        settings: QSettings = win._settings
        prev_theme = settings.value("ui/theme", None)
        prev_lang = settings.value("ui/language", None)
        try:
            self.assertEqual(win.minimumWidth(), 860)
            self.assertEqual(win.minimumHeight(), 540)
            win.show()
            self._app.processEvents()

            for w, h, expected_sb in ((900, 560, 224), (1280, 720, 256), (1440, 900, 256)):
                win.resize(w, h)
                self._app.processEvents()
                self.assertEqual(win.sidebar.width(), expected_sb)

            win.resize(900, 560)
            self._app.processEvents()
            for theme in ("dark", "light"):
                win.apply_theme(theme)
                for lang in ("en", "tr", "es"):
                    win._tr.set_language(lang)
                    self._app.processEvents()
                    for idx in range(9):
                        win.switch_view(idx)
                        self._app.processEvents()
                        self.assertEqual(win.stack.currentIndex(), idx)
        finally:
            if prev_theme is not None:
                settings.setValue("ui/theme", prev_theme)
            if prev_lang is not None:
                settings.setValue("ui/language", prev_lang)
            win.close()

    def test_app_center_tab_switch_under_50ms(self) -> None:
        win = self._make_window(lang="en", demo=True)
        try:
            # Measure first switch to App Center (tab 8)
            t0 = time.perf_counter()
            win.switch_view(8)
            self._app.processEvents()
            dt_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(dt_ms, 150.0, f"First App Center switch took {dt_ms:.1f}ms")

            # Subsequent switch back & forth should be well under 50ms
            win.switch_view(0)
            self._app.processEvents()
            t1 = time.perf_counter()
            win.switch_view(8)
            self._app.processEvents()
            dt2_ms = (time.perf_counter() - t1) * 1000.0
            self.assertLess(dt2_ms, 50.0, f"App Center switch took {dt2_ms:.1f}ms (target <50ms)")
        finally:
            win.close()

    def test_guide_button_opens_guide_dialog(self) -> None:
        win = self._make_window(lang="tr", demo=True)
        try:
            opened: list[WhyCrashGuideDialog] = []

            def _fake_exec(dlg_self: WhyCrashGuideDialog) -> int:
                opened.append(dlg_self)
                return 0

            with patch.object(WhyCrashGuideDialog, "exec", _fake_exec):
                win.guide_btn.click()
                self._app.processEvents()
            self.assertEqual(len(opened), 1)
            self.assertGreaterEqual(len(opened[0].filtered_topic_ids()), 20)
        finally:
            win.close()

    def test_certificate_png_and_pdf_export_wired(self) -> None:
        win = self._make_window(lang="tr", demo=True)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                png_path = Path(tmp) / "cert.png"
                pdf_path = Path(tmp) / "cert.pdf"
                saved_png = win._export_health_certificate("png", str(png_path))
                saved_pdf = win._export_health_certificate("pdf", str(pdf_path))
                self.assertEqual(saved_png, png_path)
                self.assertEqual(saved_pdf, pdf_path)
                self.assertTrue(png_path.exists() and png_path.stat().st_size > 5000)
                self.assertTrue(png_path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
                self.assertTrue(pdf_path.exists() and pdf_path.stat().st_size > 2000)
                self.assertTrue(pdf_path.read_bytes().startswith(b"%PDF"))
        finally:
            win.close()

    def test_network_power_stutter_and_blackbox_demo_wiring(self) -> None:
        win = self._make_window(lang="en", demo=True)
        try:
            win.switch_view(5)
            self._app.processEvents()
            tab = win.hardware_tools_tab
            self.assertIsNotNone(tab.get_network_power_report())
            self.assertIsNotNone(tab.get_gaming_stability())
            self.assertIn("Intel", tab.net_adapter_lbl.text())
            self.assertIn("2 (7d) / 3 (30d)", tab.net_pill_resets.text())
            self.assertIn("Single-Channel", tab.gs_pill_ram.text())

            # Freeze manual Black Box snapshot
            prev_snaps = len(tab.black_box_recorder.get_snapshots())
            tab.bb_freeze_btn.click()
            self._app.processEvents()
            self.assertGreaterEqual(len(tab.black_box_recorder.get_snapshots()), min(5, prev_snaps + 1))

            # Toggle demo Dual-Ping start & stop cleanly
            tab.net_ping_btn.setChecked(True)
            self._app.processEvents()
            self.assertIsNotNone(tab._dual_ping_worker)
            tab.net_ping_btn.setChecked(False)
            self._app.processEvents()
            self.assertIsNone(tab._dual_ping_worker)
        finally:
            win.close()

    def test_overview_timeline_and_module_detective_wiring(self) -> None:
        win = self._make_window(lang="en", demo=True)
        try:
            ov = win.overview_tab
            self.assertGreater(len(ov.timeline_widget.timeline_items), 0)

            # Inject a WER crash for vcruntime140.dll and verify Module Detective + App Center fix button
            rep = win._report
            assert rep is not None
            rep.app_crashes.insert(
                0,
                AppCrashSummary(
                    app_name="TestGame.exe",
                    faulting_module="vcruntime140.dll",
                    exception_code="0xc0000005",
                    crash_count=2,
                    last_seen=datetime.now(),
                    is_system_shell=False,
                ),
            )
            ov.render_report(rep, hide_noise=True)
            self._app.processEvents()
            self.assertEqual(ov.wer_table.columnCount(), 6)
            self.assertIn("Visual C++", ov.wer_table.item(0, 5).text())
            self.assertFalse(ov.wer_fixes_container.isHidden())
            self.assertGreaterEqual(ov.wer_fixes_layout.count(), 1)
        finally:
            win.close()

    def test_smart_tray_sentinel_alerts_and_blackbox_autofreeze(self) -> None:
        win = self._make_window(lang="en", demo=True)
        try:
            win.hide()
            win._demo_mode = False
            win._black_box.clear()
            win._black_box.snapshots.clear()
            notifications: list[tuple[str, str, int, str]] = []

            def _capture_notify(title: str, msg: str, tab_index: int = 0, item_key: str = "") -> None:
                win._tray_last_notif_tab = tab_index
                win._tray_last_notif_key = item_key
                notifications.append((title, msg, tab_index, item_key))

            with (
                patch.object(win, "_tray_notify", side_effect=_capture_notify),
                patch.object(win.hardware_tools_tab, "refresh_network_power"),
                patch.object(win.hardware_tools_tab, "refresh_gaming_stability"),
                patch.object(win.hardware_tools_tab, "refresh_boot_battery"),
                patch.object(win.storage_tab, "set_data"),
                patch.object(win.kernel_tab, "set_demo_mode"),
                patch.object(win.app_center_tab, "set_demo_mode"),
            ):
                # 1. WHEA event -> tab 1 + Black Box auto-freeze
                whea_ev = EventRecord(
                    record_id=99901,
                    time_created=datetime.now(),
                    log_name="System",
                    provider="Microsoft-Windows-WHEA-Logger",
                    event_id=18,
                    level=2,
                    message="Fatal hardware error (Machine Check Exception)",
                )
                win._on_live_events([whea_ev])
                self.assertEqual(len(win._black_box.get_snapshots()), 1)
                self.assertEqual(notifications[-1][2], 1)
                self.assertIn("WHEA", notifications[-1][0])

                # 2. LiveKernelReports GPU TDR dump -> tab 2 + Black Box auto-freeze
                lkr_dump = MinidumpInfo(
                    path=r"C:\Windows\LiveKernelReports\WATCHDOG\WATCHDOG-20260101.dmp",
                    filename="WATCHDOG-20260101.dmp",
                    size_bytes=262144,
                    timestamp=datetime.now(),
                    dump_format="PAGEDU64 (Kernel x64)",
                    bugcheck_code="0x00000141",
                    bugcheck_name="VIDEO_ENGINE_TIMEOUT_DETECTED",
                    suspected_driver="nvlddmkm.sys",
                    is_live_kernel=True,
                    dump_source="LiveKernel",
                )
                win._on_live_dumps([lkr_dump])
                self.assertEqual(len(win._black_box.get_snapshots()), 2)
                self.assertEqual(notifications[-1][2], 2)
                self.assertIn("LiveKernel", notifications[-1][0])

                # 3. SMART alert -> tab 5
                win._on_live_smart_alert(
                    {
                        "device_id": "0",
                        "name": "NVMe SSD 1TB",
                        "health_status": "warning",
                        "temperature_c": 64,
                        "reason": "temp",
                    }
                )
                self.assertEqual(notifications[-1][2], 5)
                self.assertIn("SMART", notifications[-1][0])
        finally:
            win.close()

    def test_safety_invariants_ast_checks(self) -> None:
        for rel in ("ui/main_window.py", "ui/hardware_tools_tab.py", "ui/overview_tab.py", "core/event_reader.py"):
            src = Path(rel).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"Forbidden shell=True in {rel}:{node.lineno}")
                    if (
                        rel == "ui/main_window.py"
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "nativeEvent"
                    ):
                        self.fail(f"Forbidden super().nativeEvent call in {rel}:{node.lineno}")


if __name__ == "__main__":
    unittest.main()
