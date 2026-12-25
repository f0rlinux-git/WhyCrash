"""Tests for hardware summary anonymization, repair runner, and AI prompt builders."""

from __future__ import annotations

import io
import os
import unittest
from unittest.mock import patch

from core.analyzer import Analyzer
from core.demo_data import (
    generate_demo_dataset,
    generate_demo_drivers,
    generate_demo_hardware,
    generate_demo_updates,
)
from core.hardware_scanner import format_hardware_summary
from core.local_ai import build_incident_prompt, build_system_advisor_prompt
from core.repair_runner import (
    REPAIR_ACTIONS,
    RepairCommandWorker,
    _ConsoleStreamDecoder,
    _decode_console_bytes,
    build_chkdsk_fallback_args,
    build_command_args,
    list_local_drives,
    sanitize_drive_letter,
)
from core.utils import get_system_info


class TestHardwareAndRepair(unittest.TestCase):
    def test_hardware_summary_anonymizes_serial(self) -> None:
        hw = generate_demo_hardware()
        self.assertEqual(hw.overall_disk_status, "warning")
        anon = format_hardware_summary(hw, anonymize=True)
        raw = format_hardware_summary(hw, anonymize=False)
        self.assertNotIn("DEMO-S6Z2NJ0T123456", anon)
        self.assertIn("DEMO-S6Z2NJ0T123456", raw)

    def test_repair_actions_trilingual_and_args(self) -> None:
        for act in REPAIR_ACTIONS:
            for field in (act.title, act.description, act.confirm_warning):
                for lang in ("en", "tr", "es"):
                    self.assertTrue(field.get(lang, "").strip(), f"{act.action_id} missing {lang}")
            args, out_path = build_command_args(act.action_id)
            self.assertIsInstance(args, list)
            self.assertGreater(len(args), 0)
            if act.generates_html_report:
                self.assertIsNotNone(out_path)

    def test_repair_worker_demo_mode(self) -> None:
        worker = RepairCommandWorker("dism_check", demo_mode=True)
        lines: list[str] = []
        results: list[tuple[bool, int, str]] = []
        worker.output_line.connect(lines.append)
        worker.finished_command.connect(lambda ok, rc, det: results.append((ok, rc, det)))
        worker.run()
        self.assertGreaterEqual(len(lines), 3)
        self.assertTrue(any("[DEMO]" in ln for ln in lines))
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0][0])
        self.assertEqual(results[0][1], 0)

    def test_incident_and_advisor_prompts_trilingual(self) -> None:
        events, hotfixes, dumps = generate_demo_dataset(days=7)
        rep = Analyzer().analyze(
            events=events,
            hotfixes=hotfixes,
            dump_result=dumps,
            days=7,
            is_demo=True,
            update_entries=generate_demo_updates(days=7),
            driver_scan=generate_demo_drivers(),
            hardware_scan=generate_demo_hardware(),
        )
        sys_info = get_system_info(anonymize=True)
        hw_summary = format_hardware_summary(rep.hardware_scan, anonymize=True)
        inc = rep.incidents[0]

        for lang, marker in (("en", "English"), ("tr", "Türkçe"), ("es", "español")):
            sp, up = build_incident_prompt(inc, sys_info, lang, anonymize=True, hardware_summary=hw_summary)
            self.assertIn(marker, sp)
            self.assertNotIn("DEMO-S6Z2NJ0T123456", up)

            sp2, up2 = build_system_advisor_prompt(rep, sys_info, lang, anonymize=True)
            self.assertIn(marker, sp2)
            self.assertIn("Samsung SSD 990 PRO 2TB", up2)
            self.assertNotIn("DEMO-S6Z2NJ0T123456", up2)

    def test_console_stream_decoder_utf16_turkish_odd_chunks(self) -> None:
        sample = (
            "\r\r\n"
            "Sistem taraması başlatılıyor. Bu işlem biraz zaman alacaktır.\r\n"
            "Doğrulama %10 tamamlandı.\r"
            "Doğrulama %10 tamamlandı.\r"
            "Doğrulama %100 tamamlandı.\r\n"
            "Türkçe karakter testi: ğşİıöüç\r\n"
        )
        raw = sample.encode("utf-16-le")
        for chunk_size in (1, 3, 5):
            dec = _ConsoleStreamDecoder(force_utf16=True)
            lines: list[str] = []
            for i in range(0, len(raw), chunk_size):
                lines.extend(dec.feed(raw[i : i + chunk_size]))
            lines.extend(dec.flush())

            joined = "\n".join(lines)
            self.assertFalse(any("\u4e00" <= ch <= "\u9fff" for ch in joined), f"CJK mojibake in chunk={chunk_size}: {joined}")
            self.assertIn("Sistem taraması başlatılıyor.", lines[0])
            self.assertEqual(lines.count("Doğrulama %10 tamamlandı."), 1)
            self.assertIn("Doğrulama %100 tamamlandı.", lines)
            self.assertIn("Türkçe karakter testi: ğşİıöüç", lines)

    def test_decode_console_bytes_utf8_and_cp857(self) -> None:
        txt = "Erişim engellendi: ğşİıöüç"
        self.assertEqual(_decode_console_bytes(txt.encode("utf-8")), txt)
        self.assertEqual(_decode_console_bytes(txt.encode("cp857")), txt)

    def test_chkdsk_permission_error_falls_back_to_repair_volume(self) -> None:
        calls: list[list[str]] = []

        class _FakeProc:
            def __init__(self, payload: bytes, rc: int = 0) -> None:
                self.stdout = io.BytesIO(payload)
                self._rc = rc

            def poll(self):
                return self._rc

            def wait(self, timeout=None):
                return self._rc

            def terminate(self) -> None:
                pass

        def fake_popen(args, **kwargs):
            calls.append(list(args))
            if len(calls) == 1:
                raise PermissionError(13, "Erişim engellendi")
            return _FakeProc(b"Repair-Volume (C: -Scan): NoErrorsFound\r\n", rc=0)

        worker = RepairCommandWorker("chkdsk_scan", demo_mode=False, lang="tr")
        lines: list[str] = []
        results: list[tuple[bool, int, str]] = []
        worker.output_line.connect(lines.append)
        worker.finished_command.connect(lambda ok, rc, det: results.append((ok, rc, det)))

        with patch("core.repair_runner.subprocess.Popen", side_effect=fake_popen):
            worker.run()

        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][0].lower(), "chkdsk")
        self.assertEqual(calls[1][0].lower(), "powershell")
        self.assertTrue(any("Repair-Volume -DriveLetter C -Scan" in part for part in calls[1]))
        self.assertTrue(any("WinError 5" in ln and "engellendi" in ln for ln in lines))
        self.assertTrue(any("Repair-Volume (C: -Scan): NoErrorsFound" in ln for ln in lines))
        self.assertEqual(results, [(True, 0, "")])

    def test_drive_letter_helpers_and_custom_drive_fallback(self) -> None:
        self.assertEqual(sanitize_drive_letter("d:"), "D")
        self.assertEqual(sanitize_drive_letter(" e:\\ "), "E")
        args, _ = build_command_args("chkdsk_scan", drive_letter="d:")
        self.assertEqual(args, ["chkdsk", "D:", "/scan"])
        fb = build_chkdsk_fallback_args("D")
        self.assertTrue(any("Repair-Volume -DriveLetter D -Scan" in part for part in fb))

        drives = list_local_drives()
        self.assertGreaterEqual(len(drives), 1)
        for ltr, _label, _is_sys in drives:
            self.assertEqual(len(ltr), 1)
            self.assertTrue(ltr.isalpha() and ltr.isupper())

        calls: list[list[str]] = []

        class _FakeProc:
            def __init__(self, payload: bytes, rc: int = 0) -> None:
                self.stdout = io.BytesIO(payload)
                self._rc = rc

            def poll(self):
                return self._rc

            def wait(self, timeout=None):
                return self._rc

            def terminate(self) -> None:
                pass

        def fake_popen(args, **kwargs):
            calls.append(list(args))
            if len(calls) == 1:
                raise PermissionError(13, "Erişim engellendi")
            return _FakeProc(b"Repair-Volume (D: -Scan): NoErrorsFound\r\n", rc=0)

        worker = RepairCommandWorker("chkdsk_scan", demo_mode=False, lang="tr", drive_letter="D")
        lines: list[str] = []
        results: list[tuple[bool, int, str]] = []
        worker.output_line.connect(lines.append)
        worker.finished_command.connect(lambda ok, rc, det: results.append((ok, rc, det)))

        with patch("core.repair_runner.subprocess.Popen", side_effect=fake_popen):
            worker.run()

        self.assertEqual(calls[0], ["chkdsk", "D:", "/scan"])
        self.assertTrue(any("Repair-Volume -DriveLetter D -Scan" in ln for ln in lines))
        self.assertTrue(any("Repair-Volume (D: -Scan): NoErrorsFound" in ln for ln in lines))
        self.assertEqual(results, [(True, 0, "")])

    def test_hardware_tools_tab_sfc_and_drive_selector_ui(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication, QMessageBox

        from core.i18n import Translator
        from ui.hardware_tools_tab import HardwareToolsTabWidget

        app = QApplication.instance() or QApplication([])
        tab = HardwareToolsTabWidget(Translator("tr"))
        tab.set_data(generate_demo_hardware(), is_demo=True)

        # Verify sfc /scannow actually launches without AttributeError on Translator
        with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
            tab._on_run_clicked("sfc_scannow")
        self.assertIsNotNone(tab._worker)
        assert tab._worker is not None
        self.assertTrue(tab._worker.wait(3000))
        app.processEvents()
        self.assertIn("[DEMO] > sfc /scannow", tab.console_edit.toPlainText())

        # Verify drive selector switches chkdsk command label & executed command
        d_idx = tab.drive_combo.findData("D")
        self.assertGreaterEqual(d_idx, 0)
        tab.drive_combo.setCurrentIndex(d_idx)
        app.processEvents()
        self.assertEqual(tab._action_widgets["chkdsk_scan"]["cmd"].text(), "chkdsk D: /scan")

        tab._on_run_clicked("chkdsk_scan")
        self.assertIsNotNone(tab._worker)
        assert tab._worker is not None
        self.assertTrue(tab._worker.wait(3000))
        app.processEvents()
        self.assertIn("[DEMO] > chkdsk D: /scan", tab.console_edit.toPlainText())


if __name__ == "__main__":
    unittest.main()
