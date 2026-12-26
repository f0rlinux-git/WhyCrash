"""Unit and headless UI tests for safe crash dump cleanup and System/Application event log clearing."""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QApplication, QMessageBox, QPushButton, QVBoxLayout

from core.dump_scanner import MinidumpInfo
from core.i18n import Translator
from core.log_cleaner import (
    EventLogClearResult,
    clear_windows_event_logs,
    delete_dump_file,
    delete_old_dumps,
    find_old_dumps,
    is_allowed_local_dump,
    requires_admin_for_dump,
)
from ui.clear_logs_dialog import ClearEventLogsDialog
from ui.main_window import MainWindow


def _make_dump(path: str, days_ago: int, *, is_external: bool = False, size: int = 1024) -> MinidumpInfo:
    return MinidumpInfo(
        path=path,
        filename=Path(path).name,
        size_bytes=size,
        timestamp=datetime.now() - timedelta(days=days_ago),
        dump_format="PAGEDU64 (Kernel x64)",
        bugcheck_code="0x00000116",
        bugcheck_name="VIDEO_TDR_FAILURE",
        is_external=is_external,
    )


class TestLogCleanerCore(unittest.TestCase):
    def test_allowed_paths_and_admin_requirements(self) -> None:
        with patch.dict(os.environ, {"LOCALAPPDATA": r"C:\Users\test\AppData\Local"}):
            self.assertTrue(is_allowed_local_dump(Path(r"C:\Windows\Minidump\121826-1000-01.dmp")))
            self.assertTrue(is_allowed_local_dump(Path(r"C:\Windows\LiveKernelReports\WATCHDOG\wd.dmp")))
            self.assertTrue(is_allowed_local_dump(Path(r"C:\Users\test\AppData\Local\CrashDumps\app.dmp")))

            self.assertFalse(is_allowed_local_dump(Path(r"C:\Users\test\Desktop\friend.dmp")))
            self.assertFalse(is_allowed_local_dump(Path(r"C:\Windows\Minidump\not_a_dump.txt")))
            self.assertFalse(is_allowed_local_dump(Path(r"C:\Windows\Minidump\..\System32\bad.dmp")))

        self.assertTrue(requires_admin_for_dump(Path(r"C:\Windows\Minidump\a.dmp")))
        self.assertTrue(requires_admin_for_dump(Path(r"C:\Windows\LiveKernelReports\WATCHDOG\b.dmp")))
        self.assertFalse(requires_admin_for_dump(Path(r"C:\Users\test\AppData\Local\CrashDumps\c.dmp")))

    def test_find_and_delete_old_dumps(self) -> None:
        now = datetime.now()
        with tempfile.TemporaryDirectory() as td:
            old_p = Path(td) / "old.dmp"
            old_p.write_bytes(b"A" * 2048)
            new_p = Path(td) / "new.dmp"
            new_p.write_bytes(b"B" * 512)
            ext_p = Path(td) / "ext.dmp"
            ext_p.write_bytes(b"C" * 1024)

            dumps = [
                _make_dump(str(old_p), days_ago=45, size=2048),
                _make_dump(str(new_p), days_ago=5, size=512),
                _make_dump(str(ext_p), days_ago=90, is_external=True, size=1024),
            ]
            old = find_old_dumps(dumps, older_than_days=30, now=now)
            self.assertEqual([d.filename for d in old], ["old.dmp"])

            res = delete_old_dumps(
                dumps,
                older_than_days=30,
                now=now,
                use_recycle_bin=False,
                allow_any_path_for_test=True,
            )
            self.assertEqual(res.deleted_paths, [str(old_p)])
            self.assertEqual(res.total_bytes_freed, 2048)
            self.assertFalse(old_p.exists())
            self.assertTrue(new_p.exists())
            self.assertTrue(ext_p.exists())

    def test_delete_dump_uses_recycle_bin_helper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "crash.dmp"
            p.write_bytes(b"X" * 300)
            with patch("core.log_cleaner.send_to_recycle_bin", return_value=(True, "")) as mock_rb:
                res = delete_dump_file(p, use_recycle_bin=True, allow_any_path_for_test=True)
            mock_rb.assert_called_once_with(p)
            self.assertTrue(res.ok)
            self.assertTrue(res.recycled)
            self.assertEqual(res.bytes_freed, 300)

            with patch("core.log_cleaner.send_to_recycle_bin", return_value=(False, "access_denied")):
                res_denied = delete_dump_file(p, use_recycle_bin=True, allow_any_path_for_test=True)
            self.assertFalse(res_denied.ok)
            self.assertTrue(res_denied.needs_admin)

    def test_clear_logs_rejects_security_and_invalid_channels(self) -> None:
        for bad in (["Security"], ["System", "Security"], ["Setup"], []):
            with self.assertRaises(ValueError):
                clear_windows_event_logs(bad, demo_mode=True)

    def test_clear_logs_demo_and_non_admin(self) -> None:
        with patch("core.log_cleaner.subprocess.run") as mock_run:
            demo_res = clear_windows_event_logs(
                ["System", "Application"],
                backup_dir=Path(r"C:\Temp\Backups"),
                demo_mode=True,
            )
            mock_run.assert_not_called()
            self.assertTrue(demo_res.ok)
            self.assertTrue(demo_res.simulated)
            self.assertEqual(demo_res.cleared_channels, ["System", "Application"])
            self.assertEqual(len(demo_res.backup_files), 2)

            with patch("core.log_cleaner.is_admin", return_value=False):
                na_res = clear_windows_event_logs(["System"], demo_mode=False)
            mock_run.assert_not_called()
            self.assertFalse(na_res.ok)
            self.assertTrue(na_res.needs_admin)

    def test_clear_logs_admin_invokes_wevtutil_with_and_without_backup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bk_dir = Path(td) / "backups"
            ok_proc = MagicMock(returncode=0, stdout="", stderr="")
            with patch("core.log_cleaner.is_admin", return_value=True), patch(
                "core.log_cleaner.subprocess.run", return_value=ok_proc
            ) as mock_run:
                res = clear_windows_event_logs(["System", "Application"], backup_dir=bk_dir)
            self.assertTrue(res.ok)
            self.assertEqual(res.cleared_channels, ["System", "Application"])
            self.assertEqual(len(res.backup_files), 2)
            cmds = [call.args[0] for call in mock_run.call_args_list]
            self.assertEqual(cmds[0][:3], ["wevtutil.exe", "cl", "System"])
            self.assertTrue(cmds[0][3].startswith("/bu:"))
            self.assertEqual(cmds[1][:3], ["wevtutil.exe", "cl", "Application"])
            self.assertTrue(cmds[1][3].startswith("/bu:"))
            self.assertTrue(bk_dir.exists())

            with patch("core.log_cleaner.is_admin", return_value=True), patch(
                "core.log_cleaner.subprocess.run", return_value=ok_proc
            ) as mock_run:
                res_nb = clear_windows_event_logs(["System"], backup_dir=None)
            self.assertTrue(res_nb.ok)
            self.assertEqual(res_nb.backup_files, [])
            self.assertEqual(mock_run.call_args.args[0], ["wevtutil.exe", "cl", "System"])


class TestLogCleanerUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def test_clear_logs_dialog_states_themes_and_languages(self) -> None:
        for lang in ("en", "tr", "es"):
            for theme in ("dark", "light"):
                tr = Translator(lang)
                dlg_na = ClearEventLogsDialog(tr, theme=theme, is_admin_mode=False, demo_mode=False)
                self.assertEqual(dlg_na.selected_channels, ["System", "Application"])
                self.assertTrue(dlg_na.chk_backup.isChecked())
                self.assertIsNotNone(dlg_na.backup_dir)
                self.assertFalse(dlg_na.clear_btn.isEnabled())
                dlg_na.close()

                dlg_ok = ClearEventLogsDialog(tr, theme=theme, is_admin_mode=True, demo_mode=False)
                self.assertTrue(dlg_ok.clear_btn.isEnabled())
                dlg_ok.chk_backup.setChecked(False)
                self.assertIsNone(dlg_ok.backup_dir)
                dlg_ok.chk_system.setChecked(False)
                dlg_ok.chk_application.setChecked(False)
                self.assertFalse(dlg_ok.clear_btn.isEnabled())
                dlg_ok.close()

                dlg_demo = ClearEventLogsDialog(tr, theme=theme, is_admin_mode=False, demo_mode=True)
                self.assertTrue(dlg_demo.clear_btn.isEnabled())
                dlg_demo.close()

    def test_main_window_demo_delete_dump_and_clear_events(self) -> None:
        win = MainWindow(Translator("tr"), demo=True, auto_scan=False)
        try:
            self.assertIsNotNone(win._report)
            orig_dumps = len(win._report.dump_result.dumps)
            self.assertGreater(orig_dumps, 0)
            target_df = win._report.dump_findings[0]

            with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
                win._on_delete_selected_dump(target_df)
            self.assertEqual(len(win._report.dump_result.dumps), orig_dumps - 1)

            orig_events = len(win._report.raw_events)
            self.assertGreater(orig_events, 0)
            sim_res = EventLogClearResult(
                ok=True,
                cleared_channels=["System"],
                backup_files=[],
                simulated=True,
            )
            with patch.object(QMessageBox, "information"):
                win._on_event_logs_cleared(sim_res)
            self.assertTrue(all(ev.log_name != "System" for ev in win._report.raw_events))
            self.assertLess(len(win._report.raw_events), orig_events)
        finally:
            win.close()

    def test_bsod_inspector_does_not_overflow_and_delete_btn_visible(self) -> None:
        win = MainWindow(Translator("tr"), demo=True, auto_scan=False)
        try:
            win.resize(1340, 840)
            win.switch_view(2)
            dpc_df = next(
                df for df in win._report.dump_findings if df.dump.bugcheck_code == "0x00000133"
            )
            win.dumps_tab.select_dump_by_id(dpc_df.finding_id, reset_filters=True)
            QApplication.processEvents()

            self.assertIsInstance(win.dumps_tab.dmp_rec_lay, QVBoxLayout)
            self.assertIsInstance(win.events_tab.evt_rec_lay, QVBoxLayout)
            rec_btns = [
                b for b in win.dumps_tab.dmp_rec_box.findChildren(QPushButton) if not b.isHidden()
            ]
            self.assertGreaterEqual(len(rec_btns), 2)
            self.assertLess(
                win.dumps_tab.dmp_rec_box.minimumSizeHint().width(),
                sum(b.minimumSizeHint().width() for b in rec_btns),
            )
            self.assertFalse(win.dumps_tab.dmp_delete_btn.isHidden())
            self.assertEqual(
                win.dumps_tab.dumps_table.contextMenuPolicy(),
                Qt.ContextMenuPolicy.CustomContextMenu,
            )
            self.assertIsNotNone(win.dumps_tab._delete_shortcut)

            emitted: list[object] = []
            win.dumps_tab.delete_dump_requested.connect(emitted.append)
            with patch.object(
                QMessageBox, "question", return_value=QMessageBox.StandardButton.No
            ) as mock_q:
                win.dumps_tab.delete_dump_requested.emit(dpc_df)
            mock_q.assert_called_once()
            self.assertEqual(len(emitted), 1)
            self.assertIs(emitted[0], dpc_df)
        finally:
            win.close()


if __name__ == "__main__":
    unittest.main()
