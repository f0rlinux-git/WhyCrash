"""Unit and headless UI tests for storage volume discovery, disk analyzer, and installed apps."""

from __future__ import annotations

import os
import shutil
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from core.hardware_scanner import DiskHealthInfo, HardwareScanResult
from core.i18n import Translator
from core.storage_scanner import (
    CATEGORY_KEYS,
    DiskSpaceAnalysis,
    DiskSpaceScanWorker,
    DriveVolumeInfo,
    classify_file_category,
    format_drive_badge,
    generate_demo_drive_volumes,
    generate_demo_installed_apps,
    generate_demo_space_analysis,
    get_logical_drive_mask,
    list_drive_volumes,
    list_installed_apps,
)
from ui.storage_tab import StorageAppsTabWidget, _reveal_in_explorer, squarify_rects


_QT_APP: QApplication | None = None


def _ensure_app() -> QApplication:
    global _QT_APP
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    _QT_APP = app  # type: ignore[assignment]
    return app  # type: ignore[return-value]


class _FakeRegKey:
    def __init__(self, values: dict[str, object], subkeys: dict[str, _FakeRegKey] | None = None) -> None:
        self.values = values
        self.subkeys = subkeys or {}

    def __enter__(self) -> _FakeRegKey:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class TestStorageScanner(unittest.TestCase):
    def test_get_logical_drive_mask_returns_int(self) -> None:
        mask = get_logical_drive_mask()
        self.assertIsInstance(mask, int)
        self.assertGreaterEqual(mask, 0)
        if os.name == "nt":
            self.assertGreater(mask, 0)

    def test_get_logical_drive_mask_non_windows(self) -> None:
        with mock.patch("core.storage_scanner.os.name", "posix"):
            self.assertEqual(get_logical_drive_mask(), 0)

    def test_list_drive_volumes_real(self) -> None:
        vols = list_drive_volumes()
        self.assertIsInstance(vols, list)
        if os.name == "nt":
            self.assertGreaterEqual(len(vols), 1)
            self.assertTrue(vols[0].is_system or not vols[0].is_removable)
            for v in vols:
                self.assertGreater(v.total_bytes, 0)
                self.assertGreaterEqual(v.used_pct, 0.0)
                self.assertLessEqual(v.used_pct, 100.0)

    def test_list_drive_volumes_mocked_and_hw_matching(self) -> None:
        gb = 1024 ** 3
        hw = HardwareScanResult(
            disks=[
                DiskHealthInfo("0", "Samsung 990 Pro", "NVMe", "NVMe", 1000 * gb, "healthy"),
                DiskHealthInfo("1", "WD Blue", "HDD", "SATA", 2000 * gb, "healthy"),
            ]
        )
        # Bits for C (2), D (3), E (4=unready), F (5=USB), G (6=CDROM type 5)
        mask = (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6)
        dtype_map = {"C:\\": 3, "D:\\": 3, "E:\\": 3, "F:\\": 2, "G:\\": 5}
        vol_info_map = {
            "C:\\": ("OS", "NTFS"),
            "D:\\": ("Data", "NTFS"),
            "F:\\": ("Flash", "exFAT"),
        }

        def fake_usage(root: str) -> types.SimpleNamespace:
            if root == "E:\\":
                raise OSError("Device not ready")
            if root == "C:\\":
                return types.SimpleNamespace(total=950 * gb, used=700 * gb, free=250 * gb)
            if root == "D:\\":
                return types.SimpleNamespace(total=1900 * gb, used=500 * gb, free=1400 * gb)
            return types.SimpleNamespace(total=64 * gb, used=60 * gb, free=4 * gb)

        with (
            mock.patch("core.storage_scanner.os.name", "nt"),
            mock.patch.dict(os.environ, {"SystemDrive": "C:"}, clear=False),
            mock.patch("core.storage_scanner.get_logical_drive_mask", return_value=mask),
            mock.patch("core.storage_scanner._get_drive_type_win32", side_effect=lambda r: dtype_map.get(r, 0)),
            mock.patch("core.storage_scanner._get_volume_info_win32", side_effect=lambda r: vol_info_map.get(r, ("", ""))),
            mock.patch("core.storage_scanner.shutil.disk_usage", side_effect=fake_usage),
        ):
            vols = list_drive_volumes(hw=hw)

        self.assertEqual([v.letter for v in vols], ["C", "D", "F"])
        self.assertTrue(vols[0].is_system)
        self.assertEqual(vols[0].media_type, "NVMe")
        self.assertEqual(vols[1].media_type, "HDD")
        self.assertTrue(vols[2].is_removable)
        self.assertEqual(vols[2].media_type, "USB")
        self.assertEqual(format_drive_badge(vols[2]), "USB")
        self.assertGreaterEqual(vols[2].used_pct, 90.0)

    def test_classify_file_category(self) -> None:
        self.assertEqual(classify_file_category(r"pagefile.sys", "pagefile.sys"), "windows_system")
        self.assertEqual(classify_file_category(r"Windows\System32\kernel32.dll", "kernel32.dll"), "windows_system")
        self.assertEqual(classify_file_category(r"Windows\Temp\abc.tmp", "abc.tmp"), "windows_system")
        self.assertEqual(classify_file_category(r"ProgramData\Foo\bar.dat", "bar.dat"), "windows_system")
        self.assertEqual(
            classify_file_category(r"Program Files (x86)\Steam\steamapps\common\Game\data.pak", "data.pak"),
            "games",
        )
        self.assertEqual(classify_file_category(r"Program Files\Epic Games\UE\a.bin", "a.bin"), "games")
        self.assertEqual(classify_file_category(r"Program Files\App\app.exe", "app.exe"), "apps")
        self.assertEqual(classify_file_category(r"Users\Me\AppData\Local\Programs\Code\code.exe", "code.exe"), "apps")
        self.assertEqual(classify_file_category(r"Users\Me\AppData\Local\Temp\x.bin", "x.bin"), "temp_cache")
        self.assertEqual(classify_file_category(r"Users\Me\Downloads\setup.msi", "setup.msi"), "temp_cache")
        self.assertEqual(classify_file_category(r"Users\Me\Videos\clip.mp4", "clip.mp4"), "videos")
        self.assertEqual(classify_file_category(r"Users\Me\Pictures\photo.png", "photo.png"), "images")
        self.assertEqual(classify_file_category(r"Users\Me\Documents\report.pdf", "report.pdf"), "documents")
        self.assertEqual(classify_file_category(r"Users\Me\Backups\archive.zip", "archive.zip"), "archives")
        self.assertEqual(classify_file_category(r"Misc\blob.xyz", "blob.xyz"), "other")

    def test_disk_space_scan_worker_synthetic_tree(self) -> None:
        _ensure_app()
        tmpdir = tempfile.mkdtemp(prefix="whycrash_storage_test_")
        try:
            def _mk(rel: str, size: int) -> None:
                full = Path(tmpdir) / rel
                full.parent.mkdir(parents=True, exist_ok=True)
                full.write_bytes(b"x" * size)

            _mk("Windows/System32/sys.dll", 1200)
            _mk("ProgramData/Cache/meta.dat", 400)
            _mk("pagefile.sys", 600)
            _mk("Program Files/Steam/steamapps/game.pak", 2500)
            _mk("Program Files/Tool/tool.exe", 900)
            _mk("Users/Demo/Videos/movie.mp4", 1500)
            _mk("Users/Demo/Pictures/pic.jpg", 700)
            _mk("Users/Demo/Documents/doc.pdf", 300)
            _mk("Users/Demo/Backups/bak.7z", 500)
            _mk("Users/Demo/Downloads/installer.exe", 800)
            _mk("Users/Demo/Misc/unknown.zzz", 200)

            worker = DiskSpaceScanWorker(drive_letter="Z", root_path=tmpdir)
            results: list[DiskSpaceAnalysis] = []
            progress_hits: list[tuple[int, int]] = []
            worker.progress_updated.connect(lambda f, b: progress_hits.append((f, b)))
            worker.scan_finished.connect(results.append)
            worker.start()
            self.assertTrue(worker.wait(5000))
            _ensure_app().processEvents()

            self.assertEqual(len(results), 1)
            res = results[0]
            self.assertFalse(res.cancelled)
            self.assertEqual(res.error, "")
            self.assertEqual(res.total_files, 11)
            self.assertEqual(res.total_scanned_bytes, 9600)
            self.assertGreaterEqual(len(progress_hits), 1)

            cat_map = {c.key: c for c in res.categories}
            for k in CATEGORY_KEYS:
                self.assertIn(k, cat_map)
            self.assertEqual(cat_map["windows_system"].bytes_used, 2200)
            self.assertTrue(cat_map["windows_system"].is_windows_system)
            self.assertEqual(cat_map["games"].bytes_used, 2500)
            self.assertEqual(cat_map["apps"].bytes_used, 900)
            self.assertEqual(cat_map["videos"].bytes_used, 1500)
            self.assertEqual(cat_map["images"].bytes_used, 700)
            self.assertEqual(cat_map["documents"].bytes_used, 300)
            self.assertEqual(cat_map["archives"].bytes_used, 500)
            self.assertEqual(cat_map["temp_cache"].bytes_used, 800)
            self.assertEqual(cat_map["other"].bytes_used, 200)

            # Verify Windows/non-Windows top folders separation
            self.assertTrue(any(f.is_windows_system for f in res.top_folders_all))
            self.assertFalse(any(f.is_windows_system for f in res.top_folders_non_windows))
            self.assertGreater(len(res.top_folders_non_windows), 0)

            # Verify full tree, extensions & top-100 largest files
            self.assertIsNotNone(res.root_node)
            assert res.root_node is not None
            self.assertEqual(res.root_node.effective_size(True), 9600)
            self.assertEqual(res.root_node.effective_size(False), 7400)
            self.assertEqual(res.largest_files_all[0].name, "game.pak")
            self.assertFalse(any(f.is_windows_system for f in res.largest_files_non_windows))
            self.assertTrue(any(e.ext == ".pak" for e in res.extensions))
            self.assertEqual(res.scan_engine, "parallel_scan")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_disk_space_scan_worker_cancel(self) -> None:
        _ensure_app()
        tmpdir = tempfile.mkdtemp(prefix="whycrash_storage_cancel_")
        try:
            (Path(tmpdir) / "a.txt").write_bytes(b"123")
            worker = DiskSpaceScanWorker(drive_letter="Z", root_path=tmpdir)
            worker.cancel()
            results: list[DiskSpaceAnalysis] = []
            worker.scan_finished.connect(results.append)
            worker.start()
            self.assertTrue(worker.wait(5000))
            _ensure_app().processEvents()
            self.assertEqual(len(results), 1)
            self.assertTrue(results[0].cancelled)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_list_installed_apps_real(self) -> None:
        apps = list_installed_apps()
        self.assertIsInstance(apps, list)
        if os.name == "nt" and apps:
            for a in apps[:10]:
                self.assertTrue(a.name)

    def test_list_installed_apps_mocked(self) -> None:
        hklm_apps = _FakeRegKey(
            {},
            {
                "app1": _FakeRegKey({
                    "DisplayName": "Alpha Tool",
                    "Publisher": "Acme",
                    "DisplayVersion": "1.2.3",
                    "EstimatedSize": 2048,
                    "InstallLocation": r"D:\Apps\Alpha",
                    "InstallDate": "20250410",
                }),
                "syscomp": _FakeRegKey({
                    "DisplayName": "Hidden Component",
                    "SystemComponent": 1,
                }),
                "update_entry": _FakeRegKey({
                    "DisplayName": "KB5001234",
                    "ParentKeyName": "Windows",
                }),
                "rel_update": _FakeRegKey({
                    "DisplayName": "Security Hotfix",
                    "ReleaseType": "Security Update",
                }),
                "icon_drive": _FakeRegKey({
                    "DisplayName": "Beta Editor",
                    "DisplayVersion": "2.0",
                    "EstimatedSize": 4096,
                    "DisplayIcon": r'"C:\Program Files\Beta\beta.exe",0',
                }),
            },
        )
        hkcu_apps = _FakeRegKey(
            {},
            {
                # Duplicate of Alpha Tool with larger EstimatedSize should merge
                "app1_dup": _FakeRegKey({
                    "DisplayName": "Alpha Tool",
                    "DisplayVersion": "1.2.3",
                    "EstimatedSize": 8192,
                }),
            },
        )

        class FakeWinreg:
            HKEY_LOCAL_MACHINE = 1
            HKEY_CURRENT_USER = 2
            KEY_READ = 0

            @staticmethod
            def OpenKey(hive: int | _FakeRegKey, path: str, *_args: object) -> _FakeRegKey:
                if isinstance(hive, _FakeRegKey):
                    if path in hive.subkeys:
                        return hive.subkeys[path]
                    raise OSError("missing")
                if hive == 1 and "WOW6432Node" not in path:
                    return hklm_apps
                if hive == 2:
                    return hkcu_apps
                raise OSError("missing")

            @staticmethod
            def EnumKey(key: _FakeRegKey, idx: int) -> str:
                names = list(key.subkeys.keys())
                if idx >= len(names):
                    raise OSError("end")
                return names[idx]

            @staticmethod
            def QueryValueEx(key: _FakeRegKey, name: str) -> tuple[object, int]:
                if name not in key.values:
                    raise OSError("missing")
                return key.values[name], 1

        with (
            mock.patch("core.storage_scanner.os.name", "nt"),
            mock.patch.dict("sys.modules", {"winreg": FakeWinreg}),
        ):
            apps = list_installed_apps()

        self.assertEqual(len(apps), 2)
        self.assertEqual(apps[0].name, "Alpha Tool")
        self.assertEqual(apps[0].size_bytes, 8192 * 1024)
        self.assertEqual(apps[0].drive_letter, "D")
        self.assertEqual(apps[0].install_date, "2025-04-10")
        self.assertEqual(apps[1].name, "Beta Editor")
        self.assertEqual(apps[1].drive_letter, "C")

    def test_demo_helpers(self) -> None:
        vols = generate_demo_drive_volumes()
        self.assertGreaterEqual(len(vols), 3)
        self.assertTrue(any(v.is_removable for v in vols))
        self.assertTrue(any(v.used_pct >= 90.0 for v in vols))

        for letter in ("C", "D", "E"):
            analysis = generate_demo_space_analysis(letter)
            self.assertEqual(analysis.drive_letter, letter)
            self.assertGreater(analysis.total_scanned_bytes, 0)
            self.assertGreater(len(analysis.top_folders_all), 0)

        apps = generate_demo_installed_apps()
        self.assertGreaterEqual(len(apps), 10)
        self.assertGreaterEqual(apps[0].size_bytes, apps[-1].size_bytes)


class TestStorageAppsTabWidget(unittest.TestCase):
    def test_demo_ui_toggle_and_theme_switch(self) -> None:
        _ensure_app()
        tr = Translator("en")
        tab = StorageAppsTabWidget(tr, theme="dark")
        try:
            tab.set_data(None, is_demo=True)
            self.assertEqual(len(tab._drive_cards), 3)
            self.assertEqual(tab._selected_drive, "C")
            rows_with_win = tab.folders_table.rowCount()
            self.assertGreater(rows_with_win, 0)

            # Toggling "Show Windows & System Files" OFF updates instantly with no rescan
            tab.show_win_cb.setChecked(False)
            rows_no_win = tab.folders_table.rowCount()
            self.assertLess(rows_no_win, rows_with_win)

            # Switch selected drive to D:
            tab._on_drive_selected("D")
            self.assertEqual(tab._selected_drive, "D")
            self.assertGreater(tab.folders_table.rowCount(), 0)

            # Search & drive filter on apps table
            total_apps = tab.apps_table.rowCount()
            self.assertGreaterEqual(total_apps, 10)
            tab.apps_search_edit.setText("Cyberpunk")
            self.assertEqual(tab.apps_table.rowCount(), 1)
            tab.apps_search_edit.clear()
            d_idx = tab.apps_drive_combo.findData("D")
            self.assertGreaterEqual(d_idx, 0)
            tab.apps_drive_combo.setCurrentIndex(d_idx)
            self.assertLess(tab.apps_table.rowCount(), total_apps)
            self.assertGreater(tab.apps_table.rowCount(), 0)

            # Theme switch light/dark & retranslate should not error or leave ghost widgets
            tab.apply_theme("light")
            tab.apply_theme("dark")
            tab.retranslate_ui()
            self.assertIn("&&", tab.show_win_cb.text())
            self.assertEqual(tab.drives_grid.count(), len(tab._drive_cards))
            for card in tab._drive_cards.values():
                self.assertIsNot(card.parent(), tab)

            # Verify all 4 sub-tabs, tree model, treemap, largest files & extensions
            self.assertEqual(tab.sub_tabs.count(), 4)
            tab.show_win_cb.setChecked(True)
            tab._on_drive_selected("C")
            self.assertGreater(tab.tree_model.rowCount(), 0)
            self.assertGreater(tab.large_files_table.rowCount(), 0)
            self.assertGreater(tab.ext_table.rowCount(), 0)
            files_with_win = tab.large_files_table.rowCount()
            tab.show_win_cb.setChecked(False)
            files_no_win = tab.large_files_table.rowCount()
            self.assertLess(files_no_win, files_with_win)
            tab.treemap.resize(640, 240)
            tab.treemap._recompute_tiles()
            self.assertGreater(len(tab.treemap._tiles), 0)
            for idx in range(4):
                tab.sub_tabs.setCurrentIndex(idx)
                _ensure_app().processEvents()
        finally:
            tab.shutdown()
            tab.deleteLater()

    def test_reveal_in_explorer_handles_spaces_without_broken_quoting(self) -> None:
        sample = r"C:\Users\Demo\Documents\Euro Truck Simulator 2\mod\Obm_v1.5 1.61.scs"
        # 1. Native SHOpenFolderAndSelectItems success path
        fake_shell32 = mock.MagicMock()
        fake_shell32.ILCreateFromPathW.return_value = 0x1234
        fake_shell32.SHOpenFolderAndSelectItems.return_value = 0
        fake_windll = types.SimpleNamespace(ole32=mock.MagicMock(), shell32=fake_shell32)
        with (
            mock.patch("ui.storage_tab.os.name", "nt"),
            mock.patch("ui.storage_tab.ctypes.windll", fake_windll, create=True),
            mock.patch("ui.storage_tab.subprocess.Popen") as mock_popen,
        ):
            _reveal_in_explorer(sample)
        fake_shell32.ILCreateFromPathW.assert_called_once_with(sample)
        fake_shell32.SHOpenFolderAndSelectItems.assert_called_once()
        fake_shell32.ILFree.assert_called_once()
        mock_popen.assert_not_called()

        # 2. Fallback path passes raw string with /select, OUTSIDE quotes
        fake_shell32.ILCreateFromPathW.return_value = None
        with (
            mock.patch("ui.storage_tab.os.name", "nt"),
            mock.patch("ui.storage_tab.ctypes.windll", fake_windll, create=True),
            mock.patch("ui.storage_tab.os.path.isdir", return_value=False),
            mock.patch("ui.storage_tab.os.path.exists", return_value=True),
            mock.patch("ui.storage_tab.subprocess.Popen") as mock_popen2,
        ):
            _reveal_in_explorer(sample)
        mock_popen2.assert_called_once_with(f'explorer.exe /select,"{sample}"')

    def test_squarify_rects_bounds(self) -> None:
        rects = squarify_rects([500.0, 250.0, 120.0, 80.0, 50.0], 0.0, 0.0, 400.0, 200.0)
        self.assertEqual(len(rects), 5)
        area_sum = 0.0
        for rx, ry, rw, rh in rects:
            self.assertGreaterEqual(rx, -0.01)
            self.assertGreaterEqual(ry, -0.01)
            self.assertLessEqual(rx + rw, 400.01)
            self.assertLessEqual(ry + rh, 200.01)
            self.assertGreater(rw, 0.0)
            self.assertGreater(rh, 0.0)
            area_sum += rw * rh
        self.assertAlmostEqual(area_sum, 400.0 * 200.0, delta=1.0)

    def test_on_device_change_cancels_removed_drive_scan(self) -> None:
        _ensure_app()
        tr = Translator("en")
        tab = StorageAppsTabWidget(tr, theme="dark")
        try:
            c_vol = DriveVolumeInfo("C", "OS", "NVMe", "NVMe", "NTFS", 500, 200, 300, 40.0, True, False)
            e_vol = DriveVolumeInfo("E", "USB", "USB", "USB", "exFAT", 64, 50, 14, 78.1, False, True)
            with (
                mock.patch("ui.storage_tab.list_drive_volumes_safe", return_value=[c_vol, e_vol]),
                mock.patch("ui.storage_tab.list_installed_apps", return_value=[]),
            ):
                tab.set_data(None, is_demo=False)
            self.assertIn("E", tab._drive_cards)

            fake_worker = mock.MagicMock()
            tab._active_worker = fake_worker
            tab._scanning_drive = "E"
            tab._selected_drive = "E"

            with mock.patch("ui.storage_tab.list_drive_volumes_safe", return_value=[c_vol]):
                tab.on_device_change()

            fake_worker.cancel.assert_called_once()
            self.assertNotIn("E", tab._drive_cards)
            self.assertEqual(tab._selected_drive, "C")
        finally:
            tab.shutdown()
            tab.deleteLater()


if __name__ == "__main__":
    unittest.main()
