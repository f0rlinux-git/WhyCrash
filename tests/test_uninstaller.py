"""Unit and headless UI tests for Deep App Uninstaller & Ghost Leftover Cleaner."""

from __future__ import annotations

import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from core.i18n import Translator
from core.uninstaller import (
    LeftoverItem,
    UninstallableApp,
    _SHLLINK_CLSID,
    _detect_win32_source,
    _has_sibling_apps,
    clean_leftover_items,
    generate_demo_leftovers,
    generate_demo_uninstallable_apps,
    is_game_source,
    is_protected_app,
    is_safe_deletable_path,
    is_safe_deletable_registry,
    is_valid_custom_query,
    parse_uninstall_command,
    resolve_lnk_local_target,
    scan_app_leftovers,
    scan_general_leftovers,
    scan_uninstalled_game_leftovers,
)
from ui.leftover_review_dialog import LeftoverReviewDialog
from ui.main_window import MainWindow
from ui.uninstaller_tab import UninstallerTabWidget


def _build_synthetic_lnk(target_path: str, unicode_path: bool = False) -> bytes:
    """Build a minimal valid MS-SHLLINK (.lnk) binary pointing to target_path."""
    # Header: 76 bytes
    link_flags = 0x02  # HasLinkInfo (no IDList)
    header = bytearray(0x4C)
    struct.pack_into("<I", header, 0, 0x4C)
    header[4:20] = _SHLLINK_CLSID
    struct.pack_into("<I", header, 0x14, link_flags)

    vol_id = struct.pack("<IIII", 17, 3, 0x12345678, 16) + b"\x00"
    if unicode_path:
        li_hdr_size = 0x24
        ansi_base = b"\x00"
        ansi_suffix = b"\x00"
        uni_base = target_path.encode("utf-16-le") + b"\x00\x00"
        uni_suffix = b"\x00\x00"
        vol_off = li_hdr_size
        base_off = vol_off + len(vol_id)
        suffix_off = base_off + len(ansi_base)
        u_base_off = suffix_off + len(ansi_suffix)
        u_suffix_off = u_base_off + len(uni_base)
        payload = vol_id + ansi_base + ansi_suffix + uni_base + uni_suffix
        li_size = li_hdr_size + len(payload)
        li_hdr = struct.pack(
            "<IIIIIIIII",
            li_size,
            li_hdr_size,
            0x01,  # VolumeIDAndLocalBasePath
            vol_off,
            base_off,
            0,
            suffix_off,
            u_base_off,
            u_suffix_off,
        )
    else:
        li_hdr_size = 0x1C
        ansi_base = target_path.encode("latin-1") + b"\x00"
        ansi_suffix = b"\x00"
        vol_off = li_hdr_size
        base_off = vol_off + len(vol_id)
        suffix_off = base_off + len(ansi_base)
        payload = vol_id + ansi_base + ansi_suffix
        li_size = li_hdr_size + len(payload)
        li_hdr = struct.pack(
            "<IIIIIII",
            li_size,
            li_hdr_size,
            0x01,
            vol_off,
            base_off,
            0,
            suffix_off,
        )
    return bytes(header) + li_hdr + payload


class TestUninstallerSafety(unittest.TestCase):
    def test_path_blocklists(self) -> None:
        blocked = [
            "",
            r"relative\path",
            r"\\server\share\folder",
            r"C:\\",
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\Windows\System32\drivers",
            r"C:\Windows\Temp\foo",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
            r"C:\Users",
            r"C:\Users\demo",
            r"C:\Users\demo\AppData\Roaming",
            r"C:\Users\demo\AppData\Roaming\Microsoft",
            r"C:\Program Files (x86)\Steam\steamapps\common",
            r"C:\Program Files\WindowsApps\SomePkg",
            r"C:\Users\demo\Documents",
            r"C:\Users\demo\Documents\My Games",
            r"C:\$Recycle.Bin\S-1-5-21",
        ]
        for path in blocked:
            self.assertFalse(is_safe_deletable_path(path), f"Expected blocked: {path!r}")

        allowed = [
            r"C:\Users\demo\AppData\Local\OldRgbTool",
            r"C:\Program Files (x86)\OldRgbTool",
            r"C:\Program Files (x86)\Steam\steamapps\common\ExampleGame123",
            r"C:\Users\demo\Desktop\OldRgbTool.lnk",
        ]
        for path in allowed:
            self.assertTrue(is_safe_deletable_path(path), f"Expected allowed: {path!r}")

        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real_target"
            real_dir.mkdir()
            with patch("core.uninstaller._is_reparse_point", return_value=True):
                self.assertFalse(is_safe_deletable_path(str(real_dir)))

    def test_registry_blocklists(self) -> None:
        blocked_keys = [
            "",
            r"HKCU\Software",
            r"HKLM\SOFTWARE",
            r"HKLM\SOFTWARE\Microsoft",
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"HKLM\SYSTEM\CurrentControlSet\Services",
            r"HKLM\SYSTEM\CurrentControlSet\Control",
            r"HKLM\SOFTWARE\Classes\Something",
            r"HKCR\Something",
            r"HKCU\Software\..\System",
        ]
        for key in blocked_keys:
            self.assertFalse(is_safe_deletable_registry(key), f"Expected blocked key: {key!r}")

        # Value deletion only allowed on explicit allowlisted keys
        self.assertTrue(
            is_safe_deletable_registry(r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "OldRgbAgent")
        )
        self.assertTrue(
            is_safe_deletable_registry(
                r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
                "{RULE-GUID}",
            )
        )
        self.assertFalse(is_safe_deletable_registry(r"HKLM\SOFTWARE\RandomKey", "SomeVal"))

        # Allowed leaf subkeys
        self.assertTrue(is_safe_deletable_registry(r"HKCU\SOFTWARE\OldRgbTool"))
        self.assertTrue(
            is_safe_deletable_registry(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OldRgbTool")
        )
        self.assertTrue(
            is_safe_deletable_registry(r"HKLM\SYSTEM\CurrentControlSet\Services\OrphanOldRgbSvc")
        )

    def test_sibling_app_generic_tokens_and_protected_apps(self) -> None:
        for bad in ("", "app", "sys", "pro", "data", "1234", "steam", "nvidia", "game"):
            self.assertFalse(is_valid_custom_query(bad), f"Expected invalid query: {bad!r}")
        for good in ("Valorant", "Cyberpunk 2077", "OldRgbTool"):
            self.assertTrue(is_valid_custom_query(good), f"Expected valid query: {good!r}")

        self.assertTrue(is_protected_app("Microsoft Visual C++ 2015-2022 Redistributable"))
        self.assertTrue(is_protected_app("Microsoft Edge"))
        self.assertTrue(is_protected_app("Store", package_name="Microsoft.WindowsStore"))
        self.assertFalse(is_protected_app("Example Game Studio Launcher", "Example Interactive"))

        a1 = UninstallableApp(name="Photoshop", publisher="Adobe Inc.")
        a2 = UninstallableApp(name="Illustrator", publisher="Adobe Corporation")
        a3 = UninstallableApp(name="UniqueTool", publisher="UniqueSoft LLC")
        self.assertTrue(_has_sibling_apps(a1, [a1, a2, a3]))
        self.assertFalse(_has_sibling_apps(a3, [a1, a2, a3]))

    def test_parse_uninstall_command(self) -> None:
        self.assertEqual(
            parse_uninstall_command(r'"C:\Program Files\My App\unins000.exe" /SILENT'),
            [r"C:\Program Files\My App\unins000.exe", "/SILENT"],
        )
        self.assertEqual(
            parse_uninstall_command(r"C:\Program Files\My App\unins000.exe /S"),
            [r"C:\Program Files\My App\unins000.exe", "/S"],
        )
        self.assertEqual(
            parse_uninstall_command(r"MsiExec.exe /I{11111111-2222-3333-4444-555555555555}"),
            ["msiexec.exe", "/x", "{11111111-2222-3333-4444-555555555555}"],
        )
        self.assertEqual(
            parse_uninstall_command(
                r"MsiExec.exe /I{11111111-2222-3333-4444-555555555555}",
                prefer_quiet=True,
            ),
            ["msiexec.exe", "/x", "{11111111-2222-3333-4444-555555555555}", "/qn", "/norestart"],
        )
        self.assertEqual(parse_uninstall_command(""), [])

    def test_resolve_lnk_local_target_pure_python(self) -> None:
        expected = r"C:\Program Files\SampleGame\game.exe"
        with tempfile.TemporaryDirectory() as tmp:
            p_ansi = Path(tmp) / "ansi.lnk"
            p_ansi.write_bytes(_build_synthetic_lnk(expected, unicode_path=False))
            self.assertEqual(resolve_lnk_local_target(str(p_ansi)), expected)

            p_uni = Path(tmp) / "uni.lnk"
            p_uni.write_bytes(_build_synthetic_lnk(expected, unicode_path=True))
            self.assertEqual(resolve_lnk_local_target(str(p_uni)), expected)

            p_bad = Path(tmp) / "bad.lnk"
            p_bad.write_bytes(b"not-a-valid-lnk-file")
            self.assertEqual(resolve_lnk_local_target(str(p_bad)), "")

    def test_custom_game_leftover_marks_documents_unchecked_and_cleanup_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            local_dir = Path(tmp) / "Local"
            docs_dir = Path(tmp) / "My Games"
            (local_dir / "StarQuestDemo").mkdir(parents=True)
            (local_dir / "StarQuestDemo" / "cache.bin").write_bytes(b"x" * 1024)
            (docs_dir / "StarQuestDemo").mkdir(parents=True)
            (docs_dir / "StarQuestDemo" / "save.dat").write_bytes(b"save")

            with (
                patch("core.uninstaller._app_data_roots", return_value=([str(local_dir)], [str(docs_dir)])),
                patch("core.uninstaller._shortcut_roots", return_value=[]),
                patch("core.uninstaller.winreg", None),
            ):
                found = scan_app_leftovers(UninstallableApp(name="StarQuestDemo"), custom_query="StarQuestDemo")

            by_target = {Path(i.target).parent.name: i for i in found if i.category == "folder"}
            self.assertIn("Local", by_target)
            self.assertIn("My Games", by_target)
            self.assertTrue(by_target["Local"].checked_by_default)
            self.assertEqual(by_target["Local"].confidence, "medium")

            caution = by_target["My Games"]
            self.assertEqual(caution.confidence, "low")
            self.assertFalse(caution.checked_by_default)
            self.assertTrue(caution.is_user_data_risk)

        # Demo cleanup never touches disk
        demo_items = generate_demo_leftovers("app", "Old RGB Control Center")
        res_demo = clean_leftover_items(demo_items, label="demo", demo_mode=True)
        self.assertTrue(res_demo.simulated)
        self.assertEqual(res_demo.removed_count, len(demo_items))

        # Blocklist re-enforcement inside clean_leftover_items
        evil = [
            LeftoverItem(
                category="folder",
                target=r"C:\Windows\System32",
                display_name="System32",
                detail="blocked",
                confidence="high",
                checked_by_default=True,
            ),
            LeftoverItem(
                category="registry",
                target=r"HKLM\SOFTWARE\Microsoft",
                display_name="Microsoft",
                detail="blocked",
                confidence="high",
                checked_by_default=True,
            ),
        ]
        with (
            patch("core.uninstaller.backup_registry_items", return_value=""),
            patch("core.uninstaller.send_to_recycle_bin") as mock_rb,
        ):
            res_blocked = clean_leftover_items(evil, label="test", demo_mode=False)
            mock_rb.assert_not_called()
            self.assertEqual(len(res_blocked.skipped_blocked), 2)
            self.assertEqual(res_blocked.removed_count, 0)

    def test_static_zero_shell_true_invariant(self) -> None:
        import ast

        root = Path(__file__).resolve().parent.parent
        for rel in ("core/uninstaller.py", "ui/uninstaller_tab.py", "ui/leftover_review_dialog.py"):
            src = (root / rel).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell":
                            self.assertFalse(
                                isinstance(kw.value, ast.Constant) and kw.value.value is True,
                                f"Forbidden shell=True call found in {rel}:{node.lineno}",
                            )

    def test_static_no_av_hostile_powershell_flags(self) -> None:
        root = Path(__file__).resolve().parent.parent
        forbidden = ("-EncodedCommand", "-ExecutionPolicy")
        for sub in ("core", "ui"):
            for py_file in (root / sub).rglob("*.py"):
                src = py_file.read_text(encoding="utf-8")
                for flag in forbidden:
                    self.assertNotIn(flag, src, f"AV-hostile flag {flag!r} found in {py_file}")


class TestUninstallerUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def test_uninstaller_tab_and_review_dialog_trilingual_themes(self) -> None:
        demo_apps = generate_demo_uninstallable_apps()
        demo_leftovers = generate_demo_leftovers("app", "Old RGB Control Center")

        for lang in ("en", "tr", "es"):
            tr = Translator(lang)
            for theme in ("dark", "light"):
                tab = UninstallerTabWidget(tr, theme)
                try:
                    tab.set_demo_mode(True)
                    tab.set_apps(demo_apps)
                    self.assertEqual(tab.apps_table.rowCount(), len(demo_apps))

                    ghost_idx = tab.filter_combo.findData("ghost")
                    tab.filter_combo.setCurrentIndex(ghost_idx)
                    self.assertEqual(tab.apps_table.rowCount(), 1)

                    store_idx = tab.filter_combo.findData("store")
                    tab.filter_combo.setCurrentIndex(store_idx)
                    self.assertEqual(tab.apps_table.rowCount(), 1)

                    large_idx = tab.filter_combo.findData("large_500mb")
                    tab.filter_combo.setCurrentIndex(large_idx)
                    self.assertEqual(tab.apps_table.rowCount(), 4)

                    games_idx = tab.filter_combo.findData("games")
                    tab.filter_combo.setCurrentIndex(games_idx)
                    self.assertEqual(tab.apps_table.rowCount(), 2)

                    tab.filter_combo.setCurrentIndex(0)
                    tab.retranslate_ui()
                    tab.apply_theme(theme)
                finally:
                    tab.shutdown()
                    tab.close()

                dlg = LeftoverReviewDialog(demo_leftovers, "Old RGB Control Center", tr, theme=theme, is_demo=True)
                try:
                    sel = dlg.selected_items()
                    # Documents / My Games caution item MUST remain unchecked by default
                    self.assertFalse(any(i.is_user_data_risk for i in sel))
                    self.assertEqual(len(sel), len(demo_leftovers) - 1)
                finally:
                    dlg.close()

                gen_items = generate_demo_leftovers("general")
                dlg_gen = LeftoverReviewDialog(gen_items, "General", tr, theme=theme, is_demo=True)
                try:
                    # All discovery candidates must start unchecked
                    self.assertEqual(dlg_gen.selected_items(), [])
                    dlg_gen._select_safe()
                    self.assertEqual(dlg_gen.selected_items(), [])
                finally:
                    dlg_gen.close()

    def test_storage_deep_link_jumps_to_uninstaller(self) -> None:
        win = MainWindow(Translator("tr"), demo=True, auto_scan=False)
        try:
            win.storage_tab.open_in_uninstaller_requested.emit("Example Game Studio Launcher")
            self.assertEqual(win.stack.currentIndex(), 8)
            self.assertEqual(win.uninstaller_tab.search_edit.text(), "Example Game Studio Launcher")
        finally:
            win.close()

    def test_game_source_detection_and_store_protection(self) -> None:
        self.assertEqual(
            _detect_win32_source(
                "Steam App 4001890",
                r"C:\Program Files (x86)\Steam\steamapps\common\How to Fish",
                r'"C:\Program Files (x86)\Steam\steam.exe" steam://uninstall/4001890',
                "Dazed Games",
                False,
            ),
            "steam",
        )
        self.assertEqual(
            _detect_win32_source("EpicApp", r"D:\Epic Games\RocketLeague", "", "Psyonix", False),
            "epic",
        )
        self.assertEqual(
            _detect_win32_source("Valorant", r"C:\Riot Games\VALORANT", "", "Riot Games", False),
            "riot",
        )
        self.assertEqual(
            _detect_win32_source("3d16a3a9", "", "", r"Google\Chrome", False),
            "web_app",
        )
        self.assertEqual(
            _detect_win32_source("{GUID}", "", "msiexec /i {GUID}", "Vendor", True),
            "msi",
        )
        self.assertEqual(
            _detect_win32_source("MyTool", r"C:\Program Files\MyTool", "", "Vendor", False),
            "win32",
        )
        self.assertTrue(is_game_source("steam"))
        self.assertTrue(is_game_source("epic"))
        self.assertFalse(is_game_source("web_app"))
        self.assertFalse(is_game_source("win32"))

        self.assertTrue(is_protected_app("LanguageExperiencePacktr-TR", package_name="Microsoft.LanguageExperiencePacktr-TR"))
        self.assertTrue(is_protected_app("HEIFImageExtension", package_name="Microsoft.HEIFImageExtension"))
        self.assertTrue(is_protected_app("GetHelp", package_name="Microsoft.GetHelp"))

    def test_uninstalled_game_and_general_leftover_scanners(self) -> None:
        import json

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Synthetic Steam library
            steam_lib = root / "Steam"
            sa = steam_lib / "steamapps"
            sc = sa / "common"
            (sc / "InstalledGame").mkdir(parents=True)
            (sc / "UninstalledGame").mkdir(parents=True)
            (sc / "UninstalledGame" / "pak.bin").write_bytes(b"a" * 8192)
            (sc / "Steam Controller Configs").mkdir(parents=True)
            (sc / "Steamworks Shared").mkdir(parents=True)
            (sa / "appmanifest_100.acf").write_text('"AppState"\n{\n  "installdir" "InstalledGame"\n}\n', encoding="utf-8")

            # Synthetic Epic manifest + sibling folder
            epic_games = root / "Epic Games"
            (epic_games / "ActiveEpicGame").mkdir(parents=True)
            (epic_games / "RemovedEpicGame").mkdir(parents=True)
            (epic_games / "RemovedEpicGame" / "data.bin").write_bytes(b"b" * 8192)
            (epic_games / "UE_5.4").mkdir(parents=True)
            epic_manifests = root / "EpicManifests"
            epic_manifests.mkdir()
            (epic_manifests / "active.item").write_text(
                json.dumps({"InstallLocation": str(epic_games / "ActiveEpicGame")}),
                encoding="utf-8",
            )

            game_items = scan_uninstalled_game_leftovers(
                steam_libs=[steam_lib],
                epic_manifests_dir=epic_manifests,
            )
            names = {i.display_name for i in game_items}
            self.assertEqual(names, {"UninstalledGame", "RemovedEpicGame"})
            for it in game_items:
                self.assertEqual(it.category, "game_leftover")
                self.assertFalse(it.checked_by_default)

            # General discovery with synthetic AppData + My Games
            local_dir = root / "Local"
            (local_dir / "InstalledUtility").mkdir(parents=True)
            (local_dir / "InstalledUtility" / "cfg.bin").write_bytes(b"c" * 8192)
            (local_dir / "WhyCrash").mkdir(parents=True)
            (local_dir / "ForgottenOldTool").mkdir(parents=True)
            (local_dir / "ForgottenOldTool" / "old.dat").write_bytes(b"d" * 8192)
            my_games = root / "My Games"
            (my_games / "ForgottenRPG").mkdir(parents=True)
            (my_games / "ForgottenRPG" / "save.dat").write_bytes(b"e" * 8192)

            apps = [UninstallableApp(name="InstalledUtility", publisher="UsefulCo", source="win32")]
            gen = scan_general_leftovers(
                all_apps=apps,
                normal_roots=[str(local_dir)],
                caution_roots=[str(my_games)],
                steam_libs=[steam_lib],
                epic_manifests_dir=epic_manifests,
                include_registry=False,
            )
            gen_names = {i.display_name for i in gen}
            self.assertIn("UninstalledGame", gen_names)
            self.assertIn("RemovedEpicGame", gen_names)
            self.assertIn("ForgottenOldTool", gen_names)
            self.assertIn("ForgottenRPG", gen_names)
            self.assertNotIn("InstalledUtility", gen_names)
            self.assertNotIn("WhyCrash", gen_names)
            for it in gen:
                self.assertFalse(it.checked_by_default)
            rpg = next(i for i in gen if i.display_name == "ForgottenRPG")
            self.assertTrue(rpg.is_user_data_risk)

            # game_leftover respects blocklists and routes through Recycle Bin
            with patch("core.uninstaller.send_to_recycle_bin", return_value=(True, "")) as mock_rb:
                res = clean_leftover_items(
                    [i for i in game_items if i.display_name == "UninstalledGame"],
                    label="game_test",
                    demo_mode=False,
                )
                self.assertEqual(mock_rb.call_count, 1)
                self.assertEqual(res.removed_count, 1)

        from core.uninstaller import _matches_active_or_safe

        self.assertTrue(_matches_active_or_safe("ODBC", set()))
        self.assertTrue(_matches_active_or_safe("QtProject", set()))

        gen_items = generate_demo_leftovers("general")
        dlg_tr = LeftoverReviewDialog(gen_items, "Test", Translator("tr"), theme="dark", is_demo=True)
        try:
            self.assertEqual(dlg_tr.cancel_btn.text(), "İptal")
            first_group = dlg_tr.tree.topLevelItem(0)
            self.assertIsNotNone(first_group)
            self.assertIn("Steam: kaldırılmış", first_group.child(0).text(3))
            reg_group = dlg_tr.tree.topLevelItem(2)
            self.assertIsNotNone(reg_group)
            self.assertIn("Eşleşmeyen kayıt defteri", reg_group.child(0).text(3))
        finally:
            dlg_tr.close()

    def test_incomplete_uninstaller_prompts_before_leftover_scan(self) -> None:
        from PyQt6.QtWidgets import QMessageBox

        tab = UninstallerTabWidget(Translator("tr"), "dark")
        app = UninstallableApp(name="Microsoft Edge", source="win32")
        try:
            with (
                patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.No) as mock_q,
                patch.object(tab, "_start_leftover_scan") as mock_scan,
            ):
                tab._on_uninstaller_finished(app, False, "exit_code=1602", False, "")
                self.assertEqual(mock_q.call_count, 1)
                mock_scan.assert_not_called()

            with (
                patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes) as mock_q2,
                patch.object(tab, "_start_leftover_scan") as mock_scan2,
            ):
                tab._on_uninstaller_finished(app, False, "exit_code=1602", False, "")
                self.assertEqual(mock_q2.call_count, 1)
                mock_scan2.assert_called_once()
        finally:
            tab.shutdown()
            tab.close()


if __name__ == "__main__":
    unittest.main()
