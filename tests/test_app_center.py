"""Unit and offscreen UI smoke tests for WhyCrash v1.9.0 App Center."""

from __future__ import annotations

import getpass
import json
import os
import socket
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from core.app_center import (
    PROFILE_SCHEMA,
    CatalogApp,
    build_powershell_command_for_items,
    build_powershell_install_script,
    classify_queue_outcome,
    export_app_profile,
    export_installed_pc_profile,
    fix_console_mojibake,
    import_app_profile,
    is_app_profile_json,
    is_catalog_app_installed,
    is_transient_network_error,
    load_app_catalog,
    match_registry_installed,
    order_queue_items,
    parse_winget_table,
    validate_winget_id,
)
from core.i18n import Translator
from ui.app_center_tab import AppCenterTabWidget

ROOT = Path(__file__).resolve().parent.parent


class TestAppCenterCore(unittest.TestCase):
    def test_catalog_integrity_and_trilingual_fields(self) -> None:
        categories, presets, apps = load_app_catalog(ROOT / "data" / "app_catalog.json")
        self.assertEqual(len(categories), 10)
        self.assertEqual(len(presets), 6)
        self.assertGreaterEqual(len(apps), 120)

        cat_ids = {c.id for c in categories}
        app_ids = set()
        for c in categories:
            for lang in ("en", "tr", "es"):
                self.assertTrue(c.name.get(lang, "").strip(), f"Category {c.id} missing {lang}")

        for a in apps:
            self.assertTrue(validate_winget_id(a.id), f"Invalid winget ID: {a.id}")
            self.assertNotIn(a.id.lower(), app_ids, f"Duplicate catalog ID: {a.id}")
            app_ids.add(a.id.lower())
            self.assertIn(a.category, cat_ids, f"Unknown category on {a.id}: {a.category}")
            for lang in ("en", "tr", "es"):
                self.assertTrue(a.desc.get(lang, "").strip(), f"App {a.id} missing desc.{lang}")

        for pr in presets:
            self.assertGreater(len(pr.app_ids), 0, f"Preset {pr.id} has no apps")
            for lang in ("en", "tr", "es"):
                self.assertTrue(pr.name.get(lang, "").strip(), f"Preset {pr.id} missing name.{lang}")
                self.assertTrue(pr.desc.get(lang, "").strip(), f"Preset {pr.id} missing desc.{lang}")
            for aid in pr.app_ids:
                self.assertIn(aid.lower(), app_ids, f"Preset {pr.id} references missing app {aid}")

    def test_validate_winget_id(self) -> None:
        for good in ("Mozilla.Firefox", "7zip.7zip", "Microsoft.VCRedist.2015+.x64", "Notepad++.Notepad++"):
            self.assertTrue(validate_winget_id(good), good)
        for bad in ("", "   ", "--source", "Foo;calc.exe", "Foo & whoami", "Foo|bar", "Pkg\nId", "Google.Chrom…", "a b"):
            self.assertFalse(validate_winget_id(bad), bad)

    def test_parse_winget_table_multilingual_and_spinner_noise(self) -> None:
        en_sample = (
            "   -\r   \\\r   |\r"
            "Name                      Id                           Version      Available   Source\n"
            "--------------------------------------------------------------------------------------\n"
            "Mozilla Firefox           Mozilla.Firefox              133.0.3      134.0.1     winget\n"
            "7-Zip 24.09 (x64)         7zip.7zip                    24.09        24.10       winget\n"
            "2 upgrades available.\n"
        )
        rows = parse_winget_table(en_sample)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["id"], "Mozilla.Firefox")
        self.assertEqual(rows[0]["available"], "134.0.1")
        self.assertEqual(rows[1]["id"], "7zip.7zip")

        tr_sample = (
            "Ad                        Kimlik                       Sürüm        Kullanılabilir  Kaynak\n"
            "------------------------------------------------------------------------------------------\n"
            "Git                       Git.Git                      2.47.1       2.47.2          winget\n"
        )
        tr_rows = parse_winget_table(tr_sample)
        self.assertEqual(len(tr_rows), 1)
        self.assertEqual(tr_rows[0]["id"], "Git.Git")
        self.assertEqual(tr_rows[0]["available"], "2.47.2")

        es_sample = (
            "Nombre                    Id                           Versión      Disponible  Origen\n"
            "--------------------------------------------------------------------------------------\n"
            "VLC media player          VideoLAN.VLC                 3.0.21       3.0.22      winget\n"
        )
        es_rows = parse_winget_table(es_sample)
        self.assertEqual(len(es_rows), 1)
        self.assertEqual(es_rows[0]["id"], "VideoLAN.VLC")
        self.assertEqual(es_rows[0]["available"], "3.0.22")

    def test_installed_matching_variants(self) -> None:
        inst = {
            "Google.Chrome.EXE": "131.0",
            "Valve.Steam": "2.10",
            "Foo.Bar.MSI": "1.0",
            "Mozilla.Thunderbird.tr": "162.0",
            "Mozilla.Firefox.en-US": "134.0",
            "Microsoft.Edge.WebView2": "132.0",
        }
        self.assertEqual(is_catalog_app_installed("Google.Chrome", inst), (True, "131.0"))
        self.assertEqual(is_catalog_app_installed("google.chrome", inst), (True, "131.0"))
        self.assertEqual(is_catalog_app_installed("Valve.Steam", inst), (True, "2.10"))
        self.assertEqual(is_catalog_app_installed("Foo.Bar", inst), (True, "1.0"))
        self.assertEqual(is_catalog_app_installed("Mozilla.Thunderbird", inst), (True, "162.0"))
        self.assertEqual(is_catalog_app_installed("Mozilla.Firefox", inst), (True, "134.0"))
        # Negative guard: WebView2 must NOT match Microsoft.Edge
        self.assertEqual(is_catalog_app_installed("Microsoft.Edge", inst), (False, ""))
        self.assertEqual(is_catalog_app_installed("Brave.Brave", inst), (False, ""))

    def test_match_registry_installed_and_false_positive_guards(self) -> None:
        reg_apps = [
            {"name": "Google Drive", "publisher": r"Google\Chrome", "version": "1.0"},
            {"name": "Mozilla Thunderbird (x64 tr)", "publisher": "Mozilla", "version": "162.0"},
            {"name": "Mozilla Maintenance Service", "publisher": "Mozilla", "version": "162.0"},
            {"name": "Google Chrome", "publisher": "Google LLC", "version": "159.0"},
            {"name": "Python 3.14.7 (64-bit)", "publisher": "Python Software Foundation", "version": "3.14.7150.0"},
        ]
        gdrive = CatalogApp("Google.GoogleDrive", "Google Drive", "Google", "cloud")
        tbird = CatalogApp("Mozilla.Thunderbird", "Thunderbird", "Mozilla", "communications")
        golang = CatalogApp("GoLang.Go", "Go", "Google", "development")
        py312 = CatalogApp("Python.Python.3.12", "Python 3.12", "Python Software Foundation", "development")

        self.assertEqual(match_registry_installed(gdrive, reg_apps), (True, "1.0"))
        self.assertEqual(match_registry_installed(tbird, reg_apps), (True, "162.0"))
        self.assertEqual(match_registry_installed(golang, reg_apps), (False, ""))
        # Version-pinned Python 3.12 must NOT match Python 3.14.7
        self.assertEqual(match_registry_installed(py312, reg_apps), (False, ""))
        # Service-only entry must NOT match Thunderbird
        svc_only = [{"name": "Mozilla Maintenance Service", "publisher": "Mozilla", "version": "162.0"}]
        self.assertEqual(match_registry_installed(tbird, svc_only), (False, ""))

    def test_profile_export_import_roundtrip_and_privacy(self) -> None:
        _, _, catalog = load_app_catalog(ROOT / "data" / "app_catalog.json")
        with tempfile.TemporaryDirectory() as td:
            prof_path = Path(td) / "backup.json"
            sample_apps = [
                CatalogApp("Mozilla.Firefox", "Firefox", "Mozilla", "browsers"),
                CatalogApp("Custom.CoolTool", "CoolTool", "Custom", "custom", is_custom=True),
            ]
            ok, err = export_app_profile(prof_path, sample_apps, profile_name="My PC")
            self.assertTrue(ok, err)
            self.assertTrue(is_app_profile_json(prof_path))

            raw_text = prof_path.read_text(encoding="utf-8")
            user = getpass.getuser()
            host = socket.gethostname()
            if len(user) >= 4:
                self.assertNotIn(user, raw_text)
            if len(host) >= 4:
                self.assertNotIn(host, raw_text)
            self.assertNotIn("C:\\Users", raw_text)

            res = import_app_profile(prof_path, catalog)
            self.assertTrue(res.ok)
            self.assertEqual(res.profile_name, "My PC")
            self.assertIn("Mozilla.Firefox", res.matched_catalog_ids)
            self.assertEqual([c.id for c in res.custom_apps], ["Custom.CoolTool"])
            self.assertEqual(res.skipped_count, 0)

            # Standard Microsoft winget export compatibility + invalid ID rejection
            wg_path = Path(td) / "winget_export.json"
            wg_payload = {
                "Sources": [
                    {
                        "Packages": [
                            {"PackageIdentifier": "Google.Chrome.EXE"},
                            {"PackageIdentifier": "Custom.ExtraApp"},
                            {"PackageIdentifier": "Bad;id"},
                        ]
                    }
                ]
            }
            wg_path.write_text(json.dumps(wg_payload), encoding="utf-8")
            self.assertTrue(is_app_profile_json(wg_path))
            wg_res = import_app_profile(wg_path, catalog)
            self.assertTrue(wg_res.ok)
            self.assertIn("Google.Chrome", wg_res.matched_catalog_ids)
            self.assertEqual([c.id for c in wg_res.custom_apps], ["Custom.ExtraApp"])
            self.assertEqual(wg_res.skipped_count, 1)

            # Installed PC backup helper
            pc_path = Path(td) / "pc_backup.json"
            ok2, cnt, err2 = export_installed_pc_profile(pc_path, catalog, {"Google.Chrome.EXE": "131.0", "X.Y": "1.0"})
            self.assertTrue(ok2, err2)
            self.assertEqual(cnt, 2)

            # Non-profile JSON rejected
            bad_path = Path(td) / "random.json"
            bad_path.write_text('{"hello": "world"}', encoding="utf-8")
            self.assertFalse(is_app_profile_json(bad_path))
            self.assertFalse(import_app_profile(bad_path, catalog).ok)

    def test_powershell_script_builder(self) -> None:
        script = build_powershell_install_script(["Mozilla.Firefox", "bad;cmd", "Mozilla.Firefox", "7zip.7zip"])
        self.assertIn('"Mozilla.Firefox"', script)
        self.assertIn('"7zip.7zip"', script)
        self.assertNotIn("bad;cmd", script)
        self.assertEqual(script.count('"Mozilla.Firefox"'), 1)
        self.assertEqual(build_powershell_install_script(["bad;cmd"]), "")

    def test_no_shell_true_in_app_center_sources(self) -> None:
        for rel in ("core/app_center.py", "ui/app_center_tab.py", "ui/app_queue_dialog.py"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("shell=True", text, f"shell=True found in {rel}")

    def test_v191_queue_resilience_helpers(self) -> None:
        # VPN / network-disrupting packages stably moved to end
        ordered = order_queue_items([
            ("AnyDesk.AnyDesk", "AnyDesk"),
            ("Cloudflare.Warp", "Cloudflare One Client"),
            ("Git.Git", "Git"),
            ("Tailscale.Tailscale", "Tailscale"),
            ("astral-sh.uv", "uv"),
        ])
        self.assertEqual(
            [pid for pid, _ in ordered],
            ["AnyDesk.AnyDesk", "Git.Git", "astral-sh.uv", "Cloudflare.Warp", "Tailscale.Tailscale"],
        )

        # Exit code & message classification
        self.assertEqual(classify_queue_outcome(0, "upgrade"), "upgraded")
        self.assertEqual(classify_queue_outcome(0, "install"), "installed")
        self.assertEqual(classify_queue_outcome(3010, "upgrade"), "reboot_required")
        self.assertEqual(classify_queue_outcome(1641, "install"), "reboot_required")
        self.assertEqual(classify_queue_outcome(-1978335189, "upgrade"), "already_installed")
        self.assertEqual(
            classify_queue_outcome(
                -1978335133,
                "upgrade",
                "The requested operation is not permitted from an administrator context on packages installed within the user scope.",
            ),
            "needs_user_scope",
        )
        self.assertEqual(
            classify_queue_outcome(
                1,
                "upgrade",
                "The requested operation is not permitted from an administrator context on packages installed within the user scope.",
            ),
            "needs_user_scope",
        )
        self.assertEqual(classify_queue_outcome(1, "upgrade", "Hash mismatch"), "failed")

        # Transient DNS/network detection
        self.assertTrue(is_transient_network_error(1, "WinHttpSendRequest: 12007: Server name could not be resolved"))
        self.assertTrue(is_transient_network_error(1, "0x80072ee7 : Sunucu adı ve adresi çözümlenemedi"))
        self.assertFalse(is_transient_network_error(1, "Package installer hash mismatch"))

        # Mojibake cleanup preserves clean UTF-8
        broken = "Sunucu adÄ± veya adresi Ã§Ã¶zÃ¼mlenemedi"
        self.assertEqual(fix_console_mojibake(broken), "Sunucu adı veya adresi çözümlenemedi")
        clean = "Sunucu adı veya adresi çözümlenemedi"
        self.assertEqual(fix_console_mojibake(clean), clean)

        # Manual user-scope command builder
        one_liner = build_powershell_command_for_items(["astral-sh.uv", "Git.MinGit", "bad;cmd"], mode="upgrade")
        self.assertIn("winget upgrade --exact --id astral-sh.uv --source winget", one_liner)
        self.assertIn("winget upgrade --exact --id Git.MinGit --source winget", one_liner)
        self.assertNotIn("bad;cmd", one_liner)
        multi = build_powershell_command_for_items(["A.One", "B.Two", "C.Three", "D.Four"], mode="upgrade")
        self.assertIn("$packages = @(", multi)
        self.assertIn("--source winget", multi)


class TestAppCenterUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def test_app_center_widget_smoke_trilingual_and_themes(self) -> None:
        tr = Translator("en")
        tab = AppCenterTabWidget(tr, theme="dark")
        try:
            tab.set_demo_mode(True)
            self._app.processEvents()
            self.assertEqual(tab.tabs.count(), 3)
            self.assertGreaterEqual(len(tab._catalog_apps), 120)

            # Toggle preset chip
            tab._on_preset_clicked("fresh_pc")
            self.assertGreater(len(tab._selected_ids), 0)

            # Filter search
            tab.search_edit.setText("Firefox")
            self.assertTrue(any(a.id == "Mozilla.Firefox" for a in tab._visible_apps))
            tab.search_edit.setText("")

            # Import temp profile JSON
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "test_profile.json"
                p.write_text(
                    json.dumps({
                        "schema": PROFILE_SCHEMA,
                        "profile_name": "Smoke",
                        "packages": [{"id": "Custom.SmokeApp", "name": "SmokeApp"}],
                    }),
                    encoding="utf-8",
                )
                self.assertTrue(tab.import_profile_from_path(p))
                self.assertIn("Custom.SmokeApp", tab._selected_ids)

            # Switch all 3 sub-tabs, focus uninstaller, rotate langs & themes
            for idx in (0, 1, 2):
                tab.tabs.setCurrentIndex(idx)
            tab.focus_uninstaller_app("Firefox")
            self.assertEqual(tab.tabs.currentIndex(), 2)
            self.assertEqual(tab.uninstaller_tab.search_edit.text(), "Firefox")

            for lang in ("en", "tr", "es"):
                tr.set_language(lang)
                tab.retranslate_ui()
                for theme in ("dark", "light"):
                    tab.apply_theme(theme)
        finally:
            tab.shutdown()
            tab.deleteLater()
            self._app.processEvents()


if __name__ == "__main__":
    unittest.main()
