"""Tests for WhyCrash v1.4.0 features: smart links, ignore rules, snapshots, WER, zip bundle, --tray."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

import main as app_main
from core.analyzer import Analyzer
from core.demo_data import (
    generate_demo_baseline_snapshot,
    generate_demo_dataset,
    generate_demo_drivers,
    generate_demo_hardware,
    generate_demo_updates,
    generate_demo_wer_crashes,
)
from core.dump_scanner import DumpScanResult
from core.event_reader import EventRecord
from core.i18n import Translator
from core.ignore_rules import make_ignore_key
from core.repair_runner import (
    REPAIR_ACTIONS,
    recommend_actions_for_dump,
    recommend_actions_for_finding,
    recommend_actions_for_incident,
)
from core.reporter import export_support_bundle
from core.snapshot_manager import (
    build_snapshot,
    compute_snapshot_diff,
    get_baseline_snapshot,
    list_snapshots,
    save_snapshot,
)
from core.wer_scanner import AppCrashSummary, parse_wer_records


class TestV14Features(unittest.TestCase):
    def _build_demo_report(self):
        events, hotfixes, dumps = generate_demo_dataset(days=7)
        return Analyzer().analyze(
            events=events,
            hotfixes=hotfixes,
            dump_result=dumps,
            days=7,
            is_demo=True,
            update_entries=generate_demo_updates(days=7),
            driver_scan=generate_demo_drivers(),
            hardware_scan=generate_demo_hardware(),
            app_crashes=generate_demo_wer_crashes(),
        )

    def test_smart_repair_recommendations_are_valid(self) -> None:
        valid_ids = {a.action_id for a in REPAIR_ACTIONS}
        rep = self._build_demo_report()
        for f in rep.findings:
            for aid in recommend_actions_for_finding(f):
                self.assertIn(aid, valid_ids)
        for df in rep.dump_findings:
            for aid in recommend_actions_for_dump(df):
                self.assertIn(aid, valid_ids)
        for inc in rep.incidents:
            for aid in recommend_actions_for_incident(inc):
                self.assertIn(aid, valid_ids)

    def test_custom_ignore_rules_mute_and_improve_score(self) -> None:
        now = datetime.now()
        events = [
            EventRecord(1, now, "System", "Microsoft-Windows-Kernel-Power", 41, 1, "Rebooted unexpectedly"),
            EventRecord(2, now, "System", "Microsoft-Windows-WHEA-Logger", 17, 2, "PCI Express Root Port"),
        ]
        rep_unmuted = Analyzer().analyze(events, [], DumpScanResult(), days=7)
        ignores = {make_ignore_key("Microsoft-Windows-Kernel-Power", 41)}
        rep_muted = Analyzer().analyze(events, [], DumpScanResult(), days=7, custom_ignores=ignores)

        self.assertGreater(len(rep_unmuted.actionable_findings), len(rep_muted.actionable_findings))
        self.assertGreater(rep_muted.health_score, rep_unmuted.health_score)
        muted_items = [f for f in rep_muted.findings if f.is_custom_muted]
        self.assertEqual(len(muted_items), 1)
        self.assertTrue(muted_items[0].is_noise)

    def test_snapshot_storage_pruning_and_diff(self) -> None:
        rep = self._build_demo_report()
        baseline = generate_demo_baseline_snapshot(rep)
        current = build_snapshot(rep, label="Now", is_baseline=False)
        self.assertNotIn("DEMO-S6Z2NJ0T123456", json.dumps(current))

        with tempfile.TemporaryDirectory() as td:
            base_dir = Path(td)
            save_snapshot(baseline, base_dir=base_dir, keep_max=2)
            for i in range(4):
                s = build_snapshot(rep, label=f"Run {i}", is_baseline=False)
                s["created_at"] = (datetime.now() + timedelta(minutes=i)).isoformat(timespec="seconds")
                s["snapshot_id"] = f"run-{i}"
                save_snapshot(s, base_dir=base_dir, keep_max=2)

            snaps = list_snapshots(base_dir=base_dir)
            # 1 baseline + 2 pruned non-baselines
            self.assertEqual(len(snaps), 3)
            got_base = get_baseline_snapshot(base_dir=base_dir)
            self.assertIsNotNone(got_base)
            self.assertTrue(got_base["is_baseline"])

        diff = compute_snapshot_diff(baseline, current)
        self.assertLess(diff.health_delta, 0)
        self.assertTrue(any("RTX 4070" in name for name, _old, _new in diff.changed_drivers))
        self.assertGreater(len(diff.new_updates), 0)
        self.assertGreater(len(diff.new_incidents), 0)
        self.assertGreater(len(diff.disk_changes), 0)

    def test_wer_parsing_dedup_and_capped_scoring(self) -> None:
        now = datetime.now()
        rows = [
            {
                "TimeGenerated": now.isoformat(),
                "ProductName": "explorer.exe",
                "Message": "Faulting application name: explorer.exe, Faulting module name: Windows.UI.Xaml.dll, Exception code: 0xc000027b",
            },
            {
                "TimeGenerated": (now - timedelta(hours=2)).isoformat(),
                "ProductName": "explorer.exe",
                "Message": "Faulting application name: explorer.exe, Faulting module name: Windows.UI.Xaml.dll, Exception code: 0xc000027b",
            },
            {
                "TimeGenerated": (now - timedelta(hours=3)).isoformat(),
                "ProductName": "MyGame.exe",
                "Message": "Faulting application name: MyGame.exe, Faulting module name: renderer.dll, Exception code: 0xc0000005",
            },
        ]
        parsed = parse_wer_records(rows, days=14, ref_now=now)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0].app_name.lower(), "explorer.exe")
        self.assertTrue(parsed[0].is_system_shell)
        self.assertEqual(parsed[0].crash_count, 2)
        self.assertEqual(parsed[1].exception_code, "0xc0000005")

        # Verify capped WER penalty even with many crashing third-party apps
        many = [
            AppCrashSummary(
                app_name=f"app{i}.exe",
                faulting_module="mod.dll",
                exception_code="0xc0000005",
                crash_count=10,
                last_seen=now,
                is_system_shell=False,
            )
            for i in range(10)
        ]
        score, _st, cats, _ = Analyzer._compute_health_scores([], [], now=now, app_crashes=many)
        apps_cat = next(c for c in cats if c.key == "apps")
        # Cap is 12.0 raw penalty -> eff_penalty <= 15 -> apps >= 85
        self.assertGreaterEqual(apps_cat.score, 85)
        self.assertGreaterEqual(score, 95)

    def test_support_bundle_zip_export_anonymized(self) -> None:
        tr = Translator("en")
        rep = self._build_demo_report()
        with tempfile.TemporaryDirectory() as td:
            out_zip = Path(td) / "bundle.zip"
            export_support_bundle(rep, tr, out_zip, anonymize=True, hide_noise=True, include_pdf=False)
            self.assertTrue(out_zip.exists())
            with zipfile.ZipFile(out_zip, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("report.html", names)
                self.assertIn("report.md", names)
                self.assertIn("summary.json", names)
                summary_txt = zf.read("summary.json").decode("utf-8")
                self.assertIn("[PC-NAME]", summary_txt)
                self.assertIn("[USER]", summary_txt)
                self.assertNotIn("DEMO-S6Z2NJ0T123456", summary_txt)

    def test_cli_parse_args_tray_flag(self) -> None:
        args = app_main.parse_args(["--demo", "--tray"])
        self.assertTrue(args.demo)
        self.assertTrue(args.tray)

    def test_translate_update_title_trilingual(self) -> None:
        from core.update_analyzer import translate_update_title

        tr_samples = [
            "2026-x64 tabanlı Sistemler için Windows 10 Version 22H2 12 Toplu Güncelleştirmesi (KB5143583)",
            "2026-12 x64'e yönelik Windows 10 Version 22H2 (KB5139773) için .NET Framework 3.5, 4.8 ve 4.8.1 sürümleriyle uyumlu Toplu Güncelleştirme",
            "Windows Kötü Amaçlı Yazılımları Temizleme Aracı x64 - v5.148 (KB890830)",
            "Microsoft Defender Antivirus - KB2267602 (Sürüm 1.463.84.0) - Güncel Kanal (Geniş) için Güvenlik Zekası Güncelleştirmesi",
            "Microsoft Defender Antivirus kötü amaçlı yazılım önleme platformu - KB4052623 (Sürüm 4.18.26100.4) - Güncel Kanal (Geniş) Güncelleştirmesi",
        ]
        forbidden_tr = ("güncelleştirmesi", "tabanlı", "sürüm", "kötü amaçlı", "güvenlik zekası")
        for raw in tr_samples:
            en = translate_update_title(raw, "en")
            es = translate_update_title(raw, "es")
            self.assertEqual(translate_update_title(raw, "tr"), raw)
            for bad in forbidden_tr:
                self.assertNotIn(bad, en.lower(), f"Leftover TR '{bad}' in EN: {en}")
                self.assertNotIn(bad, es.lower(), f"Leftover TR '{bad}' in ES: {es}")
        self.assertIn("KB5143583", translate_update_title(tr_samples[0], "en"))
        self.assertIn("Actualización acumulativa", translate_update_title(tr_samples[0], "es"))

        en_demo = "2026-12 Cumulative Security Update for Windows 11 Version 24H2 (KB5046633)"
        self.assertIn("Toplu Güvenlik Güncelleştirmesi", translate_update_title(en_demo, "tr"))
        self.assertIn("Actualización acumulativa de seguridad", translate_update_title(en_demo, "es"))
        self.assertEqual(translate_update_title("Security Update", "tr"), "Güvenlik Güncelleştirmesi")
        self.assertEqual(translate_update_title("Security Update", "es"), "Actualización de seguridad")


if __name__ == "__main__":
    unittest.main()
