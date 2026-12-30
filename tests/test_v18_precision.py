"""Comprehensive unit & headless PyQt6 tests for WhyCrash v1.8.0 Precision Diagnostics."""

from __future__ import annotations

import io
import json
import os
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from core.analyzer import Analyzer
from core.dump_scanner import DumpScanResult
from core.app_updater import (
    AppUpdateInfo,
    extract_localized_release_notes,
    fetch_latest_release,
    is_newer_version,
    parse_semver,
)
from core.boot_battery_scanner import (
    generate_demo_boot_and_battery,
    parse_boot_and_battery_payload,
)
from core.demo_data import generate_demo_dataset, generate_demo_hardware
from core.event_reader import EventRecord, _parse_event_data
from core.i18n import Translator
from core.live_telemetry import LiveTelemetryReader, LiveTelemetrySample
from core.precision_diagnostics import (
    analyze_finding_precision,
    analyze_kernel_power_41,
    analyze_whea_event,
)
from core.utils import APP_REPO_URL
from ui.app_update_dialog import AppUpdateDialog
from ui.events_tab import EventsTabWidget
from ui.hardware_tools_tab import HardwareToolsTabWidget
from ui.main_window import MainWindow

ROOT = Path(__file__).resolve().parent.parent


def _ev(
    provider: str,
    event_id: int,
    message: str = "",
    event_data: dict[str, str] | None = None,
    level: int = 1,
) -> EventRecord:
    return EventRecord(
        record_id=1,
        time_created=datetime.now(),
        log_name="System",
        provider=provider,
        event_id=event_id,
        level=level,
        message=message,
        event_data=dict(event_data) if event_data else {},
    )


class TestPrecisionDiagnostics(unittest.TestCase):
    def test_parse_event_data_sanitizes(self) -> None:
        self.assertEqual(
            _parse_event_data({" BugcheckCode ": 278, "": "skip", "PowerButtonTimestamp": None}),
            {"BugcheckCode": "278"},
        )
        self.assertEqual(_parse_event_data(None), {})

    def test_kernel_power_41_all_four_branches(self) -> None:
        # 1. Hidden BSOD
        ins_bsod = analyze_kernel_power_41(
            _ev("Microsoft-Windows-Kernel-Power", 41, event_data={"BugcheckCode": "278", "PowerButtonTimestamp": "0"})
        )
        assert ins_bsod is not None
        self.assertEqual(ins_bsod.kind, "kp41_hidden_bsod")
        self.assertEqual(ins_bsod.params["bugcheck"], "0x00000116")

        # 2. Forced power button
        ins_pbtn = analyze_kernel_power_41(
            _ev(
                "Microsoft-Windows-Kernel-Power",
                41,
                event_data={"BugcheckCode": "0", "PowerButtonTimestamp": "133790001112223333"},
            )
        )
        assert ins_pbtn is not None
        self.assertEqual(ins_pbtn.kind, "kp41_forced_power_button")

        # 3. Sleep crash
        ins_sleep = analyze_kernel_power_41(
            _ev(
                "Microsoft-Windows-Kernel-Power",
                41,
                event_data={"BugcheckCode": "0", "PowerButtonTimestamp": "0", "SleepInProgress": "4"},
            )
        )
        assert ins_sleep is not None
        self.assertEqual(ins_sleep.kind, "kp41_sleep_crash")

        # 4. Genuine sudden power loss
        ins_pwr = analyze_kernel_power_41(
            _ev(
                "Microsoft-Windows-Kernel-Power",
                41,
                event_data={"BugcheckCode": "0", "PowerButtonTimestamp": "0", "SleepInProgress": "0"},
            )
        )
        assert ins_pwr is not None
        self.assertEqual(ins_pwr.kind, "kp41_sudden_power_loss")

    def test_whea_logger_cpu_pcie_and_memory(self) -> None:
        ins_cpu = analyze_whea_event(
            _ev(
                "Microsoft-Windows-WHEA-Logger",
                18,
                "A fatal hardware error has occurred. Processor APIC ID: 12\nError Type: Cache Hierarchy Error",
                event_data={"ApicId": "12", "McaBank": "5", "ErrorType": "Cache Hierarchy Error"},
            )
        )
        assert ins_cpu is not None
        self.assertEqual(ins_cpu.kind, "whea_cpu_core")
        self.assertEqual(ins_cpu.params["apic_id"], "12")
        self.assertTrue(any("MCA Bank: 5" in c for c in ins_cpu.chips))

        ins_pcie = analyze_whea_event(
            _ev(
                "Microsoft-Windows-WHEA-Logger",
                17,
                "Component: PCI Express Root Port",
                event_data={"Component": "PCI Express Root Port", "Bus": "0x0", "Device": "0x1", "Function": "0x0"},
            )
        )
        assert ins_pcie is not None
        self.assertEqual(ins_pcie.kind, "whea_pcie")
        self.assertTrue(any("0x0:0x1:0x0" in c for c in ins_pcie.chips))

        ins_mem = analyze_whea_event(
            _ev(
                "Microsoft-Windows-WHEA-Logger",
                46,
                "Error Type: Memory Error",
                event_data={"ErrorType": "Memory Error"},
            )
        )
        assert ins_mem is not None
        self.assertEqual(ins_mem.kind, "whea_memory")


class TestBootBatteryAndPdh(unittest.TestCase):
    def test_parse_boot_and_battery_payload_laptop_and_desktop(self) -> None:
        payload = {
            "Boot": {
                "BootTime": 34200,
                "MainPathBootTime": 14800,
                "BootPostBootTime": 19400,
                "IsDegradation": True,
                "TimeCreated": "2026-12-29T08:00:00",
            },
            "Culprits": [
                {"Name": "a.exe", "FriendlyName": "Slow App", "TotalTime": 5000, "DegradationTime": 1200},
                {"Name": "b.exe", "FriendlyName": "Slowest App", "TotalTime": 9000, "DegradationTime": 4200},
                {"Name": "b.exe", "FriendlyName": "Slowest App", "TotalTime": 7000, "DegradationTime": 2000},
            ],
            "Battery": {
                "Present": True,
                "Name": "BAT0",
                "DesignCapacity": 50000,
                "FullChargeCapacity": 42500,
                "CycleCount": 140,
                "ChargePct": 88,
                "BatteryStatus": 2,
            },
            "LastWake": "USB Root Hub",
            "WakeTimers": ["Timer set by Windows Update"],
            "BiosPostMs": 8989,
        }
        extras = parse_boot_and_battery_payload(payload)
        self.assertTrue(extras.boot.available)
        self.assertTrue(extras.boot.is_degraded)
        self.assertEqual(extras.boot.boot_time_ms, 34200)
        self.assertEqual(extras.boot.bios_post_ms, 8989)
        self.assertEqual(len(extras.boot.culprits), 2)
        self.assertEqual(extras.boot.culprits[0].friendly_name, "Slowest App")
        self.assertTrue(extras.battery.present)
        self.assertEqual(extras.battery.health_pct, 85)
        self.assertEqual(extras.battery.cycle_count, 140)
        self.assertTrue(extras.battery.is_charging)
        self.assertEqual(extras.battery.last_wake_summary, "USB Root Hub")

        # Sanity bound rejects unrealistic FwPOSTTime
        bad_bios = parse_boot_and_battery_payload({"BiosPostMs": 999_999})
        self.assertIsNone(bad_bios.boot.bios_post_ms)

        from core.boot_battery_scanner import read_bios_post_time_ms

        live_bios = read_bios_post_time_ms()
        self.assertTrue(live_bios is None or (isinstance(live_bios, int) and live_bios > 0))

        # Over-design capacity clamps to 100%
        over = parse_boot_and_battery_payload(
            {"Battery": {"Present": True, "DesignCapacity": 40000, "FullChargeCapacity": 43000}}
        )
        self.assertEqual(over.battery.health_pct, 100)

        # Desktop has no battery
        desk = parse_boot_and_battery_payload({"Battery": {"Present": False}})
        self.assertFalse(desk.battery.present)

    def test_live_telemetry_pdh_fallback_and_cleanup(self) -> None:
        fake_pdh = MagicMock()
        fake_pdh.active = True
        fake_pdh.sample.return_value = (42, 2048)
        with patch("core.live_telemetry._load_nvml_dll", return_value=None), patch(
            "core.live_telemetry._PdhGpuReader", return_value=fake_pdh
        ):
            reader = LiveTelemetryReader(load_nvml=True, load_pdh=True)
            self.assertTrue(reader.has_gpu_telemetry)
            sample = reader.sample()
            self.assertEqual(sample.gpu_source, "PDH")
            self.assertEqual(sample.gpu_util_pct, 42)
            self.assertEqual(sample.gpu_vram_used_mb, 2048)
            self.assertIsNone(sample.gpu_temp_c)
            reader.close()
            fake_pdh.close.assert_called_once()


class TestExpandedKnowledgeBase(unittest.TestCase):
    def test_kb_has_95_unique_entries_and_matches_modern_crashes(self) -> None:
        kb = json.loads((ROOT / "data" / "error_kb.json").read_text(encoding="utf-8"))
        entries = kb["entries"]
        self.assertEqual(len(entries), 95)
        ids = [e["id"] for e in entries]
        self.assertEqual(len(ids), len(set(ids)))

        samples = [
            ("System", "Service Control Manager", 7000, "The vgk.sys Riot Vanguard service failed to start.", "anticheat-vanguard"),
            ("System", "Service Control Manager", 7000, "EasyAntiCheat_EOS failed to load.", "anticheat-eac"),
            ("System", "Service Control Manager", 7000, "BEDaisy.sys BattlEye error.", "anticheat-battleye"),
            ("Application", "Application Error", 1000, "Game crashed with DXGI_ERROR_DEVICE_REMOVED 0x887A0005.", "dxgi-device-removed"),
            ("System", "stornvme", 129, "Reset to device, \\Device\\RaidPort0, was issued.", "stornvme-129-reset"),
            ("System", "Service Control Manager", 7031, "The GameInput Service terminated unexpectedly.", "gameinput-service-crash"),
            ("System", "Microsoft-Windows-WHEA-Logger", 17, "PCI Express Root Port corrected error.", "whea-pcie-17"),
            ("System", "Microsoft-Windows-WHEA-Logger", 18, "Fatal CPU Cache Hierarchy error.", "whea-cpu-fatal-18"),
            ("System", "Microsoft-Windows-WHEA-Logger", 46, "Memory hardware error detected.", "whea-memory-46"),
        ]
        analyzer = Analyzer()
        for log_name, provider, eid, msg, expected_id in samples:
            ev = EventRecord(
                record_id=10,
                time_created=datetime.now(),
                log_name=log_name,
                provider=provider,
                event_id=eid,
                level=2,
                message=msg,
            )
            rep = analyzer.analyze(events=[ev], hotfixes=[], dump_result=DumpScanResult(), days=7, is_demo=True)
            matched_ids = [f.kb_entry["id"] for f in rep.findings if f.kb_entry]
            self.assertIn(expected_id, matched_ids, f"Expected KB {expected_id!r} for {msg!r}, got {matched_ids}")


class TestAppUpdater(unittest.TestCase):
    def test_semver_and_localized_notes(self) -> None:
        self.assertEqual(parse_semver("v1.8.0"), (1, 8, 0))
        self.assertTrue(is_newer_version("v1.9.0", "1.8.0"))
        self.assertTrue(is_newer_version("1.8.1", "1.8.0"))
        self.assertFalse(is_newer_version("1.8.0", "1.8.0"))
        self.assertFalse(is_newer_version("1.7.0", "1.8.0"))

        body = (
            "## Türkçe\nTR notlar\n\n---\n\n"
            "## English\nEN notes\n\n---\n\n"
            "## Español\nES notas\n\n---\n\n### SHA-256 Checksums\n..."
        )
        self.assertIn("TR notlar", extract_localized_release_notes(body, "tr"))
        self.assertNotIn("EN notes", extract_localized_release_notes(body, "tr"))
        self.assertIn("EN notes", extract_localized_release_notes(body, "en"))
        self.assertIn("ES notas", extract_localized_release_notes(body, "es"))

    def test_fetch_latest_release_demo_and_mocked_http(self) -> None:
        with patch("core.app_updater.urllib.request.urlopen") as mock_open:
            demo_info = fetch_latest_release(current_version="1.8.0", demo_mode=True)
            mock_open.assert_not_called()
            self.assertFalse(demo_info.is_update_available)

        payload = json.dumps({
            "tag_name": "v2.0.0",
            "name": "WhyCrash v2.0.0",
            "html_url": "https://evil.example/fake",
            "published_at": "2027-01-15T12:00:00Z",
            "body": "## English\nBig release!",
            "assets": [{"name": "WhyCrash.exe", "size": 45000000}],
        }).encode("utf-8")
        mock_resp = MagicMock()
        mock_resp.__enter__.return_value = io.BytesIO(payload)
        with patch("core.app_updater.urllib.request.urlopen", return_value=mock_resp):
            info = fetch_latest_release(current_version="1.8.0", demo_mode=False)
            self.assertTrue(info.is_update_available)
            self.assertEqual(info.latest_version, "2.0.0")
            # Untrusted URL must fall back to official GitHub releases URL
            self.assertTrue(info.release_url.startswith(APP_REPO_URL))
            self.assertEqual(len(info.assets), 1)


class TestV18UI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def test_events_tab_precision_box_renders_for_demo_kp41(self) -> None:
        tr = Translator("tr")
        tab = EventsTabWidget(tr, "dark")
        try:
            events, hotfixes, dumps = generate_demo_dataset(days=7)
            rep = Analyzer().analyze(events=events, hotfixes=hotfixes, dump_result=dumps, days=7, is_demo=True)
            tab.set_report(rep)
            kp41 = next(f for f in rep.findings if f.group.event_id == 41)
            ins = analyze_finding_precision(kp41)
            assert ins is not None
            tab._show_event_detail(kp41)
            self.assertFalse(tab.evt_precision_box.isHidden())
            self.assertIn("0x00000116", tab.evt_precision_title.text())
        finally:
            tab.close()

    def test_hardware_tab_boot_battery_card_and_pdh_display(self) -> None:
        tr = Translator("tr")
        tab = HardwareToolsTabWidget(tr, "dark")
        try:
            tab.set_data(generate_demo_hardware(), is_demo=True)
            tab.set_boot_battery_data(generate_demo_boot_and_battery())
            self.assertIn("34.2 sn", tab.boot_val_lbl.text())
            self.assertFalse(tab.boot_pill_bios.isHidden())
            self.assertIn("BIOS POST (Donanım): 8.9 sn", tab.boot_pill_bios.text())
            self.assertIn("Windows Ana: 14.8 sn", tab.boot_pill_main.text())
            self.assertIn("Açılış Sonrası (Uygulamalar): 19.4 sn", tab.boot_pill_post.text())
            self.assertEqual(tab.boot_val_lbl.toolTip(), "")
            self.assertIn("87", tab.bat_val_lbl.text())
            self.assertIn("USB Root Hub", tab.wake_val_lbl.text())
            self.assertFalse(hasattr(tab, "startup_subtabs"))
            self.assertTrue(hasattr(tab, "startup_table"))

            pdh_sample = LiveTelemetrySample(
                cpu_pct=22.5,
                ram_pct=50.0,
                ram_used_bytes=8 * 1024**3,
                ram_total_bytes=16 * 1024**3,
                gpu_name="AMD Radeon RX 7800 XT",
                gpu_temp_c=None,
                gpu_util_pct=38,
                gpu_vram_used_mb=3200,
                gpu_vram_total_mb=None,
                gpu_source="PDH",
            )
            tab._render_live_sample(pdh_sample)
            self.assertIn("38%", tab.live_gpu_v.text())
            self.assertIn("PDH", tab.live_gpu_sub.text())
        finally:
            tab.shutdown()
            tab.close()

    def test_app_update_dialog_and_main_window_button(self) -> None:
        info = AppUpdateInfo(
            current_version="1.8.0",
            latest_version="1.9.0",
            is_update_available=True,
            release_name="WhyCrash v1.9.0",
            release_url=f"{APP_REPO_URL}/releases/tag/v1.9.0",
            published_at="2027-01-10",
            notes_markdown="## Türkçe\nYeni TR özellik\n\n---\n\n## English\nNew EN feature\n\n---\n\n## Español\nNueva función ES",
            assets=[{"name": "WhyCrash.exe", "size": 46000000}],
        )
        for lang, expected in (("en", "New EN feature"), ("tr", "Yeni TR özellik"), ("es", "Nueva función ES")):
            tr = Translator(lang)
            for theme in ("dark", "light"):
                dlg = AppUpdateDialog(tr, theme=theme, is_demo=True, auto_check=False)
                try:
                    dlg.apply_update_info(info)
                    self.assertFalse(dlg.status_banner.isHidden())
                    self.assertIn("1.9.0", dlg.status_banner.text())
                    self.assertIn(expected, dlg.notes_browser.toPlainText())
                    self.assertFalse(dlg.notes_header_lbl.isHidden())
                    self.assertIn("1.9.0", dlg.notes_header_lbl.text())
                    self.assertIn("Segoe UI", dlg.notes_browser.font().family())
                    self.assertFalse(dlg.assets_lbl.isHidden())
                finally:
                    dlg.close()

        win = MainWindow(Translator("tr"), demo=True, auto_scan=False)
        try:
            self.assertTrue(bool(win.check_update_btn.text().strip()))
        finally:
            win.close()

    def test_events_chip_separator_and_wake_timer_cleanup(self) -> None:
        from core.boot_battery_scanner import _parse_wake_timers_output

        raw_en = (
            "Timer set by [PROCESS] \\Device\\HarddiskVolume4\\Windows\\System32\\svchost.exe (SystemEventsBroker) "
            "expires at 03:00:00 on 2026-12-30.\n"
            "  Reason: Windows will execute 'NT TASK\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan' scheduled task."
        )
        parsed = _parse_wake_timers_output(raw_en)
        self.assertEqual(len(parsed), 1)
        self.assertIn("svchost.exe", parsed[0])
        self.assertIn("UpdateOrchestrator\\Schedule Scan", parsed[0])
        self.assertNotIn("HarddiskVolume4", parsed[0])

        raw_tr = (
            "Zamanlayıcı ayarlayan [PROCESS] \\Device\\HarddiskVolume4\\Windows\\System32\\UsoClient.exe\n"
            "  Neden: 'NT TASK\\Microsoft\\Windows\\WindowsUpdate\\Scheduled Start' görevi."
        )
        parsed_tr = _parse_wake_timers_output(raw_tr)
        self.assertEqual(len(parsed_tr), 1)
        self.assertIn("UsoClient.exe", parsed_tr[0])
        self.assertNotIn("HarddiskVolume4", parsed_tr[0])

        tr = Translator("tr")
        tab = EventsTabWidget(tr, "dark")
        try:
            events, hotfixes, dumps = generate_demo_dataset(days=7)
            rep = Analyzer().analyze(events=events, hotfixes=hotfixes, dump_result=dumps, days=7, is_demo=True)
            kp41 = next(f for f in rep.findings if f.group.event_id == 41)
            tab._show_event_detail(kp41)
            self.assertIn("·", tab.evt_precision_chips.text())
        finally:
            tab.close()

    def test_kernel_scanner_and_hardware_subtab(self) -> None:
        from core.boot_battery_scanner import BootPerformanceInfo, SystemDiagnosticsExtras
        from core.kernel_scanner import (
            _detect_risk_flag,
            build_virustotal_url,
            classify_kernel_driver,
            compute_file_sha256,
            enumerate_loaded_kernel_modules,
            generate_demo_kernel_drivers,
            resolve_driver_image_path,
            scan_running_kernel_drivers,
            verify_driver_signature,
        )

        self.assertTrue(resolve_driver_image_path(r"\SystemRoot\System32\drivers\ntfs.sys").lower().endswith(r"\system32\drivers\ntfs.sys"))
        self.assertTrue(resolve_driver_image_path(r"\??\C:\Program Files\Riot Vanguard\vgk.sys").lower().endswith(r"\riot vanguard\vgk.sys"))

        cat, pub, _desc, is_ms = classify_kernel_driver("vgk.sys", "", "", "vgk", "")
        self.assertEqual(cat, "anticheat")
        self.assertFalse(is_ms)
        self.assertIn("Riot", pub)

        cat_hw, _pub_hw, _d_hw, is_ms_hw = classify_kernel_driver("custom_gpu.sys", "NVIDIA Corporation", "", "nvcustom", "")
        self.assertEqual(cat_hw, "driver_hw")
        self.assertFalse(is_ms_hw)

        cat_ms, _pub_ms, _desc_ms, is_ms2 = classify_kernel_driver(
            "ntfs.sys", "Microsoft Corporation", "NTFS", "Ntfs", r"C:\Windows\System32\drivers\ntfs.sys"
        )
        self.assertEqual(cat_ms, "microsoft")
        self.assertTrue(is_ms2)

        self.assertEqual(_detect_risk_flag(r"C:\Users\demo\AppData\Local\Temp\loader.sys", "Unknown", False, True), "unusual_path")
        self.assertEqual(_detect_risk_flag(r"C:\ProgramData\ghost.sys", "Unknown", False, False), "missing_file")
        self.assertEqual(_detect_risk_flag(r"C:\Users\demo\AppData\Local\Temp\x.sys", "Microsoft Corporation", True, True), "")

        # Verify Layer 1 (cross-view), Layer 2 (signature), Layer 3 (SHA-256 & VT URL)
        loaded_mods = enumerate_loaded_kernel_modules()
        self.assertIsInstance(loaded_mods, list)
        self.assertGreater(len(loaded_mods), 0)
        self.assertFalse(any(fn.lower().startswith("dump_") for fn, _ in loaded_mods))

        self.assertEqual(verify_driver_signature(r"C:\nonexistent\fake_driver.sys"), "unchecked")
        ntfs_path = resolve_driver_image_path(r"\SystemRoot\System32\drivers\ntfs.sys")
        if ntfs_path and os.path.isfile(ntfs_path):
            self.assertEqual(verify_driver_signature(ntfs_path), "signed")
            digest = compute_file_sha256(ntfs_path)
            self.assertEqual(len(digest), 64)
            self.assertTrue(build_virustotal_url(digest).startswith("https://www.virustotal.com/gui/file/"))
        self.assertEqual(build_virustotal_url("not-a-hash"), "")

        live_drivers = scan_running_kernel_drivers()
        self.assertIsInstance(live_drivers, list)
        self.assertGreater(len(live_drivers), 0)
        for core_name in ("ntfs.sys", "beep.sys", "wof.sys"):
            match = [d for d in live_drivers if d.file_name.lower() == core_name]
            for d in match:
                self.assertTrue(d.is_microsoft, f"{d.file_name} leaked as non-Microsoft!")

        # Verify dedicated KernelDriversTabWidget KPIs (5), columns (7), alerts filter, hash/VT buttons, and Events jump
        from ui.kernel_tab import KernelDriversTabWidget

        tr = Translator("tr")
        ktab = KernelDriversTabWidget(tr, "dark")
        emitted: list[str] = []
        ktab.search_events_requested.connect(emitted.append)
        try:
            self.assertFalse(ktab.kernel_table.wordWrap())
            self.assertEqual(ktab.kernel_table.columnCount(), 7)
            self.assertIn("sa", ktab._format_uptime(12900))
            self.assertIn("g", ktab._format_uptime(136800))
            demo_drivers = generate_demo_kernel_drivers()
            ktab.set_drivers(demo_drivers)
            tp_count = sum(1 for d in demo_drivers if not d.is_microsoft)
            ac_count = sum(1 for d in demo_drivers if d.category == "anticheat")
            lol_count = sum(1 for d in demo_drivers if d.is_loldriver)
            self.assertEqual(ktab.kpi_tp_val.text(), str(tp_count))
            self.assertEqual(ktab.kpi_ac_val.text(), str(ac_count))
            self.assertEqual(ktab.kpi_alerts_val.text(), "0")
            self.assertEqual(ktab.kpi_lol_val.text(), str(lol_count))
            self.assertEqual(ktab.kpi_total_val.text(), str(len(demo_drivers)))
            self.assertTrue(ktab.hide_ms_chk.isChecked())
            self.assertEqual(ktab.kernel_table.rowCount(), tp_count)

            # Selecting "alerts" shows BYOVD / LOLDrivers demo row (RTCore64.sys)
            alerts_idx = ktab.category_combo.findData("alerts")
            ktab.category_combo.setCurrentIndex(alerts_idx)
            self.assertEqual(ktab.kernel_table.rowCount(), lol_count)
            self.assertIn("RTCore64.sys", ktab.kernel_table.item(0, 0).text())

            # Selecting "microsoft" category displays Microsoft drivers even while hide_ms_chk is checked
            ms_idx = ktab.category_combo.findData("microsoft")
            ktab.category_combo.setCurrentIndex(ms_idx)
            ms_count = sum(1 for d in demo_drivers if d.is_microsoft)
            self.assertEqual(ktab.kernel_table.rowCount(), ms_count)

            # Reset category to all and uncheck hide_ms
            ktab.category_combo.setCurrentIndex(0)
            ktab.hide_ms_chk.setChecked(False)
            self.assertEqual(ktab.kernel_table.rowCount(), len(demo_drivers))

            ktab.search_edit.setText("vgk")
            self.assertEqual(ktab.kernel_table.rowCount(), 1)
            self.assertEqual(ktab.kernel_table.item(0, 0).text(), "vgk.sys")
            self.assertEqual(ktab.kernel_table.item(0, 2).text(), "Geçerli")
            ktab.kernel_table.selectRow(0)
            self.assertIn("vgk.sys", ktab.detail_title_lbl.text())
            self.assertTrue(ktab.open_loc_btn.isEnabled())
            self.assertTrue(ktab.copy_sha256_btn.isEnabled())
            self.assertTrue(ktab.virustotal_btn.isEnabled())
            ktab.search_evts_btn.click()
            self.assertEqual(emitted, ["vgk.sys"])

            for lang in ("en", "tr", "es"):
                ktab._tr = Translator(lang)
                ktab.retranslate_ui()
                for theme in ("dark", "light"):
                    ktab.apply_theme(theme)
        finally:
            ktab.shutdown()
            ktab.close()

        # Verify dynamic boot explanation strip on HardwareToolsTabWidget across 4 cases & 3 languages
        htab = HardwareToolsTabWidget(tr, "dark")
        try:
            slow_extras = SystemDiagnosticsExtras(
                boot=BootPerformanceInfo(
                    boot_time_ms=100300, main_path_ms=37000, post_boot_ms=63300, bios_post_ms=8989, available=True
                )
            )
            htab.set_boot_battery_data(slow_extras)
            self.assertIn("100.3 sn", htab.boot_val_lbl.text())
            self.assertIn("#f87171", htab.boot_val_lbl.styleSheet().lower())
            self.assertFalse(htab.boot_explain_lbl.isHidden())
            self.assertIn("siyah ekranda bekleme", htab.boot_explain_lbl.text())

            # Fast boot
            fast_extras = SystemDiagnosticsExtras(
                boot=BootPerformanceInfo(
                    boot_time_ms=26500, main_path_ms=14000, post_boot_ms=12500, bios_post_ms=6200, available=True
                )
            )
            htab.set_boot_battery_data(fast_extras)
            self.assertIn("hızlı", htab.boot_explain_lbl.text())

            # Core heavy without BIOS POST
            core_extras = SystemDiagnosticsExtras(
                boot=BootPerformanceInfo(
                    boot_time_ms=70000, main_path_ms=52000, post_boot_ms=18000, bios_post_ms=None, available=True
                )
            )
            htab.set_boot_battery_data(core_extras)
            self.assertIn("Windows Ana", htab.boot_explain_lbl.text())
            self.assertNotIn("BIOS POST", htab.boot_explain_lbl.text())

            for lang in ("en", "tr", "es"):
                htab._tr = Translator(lang)
                htab.retranslate_ui()
                htab.set_boot_battery_data(slow_extras)
                self.assertFalse(htab.boot_explain_lbl.isHidden())
        finally:
            htab.shutdown()
            htab.close()

    def test_unregistered_microsoft_spoofing_guard(self) -> None:
        from core.kernel_scanner import scan_running_kernel_drivers

        fake_modules = [
            ("win32k.sys", r"C:\Windows\System32\win32k.sys"),
            ("fake_ms.sys", r"C:\Users\demo\AppData\Local\Temp\fake_ms.sys"),
            ("tampered_ms.sys", r"C:\Windows\System32\drivers\tampered_ms.sys"),
        ]

        def _fake_sig(path: str) -> str:
            low = path.lower()
            if low.endswith("win32k.sys"):
                return "signed"
            if low.endswith("fake_ms.sys"):
                return "unsigned"
            return "invalid"

        with (
            patch("core.kernel_scanner._enumerate_active_driver_services", return_value=[("Ntfs", "NTFS")]),
            patch(
                "core.kernel_scanner._read_service_registry",
                return_value=(r"\SystemRoot\System32\drivers\ntfs.sys", "boot", "NTFS"),
            ),
            patch("core.kernel_scanner.enumerate_loaded_kernel_modules", return_value=fake_modules),
            patch("core.kernel_scanner.read_pe_version_info", return_value=("Microsoft Corporation", "Windows Driver")),
            patch("core.kernel_scanner.os.path.isfile", return_value=True),
            patch("core.kernel_scanner.verify_driver_signature", side_effect=_fake_sig),
        ):
            results = scan_running_kernel_drivers(verify_signatures=True)

        by_name = {d.file_name.lower(): d for d in results}
        self.assertNotIn("win32k.sys", by_name)
        self.assertIn("fake_ms.sys", by_name)
        self.assertIn("tampered_ms.sys", by_name)

        fake_ms = by_name["fake_ms.sys"]
        self.assertTrue(fake_ms.is_unregistered)
        self.assertFalse(fake_ms.is_microsoft)
        self.assertEqual(fake_ms.risk_flag, "unregistered_module")
        self.assertEqual(fake_ms.signature_status, "unsigned")

        tampered_ms = by_name["tampered_ms.sys"]
        self.assertTrue(tampered_ms.is_unregistered)
        self.assertFalse(tampered_ms.is_microsoft)
        self.assertEqual(tampered_ms.risk_flag, "unregistered_module")
        self.assertEqual(tampered_ms.signature_status, "invalid")


if __name__ == "__main__":
    unittest.main()
