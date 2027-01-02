"""Tests for WhyCrash v1.4.0 live telemetry, startup conflict detector, extended hardware scanner, and tab UI."""

from __future__ import annotations

import os
import sys
import unittest
from unittest.mock import patch

from core.demo_data import generate_demo_hardware
from core.hardware_scanner import (
    DiskHealthInfo,
    HardwareScanResult,
    SystemHardwareInfo,
    _classify_xmp_expo,
    _map_smbios_ram_type,
    _parse_crash_dump_mode,
    _parse_pagefile_mode,
    _probe_acpi_iommu,
    _probe_code_integrity,
    _probe_tpm_tbs,
    _read_security_stability_registry,
    _resolve_security_flags,
    evaluate_anticheat_readiness,
    format_disk_tbw,
    format_hardware_summary,
    parse_ata_smart_data,
    parse_nvme_health_log,
    read_ata_smart_data,
    read_nvme_health_log,
    scan_disks_only,
    scan_hardware,
)
from core.live_telemetry import LiveTelemetryReader, _NvmlMemory, _NvmlUtilization
from core.startup_scanner import (
    StartupItem,
    detect_conflicts,
    generate_demo_conflicts,
    generate_demo_startup_items,
    scan_startup_items,
)


class _FakeNvmlDll:
    """Minimal fake nvml.dll implementing the v2 ctypes contract."""

    def __init__(self) -> None:
        self.shutdown_called = False

    def nvmlInit_v2(self) -> int:
        return 0

    def nvmlDeviceGetHandleByIndex_v2(self, index: int, handle_ptr) -> int:
        if index != 0:
            return 1
        handle_ptr._obj.value = 0x1234
        return 0

    def nvmlDeviceGetName(self, _handle, buf, _length: int) -> int:
        buf.value = b"NVIDIA GeForce RTX 4080"
        return 0

    def nvmlDeviceGetTemperature(self, _handle, _sensor: int, out_ptr) -> int:
        out_ptr._obj.value = 63
        return 0

    def nvmlDeviceGetUtilizationRates(self, _handle, out_ptr) -> int:
        struct = out_ptr._obj
        assert isinstance(struct, _NvmlUtilization)
        struct.gpu = 71
        struct.memory = 44
        return 0

    def nvmlDeviceGetMemoryInfo(self, _handle, out_ptr) -> int:
        struct = out_ptr._obj
        assert isinstance(struct, _NvmlMemory)
        mib = 1024 * 1024
        struct.total = 16384 * mib
        struct.used = 6144 * mib
        struct.free = 10240 * mib
        return 0

    def nvmlShutdown(self) -> int:
        self.shutdown_called = True
        return 0


class TestLiveTelemetry(unittest.TestCase):
    def test_live_cpu_ram_and_no_fake_cpu_temp(self) -> None:
        with LiveTelemetryReader(load_nvml=False) as reader:
            s = reader.sample()
            self.assertGreaterEqual(s.cpu_pct, 0.0)
            self.assertLessEqual(s.cpu_pct, 100.0)
            self.assertIsNone(s.cpu_temp_c)
            if sys.platform == "win32":
                self.assertGreater(s.ram_total_bytes, 0)
                self.assertGreaterEqual(s.ram_pct, 0.0)
                self.assertLessEqual(s.ram_pct, 100.0)
            self.assertFalse(reader.has_gpu_telemetry)
            self.assertEqual(s.gpu_name, "")
            self.assertIsNone(s.gpu_temp_c)

    def test_mocked_nvml_reads_metrics_and_shuts_down(self) -> None:
        fake_dll = _FakeNvmlDll()
        with patch("core.live_telemetry._load_nvml_dll", return_value=fake_dll):
            reader = LiveTelemetryReader(load_nvml=True)
            self.assertTrue(reader.has_gpu_telemetry)
            sample = reader.sample()
            self.assertEqual(sample.gpu_name, "NVIDIA GeForce RTX 4080")
            self.assertEqual(sample.gpu_temp_c, 63)
            self.assertEqual(sample.gpu_util_pct, 71)
            self.assertEqual(sample.gpu_vram_used_mb, 6144)
            self.assertEqual(sample.gpu_vram_total_mb, 16384)
            self.assertIsNone(sample.cpu_temp_c)
            reader.close()
            self.assertTrue(fake_dll.shutdown_called)
            # Calling close twice is safe
            reader.close()

    def test_missing_nvml_gracefully_returns_none_gpu(self) -> None:
        with patch("core.live_telemetry._load_nvml_dll", return_value=None):
            with LiveTelemetryReader(load_nvml=True, load_pdh=False) as reader:
                self.assertFalse(reader.has_gpu_telemetry)
                s = reader.sample()
                self.assertIsNone(s.gpu_temp_c)
                self.assertIsNone(s.gpu_util_pct)
                self.assertIsNone(s.gpu_vram_used_mb)
                self.assertIsNone(s.gpu_vram_total_mb)

    def test_demo_sample_waves(self) -> None:
        reader = LiveTelemetryReader(load_nvml=False)
        s0 = reader.demo_sample(step=0)
        s1 = reader.demo_sample(step=8)
        self.assertNotEqual(s0.cpu_pct, s1.cpu_pct)
        self.assertTrue(0.0 <= s0.cpu_pct <= 100.0)
        self.assertTrue(0.0 <= s0.ram_pct <= 100.0)
        self.assertIsNotNone(s0.gpu_temp_c)
        self.assertIsNotNone(s0.gpu_util_pct)
        self.assertIsNone(s0.cpu_temp_c)


class TestStartupScannerAndConflicts(unittest.TestCase):
    def test_scan_startup_items_runs_fast_without_error(self) -> None:
        items = scan_startup_items()
        self.assertIsInstance(items, list)
        for it in items:
            self.assertIsInstance(it, StartupItem)
            self.assertIn(it.scope, ("User", "Machine"))

    def test_detect_multiple_overlays(self) -> None:
        findings = detect_conflicts(
            startup_items=[],
            running_procs=["explorer.exe", "nvidia overlay.exe", "rtss.exe", "overwolf.exe"],
        )
        ids = {f.conflict_id for f in findings}
        self.assertIn("multiple_overlays", ids)
        ov = next(f for f in findings if f.conflict_id == "multiple_overlays")
        self.assertEqual(ov.severity, "warning")
        for lang in ("en", "tr", "es"):
            self.assertTrue(ov.title.get(lang))
            self.assertTrue(ov.detail.get(lang))

    def test_nvcontainer_and_plain_discord_do_not_trigger_overlay_false_positive(self) -> None:
        findings = detect_conflicts(
            startup_items=[
                StartupItem(name="Discord", command=r'"C:\Users\u\AppData\Local\Discord\Update.exe" --processStart Discord.exe', location=r"HKCU\...\Run", scope="User"),
                StartupItem(name="NVIDIA", command=r'"C:\Program Files\NVIDIA Corporation\NvContainer\nvcontainer.exe"', location=r"HKLM\...\Run", scope="Machine"),
            ],
            running_procs=["explorer.exe", "discord.exe", "nvcontainer.exe", "msiafterburner.exe"],
        )
        ids = {f.conflict_id for f in findings}
        self.assertNotIn("multiple_overlays", ids)

    def test_detect_anticheat_plus_tuning_warning(self) -> None:
        startup = [
            StartupItem("Riot Vanguard", r'"C:\Program Files\Riot Vanguard\vgtray.exe"', r"HKLM\...\Run", "Machine"),
            StartupItem("Corsair iCUE", r'"C:\Program Files\Corsair\iCUE.exe"', r"HKLM\...\Run", "Machine"),
        ]
        findings = detect_conflicts(startup_items=startup, running_procs=["explorer.exe"])
        ids = {f.conflict_id for f in findings}
        self.assertIn("anticheat_tuning_conflict", ids)
        f = next(f for f in findings if f.conflict_id == "anticheat_tuning_conflict")
        self.assertEqual(f.severity, "warning")

    def test_detect_anticheat_alone_is_info(self) -> None:
        findings = detect_conflicts(startup_items=[], running_procs=["faceitclient.exe"])
        ids = {f.conflict_id for f in findings}
        self.assertIn("anticheat_kernel_note", ids)
        f = next(f for f in findings if f.conflict_id == "anticheat_kernel_note")
        self.assertEqual(f.severity, "info")

    def test_detect_multiple_antivirus(self) -> None:
        findings = detect_conflicts(startup_items=[], running_procs=["avp.exe", "bdagent.exe"])
        ids = {f.conflict_id for f in findings}
        self.assertIn("multiple_antivirus", ids)

    def test_clean_system_has_no_conflicts(self) -> None:
        findings = detect_conflicts(
            startup_items=[StartupItem("OneDrive", "OneDrive.exe", r"HKCU\...\Run", "User")],
            running_procs=["explorer.exe", "svchost.exe", "notepad.exe"],
        )
        self.assertEqual(findings, [])

    def test_demo_startup_helpers(self) -> None:
        items = generate_demo_startup_items()
        conflicts = generate_demo_conflicts()
        self.assertGreaterEqual(len(items), 4)
        self.assertGreaterEqual(len(conflicts), 2)


class TestExtendedHardwareScanner(unittest.TestCase):
    def test_smbios_ram_type_mapping(self) -> None:
        self.assertEqual(_map_smbios_ram_type(24), "DDR3")
        self.assertEqual(_map_smbios_ram_type(26), "DDR4")
        self.assertEqual(_map_smbios_ram_type(34), "DDR5")
        self.assertEqual(_map_smbios_ram_type(None), "")

    def test_xmp_expo_classification(self) -> None:
        self.assertEqual(_classify_xmp_expo("DDR4", 3200, 3200, 1350), "active")
        self.assertEqual(_classify_xmp_expo("DDR4", 2133, 3200, 1200), "jedec")
        self.assertEqual(_classify_xmp_expo("DDR4", 2666, 2666, 1200), "jedec")
        self.assertEqual(_classify_xmp_expo("DDR5", 6000, 6000, 1350), "active")
        self.assertEqual(_classify_xmp_expo("DDR5", 5200, 5200, 1250), "active")
        self.assertEqual(_classify_xmp_expo("DDR5", 4800, 4800, 1100), "jedec")
        self.assertEqual(_classify_xmp_expo("", None, None, None), "unknown")

    def test_pagefile_and_crashdump_parsers(self) -> None:
        self.assertEqual(_parse_pagefile_mode([r"?:\pagefile.sys"]), "system_managed")
        self.assertEqual(_parse_pagefile_mode([r"C:\pagefile.sys 0 0"]), "system_managed")
        self.assertEqual(_parse_pagefile_mode([r"C:\pagefile.sys 4096 8192"]), "custom")
        self.assertEqual(_parse_pagefile_mode([]), "disabled")
        self.assertEqual(_parse_pagefile_mode([""]), "disabled")
        self.assertEqual(_parse_pagefile_mode(None), "unknown")

        self.assertEqual(_parse_crash_dump_mode(0), "disabled")
        self.assertEqual(_parse_crash_dump_mode(1), "complete")
        self.assertEqual(_parse_crash_dump_mode(2), "kernel")
        self.assertEqual(_parse_crash_dump_mode(3), "minidump")
        self.assertEqual(_parse_crash_dump_mode(7), "automatic")
        self.assertEqual(_parse_crash_dump_mode(99), "unknown")

    def test_security_registry_mocked(self) -> None:
        fake_map = {
            (r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled"): 1,
            (r"SYSTEM\CurrentControlSet\Control\Session Manager\Power", "HiberbootEnabled"): 0,
            (r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode"): 2,
            (r"SYSTEM\CurrentControlSet\Control\CrashControl", "CrashDumpEnabled"): 3,
            (r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "PagingFiles"): [r"?:\pagefile.sys"],
            (r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity"): 1,
            (
                r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
                "Enabled",
            ): 1,
        }
        with patch("core.hardware_scanner._read_reg_value", side_effect=lambda k, n: fake_map.get((k, n))):
            res = _read_security_stability_registry()
        self.assertEqual(res["secure_boot"], "enabled")
        self.assertIs(res["fast_startup"], False)
        self.assertIs(res["hags_enabled"], True)
        self.assertEqual(res["crash_dump_mode"], "minidump")
        self.assertEqual(res["pagefile_mode"], "system_managed")
        self.assertIs(res["vbs_enabled"], True)
        self.assertIs(res["hvci_enabled"], True)

    def test_probe_code_integrity_and_acpi_iommu_run_safely(self) -> None:
        ci = _probe_code_integrity()
        self.assertIn("hvci_running", ci)
        self.assertIn("test_signing", ci)
        self.assertIn(ci["hvci_running"], (True, False, None))
        self.assertIn(ci["test_signing"], (True, False, None))

        iommu_ok, iommu_src = _probe_acpi_iommu()
        self.assertIn(iommu_ok, (True, False, None))
        self.assertIsInstance(iommu_src, str)

    def test_resolve_security_flags_precedence_and_iommu(self) -> None:
        # DeviceGuard VbsStatus=0 overrides stale registry VBS=1
        r1 = _resolve_security_flags(
            sec_reg={"vbs_enabled": True, "hvci_enabled": True},
            dg_raw={"VbsStatus": 0, "ServicesRunning": [0], "AvailableProps": [1, 5, 7]},
            ci_probe={"hvci_running": False, "test_signing": False},
            acpi_iommu=(False, ""),
        )
        self.assertIs(r1["vbs_enabled"], False)
        self.assertIs(r1["hvci_enabled"], False)
        self.assertIs(r1["dma_protection_enabled"], False)
        self.assertIs(r1["iommu_enabled"], False)
        self.assertEqual(r1["iommu_source"], "")
        self.assertIs(r1["test_signing_enabled"], False)

        # DeviceGuard VbsStatus=2 + ServicesRunning=[2] + AvailableProps=[3] + DMAR
        r2 = _resolve_security_flags(
            sec_reg={"vbs_enabled": None, "hvci_enabled": None},
            dg_raw={"VbsStatus": 2, "ServicesRunning": 2, "AvailableProps": 3},
            ci_probe={"hvci_running": True, "test_signing": True},
            acpi_iommu=(True, "DMAR"),
        )
        self.assertIs(r2["vbs_enabled"], True)
        self.assertIs(r2["hvci_enabled"], True)
        self.assertIs(r2["dma_protection_enabled"], True)
        self.assertIs(r2["iommu_enabled"], True)
        self.assertEqual(r2["iommu_source"], "DMAR+DMA")
        self.assertIs(r2["test_signing_enabled"], True)

        # IVRS only (no DMA prop reported)
        r3 = _resolve_security_flags(
            sec_reg={"vbs_enabled": None, "hvci_enabled": True},
            dg_raw=None,
            ci_probe={"hvci_running": None, "test_signing": None},
            acpi_iommu=(True, "IVRS"),
        )
        self.assertIs(r3["hvci_enabled"], True)
        self.assertIs(r3["iommu_enabled"], True)
        self.assertEqual(r3["iommu_source"], "IVRS")

    def test_evaluate_anticheat_readiness_matrix(self) -> None:
        all_ok = SystemHardwareInfo(
            tpm_status="enabled",
            tpm_version="2.0",
            secure_boot="enabled",
            vbs_enabled=True,
            hvci_enabled=True,
            iommu_enabled=True,
            test_signing_enabled=False,
        )
        res_ok = evaluate_anticheat_readiness(all_ok)
        self.assertEqual(res_ok["passed"], 5)
        self.assertEqual(res_ok["known"], 5)
        self.assertTrue(res_ok["ready"])
        self.assertFalse(res_ok["test_signing_blocker"])

        # TPM 1.2 fails TPM 2.0 requirement
        tpm12 = SystemHardwareInfo(
            tpm_status="enabled",
            tpm_version="1.2",
            secure_boot="enabled",
            vbs_enabled=True,
            hvci_enabled=True,
            iommu_enabled=True,
            test_signing_enabled=False,
        )
        res_12 = evaluate_anticheat_readiness(tpm12)
        self.assertEqual(res_12["passed"], 4)
        self.assertFalse(res_12["checks"]["tpm"])
        self.assertFalse(res_12["ready"])

        # Test Signing blocks readiness even with 5/5
        ts_on = SystemHardwareInfo(
            tpm_status="enabled",
            tpm_version="2.0",
            secure_boot="enabled",
            vbs_enabled=True,
            hvci_enabled=True,
            iommu_enabled=True,
            test_signing_enabled=True,
        )
        res_ts = evaluate_anticheat_readiness(ts_on)
        self.assertEqual(res_ts["passed"], 5)
        self.assertTrue(res_ts["test_signing_blocker"])
        self.assertFalse(res_ts["ready"])

        # Partial
        part = SystemHardwareInfo(
            tpm_status="enabled",
            tpm_version="2.0",
            secure_boot="disabled",
            vbs_enabled=False,
            hvci_enabled=None,
            iommu_enabled=False,
        )
        res_p = evaluate_anticheat_readiness(part)
        self.assertEqual(res_p["passed"], 1)
        self.assertEqual(res_p["known"], 4)
        self.assertFalse(res_p["ready"])

    def test_probe_tpm_tbs_runs_safely(self) -> None:
        status, ver = _probe_tpm_tbs()
        self.assertIn(status, ("enabled", "disabled", "unknown"))
        self.assertIsInstance(ver, str)

    def test_format_hardware_summary_includes_extended_fields(self) -> None:
        hw = HardwareScanResult(
            system=SystemHardwareInfo(
                cpu_name="AMD Ryzen 7 7800X3D",
                cpu_cores=8,
                cpu_logical=16,
                ram_total_bytes=32 * 1024**3,
                ram_sticks=2,
                ram_type="DDR5",
                ram_configured_speed_mhz=6000,
                ram_rated_speed_mhz=6000,
                ram_voltage_mv=1350,
                ram_xmp_expo_status="active",
                tpm_status="enabled",
                tpm_version="2.0",
                secure_boot="enabled",
                hvci_enabled=True,
                iommu_enabled=True,
                iommu_source="DMAR+DMA",
                test_signing_enabled=True,
                pagefile_mode="disabled",
                crash_dump_mode="minidump",
            )
        )
        txt = format_hardware_summary(hw, anonymize=True)
        self.assertIn("DDR5", txt)
        self.assertIn("6000 MHz", txt)
        self.assertIn("XMP/EXPO=active", txt)
        self.assertIn("TPM=v2.0", txt)
        self.assertIn("HVCI=on", txt)
        self.assertIn("IOMMU=on (DMAR+DMA)", txt)
        self.assertIn("TestSigning=ON", txt)
        self.assertIn("Pagefile=disabled", txt)


class TestHardwareToolsTabUI(unittest.TestCase):
    def test_tab_sparklines_badges_startup_and_repair_flow(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication, QMessageBox

        from core.i18n import Translator
        from ui.hardware_tools_tab import HardwareToolsTabWidget

        app = QApplication.instance() or QApplication([])
        tr = Translator("en")
        tab = HardwareToolsTabWidget(tr, theme="dark")

        hw = generate_demo_hardware()
        hw.system.ram_type = "DDR5"
        hw.system.ram_configured_speed_mhz = 6000
        hw.system.ram_rated_speed_mhz = 6000
        hw.system.ram_voltage_mv = 1350
        hw.system.ram_xmp_expo_status = "active"
        hw.system.tpm_status = "enabled"
        hw.system.tpm_version = "2.0"
        hw.system.secure_boot = "enabled"
        hw.system.vbs_enabled = True
        hw.system.fast_startup = False
        hw.system.hags_enabled = True
        hw.system.pagefile_mode = "disabled"
        hw.system.crash_dump_mode = "disabled"

        tab.set_data(hw, is_demo=True)
        tab.show()
        app.processEvents()

        # Live timer starts when visible and populates sparklines
        self.assertTrue(tab._telemetry_timer.isActive())
        self.assertGreaterEqual(len(tab.cpu_spark.values), 1)
        self.assertGreaterEqual(len(tab.ram_spark.values), 1)
        self.assertGreaterEqual(len(tab.gpu_spark.values), 1)

        # Hiding tab stops live polling timer (zero overhead on other tabs)
        tab.hide()
        app.processEvents()
        self.assertFalse(tab._telemetry_timer.isActive())

        # Verify RAM DDR/XMP badge and disabled Pagefile/CrashDump warning badges
        self.assertIn("DDR5", tab.ram_v.text())
        self.assertIn("6000 MHz", tab.ram_v.text())
        self.assertFalse(tab.ram_xmp_badge.isHidden())
        self.assertIn("Disabled", tab._sec_badges["pagefile"].text())
        self.assertIn("Disabled", tab._sec_badges["crash_dump"].text())
        self.assertIn("v2.0", tab._sec_badges["tpm"].text())
        self.assertIn("On", tab._sec_badges["hvci"].text())
        self.assertIn("On", tab._sec_badges["iommu"].text())
        self.assertFalse(tab.ac_ready_badge.isHidden())
        self.assertIn("5/5", tab.ac_ready_badge.text())
        self.assertTrue(tab._test_signing_badge.isHidden())

        # Toggle Test Signing ON and verify blocker badge appears
        hw.system.test_signing_enabled = True
        tab.set_data(hw, is_demo=True)
        app.processEvents()
        self.assertFalse(tab._test_signing_badge.isHidden())
        self.assertIn("Test Signing", tab._test_signing_badge.text())

        # Startup & Conflict Detector populated in demo mode
        self.assertGreaterEqual(tab.startup_table.rowCount(), 4)
        self.assertGreaterEqual(len(tab._conflicts), 2)

        # Healthy empty state
        tab.set_startup_data([], [])
        self.assertEqual(tab.startup_table.rowCount(), 0)
        self.assertIn("No conflicts", tab.startup_badge_lbl.text())

        # Info-only note must NOT be labeled as a conflict
        info_only = detect_conflicts([], running_procs=["faceitclient.exe"])
        tab.set_startup_data([], info_only)
        self.assertEqual(tab.startup_badge_lbl.text(), "1 note(s)")
        tr.set_language("tr")
        tab.retranslate_ui()
        self.assertEqual(tab.startup_badge_lbl.text(), "1 not")
        self.assertEqual(tab.live_cpu_box.objectName(), "liveMetricTile")
        self.assertIn("QFrame#liveMetricTile", tab.live_cpu_box.styleSheet())
        conflict_box = tab.conflicts_layout.itemAt(0).widget()
        self.assertIsNotNone(conflict_box)
        self.assertEqual(conflict_box.objectName(), "conflictBox")
        self.assertIn("QFrame#conflictBox", conflict_box.styleSheet())

        # Retranslate & theme switch cleanly
        for lang in ("tr", "es", "en"):
            tr.set_language(lang)
            tab.retranslate_ui()
        tab.apply_theme("light")
        tab.apply_theme("dark")

        # Focus action & repair button flow still work
        self.assertTrue(tab.focus_action("dism_check"))
        with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
            tab._on_run_clicked("sfc_scannow")
        self.assertIsNotNone(tab._worker)
        assert tab._worker is not None
        self.assertTrue(tab._worker.wait(3000))
        app.processEvents()
        self.assertIn("[DEMO] > sfc /scannow", tab.console_edit.toPlainText())

        tab.shutdown()
        self.assertFalse(tab._telemetry_timer.isActive())

    def test_disk_detail_bar_trilingual_themes_and_hdd_selection(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication

        from core.i18n import Translator
        from ui.hardware_tools_tab import HardwareToolsTabWidget

        app = QApplication.instance() or QApplication([])
        tr = Translator("tr")
        tab = HardwareToolsTabWidget(tr, theme="dark")
        hw = HardwareScanResult(
            system=SystemHardwareInfo(),
            disks=[
                DiskHealthInfo(
                    device_id="1",
                    friendly_name="ADATA SX8100NP",
                    media_type="NVMe",
                    bus_type="NVMe",
                    size_bytes=512 * 1024**3,
                    health_status="healthy",
                    temperature_c=45,
                    wear_pct=9,
                    power_on_hours=35718,
                    data_read_bytes=109_600_000_000_000,
                    data_written_bytes=82_700_000_000_000,
                    power_cycles=2865,
                    unsafe_shutdowns=288,
                    available_spare_pct=99,
                    available_spare_threshold_pct=32,
                ),
                DiskHealthInfo(
                    device_id="0",
                    friendly_name="WDC WD10EZEX-00MFCA0",
                    media_type="HDD",
                    bus_type="SATA",
                    size_bytes=1000 * 1024**3,
                    health_status="healthy",
                    temperature_c=42,
                    wear_pct=0,
                    read_errors=0,
                    write_errors=0,
                    power_on_hours=50553,
                ),
            ],
        )
        tab.set_data(hw, is_demo=False)
        app.processEvents()

        # NVMe row auto-selected
        self.assertEqual(tab.disk_table.currentRow(), 0)
        self.assertFalse(tab.disk_detail_bar.isHidden())
        self.assertEqual(tab.disk_pill_read.text(), "Okunan: 109.6 TB")
        self.assertEqual(tab.disk_pill_written.text(), "Yazılan: 82.7 TB")
        self.assertEqual(tab.disk_pill_spare.text(), "Yedek Alan: 99%")
        self.assertEqual(tab.disk_pill_cycles.text(), "Açılış: 2,865")
        self.assertEqual(tab.disk_pill_unsafe.text(), "Güvensiz Kapanma: 288")
        self.assertEqual(tab.disk_pill_uptime.text(), "~4.1 yıl")
        self.assertTrue(tab.disk_detail_note.isHidden())

        # Switch language to EN and ES and toggle Light / Dark themes
        tr.set_language("en")
        tab.apply_theme("light")
        tab.retranslate_ui()
        self.assertEqual(tab.disk_refresh_btn.text(), "Refresh")
        self.assertEqual(tab.disk_pill_read.text(), "Read: 109.6 TB")
        self.assertEqual(tab.disk_pill_spare.text(), "Spare: 99%")
        self.assertEqual(tab.disk_pill_unsafe.text(), "Unsafe Shutdowns: 288")
        self.assertEqual(tab.disk_pill_uptime.text(), "~4.1 yr")

        tr.set_language("es")
        tab.apply_theme("dark")
        tab.retranslate_ui()
        self.assertEqual(tab.disk_refresh_btn.text(), "Actualizar")
        self.assertEqual(tab.disk_pill_read.text(), "Leído: 109.6 TB")
        self.assertEqual(tab.disk_pill_written.text(), "Escrito: 82.7 TB")
        self.assertEqual(tab.disk_pill_spare.text(), "Reserva: 99%")
        self.assertEqual(tab.disk_pill_cycles.text(), "Encendidos: 2,865")
        self.assertEqual(tab.disk_pill_unsafe.text(), "Apagados inseguros: 288")
        self.assertEqual(tab.disk_pill_uptime.text(), "~4.1 años")

        # Select HDD row -> pills hide, uptime stays, HDD note shows in each language
        tab.disk_table.selectRow(1)
        app.processEvents()
        self.assertTrue(tab.disk_pill_read.isHidden())
        self.assertTrue(tab.disk_pill_written.isHidden())
        self.assertTrue(tab.disk_pill_spare.isHidden())
        self.assertFalse(tab.disk_pill_uptime.isHidden())
        self.assertEqual(tab.disk_pill_uptime.text(), "~5.8 años")
        self.assertFalse(tab.disk_detail_note.isHidden())
        self.assertIn("HDD", tab.disk_detail_note.text())

        tr.set_language("tr")
        tab.retranslate_ui()
        self.assertEqual(tab.disk_pill_uptime.text(), "~5.8 yıl")
        self.assertIn("Mekanik HDD", tab.disk_detail_note.text())
        tab.shutdown()


class TestNvmeHealthLog(unittest.TestCase):
    def test_format_disk_tbw(self) -> None:
        self.assertEqual(format_disk_tbw(None), "—")
        self.assertEqual(format_disk_tbw(-10), "—")
        self.assertEqual(format_disk_tbw(0), "0.0 MB")
        self.assertEqual(format_disk_tbw(500_000_000), "500.0 MB")
        self.assertEqual(format_disk_tbw(450_000_000_000), "450.0 GB")
        self.assertEqual(format_disk_tbw(82_668_804_096_000), "82.7 TB")

    def test_parse_nvme_health_log_with_dirty_upper64(self) -> None:
        import struct

        log = bytearray(512)
        log[0] = 0x00  # critical warning
        struct.pack_into("<H", log, 1, 319)  # 46 C
        log[3] = 99  # available spare
        log[4] = 10  # spare threshold
        log[5] = 9  # percentage used (wear)
        # DataUnitsRead / DataUnitsWritten: lower 64 real, upper 64 garbage
        struct.pack_into("<QQ", log, 32, 214_135_512, 0xAABBCCDDEEFF1122)
        struct.pack_into("<QQ", log, 48, 161_462_508, 0x9988776655443322)
        # PowerCycles: lower 64 = 2865, upper 64 = garbage
        struct.pack_into("<QQ", log, 112, 2865, 0x123456789ABCDEF0)
        # PowerOnHours: lower 64 = 35718, upper 64 = garbage bytes
        struct.pack_into("<QQ", log, 128, 35718, 0xED800E6185DFA091)
        # UnsafeShutdowns: lower 64 = 288, upper 64 = garbage bytes
        struct.pack_into("<QQ", log, 144, 288, 0x0FEDCBA987654321)
        # MediaErrors: lower 64 = 0, upper 64 = garbage bytes
        struct.pack_into("<QQ", log, 160, 0, 0x59D9834F40D976E5)

        parsed = parse_nvme_health_log(bytes(log))
        self.assertEqual(parsed["temperature_c"], 46)
        self.assertEqual(parsed["wear_pct"], 9)
        self.assertEqual(parsed["data_read_bytes"], 109_637_382_144_000)
        self.assertEqual(parsed["data_written_bytes"], 82_668_804_096_000)
        self.assertEqual(format_disk_tbw(parsed["data_read_bytes"]), "109.6 TB")
        self.assertEqual(format_disk_tbw(parsed["data_written_bytes"]), "82.7 TB")
        self.assertEqual(parsed["power_cycles"], 2865)
        self.assertEqual(parsed["power_on_hours"], 35718)
        self.assertEqual(parsed["unsafe_shutdowns"], 288)
        self.assertEqual(parsed["media_errors"], 0)
        self.assertEqual(parsed["critical_warning"], 0)

    def test_parse_nvme_health_log_out_of_range_and_short(self) -> None:
        import struct

        short = parse_nvme_health_log(b"\x00" * 10)
        self.assertIsNone(short["power_on_hours"])
        self.assertIsNone(short["data_written_bytes"])
        self.assertIsNone(short["data_read_bytes"])
        self.assertIsNone(short["power_cycles"])
        self.assertIsNone(short["unsafe_shutdowns"])
        bad = bytearray(512)
        struct.pack_into("<H", bad, 1, 900)  # bogus temp
        bad[5] = 250  # bogus wear
        struct.pack_into("<Q", bad, 32, 999_999_999_999)  # bogus read units
        struct.pack_into("<Q", bad, 48, 999_999_999_999)  # bogus written units
        struct.pack_into("<Q", bad, 112, 99_999_999)  # bogus power cycles
        struct.pack_into("<Q", bad, 128, 999_999_999)  # bogus hours
        struct.pack_into("<Q", bad, 144, 99_999_999)  # bogus unsafe shutdowns
        parsed = parse_nvme_health_log(bytes(bad))
        self.assertIsNone(parsed["temperature_c"])
        self.assertIsNone(parsed["wear_pct"])
        self.assertIsNone(parsed["data_read_bytes"])
        self.assertIsNone(parsed["data_written_bytes"])
        self.assertIsNone(parsed["power_cycles"])
        self.assertIsNone(parsed["power_on_hours"])
        self.assertIsNone(parsed["unsafe_shutdowns"])

    def test_scan_hardware_enriches_nvme_disk(self) -> None:
        fake_payload = [
            {
                "Disks": [
                    {
                        "DeviceId": "1",
                        "FriendlyName": "TEST NVME 512",
                        "MediaType": "SSD",
                        "BusType": "NVMe",
                        "Size": 512 * 1024**3,
                        "HealthStatus": "Healthy",
                        "Temperature": 45,
                        "Wear": 0,
                        "ReadErrors": None,
                        "WriteErrors": None,
                        "PowerOnHours": None,
                    }
                ]
            }
        ]
        fake_nvme = {
            "critical_warning": 0,
            "temperature_c": 46,
            "available_spare": 99,
            "available_spare_threshold": 10,
            "wear_pct": 9,
            "data_read_bytes": 109_637_382_144_000,
            "data_written_bytes": 82_668_804_096_000,
            "power_cycles": 2865,
            "power_on_hours": 35718,
            "unsafe_shutdowns": 288,
            "media_errors": 0,
        }
        with (
            patch("core.hardware_scanner.run_powershell_json", return_value=fake_payload),
            patch("core.hardware_scanner.read_nvme_health_log", return_value=fake_nvme),
        ):
            res = scan_hardware()
        self.assertEqual(len(res.disks), 1)
        d = res.disks[0]
        self.assertEqual(d.power_on_hours, 35718)
        self.assertEqual(d.wear_pct, 9)
        self.assertEqual(d.data_written_bytes, 82_668_804_096_000)
        self.assertEqual(d.data_read_bytes, 109_637_382_144_000)
        self.assertEqual(d.power_cycles, 2865)
        self.assertEqual(d.unsafe_shutdowns, 288)
        self.assertEqual(d.available_spare_pct, 99)
        self.assertEqual(d.available_spare_threshold_pct, 10)
        self.assertEqual(d.read_errors, 0)
        self.assertEqual(d.write_errors, 0)
        self.assertEqual(d.health_status, "healthy")
        self.assertIn("written=82.7 TB", format_hardware_summary(res))

    def test_scan_disks_only_mocked(self) -> None:
        fake_payload = [
            {
                "Disks": [
                    {
                        "DeviceId": "0",
                        "FriendlyName": "TEST HDD 1TB",
                        "MediaType": "HDD",
                        "BusType": "SATA",
                        "Size": 1000 * 1024**3,
                        "HealthStatus": "Healthy",
                        "Temperature": 39,
                        "Wear": 0,
                        "ReadErrors": 0,
                        "WriteErrors": 0,
                        "PowerOnHours": 12000,
                    }
                ]
            }
        ]
        with patch("core.hardware_scanner.run_powershell_json", return_value=fake_payload):
            disks = scan_disks_only()
        self.assertEqual(len(disks), 1)
        self.assertEqual(disks[0].friendly_name, "TEST HDD 1TB")
        self.assertEqual(disks[0].media_type, "HDD")
        self.assertEqual(disks[0].power_on_hours, 12000)
        self.assertIsNone(disks[0].data_written_bytes)

    def test_read_nvme_health_log_primary_params_and_aligned_offset(self) -> None:
        import ctypes
        import struct

        def _make_log(temp_k: int, wear: int, poh: int) -> bytes:
            log = bytearray(512)
            log[0] = 0
            struct.pack_into("<H", log, 1, temp_k)
            log[3] = 100
            log[4] = 10
            log[5] = wear
            struct.pack_into("<Q", log, 32, 100_000)
            struct.pack_into("<Q", log, 48, 200_000)
            struct.pack_into("<Q", log, 112, 50)
            struct.pack_into("<Q", log, 128, poh)
            struct.pack_into("<Q", log, 144, 2)
            struct.pack_into("<Q", log, 160, 0)
            return bytes(log)

        for proto_off, expected_temp in ((40, 42), (56, 51)):
            captured: list[tuple[int, int, int, int, int, int, int, int]] = []
            payload = _make_log(273 + expected_temp, 7, 1234)

            def _create_file(path, access, share, sec, disp, flags, tmpl):
                return 42

            def _device_io_control(handle, code, in_buf, in_len, out_buf, out_len, ret_ptr, ovl):
                raw_bytes = ctypes.string_at(ctypes.addressof(in_buf), in_len)
                prop_id, query_type = struct.unpack_from("<II", raw_bytes, 0)
                proto_type, data_type, req_val, sub_val, off, length = struct.unpack_from(
                    "<IIIIII", raw_bytes, 8
                )
                captured.append((prop_id, query_type, proto_type, data_type, req_val, sub_val, off, length))
                # Write response with proto_off (data_off = 8 + proto_off)
                struct.pack_into("<II", out_buf, 8 + 16, proto_off, 512)
                data_off = 8 + proto_off
                ctypes.memmove(ctypes.addressof(out_buf) + data_off, payload, 512)
                ctypes.cast(ret_ptr, ctypes.POINTER(ctypes.c_uint32))[0] = data_off + 512
                return 1

            from types import SimpleNamespace

            k32_ns = SimpleNamespace(
                CreateFileW=_create_file,
                DeviceIoControl=_device_io_control,
                CloseHandle=lambda handle: 1,
            )
            fake_windll = SimpleNamespace(kernel32=k32_ns)
            with (
                patch("core.hardware_scanner.os.name", "nt"),
                patch.object(ctypes, "windll", fake_windll, create=True),
            ):
                parsed = read_nvme_health_log("1")

            self.assertIsNotNone(parsed)
            assert parsed is not None
            self.assertEqual(parsed["temperature_c"], expected_temp)
            self.assertEqual(parsed["wear_pct"], 7)
            self.assertEqual(parsed["power_on_hours"], 1234)
            self.assertEqual(len(captured), 1)
            self.assertEqual(captured[0], (49, 0, 3, 2, 2, 0, 40, 512))

    def test_read_nvme_health_log_skips_zero_stub_and_falls_back(self) -> None:
        import ctypes
        import struct
        from types import SimpleNamespace

        valid_log = bytearray(512)
        struct.pack_into("<H", valid_log, 1, 313)  # 40 C
        valid_log[3] = 98
        valid_log[4] = 10
        valid_log[5] = 4
        struct.pack_into("<Q", valid_log, 48, 123_456)
        struct.pack_into("<Q", valid_log, 128, 777)

        open_accesses: list[int] = []
        ioctl_calls: list[tuple[int, int, int]] = []  # (access, prop_id, sub_val)
        current_access: dict[str, int] = {"val": -1}

        def _create_file(path, access, share, sec, disp, flags, tmpl):
            open_accesses.append(access)
            current_access["val"] = access
            if access == 0x80000000:
                return ctypes.c_void_p(-1).value
            return 99

        def _device_io_control(handle, code, in_buf, in_len, out_buf, out_len, ret_ptr, ovl):
            raw_bytes = ctypes.string_at(ctypes.addressof(in_buf), in_len)
            prop_id = struct.unpack_from("<I", raw_bytes, 0)[0]
            sub_val = struct.unpack_from("<I", raw_bytes, 8 + 12)[0]
            acc = current_access["val"]
            ioctl_calls.append((acc, prop_id, sub_val))

            # First call (access=0, prop_id=49, sub_val=0) returns all-zero stub buffer
            if acc == 0 and prop_id == 49 and sub_val == 0:
                struct.pack_into("<II", out_buf, 8 + 16, 40, 512)
                ctypes.memset(ctypes.addressof(out_buf) + 48, 0, 512)
                ctypes.cast(ret_ptr, ctypes.POINTER(ctypes.c_uint32))[0] = 560
                return 1
            # Succeed only on elevated handle (0xC0000000) with legacy fallback sub_val=0xFFFFFFFF and prop_id=50
            if acc == 0xC0000000 and prop_id == 50 and sub_val == 0xFFFFFFFF:
                struct.pack_into("<II", out_buf, 8 + 16, 40, 512)
                ctypes.memmove(ctypes.addressof(out_buf) + 48, bytes(valid_log), 512)
                ctypes.cast(ret_ptr, ctypes.POINTER(ctypes.c_uint32))[0] = 560
                return 1
            return 0

        fake_windll = SimpleNamespace(
            kernel32=SimpleNamespace(
                CreateFileW=_create_file,
                DeviceIoControl=_device_io_control,
                CloseHandle=lambda handle: 1,
            )
        )
        with (
            patch("core.hardware_scanner.os.name", "nt"),
            patch.object(ctypes, "windll", fake_windll, create=True),
        ):
            parsed = read_nvme_health_log("2")

        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["temperature_c"], 40)
        self.assertEqual(parsed["wear_pct"], 4)
        self.assertEqual(parsed["power_on_hours"], 777)
        self.assertEqual(open_accesses, [0, 0x80000000, 0xC0000000])
        self.assertEqual(
            ioctl_calls,
            [
                (0, 49, 0),
                (0, 50, 0),
                (0, 49, 0xFFFFFFFF),
                (0, 50, 0xFFFFFFFF),
                (0xC0000000, 49, 0),
                (0xC0000000, 50, 0),
                (0xC0000000, 49, 0xFFFFFFFF),
                (0xC0000000, 50, 0xFFFFFFFF),
            ],
        )

    def test_parse_ata_smart_data_vendor_units_and_bounds(self) -> None:
        def _build_ata(entries: list[tuple[int, int, int]]) -> bytes:
            buf = bytearray(512)
            for idx, (attr_id, current, raw48) in enumerate(entries):
                off = 2 + idx * 12
                buf[off] = attr_id
                buf[off + 3] = current
                buf[off + 4] = current
                buf[off + 5 : off + 11] = int(raw48).to_bytes(6, "little")
            return bytes(buf)

        # Short buffer
        short = parse_ata_smart_data(b"\x00" * 100, "KINGSTON SA400S37240G")
        self.assertIsNone(short["temperature_c"])
        self.assertIsNone(short["data_written_bytes"])
        self.assertIsNone(short["power_on_hours"])

        # Kingston SA400 (GB units)
        k_data = _build_ata(
            [
                (9, 100, 11261),
                (12, 100, 840),
                (187, 100, 0),
                (192, 100, 12),
                (194, 64, 0x002A00180024),  # 36 C
                (231, 94, 0),  # 6% wear
                (241, 100, 14500),  # 14.5 TB
            ]
        )
        kp = parse_ata_smart_data(k_data, "KINGSTON SA400S37240G")
        self.assertEqual(kp["temperature_c"], 36)
        self.assertEqual(kp["wear_pct"], 6)
        self.assertEqual(kp["power_on_hours"], 11261)
        self.assertEqual(kp["power_cycles"], 840)
        self.assertEqual(kp["unsafe_shutdowns"], 12)
        self.assertEqual(kp["uncorrectable_errors"], 0)
        self.assertEqual(kp["data_written_bytes"], 14_500_000_000_000)

        # Kingston overflow fallback -> 512B LBAs
        k_ovf = _build_ata([(241, 100, 28_000_000_000)])
        k_ovfp = parse_ata_smart_data(k_ovf, "KINGSTON SA400S37240G")
        self.assertEqual(k_ovfp["data_written_bytes"], 28_000_000_000 * 512)

        # Samsung 870 EVO (512B LBAs + attr 177 wear)
        s_data = _build_ata([(177, 98, 50), (241, 100, 40_000_000_000)])
        sp = parse_ata_smart_data(s_data, "Samsung SSD 870 EVO 500GB")
        self.assertEqual(sp["wear_pct"], 2)
        self.assertEqual(sp["data_written_bytes"], 40_000_000_000 * 512)

        # Crucial MX500 (attr 246 512B LBAs + attr 202 raw wear)
        c_data = _build_ata([(202, 95, 5), (246, 100, 20_000_000_000)])
        cp = parse_ata_smart_data(c_data, "CT500MX500SSD1")
        self.assertEqual(cp["wear_pct"], 5)
        self.assertEqual(cp["data_written_bytes"], 20_000_000_000 * 512)

        # Intel SATA (32 MiB units + attr 233 wear)
        i_data = _build_ata([(233, 95, 0), (241, 100, 500_000)])
        ip = parse_ata_smart_data(i_data, "INTEL SSDSC2KW256G8")
        self.assertEqual(ip["wear_pct"], 5)
        self.assertEqual(ip["data_written_bytes"], 500_000 * 33_554_432)

    def test_read_ata_smart_data_primary_and_passthrough_fallback(self) -> None:
        import ctypes
        from types import SimpleNamespace

        from core.hardware_scanner import _ATA_PASS_THROUGH_EX

        payload = bytearray(512)
        # attr 9 (power_on_hours = 11261)
        payload[2] = 9
        payload[5] = 100
        payload[7:13] = (11261).to_bytes(6, "little")
        # attr 241 (Kingston GB = 14500)
        payload[14] = 241
        payload[17] = 100
        payload[19:25] = (14500).to_bytes(6, "little")

        # 1) Primary SMART_RCV_DRIVE_DATA succeeds
        calls_1: list[int] = []

        def _create_1(path, access, share, sec, disp, flags, tmpl):
            return 55

        def _ioctl_1(handle, code, in_buf, in_len, out_buf, out_len, ret_ptr, ovl):
            calls_1.append(int(code))
            if code == 0x0007C088:
                ctypes.memmove(ctypes.addressof(out_buf) + 16, bytes(payload), 512)
                ctypes.cast(ret_ptr, ctypes.POINTER(ctypes.c_uint32))[0] = 16 + 512
                return 1
            return 0

        fake_windll_1 = SimpleNamespace(
            kernel32=SimpleNamespace(
                CreateFileW=_create_1,
                DeviceIoControl=_ioctl_1,
                CloseHandle=lambda handle: 1,
            )
        )
        with (
            patch("core.hardware_scanner.os.name", "nt"),
            patch.object(ctypes, "windll", fake_windll_1, create=True),
        ):
            res1 = read_ata_smart_data("0", "KINGSTON SA400S37240G")
        self.assertIsNotNone(res1)
        assert res1 is not None
        self.assertEqual(res1["power_on_hours"], 11261)
        self.assertEqual(res1["data_written_bytes"], 14_500_000_000_000)
        self.assertEqual(calls_1, [0x0007C088])

        # 2) SMART_RCV_DRIVE_DATA returns all-zero stub -> falls back to IOCTL_ATA_PASS_THROUGH
        hdr_size = ctypes.sizeof(_ATA_PASS_THROUGH_EX)
        calls_2: list[int] = []

        def _ioctl_2(handle, code, in_buf, in_len, out_buf, out_len, ret_ptr, ovl):
            calls_2.append(int(code))
            if code == 0x0007C088:
                ctypes.memset(ctypes.addressof(out_buf) + 16, 0, 512)
                ctypes.cast(ret_ptr, ctypes.POINTER(ctypes.c_uint32))[0] = 16 + 512
                return 1
            if code == 0x0004D02C:
                ctypes.memmove(ctypes.addressof(out_buf) + hdr_size, bytes(payload), 512)
                ctypes.cast(ret_ptr, ctypes.POINTER(ctypes.c_uint32))[0] = hdr_size + 512
                return 1
            return 0

        fake_windll_2 = SimpleNamespace(
            kernel32=SimpleNamespace(
                CreateFileW=_create_1,
                DeviceIoControl=_ioctl_2,
                CloseHandle=lambda handle: 1,
            )
        )
        with (
            patch("core.hardware_scanner.os.name", "nt"),
            patch.object(ctypes, "windll", fake_windll_2, create=True),
        ):
            res2 = read_ata_smart_data("0", "KINGSTON SA400S37240G")
        self.assertIsNotNone(res2)
        assert res2 is not None
        self.assertEqual(res2["power_on_hours"], 11261)
        self.assertEqual(res2["data_written_bytes"], 14_500_000_000_000)
        self.assertEqual(calls_2, [0x0007C088, 0x0004D02C])

    def test_scan_hardware_enriches_sata_ssd_not_hdd(self) -> None:
        fake_payload = [
            {
                "Disks": [
                    {
                        "DeviceId": "2",
                        "FriendlyName": "KINGSTON SA400S37240G",
                        "MediaType": "SSD",
                        "BusType": "SATA",
                        "Size": 240 * 1024**3,
                        "HealthStatus": "Healthy",
                        "Temperature": 36,
                        "Wear": 0,
                        "ReadErrors": None,
                        "WriteErrors": None,
                        "PowerOnHours": 11261,
                    },
                    {
                        "DeviceId": "0",
                        "FriendlyName": "WDC WD10EZEX-00MFCA0",
                        "MediaType": "HDD",
                        "BusType": "SATA",
                        "Size": 1000 * 1024**3,
                        "HealthStatus": "Healthy",
                        "Temperature": 39,
                        "Wear": None,
                        "ReadErrors": 0,
                        "WriteErrors": 0,
                        "PowerOnHours": 15000,
                    },
                ]
            }
        ]
        fake_ata = {
            "temperature_c": 37,
            "wear_pct": 6,
            "data_read_bytes": 18_000_000_000_000,
            "data_written_bytes": 14_500_000_000_000,
            "power_cycles": 840,
            "power_on_hours": 11261,
            "unsafe_shutdowns": 12,
            "uncorrectable_errors": 0,
        }
        with (
            patch("core.hardware_scanner.run_powershell_json", return_value=fake_payload),
            patch("core.hardware_scanner.read_ata_smart_data", return_value=fake_ata) as mock_ata,
        ):
            res = scan_hardware()

        self.assertEqual(mock_ata.call_count, 1)
        mock_ata.assert_called_once_with("2", model_name="KINGSTON SA400S37240G")
        self.assertEqual(len(res.disks), 2)
        ssd = res.disks[0]
        hdd = res.disks[1]
        self.assertEqual(ssd.wear_pct, 6)
        self.assertEqual(ssd.data_written_bytes, 14_500_000_000_000)
        self.assertEqual(ssd.data_read_bytes, 18_000_000_000_000)
        self.assertEqual(ssd.power_cycles, 840)
        self.assertEqual(ssd.unsafe_shutdowns, 12)
        self.assertEqual(ssd.read_errors, 0)
        self.assertEqual(ssd.write_errors, 0)
        self.assertIsNone(hdd.data_written_bytes)
        self.assertIsNone(hdd.data_read_bytes)


if __name__ == "__main__":
    unittest.main()
