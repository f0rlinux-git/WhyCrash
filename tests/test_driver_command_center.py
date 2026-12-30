"""Comprehensive unit, safety, i18n, and headless PyQt6 tests for the Driver Command Center."""

from __future__ import annotations

import ast
import json
import os
import re
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QSettings, Qt
from PyQt6.QtWidgets import QApplication, QMessageBox, QPushButton

from core.demo_data import (
    generate_demo_drivers,
    generate_demo_hardware,
    generate_demo_wua_drivers,
)
from core.driver_scanner import (
    DriverRecord,
    DriverScanResult,
    GpuDriverInfo,
    cross_reference_drivers,
    decode_hardware_id_vendor,
    extract_subsys_code,
    is_virtual_or_software_driver,
    microsoft_catalog_exact_url,
    microsoft_catalog_url,
    resolve_driver_download_sources,
)
from core.driver_updater import (
    _ALLOWED_WINGET_IDS,
    CatalogDriverEntry,
    WuaDriverUpdate,
    annotate_wua_updates_against_installed,
    build_official_support_url,
    build_system_driver_profile,
    can_verify_bios_current,
    can_verify_driver_current,
    can_verify_gpu_current,
    check_inf_hardware_compatibility,
    classify_catalog_entry_relation,
    detect_windows_os_label,
    download_and_install_catalog_driver,
    estimate_driver_backup,
    export_drivers_backup,
    fetch_ms_catalog_download_urls,
    filter_installable_wua_drivers,
    inspect_inf_driver_versions,
    inspect_inf_hardware_ids,
    install_driver_from_archive,
    install_winget_tool,
    install_wua_driver_updates,
    is_allowed_ms_download_url,
    is_bios_verified_current,
    is_driver_verified_current,
    is_firmware_driver_update,
    is_gpu_verified_current,
    load_verified_current_keys,
    make_verified_key,
    parse_ms_catalog_html,
    restore_drivers_from_folder,
    save_verified_current_keys,
    search_ms_catalog,
)
from core.hardware_scanner import HardwareScanResult, SystemHardwareInfo
from core.i18n import Translator
from core.update_analyzer import PendingUpdate
from ui.driver_update_dialog import DriverBackupDialog, DriverUpdateDialog
from ui.drivers_tab import DriversTabWidget

ROOT = Path(__file__).resolve().parent.parent


def _make_drv(
    name: str,
    dev_class: str = "System",
    inf_name: str = "oem1.inf",
    *,
    error_code: int = 0,
    is_signed: bool = True,
    is_missing: bool = False,
    health_state: str = "healthy",
    age_days: int | None = 30,
) -> DriverRecord:
    dt = datetime.now() - timedelta(days=age_days) if (age_days is not None and age_days >= 0) else None
    return DriverRecord(
        device_name=name,
        device_class=dev_class,
        manufacturer="TestVendor",
        driver_version="1.0.0.0" if not is_missing else "",
        driver_date=dt,
        age_days=age_days,
        inf_name=inf_name,
        is_signed=is_signed,
        signer="Microsoft Windows" if is_signed else "",
        error_code=error_code,
        health_state=health_state,
        is_missing=is_missing,
    )


class TestDriverScannerEnhancements(unittest.TestCase):
    def test_decode_hardware_id_vendor_pci_usb_and_unknown(self) -> None:
        self.assertEqual(decode_hardware_id_vendor(r"PCI\VEN_8086&DEV_43E0&SUBSYS_380217AA"), "Intel")
        self.assertEqual(decode_hardware_id_vendor(r"pci\ven_10de&dev_2786"), "NVIDIA")
        self.assertEqual(decode_hardware_id_vendor(r"PCI\VEN_1002&DEV_744C"), "AMD")
        self.assertEqual(decode_hardware_id_vendor(r"PCI\VEN_1022&DEV_1480"), "AMD")
        self.assertEqual(decode_hardware_id_vendor(r"PCI\VEN_10EC&DEV_8168"), "Realtek")
        self.assertEqual(decode_hardware_id_vendor(r"USB\VID_0BDA&PID_8153"), "Realtek")
        self.assertEqual(decode_hardware_id_vendor(r"USB\VID_046D&PID_C52B"), "Logitech")
        self.assertEqual(decode_hardware_id_vendor(r"PCI\VEN_144D&DEV_A80C"), "Samsung")
        self.assertEqual(decode_hardware_id_vendor(r"PCI\VEN_17AA&DEV_1234"), "Lenovo")
        self.assertEqual(
            decode_hardware_id_vendor(r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892&SUBSYS_1462FA68&REV_1003"),
            "Realtek",
        )
        self.assertEqual(decode_hardware_id_vendor(r"PCI\VEN_FFFF&DEV_0001"), "")
        self.assertEqual(decode_hardware_id_vendor(""), "")

    def test_microsoft_catalog_url_short_extraction_and_fallbacks(self) -> None:
        url_pci = microsoft_catalog_url(r"PCI\VEN_8086&DEV_43E0&SUBSYS_380217AA&REV_11", "Fallback")
        self.assertTrue(url_pci.startswith("https://www.catalog.update.microsoft.com/Search.aspx?q="))
        self.assertIn("PCI%5CVEN_8086%26DEV_43E0", url_pci)
        self.assertNotIn("SUBSYS", url_pci)

        url_usb = microsoft_catalog_url(r"usb\vid_046d&pid_c52b&mi_00", "Mouse")
        self.assertIn("USB%5CVID_046D%26PID_C52B", url_usb)

        url_hda = microsoft_catalog_url(r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892&SUBSYS_1462FA68&REV_1003", "Realtek")
        self.assertIn("HDAUDIO%5CFUNC_01%26VEN_10EC%26DEV_0892", url_hda)
        self.assertNotIn("SUBSYS", url_hda)
        self.assertNotIn("REV_", url_hda)

        url_intelaudio = microsoft_catalog_url(
            r"INTELAUDIO\FUNC_01&VEN_10EC&DEV_0256&SUBSYS_17AA3801&REV_1000", "Audio"
        )
        self.assertIn("INTELAUDIO%5CFUNC_01%26VEN_10EC%26DEV_0256", url_intelaudio)
        self.assertNotIn("SUBSYS", url_intelaudio)

        url_hid = microsoft_catalog_url(r"HID\VID_046D&PID_C52B&MI_01&Col02", "HID")
        self.assertIn("HID%5CVID_046D%26PID_C52B", url_hid)
        self.assertNotIn("MI_01", url_hid)

        url_acpi = microsoft_catalog_url(r"ACPI\VEN_INT&DEV_3400&REV_01", "Thermal")
        self.assertIn("ACPI%5CVEN_INT%26DEV_3400", url_acpi)
        self.assertNotIn("REV_", url_acpi)

        url_bt = microsoft_catalog_url(
            r"BTHENUM\{0000110b-0000-1000-8000-00805f9b34fb}_LOCALMFG&0002", "Audio"
        )
        self.assertIn("BTHENUM%5C%7B0000110B-0000-1000-8000-00805F9B34FB%7D", url_bt)
        self.assertNotIn("LOCALMFG", url_bt)

        url_raw = microsoft_catalog_url(r"ACPI\INT3400", "Thermal")
        self.assertIn("ACPI%5CINT3400", url_raw)

        # SUBSYS extractor & exact-match URL
        self.assertEqual(
            extract_subsys_code(r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892&SUBSYS_1462FA68&REV_1003"),
            "SUBSYS_1462FA68",
        )
        self.assertEqual(extract_subsys_code(r"PCI\VEN_8086&DEV_43E0"), "")

        exact_hda = microsoft_catalog_exact_url(r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892&SUBSYS_1462FA68&REV_1003")
        self.assertIn("HDAUDIO%5CFUNC_01%26VEN_10EC%26DEV_0892%26SUBSYS_1462FA68", exact_hda)
        self.assertNotIn("REV_", exact_hda)

        exact_pci = microsoft_catalog_exact_url(r"PCI\VEN_8086&DEV_A2AF&SUBSYS_7A681462&REV_00")
        self.assertIn("PCI%5CVEN_8086%26DEV_A2AF%26SUBSYS_7A681462", exact_pci)
        self.assertNotIn("REV_", exact_pci)

        self.assertEqual(microsoft_catalog_exact_url(r"PCI\VEN_8086&DEV_43E0"), "")

        url_name = microsoft_catalog_url("", "PCI Simple Communications Controller")
        self.assertIn("PCI%20Simple%20Communications%20Controller", url_name)

        self.assertEqual(microsoft_catalog_url("", ""), "")

    def test_missing_device_and_basic_display_priority_sorting(self) -> None:
        now = datetime.now()
        old_dt = now - timedelta(days=1500)
        scan = DriverScanResult(
            gpus=[
                GpuDriverInfo(
                    name="Microsoft Basic Display Adapter",
                    vendor="Other",
                    driver_version="10.0.22621.1",
                    friendly_version="10.0.22621.1",
                    driver_date=datetime(2006, 6, 21),
                    age_days=7000,
                    status="OK",
                    error_code=0,
                ),
                GpuDriverInfo(
                    name="NVIDIA GeForce RTX 4070",
                    vendor="NVIDIA",
                    driver_version="32.0.15.6094",
                    friendly_version="560.94",
                    driver_date=now - timedelta(days=20),
                    age_days=20,
                    status="OK",
                    error_code=0,
                ),
            ],
            drivers=[
                _make_drv("Healthy NIC", "Net", "oem1.inf", age_days=20),
                _make_drv("Old Audio", "MEDIA", "oem2.inf", age_days=1500),
                _make_drv("Unsigned Sensor", "HIDCLASS", "oem3.inf", is_signed=False, age_days=20),
                _make_drv("Broken USB", "USB", "oem4.inf", error_code=43, age_days=20),
                _make_drv(
                    "PCI Simple Communications Controller",
                    "Unknown",
                    "",
                    error_code=28,
                    is_signed=False,
                    is_missing=True,
                    health_state="missing",
                    age_days=None,
                ),
                DriverRecord(
                    device_name="Microsoft Basic Display Adapter",
                    device_class="Display",
                    manufacturer="Microsoft",
                    driver_version="10.0.22621.1",
                    driver_date=old_dt,
                    age_days=1500,
                    inf_name="basicdisplay.inf",
                    is_signed=True,
                    signer="Microsoft Windows",
                    error_code=0,
                ),
            ],
        )

        cross_reference_drivers(scan, [], [])

        # GPU: Microsoft Basic Display Adapter is flagged "error" and sorted first
        self.assertEqual(scan.gpus[0].name, "Microsoft Basic Display Adapter")
        self.assertEqual(scan.gpus[0].health_state, "error")
        self.assertEqual(scan.gpus[1].health_state, "healthy")

        # Drivers sorted strictly: missing -> critical -> warning -> outdated -> healthy
        states = [d.health_state for d in scan.drivers]
        self.assertEqual(states, ["missing", "missing", "critical", "warning", "outdated", "healthy"])
        missing_names = {d.device_name for d in scan.drivers[:2]}
        self.assertEqual(
            missing_names,
            {"PCI Simple Communications Controller", "Microsoft Basic Display Adapter"},
        )
        self.assertTrue(all(d.is_missing for d in scan.drivers[:2]))

    def test_virtual_and_software_driver_exemption(self) -> None:
        self.assertTrue(is_virtual_or_software_driver("NVIDIA Virtual Audio Device (Wave Extensible) (WDM)"))
        self.assertTrue(is_virtual_or_software_driver("TAP-Windows Adapter V9 for OpenVPN Connect"))
        self.assertTrue(is_virtual_or_software_driver("Generic Device", r"ROOT\NET\0001"))
        self.assertTrue(is_virtual_or_software_driver("Software Device", r"SWD\MMDEVAPI\1234"))
        self.assertFalse(is_virtual_or_software_driver("Realtek High Definition Audio", r"HDAUDIO\FUNC_01"))

        nv_va = _make_drv("NVIDIA Virtual Audio Device (Wave Extensible) (WDM)", "MEDIA", "oem22.inf", age_days=1035)
        tap_vpn = _make_drv("TAP-Windows Adapter V9 for OpenVPN Connect", "Net", "oem30.inf", age_days=1036)
        realtek = _make_drv("Realtek High Definition Audio", "MEDIA", "oem10.inf", age_days=1500)
        broken_virt = _make_drv(
            "NVIDIA Virtual Audio Device",
            "MEDIA",
            "",
            error_code=28,
            is_signed=False,
            is_missing=True,
            health_state="missing",
            age_days=None,
        )
        scan = DriverScanResult(drivers=[nv_va, tap_vpn, realtek, broken_virt])
        cross_reference_drivers(scan, [], [])

        by_key = {(d.device_name, d.error_code): d.health_state for d in scan.drivers}
        self.assertEqual(by_key[("NVIDIA Virtual Audio Device (Wave Extensible) (WDM)", 0)], "healthy")
        self.assertEqual(by_key[("TAP-Windows Adapter V9 for OpenVPN Connect", 0)], "healthy")
        self.assertEqual(by_key[("Realtek High Definition Audio", 0)], "outdated")
        self.assertEqual(by_key[("NVIDIA Virtual Audio Device", 28)], "missing")


class TestDriverUpdaterLogic(unittest.TestCase):
    def test_is_firmware_driver_update_detection(self) -> None:
        self.assertTrue(is_firmware_driver_update("Lenovo - Firmware - 1.15.0.0", "Firmware"))
        self.assertTrue(is_firmware_driver_update("Dell Inc. - System Firmware - 2.18.0"))
        self.assertTrue(is_firmware_driver_update("ASUS UEFI Capsule Update", "System"))
        self.assertTrue(is_firmware_driver_update("HP BIOS Update Utility"))
        self.assertTrue(is_firmware_driver_update("Embedded Controller Update", "System"))
        self.assertTrue(is_firmware_driver_update("Windows Secure Boot DBX Update"))

        self.assertFalse(is_firmware_driver_update("Intel - Net - 23.100.0.4", "Net"))
        self.assertFalse(is_firmware_driver_update("Realtek - MEDIA - 6.0.9715.1", "MEDIA"))
        self.assertFalse(is_firmware_driver_update("NVIDIA - Display - 32.0.15.6636", "Display"))

    def test_filter_installable_wua_drivers_strictly_excludes_bios_and_firmware(self) -> None:
        updates = [
            WuaDriverUpdate("u1", "Intel - Net - 23.100.0.4", driver_class="Net", is_firmware=False),
            WuaDriverUpdate("u2", "Lenovo - Firmware - 1.15.0.0", driver_class="Firmware", is_firmware=False),
            WuaDriverUpdate("u3", "Dell BIOS Capsule", driver_class="System", is_firmware=False),
            WuaDriverUpdate("u4", "Realtek Audio UAD", driver_class="MEDIA", is_firmware=False),
            WuaDriverUpdate("u5", "Marked Firmware", driver_class="Other", is_firmware=True),
        ]
        installable, firmware = filter_installable_wua_drivers(updates)
        self.assertEqual([u.update_id for u in installable], ["u1", "u4"])
        self.assertEqual([u.update_id for u in firmware], ["u2", "u3", "u5"])
        self.assertTrue(all(u.is_firmware for u in firmware))

    def test_build_system_driver_profile_laptop_vs_desktop_and_bios_status(self) -> None:
        now = datetime.now()

        # Laptop with WUA firmware alert -> update_available overrides age
        hw_laptop = HardwareScanResult(
            system=SystemHardwareInfo(
                cpu_name="Intel(R) Core(TM) i7-13700H",
                chassis_type="Laptop",
                has_battery=True,
                system_manufacturer="Lenovo",
                system_model="Legion 5 Pro 16IRX8",
                board_manufacturer="LENOVO",
                board_product="LNVNB161216",
                bios_vendor="LENOVO",
                bios_version="KWCN42WW",
                bios_date=now - timedelta(days=60),
                bios_age_days=60,
            )
        )
        fw_alert = WuaDriverUpdate("fw1", "Lenovo - Firmware - 1.15.0.0", driver_class="Firmware", is_firmware=True)
        drv_nvidia = DriverScanResult(
            gpus=[
                GpuDriverInfo(
                    name="NVIDIA GeForce RTX 4060",
                    vendor="NVIDIA",
                    driver_version="32.0.15.6094",
                    friendly_version="560.94",
                    driver_date=now,
                    age_days=10,
                    status="OK",
                    error_code=0,
                )
            ]
        )
        prof_laptop = build_system_driver_profile(hw_laptop, drv_nvidia, firmware_alerts=[fw_alert])
        self.assertTrue(prof_laptop.is_laptop)
        self.assertIn("Lenovo", prof_laptop.device_label)
        self.assertIn("pcsupport.lenovo.com", prof_laptop.official_support_url)
        self.assertEqual(prof_laptop.bios_status.status, "update_available")
        self.assertEqual(len(prof_laptop.bios_status.wua_firmware_updates), 1)
        tool_ids = {t.winget_id for t in prof_laptop.recommended_tools if t.winget_id}
        self.assertTrue(tool_ids.issubset(_ALLOWED_WINGET_IDS))
        self.assertIn("9WZDNCRFJ4MV", tool_ids)
        self.assertIn("Nvidia.NvidiaApp", tool_ids)
        self.assertIn("Intel.IntelDriverAndSupportAssistant", tool_ids)

        # Desktop with old BIOS (>= 365 days) and no WUA firmware -> check_recommended
        hw_desktop = HardwareScanResult(
            system=SystemHardwareInfo(
                cpu_name="AMD Ryzen 7 7800X3D",
                chassis_type="Desktop",
                has_battery=False,
                system_manufacturer="System manufacturer",
                system_model="To be filled by O.E.M.",
                board_manufacturer="ASUSTeK COMPUTER INC.",
                board_product="ROG STRIX B650E-F GAMING WIFI",
                bios_vendor="American Megatrends Inc.",
                bios_version="1616",
                bios_date=now - timedelta(days=480),
                bios_age_days=480,
            )
        )
        prof_desktop = build_system_driver_profile(hw_desktop, None, firmware_alerts=[])
        self.assertFalse(prof_desktop.is_laptop)
        self.assertIn("ROG STRIX B650E-F", prof_desktop.device_label)
        self.assertIn("asus.com", prof_desktop.official_support_url)
        self.assertEqual(prof_desktop.bios_status.status, "check_recommended")

        # Recent BIOS with no firmware alert -> up_to_date
        hw_recent = HardwareScanResult(
            system=SystemHardwareInfo(
                chassis_type="Desktop",
                has_battery=False,
                board_manufacturer="MSI",
                board_product="MAG B650 TOMAHAWK",
                bios_version="1.90",
                bios_date=now - timedelta(days=45),
                bios_age_days=45,
            )
        )
        prof_recent = build_system_driver_profile(hw_recent, None, firmware_alerts=[])
        self.assertEqual(prof_recent.bios_status.status, "up_to_date")
        self.assertFalse(prof_recent.is_legacy_platform)
        self.assertTrue(bool(prof_recent.os_label))
        self.assertIn("msi.com", prof_recent.official_support_url)

        # Very old BIOS (>= 1460 days) -> is_legacy_platform True
        hw_legacy = HardwareScanResult(
            system=SystemHardwareInfo(
                chassis_type="Desktop",
                has_battery=False,
                board_manufacturer="MSI",
                board_product="Z270 TOMAHAWK (MS-7A68)",
                bios_version="1.60",
                bios_date=now - timedelta(days=3101),
                bios_age_days=3101,
            )
        )
        prof_legacy = build_system_driver_profile(hw_legacy, None, firmware_alerts=[])
        self.assertTrue(prof_legacy.is_legacy_platform)
        self.assertEqual(prof_legacy.bios_status.status, "check_recommended")
        self.assertTrue(bool(prof_legacy.os_label))

        # Missing hardware info -> unknown
        prof_unknown = build_system_driver_profile(None, None)
        self.assertEqual(prof_unknown.bios_status.status, "unknown")

    def test_build_official_support_url_vendors(self) -> None:
        self.assertIn("dell.com", build_official_support_url(True, "Dell Inc.", "XPS 15 9530"))
        self.assertIn("support.hp.com", build_official_support_url(True, "HP", "Victus 16"))
        self.assertIn("monsternotebook.com.tr", build_official_support_url(True, "Monster", "Tulpar T7"))
        self.assertIn("catalog.update.microsoft.com", build_official_support_url(False, "", ""))

    def test_estimate_driver_backup_essential_vs_full(self) -> None:
        scan = DriverScanResult(
            drivers=[
                _make_drv("NVIDIA GeForce RTX 4070", "Display", "oem12.inf"),
                _make_drv("NVIDIA Audio", "Display", "oem12.inf"),  # duplicate inf
                _make_drv("Intel Wi-Fi", "Net", "oem5.inf"),
                _make_drv("Realtek Audio", "MEDIA", "oem7.inf"),
                _make_drv("Inbox Disk", "DiskDrive", "disk.inf"),  # not oem*.inf
            ]
        )
        with patch("core.driver_updater._lookup_driverstore_size_bytes", return_value=None):
            est = estimate_driver_backup(scan)

        self.assertEqual(est.gpu_count, 1)
        self.assertEqual(est.essential_count, 2)
        self.assertEqual(est.total_third_party_count, 3)
        self.assertEqual(est.essential_estimated_bytes, 2 * 22 * 1024 * 1024)
        self.assertEqual(est.total_estimated_bytes, (2 * 22 + 850) * 1024 * 1024)

        empty_est = estimate_driver_backup(None)
        self.assertEqual(empty_est.total_third_party_count, 0)
        self.assertEqual(empty_est.total_estimated_bytes, 0)


class TestDriverUpdaterSafety(unittest.TestCase):
    def test_install_wua_driver_updates_safety_guards_and_demo(self) -> None:
        # Empty IDs rejected
        res_empty = install_wua_driver_updates([], demo_mode=False)
        self.assertFalse(res_empty["ok"])

        # Non-admin blocked in real mode (never invokes subprocess)
        with patch("core.driver_updater.is_admin", return_value=False), patch(
            "core.driver_updater.subprocess.Popen"
        ) as mock_popen:
            res_non_admin = install_wua_driver_updates(["id-1"], demo_mode=False)
            self.assertFalse(res_non_admin["ok"])
            self.assertTrue(res_non_admin.get("admin_required"))
            mock_popen.assert_not_called()

        # Demo mode simulates cleanly without touching OS
        progress_events: list[tuple[str, int]] = []
        with patch("core.driver_updater.subprocess.Popen") as mock_popen:
            res_demo = install_wua_driver_updates(
                ["demo-1", "demo-2"],
                create_restore_point=True,
                progress_cb=lambda line, pct: progress_events.append((line, pct)),
                demo_mode=True,
            )
            self.assertTrue(res_demo["ok"])
            self.assertEqual(res_demo["installed_count"], 2)
            self.assertEqual(res_demo["failed_count"], 0)
            self.assertTrue(res_demo["restore_point_ok"])
            self.assertGreaterEqual(len(progress_events), 3)
            mock_popen.assert_not_called()

    def test_install_winget_tool_allowlist_and_demo(self) -> None:
        # Arbitrary/unapproved package ID strictly rejected even in demo mode
        with patch("core.driver_updater.subprocess.Popen") as mock_popen:
            for bad_id in ("Evil.Malware", "Microsoft.PowerShell; calc", "", "7zip.7zip"):
                res_bad = install_winget_tool(bad_id, demo_mode=True)
                self.assertFalse(res_bad["ok"], f"Expected rejection for {bad_id!r}")
                self.assertIn("allowlist", res_bad["error"].lower())
            mock_popen.assert_not_called()

        # Curated ID allowed in demo mode without invoking subprocess
        with patch("core.driver_updater.subprocess.Popen") as mock_popen:
            res_ok = install_winget_tool("Nvidia.NvidiaApp", demo_mode=True)
            self.assertTrue(res_ok["ok"])
            self.assertEqual(res_ok["winget_id"], "Nvidia.NvidiaApp")
            mock_popen.assert_not_called()

        # Real mode requires admin
        with patch("core.driver_updater.is_admin", return_value=False), patch(
            "core.driver_updater.subprocess.Popen"
        ) as mock_popen:
            res_no_admin = install_winget_tool("Nvidia.NvidiaApp", demo_mode=False)
            self.assertFalse(res_no_admin["ok"])
            self.assertTrue(res_no_admin.get("admin_required"))
            mock_popen.assert_not_called()

    def test_export_and_restore_safety_guards_and_demo(self) -> None:
        # Empty folder rejected
        self.assertFalse(export_drivers_backup("", demo_mode=False)["ok"])
        self.assertFalse(restore_drivers_from_folder("", demo_mode=False)["ok"])

        # Non-admin blocked
        with patch("core.driver_updater.is_admin", return_value=False), patch(
            "core.driver_updater.subprocess.Popen"
        ) as mock_popen, patch("core.driver_updater.subprocess.run") as mock_run:
            r_exp = export_drivers_backup(r"C:\Temp\Drivers", demo_mode=False)
            r_res = restore_drivers_from_folder(r"C:\Temp\Drivers", demo_mode=False)
            self.assertFalse(r_exp["ok"])
            self.assertTrue(r_exp.get("admin_required"))
            self.assertFalse(r_res["ok"])
            self.assertTrue(r_res.get("admin_required"))
            mock_popen.assert_not_called()
            mock_run.assert_not_called()

        # Invalid folder / folder without .inf files rejected even when admin
        with patch("core.driver_updater.is_admin", return_value=True), patch(
            "core.driver_updater.subprocess.Popen"
        ) as mock_popen:
            r_missing = restore_drivers_from_folder(r"C:\NonExistent_WhyCrash_Test_Folder_9999", demo_mode=False)
            self.assertFalse(r_missing["ok"])
            with tempfile.TemporaryDirectory() as tmpdir:
                r_no_inf = restore_drivers_from_folder(tmpdir, demo_mode=False)
                self.assertFalse(r_no_inf["ok"])
                self.assertIn(".inf", r_no_inf["error"].lower())
            mock_popen.assert_not_called()

        # Demo mode simulates safely without creating files or running pnputil
        demo_drv = generate_demo_drivers()
        with patch("core.driver_updater.subprocess.Popen") as mock_popen, patch(
            "core.driver_updater.subprocess.run"
        ) as mock_run:
            r_exp_demo = export_drivers_backup(
                r"C:\Fake\DemoBackup", include_gpu=False, drv_scan=demo_drv, demo_mode=True
            )
            r_res_demo = restore_drivers_from_folder(r"C:\Fake\DemoBackup", demo_mode=True)
            self.assertTrue(r_exp_demo["ok"])
            self.assertTrue(r_res_demo["ok"])
            mock_popen.assert_not_called()
            mock_run.assert_not_called()

    def test_inspect_inf_driver_versions_and_archive_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            inf_path = tmp / "e1d.inf"
            inf_path.write_text("[Version]\nSignature=\"$WINDOWS NT$\"\nDriverVer = 11/16/2025, 12.19.2.66\n", encoding="utf-8")
            versions = inspect_inf_driver_versions(tmp)
            self.assertEqual(versions, ["e1d.inf: 11/16/2025, 12.19.2.66"])

            # Reject unsupported extension (.exe)
            exe_file = tmp / "setup.exe"
            exe_file.write_bytes(b"MZ")
            res_exe = install_driver_from_archive(str(exe_file), demo_mode=True)
            self.assertFalse(res_exe["ok"])
            self.assertIn(".cab", res_exe["error"].lower())

            # Non-admin blocked in real mode
            cab_file = tmp / "intel.cab"
            cab_file.write_bytes(b"MSCF")
            with patch("core.driver_updater.is_admin", return_value=False), patch(
                "core.driver_updater.subprocess.Popen"
            ) as mock_popen, patch("core.driver_updater.subprocess.run") as mock_run:
                res_no_admin = install_driver_from_archive(str(cab_file), demo_mode=False)
                self.assertFalse(res_no_admin["ok"])
                self.assertTrue(res_no_admin.get("admin_required"))
                mock_popen.assert_not_called()
                mock_run.assert_not_called()

            # Block zip-slip path traversal
            slip_zip = tmp / "slip.zip"
            with zipfile.ZipFile(slip_zip, "w") as zf:
                zf.writestr("../../evil.inf", "[Version]\nDriverVer=01/01/2025, 1.0.0.0\n")
            with patch("core.driver_updater.is_admin", return_value=True), patch(
                "core.driver_updater.subprocess.Popen"
            ) as mock_popen:
                res_slip = install_driver_from_archive(str(slip_zip), demo_mode=False)
                self.assertFalse(res_slip["ok"])
                self.assertIn("traversal", res_slip["error"].lower())
                mock_popen.assert_not_called()

            # Block Firmware INF inside .zip even when admin
            fw_zip = tmp / "bios_fw.zip"
            with zipfile.ZipFile(fw_zip, "w") as zf:
                zf.writestr(
                    "fw.inf",
                    "[Version]\nClass=Firmware\nClassGuid={f2e7dd72-6468-4e36-b6f1-6488f42c1b52}\nDriverVer=01/01/2026, 1.0\n",
                )
            with patch("core.driver_updater.is_admin", return_value=True), patch(
                "core.driver_updater.subprocess.Popen"
            ) as mock_popen:
                res_fw = install_driver_from_archive(str(fw_zip), demo_mode=False)
                self.assertFalse(res_fw["ok"])
                self.assertTrue(res_fw.get("firmware_blocked"))
                mock_popen.assert_not_called()

            # Demo mode succeeds safely without invoking subprocesses
            with patch("core.driver_updater.subprocess.Popen") as mock_popen, patch(
                "core.driver_updater.subprocess.run"
            ) as mock_run:
                res_demo = install_driver_from_archive(str(cab_file), demo_mode=True)
                self.assertTrue(res_demo["ok"])
                self.assertGreaterEqual(len(res_demo["log_lines"]), 2)
                mock_popen.assert_not_called()
                mock_run.assert_not_called()

    def test_inf_hardware_id_and_subsys_mismatch_guard(self) -> None:
        msi_audio = _make_drv("Realtek High Definition Audio", "MEDIA", "oem31.inf")
        msi_audio.hardware_id = r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892&SUBSYS_1462FA68&REV_1003"
        scan = DriverScanResult(drivers=[msi_audio])

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            # 1) Wrong OEM SUBSYS (.zip) must be blocked BEFORE pnputil runs
            wrong_inf = tmp / "hp_audio.inf"
            wrong_inf.write_text(
                "[Models]\n"
                "; Comment HDAUDIO\\FUNC_01&VEN_10EC&DEV_0892&SUBSYS_1462FA68\n"
                "%Dev%=Install, HDAUDIO\\FUNC_01&VEN_10EC&DEV_0892&SUBSYS_103C8888\n",
                encoding="utf-8",
            )
            found_wrong = inspect_inf_hardware_ids([wrong_inf])
            self.assertEqual(found_wrong, {r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892&SUBSYS_103C8888"})
            ok_w, matched_w, err_w = check_inf_hardware_compatibility([wrong_inf], scan)
            self.assertFalse(ok_w)
            self.assertEqual(matched_w, [])
            self.assertIn("SUBSYS", err_w)

            wrong_zip = tmp / "wrong_oem.zip"
            with zipfile.ZipFile(wrong_zip, "w") as zf:
                zf.write(wrong_inf, "hp_audio.inf")
            with patch("core.driver_updater.is_admin", return_value=True), patch(
                "core.driver_updater.subprocess.Popen"
            ) as mock_popen:
                res_mm = install_driver_from_archive(str(wrong_zip), drv_scan=scan, demo_mode=False)
                self.assertFalse(res_mm["ok"])
                self.assertTrue(res_mm.get("hardware_mismatch"))
                mock_popen.assert_not_called()

            # 2) Exact matching OEM SUBSYS -> compatible
            exact_inf = tmp / "msi_audio.inf"
            exact_inf.write_text(
                "[Models]\n%Dev%=Install, HDAUDIO\\FUNC_01&VEN_10EC&DEV_0892&SUBSYS_1462FA68\n",
                encoding="utf-8",
            )
            ok_e, matched_e, err_e = check_inf_hardware_compatibility([exact_inf], scan)
            self.assertTrue(ok_e)
            self.assertEqual(err_e, "")
            self.assertIn(r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892&SUBSYS_1462FA68", matched_e)

            # 3) Generic hardware ID (no SUBSYS) -> compatible
            gen_inf = tmp / "gen_audio.inf"
            gen_inf.write_text(
                "[Models]\n%Dev%=Install, HDAUDIO\\FUNC_01&VEN_10EC&DEV_0892\n",
                encoding="utf-8",
            )
            ok_g, matched_g, err_g = check_inf_hardware_compatibility([gen_inf], scan)
            self.assertTrue(ok_g)
            self.assertEqual(err_g, "")
            self.assertIn(r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892", matched_g)

    def test_static_security_and_i18n_invariants(self) -> None:
        # Zero shell=True in AST calls across all Driver Command Center files
        target_files = [
            "core/driver_scanner.py",
            "core/driver_updater.py",
            "core/hardware_scanner.py",
            "ui/driver_update_dialog.py",
            "ui/drivers_tab.py",
            "ui/main_window.py",
        ]
        for rel in target_files:
            src = (ROOT / rel).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"Forbidden shell=True call in {rel}:{node.lineno}")

        # PowerShell WUA installer double-checks firmware pattern
        updater_src = (ROOT / "core/driver_updater.py").read_text(encoding="utf-8")
        self.assertIn("SKIP_FW:", updater_src)
        self.assertIn("$fwPattern", updater_src)

        # No super().nativeEvent call in ui/main_window.py
        mw_src = (ROOT / "ui/main_window.py").read_text(encoding="utf-8")
        mw_tree = ast.parse(mw_src, filename="ui/main_window.py")
        for node in ast.walk(mw_tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "nativeEvent"
                and isinstance(node.func.value, ast.Call)
                and isinstance(node.func.value.func, ast.Name)
                and node.func.value.func.id == "super"
            ):
                self.fail("Forbidden super().nativeEvent() call in ui/main_window.py")

        # All drv.* keys referenced in UI exist in EN/TR/ES with identical placeholders
        locales = {
            lang: json.loads((ROOT / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
            for lang in ("en", "tr", "es")
        }
        key_re = re.compile(r'["\'](drv\.[a-zA-Z0-9_]+)["\']')
        ph_re = re.compile(r"\{[a-zA-Z0-9_]+\}")
        refs: set[str] = set()
        for rel in ("ui/drivers_tab.py", "ui/driver_update_dialog.py"):
            refs.update(key_re.findall((ROOT / rel).read_text(encoding="utf-8")))
        for m in re.findall(r'description_key=["\']([a-zA-Z0-9_]+)["\']', updater_src):
            refs.add(m if m.startswith("drv.") else f"drv.{m}")

        self.assertGreaterEqual(len(refs), 50)
        for k in sorted(refs):
            for lang in ("en", "tr", "es"):
                self.assertIn(k, locales[lang], f"Missing {k} in locales/{lang}.json")
            p_en = set(ph_re.findall(locales["en"][k]))
            self.assertEqual(p_en, set(ph_re.findall(locales["tr"][k])), f"Placeholder mismatch in tr for {k}")
            self.assertEqual(p_en, set(ph_re.findall(locales["es"][k])), f"Placeholder mismatch in es for {k}")


class TestDriverCommandCenterUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def test_drivers_tab_demo_trilingual_themes_missing_and_confirmations(self) -> None:
        tr = Translator("en")
        tab = DriversTabWidget(tr, "dark")
        try:
            hw = generate_demo_hardware()
            drv = generate_demo_drivers()
            wua = generate_demo_wua_drivers()

            tab.set_hardware_context(hw, is_demo=True)
            tab.set_wua_firmware_alerts(wua)
            tab.set_scan_result(drv)

            for lang in ("en", "tr", "es"):
                tr.set_language(lang)
                for theme in ("dark", "light"):
                    tab.apply_theme(theme)
                    tab.retranslate_ui()
                    self.assertFalse(tab.profile_badge.isHidden())
                    self.assertFalse(tab.bios_pill_btn.isHidden())
                    self.assertFalse(tab.stat_missing_lbl.isHidden())
                    self.assertTrue(bool(tab.cmd_title_lbl.text().strip()))

            # Check vendor tool buttons have translated tooltips (no raw tool_desc_* keys)
            tool_btns = [
                tab.tools_buttons_layout.itemAt(i).widget()
                for i in range(tab.tools_buttons_layout.count())
            ]
            self.assertGreater(len(tool_btns), 0)
            for btn in tool_btns:
                assert isinstance(btn, QPushButton)
                tip = btn.toolTip()
                self.assertNotIn("tool_desc_", tip, f"Untranslated tooltip key leaked: {tip!r}")

            # Filter to missing devices -> only the missing PCI device remains
            idx_missing = tab.status_filter.findData("missing")
            self.assertGreaterEqual(idx_missing, 0)
            tab.status_filter.setCurrentIndex(idx_missing)
            self.assertEqual(tab.table.rowCount(), 1)
            self.assertFalse(tab.btn_copy_hwid.isHidden())
            self.assertFalse(tab.btn_ms_catalog.isHidden())
            self.assertTrue(tab.btn_ms_catalog_exact.isHidden())
            self.assertFalse(tab.det_catalog_hint.isHidden())
            os_lbl = detect_windows_os_label()
            self.assertEqual(tab.det_catalog_hint.text(), tr.t("drv.catalog_guide_generic", os=os_lbl))
            self.assertIn("PCI\\VEN_8086&amp;DEV_43E0", tab.det_meta.text())

            # Copy Hardware ID updates clipboard
            tab._copy_current_hwid()
            cb = QApplication.clipboard()
            if cb is not None:
                self.assertEqual(cb.text(), r"PCI\VEN_8086&DEV_43E0")

            # Clicking a winget tool shows QMessageBox.question confirmation first; No cancels
            winget_tool = next(t for t in tab._profile.recommended_tools if t.winget_id)
            with patch.object(
                QMessageBox, "question", return_value=QMessageBox.StandardButton.No
            ) as mock_q, patch("ui.drivers_tab.WingetToolInstallWorker") as mock_worker:
                tab._on_vendor_tool_clicked(winget_tool)
                mock_q.assert_called_once()
                mock_worker.assert_not_called()
        finally:
            tab.close()

    def test_drivers_tab_legacy_banner_two_step_catalog_and_outdated_note(self) -> None:
        now = datetime.now()
        hw_legacy = HardwareScanResult(
            system=SystemHardwareInfo(
                chassis_type="Desktop",
                has_battery=False,
                board_manufacturer="MSI",
                board_product="Z270 TOMAHAWK (MS-7A68)",
                bios_version="1.60",
                bios_date=now - timedelta(days=3101),
                bios_age_days=3101,
            )
        )
        hw_recent = HardwareScanResult(
            system=SystemHardwareInfo(
                chassis_type="Desktop",
                has_battery=False,
                board_manufacturer="MSI",
                board_product="MAG B650 TOMAHAWK",
                bios_version="1.90",
                bios_date=now - timedelta(days=45),
                bios_age_days=45,
            )
        )
        old_audio = _make_drv("Realtek High Definition Audio", "MEDIA", "oem31.inf", age_days=2500, health_state="outdated")
        old_audio.hardware_id = r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892&SUBSYS_1462FA68&REV_1003"
        drv_scan = DriverScanResult(drivers=[old_audio])

        tr = Translator("en")
        tab = DriversTabWidget(tr, "dark")
        try:
            # Legacy hardware shows legacy banner
            tab.set_hardware_context(hw_legacy, is_demo=True)
            tab.set_scan_result(drv_scan)
            for lang in ("en", "tr", "es"):
                tr.set_language(lang)
                for theme in ("dark", "light"):
                    tab.apply_theme(theme)
                    tab.retranslate_ui()
                    self.assertFalse(tab.legacy_banner_lbl.isHidden())
                    self.assertFalse(tab.btn_ms_catalog_exact.isHidden())
                    self.assertFalse(tab.btn_ms_catalog.isHidden())
                    self.assertFalse(tab.det_catalog_hint.isHidden())
                    self.assertIn("SUBSYS_1462FA68", tab.det_catalog_hint.text())
                    self.assertFalse(tab.det_outdated_note.isHidden())
                    self.assertEqual(tab.det_outdated_note.text(), tr.t("drv.outdated_no_error_note"))

            # Recent hardware hides legacy banner
            tab.set_hardware_context(hw_recent, is_demo=True)
            self.assertTrue(tab.legacy_banner_lbl.isHidden())
        finally:
            tab.close()

    def test_verified_current_persistence_and_safety_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ini_path = str(Path(tmpdir) / "whycrash_test.ini")
            settings = QSettings(ini_path, QSettings.Format.IniFormat)
            keys = {
                make_verified_key("pnp", r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892", "6.0.1.8186"),
                make_verified_key("gpu", "NVIDIA GeForce GTX 1080 Ti", "32.0.15.8278"),
                make_verified_key("bios", "MSI Z270 TOMAHAWK (MS-7A68)", "1.60"),
            }
            save_verified_current_keys(keys, settings=settings)
            loaded = load_verified_current_keys(settings=settings)
            self.assertEqual(loaded, keys)

        # PnP safety: outdated error-free signed driver allowed, ANY error/event/unsigned/missing blocks
        drv = _make_drv("Realtek Audio", "MEDIA", "oem31.inf", age_days=2500, health_state="outdated")
        drv.hardware_id = r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892"
        drv.driver_version = "6.0.1.8186"
        self.assertTrue(can_verify_driver_current(drv))
        self.assertTrue(is_driver_verified_current(drv, keys))

        for mutate in (
            lambda d: setattr(d, "error_code", 43),
            lambda d: setattr(d, "related_events", 1),
            lambda d: setattr(d, "is_signed", False),
            lambda d: setattr(d, "is_missing", True),
            lambda d: setattr(d, "health_state", "warning"),
        ):
            bad = _make_drv("Realtek Audio", "MEDIA", "oem31.inf", age_days=2500, health_state="outdated")
            bad.hardware_id = drv.hardware_id
            bad.driver_version = drv.driver_version
            mutate(bad)
            self.assertFalse(can_verify_driver_current(bad))
            self.assertFalse(is_driver_verified_current(bad, keys))

        # GPU safety: attention/outdated crash-free allowed, crash or error blocks
        gpu = GpuDriverInfo(
            name="NVIDIA GeForce GTX 1080 Ti",
            vendor="NVIDIA",
            driver_version="32.0.15.8278",
            friendly_version="582.78",
            driver_date=datetime.now() - timedelta(days=200),
            age_days=200,
            status="OK",
            error_code=0,
            crash_count=0,
            health_state="attention",
        )
        self.assertTrue(can_verify_gpu_current(gpu))
        self.assertTrue(is_gpu_verified_current(gpu, keys))
        gpu.crash_count = 1
        self.assertFalse(is_gpu_verified_current(gpu, keys))
        gpu.crash_count = 0
        gpu.error_code = 43
        self.assertFalse(is_gpu_verified_current(gpu, keys))

        # BIOS safety: check_recommended without WUA alert allowed; WUA firmware alert immediately overrides
        hw = HardwareScanResult(
            system=SystemHardwareInfo(
                chassis_type="Desktop",
                has_battery=False,
                board_manufacturer="MSI",
                board_product="Z270 TOMAHAWK (MS-7A68)",
                bios_version="1.60",
                bios_date=datetime.now() - timedelta(days=3101),
                bios_age_days=3101,
            )
        )
        prof_ok = build_system_driver_profile(hw, None, firmware_alerts=[])
        self.assertTrue(can_verify_bios_current(prof_ok.bios_status))
        self.assertTrue(is_bios_verified_current(prof_ok, keys))

        fw = WuaDriverUpdate("fw1", "MSI - Firmware - 1.70", driver_class="Firmware", is_firmware=True)
        prof_fw = build_system_driver_profile(hw, None, firmware_alerts=[fw])
        self.assertFalse(can_verify_bios_current(prof_fw.bios_status))
        self.assertFalse(is_bios_verified_current(prof_fw, keys))

    def test_drivers_tab_verify_undo_reset_and_demo_isolation(self) -> None:
        now = datetime.now()
        hw = HardwareScanResult(
            system=SystemHardwareInfo(
                chassis_type="Desktop",
                has_battery=False,
                board_manufacturer="MSI",
                board_product="Z270 TOMAHAWK (MS-7A68)",
                bios_version="1.60",
                bios_date=now - timedelta(days=3101),
                bios_age_days=3101,
            )
        )
        gpu = GpuDriverInfo(
            name="NVIDIA GeForce GTX 1080 Ti",
            vendor="NVIDIA",
            driver_version="32.0.15.8278",
            friendly_version="582.78",
            driver_date=now - timedelta(days=190),
            age_days=190,
            status="OK",
            error_code=0,
            crash_count=0,
            health_state="attention",
        )
        old_audio = _make_drv("Realtek High Definition Audio", "MEDIA", "oem31.inf", age_days=2500, health_state="outdated")
        old_audio.hardware_id = r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892&SUBSYS_1462FA68&REV_1003"
        drv_scan = DriverScanResult(gpus=[gpu], drivers=[old_audio])

        tr = Translator("tr")
        with patch("ui.drivers_tab.save_verified_current_keys") as mock_save:
            tab = DriversTabWidget(tr, "dark")
            try:
                tab.set_hardware_context(hw, is_demo=True)
                tab.set_scan_result(drv_scan)

                self.assertTrue(tab.btn_reset_verified.isHidden())
                self.assertFalse(tab.btn_verify_driver.isHidden())
                self.assertFalse(tab.btn_verify_bios.isHidden())
                self.assertTrue(tab.stat_prob_lbl.text().endswith(": 1"))

                # Verify PnP driver -> drops problem count to 0 and shows state_verified
                tab._toggle_current_driver_verified()
                self.assertTrue(tab.stat_prob_lbl.text().endswith(": 0"))
                self.assertEqual(tab.det_badge.text(), tr.t("drv.state_verified").upper())
                self.assertTrue(tab.det_outdated_note.isHidden())
                self.assertFalse(tab.btn_reset_verified.isHidden())

                # Undo PnP driver -> returns to outdated & problem count 1
                tab._toggle_current_driver_verified()
                self.assertTrue(tab.stat_prob_lbl.text().endswith(": 1"))
                self.assertEqual(tab.det_badge.text(), tr.t("drv.state_outdated").upper())

                # Verify GPU & BIOS
                tab._toggle_gpu_verified(gpu)
                tab._toggle_bios_verified()
                self.assertIn(tr.t("drv.bios_verified", ver="1.60"), tab.bios_pill_btn.text())
                self.assertEqual(len(tab._active_verified_keys()), 2)

                # Reset all via confirmation dialog
                with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
                    tab._on_reset_verified_clicked()
                self.assertEqual(len(tab._active_verified_keys()), 0)
                self.assertTrue(tab.btn_reset_verified.isHidden())

                # Demo mode MUST NEVER write to QSettings
                mock_save.assert_not_called()
            finally:
                tab.close()

    def test_driver_update_dialog_bios_readonly_and_confirmation(self) -> None:
        hw = generate_demo_hardware()
        drv = generate_demo_drivers()
        wua = generate_demo_wua_drivers()
        profile = build_system_driver_profile(hw, drv, firmware_alerts=wua)

        for lang in ("en", "tr", "es"):
            tr = Translator(lang)
            for theme in ("dark", "light"):
                dlg = DriverUpdateDialog(
                    translator=tr,
                    theme=theme,
                    profile=profile,
                    initial_updates=wua,
                    is_demo=True,
                )
                try:
                    # BIOS/UEFI read-only banner renders with firmware title
                    self.assertFalse(dlg.firmware_banner.isHidden())
                    self.assertEqual(len(dlg.firmware_alerts), 1)
                    self.assertIn("Lenovo - Firmware - 1.15.0.0", dlg.fw_titles_lbl.text())

                    # BIOS/UEFI item is STRICTLY EXCLUDED from installable table checkboxes
                    self.assertEqual(dlg.table.rowCount(), 3)
                    for row in range(dlg.table.rowCount()):
                        title = dlg.table.item(row, 1).text()
                        self.assertNotIn("Firmware", title)
                        self.assertNotIn("BIOS", title)

                    # Restore point checked by default
                    self.assertTrue(dlg.chk_restore_point.isChecked())

                    # Clicking Install prompts confirmation; No aborts without starting worker
                    with patch.object(
                        QMessageBox, "question", return_value=QMessageBox.StandardButton.No
                    ) as mock_q, patch("ui.driver_update_dialog.WuaDriverInstallWorker") as mock_w:
                        dlg._on_install_clicked()
                        mock_q.assert_called_once()
                        mock_w.assert_not_called()
                finally:
                    dlg.close()

    def test_driver_backup_dialog_modes_and_confirmations(self) -> None:
        drv = generate_demo_drivers()
        for lang in ("en", "tr", "es"):
            tr = Translator(lang)
            for theme in ("dark", "light"):
                dlg = DriverBackupDialog(
                    translator=tr,
                    theme=theme,
                    drv_scan=drv,
                    is_demo=True,
                )
                try:
                    # Essential mode selected by default
                    self.assertTrue(dlg.rb_essential.isChecked())
                    self.assertFalse(dlg.rb_full.isChecked())

                    # Export asks QMessageBox.question confirmation first; No cancels
                    dlg.export_dir_edit.setText(r"C:\Temp\WhyCrashDemoBackup")
                    with patch.object(
                        QMessageBox, "question", return_value=QMessageBox.StandardButton.No
                    ) as mock_q, patch("ui.driver_update_dialog.DriverBackupWorker") as mock_w:
                        dlg._on_export_clicked()
                        mock_q.assert_called_once()
                        mock_w.assert_not_called()

                    # Restore asks QMessageBox.warning confirmation first; No cancels
                    dlg.restore_dir_edit.setText(r"C:\Temp\WhyCrashDemoBackup")
                    with patch.object(
                        QMessageBox, "warning", return_value=QMessageBox.StandardButton.No
                    ) as mock_warn, patch("ui.driver_update_dialog.DriverBackupWorker") as mock_w:
                        dlg._on_restore_clicked()
                        mock_warn.assert_called_once()
                        mock_w.assert_not_called()

                    # Archive (.cab / .zip) section acceptsDrops and asks QMessageBox.warning first; No cancels
                    self.assertTrue(dlg.acceptDrops())
                    dlg.archive_file_edit.setText(r"C:\Temp\intel_lan.cab")
                    with patch.object(
                        QMessageBox, "warning", return_value=QMessageBox.StandardButton.No
                    ) as mock_warn, patch("ui.driver_update_dialog.DriverBackupWorker") as mock_w:
                        dlg._on_archive_clicked()
                        mock_warn.assert_called_once()
                        mock_w.assert_not_called()

                    # Rejects invalid archive extension without prompting confirmation
                    dlg.archive_file_edit.setText(r"C:\Temp\setup.exe")
                    with patch.object(QMessageBox, "warning") as mock_warn, patch(
                        "ui.driver_update_dialog.DriverBackupWorker"
                    ) as mock_w:
                        dlg._on_archive_clicked()
                        mock_warn.assert_not_called()
                        mock_w.assert_not_called()
                        self.assertFalse(dlg.status_banner.isHidden())

                    # Localized hardware_mismatch and firmware_blocked banners
                    dlg._on_worker_finished({"ok": False, "hardware_mismatch": True, "error": "raw"})
                    self.assertEqual(dlg.status_banner.text(), tr.t("drv.bkp_archive_mismatch"))
                    dlg._on_worker_finished({"ok": False, "firmware_blocked": True, "error": "raw"})
                    self.assertEqual(dlg.status_banner.text(), tr.t("drv.bkp_archive_firmware_blocked"))
                finally:
                    dlg.close()

    def test_pending_driver_badge_refresh_and_dialog_sync(self) -> None:
        tr = Translator("tr")
        tab = DriversTabWidget(tr, theme="dark")
        try:
            tab.set_hardware_context(generate_demo_hardware(), is_demo=False)
            tab.set_scan_result(generate_demo_drivers())

            pending_drv = PendingUpdate(
                title="Realtek Semiconductor Corp. - MEDIA - 6.0.1.8098",
                kb_id="",
                category="driver",
                is_mandatory=False,
                size_bytes=int(127.1 * 1024 * 1024),
            )
            stale_inst = WuaDriverUpdate(
                update_id="inst-1",
                title="Realtek Semiconductor Corp. - MEDIA - 6.0.1.8098",
                driver_class="Sound",
                driver_manufacturer="Realtek",
                driver_model="Realtek High Definition Audio",
                driver_ver_date="2017-03-21",
                size_bytes=int(127.1 * 1024 * 1024),
                is_firmware=False,
            )
            fw_alert = WuaDriverUpdate(
                update_id="fw-1",
                title="MSI System Firmware - 1.70",
                driver_class="Firmware",
                driver_manufacturer="MSI",
                driver_model="System Firmware",
                driver_ver_date="2026-01-01",
                size_bytes=8 * 1024 * 1024,
                is_firmware=True,
            )

            # 1. Pending driver displays (1) on button and shows gpu_wu_badge
            tab.set_pending_driver_updates([pending_drv])
            self.assertTrue(tab.btn_scan_updates.text().endswith("(1)"))
            self.assertFalse(tab.gpu_wu_badge.isHidden())

            # 2. Clearing pending drivers in non-demo mode drops installable cache while keeping firmware alerts
            tab.set_wua_firmware_alerts([stale_inst, fw_alert])
            tab.set_pending_driver_updates([])
            self.assertFalse(tab.btn_scan_updates.text().endswith("(1)"))
            self.assertTrue(tab.gpu_wu_badge.isHidden())
            self.assertEqual([u.update_id for u in tab._firmware_alerts], ["fw-1"])
            self.assertEqual([u.update_id for u in tab._wua_updates], ["fw-1"])

            # 3. Dialog completed scan with 0 installable clears (1) and emits wua_pending_refresh_requested
            tab.set_pending_driver_updates([pending_drv])
            refresh_hits: list[bool] = []
            changed_hits: list[bool] = []
            tab.wua_pending_refresh_requested.connect(lambda: refresh_hits.append(True))
            tab.drivers_changed.connect(lambda: changed_hits.append(True))

            mock_dlg_clean = MagicMock()
            mock_dlg_clean.changed = False
            mock_dlg_clean.scan_completed = True
            mock_dlg_clean.last_updates = []
            mock_dlg_clean.installable_updates = []
            mock_dlg_clean.firmware_alerts = []
            with patch("ui.drivers_tab.DriverUpdateDialog", return_value=mock_dlg_clean):
                tab._open_update_dialog()
            self.assertFalse(tab.btn_scan_updates.text().endswith("(1)"))
            self.assertTrue(tab.gpu_wu_badge.isHidden())
            self.assertEqual(len(refresh_hits), 1)
            self.assertEqual(len(changed_hits), 0)

            # 4. Dialog with changed=True clears (1), preserves firmware alert, and emits drivers_changed
            tab.set_pending_driver_updates([pending_drv])
            mock_dlg_changed = MagicMock()
            mock_dlg_changed.changed = True
            mock_dlg_changed.scan_completed = True
            mock_dlg_changed.last_updates = [stale_inst, fw_alert]
            mock_dlg_changed.installable_updates = [stale_inst]
            mock_dlg_changed.firmware_alerts = [fw_alert]
            with patch("ui.drivers_tab.DriverUpdateDialog", return_value=mock_dlg_changed):
                tab._open_update_dialog()
            self.assertFalse(tab.btn_scan_updates.text().endswith("(1)"))
            self.assertTrue(tab.gpu_wu_badge.isHidden())
            self.assertEqual([u.update_id for u in tab._firmware_alerts], ["fw-1"])
            self.assertEqual(len(changed_hits), 1)

            # 5. Failed/cancelled dialog scan keeps existing (1) badge unchanged
            tab.set_pending_driver_updates([pending_drv])
            mock_dlg_fail = MagicMock()
            mock_dlg_fail.changed = False
            mock_dlg_fail.scan_completed = False
            mock_dlg_fail.last_updates = []
            mock_dlg_fail.installable_updates = []
            mock_dlg_fail.firmware_alerts = []
            with patch("ui.drivers_tab.DriverUpdateDialog", return_value=mock_dlg_fail):
                tab._open_update_dialog()
            self.assertTrue(tab.btn_scan_updates.text().endswith("(1)"))
            self.assertFalse(tab.gpu_wu_badge.isHidden())
            self.assertEqual(len(refresh_hits), 1)
            self.assertEqual(len(changed_hits), 1)
        finally:
            tab.close()

    def test_microsoft_catalog_urls_always_sorted_newest_first(self) -> None:
        url_gen = microsoft_catalog_url(r"PCI\VEN_10EC&DEV_8168&REV_15", "Realtek PCIe")
        self.assertIn("&scol=DateComputed&sdir=desc", url_gen)

        url_exact = microsoft_catalog_exact_url(
            r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_1462FA68&REV_1003"
        )
        self.assertIn("&scol=DateComputed&sdir=desc", url_exact)

    def test_resolve_driver_download_sources_vendor_and_oem_priority(self) -> None:
        def _drv(name: str, cls: str, mfg: str = "", hint: str = "") -> DriverRecord:
            return DriverRecord(
                device_name=name,
                device_class=cls,
                manufacturer=mfg,
                driver_version="1.0.0.0",
                driver_date=datetime(2024, 1, 1),
                age_days=30,
                inf_name="oem1.inf",
                is_signed=True,
                signer="Microsoft",
                hardware_vendor_hint=hint,
            )

        # Intel AX210 model query
        intel_srcs = resolve_driver_download_sources(
            _drv("Intel(R) Wi-Fi 6E AX210 160MHz", "NET", "Intel", "Intel"),
            oem_support_url="https://pcsupport.lenovo.com/search?query=Yoga",
            oem_device_label="Lenovo Yoga",
        )
        self.assertEqual(len(intel_srcs), 2)
        self.assertEqual(intel_srcs[0].kind, "vendor")
        self.assertIn("intel.com/content/www/us/en/search.html?q=AX210%20driver", intel_srcs[0].url)
        self.assertEqual(intel_srcs[1].kind, "oem")

        # Realtek Audio -> OEM first + note_key, then Realtek
        rtk_audio = resolve_driver_download_sources(
            _drv("Realtek High Definition Audio", "MEDIA", "Realtek", "Realtek"),
            oem_support_url="https://www.asus.com/support/download-center/",
            oem_device_label="ASUS ROG",
        )
        self.assertEqual(rtk_audio[0].kind, "oem")
        self.assertEqual(rtk_audio[0].note_key, "drv.source_note_oem_audio")
        self.assertIn("realtek.com/en/downloads", rtk_audio[1].url)

        # MediaTek Wi-Fi -> OEM only (no fake direct mirror)
        mtk_srcs = resolve_driver_download_sources(
            _drv("MediaTek Wi-Fi 6 MT7921", "NET", "MediaTek", "MediaTek"),
            oem_support_url="https://www.msi.com/support/download",
            oem_device_label="MSI",
        )
        self.assertEqual(len(mtk_srcs), 1)
        self.assertEqual(mtk_srcs[0].kind, "oem")
        self.assertEqual(mtk_srcs[0].note_key, "drv.source_note_oem_chip")

        # NVIDIA, AMD, Samsung, WD/SanDisk, Logitech
        self.assertIn(
            "nvidia.com",
            resolve_driver_download_sources(_drv("NVIDIA RTX 4070", "DISPLAY", "NVIDIA", "NVIDIA"))[0].url,
        )
        self.assertIn(
            "amd.com",
            resolve_driver_download_sources(_drv("AMD Radeon RX 7800", "DISPLAY", "AMD", "AMD"))[0].url,
        )
        self.assertIn(
            "samsung.com",
            resolve_driver_download_sources(_drv("Samsung NVMe Controller", "SCSIADAPTER", "Samsung", "Samsung"))[0].url,
        )
        self.assertIn(
            "support-en.wd.com",
            resolve_driver_download_sources(_drv("WD Black SN850X", "DISKDRIVE", "Western Digital", "WD/SanDisk"))[0].url,
        )
        self.assertIn(
            "support.logi.com",
            resolve_driver_download_sources(_drv("Logitech G Pro", "HIDCLASS", "Logitech", "Logitech"))[0].url,
        )

        # Catalog URL must never be emitted as OEM slot
        no_oem = resolve_driver_download_sources(
            _drv("Generic Chip", "SYSTEM"),
            oem_support_url="https://www.catalog.update.microsoft.com/Home.aspx",
            oem_device_label="Generic",
        )
        self.assertEqual(no_oem, [])

    def test_classify_catalog_entry_relation(self) -> None:
        self.assertEqual(
            classify_catalog_entry_relation(
                "10.79.50.1003", datetime(2025, 10, 2), "10.60.615.2022", datetime(2022, 6, 15)
            ),
            "newer",
        )
        self.assertEqual(
            classify_catalog_entry_relation(
                "10.50.0.1", datetime(2021, 1, 1), "10.60.615.2022", datetime(2022, 6, 15)
            ),
            "older",
        )
        self.assertEqual(
            classify_catalog_entry_relation(
                "10.60.615.2022", datetime(2022, 6, 15), "10.60.615.2022", datetime(2022, 6, 15)
            ),
            "same",
        )
        # Different major -> date comparison
        self.assertEqual(
            classify_catalog_entry_relation(
                "32.0.15.6094", datetime(2025, 1, 10), "31.0.15.5123", datetime(2024, 1, 10)
            ),
            "newer",
        )
        # Placeholder 2006-06-21 installed date ignored when major differs
        self.assertEqual(
            classify_catalog_entry_relation(
                "2.0.0.1", datetime(2024, 5, 1), "10.0.19041.1", datetime(2006, 6, 21)
            ),
            "older",  # falls back to tuple compare when date is placeholder
        )
        self.assertEqual(
            classify_catalog_entry_relation("n/a", None, "", None),
            "unknown",
        )

    def test_parse_ms_catalog_html_sorting_firmware_and_os(self) -> None:
        fixture = """
        <table>
          <tr id="aaaaaaaa-1111-4111-8111-111111111101_R0">
            <td></td>
            <td><a href="javascript:void(0);">Old Realtek Driver (10.42.526.2020)</a></td>
            <td>Windows 10, version 1903 and later, Servicing Drivers</td>
            <td>Drivers (Networking)</td>
            <td>5/26/2020</td>
            <td>10.42.526.2020</td>
            <td>480 KB 491520</td>
          </tr>
          <tr id="aaaaaaaa-1111-4111-8111-111111111102_R1">
            <td></td>
            <td><a href="javascript:void(0);">New Realtek Driver (10.79.50.1003)</a></td>
            <td>Windows 11 Client, version 24H2 and later, Servicing Drivers</td>
            <td>Drivers (Networking)</td>
            <td>10/2/2025</td>
            <td>n/a</td>
            <td>584 KB 598115</td>
          </tr>
          <tr id="aaaaaaaa-1111-4111-8111-111111111103_R2">
            <td></td>
            <td><a href="javascript:void(0);">Lenovo System Firmware Update</a></td>
            <td>Windows 11 Client, Servicing Drivers</td>
            <td>Firmware</td>
            <td>12/1/2025</td>
            <td>1.15.0.0</td>
            <td>12.0 MB 12582912</td>
          </tr>
          <tr id="aaaaaaaa-1111-4111-8111-111111111104_R3">
            <td></td>
            <td><a href="javascript:void(0);">Legacy Win7 Realtek Driver (10.99.0.1)</a></td>
            <td>Windows 7</td>
            <td>Drivers (Networking)</td>
            <td>11/1/2025</td>
            <td>10.99.0.1</td>
            <td>300 KB 307200</td>
          </tr>
        </table>
        """
        entries = parse_ms_catalog_html(
            fixture,
            installed_ver="10.60.615.2022",
            installed_dt=datetime(2022, 6, 15),
            os_label="Windows 11",
        )
        self.assertEqual(len(entries), 4)
        # First row: newest compatible non-firmware
        self.assertEqual(entries[0].update_id, "aaaaaaaa-1111-4111-8111-111111111102")
        self.assertEqual(entries[0].version, "10.79.50.1003")  # extracted from title
        self.assertEqual(entries[0].version_relation, "newer")
        self.assertTrue(entries[0].os_compatible)
        self.assertEqual(entries[0].size_display, "584 KB")
        self.assertEqual(entries[0].size_bytes, 598115)
        # Second row: older compatible non-firmware
        self.assertEqual(entries[1].update_id, "aaaaaaaa-1111-4111-8111-111111111101")
        self.assertEqual(entries[1].version_relation, "older")
        # Third row: Win7 incompatible on Win11
        self.assertEqual(entries[2].update_id, "aaaaaaaa-1111-4111-8111-111111111104")
        self.assertFalse(entries[2].os_compatible)
        # Fourth row: Firmware strictly last & flagged
        self.assertEqual(entries[3].update_id, "aaaaaaaa-1111-4111-8111-111111111103")
        self.assertTrue(entries[3].is_firmware)

    def test_ms_catalog_download_allowlist_and_safety_guards(self) -> None:
        self.assertTrue(
            is_allowed_ms_download_url(
                "https://catalog.s.download.windowsupdate.com/d/msdownload/update/driver/test.cab"
            )
        )
        self.assertFalse(is_allowed_ms_download_url("https://evil.example.com/driver.cab"))
        self.assertFalse(is_allowed_ms_download_url("https://catalog.s.download.windowsupdate.com/test.zip"))
        self.assertFalse(is_allowed_ms_download_url("file:///C:/Windows/System32/test.cab"))

        # Reject invalid UUID
        self.assertEqual(fetch_ms_catalog_download_urls("not-a-uuid", demo_mode=False), [])
        # Demo mode returns synthetic official host .cab offline
        demo_urls = fetch_ms_catalog_download_urls(
            "11111111-1111-4111-8111-111111111101", demo_mode=True
        )
        self.assertEqual(len(demo_urls), 1)
        self.assertTrue(is_allowed_ms_download_url(demo_urls[0]))

        # Firmware blocked even in demo mode
        fw_entry = CatalogDriverEntry(
            update_id="11111111-1111-4111-8111-111111111103",
            title="Dell System Firmware 1.2.3",
            products="Windows 11",
            classification="Firmware",
            last_updated="2026-01-01",
            last_updated_dt=datetime(2026, 1, 1),
            version="1.2.3",
            size_bytes=1024,
            size_display="1 KB",
            is_firmware=True,
        )
        fw_res = download_and_install_catalog_driver(fw_entry, demo_mode=True)
        self.assertFalse(fw_res["ok"])
        self.assertTrue(fw_res.get("firmware_blocked"))

        # Non-admin blocked outside demo
        normal_entry = CatalogDriverEntry(
            update_id="11111111-1111-4111-8111-111111111101",
            title="Realtek Net Driver 10.79.50.1003",
            products="Windows 11",
            classification="Drivers",
            last_updated="2026-01-01",
            last_updated_dt=datetime(2026, 1, 1),
            version="10.79.50.1003",
            size_bytes=1024,
            size_display="1 KB",
            is_firmware=False,
        )
        with patch("core.driver_updater.is_admin", return_value=False):
            na_res = download_and_install_catalog_driver(normal_entry, demo_mode=False)
        self.assertFalse(na_res["ok"])
        self.assertTrue(na_res.get("admin_required"))

        # Demo mode succeeds offline
        ok_res = download_and_install_catalog_driver(normal_entry, demo_mode=True)
        self.assertTrue(ok_res["ok"])

        # search_ms_catalog in demo mode works offline
        demo_rows = search_ms_catalog(
            "PCI\\VEN_10EC&DEV_8168",
            installed_ver="10.60.615.2022",
            installed_dt=datetime(2022, 6, 15),
            os_label="Windows 11",
            demo_mode=True,
        )
        self.assertEqual(len(demo_rows), 3)
        self.assertEqual(demo_rows[0].version_relation, "newer")
        self.assertEqual(demo_rows[1].version_relation, "older")
        self.assertTrue(demo_rows[2].is_firmware)

    def test_annotate_wua_updates_against_installed_flags_older_only(self) -> None:
        drv_scan = DriverScanResult(
            drivers=[
                DriverRecord(
                    device_name="Realtek PCIe GbE Family Controller",
                    device_class="NET",
                    manufacturer="Realtek",
                    driver_version="10.79.50.1003",
                    driver_date=datetime(2025, 10, 2),
                    age_days=10,
                    inf_name="oem1.inf",
                    is_signed=True,
                    signer="Microsoft",
                )
            ]
        )
        u_older = WuaDriverUpdate(
            update_id="w1",
            title="Realtek - Net - 10.60.615.2022",
            driver_class="NET",
            driver_manufacturer="Realtek",
            driver_model="Realtek PCIe GbE Family Controller",
            driver_ver_date="2022-06-15",
        )
        u_newer = WuaDriverUpdate(
            update_id="w2",
            title="Realtek - Net - 10.85.10.1000",
            driver_class="NET",
            driver_manufacturer="Realtek",
            driver_model="Realtek PCIe GbE Family Controller",
            driver_ver_date="2026-04-10",
        )
        annotate_wua_updates_against_installed([u_older, u_newer], drv_scan)
        self.assertTrue(u_older.is_older_than_installed)
        self.assertEqual(u_older.installed_version, "10.79.50.1003")
        self.assertFalse(u_newer.is_older_than_installed)

    def test_catalog_dialog_wua_unchecked_and_tab_buttons_trilingual(self) -> None:
        from ui.driver_update_dialog import CatalogLookupDialog, DriverUpdateDialog
        from ui.drivers_tab import DriversTabWidget

        app = self._app
        assert app is not None
        tr = Translator("en")
        drv_scan = generate_demo_drivers()
        hw_scan = generate_demo_hardware()
        prof = build_system_driver_profile(hw_scan, drv_scan, [])

        # 1. WUA dialog leaves older-than-installed update unchecked by default
        wua_scan = DriverScanResult(
            drivers=[
                DriverRecord(
                    device_name="Realtek PCIe GbE Family Controller",
                    device_class="NET",
                    manufacturer="Realtek",
                    driver_version="10.79.50.1003",
                    driver_date=datetime(2025, 10, 2),
                    age_days=10,
                    inf_name="oem1.inf",
                    is_signed=True,
                    signer="Microsoft",
                )
            ]
        )
        u_older = WuaDriverUpdate(
            "w-old",
            "Realtek - Net - 10.60.615.2022",
            driver_class="NET",
            driver_manufacturer="Realtek",
            driver_model="Realtek PCIe GbE Family Controller",
            driver_ver_date="2022-06-15",
        )
        u_newer = WuaDriverUpdate(
            "w-new",
            "Realtek - Net - 10.85.10.1000",
            driver_class="NET",
            driver_manufacturer="Realtek",
            driver_model="Realtek PCIe GbE Family Controller",
            driver_ver_date="2026-04-10",
        )
        upd_dlg = DriverUpdateDialog(
            translator=tr,
            theme="dark",
            profile=prof,
            initial_updates=[u_older, u_newer],
            drv_scan=wua_scan,
            is_demo=True,
        )
        try:
            states = {
                str(upd_dlg.table.item(r, 0).data(Qt.ItemDataRole.UserRole)): upd_dlg.table.item(r, 0).checkState()
                for r in range(upd_dlg.table.rowCount())
            }
            self.assertEqual(states["w-old"], Qt.CheckState.Unchecked)
            self.assertEqual(states["w-new"], Qt.CheckState.Checked)
        finally:
            upd_dlg.close()

        # 2. CatalogLookupDialog in demo mode populates rows, summary banner, and filters
        sample_drv = DriverRecord(
            device_name="Realtek High Definition Audio",
            device_class="MEDIA",
            manufacturer="Realtek",
            driver_version="6.0.9200.1",
            driver_date=datetime(2022, 5, 1),
            age_days=200,
            inf_name="oem5.inf",
            is_signed=True,
            signer="Microsoft",
            hardware_id=r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_1462FA68&REV_1003",
            hardware_vendor_hint="Realtek",
        )
        cat_dlg = CatalogLookupDialog(
            driver=sample_drv,
            translator=tr,
            theme="dark",
            profile=prof,
            drv_scan=drv_scan,
            is_demo=True,
        )
        try:
            if cat_dlg._search_worker is not None:
                cat_dlg._search_worker.wait(3000)
            app.processEvents()
            self.assertEqual(cat_dlg.table.rowCount(), 3)
            self.assertFalse(cat_dlg.summary_banner.isHidden())
            cat_dlg.chk_only_newer.setChecked(True)
            app.processEvents()
            self.assertEqual(cat_dlg.table.rowCount(), 1)
        finally:
            cat_dlg.close()

        # 3. DriversTabWidget shows official vendor/OEM + in-app catalog buttons across EN/TR/ES
        tab = DriversTabWidget(tr, theme="dark")
        try:
            scan_with_rtk = DriverScanResult(gpus=list(drv_scan.gpus), drivers=[sample_drv])
            tab.set_hardware_context(hw_scan, is_demo=True)
            tab.set_scan_result(scan_with_rtk)
            tab.table.selectRow(0)
            app.processEvents()
            self.assertFalse(tab.btn_vendor_official.isHidden())
            self.assertFalse(tab.btn_ms_catalog_inapp.isHidden())
            for lang in ("en", "tr", "es"):
                tr.set_language(lang)
                tab.retranslate_ui()
                app.processEvents()
                self.assertTrue(tab.btn_ms_catalog_inapp.text().strip())
                self.assertNotIn("drv.btn_ms_catalog_inapp", tab.btn_ms_catalog_inapp.text())
        finally:
            tab.close()

    def test_drivers_tab_hide_inactive_toggle_and_notes(self) -> None:
        tr = Translator("en")
        tab = DriversTabWidget(tr, theme="dark")
        try:
            now = datetime.now()
            old_dt = now - timedelta(days=900)
            active_drv = DriverRecord(
                device_name="Realtek PCIe GbE Family Controller",
                device_class="NET",
                manufacturer="Realtek",
                driver_version="10.79.50.1003",
                driver_date=now - timedelta(days=30),
                age_days=30,
                inf_name="oem1.inf",
                is_signed=True,
                signer="Microsoft",
                health_state="healthy",
            )
            unused_amd_audio = DriverRecord(
                device_name="AMD High Definition Audio Device",
                device_class="MEDIA",
                manufacturer="AMD",
                driver_version="10.0.1.24",
                driver_date=old_dt,
                age_days=900,
                inf_name="oem2.inf",
                is_signed=True,
                signer="Microsoft",
                health_state="healthy",
                is_unused_aux=True,
            )
            disabled_dev = DriverRecord(
                device_name="Disabled Virtual Serial",
                device_class="PORTS",
                manufacturer="Generic",
                driver_version="1.0.0.0",
                driver_date=old_dt,
                age_days=900,
                inf_name="oem3.inf",
                is_signed=True,
                signer="Microsoft",
                error_code=22,
                health_state="healthy",
                is_disabled=True,
            )
            offline_gpu = GpuDriverInfo(
                name="AMD Radeon(TM) Graphics",
                vendor="AMD",
                driver_version="31.0.21912.14",
                friendly_version="31.0.21912.14",
                driver_date=old_dt,
                age_days=900,
                status="OK",
                error_code=0,
                health_state="healthy",
                is_active_display=False,
            )
            tab.set_scan_result(
                DriverScanResult(gpus=[offline_gpu], drivers=[active_drv, unused_amd_audio, disabled_dev])
            )
            tab.retranslate_ui()
            # Default: hidden
            self.assertTrue(tab.chk_hide_inactive.isChecked())
            self.assertEqual(tab.table.rowCount(), 1)
            # Uncheck: all 3 visible and explanatory note appears when selected
            tab.chk_hide_inactive.setChecked(False)
            self.assertEqual(tab.table.rowCount(), 3)
            for row in range(tab.table.rowCount()):
                if tab.table.item(row, 1).text() == "AMD High Definition Audio Device":
                    tab.table.selectRow(row)
                    break
            self.assertFalse(tab.det_outdated_note.isHidden())
            self.assertEqual(tab.det_outdated_note.text(), tr.t("drv.unused_aux_audio_note"))
        finally:
            tab.close()


if __name__ == "__main__":
    unittest.main()
