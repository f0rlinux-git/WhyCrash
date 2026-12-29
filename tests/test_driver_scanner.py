"""Tests for driver health grading, placeholder dates, and event cross-referencing."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta

from core.analyzer import DiagnosticFinding, DumpFinding
from core.driver_scanner import (
    DriverRecord,
    DriverScanResult,
    GpuDriverInfo,
    cross_reference_drivers,
)
from core.dump_scanner import MinidumpInfo
from core.event_reader import GroupedEvent


def _make_finding(provider: str, message: str, drivers: list[str] | None = None, count: int = 1) -> DiagnosticFinding:
    now = datetime.now()
    grp = GroupedEvent(
        provider=provider,
        event_id=1000,
        log_name="System",
        level=2,
        count=count,
        first_seen=now - timedelta(hours=1),
        last_seen=now,
        sample_message=message,
    )
    return DiagnosticFinding(
        group=grp,
        kb_entry=None,
        severity="high",
        is_noise=False,
        detected_drivers=list(drivers or []),
    )


def _make_dump_finding(suspected_driver: str, bugcheck_name: str = "VIDEO_TDR_FAILURE") -> DumpFinding:
    now = datetime.now()
    info = MinidumpInfo(
        path=f"C:\\Windows\\Minidump\\test_{suspected_driver}.dmp",
        filename=f"test_{suspected_driver}.dmp",
        size_bytes=2048,
        timestamp=now,
        dump_format="PAGEDU64 (Kernel x64)",
        bugcheck_code="0x00000116",
        bugcheck_name=bugcheck_name,
        suspected_driver=suspected_driver,
    )
    return DumpFinding(dump=info, kb_entry=None)


def _make_driver(
    device_name: str,
    device_class: str,
    driver_date: datetime | None,
    age_days: int,
    *,
    is_signed: bool = True,
    error_code: int = 0,
) -> DriverRecord:
    return DriverRecord(
        device_name=device_name,
        device_class=device_class,
        manufacturer="Test",
        driver_version="1.0.0.0",
        driver_date=driver_date,
        age_days=age_days,
        inf_name="oem1.inf",
        is_signed=is_signed,
        signer="Microsoft Windows" if is_signed else "",
        error_code=error_code,
    )


class TestDriverScanner(unittest.TestCase):
    def test_placeholder_and_inbox_dates_not_flagged_outdated(self) -> None:
        now = datetime.now()
        inbox_dt = datetime(2006, 6, 21)
        intel_1970 = datetime(1970, 1, 1)
        intel_1968 = datetime(1968, 7, 18)
        old_realtek = datetime(2017, 6, 15)
        old_intel_net = datetime(2021, 6, 22)

        scan = DriverScanResult(
            gpus=[
                GpuDriverInfo(
                    name="Intel(R) UHD Graphics",
                    vendor="Intel",
                    driver_version="10.0.19041.3636",
                    friendly_version="10.0.19041.3636",
                    driver_date=inbox_dt,
                    age_days=(now - inbox_dt).days,
                    status="OK",
                    error_code=0,
                ),
                GpuDriverInfo(
                    name="Microsoft Basic Display Adapter",
                    vendor="Other",
                    driver_version="10.0.19041.3636",
                    friendly_version="10.0.19041.3636",
                    driver_date=inbox_dt,
                    age_days=(now - inbox_dt).days,
                    status="OK",
                    error_code=0,
                ),
            ],
            drivers=[
                _make_driver("Disk drive", "DISKDRIVE", inbox_dt, (now - inbox_dt).days),
                _make_driver("Standard NVM Express Controller", "SCSIADAPTER", inbox_dt, (now - inbox_dt).days),
                _make_driver("Standard SATA AHCI Controller", "HDC", inbox_dt, (now - inbox_dt).days),
                _make_driver("Microsoft Kernel Debug Network Adapter", "NET", inbox_dt, (now - inbox_dt).days),
                _make_driver("Generic Bluetooth Radio", "BLUETOOTH", inbox_dt, (now - inbox_dt).days),
                _make_driver("Intel(R) Xeon(R) Gaussian Mixture Model", "SYSTEM", intel_1970, (now - intel_1970).days),
                _make_driver("Intel(R) Legacy Net Placeholder", "NET", intel_1968, (now - intel_1968).days),
                _make_driver("Realtek High Definition Audio", "MEDIA", old_realtek, (now - old_realtek).days),
                _make_driver("Intel(R) Ethernet Connection (2) I219-V", "NET", old_intel_net, (now - old_intel_net).days),
            ],
        )

        cross_reference_drivers(scan, [], [])
        by_name = {d.device_name: d for d in scan.drivers}

        gpu_by_name = {g.name: g for g in scan.gpus}
        self.assertEqual(gpu_by_name["Intel(R) UHD Graphics"].health_state, "healthy")
        self.assertEqual(gpu_by_name["Microsoft Basic Display Adapter"].health_state, "error")
        for name in (
            "Disk drive",
            "Standard NVM Express Controller",
            "Standard SATA AHCI Controller",
            "Microsoft Kernel Debug Network Adapter",
            "Generic Bluetooth Radio",
            "Intel(R) Xeon(R) Gaussian Mixture Model",
            "Intel(R) Legacy Net Placeholder",
        ):
            self.assertEqual(by_name[name].health_state, "healthy", f"Expected {name} to stay healthy")

        self.assertEqual(by_name["Realtek High Definition Audio"].health_state, "outdated")
        self.assertEqual(by_name["Intel(R) Ethernet Connection (2) I219-V"].health_state, "outdated")

    def test_generic_device_tokens_do_not_trigger_false_positive_warnings(self) -> None:
        now = datetime.now()
        recent = now - timedelta(days=90)
        drivers = [
            _make_driver(
                "Intel(R) Xeon(R) E3 - 1200 v6/7th Gen Intel(R) Core(TM) Host Bridge/DRAM Registers",
                "SYSTEM",
                recent,
                90,
            ),
            _make_driver("Volume Manager", "SYSTEM", recent, 90),
            _make_driver("Local Print Queue", "PRINTQUEUE", recent, 90),
            _make_driver("HID-compliant consumer control device", "HIDCLASS", recent, 90),
            _make_driver("Intel(R) iCLS Client", "SOFTWARECOMPONENT", recent, 90),
            _make_driver("Intel(R) Dynamic Application Loader Host Interface", "SOFTWARECOMPONENT", recent, 90),
            _make_driver("TAP-Windows Adapter V9 for OpenVPN Connect", "NET", recent, 90),
        ]
        findings = [
            _make_finding(
                "Service Control Manager",
                "The Print Spooler service terminated unexpectedly on local manager queue.",
            ),
            _make_finding(
                "Application Error",
                "Faulting module Qt6Core.dll at C:\\Users\\operg\\AppData\\Local\\Temp\\test.exe client register",
                drivers=["Qt6Core.dll"],
            ),
            _make_finding(
                "Microsoft-Windows-CoreSystem",
                "Dynamic application loader failed with error 1200 during connect interface check.",
            ),
        ]

        scan = DriverScanResult(drivers=drivers)
        cross_reference_drivers(scan, findings, [])
        for drv in scan.drivers:
            self.assertEqual(drv.related_events, 0, f"Unexpected match for {drv.device_name}")
            self.assertEqual(drv.health_state, "healthy", f"Unexpected warning for {drv.device_name}")

    def test_genuine_driver_matches_and_errors_still_flagged(self) -> None:
        now = datetime.now()
        recent = now - timedelta(days=60)
        gpu = GpuDriverInfo(
            name="NVIDIA GeForce RTX 4070",
            vendor="NVIDIA",
            driver_version="32.0.15.6094",
            friendly_version="560.94",
            driver_date=recent,
            age_days=60,
            status="OK",
            error_code=0,
        )
        scan = DriverScanResult(
            gpus=[gpu],
            drivers=[
                _make_driver("Broken USB Adapter", "USB", recent, 60, error_code=43),
                _make_driver("Unsigned Custom Sensor", "HIDCLASS", recent, 60, is_signed=False),
                _make_driver("Intel(R) Wi-Fi 6 AX200 160MHz", "Net", recent, 60),
                _make_driver("NVIDIA GeForce RTX 4070", "Display", recent, 60),
            ],
        )
        findings = [
            _make_finding("Netwtw10", "AX200 wireless firmware reset detected."),
            _make_finding("WLAN-AutoConfig", "Adapter AX200 disconnected unexpectedly."),
            _make_finding("Display", "NVIDIA display driver stopped responding (TDR).", drivers=["nvlddmkm.sys"]),
        ]
        dumps = [_make_dump_finding("nvlddmkm.sys")]

        cross_reference_drivers(scan, findings, dumps)
        by_name = {d.device_name: d for d in scan.drivers}

        self.assertEqual(by_name["Broken USB Adapter"].health_state, "critical")
        self.assertEqual(by_name["Unsigned Custom Sensor"].health_state, "warning")

        ax200 = by_name["Intel(R) Wi-Fi 6 AX200 160MHz"]
        self.assertEqual(ax200.related_events, 2)
        self.assertEqual(ax200.health_state, "warning")

        rtx = by_name["NVIDIA GeForce RTX 4070"]
        self.assertEqual(rtx.related_events, 2)
        self.assertEqual(rtx.health_state, "warning")
        self.assertEqual(scan.gpus[0].health_state, "warning")


if __name__ == "__main__":
    unittest.main()
