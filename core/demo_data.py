"""Realistic synthetic Windows dataset for Demo Mode testing & screenshots."""

from __future__ import annotations

import random
from datetime import datetime, timedelta

from .driver_scanner import DriverRecord, DriverScanResult, GpuDriverInfo
from .driver_updater import WuaDriverUpdate
from .dump_scanner import DumpScanResult, MinidumpInfo
from .event_reader import EventRecord, HotfixRecord
from .hardware_scanner import DiskHealthInfo, HardwareScanResult, SystemHardwareInfo
from .update_analyzer import PendingUpdate, UpdateEntry
from .wer_scanner import AppCrashSummary


def generate_demo_dataset(days: int = 7) -> tuple[list[EventRecord], list[HotfixRecord], DumpScanResult]:
    """Generate realistic events, correlated KB hotfixes, and BSOD minidumps."""
    rng = random.Random(42)
    now = datetime.now()
    span = max(2, int(days))
    events: list[EventRecord] = []
    rec_id = 100000

    def _add(
        hours_ago: float,
        log_name: str,
        provider: str,
        event_id: int,
        level: int,
        message: str,
        event_data: dict[str, str] | None = None,
    ) -> None:
        nonlocal rec_id
        rec_id += 1
        events.append(
            EventRecord(
                record_id=rec_id,
                time_created=now - timedelta(hours=hours_ago),
                log_name=log_name,
                provider=provider,
                event_id=event_id,
                level=level,
                message=message,
                event_data=dict(event_data) if event_data else {},
            )
        )

    # Correlated Windows Update installed 36 hours ago
    hotfixes = [
        HotfixRecord(
            hotfix_id="KB5046633",
            description="Security Update for Windows 11 (24H2)",
            installed_on=now - timedelta(hours=36),
            installed_by="NT AUTHORITY\\SYSTEM",
        ),
        HotfixRecord(
            hotfix_id="KB5045934",
            description="Cumulative Update for .NET Framework 3.5 and 4.8.1",
            installed_on=now - timedelta(days=5),
            installed_by="NT AUTHORITY\\SYSTEM",
        ),
        HotfixRecord(
            hotfix_id="KB5044284",
            description="Security Update",
            installed_on=now - timedelta(days=14),
            installed_by="NT AUTHORITY\\SYSTEM",
        ),
        HotfixRecord(
            hotfix_id="KB5043178",
            description="Update",
            installed_on=now - timedelta(days=27),
            installed_by="NT AUTHORITY\\SYSTEM",
        ),
    ]

    # Recent crash cluster AFTER KB5046633 (triggers Update Correlation visibly!)
    _add(
        18.2,
        "System",
        "Microsoft-Windows-Kernel-Power",
        41,
        1,
        "The system has rebooted without cleanly shutting down first. BugcheckCode 278 (0x00000116). "
        "PowerButtonTimestamp 0.",
        event_data={"BugcheckCode": "278", "PowerButtonTimestamp": "0", "SleepInProgress": "0"},
    )
    _add(
        18.1,
        "System",
        "Microsoft-Windows-WER-SystemErrorReporting",
        1001,
        1,
        "The computer has rebooted from a bugcheck. The bugcheck was: 0x00000116 "
        "(0xffffa803c2011010, 0xfffff80452ab9f10, 0xffffffffc000009a, 0x0000000000000004). "
        "A dump was saved in: C:\\Windows\\Minidump\\122126-14250-01.dmp. Driver: nvlddmkm.sys.",
    )
    _add(
        18.3,
        "System",
        "EventLog",
        6008,
        2,
        "The previous system shutdown at 11:48:12 AM was unexpected.",
    )
    _add(
        64.5,
        "System",
        "Microsoft-Windows-Kernel-Power",
        41,
        1,
        "The system has rebooted without cleanly shutting down first. BugcheckCode 209 (0x000000D1).",
    )

    # GPU TDR / nvlddmkm errors
    for hrs in (18.4, 21.0, 29.5, 52.0, 88.0):
        if hrs <= span * 24:
            _add(
                hrs,
                "System",
                "Display",
                4101,
                3,
                "Display driver nvlddmkm stopped responding and has successfully recovered.",
            )
    for hrs in (18.5, 29.6, 52.1):
        if hrs <= span * 24:
            _add(
                hrs,
                "System",
                "nvlddmkm",
                153,
                2,
                "The description for Event ID 153 from source nvlddmkm cannot be found. "
                "Error occurred on GPUID: 100 (nvlddmkm.sys).",
            )

    # WHEA-Logger PCIe corrected warnings
    for hrs in (12.0, 31.2, 74.0, 118.0):
        if hrs <= span * 24:
            _add(
                hrs,
                "System",
                "Microsoft-Windows-WHEA-Logger",
                17,
                3,
                "A corrected hardware error has occurred. Component: PCI Express Root Port. "
                "Error Source: Advanced Error Reporting (PCI Express). Device: NVIDIA GeForce RTX.",
                event_data={"Component": "PCI Express Root Port", "ErrorSource": "4", "Bus": "0x0", "Device": "0x1", "Function": "0x0"},
            )

    # Storage I/O retry events
    for hrs in (25.0, 96.0):
        if hrs <= span * 24:
            _add(
                hrs,
                "System",
                "disk",
                153,
                3,
                "The IO operation at logical block address 0x004a2b80 for Disk 1 (PDO name: \\Device\\00000043) was retried. Driver: stornvme.sys.",
            )

    # Application crashes
    for hrs, app, mod in (
        (9.5, "CyberApp.exe", "nvwgf2umx.dll"),
        (41.0, "CyberApp.exe", "nvwgf2umx.dll"),
        (80.2, "OverlayHost.exe", "ucrtbase.dll"),
    ):
        if hrs <= span * 24:
            _add(
                hrs,
                "Application",
                "Application Error",
                1000,
                2,
                f"Faulting application name: {app}, version: 2.1.4.0\n"
                f"Faulting module name: {mod}, version: 32.0.15.6614\n"
                "Exception code: 0xc0000005\n"
                "Faulting application path: C:\\Users\\DemoUser\\AppData\\Local\\Programs\\" + app,
            )

    # Service Control Manager crash
    _add(
        14.0,
        "System",
        "Service Control Manager",
        7031,
        2,
        "The RGBLightingService service terminated unexpectedly. It has done this 2 time(s).",
    )

    # Windows Update transient error
    if span >= 3:
        _add(
            49.0,
            "System",
            "Microsoft-Windows-WindowsUpdateClient",
            20,
            2,
            "Installation Failure: Windows failed to install the following update with error 0x80073d02: "
            "9WZDNCRFJ364-Microsoft.WindowsStore.",
        )

    # Benign Windows Noise events (filtered by Hide Noise toggle)
    for _ in range(min(22, span * 3)):
        hrs = rng.uniform(1.0, span * 24 - 1.0)
        _add(
            hrs,
            "System",
            "Microsoft-Windows-DistributedCOM",
            10016,
            3,
            "The application-specific permission settings do not grant Local Activation permission for the "
            "COM Server application with CLSID {2593F8B9-4EAF-457C-B68A-50F6B8EA6B54} to the user "
            "WORKSTATION\\DemoUser SID (S-1-5-21-3849201948-1122334455-998877665-1001).",
        )
    for _ in range(min(8, span)):
        hrs = rng.uniform(2.0, span * 24 - 1.0)
        _add(
            hrs,
            "System",
            "Microsoft-Windows-DeviceSetupManager",
            131,
            2,
            "Metadata staging failed, result=0x80070490 for container '{A1B2C3D4-E5F6-7890-ABCD-1234567890AB}'.",
        )
    for _ in range(5):
        hrs = rng.uniform(4.0, span * 24 - 1.0)
        _add(
            hrs,
            "System",
            "Microsoft-Windows-Kernel-EventTracing",
            2,
            2,
            "Session 'CloudFilesDiagnosticEventListener' failed to start with the following error: 0xC0000022.",
        )

    # Intel Wi-Fi 6 AX200 incident cluster (Netwtw10 + NDIS + DNS Client)
    for hrs in (8.2, 22.4, 41.0):
        if hrs <= span * 24:
            _add(
                hrs,
                "System",
                "Netwtw10",
                5002,
                2,
                "Intel(R) Wi-Fi 6 AX200 160MHz : Has determined that the network adapter is not functioning properly (Netwtw10.sys).",
            )
    for hrs in (8.25, 22.45):
        if hrs <= span * 24:
            _add(
                hrs,
                "System",
                "NDIS",
                10317,
                3,
                "Miniport Intel(R) Wi-Fi 6 AX200 160MHz had event Fatal error: The miniport has failed a power transition.",
            )
    _add(
        8.3,
        "System",
        "Microsoft-Windows-DNS-Client",
        1014,
        3,
        "Name resolution for the name update.microsoft.com timed out after none of the configured DNS servers responded.",
    )

    events.sort(key=lambda e: e.time_created, reverse=True)

    # Synthetic realistic BSOD Minidumps
    dumps = [
        MinidumpInfo(
            path=r"C:\Windows\Minidump\122126-14250-01.dmp",
            filename="122126-14250-01.dmp",
            size_bytes=1843200,
            timestamp=now - timedelta(hours=18.1),
            dump_format="PAGEDU64 (Kernel x64)",
            architecture="x64 (AMD64)",
            os_version="15.26100",
            bugcheck_code="0x00000116",
            bugcheck_name="VIDEO_TDR_FAILURE",
            parameters=[
                "0xFFFFA803C2011010",
                "0xFFFFF80452AB9F10",
                "0xFFFFFFFFC000009A",
                "0x0000000000000004",
            ],
            suspected_driver="nvlddmkm.sys",
            modules=["nvlddmkm.sys", "dxgkrnl.sys", "dxgmms2.sys", "watchdog.sys", "ntoskrnl.exe"],
        ),
        MinidumpInfo(
            path=r"C:\Windows\Minidump\121926-11820-01.dmp",
            filename="121926-11820-01.dmp",
            size_bytes=1520640,
            timestamp=now - timedelta(hours=64.5),
            dump_format="PAGEDU64 (Kernel x64)",
            architecture="x64 (AMD64)",
            os_version="15.26100",
            bugcheck_code="0x000000D1",
            bugcheck_name="DRIVER_IRQL_NOT_LESS_OR_EQUAL",
            parameters=[
                "0x0000000000000028",
                "0x0000000000000002",
                "0x0000000000000000",
                "0xFFFFF8014E120A44",
            ],
            suspected_driver="rt640x64.sys",
            modules=["rt640x64.sys", "ndis.sys", "tcpip.sys", "ntoskrnl.exe"],
        ),
        MinidumpInfo(
            path=r"C:\Windows\Minidump\121526-16004-01.dmp",
            filename="121526-16004-01.dmp",
            size_bytes=2105344,
            timestamp=now - timedelta(days=5, hours=4),
            dump_format="PAGEDU64 (Kernel x64)",
            architecture="x64 (AMD64)",
            os_version="15.26100",
            bugcheck_code="0x00000133",
            bugcheck_name="DPC_WATCHDOG_VIOLATION",
            parameters=[
                "0x0000000000000001",
                "0x0000000000001E00",
                "0xFFFFF8007B31C320",
                "0x0000000000000000",
            ],
            suspected_driver="stornvme.sys",
            modules=["stornvme.sys", "storport.sys", "nvlddmkm.sys", "hal.dll", "ntoskrnl.exe"],
        ),
        MinidumpInfo(
            path=r"C:\Windows\LiveKernelReports\WATCHDOG\WATCHDOG-20261224-2114.dmp",
            filename="WATCHDOG-20261224-2114.dmp",
            size_bytes=4821904,
            timestamp=now - timedelta(days=1, hours=2),
            dump_format="PAGEDU64 (Kernel x64)",
            architecture="x64 (AMD64)",
            os_version="15.26100",
            bugcheck_code="0x00000141",
            bugcheck_name="VIDEO_ENGINE_TIMEOUT_DETECTED",
            parameters=[
                "0xFFFFC58912AB0010",
                "0xFFFFF80431D94F10",
                "0x0000000000000000",
                "0x0000000000000B44",
            ],
            suspected_driver="nvlddmkm.sys",
            modules=["nvlddmkm.sys", "dxgkrnl.sys", "watchdog.sys", "ntoskrnl.exe"],
            is_live_kernel=True,
            dump_source="LiveKernelReports/WATCHDOG",
        ),
    ]
    dump_result = DumpScanResult(
        dumps=dumps,
        access_denied=False,
        scanned_dirs=[
            r"C:\Windows\Minidump",
            r"C:\Windows\LiveKernelReports",
            r"C:\Users\DemoUser\AppData\Local\CrashDumps",
        ],
    )

    return events, hotfixes, dump_result


def generate_demo_updates(days: int = 7) -> list[UpdateEntry]:
    """Generate categorized Windows Updates demo history (Security, Driver, Normal, Optional)."""
    now = datetime.now()
    return [
        UpdateEntry(
            title="2026-12 Cumulative Security Update for Windows 11 Version 24H2 (KB5046633)",
            kb_id="KB5046633",
            category="security",
            installed_on=now - timedelta(hours=36),
            result_status="succeeded",
            source="WUA",
        ),
        UpdateEntry(
            title="Intel Corporation - Net - 23.80.1.3 Wi-Fi 6 AX200 Driver Update",
            kb_id="",
            category="driver",
            installed_on=now - timedelta(days=3, hours=10),
            result_status="succeeded",
            source="WUA",
        ),
        UpdateEntry(
            title="2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 (KB5045934)",
            kb_id="KB5045934",
            category="normal",
            installed_on=now - timedelta(days=5),
            result_status="succeeded",
            source="WUA",
        ),
        UpdateEntry(
            title="2026-12 Cumulative Update Preview for Windows 11 (KB5046740)",
            kb_id="KB5046740",
            category="optional",
            installed_on=now - timedelta(days=9),
            result_status="succeeded",
            source="WUA",
        ),
        UpdateEntry(
            title="Windows Malicious Software Removal Tool x64 - v5.148 (KB890830)",
            kb_id="KB890830",
            category="security",
            installed_on=now - timedelta(days=14),
            result_status="succeeded",
            source="WUA",
        ),
        UpdateEntry(
            title="NVIDIA Display Driver Update (32.0.15.6094)",
            kb_id="",
            category="driver",
            installed_on=now - timedelta(days=27),
            result_status="succeeded",
            source="WUA",
        ),
    ]


def generate_demo_pending_updates() -> list[PendingUpdate]:
    """Generate realistic pending updates for Demo Mode."""
    return [
        PendingUpdate(
            title="2026-12 Security Intelligence Update for Microsoft Defender Antivirus (KB2267602)",
            kb_id="KB2267602",
            category="security",
            is_mandatory=True,
            size_bytes=12_400_000,
        ),
        PendingUpdate(
            title="Intel - Net - 23.100.0.4 Wireless Adapter Driver",
            kb_id="",
            category="driver",
            is_mandatory=False,
            size_bytes=48_500_000,
        ),
    ]


def generate_demo_drivers() -> DriverScanResult:
    """Generate realistic GPU & PnP driver inventory for Demo Mode."""
    now = datetime.now()
    gpus = [
        GpuDriverInfo(
            name="NVIDIA GeForce RTX 4070",
            vendor="NVIDIA",
            driver_version="32.0.15.6094",
            friendly_version="560.94",
            driver_date=now - timedelta(days=215),
            age_days=215,
            status="OK",
            error_code=0,
            download_url="https://www.nvidia.com/Download/index.aspx",
        ),
        GpuDriverInfo(
            name="Intel(R) UHD Graphics 770",
            vendor="Intel",
            driver_version="31.0.101.5333",
            friendly_version="31.0.101.5333",
            driver_date=now - timedelta(days=410),
            age_days=410,
            status="OK",
            error_code=0,
            download_url="https://www.intel.com/content/www/us/en/download-center/home.html",
        ),
    ]
    drivers = [
        DriverRecord(
            device_name="PCI Simple Communications Controller",
            device_class="Unknown",
            manufacturer="",
            driver_version="",
            driver_date=None,
            age_days=None,
            inf_name="",
            is_signed=False,
            signer="",
            error_code=28,
            health_state="missing",
            device_id="PCI\\VEN_8086&DEV_43E0&SUBSYS_380217AA&REV_11\\3&11583659&0&B0",
            hardware_id="PCI\\VEN_8086&DEV_43E0",
            hardware_vendor_hint="Intel",
            is_missing=True,
        ),
        DriverRecord(
            device_name="Intel(R) Wi-Fi 6 AX200 160MHz",
            device_class="Net",
            manufacturer="Intel Corporation",
            driver_version="23.80.1.3",
            driver_date=now - timedelta(days=190),
            age_days=190,
            inf_name="oem42.inf",
            is_signed=True,
            signer="Microsoft Windows Hardware Compatibility Publisher",
            error_code=0,
            device_id="PCI\\VEN_8086&DEV_2723&SUBSYS_00848086&REV_1A\\4&1A2B3C4D&0&00E0",
            hardware_id="PCI\\VEN_8086&DEV_2723",
            hardware_vendor_hint="Intel",
        ),
        DriverRecord(
            device_name="NVIDIA GeForce RTX 4070",
            device_class="Display",
            manufacturer="NVIDIA",
            driver_version="32.0.15.6094",
            driver_date=now - timedelta(days=215),
            age_days=215,
            inf_name="oem18.inf",
            is_signed=True,
            signer="Microsoft Windows Hardware Compatibility Publisher",
            error_code=0,
            device_id="PCI\\VEN_10DE&DEV_2786&SUBSYS_40D11458&REV_A1\\4&2C3D4E5F&0&0008",
            hardware_id="PCI\\VEN_10DE&DEV_2786",
            hardware_vendor_hint="NVIDIA",
        ),
        DriverRecord(
            device_name="Realtek PCIe GbE Family Controller",
            device_class="Net",
            manufacturer="Realtek",
            driver_version="10.50.511.2021",
            driver_date=now - timedelta(days=920),
            age_days=920,
            inf_name="oem11.inf",
            is_signed=True,
            signer="Microsoft Windows Hardware Compatibility Publisher",
            error_code=0,
            device_id="PCI\\VEN_10EC&DEV_8168&SUBSYS_87C31043&REV_15\\01000000684CE00000",
            hardware_id="PCI\\VEN_10EC&DEV_8168",
            hardware_vendor_hint="Realtek",
        ),
        DriverRecord(
            device_name="Standard NVM Express Controller",
            device_class="SCSIAdapter",
            manufacturer="Standard NVM Express Controller",
            driver_version="10.0.26100.1",
            driver_date=now - timedelta(days=120),
            age_days=120,
            inf_name="stornvme.inf",
            is_signed=True,
            signer="Microsoft Windows",
            error_code=0,
            device_id="PCI\\VEN_144D&DEV_A80C&SUBSYS_A801144D&REV_00\\4&3E4F5A6B&0&0012",
            hardware_id="PCI\\VEN_144D&DEV_A80C",
            hardware_vendor_hint="Samsung",
        ),
        DriverRecord(
            device_name="Generic USB Serial Adapter",
            device_class="Ports",
            manufacturer="Unknown",
            driver_version="1.0.2.0",
            driver_date=now - timedelta(days=800),
            age_days=800,
            inf_name="oem99.inf",
            is_signed=False,
            signer="",
            error_code=43,
            device_id="USB\\VID_0403&PID_6001\\A50285BI",
            hardware_id="USB\\VID_0403&PID_6001",
            hardware_vendor_hint="",
        ),
    ]
    return DriverScanResult(gpus=gpus, drivers=drivers, scanned_at=now)


def generate_demo_hardware() -> HardwareScanResult:
    """Generate realistic CPU, RAM, BIOS, and Disk/SMART health data for Demo Mode."""
    now = datetime.now()
    bios_dt = now - timedelta(days=1280)
    sys_hw = SystemHardwareInfo(
        cpu_name="AMD Ryzen 7 7800X3D 8-Core Processor",
        cpu_cores=8,
        cpu_logical=16,
        ram_total_bytes=32 * 1024 * 1024 * 1024,
        ram_sticks=2,
        ram_speed_mhz=6000,
        board_manufacturer="ASUSTeK COMPUTER INC.",
        board_product="ROG STRIX B650E-F GAMING WIFI",
        system_manufacturer="Lenovo",
        system_model="Legion 5 Pro 16ACH6H",
        system_family="Legion 5 Pro",
        bios_vendor="American Megatrends Inc.",
        bios_version="1616",
        bios_date=bios_dt,
        bios_age_days=1280,
        chassis_type="Desktop",
        has_battery=False,
        ram_type="DDR5",
        ram_rated_speed_mhz=6000,
        ram_configured_speed_mhz=6000,
        ram_voltage_mv=1350,
        ram_xmp_expo_status="active",
        ram_slots_detail=[
            "DIMM_A2: 16 GB @ 6000 MHz (1.35V)",
            "DIMM_B2: 16 GB @ 6000 MHz (1.35V)",
        ],
        tpm_status="enabled",
        tpm_version="2.0",
        secure_boot="enabled",
        vbs_enabled=True,
        hvci_enabled=True,
        iommu_enabled=True,
        iommu_source="IVRS+DMA",
        dma_protection_enabled=True,
        test_signing_enabled=False,
        fast_startup=False,
        hags_enabled=True,
        pagefile_mode="system_managed",
        crash_dump_mode="minidump",
    )
    disks = [
        DiskHealthInfo(
            device_id="0",
            friendly_name="Samsung SSD 990 PRO 2TB",
            media_type="NVMe",
            bus_type="NVMe",
            size_bytes=2000 * 1024 * 1024 * 1024,
            health_status="healthy",
            operational_status="OK",
            temperature_c=38,
            wear_pct=4,
            read_errors=0,
            write_errors=0,
            power_on_hours=1420,
            serial_number="DEMO-S6Z2NJ0T123456",
            data_written_bytes=24_800_000_000_000,
            data_read_bytes=38_400_000_000_000,
            power_cycles=412,
            unsafe_shutdowns=9,
            available_spare_pct=100,
            available_spare_threshold_pct=10,
        ),
        DiskHealthInfo(
            device_id="1",
            friendly_name="CT1000MX500SSD1",
            media_type="SSD",
            bus_type="SATA",
            size_bytes=1000 * 1024 * 1024 * 1024,
            health_status="warning",
            operational_status="OK",
            temperature_c=46,
            wear_pct=87,
            read_errors=3,
            write_errors=0,
            power_on_hours=18450,
            serial_number="DEMO-2104E4E99887",
        ),
    ]
    return HardwareScanResult(system=sys_hw, disks=disks)


def generate_demo_wer_crashes() -> list[AppCrashSummary]:
    """Generate realistic WER / Reliability Monitor app crash summaries for Demo Mode."""
    now = datetime.now()
    return [
        AppCrashSummary(
            app_name="explorer.exe",
            faulting_module="Windows.UI.Xaml.dll",
            exception_code="0xc000027b",
            crash_count=2,
            last_seen=now - timedelta(hours=11),
            is_system_shell=True,
            sample_message="Faulting application name: explorer.exe, Faulting module name: Windows.UI.Xaml.dll, Exception code: 0xc000027b",
        ),
        AppCrashSummary(
            app_name="Cyberpunk2077.exe",
            faulting_module="nvwgf2umx.dll",
            exception_code="0xc0000005",
            crash_count=3,
            last_seen=now - timedelta(days=1, hours=5),
            is_system_shell=False,
            sample_message="Faulting application name: Cyberpunk2077.exe, Faulting module name: nvwgf2umx.dll, Exception code: 0xc0000005",
        ),
        AppCrashSummary(
            app_name="Discord.exe",
            faulting_module="libglesv2.dll",
            exception_code="0xc0000005",
            crash_count=1,
            last_seen=now - timedelta(days=3, hours=2),
            is_system_shell=False,
            sample_message="Faulting application name: Discord.exe, Faulting module name: libglesv2.dll, Exception code: 0xc0000005",
        ),
    ]


def generate_demo_baseline_snapshot(current_report) -> dict:
    """Build a realistic 7-day-old baseline snapshot so Demo Mode showcases Snapshot Diff."""
    now = datetime.now() - timedelta(days=7)
    base_score = min(98, int(current_report.health_score) + 18)
    b_cats = {}
    for c in current_report.category_scores:
        b_cats[c.key] = min(100, int(c.score) + (22 if c.key in ("stability", "drivers") else 6))
    return {
        "snapshot_id": "demo-baseline-001",
        "created_at": now.isoformat(timespec="seconds"),
        "label": "Demo Baseline (7d ago)",
        "is_baseline": True,
        "days": int(current_report.days),
        "health_score": base_score,
        "health_status": "healthy" if base_score >= 80 else "attention",
        "categories": b_cats,
        "bsod_count": max(0, int(current_report.bsod_dump_count) - 2),
        "lkr_count": 0,
        "app_crash_count": 1,
        "critical_events": max(0, int(current_report.critical_event_count) - 4),
        "incidents": [],
        "dumps": [],
        "updates": [
            {
                "kb_id": "KB5044284",
                "title": "Security Update",
                "category": "security",
                "installed_on": (now - timedelta(days=10)).strftime("%Y-%m-%d"),
            }
        ],
        "gpus": [
            {
                "name": "NVIDIA GeForce RTX 4070",
                "version": "555.85",
                "health_state": "healthy",
            }
        ],
        "drivers": [
            {
                "device_name": "Intel(R) Wi-Fi 6 AX200 160MHz",
                "version": "23.60.1.2",
                "device_class": "Net",
            }
        ],
        "disks": [
            {
                "name": "Samsung SSD 990 PRO 2TB",
                "health_status": "healthy",
                "wear_pct": 3,
                "read_errors": 0,
                "write_errors": 0,
            },
            {
                "name": "CT1000MX500SSD1",
                "health_status": "healthy",
                "wear_pct": 82,
                "read_errors": 0,
                "write_errors": 0,
            },
        ],
    }


def generate_demo_wua_drivers() -> list[WuaDriverUpdate]:
    """Generate realistic Windows Update driver updates + 1 read-only BIOS/UEFI firmware alert."""
    return [
        WuaDriverUpdate(
            update_id="demo-wua-intel-wifi-ax210",
            title="Intel - Net - 23.100.0.4",
            driver_class="Net",
            driver_manufacturer="Intel Corporation",
            driver_model="Intel(R) Wi-Fi 6E AX210 160MHz",
            driver_ver_date="2025-11-12",
            size_bytes=28_400_000,
            is_mandatory=False,
            is_firmware=False,
            reboot_required=False,
        ),
        WuaDriverUpdate(
            update_id="demo-wua-realtek-audio-uad",
            title="Realtek - MEDIA - 6.0.9715.1",
            driver_class="MEDIA",
            driver_manufacturer="Realtek Semiconductor Corp.",
            driver_model="Realtek High Definition Audio (UAD)",
            driver_ver_date="2025-10-08",
            size_bytes=46_200_000,
            is_mandatory=False,
            is_firmware=False,
            reboot_required=True,
        ),
        WuaDriverUpdate(
            update_id="demo-wua-intel-mei",
            title="Intel - System - 2418.6.2.0",
            driver_class="System",
            driver_manufacturer="Intel",
            driver_model="Intel(R) Management Engine Interface #1",
            driver_ver_date="2025-09-22",
            size_bytes=12_800_000,
            is_mandatory=False,
            is_firmware=False,
            reboot_required=True,
        ),
        WuaDriverUpdate(
            update_id="demo-wua-lenovo-firmware-115",
            title="Lenovo - Firmware - 1.15.0.0",
            driver_class="Firmware",
            driver_manufacturer="Lenovo Ltd.",
            driver_model="System Firmware (BIOS/UEFI)",
            driver_ver_date="2025-12-01",
            size_bytes=18_500_000,
            is_mandatory=False,
            is_firmware=True,
            reboot_required=True,
        ),
    ]
