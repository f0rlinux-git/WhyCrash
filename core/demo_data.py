"""Realistic synthetic Windows dataset for Demo Mode testing & screenshots."""

from __future__ import annotations

import random
from datetime import datetime, timedelta

from .dump_scanner import DumpScanResult, MinidumpInfo
from .event_reader import EventRecord, HotfixRecord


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
    ]
    dump_result = DumpScanResult(
        dumps=dumps,
        access_denied=False,
        scanned_dirs=[r"C:\Windows\Minidump", r"C:\Users\DemoUser\AppData\Local\CrashDumps"],
    )

    return events, hotfixes, dump_result
