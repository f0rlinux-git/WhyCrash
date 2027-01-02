"""Hardware, BIOS/UEFI, RAM, and Disk/SMART health scanner via native PowerShell/WMI."""

from __future__ import annotations

import ctypes
import os
import struct
import sys
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .event_reader import run_powershell_json
from .utils import format_bytes, parse_iso_datetime

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover - non-Windows safety
    winreg = None  # type: ignore[assignment]

_CHASSIS_MAP = {
    3: "Desktop",
    4: "Desktop",
    5: "Desktop",
    6: "Desktop",
    7: "Desktop",
    8: "Laptop",
    9: "Laptop",
    10: "Laptop",
    11: "Handheld",
    14: "Laptop",
    15: "Desktop",
    30: "Tablet",
    31: "Convertible",
    32: "Detachable",
}


@dataclass(slots=True)
class DiskHealthInfo:
    device_id: str
    friendly_name: str
    media_type: str  # "NVMe" | "SSD" | "HDD" | "Unspecified"
    bus_type: str
    size_bytes: int
    health_status: str  # "healthy" | "warning" | "unhealthy" | "unknown"
    operational_status: str = ""
    temperature_c: int | None = None
    wear_pct: int | None = None
    read_errors: int | None = None
    write_errors: int | None = None
    power_on_hours: int | None = None
    serial_number: str = ""
    data_written_bytes: int | None = None
    data_read_bytes: int | None = None
    power_cycles: int | None = None
    unsafe_shutdowns: int | None = None
    available_spare_pct: int | None = None
    available_spare_threshold_pct: int | None = None


def format_disk_tbw(size_bytes: int | None) -> str:
    """Format disk TBW/read-written byte counters using decimal SI units."""
    if size_bytes is None or size_bytes < 0:
        return "—"
    if size_bytes >= 1_000_000_000_000:
        return f"{size_bytes / 1_000_000_000_000:.1f} TB"
    if size_bytes >= 1_000_000_000:
        return f"{size_bytes / 1_000_000_000:.1f} GB"
    if size_bytes >= 1_000_000:
        return f"{size_bytes / 1_000_000:.1f} MB"
    if size_bytes == 0:
        return "0.0 MB"
    return f"{size_bytes / 1_000_000:.2f} MB"


@dataclass(slots=True)
class SystemHardwareInfo:
    cpu_name: str = "Unknown"
    cpu_cores: int = 0
    cpu_logical: int = 0
    ram_total_bytes: int = 0
    ram_sticks: int = 0
    ram_speed_mhz: int | None = None
    board_manufacturer: str = ""
    board_product: str = ""
    system_manufacturer: str = ""
    system_model: str = ""
    system_family: str = ""
    bios_vendor: str = ""
    bios_version: str = ""
    bios_date: datetime | None = None
    bios_age_days: int = -1
    chassis_type: str = "Unknown"
    has_battery: bool = False
    # v1.4.0 extended RAM & Security/Stability telemetry (defaulted for backwards compatibility)
    ram_type: str = ""
    ram_rated_speed_mhz: int | None = None
    ram_configured_speed_mhz: int | None = None
    ram_voltage_mv: int | None = None
    ram_xmp_expo_status: str = "unknown"  # "active" | "jedec" | "unknown"
    ram_slots_detail: list[str] = field(default_factory=list)
    tpm_status: str = "unknown"  # "enabled" | "disabled" | "unknown"
    tpm_version: str = ""
    secure_boot: str = "unknown"  # "enabled" | "disabled" | "legacy" | "unknown"
    vbs_enabled: bool | None = None
    hvci_enabled: bool | None = None
    iommu_enabled: bool | None = None
    iommu_source: str = ""  # "DMAR" | "IVRS" | "IORT" | "DMA" | "DMAR+DMA" | "IVRS+DMA" | ""
    dma_protection_enabled: bool | None = None
    test_signing_enabled: bool | None = None
    fast_startup: bool | None = None
    hags_enabled: bool | None = None
    pagefile_mode: str = "unknown"  # "system_managed" | "custom" | "disabled" | "unknown"
    crash_dump_mode: str = "unknown"  # "automatic" | "minidump" | "kernel" | "complete" | "disabled" | "unknown"


@dataclass(slots=True)
class HardwareScanResult:
    system: SystemHardwareInfo = field(default_factory=SystemHardwareInfo)
    disks: list[DiskHealthInfo] = field(default_factory=list)
    error: str = ""

    @property
    def warning_disk_count(self) -> int:
        return sum(1 for d in self.disks if d.health_status == "warning")

    @property
    def unhealthy_disk_count(self) -> int:
        return sum(1 for d in self.disks if d.health_status == "unhealthy")

    @property
    def overall_disk_status(self) -> str:
        if not self.disks:
            return "unknown"
        if self.unhealthy_disk_count > 0:
            return "unhealthy"
        if self.warning_disk_count > 0:
            return "warning"
        if any(d.health_status == "healthy" for d in self.disks):
            return "healthy"
        return "unknown"


def _to_int(val: Any) -> int | None:
    if val is None or val == "":
        return None
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return None


def _normalize_media_type(media_type: str, bus_type: str) -> str:
    mt = (media_type or "").strip().upper()
    bt = (bus_type or "").strip().upper()
    if "NVME" in bt or "NVME" in mt:
        return "NVMe"
    if mt == "SSD":
        return "SSD"
    if mt == "HDD":
        return "HDD"
    return "Unspecified"


def _normalize_disk_health(
    raw_health: str,
    temperature_c: int | None,
    wear_pct: int | None,
    read_errors: int | None,
    write_errors: int | None,
) -> str:
    rh = (raw_health or "").strip().lower()
    if rh == "unhealthy":
        status = "unhealthy"
    elif rh == "warning":
        status = "warning"
    elif rh == "healthy":
        status = "healthy"
    else:
        status = "unknown"

    if status == "healthy":
        if (
            (wear_pct is not None and wear_pct >= 85)
            or (temperature_c is not None and temperature_c >= 70)
            or (read_errors is not None and read_errors > 0)
            or (write_errors is not None and write_errors > 0)
        ):
            status = "warning"
    return status


def _parse_bios_date(raw: Any) -> datetime | None:
    if not raw:
        return None
    text = str(raw).strip()
    dt = parse_iso_datetime(text)
    if dt is not None:
        return dt
    for fmt in ("%Y%m%d", "%Y-%m-%d", "%m/%d/%Y", "%d.%m.%Y"):
        try:
            return datetime.strptime(text[:10], fmt)
        except ValueError:
            continue
    return None


_SMBIOS_RAM_TYPES = {
    24: "DDR3",
    26: "DDR4",
    27: "LPDDR",
    28: "LPDDR2",
    29: "LPDDR3",
    30: "LPDDR4",
    34: "DDR5",
    35: "LPDDR5",
}


class _TPM_DEVICE_INFO(ctypes.Structure):
    _fields_ = [
        ("structVersion", ctypes.c_uint32),
        ("tpmVersion", ctypes.c_uint32),
        ("tpmInterfaceType", ctypes.c_uint32),
        ("tpmImpRevision", ctypes.c_uint32),
    ]


class _SYSTEM_CODEINTEGRITY_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_uint32),
        ("CodeIntegrityOptions", ctypes.c_uint32),
    ]


def _map_smbios_ram_type(code: int | None) -> str:
    if code is None:
        return ""
    return _SMBIOS_RAM_TYPES.get(int(code), "")


def _classify_xmp_expo(
    ram_type: str,
    configured_mhz: int | None,
    rated_mhz: int | None,
    voltage_mv: int | None,
) -> str:
    """Heuristically classify whether RAM is running an XMP/EXPO profile vs JEDEC."""
    spd = configured_mhz or rated_mhz
    if not spd or spd <= 0:
        return "unknown"
    rt = (ram_type or "").upper()
    if rt == "DDR4":
        if (spd >= 2667 and voltage_mv is not None and voltage_mv >= 1300) or spd > 2666:
            return "active"
        return "jedec"
    if rt == "DDR5":
        if (spd >= 5200 and voltage_mv is not None and voltage_mv >= 1200) or spd > 4800:
            return "active"
        return "jedec"
    if rt == "DDR3":
        if spd > 1600 or (voltage_mv is not None and voltage_mv >= 1550 and spd >= 1600):
            return "active"
        return "jedec"
    return "unknown"


def _parse_pagefile_mode(raw_value: Any) -> str:
    """Classify Windows Memory Management PagingFiles value."""
    if raw_value is None:
        return "unknown"
    entries: list[str]
    if isinstance(raw_value, (list, tuple)):
        entries = [str(x).strip() for x in raw_value if str(x).strip()]
    elif isinstance(raw_value, str):
        entries = [part.strip() for part in raw_value.replace("\x00", "\n").splitlines() if part.strip()]
    else:
        return "unknown"

    if not entries:
        return "disabled"
    for ent in entries:
        low = ent.lower()
        if low.startswith("?:\\pagefile.sys") or low.endswith("pagefile.sys 0 0"):
            return "system_managed"
    return "custom"


def _parse_crash_dump_mode(raw_value: Any) -> str:
    """Classify Windows CrashControl\\CrashDumpEnabled value."""
    code = _to_int(raw_value)
    return {
        0: "disabled",
        1: "complete",
        2: "kernel",
        3: "minidump",
        7: "automatic",
    }.get(code if code is not None else -1, "unknown")


def _probe_tpm_tbs() -> tuple[str, str]:
    """Query TPM status & version via user-mode Tbs.dll (no Administrator required)."""
    if sys.platform != "win32":
        return "unknown", ""
    try:
        tbs = ctypes.windll.tbs
        info = _TPM_DEVICE_INFO()
        info.structVersion = 1
        tbs.Tbsi_GetDeviceInfo.argtypes = [ctypes.c_uint32, ctypes.POINTER(_TPM_DEVICE_INFO)]
        tbs.Tbsi_GetDeviceInfo.restype = ctypes.c_uint32
        rc = int(tbs.Tbsi_GetDeviceInfo(ctypes.sizeof(info), ctypes.byref(info)))
        if rc == 0:
            ver_map = {1: "1.2", 2: "2.0"}
            ver = ver_map.get(int(info.tpmVersion), str(info.tpmVersion) if info.tpmVersion else "")
            return "enabled", ver
        if rc == 0x8028400F:  # TBS_E_TPM_NOT_FOUND
            return "disabled", ""
    except Exception:
        pass
    return "unknown", ""


def _probe_code_integrity() -> dict[str, bool | None]:
    """Query active HVCI (Memory Integrity) and Test Signing flags via NtQuerySystemInformation."""
    empty: dict[str, bool | None] = {"hvci_running": None, "test_signing": None}
    if sys.platform != "win32":
        return empty
    try:
        ntdll = ctypes.WinDLL("ntdll")
        ntdll.NtQuerySystemInformation.argtypes = [
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        ntdll.NtQuerySystemInformation.restype = ctypes.c_int32
        sci = _SYSTEM_CODEINTEGRITY_INFORMATION(ctypes.sizeof(_SYSTEM_CODEINTEGRITY_INFORMATION), 0)
        ret_len = ctypes.c_uint32(0)
        # SystemCodeIntegrityInformation = 103 (0x67)
        status = int(ntdll.NtQuerySystemInformation(103, ctypes.byref(sci), ctypes.sizeof(sci), ctypes.byref(ret_len)))
        if status == 0:
            opts = int(sci.CodeIntegrityOptions)
            return {
                "hvci_running": bool(opts & 0x00000400),  # CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED
                "test_signing": bool(opts & 0x00000002),  # CODEINTEGRITY_OPTION_TESTSIGN
            }
    except Exception:
        pass
    return empty


def _probe_acpi_iommu() -> tuple[bool | None, str]:
    """Detect firmware-exposed IOMMU ACPI tables (DMAR/IVRS/IORT) without admin rights."""
    if sys.platform != "win32":
        return None, ""
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.EnumSystemFirmwareTables.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32]
        k32.EnumSystemFirmwareTables.restype = ctypes.c_uint32
        acpi_provider = struct.unpack(">I", b"ACPI")[0]  # 0x41435049
        size = int(k32.EnumSystemFirmwareTables(acpi_provider, None, 0))
        if size == 0 or size % 4 != 0 or size > 65536:
            return None, ""
        buf = ctypes.create_string_buffer(size)
        got = int(k32.EnumSystemFirmwareTables(acpi_provider, buf, size))
        if got <= 0 or got % 4 != 0 or got > size:
            return None, ""
        sigs = {buf.raw[i : i + 4] for i in range(0, got, 4)}
        for sig, label in ((b"DMAR", "DMAR"), (b"IVRS", "IVRS"), (b"IORT", "IORT")):
            if sig in sigs:
                return True, label
        return False, ""
    except Exception:
        return None, ""


def _to_int_set(raw: Any) -> set[int] | None:
    """Normalize a PowerShell scalar/array integer property into a set, or None if missing."""
    if raw is None:
        return None
    if isinstance(raw, (list, tuple)):
        out: set[int] = set()
        for item in raw:
            iv = _to_int(item)
            if iv is not None:
                out.add(iv)
        return out
    iv = _to_int(raw)
    return {iv} if iv is not None else None


def _resolve_security_flags(
    sec_reg: dict[str, Any],
    dg_raw: Any,
    ci_probe: dict[str, bool | None],
    acpi_iommu: tuple[bool | None, str],
) -> dict[str, Any]:
    """Merge registry, Win32_DeviceGuard, NtQuerySystemInformation, and ACPI probes."""
    dg = dg_raw if isinstance(dg_raw, dict) else None

    # VBS: prefer live Win32_DeviceGuard runtime status (2 = Running, 0/1 = Not running)
    vbs_enabled: bool | None = sec_reg.get("vbs_enabled")
    if dg is not None:
        vbs_status = _to_int(dg.get("VbsStatus"))
        if vbs_status in (0, 1, 2):
            vbs_enabled = bool(vbs_status == 2)

    # HVCI (Memory Integrity): prefer live DeviceGuard ServicesRunning + NtQuery, fallback to registry
    hvci_running = ci_probe.get("hvci_running")
    hvci_enabled: bool | None
    running_set = _to_int_set(dg.get("ServicesRunning")) if dg is not None else None
    if running_set is not None:
        hvci_enabled = bool((2 in running_set) or (hvci_running is True))
    elif hvci_running is not None:
        hvci_enabled = bool(hvci_running)
    else:
        hvci_enabled = sec_reg.get("hvci_enabled")

    # Kernel DMA Protection availability from Win32_DeviceGuard.AvailableSecurityProperties (3 = DMA protection)
    avail_set = _to_int_set(dg.get("AvailableProps")) if dg is not None else None
    dma_protection_enabled: bool | None = (3 in avail_set) if avail_set is not None else None

    # IOMMU: combine ACPI firmware table (DMAR/IVRS/IORT) with DeviceGuard DMA protection signal
    acpi_present, acpi_tag = acpi_iommu
    if acpi_present is True and dma_protection_enabled is True:
        iommu_enabled: bool | None = True
        iommu_source = f"{acpi_tag}+DMA" if acpi_tag else "DMA"
    elif acpi_present is True:
        iommu_enabled = True
        iommu_source = acpi_tag
    elif dma_protection_enabled is True:
        iommu_enabled = True
        iommu_source = "DMA"
    elif acpi_present is False or dma_protection_enabled is False:
        iommu_enabled = False
        iommu_source = ""
    else:
        iommu_enabled = None
        iommu_source = ""

    return {
        "vbs_enabled": vbs_enabled,
        "hvci_enabled": hvci_enabled,
        "dma_protection_enabled": dma_protection_enabled,
        "iommu_enabled": iommu_enabled,
        "iommu_source": iommu_source,
        "test_signing_enabled": ci_probe.get("test_signing"),
    }


def evaluate_anticheat_readiness(s: SystemHardwareInfo) -> dict[str, Any]:
    """Evaluate the 5 core anti-cheat security requirements plus Test Signing blocker."""
    tpm_ok: bool | None
    if s.tpm_status == "enabled":
        tpm_ok = True if (not s.tpm_version or s.tpm_version.startswith("2")) else False
    elif s.tpm_status == "disabled":
        tpm_ok = False
    else:
        tpm_ok = None

    sb_ok: bool | None
    if s.secure_boot == "enabled":
        sb_ok = True
    elif s.secure_boot in ("disabled", "legacy"):
        sb_ok = False
    else:
        sb_ok = None

    checks: dict[str, bool | None] = {
        "tpm": tpm_ok,
        "secure_boot": sb_ok,
        "vbs": s.vbs_enabled,
        "hvci": s.hvci_enabled,
        "iommu": s.iommu_enabled,
    }
    passed = sum(1 for v in checks.values() if v is True)
    known = sum(1 for v in checks.values() if v is not None)
    total = len(checks)
    test_signing_blocker = s.test_signing_enabled is True
    return {
        "checks": checks,
        "passed": passed,
        "known": known,
        "total": total,
        "test_signing_blocker": test_signing_blocker,
        "ready": bool(passed == total and not test_signing_blocker),
    }


def _read_reg_value(subkey: str, name: str) -> Any | None:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return val
    except OSError:
        return None


def _read_security_stability_registry() -> dict[str, Any]:
    """Read Secure Boot, Fast Startup, HAGS, CrashDump, Pagefile, VBS, HVCI without admin."""
    out: dict[str, Any] = {
        "secure_boot": "unknown",
        "fast_startup": None,
        "hags_enabled": None,
        "crash_dump_mode": "unknown",
        "pagefile_mode": "unknown",
        "vbs_enabled": None,
        "hvci_enabled": None,
    }
    if winreg is None:
        return out

    sb_val = _read_reg_value(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")
    if sb_val is not None:
        sb_i = _to_int(sb_val)
        if sb_i == 1:
            out["secure_boot"] = "enabled"
        elif sb_i == 0:
            out["secure_boot"] = "disabled"
    else:
        fw_type = _to_int(_read_reg_value(r"SYSTEM\CurrentControlSet\Control", "PEFirmwareType"))
        if fw_type == 1:
            out["secure_boot"] = "legacy"

    hb = _to_int(_read_reg_value(r"SYSTEM\CurrentControlSet\Control\Session Manager\Power", "HiberbootEnabled"))
    if hb in (0, 1):
        out["fast_startup"] = bool(hb == 1)

    hags = _to_int(_read_reg_value(r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode"))
    if hags == 2:
        out["hags_enabled"] = True
    elif hags == 1:
        out["hags_enabled"] = False

    cd = _read_reg_value(r"SYSTEM\CurrentControlSet\Control\CrashControl", "CrashDumpEnabled")
    if cd is not None:
        out["crash_dump_mode"] = _parse_crash_dump_mode(cd)

    pf = _read_reg_value(r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "PagingFiles")
    if pf is not None:
        out["pagefile_mode"] = _parse_pagefile_mode(pf)

    vbs = _to_int(
        _read_reg_value(r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity")
    )
    if vbs in (0, 1):
        out["vbs_enabled"] = bool(vbs == 1)

    hvci = _to_int(
        _read_reg_value(
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
            "Enabled",
        )
    )
    if hvci in (0, 1):
        out["hvci_enabled"] = bool(hvci == 1)

    return out


def _build_hardware_ps_script() -> str:
    return (
        "$result = @{ Cpu = $null; Ram = @(); Board = $null; CompSys = $null; Bios = $null; "
        "Chassis = @(); Battery = $false; Disks = @(); Tpm = $null; DeviceGuard = $null }; "
        "try { "
        "  $cpu = @(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue) | Select-Object -First 1; "
        "  if ($cpu) { $result.Cpu = @{ Name = [string]$cpu.Name; Cores = [int]$cpu.NumberOfCores; Logical = [int]$cpu.NumberOfLogicalProcessors } } "
        "} catch {}; "
        "try { "
        "  $ram = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue | ForEach-Object { "
        "    @{ "
        "      Capacity = [int64]$_.Capacity; "
        "      Speed = [int]$_.Speed; "
        "      ConfiguredClockSpeed = [int]$_.ConfiguredClockSpeed; "
        "      ConfiguredVoltage = [int]$_.ConfiguredVoltage; "
        "      SMBIOSMemoryType = [int]$_.SMBIOSMemoryType; "
        "      DeviceLocator = [string]$_.DeviceLocator; "
        "      PartNumber = [string]$_.PartNumber "
        "    } "
        "  }); "
        "  $result.Ram = @($ram) "
        "} catch {}; "
        "try { "
        "  $mb = @(Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue) | Select-Object -First 1; "
        "  if ($mb) { $result.Board = @{ Manufacturer = [string]$mb.Manufacturer; Product = [string]$mb.Product } } "
        "} catch {}; "
        "try { "
        "  $cs = @(Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue) | Select-Object -First 1; "
        "  if ($cs) { $result.CompSys = @{ Manufacturer = [string]$cs.Manufacturer; Model = [string]$cs.Model; SystemFamily = [string]$cs.SystemFamily } } "
        "} catch {}; "
        "try { "
        "  $bios = @(Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue) | Select-Object -First 1; "
        "  if ($bios) { "
        "    $bDate = ''; "
        "    if ($bios.ReleaseDate) { $bDate = ([datetime]$bios.ReleaseDate).ToString('o') }; "
        "    $result.Bios = @{ Vendor = [string]$bios.Manufacturer; Version = [string]$bios.SMBIOSBIOSVersion; ReleaseDate = $bDate } "
        "  } "
        "} catch {}; "
        "try { "
        "  $enc = @(Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue) | Select-Object -First 1; "
        "  if ($enc -and $enc.ChassisTypes) { $result.Chassis = @($enc.ChassisTypes | ForEach-Object { [int]$_ }) } "
        "} catch {}; "
        "try { "
        "  $bat = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue); "
        "  $result.Battery = ($bat.Count -gt 0) "
        "} catch {}; "
        "try { "
        "  $tpm = Get-CimInstance -Namespace 'root\\cimv2\\security\\microsofttpm' -ClassName Win32_Tpm -ErrorAction SilentlyContinue | Select-Object -First 1; "
        "  if ($tpm) { $result.Tpm = @{ Enabled = [bool]$tpm.IsEnabled_InitialValue; SpecVersion = [string]$tpm.SpecVersion } } "
        "} catch {}; "
        "try { "
        "  $dg = Get-CimInstance -Namespace 'root\\Microsoft\\Windows\\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue | Select-Object -First 1; "
        "  if ($dg) { "
        "    $result.DeviceGuard = @{ "
        "      VbsStatus = [int]$dg.VirtualizationBasedSecurityStatus; "
        "      ServicesConfigured = @($dg.SecurityServicesConfigured | ForEach-Object { [int]$_ }); "
        "      ServicesRunning = @($dg.SecurityServicesRunning | ForEach-Object { [int]$_ }); "
        "      AvailableProps = @($dg.AvailableSecurityProperties | ForEach-Object { [int]$_ }); "
        "      RequiredProps = @($dg.RequiredSecurityProperties | ForEach-Object { [int]$_ }); "
        "    } "
        "  } "
        "} catch {}; "
        "try { "
        "  $disks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue); "
        "  $diskOut = @(); "
        "  foreach ($d in $disks) { "
        "    $temp = $null; $wear = $null; $rErr = $null; $wErr = $null; $poh = $null; "
        "    try { "
        "      $rc = $d | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue; "
        "      if ($rc) { "
        "        $temp = $rc.Temperature; $wear = $rc.Wear; "
        "        $rErr = $rc.ReadErrorsUncorrected; $wErr = $rc.WriteErrorsUncorrected; "
        "        $poh = $rc.PowerOnHours; "
        "      } "
        "    } catch {}; "
        "    $diskOut += @{ "
        "      DeviceId = [string]$d.DeviceId; "
        "      FriendlyName = [string]$d.FriendlyName; "
        "      MediaType = [string]$d.MediaType; "
        "      BusType = [string]$d.BusType; "
        "      Size = [int64]$d.Size; "
        "      HealthStatus = [string]$d.HealthStatus; "
        "      OperationalStatus = [string]($d.OperationalStatus -join ', '); "
        "      Temperature = $temp; "
        "      Wear = $wear; "
        "      ReadErrors = $rErr; "
        "      WriteErrors = $wErr; "
        "      PowerOnHours = $poh; "
        "      SerialNumber = [string]$d.SerialNumber; "
        "    }; "
        "  }; "
        "  $result.Disks = @($diskOut) "
        "} catch {}; "
        "$result | ConvertTo-Json -Depth 4 -Compress"
    )


_DISK_ONLY_PS_SCRIPT = (
    "$ErrorActionPreference = 'SilentlyContinue'; "
    "$diskOut = @(); "
    "try { "
    "  $disks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue); "
    "  foreach ($d in $disks) { "
    "    $temp = $null; $wear = $null; $rErr = $null; $wErr = $null; $poh = $null; "
    "    try { "
    "      $rc = $d | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue; "
    "      if ($rc) { "
    "        $temp = $rc.Temperature; $wear = $rc.Wear; "
    "        $rErr = $rc.ReadErrorsUncorrected; $wErr = $rc.WriteErrorsUncorrected; "
    "        $poh = $rc.PowerOnHours; "
    "      } "
    "    } catch {}; "
    "    $diskOut += @{ "
    "      DeviceId = [string]$d.DeviceId; "
    "      FriendlyName = [string]$d.FriendlyName; "
    "      MediaType = [string]$d.MediaType; "
    "      BusType = [string]$d.BusType; "
    "      Size = [int64]$d.Size; "
    "      HealthStatus = [string]$d.HealthStatus; "
    "      OperationalStatus = [string]($d.OperationalStatus -join ', '); "
    "      Temperature = $temp; "
    "      Wear = $wear; "
    "      ReadErrors = $rErr; "
    "      WriteErrors = $wErr; "
    "      PowerOnHours = $poh; "
    "      SerialNumber = [string]$d.SerialNumber; "
    "    }; "
    "  } "
    "} catch {}; "
    "@{ Disks = @($diskOut) } | ConvertTo-Json -Depth 4 -Compress"
)


def parse_nvme_health_log(log: bytes) -> dict[str, int | None]:
    """Parse a 512-byte NVMe SMART / Health Information Log (Log Page 0x02).

    Uses lower 64 bits of 128-bit counters so controllers that leave upper 64
    bits uninitialized never produce absurd values.
    """
    if len(log) < 176:
        return {
            "critical_warning": None,
            "temperature_c": None,
            "available_spare": None,
            "available_spare_threshold": None,
            "wear_pct": None,
            "data_read_bytes": None,
            "data_written_bytes": None,
            "power_cycles": None,
            "power_on_hours": None,
            "unsafe_shutdowns": None,
            "media_errors": None,
        }

    crit_warn = int(log[0])
    temp_k = struct.unpack_from("<H", log, 1)[0]
    temp_c = (temp_k - 273) if (273 <= temp_k <= 398) else None
    avail_spare = int(log[3]) if log[3] <= 100 else None
    avail_thresh = int(log[4]) if log[4] <= 100 else None
    wear_pct = int(log[5]) if log[5] <= 100 else None
    read_units = struct.unpack_from("<Q", log, 32)[0]
    data_read_bytes = int(read_units) * 512_000 if (0 <= read_units <= 100_000_000_000) else None
    written_units = struct.unpack_from("<Q", log, 48)[0]
    data_written_bytes = int(written_units) * 512_000 if (0 <= written_units <= 100_000_000_000) else None
    cycles_raw = struct.unpack_from("<Q", log, 112)[0]
    power_cycles = int(cycles_raw) if (0 <= cycles_raw <= 10_000_000) else None
    poh_raw = struct.unpack_from("<Q", log, 128)[0]
    power_on_hours = int(poh_raw) if (0 <= poh_raw <= 500_000) else None
    unsafe_raw = struct.unpack_from("<Q", log, 144)[0]
    unsafe_shutdowns = int(unsafe_raw) if (0 <= unsafe_raw <= 10_000_000) else None
    media_errors = int(struct.unpack_from("<Q", log, 160)[0])

    return {
        "critical_warning": crit_warn,
        "temperature_c": temp_c,
        "available_spare": avail_spare,
        "available_spare_threshold": avail_thresh,
        "wear_pct": wear_pct,
        "data_read_bytes": data_read_bytes,
        "data_written_bytes": data_written_bytes,
        "power_cycles": power_cycles,
        "power_on_hours": power_on_hours,
        "unsafe_shutdowns": unsafe_shutdowns,
        "media_errors": media_errors,
    }


def read_nvme_health_log(device_id: str) -> dict[str, int | None] | None:
    """Query NVMe SMART Health Log Page 0x02 via IOCTL_STORAGE_QUERY_PROPERTY (read-only).

    Opens the physical drive handle with access=0 first (succeeds without Admin
    on Windows 10/11 for storage property queries), falling back to GENERIC_READ.
    """
    if os.name != "nt":
        return None
    dev_str = str(device_id or "").strip()
    if not dev_str.isdigit():
        return None

    k32 = ctypes.windll.kernel32
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    k32.DeviceIoControl.restype = wintypes.BOOL
    k32.DeviceIoControl.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]

    invalid_handle = ctypes.c_void_p(-1).value
    path = f"\\\\.\\PhysicalDrive{dev_str}"
    ioctl_code = 0x002D1400  # IOCTL_STORAGE_QUERY_PROPERTY

    for access in (0, 0x80000000, 0xC0000000):  # 0 (no-admin query) -> GENERIC_READ -> GENERIC_READ|WRITE
        handle = k32.CreateFileW(path, access, 3, None, 3, 0, None)
        if handle is None or handle == invalid_handle:
            continue
        try:
            for sub_value in (0, 0xFFFFFFFF):  # 0 = Log Page Offset (NVMe 1.4/2.0); 0xFFFFFFFF fallback for legacy controllers
                for prop_id in (49, 50):  # StorageAdapterProtocolSpecificProperty, StorageDeviceProtocolSpecificProperty
                    buf = bytearray(640)
                    struct.pack_into("<II", buf, 0, prop_id, 0)  # PropertyStandardQuery
                    # STORAGE_PROTOCOL_SPECIFIC_DATA: NVMe (3), LogPage (2), SMART/Health (2),
                    # SubValue=0 (lower 32-bit offset) / 0xFFFFFFFF fallback, Offset=40, Length=512
                    struct.pack_into("<IIIIIIIIII", buf, 8, 3, 2, 2, sub_value, 40, 512, 0, 0, 0, 0)
                    raw = (ctypes.c_char * len(buf)).from_buffer(buf)
                    ret = wintypes.DWORD(0)
                    ok = k32.DeviceIoControl(
                        ctypes.c_void_p(handle),
                        ioctl_code,
                        raw,
                        len(buf),
                        raw,
                        len(buf),
                        ctypes.byref(ret),
                        None,
                    )
                    if ok:
                        ret_bytes = int(ret.value)
                        proto_off = struct.unpack_from("<I", buf, 8 + 16)[0]
                        proto_len = struct.unpack_from("<I", buf, 8 + 20)[0]
                        data_off = 8 + proto_off
                        eff_len = min(proto_len, 512) if proto_len > 0 else 512
                        if eff_len >= 176 and data_off + eff_len <= min(len(buf), ret_bytes):
                            payload = bytes(buf[data_off : data_off + eff_len])
                            if any(payload):
                                return parse_nvme_health_log(payload)
        except Exception:
            continue
        finally:
            k32.CloseHandle(ctypes.c_void_p(handle))
    return None


class _ATA_PASS_THROUGH_EX(ctypes.Structure):
    """Windows ntddscsi.h ATA_PASS_THROUGH_EX (x64-safe via c_size_t DataBufferOffset)."""

    _fields_ = [
        ("Length", wintypes.USHORT),
        ("AtaFlags", wintypes.USHORT),
        ("PathId", ctypes.c_ubyte),
        ("TargetId", ctypes.c_ubyte),
        ("Lun", ctypes.c_ubyte),
        ("ReservedAsUchar", ctypes.c_ubyte),
        ("DataTransferLength", wintypes.ULONG),
        ("TimeOutValue", wintypes.ULONG),
        ("ReservedAsUlong", wintypes.ULONG),
        ("DataBufferOffset", ctypes.c_size_t),
        ("PreviousTaskFile", ctypes.c_ubyte * 8),
        ("CurrentTaskFile", ctypes.c_ubyte * 8),
    ]


_ATA_GB_VENDOR_TOKENS = (
    "KINGSTON",
    "SA400",
    "SUV400",
    "SUV500",
    "SKC",
    "SHFS",
    "SV300",
    "SH103",
    "SANDISK",
    "WDC WDS",
    "WD GREEN",
    "WD BLUE",
    "KIOXIA",
    "TOSHIBA",
    "GIGABYTE",
    "PATRIOT",
    "PNY",
    "APACER",
    "TEAM",
    "PHISON",
    "BIOSTAR",
    "SILICON POWER",
    "SPCC",
)


def _is_crucial_ct_model(model_upper: str) -> bool:
    for tok in model_upper.replace("-", " ").split():
        if tok.startswith("CT") and len(tok) > 2 and tok[2].isdigit():
            return True
    return False


def _decode_ata_data_bytes(
    raw_val: int,
    model_name: str,
    attr_id: int,
    power_on_hours: int | None,
) -> int | None:
    """Convert ATA SMART raw read/written counters into bytes using vendor-specific units."""
    max_bytes = 10_000_000_000_000_000  # 10 PB sanity cap
    if raw_val < 0:
        return None
    if raw_val == 0:
        return 0

    if attr_id == 246:
        b = raw_val * 512
        return b if b <= max_bytes else None

    m = (model_name or "").upper()
    if any(tok in m for tok in _ATA_GB_VENDOR_TOKENS):
        gb_bytes = raw_val * 1_000_000_000
        if gb_bytes <= max_bytes:
            return gb_bytes
        lba_bytes = raw_val * 512
        return lba_bytes if lba_bytes <= max_bytes else None

    if "INTEL" in m:
        mib32 = raw_val * 33_554_432
        if mib32 <= max_bytes:
            return mib32
        lba_bytes = raw_val * 512
        return lba_bytes if lba_bytes <= max_bytes else None

    if "SAMSUNG" in m or "CRUCIAL" in m or "MICRON" in m or _is_crucial_ct_model(m):
        lba_bytes = raw_val * 512
        return lba_bytes if lba_bytes <= max_bytes else None

    lba_bytes = raw_val * 512
    if lba_bytes > max_bytes:
        return None
    if lba_bytes < 50_000_000 and power_on_hours is not None and power_on_hours >= 50:
        return None
    return lba_bytes


def parse_ata_smart_data(data: bytes, model_name: str = "") -> dict[str, int | None]:
    """Parse a 512-byte ATA SMART READ DATA attribute table."""
    empty: dict[str, int | None] = {
        "temperature_c": None,
        "wear_pct": None,
        "data_read_bytes": None,
        "data_written_bytes": None,
        "power_cycles": None,
        "power_on_hours": None,
        "unsafe_shutdowns": None,
        "uncorrectable_errors": None,
    }
    if len(data) < 362:
        return empty

    attrs: dict[int, tuple[int, int, int]] = {}
    for i in range(30):
        off = 2 + i * 12
        attr_id = int(data[off])
        if attr_id == 0:
            continue
        current = int(data[off + 3])
        worst = int(data[off + 4])
        raw48 = int.from_bytes(data[off + 5 : off + 11], "little")
        attrs[attr_id] = (current, worst, raw48)

    temp_c: int | None = None
    for tid in (194, 190):
        if tid in attrs:
            t = attrs[tid][2] & 0xFF
            if 1 <= t <= 115:
                temp_c = t
                break

    power_on_hours: int | None = None
    if 9 in attrs:
        v = attrs[9][2] & 0xFFFFFFFF
        if 0 <= v <= 500_000:
            power_on_hours = v

    power_cycles: int | None = None
    if 12 in attrs:
        v = attrs[12][2] & 0xFFFFFFFF
        if 0 <= v <= 10_000_000:
            power_cycles = v

    unsafe_shutdowns: int | None = None
    for uid in (192, 174):
        if uid in attrs:
            v = attrs[uid][2] & 0xFFFFFFFF
            if 0 <= v <= 10_000_000:
                unsafe_shutdowns = v
                break

    wear_pct: int | None = None
    if 231 in attrs and 1 <= attrs[231][0] <= 100:
        wear_pct = 100 - attrs[231][0]
    elif 202 in attrs:
        raw_lo = attrs[202][2] & 0xFF
        if 0 <= raw_lo <= 100:
            wear_pct = raw_lo
        elif 1 <= attrs[202][0] <= 100:
            wear_pct = 100 - attrs[202][0]
    elif 233 in attrs and 1 <= attrs[233][0] <= 100:
        wear_pct = 100 - attrs[233][0]
    elif 177 in attrs and 1 <= attrs[177][0] <= 100:
        wear_pct = 100 - attrs[177][0]

    uncorrectable_errors: int | None = None
    if 187 in attrs:
        v = attrs[187][2] & 0xFFFFFFFF
        if 0 <= v <= 10_000_000:
            uncorrectable_errors = v

    m = (model_name or "").upper()
    data_written_bytes: int | None = None
    if 246 in attrs and (
        "CRUCIAL" in m or "MICRON" in m or _is_crucial_ct_model(m) or 241 not in attrs
    ):
        data_written_bytes = _decode_ata_data_bytes(attrs[246][2], model_name, 246, power_on_hours)
    elif 241 in attrs:
        data_written_bytes = _decode_ata_data_bytes(attrs[241][2], model_name, 241, power_on_hours)

    data_read_bytes: int | None = None
    if 242 in attrs:
        data_read_bytes = _decode_ata_data_bytes(attrs[242][2], model_name, 242, power_on_hours)

    return {
        "temperature_c": temp_c,
        "wear_pct": wear_pct,
        "data_read_bytes": data_read_bytes,
        "data_written_bytes": data_written_bytes,
        "power_cycles": power_cycles,
        "power_on_hours": power_on_hours,
        "unsafe_shutdowns": unsafe_shutdowns,
        "uncorrectable_errors": uncorrectable_errors,
    }


def read_ata_smart_data(device_id: str, model_name: str = "") -> dict[str, int | None] | None:
    """Read ATA SMART READ DATA (0xD0) via SMART_RCV_DRIVE_DATA with IOCTL_ATA_PASS_THROUGH fallback.

    Strictly read-only. On Windows 10/11 this typically requires Administrator privileges.
    """
    if os.name != "nt":
        return None
    dev_str = str(device_id or "").strip()
    if not dev_str.isdigit():
        return None

    k32 = ctypes.windll.kernel32
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    k32.DeviceIoControl.restype = wintypes.BOOL
    k32.DeviceIoControl.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]

    invalid_handle = ctypes.c_void_p(-1).value
    path = f"\\\\.\\PhysicalDrive{dev_str}"
    smart_rcv_ioctl = 0x0007C088  # SMART_RCV_DRIVE_DATA
    ata_pt_ioctl = 0x0004D02C  # IOCTL_ATA_PASS_THROUGH
    drive_num = int(dev_str) & 0xFF

    for access in (0xC0000000, 0x80000000):  # GENERIC_READ|WRITE -> GENERIC_READ
        handle = k32.CreateFileW(path, access, 3, None, 3, 0, None)
        if handle is None or handle == invalid_handle:
            continue
        try:
            # 1) SMART_RCV_DRIVE_DATA
            in_buf = bytearray(32)
            struct.pack_into(
                "<IBBBBBBBBB3x4I",
                in_buf,
                0,
                512,
                0xD0,  # SMART READ DATA
                1,
                1,
                0x4F,
                0xC2,
                0xA0,
                0xB0,  # SMART_CMD
                0,
                drive_num,
                0,
                0,
                0,
                0,
            )
            out_buf = bytearray(16 + 512)
            in_raw = (ctypes.c_char * len(in_buf)).from_buffer(in_buf)
            out_raw = (ctypes.c_char * len(out_buf)).from_buffer(out_buf)
            ret = wintypes.DWORD(0)
            ok = k32.DeviceIoControl(
                ctypes.c_void_p(handle),
                smart_rcv_ioctl,
                in_raw,
                len(in_buf),
                out_raw,
                len(out_buf),
                ctypes.byref(ret),
                None,
            )
            if ok and int(ret.value) >= 16 + 362:
                payload = bytes(out_buf[16 : 16 + 512])
                if any(payload):
                    return parse_ata_smart_data(payload, model_name=model_name)

            # 2) IOCTL_ATA_PASS_THROUGH fallback
            hdr_size = ctypes.sizeof(_ATA_PASS_THROUGH_EX)
            pt_buf = bytearray(hdr_size + 512)
            pt = _ATA_PASS_THROUGH_EX.from_buffer(pt_buf)
            pt.Length = hdr_size
            pt.AtaFlags = 0x02  # ATA_FLAGS_DATA_IN
            pt.DataTransferLength = 512
            pt.TimeOutValue = 5
            pt.DataBufferOffset = hdr_size
            pt.CurrentTaskFile[0] = 0xD0  # Features: SMART READ DATA
            pt.CurrentTaskFile[1] = 1  # Sector Count
            pt.CurrentTaskFile[3] = 1  # Sector Number
            pt.CurrentTaskFile[4] = 0x4F  # Cyl Low
            pt.CurrentTaskFile[5] = 0xC2  # Cyl High
            pt.CurrentTaskFile[6] = 0xB0  # Command: SMART_CMD
            pt_raw = (ctypes.c_char * len(pt_buf)).from_buffer(pt_buf)
            ret2 = wintypes.DWORD(0)
            ok2 = k32.DeviceIoControl(
                ctypes.c_void_p(handle),
                ata_pt_ioctl,
                pt_raw,
                len(pt_buf),
                pt_raw,
                len(pt_buf),
                ctypes.byref(ret2),
                None,
            )
            if ok2 and int(ret2.value) >= hdr_size + 362:
                payload2 = bytes(pt_buf[hdr_size : hdr_size + 512])
                if any(payload2):
                    return parse_ata_smart_data(payload2, model_name=model_name)
        except Exception:
            continue
        finally:
            k32.CloseHandle(ctypes.c_void_p(handle))
    return None


def scan_hardware(timeout: int = 25) -> HardwareScanResult:
    """Collect CPU, RAM, motherboard, BIOS, battery, and physical disk/SMART metrics."""
    res = HardwareScanResult()
    try:
        rows = run_powershell_json(_build_hardware_ps_script(), timeout=timeout)
    except Exception as exc:
        res.error = str(exc)
        return res

    if not rows:
        res.error = "No hardware data returned"
        return res

    payload = rows[0]
    sys_info = res.system

    cpu = payload.get("Cpu")
    if isinstance(cpu, dict):
        sys_info.cpu_name = str(cpu.get("Name") or "Unknown").strip()
        sys_info.cpu_cores = _to_int(cpu.get("Cores")) or 0
        sys_info.cpu_logical = _to_int(cpu.get("Logical")) or 0

    ram_list = payload.get("Ram")
    if isinstance(ram_list, dict):
        ram_list = [ram_list]
    if isinstance(ram_list, list) and ram_list:
        total = 0
        rated_speeds: list[int] = []
        conf_speeds: list[int] = []
        voltages: list[int] = []
        ram_types: list[str] = []
        slot_details: list[str] = []
        stick_count = 0
        for stick in ram_list:
            if not isinstance(stick, dict):
                continue
            stick_count += 1
            cap = _to_int(stick.get("Capacity")) or 0
            total += cap
            rated = _to_int(stick.get("Speed"))
            conf = _to_int(stick.get("ConfiguredClockSpeed"))
            volt = _to_int(stick.get("ConfiguredVoltage"))
            smbios_t = _map_smbios_ram_type(_to_int(stick.get("SMBIOSMemoryType")))
            locator = str(stick.get("DeviceLocator") or f"Slot {stick_count}").strip()
            part = str(stick.get("PartNumber") or "").strip()

            if rated and rated > 0:
                rated_speeds.append(rated)
            if conf and conf > 0:
                conf_speeds.append(conf)
            if volt and volt > 0:
                voltages.append(volt)
            if smbios_t:
                ram_types.append(smbios_t)

            eff_spd = conf if (conf and conf > 0) else (rated if (rated and rated > 0) else None)
            parts = [locator]
            if cap > 0:
                parts.append(format_bytes(cap))
            if smbios_t:
                parts.append(smbios_t)
            if eff_spd:
                parts.append(f"{eff_spd} MHz")
            if part:
                parts.append(part)
            slot_details.append(" · ".join(parts))

        sys_info.ram_total_bytes = total
        sys_info.ram_sticks = stick_count
        sys_info.ram_rated_speed_mhz = max(rated_speeds) if rated_speeds else None
        sys_info.ram_configured_speed_mhz = max(conf_speeds) if conf_speeds else None
        sys_info.ram_speed_mhz = sys_info.ram_configured_speed_mhz or sys_info.ram_rated_speed_mhz
        sys_info.ram_voltage_mv = max(voltages) if voltages else None
        sys_info.ram_type = ram_types[0] if ram_types else ""
        sys_info.ram_xmp_expo_status = _classify_xmp_expo(
            sys_info.ram_type,
            sys_info.ram_configured_speed_mhz,
            sys_info.ram_rated_speed_mhz,
            sys_info.ram_voltage_mv,
        )
        sys_info.ram_slots_detail = slot_details

    # Security & Stability telemetry (user-mode Tbs.dll + pure winreg, no admin needed)
    tpm_status, tpm_ver = _probe_tpm_tbs()
    if tpm_status == "unknown":
        tpm_raw = payload.get("Tpm")
        if isinstance(tpm_raw, dict):
            tpm_status = "enabled" if bool(tpm_raw.get("Enabled")) else "disabled"
            spec = str(tpm_raw.get("SpecVersion") or "").split(",")[0].strip()
            if spec:
                tpm_ver = spec
    sys_info.tpm_status = tpm_status
    sys_info.tpm_version = tpm_ver

    sec_reg = _read_security_stability_registry()
    ci_probe = _probe_code_integrity()
    acpi_iommu = _probe_acpi_iommu()
    resolved_sec = _resolve_security_flags(sec_reg, payload.get("DeviceGuard"), ci_probe, acpi_iommu)
    sys_info.secure_boot = str(sec_reg.get("secure_boot") or "unknown")
    sys_info.vbs_enabled = resolved_sec["vbs_enabled"]
    sys_info.hvci_enabled = resolved_sec["hvci_enabled"]
    sys_info.iommu_enabled = resolved_sec["iommu_enabled"]
    sys_info.iommu_source = str(resolved_sec["iommu_source"] or "")
    sys_info.dma_protection_enabled = resolved_sec["dma_protection_enabled"]
    sys_info.test_signing_enabled = resolved_sec["test_signing_enabled"]
    sys_info.fast_startup = sec_reg.get("fast_startup")
    sys_info.hags_enabled = sec_reg.get("hags_enabled")
    sys_info.pagefile_mode = str(sec_reg.get("pagefile_mode") or "unknown")
    sys_info.crash_dump_mode = str(sec_reg.get("crash_dump_mode") or "unknown")

    board = payload.get("Board")
    if isinstance(board, dict):
        sys_info.board_manufacturer = str(board.get("Manufacturer") or "").strip()
        sys_info.board_product = str(board.get("Product") or "").strip()

    comp_sys = payload.get("CompSys")
    if isinstance(comp_sys, dict):
        sys_info.system_manufacturer = str(comp_sys.get("Manufacturer") or "").strip()
        sys_info.system_model = str(comp_sys.get("Model") or "").strip()
        sys_info.system_family = str(comp_sys.get("SystemFamily") or "").strip()

    bios = payload.get("Bios")
    if isinstance(bios, dict):
        sys_info.bios_vendor = str(bios.get("Vendor") or "").strip()
        sys_info.bios_version = str(bios.get("Version") or "").strip()
        b_dt = _parse_bios_date(bios.get("ReleaseDate"))
        sys_info.bios_date = b_dt
        if b_dt is not None:
            sys_info.bios_age_days = max(0, (datetime.now() - b_dt).days)

    chassis_list = payload.get("Chassis")
    if isinstance(chassis_list, int):
        chassis_list = [chassis_list]
    if isinstance(chassis_list, list):
        for code in chassis_list:
            ci = _to_int(code)
            if ci in _CHASSIS_MAP:
                sys_info.chassis_type = _CHASSIS_MAP[ci]
                break

    sys_info.has_battery = bool(payload.get("Battery", False))

    disks_raw = payload.get("Disks")
    res.disks = _parse_disks_from_raw(disks_raw)
    return res


def _parse_disks_from_raw(disks_raw: Any) -> list[DiskHealthInfo]:
    """Convert raw PowerShell disk dicts into enriched DiskHealthInfo objects."""
    if isinstance(disks_raw, dict):
        disks_raw = [disks_raw]
    if not isinstance(disks_raw, list):
        return []

    disks: list[DiskHealthInfo] = []
    for item in disks_raw:
        if not isinstance(item, dict):
            continue
        temp = _to_int(item.get("Temperature"))
        wear = _to_int(item.get("Wear"))
        r_err = _to_int(item.get("ReadErrors"))
        w_err = _to_int(item.get("WriteErrors"))
        poh = _to_int(item.get("PowerOnHours"))
        dev_id = str(item.get("DeviceId") or "")
        media_raw = str(item.get("MediaType") or "")
        bus_raw = str(item.get("BusType") or "")
        raw_health = str(item.get("HealthStatus") or "")
        norm_media = _normalize_media_type(media_raw, bus_raw)
        temp_val = temp if temp is not None and temp > 0 else None
        wear_val = wear if wear is not None and wear >= 0 else None
        poh_val = poh
        r_err_val = r_err
        w_err_val = w_err
        written_val: int | None = None
        read_val: int | None = None
        cycles_val: int | None = None
        unsafe_val: int | None = None
        spare_val: int | None = None
        spare_thresh_val: int | None = None
        health = _normalize_disk_health(raw_health, temp_val, wear_val, r_err_val, w_err_val)

        friendly_name = str(item.get("FriendlyName") or "Unknown Disk").strip()
        if norm_media == "NVMe" or "NVME" in bus_raw.upper():
            nvme = read_nvme_health_log(dev_id)
            if nvme is not None:
                if temp_val is None and nvme["temperature_c"] is not None:
                    temp_val = nvme["temperature_c"]
                if nvme["wear_pct"] is not None and (wear_val is None or (wear_val == 0 and nvme["wear_pct"] > 0)):
                    wear_val = nvme["wear_pct"]
                if poh_val is None and nvme["power_on_hours"] is not None:
                    poh_val = nvme["power_on_hours"]
                if r_err_val is None and w_err_val is None and nvme["media_errors"] == 0:
                    r_err_val = 0
                    w_err_val = 0
                written_val = nvme.get("data_written_bytes")
                read_val = nvme.get("data_read_bytes")
                cycles_val = nvme.get("power_cycles")
                unsafe_val = nvme.get("unsafe_shutdowns")
                spare_val = nvme.get("available_spare")
                spare_thresh_val = nvme.get("available_spare_threshold")
                health = _normalize_disk_health(raw_health, temp_val, wear_val, r_err_val, w_err_val)
                if health == "healthy":
                    if (nvme["critical_warning"] or 0) != 0 or (
                        spare_val is not None and spare_thresh_val is not None and 0 < spare_val < spare_thresh_val
                    ):
                        health = "warning"
        elif norm_media == "SSD":
            ata = read_ata_smart_data(dev_id, model_name=friendly_name)
            if ata is not None:
                if temp_val is None and ata["temperature_c"] is not None:
                    temp_val = ata["temperature_c"]
                if ata["wear_pct"] is not None and (wear_val is None or (wear_val == 0 and ata["wear_pct"] > 0)):
                    wear_val = ata["wear_pct"]
                if poh_val is None and ata["power_on_hours"] is not None:
                    poh_val = ata["power_on_hours"]
                if r_err_val is None and w_err_val is None and ata["uncorrectable_errors"] == 0:
                    r_err_val = 0
                    w_err_val = 0
                if written_val is None and ata.get("data_written_bytes") is not None:
                    written_val = ata["data_written_bytes"]
                if read_val is None and ata.get("data_read_bytes") is not None:
                    read_val = ata["data_read_bytes"]
                if cycles_val is None and ata.get("power_cycles") is not None:
                    cycles_val = ata["power_cycles"]
                if unsafe_val is None and ata.get("unsafe_shutdowns") is not None:
                    unsafe_val = ata["unsafe_shutdowns"]
                health = _normalize_disk_health(raw_health, temp_val, wear_val, r_err_val, w_err_val)

        disks.append(
            DiskHealthInfo(
                device_id=dev_id,
                friendly_name=friendly_name,
                media_type=norm_media,
                bus_type=bus_raw.strip(),
                size_bytes=_to_int(item.get("Size")) or 0,
                health_status=health,
                operational_status=str(item.get("OperationalStatus") or "").strip(),
                temperature_c=temp_val,
                wear_pct=wear_val,
                read_errors=r_err_val,
                write_errors=w_err_val,
                power_on_hours=poh_val,
                serial_number=str(item.get("SerialNumber") or "").strip(),
                data_written_bytes=written_val,
                data_read_bytes=read_val,
                power_cycles=cycles_val,
                unsafe_shutdowns=unsafe_val,
                available_spare_pct=spare_val,
                available_spare_threshold_pct=spare_thresh_val,
            )
        )
    return disks


def scan_disks_only() -> list[DiskHealthInfo]:
    """Lightweight disk-only SMART refresh (skips CPU/RAM/BIOS/TPM/Chassis queries)."""
    if sys.platform != "win32":
        return []
    raw_list = run_powershell_json(_DISK_ONLY_PS_SCRIPT, timeout=15)
    if not raw_list:
        return []
    payload = raw_list[0] if isinstance(raw_list[0], dict) else {}
    return _parse_disks_from_raw(payload.get("Disks"))


def format_hardware_summary(hw: HardwareScanResult | None, anonymize: bool = True) -> str:
    """Format a concise hardware & disk health summary for AI prompts and reports."""
    if hw is None:
        return ""
    s = hw.system
    lines: list[str] = []
    cpu_part = s.cpu_name
    if s.cpu_cores > 0:
        cpu_part += f" ({s.cpu_cores}C/{s.cpu_logical or s.cpu_cores}T)"
    lines.append(f"CPU: {cpu_part}")

    if s.ram_total_bytes > 0:
        ram_part = format_bytes(s.ram_total_bytes)
        if s.ram_type:
            ram_part += f" {s.ram_type}"
        if s.ram_sticks > 0:
            ram_part += f" ({s.ram_sticks} stick(s)"
            eff_spd = s.ram_configured_speed_mhz or s.ram_speed_mhz
            if eff_spd:
                if s.ram_rated_speed_mhz and s.ram_rated_speed_mhz != eff_spd:
                    ram_part += f", {eff_spd}/{s.ram_rated_speed_mhz} MHz"
                else:
                    ram_part += f", {eff_spd} MHz"
            if s.ram_voltage_mv:
                ram_part += f", {s.ram_voltage_mv / 1000.0:.2f}V"
            if s.ram_xmp_expo_status in ("active", "jedec"):
                ram_part += f", XMP/EXPO={s.ram_xmp_expo_status}"
            ram_part += ")"
        lines.append(f"RAM: {ram_part}")

    if s.board_manufacturer or s.board_product:
        lines.append(f"Motherboard: {s.board_manufacturer} {s.board_product}".strip())

    if s.bios_version or s.bios_date:
        b_date = s.bios_date.strftime("%Y-%m-%d") if s.bios_date else "unknown"
        age_note = f", {s.bios_age_days} days old" if s.bios_age_days >= 0 else ""
        lines.append(f"BIOS: {s.bios_version or 'unknown'} ({b_date}{age_note})")

    sec_parts: list[str] = []
    if s.tpm_status != "unknown":
        sec_parts.append(f"TPM={'v' + s.tpm_version if s.tpm_version else s.tpm_status}")
    if s.secure_boot != "unknown":
        sec_parts.append(f"SecureBoot={s.secure_boot}")
    if s.vbs_enabled is not None:
        sec_parts.append(f"VBS={'on' if s.vbs_enabled else 'off'}")
    if s.hvci_enabled is not None:
        sec_parts.append(f"HVCI={'on' if s.hvci_enabled else 'off'}")
    if s.iommu_enabled is not None:
        if s.iommu_enabled and s.iommu_source:
            sec_parts.append(f"IOMMU=on ({s.iommu_source})")
        else:
            sec_parts.append(f"IOMMU={'on' if s.iommu_enabled else 'off'}")
    if s.test_signing_enabled is True:
        sec_parts.append("TestSigning=ON")
    if s.fast_startup is not None:
        sec_parts.append(f"FastStartup={'on' if s.fast_startup else 'off'}")
    if s.hags_enabled is not None:
        sec_parts.append(f"HAGS={'on' if s.hags_enabled else 'off'}")
    if s.pagefile_mode != "unknown":
        sec_parts.append(f"Pagefile={s.pagefile_mode}")
    if s.crash_dump_mode != "unknown":
        sec_parts.append(f"CrashDump={s.crash_dump_mode}")
    if sec_parts:
        lines.append(f"Security/Stability: {', '.join(sec_parts)}")

    if hw.disks:
        lines.append("Disks:")
        for d in hw.disks:
            extras: list[str] = [d.media_type, format_bytes(d.size_bytes), f"health={d.health_status}"]
            if d.temperature_c is not None:
                extras.append(f"temp={d.temperature_c}C")
            if d.wear_pct is not None:
                extras.append(f"wear={d.wear_pct}%")
            if d.data_written_bytes is not None:
                extras.append(f"written={format_disk_tbw(d.data_written_bytes)}")
            if d.read_errors is not None or d.write_errors is not None:
                extras.append(f"errors={d.read_errors or 0}R/{d.write_errors or 0}W")
            if not anonymize and d.serial_number:
                extras.append(f"SN={d.serial_number}")
            lines.append(f"- {d.friendly_name} [{', '.join(extras)}]")

    return "\n".join(lines)
