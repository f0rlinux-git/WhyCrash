"""System Driver Health & Graphic Drivers (NVIDIA/AMD/Intel) local scanner."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Iterable

from .event_reader import run_powershell_json
from .utils import parse_iso_datetime

if TYPE_CHECKING:
    from .analyzer import DiagnosticFinding, DumpFinding

_KEY_DRIVER_CLASSES = {"display", "net", "media", "scsiadapter", "diskdrive", "usb", "bluetooth", "hdc"}

_VENDOR_URLS = {
    "NVIDIA": "https://www.nvidia.com/Download/index.aspx",
    "AMD": "https://www.amd.com/en/support",
    "Intel": "https://www.intel.com/content/www/us/en/download-center/home.html",
}

_GPU_HEALTH_RANK = {"error": 0, "warning": 1, "outdated": 2, "attention": 3, "healthy": 4}
_DRV_HEALTH_RANK = {"critical": 0, "warning": 1, "outdated": 2, "healthy": 3}


@dataclass(slots=True)
class GpuDriverInfo:
    name: str
    vendor: str  # NVIDIA | AMD | Intel | Other
    driver_version: str
    friendly_version: str
    driver_date: datetime | None
    age_days: int
    status: str
    error_code: int
    crash_count: int = 0
    health_state: str = "healthy"  # error | warning | outdated | attention | healthy
    download_url: str = ""


@dataclass(slots=True)
class DriverRecord:
    device_name: str
    device_class: str
    manufacturer: str
    driver_version: str
    driver_date: datetime | None
    age_days: int
    inf_name: str
    is_signed: bool
    signer: str
    error_code: int = 0
    related_events: int = 0
    health_state: str = "healthy"  # critical | warning | outdated | healthy


@dataclass(slots=True)
class DriverScanResult:
    gpus: list[GpuDriverInfo] = field(default_factory=list)
    drivers: list[DriverRecord] = field(default_factory=list)
    scanned_at: datetime = field(default_factory=datetime.now)
    error: str = ""


def detect_gpu_vendor(name: str, compat: str = "") -> str:
    low = f"{name} {compat}".lower()
    if "nvidia" in low or "geforce" in low or "quadro" in low or "rtx" in low or "gtx" in low:
        return "NVIDIA"
    if "amd" in low or "radeon" in low or "ati " in low:
        return "AMD"
    if "intel" in low or "uhd" in low or "iris" in low or "arc " in low:
        return "Intel"
    return "Other"


def vendor_download_url(vendor: str) -> str:
    return _VENDOR_URLS.get(vendor, "")


def format_friendly_gpu_version(vendor: str, raw_ver: str) -> str:
    """Convert NVIDIA WDDM version (e.g. 32.0.15.8278) to standard GeForce string (582.78)."""
    ver = (raw_ver or "").strip()
    if vendor == "NVIDIA":
        parts = ver.split(".")
        if len(parts) == 4 and parts[2].isdigit() and parts[3].isdigit():
            tail = parts[2][-1] + parts[3].zfill(4)
            if len(tail) == 5:
                return f"{tail[:3]}.{tail[3:]}"
    return ver


def _calc_age_days(dt: datetime | None, ref_now: datetime) -> int:
    if not dt:
        return -1
    return max(0, (ref_now - dt).days)


def scan_drivers() -> DriverScanResult:
    """Query GPUs, signed PnP drivers, and PnP device errors via a single PowerShell call."""
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue'; "
        "$gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object { "
        "  $dd = ''; if ($_.DriverDate) { try { $dd = $_.DriverDate.ToString('yyyy-MM-dd') } catch { $dd = '' } }; "
        "  [PSCustomObject]@{ "
        "    Name = [string]$_.Name; "
        "    AdapterCompatibility = [string]$_.AdapterCompatibility; "
        "    DriverVersion = [string]$_.DriverVersion; "
        "    DriverDate = $dd; "
        "    Status = [string]$_.Status; "
        "    ErrorCode = [int]$_.ConfigManagerErrorCode "
        "  } "
        "}); "
        "$errMap = @{}; "
        "Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -and $_.ConfigManagerErrorCode -ne 0 } | ForEach-Object { "
        "  if ($_.DeviceID) { $errMap[[string]$_.DeviceID] = [int]$_.ConfigManagerErrorCode } "
        "}; "
        "$drvs = @(Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceName } | ForEach-Object { "
        "  $dd = ''; if ($_.DriverDate) { try { $dd = $_.DriverDate.ToString('yyyy-MM-dd') } catch { $dd = '' } }; "
        "  $did = [string]$_.DeviceID; "
        "  $ec = 0; if ($did -and $errMap.ContainsKey($did)) { $ec = $errMap[$did] }; "
        "  [PSCustomObject]@{ "
        "    DeviceName = [string]$_.DeviceName; "
        "    DeviceClass = [string]$_.DeviceClass; "
        "    Manufacturer = [string]$_.Manufacturer; "
        "    DriverVersion = [string]$_.DriverVersion; "
        "    DriverDate = $dd; "
        "    InfName = [string]$_.InfName; "
        "    IsSigned = [bool]$_.IsSigned; "
        "    Signer = [string]$_.Signer; "
        "    ErrorCode = $ec "
        "  } "
        "}); "
        "[PSCustomObject]@{ gpus = $gpus; drivers = $drvs } | ConvertTo-Json -Depth 4 -Compress"
    )
    now = datetime.now()
    try:
        raw_list = run_powershell_json(ps_script, timeout=45)
        payload = raw_list[0] if raw_list and isinstance(raw_list[0], dict) else {}
    except Exception as exc:
        return DriverScanResult(scanned_at=now, error=str(exc))

    raw_gpus = payload.get("gpus") or []
    if isinstance(raw_gpus, dict):
        raw_gpus = [raw_gpus]
    gpus: list[GpuDriverInfo] = []
    for g in raw_gpus:
        if not isinstance(g, dict):
            continue
        name = str(g.get("Name") or "").strip()
        if not name:
            continue
        compat = str(g.get("AdapterCompatibility") or "").strip()
        vendor = detect_gpu_vendor(name, compat)
        raw_ver = str(g.get("DriverVersion") or "").strip()
        dt = parse_iso_datetime(g.get("DriverDate"))
        age = _calc_age_days(dt, now)
        ec = int(g.get("ErrorCode") or 0)
        gpus.append(
            GpuDriverInfo(
                name=name,
                vendor=vendor,
                driver_version=raw_ver,
                friendly_version=format_friendly_gpu_version(vendor, raw_ver),
                driver_date=dt,
                age_days=age,
                status=str(g.get("Status") or "OK").strip(),
                error_code=ec,
                download_url=vendor_download_url(vendor),
            )
        )

    raw_drvs = payload.get("drivers") or []
    if isinstance(raw_drvs, dict):
        raw_drvs = [raw_drvs]
    drivers: list[DriverRecord] = []
    seen: set[tuple[str, str]] = set()
    for d in raw_drvs:
        if not isinstance(d, dict):
            continue
        dev_name = str(d.get("DeviceName") or "").strip()
        ver = str(d.get("DriverVersion") or "").strip()
        if not dev_name:
            continue
        key = (dev_name.lower(), ver.lower())
        if key in seen:
            continue
        seen.add(key)
        dt = parse_iso_datetime(d.get("DriverDate"))
        age = _calc_age_days(dt, now)
        ec = int(d.get("ErrorCode") or 0)
        is_signed = bool(d.get("IsSigned", True))
        drivers.append(
            DriverRecord(
                device_name=dev_name,
                device_class=str(d.get("DeviceClass") or "Other").strip(),
                manufacturer=str(d.get("Manufacturer") or "").strip(),
                driver_version=ver,
                driver_date=dt,
                age_days=age,
                inf_name=str(d.get("InfName") or "").strip(),
                is_signed=is_signed,
                signer=str(d.get("Signer") or "").strip(),
                error_code=ec,
            )
        )

    return DriverScanResult(gpus=gpus, drivers=drivers, scanned_at=now)


def _gpu_match_tokens(vendor: str) -> tuple[str, ...]:
    if vendor == "NVIDIA":
        return ("nvlddmkm", "nvidia", "geforce")
    if vendor == "AMD":
        return ("amdkmdag", "amdwddmg", "radeon", "amd")
    if vendor == "Intel":
        return ("igdkmd", "igfx", "intel graphics", "arc")
    return ()


def cross_reference_drivers(
    scan_result: DriverScanResult,
    findings: Iterable[DiagnosticFinding],
    dump_findings: Iterable[DumpFinding],
) -> DriverScanResult:
    """Link Event Log findings & BSOD minidumps against GPUs and PnP drivers and grade health."""
    non_noise = [f for f in findings if not f.is_noise]
    local_dumps = [df for df in dump_findings if not df.is_external]

    # Build lightweight search corpus per finding
    finding_texts: list[tuple[int, str]] = []
    for f in non_noise:
        txt = f"{f.group.provider} {f.group.sample_message} {' '.join(f.detected_drivers)}".lower()
        finding_texts.append((f.group.count, txt))

    for gpu in scan_result.gpus:
        tokens = _gpu_match_tokens(gpu.vendor)
        crash_cnt = 0
        for df in local_dumps:
            dtxt = f"{df.dump.suspected_driver} {df.dump.bugcheck_name}".lower()
            if tokens and any(t in dtxt for t in tokens):
                crash_cnt += 1
        for cnt, txt in finding_texts:
            if tokens and any(t in txt for t in tokens):
                if "display" in txt or "nvlddmkm" in txt or "amdkmdag" in txt or "igdkmd" in txt or "tdr" in txt:
                    crash_cnt += 1
        gpu.crash_count = crash_cnt
        if gpu.error_code != 0:
            gpu.health_state = "error"
        elif gpu.crash_count > 0:
            gpu.health_state = "warning"
        elif gpu.age_days > 365:
            gpu.health_state = "outdated"
        elif gpu.age_days > 180:
            gpu.health_state = "attention"
        else:
            gpu.health_state = "healthy"

    for drv in scan_result.drivers:
        dev_low = drv.device_name.lower()
        cls_low = drv.device_class.lower()
        # Extract meaningful device keywords (e.g. "ax200", "nvlddmkm", "realtek", "rtx")
        tokens = [w for w in re.split(r"[^a-z0-9]+", dev_low) if len(w) >= 4 and w not in {
            "intel", "microsoft", "windows", "device", "driver", "controller", "adapter",
            "generic", "standard", "high", "definition", "audio", "system", "root", "port",
            "composite", "series", "host", "virtual", "express", "bluetooth", "network",
        }]
        related = 0
        for _cnt, txt in finding_texts:
            if any(t in txt for t in tokens[:4]):
                related += 1
        for df in local_dumps:
            sd = (df.dump.suspected_driver or "").lower()
            if cls_low == "display" and (
                ("nvidia" in dev_low and "nvlddmkm" in sd)
                or ("amd" in dev_low and "amdkmdag" in sd)
                or ("intel" in dev_low and "igdkmd" in sd)
            ):
                related += 1
            elif sd and any(t in sd for t in tokens[:3]):
                related += 1
        drv.related_events = related

        if drv.error_code != 0:
            drv.health_state = "critical"
        elif not drv.is_signed or drv.related_events >= 2:
            drv.health_state = "warning"
        elif drv.age_days > 730 and cls_low in _KEY_DRIVER_CLASSES:
            drv.health_state = "outdated"
        else:
            drv.health_state = "healthy"

    scan_result.gpus.sort(key=lambda g: (_GPU_HEALTH_RANK.get(g.health_state, 9), g.name.lower()))
    scan_result.drivers.sort(
        key=lambda d: (
            _DRV_HEALTH_RANK.get(d.health_state, 9),
            -d.related_events,
            d.device_name.lower(),
        )
    )
    return scan_result
