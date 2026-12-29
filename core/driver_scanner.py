"""System Driver Health & Graphic Drivers (NVIDIA/AMD/Intel) local scanner."""

from __future__ import annotations

import re
import urllib.parse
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
_DRV_HEALTH_RANK = {"missing": 0, "critical": 1, "warning": 2, "outdated": 3, "healthy": 4}

_HWID_VENDOR_MAP = {
    "8086": "Intel",
    "10DE": "NVIDIA",
    "1002": "AMD",
    "1022": "AMD",
    "10EC": "Realtek",
    "0BDA": "Realtek",
    "14C3": "MediaTek",
    "0E8D": "MediaTek",
    "17CB": "Qualcomm",
    "168C": "Qualcomm/Atheros",
    "1969": "Qualcomm/Atheros",
    "14E4": "Broadcom",
    "1B21": "ASMedia",
    "144D": "Samsung",
    "15B7": "WD/SanDisk",
    "1987": "Phison",
    "C0A9": "Micron/Crucial",
    "126F": "Silicon Motion",
    "04F3": "ELAN",
    "06CB": "Synaptics",
    "046D": "Logitech",
    "1532": "Razer",
    "1B1C": "Corsair",
    "1043": "ASUS",
    "17AA": "Lenovo",
    "1028": "Dell",
    "103C": "HP",
    "1462": "MSI",
    "1458": "Gigabyte",
}

_VEN_ID_RE = re.compile(r"(?:\\|&)VEN_([0-9A-Fa-f]{4})", re.IGNORECASE)
_VID_ID_RE = re.compile(r"(?:\\|&)VID_([0-9A-Fa-f]{4})", re.IGNORECASE)
_PCI_SHORT_RE = re.compile(r"(PCI\\VEN_[0-9A-Fa-f]{4}&DEV_[0-9A-Fa-f]{4})", re.IGNORECASE)
_USB_SHORT_RE = re.compile(r"(USB\\VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4})", re.IGNORECASE)
_HDAUDIO_SHORT_RE = re.compile(
    r"((?:HD|INTEL)AUDIO\\FUNC_[0-9A-Fa-f]{2}&VEN_[0-9A-Fa-f]{4}&DEV_[0-9A-Fa-f]{4})",
    re.IGNORECASE,
)
_HID_SHORT_RE = re.compile(r"(HID\\VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4})", re.IGNORECASE)
_ACPI_SHORT_RE = re.compile(
    r"(ACPI\\(?:VEN_[A-Z0-9]{3,4}&DEV_[0-9A-F]{4}|[A-Z0-9]{4,10}))",
    re.IGNORECASE,
)
_BTHENUM_SHORT_RE = re.compile(
    r"(BTHENUM\\(?:\{[0-9A-F-]{36}\}|DEV_[0-9A-F]+|VID&[0-9A-F]+_PID&[0-9A-F]+))",
    re.IGNORECASE,
)
_REV_SUFFIX_RE = re.compile(r"&REV_[0-9A-Fa-f]+$", re.IGNORECASE)
_SUBSYS_RE = re.compile(r"(SUBSYS_[0-9A-Fa-f]{8})", re.IGNORECASE)
_EXACT_SUBSYS_ID_RE = re.compile(
    r"((?:PCI\\VEN_[0-9A-Fa-f]{4}&DEV_[0-9A-Fa-f]{4}"
    r"|(?:HD|INTEL)AUDIO\\FUNC_[0-9A-Fa-f]{2}&VEN_[0-9A-Fa-f]{4}&DEV_[0-9A-Fa-f]{4})"
    r"&SUBSYS_[0-9A-Fa-f]{8})",
    re.IGNORECASE,
)
_BASIC_DISPLAY_TOKEN = "microsoft basic display adapter"

_VIRTUAL_DRIVER_KEYWORDS: tuple[str, ...] = (
    "virtual audio",
    "nvidia virtual",
    "tap-windows",
    "openvpn",
    "wireguard",
    "zerotier",
    "tailscale",
    "wintun",
    "vb-audio",
    "voicemeeter",
    "virtualbox",
    "vmware",
    "hyper-v",
    "steam streaming",
    "parsec",
    "steelseries sonar",
    "razer audio",
    "obs virtual",
    "virtual desktop",
    "wan miniport",
    "wi-fi direct",
)


def is_virtual_or_software_driver(device_name: str, hardware_id: str = "") -> bool:
    """Return True for virtual/app-bundled drivers updated by host apps rather than Windows Catalog."""
    low = (device_name or "").lower()
    if any(kw in low for kw in _VIRTUAL_DRIVER_KEYWORDS):
        return True
    hwid_up = (hardware_id or "").strip().upper()
    return hwid_up.startswith(("ROOT\\", "SWD\\"))

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_GENERIC_DRIVER_TOKENS = frozenset({
    "intel", "microsoft", "windows", "device", "driver", "controller", "adapter",
    "generic", "standard", "high", "definition", "audio", "system", "root", "port",
    "ports", "composite", "series", "host", "virtual", "express", "bluetooth", "network",
    "manager", "register", "registers", "bridge", "client", "server", "service", "services",
    "queue", "print", "printer", "local", "remote", "volume", "volumes", "storage", "spaces",
    "kernel", "debug", "debugger", "control", "consumer", "compliant", "dynamic", "application",
    "loader", "interface", "connect", "connection", "ethernet", "wireless", "radio", "disk",
    "drive", "drives", "media", "wave", "extensible", "software", "component", "components",
    "extension", "filter", "monitor", "mouse", "keyboard", "camera", "scanner", "human",
    "input", "output", "power", "thermal", "processor", "core", "xeon", "pentium", "celeron",
    "ryzen", "athlon", "epyc", "chipset", "family", "pcie", "sata", "ahci", "nvme", "scsi",
    "raid", "smbus", "acpi", "serial", "parallel", "channel", "slot", "dock", "dram", "sram",
    "vram", "base", "main", "primary", "secondary", "internal", "external", "default", "basic",
    "legacy", "enhanced", "advanced", "integrated", "dedicated", "graphics", "display",
    "video", "sound", "speaker", "microphone", "headset", "webcam", "touchpad", "fingerprint",
    "sensor", "battery", "button", "switch", "panel", "board", "card", "chip", "module",
    "unit", "node", "path", "link", "line", "mode", "type", "class", "model", "gaussian",
    "mixture", "generation", "enumerator", "redirector", "provider", "proxy", "miniport",
    "protocol", "transport", "endpoint", "codec", "mixer", "tuner", "capture", "render",
    "shadow", "copy", "partition", "logical", "physical", "removable", "optical", "cdrom",
    "floppy", "tape", "smart", "reader", "writer", "usb2", "usb3", "xhci", "ehci", "ohci",
    "uhci", "uart", "gpio", "apic", "hpet", "timer", "clock", "cmos", "bios", "uefi",
    "firmware", "security", "trusted", "platform", "crypto", "hyper", "loopback", "tunnel",
    "teredo", "isatap", "wlan", "wwan", "ndis", "hidclass", "unknown", "other", "compatible",
    "compat", "direct", "shared", "common", "global", "public", "private", "user", "admin",
    "auto", "manual", "active", "passive", "ready", "free", "open", "close", "read", "write",
    "data", "info", "file", "name", "text", "time", "date", "size", "rate", "load", "boot",
    "init", "sync", "work", "task", "proc", "exec", "call", "send", "recv", "start", "stop",
})


def _is_placeholder_driver_date(dt: datetime | None) -> bool:
    """Return True for sentinel/placeholder dates (Microsoft inbox 2006-06-21, Intel INF 1970/1968, or missing)."""
    if dt is None or dt.year < 2000:
        return True
    return (dt.year, dt.month, dt.day) == (2006, 6, 21)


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
    health_state: str = "healthy"  # missing | critical | warning | outdated | healthy
    device_id: str = ""
    hardware_id: str = ""
    hardware_vendor_hint: str = ""
    is_missing: bool = False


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


def decode_hardware_id_vendor(hardware_id: str) -> str:
    """Decode PCI VEN_xxxx or USB VID_xxxx into a human-friendly vendor hint."""
    raw = (hardware_id or "").strip()
    if not raw:
        return ""
    match = _VEN_ID_RE.search(raw) or _VID_ID_RE.search(raw)
    if not match:
        return ""
    return _HWID_VENDOR_MAP.get(match.group(1).upper(), "")


def extract_subsys_code(hardware_id: str) -> str:
    """Extract uppercase SUBSYS_XXXXXXXX code from a hardware ID, or empty string."""
    raw = (hardware_id or "").strip()
    if not raw:
        return ""
    m = _SUBSYS_RE.search(raw)
    return m.group(1).upper() if m else ""


def microsoft_catalog_exact_url(hardware_id: str) -> str:
    """Build an exact-match Microsoft Update Catalog URL including OEM SUBSYS when available."""
    raw = (hardware_id or "").strip()
    if not raw:
        return ""
    m = _EXACT_SUBSYS_ID_RE.search(raw)
    if not m:
        return ""
    query = m.group(1).upper()
    return f"https://www.catalog.update.microsoft.com/Search.aspx?q={urllib.parse.quote(query, safe='')}"


def microsoft_catalog_url(hardware_id: str, device_name: str = "") -> str:
    """Build an official Microsoft Update Catalog search URL for a hardware ID or device name."""
    raw_hwid = (hardware_id or "").strip()
    query = ""
    if raw_hwid:
        short_match = (
            _PCI_SHORT_RE.search(raw_hwid)
            or _USB_SHORT_RE.search(raw_hwid)
            or _HDAUDIO_SHORT_RE.search(raw_hwid)
            or _HID_SHORT_RE.search(raw_hwid)
            or _ACPI_SHORT_RE.search(raw_hwid)
            or _BTHENUM_SHORT_RE.search(raw_hwid)
        )
        query = short_match.group(1).upper() if short_match else _REV_SUFFIX_RE.sub("", raw_hwid)
    if not query:
        query = (device_name or "").strip()
    if not query:
        return ""
    return f"https://www.catalog.update.microsoft.com/Search.aspx?q={urllib.parse.quote(query, safe='')}"


def _is_basic_display_adapter(name: str) -> bool:
    return _BASIC_DISPLAY_TOKEN in (name or "").strip().lower()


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
        "$hwidMap = @{}; "
        "$errEntities = @(); "
        "Get-CimInstance Win32_PnPEntity | ForEach-Object { "
        "  $did = [string]$_.DeviceID; "
        "  $hwid = ''; "
        "  if ($_.HardwareID -and $_.HardwareID.Count -gt 0) { $hwid = [string]$_.HardwareID[0] }; "
        "  if ($did -and $hwid) { $hwidMap[$did] = $hwid }; "
        "  $ec = 0; if ($_.ConfigManagerErrorCode) { $ec = [int]$_.ConfigManagerErrorCode }; "
        "  if ($ec -ne 0) { "
        "    if ($did) { $errMap[$did] = $ec }; "
        "    $errEntities += [PSCustomObject]@{ "
        "      Name = [string]$_.Name; "
        "      PNPClass = [string]$_.PNPClass; "
        "      DeviceID = $did; "
        "      HardwareID = $hwid; "
        "      Manufacturer = [string]$_.Manufacturer; "
        "      ConfigManagerErrorCode = $ec "
        "    } "
        "  } "
        "}; "
        "$drvs = @(Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceName } | ForEach-Object { "
        "  $dd = ''; if ($_.DriverDate) { try { $dd = $_.DriverDate.ToString('yyyy-MM-dd') } catch { $dd = '' } }; "
        "  $did = [string]$_.DeviceID; "
        "  $ec = 0; if ($did -and $errMap.ContainsKey($did)) { $ec = $errMap[$did] }; "
        "  $hwid = ''; if ($did -and $hwidMap.ContainsKey($did)) { $hwid = $hwidMap[$did] }; "
        "  [PSCustomObject]@{ "
        "    DeviceName = [string]$_.DeviceName; "
        "    DeviceClass = [string]$_.DeviceClass; "
        "    Manufacturer = [string]$_.Manufacturer; "
        "    DriverVersion = [string]$_.DriverVersion; "
        "    DriverDate = $dd; "
        "    InfName = [string]$_.InfName; "
        "    IsSigned = [bool]$_.IsSigned; "
        "    Signer = [string]$_.Signer; "
        "    ErrorCode = $ec; "
        "    DeviceID = $did; "
        "    HardwareID = $hwid "
        "  } "
        "}); "
        "[PSCustomObject]@{ gpus = $gpus; drivers = $drvs; errEntities = $errEntities } | ConvertTo-Json -Depth 4 -Compress"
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
        is_basic = _is_basic_display_adapter(name)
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
                health_state="error" if (ec != 0 or is_basic) else "healthy",
                download_url=vendor_download_url(vendor),
            )
        )

    raw_drvs = payload.get("drivers") or []
    if isinstance(raw_drvs, dict):
        raw_drvs = [raw_drvs]
    drivers: list[DriverRecord] = []
    seen: set[tuple[str, str]] = set()
    signed_device_ids: set[str] = set()
    for d in raw_drvs:
        if not isinstance(d, dict):
            continue
        dev_name = str(d.get("DeviceName") or "").strip()
        ver = str(d.get("DriverVersion") or "").strip()
        did = str(d.get("DeviceID") or "").strip()
        if did:
            signed_device_ids.add(did.lower())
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
        hwid = str(d.get("HardwareID") or "").strip()
        vendor_hint = decode_hardware_id_vendor(hwid)
        is_basic = _is_basic_display_adapter(dev_name)
        is_missing = is_basic or ec in (1, 28)
        health_state = "missing" if is_missing else ("critical" if ec != 0 else "healthy")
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
                health_state=health_state,
                device_id=did,
                hardware_id=hwid,
                hardware_vendor_hint=vendor_hint,
                is_missing=is_missing,
            )
        )

    raw_errs = payload.get("errEntities") or []
    if isinstance(raw_errs, dict):
        raw_errs = [raw_errs]
    for e in raw_errs:
        if not isinstance(e, dict):
            continue
        did = str(e.get("DeviceID") or "").strip()
        if did and did.lower() in signed_device_ids:
            continue
        ec = int(e.get("ConfigManagerErrorCode") or 0)
        if ec == 0:
            continue
        dev_name = str(e.get("Name") or "Unknown Device").strip() or "Unknown Device"
        dev_class = str(e.get("PNPClass") or "Unknown").strip() or "Unknown"
        hwid = str(e.get("HardwareID") or "").strip()
        vendor_hint = decode_hardware_id_vendor(hwid)
        is_missing = ec in (1, 28) or _is_basic_display_adapter(dev_name)
        if did:
            signed_device_ids.add(did.lower())
        drivers.append(
            DriverRecord(
                device_name=dev_name,
                device_class=dev_class,
                manufacturer=str(e.get("Manufacturer") or "").strip(),
                driver_version="",
                driver_date=None,
                age_days=-1,
                inf_name="",
                is_signed=False,
                signer="",
                error_code=ec,
                health_state="missing" if is_missing else "critical",
                device_id=did,
                hardware_id=hwid,
                hardware_vendor_hint=vendor_hint,
                is_missing=is_missing,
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
    finding_corpus: list[tuple[int, str, set[str], set[str]]] = []
    for f in non_noise:
        txt = f"{f.group.provider} {f.group.sample_message} {' '.join(f.detected_drivers)}".lower()
        words = set(_TOKEN_RE.findall(txt))
        driver_stems = {d.lower().removesuffix(".sys").removesuffix(".dll") for d in f.detected_drivers}
        finding_corpus.append((f.group.count, txt, words, driver_stems))

    for gpu in scan_result.gpus:
        tokens = _gpu_match_tokens(gpu.vendor)
        crash_cnt = 0
        for df in local_dumps:
            dtxt = f"{df.dump.suspected_driver} {df.dump.bugcheck_name}".lower()
            if tokens and any(t in dtxt for t in tokens):
                crash_cnt += 1
        for _cnt, txt, _words, _driver_stems in finding_corpus:
            if tokens and any(t in txt for t in tokens):
                if "display" in txt or "nvlddmkm" in txt or "amdkmdag" in txt or "igdkmd" in txt or "tdr" in txt:
                    crash_cnt += 1
        gpu.crash_count = crash_cnt
        if gpu.error_code != 0 or _is_basic_display_adapter(gpu.name):
            gpu.health_state = "error"
        elif gpu.crash_count > 0:
            gpu.health_state = "warning"
        elif gpu.age_days > 365 and not _is_placeholder_driver_date(gpu.driver_date):
            gpu.health_state = "outdated"
        elif gpu.age_days > 180 and not _is_placeholder_driver_date(gpu.driver_date):
            gpu.health_state = "attention"
        else:
            gpu.health_state = "healthy"

    for drv in scan_result.drivers:
        dev_low = drv.device_name.lower()
        cls_low = drv.device_class.lower()
        # Extract meaningful device keywords (e.g. "ax200", "nvlddmkm", "realtek", "rtx")
        tokens = [
            w for w in _TOKEN_RE.findall(dev_low)
            if len(w) >= 4 and not w.isdigit() and w not in _GENERIC_DRIVER_TOKENS
        ]
        related = 0
        if tokens:
            key_tokens = tokens[:4]
            for _cnt, _txt, words, driver_stems in finding_corpus:
                if any(t in words or t in driver_stems for t in key_tokens):
                    related += 1
        for df in local_dumps:
            sd = (df.dump.suspected_driver or "").lower()
            if cls_low == "display" and (
                ("nvidia" in dev_low and "nvlddmkm" in sd)
                or ("amd" in dev_low and "amdkmdag" in sd)
                or ("intel" in dev_low and "igdkmd" in sd)
            ):
                related += 1
            elif sd and tokens and any(t in sd for t in tokens[:3]):
                related += 1
        drv.related_events = related

        if drv.is_missing or _is_basic_display_adapter(drv.device_name):
            drv.is_missing = True
            drv.health_state = "missing"
        elif drv.error_code != 0:
            drv.health_state = "critical"
        elif not drv.is_signed or drv.related_events >= 2:
            drv.health_state = "warning"
        elif (
            drv.age_days > 730
            and cls_low in _KEY_DRIVER_CLASSES
            and not _is_placeholder_driver_date(drv.driver_date)
            and not is_virtual_or_software_driver(drv.device_name, drv.hardware_id)
        ):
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
