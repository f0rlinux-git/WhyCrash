"""Hybrid Official Driver Command Center backend (zero shell=True, BIOS strictly check-only)."""

from __future__ import annotations

import html as html_mod
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from PyQt6.QtCore import QSettings, QThread, pyqtSignal

from .event_reader import run_powershell_json
from .utils import APP_NAME, is_admin, subprocess_flags

if TYPE_CHECKING:
    from .driver_scanner import DriverRecord, DriverScanResult, GpuDriverInfo
    from .hardware_scanner import HardwareScanResult

_VERIFIED_DRIVERS_KEY = "drivers/verified_current"

_ALLOWED_WINGET_IDS: frozenset[str] = frozenset({
    "9WZDNCRFJ4MV",  # Lenovo Vantage
    "Dell.CommandUpdate",  # Dell Command | Update
    "Intel.IntelDriverAndSupportAssistant",  # Intel Driver & Support Assistant
    "Nvidia.NvidiaApp",  # NVIDIA App
})

_FIRMWARE_RE = re.compile(
    r"(\bbios\b|\buefi\b|\bfirmware\b|\bsystem\s+firmware\b|\bplatform\s+firmware\b|"
    r"\bcapsule\b|\bembedded\s+controller\b|\bec\s+firmware\b|\bec\s+update\b|"
    r"\bflash\s+update\b|\brom\s+update\b|\bdbx\b)",
    re.IGNORECASE,
)

_PLACEHOLDER_OEM_STRINGS = frozenset({
    "",
    "unknown",
    "none",
    "n/a",
    "default string",
    "to be filled by o.e.m.",
    "system manufacturer",
    "system product name",
    "system version",
    "not specified",
    "invalid",
    "oem",
})

_ESSENTIAL_FALLBACK_BYTES = 22 * 1024 * 1024
_GPU_FALLBACK_BYTES = 850 * 1024 * 1024
_MAX_ARCHIVE_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024  # 1 GB zip-bomb safety guard
_MAX_CATALOG_CAB_BYTES = 512 * 1024 * 1024  # 512 MB direct .cab safety cap
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_ALLOWED_MS_DOWNLOAD_HOSTS: tuple[str, ...] = (
    ".download.windowsupdate.com",
    ".update.microsoft.com",
    ".microsoft.com",
)
_VER_TUPLE_RE = re.compile(r"\b(\d+(?:\.\d+){1,3})\b")
_TITLE_VER_RE = re.compile(r"\((\d+\.\d+\.\d+(?:\.\d+)?)\)")
_SIZE_DISPLAY_RE = re.compile(r"(\d+(?:\.\d+)?\s*(?:B|KB|MB|GB))", re.IGNORECASE)
_SIZE_TRAILING_INT_RE = re.compile(r"(\d{3,})\s*$")
_CATALOG_ROW_RE = re.compile(
    r"<tr[^>]+id=['\"]([0-9a-f-]{36})_R\d+['\"][^>]*>(.*?)</tr>",
    re.IGNORECASE | re.DOTALL,
)
_CATALOG_TD_RE = re.compile(r"<td[^>]*>(.*?)</td>", re.IGNORECASE | re.DOTALL)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_LEGACY_OS_TOKENS: tuple[str, ...] = (
    "windows 7",
    "windows 8",
    "windows vista",
    "windows xp",
    "server 2008",
    "server 2012",
)
_WUA_TOKEN_RE = re.compile(r"[a-z0-9]+")
_WUA_GENERIC_TOKENS = frozenset({
    "driver", "update", "for", "the", "and", "corporation", "corp", "inc",
    "semiconductor", "electronics", "microsoft", "windows", "device", "controller",
    "adapter", "system", "series", "family", "high", "definition", "audio", "net",
    "network", "media", "display", "usb", "pci", "express", "bluetooth", "generic",
    "standard", "software", "component", "extension", "version", "client", "servicing",
})
_INF_DRIVER_VER_RE = re.compile(r"^\s*DriverVer\s*=\s*([^\r\n;]+)", re.IGNORECASE | re.MULTILINE)
_INF_FW_CLASS_RE = re.compile(r"^\s*Class\s*=\s*Firmware\b", re.IGNORECASE | re.MULTILINE)
_INF_FW_GUID_RE = re.compile(
    r"^\s*ClassGuid\s*=\s*\{f2e7dd72-6468-4e36-b6f1-6488f42c1b52\}",
    re.IGNORECASE | re.MULTILINE,
)
_INF_HWID_RE = re.compile(
    r"\b((?:PCI\\VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4}"
    r"|USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}"
    r"|(?:HD|INTEL)AUDIO\\FUNC_[0-9A-F]{2}&VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4}"
    r"|HID\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4})"
    r"(?:&[A-Z0-9_]+)*)",
    re.IGNORECASE,
)


@dataclass(slots=True)
class WuaDriverUpdate:
    update_id: str
    title: str
    driver_class: str = ""
    driver_manufacturer: str = ""
    driver_model: str = ""
    driver_ver_date: str = ""
    size_bytes: int = 0
    is_mandatory: bool = False
    is_firmware: bool = False
    reboot_required: bool = False
    installed_version: str = ""
    installed_date: str = ""
    is_older_than_installed: bool = False


@dataclass(slots=True)
class CatalogDriverEntry:
    update_id: str
    title: str
    products: str
    classification: str
    last_updated: str  # YYYY-MM-DD or raw string
    last_updated_dt: datetime | None
    version: str
    size_bytes: int
    size_display: str
    is_firmware: bool = False
    version_relation: str = "unknown"  # "newer" | "same" | "older" | "unknown"
    os_compatible: bool = True


@dataclass(slots=True)
class BiosStatusInfo:
    is_laptop: bool
    vendor: str
    current_version: str
    bios_date_str: str
    bios_age_days: int
    wua_firmware_updates: list[WuaDriverUpdate] = field(default_factory=list)
    support_url: str = ""
    status: str = "unknown"  # "update_available" | "check_recommended" | "up_to_date" | "unknown"


@dataclass(slots=True)
class VendorToolRecommendation:
    name: str
    vendor: str
    kind: str  # "oem" | "gpu" | "chipset"
    winget_id: str
    download_url: str
    description_key: str


@dataclass(slots=True)
class SystemDriverProfile:
    is_laptop: bool
    device_label: str
    manufacturer: str
    model: str
    official_support_url: str
    bios_status: BiosStatusInfo
    recommended_tools: list[VendorToolRecommendation] = field(default_factory=list)
    is_legacy_platform: bool = False
    os_label: str = ""


def detect_windows_os_label() -> str:
    """Return a friendly OS version label ('Windows 11', 'Windows 10', etc.)."""
    if sys.platform == "win32":
        try:
            build = int(sys.getwindowsversion().build)
            if build >= 22000:
                return "Windows 11"
            if build >= 10240:
                return "Windows 10"
            rel = (platform.release() or "").strip()
            return f"Windows {rel}" if rel else "Windows"
        except Exception:
            pass
    return "Windows"


def make_verified_key(kind: str, identifier: str, version: str) -> str:
    """Build a normalized persistence key for a manually verified driver/GPU/BIOS entry."""
    k = (kind or "").strip().lower()
    ident = (identifier or "").strip().lower()
    ver = (version or "").strip().lower()
    if not k or not ident:
        return ""
    return f"{k}|{ident}|{ver}"


def load_verified_current_keys(settings: QSettings | None = None) -> set[str]:
    """Load manually verified 'up to date' override keys from QSettings."""
    store = settings if settings is not None else QSettings(APP_NAME, APP_NAME)
    raw = store.value(_VERIFIED_DRIVERS_KEY, "[]", type=str) or "[]"
    try:
        items = json.loads(raw)
    except (ValueError, TypeError):
        return set()
    if not isinstance(items, list):
        return set()
    return {str(x).strip().lower() for x in items if isinstance(x, str) and x.strip()}


def save_verified_current_keys(keys: Iterable[str], settings: QSettings | None = None) -> None:
    """Persist manually verified 'up to date' override keys to QSettings."""
    store = settings if settings is not None else QSettings(APP_NAME, APP_NAME)
    clean = sorted({str(k).strip().lower() for k in keys if str(k).strip()})
    store.setValue(_VERIFIED_DRIVERS_KEY, json.dumps(clean, ensure_ascii=False))


def can_verify_driver_current(drv: DriverRecord) -> bool:
    """Allow manual verification ONLY for healthy, signed, error-free age-based 'outdated' drivers."""
    return (
        drv.health_state == "outdated"
        and not drv.is_missing
        and drv.error_code == 0
        and drv.is_signed
        and drv.related_events == 0
    )


def is_driver_verified_current(drv: DriverRecord, verified_keys: set[str]) -> bool:
    """Return True only when the driver is eligible AND matches a saved verification key."""
    if not verified_keys or not can_verify_driver_current(drv):
        return False
    key = make_verified_key("pnp", drv.hardware_id or drv.device_name, drv.driver_version)
    return bool(key) and key in verified_keys


def can_verify_gpu_current(gpu: GpuDriverInfo) -> bool:
    """Allow manual verification ONLY for error-free, crash-free GPU age warnings."""
    return (
        gpu.health_state in {"attention", "outdated"}
        and gpu.error_code == 0
        and gpu.crash_count == 0
    )


def is_gpu_verified_current(gpu: GpuDriverInfo, verified_keys: set[str]) -> bool:
    """Return True only when the GPU is eligible AND matches a saved verification key."""
    if not verified_keys or not can_verify_gpu_current(gpu):
        return False
    key = make_verified_key("gpu", gpu.name, gpu.driver_version)
    return bool(key) and key in verified_keys


def can_verify_bios_current(bios: BiosStatusInfo) -> bool:
    """Allow manual verification ONLY for age-based BIOS check notices with no WUA firmware alert."""
    return bios.status == "check_recommended" and not bios.wua_firmware_updates


def is_bios_verified_current(prof: SystemDriverProfile, verified_keys: set[str]) -> bool:
    """Return True only when BIOS is eligible AND matches a saved verification key."""
    if not verified_keys or not can_verify_bios_current(prof.bios_status):
        return False
    bios = prof.bios_status
    key = make_verified_key("bios", prof.device_label or bios.vendor, bios.current_version)
    return bool(key) and key in verified_keys


@dataclass(slots=True)
class DriverBackupEstimate:
    total_third_party_count: int
    essential_count: int
    gpu_count: int
    total_estimated_bytes: int
    essential_estimated_bytes: int


def is_firmware_driver_update(title: str, driver_class: str = "", categories: str = "") -> bool:
    """Return True if an update touches BIOS/UEFI/System Firmware/Capsule/Embedded Controller."""
    combined = f"{title or ''} {driver_class or ''} {categories or ''}"
    return bool(_FIRMWARE_RE.search(combined))


def filter_installable_wua_drivers(
    updates: list[WuaDriverUpdate],
) -> tuple[list[WuaDriverUpdate], list[WuaDriverUpdate]]:
    """Split WUA driver updates into (installable_drivers, firmware_alerts).

    BIOS/UEFI/Firmware updates are strictly excluded from installable_drivers.
    """
    installable: list[WuaDriverUpdate] = []
    firmware: list[WuaDriverUpdate] = []
    for u in updates:
        if u.is_firmware or is_firmware_driver_update(u.title, u.driver_class):
            u.is_firmware = True
            firmware.append(u)
        else:
            installable.append(u)
    return installable, firmware


def _clean_oem_str(value: str) -> str:
    txt = (value or "").strip()
    if txt.lower() in _PLACEHOLDER_OEM_STRINGS:
        return ""
    return txt


def _detect_vendor_key(text: str) -> str:
    low = (text or "").lower()
    if any(tok in low for tok in ("lenovo", "thinkpad", "ideapad", "legion", "yoga", "thinkbook")):
        return "lenovo"
    if any(tok in low for tok in ("dell", "alienware", "latitude", "inspiron", "xps", "optiplex", "precision")):
        return "dell"
    if any(tok in low for tok in ("hewlett-packard", "hp inc", "hp ", "pavilion", "elitebook", "probook", "omen", "victus", "spectre", "envy")) or low.strip() == "hp":
        return "hp"
    if any(tok in low for tok in ("asustek", "asus", "rog ", "tuf ", "zenbook", "vivobook", "proart")):
        return "asus"
    if any(tok in low for tok in ("micro-star", "msi")):
        return "msi"
    if any(tok in low for tok in ("acer", "predator", "nitro", "aspire", "swift")):
        return "acer"
    if any(tok in low for tok in ("gigabyte", "aorus")):
        return "gigabyte"
    if "asrock" in low:
        return "asrock"
    if "monster" in low:
        return "monster"
    if any(tok in low for tok in ("casper", "excalibur", "nirvana")):
        return "casper"
    if "samsung" in low:
        return "samsung"
    if "razer" in low:
        return "razer"
    if "surface" in low or "microsoft corporation" in low:
        return "surface"
    if "intel" in low:
        return "intel"
    if "amd" in low or "advanced micro devices" in low:
        return "amd"
    return ""


def build_official_support_url(
    is_laptop: bool,
    manufacturer: str,
    model: str,
    board_manufacturer: str = "",
    board_product: str = "",
) -> str:
    """Return an official vendor driver/BIOS support page URL (never 3rd-party mirrors)."""
    clean_mfg = _clean_oem_str(manufacturer)
    clean_model = _clean_oem_str(model)
    clean_bmfg = _clean_oem_str(board_manufacturer)
    clean_bprod = _clean_oem_str(board_product)

    primary_mfg = clean_mfg if is_laptop else (clean_bmfg or clean_mfg)
    primary_model = clean_model if is_laptop else (clean_bprod or clean_model)
    secondary_text = f"{clean_bmfg} {clean_bprod} {clean_mfg} {clean_model}".strip()

    vendor_key = _detect_vendor_key(f"{primary_mfg} {primary_model}") or _detect_vendor_key(secondary_text)
    encoded_model = urllib.parse.quote(primary_model, safe="")

    if vendor_key == "lenovo":
        if primary_model:
            return f"https://pcsupport.lenovo.com/search?query={encoded_model}"
        return "https://pcsupport.lenovo.com/"
    if vendor_key == "dell":
        if primary_model:
            return f"https://www.dell.com/support/search/en-us#q={encoded_model}"
        return "https://www.dell.com/support/home/en-us?app=drivers"
    if vendor_key == "hp":
        return "https://support.hp.com/drivers"
    if vendor_key == "asus":
        return "https://www.asus.com/support/download-center/"
    if vendor_key == "msi":
        return "https://www.msi.com/support/download"
    if vendor_key == "acer":
        return "https://www.acer.com/support/drivers-and-manuals"
    if vendor_key == "gigabyte":
        return "https://www.gigabyte.com/Support"
    if vendor_key == "asrock":
        return "https://www.asrock.com/support/index.asp"
    if vendor_key == "monster":
        return "https://www.monsternotebook.com.tr/suruculer/"
    if vendor_key == "casper":
        return "https://www.casper.com.tr/driver-indirme"
    if vendor_key == "samsung":
        return "https://www.samsung.com/support/download-center/"
    if vendor_key == "razer":
        return "https://mysupport.razer.com/"
    if vendor_key == "surface":
        return "https://support.microsoft.com/en-us/surface/download-drivers-and-firmware-for-surface"
    if vendor_key == "intel":
        return "https://www.intel.com/content/www/us/en/download-center/home.html"
    if vendor_key == "amd":
        return "https://www.amd.com/en/support"
    return "https://www.catalog.update.microsoft.com/Home.aspx"


def build_system_driver_profile(
    hw: HardwareScanResult | None,
    drv: DriverScanResult | None,
    firmware_alerts: list[WuaDriverUpdate] | None = None,
) -> SystemDriverProfile:
    """Build a laptop/desktop-aware driver & BIOS profile with curated official tools."""
    s = hw.system if hw is not None else None
    chassis_low = (s.chassis_type or "").lower() if s else ""
    is_laptop = bool(s.has_battery) if s else False
    if chassis_low in {"laptop", "notebook", "convertible", "detachable", "tablet", "handheld"}:
        is_laptop = True

    sys_mfg = _clean_oem_str(s.system_manufacturer) if s else ""
    sys_model = _clean_oem_str(s.system_model) if s else ""
    sys_family = _clean_oem_str(s.system_family) if s else ""
    board_mfg = _clean_oem_str(s.board_manufacturer) if s else ""
    board_prod = _clean_oem_str(s.board_product) if s else ""

    if is_laptop:
        mfg = sys_mfg or board_mfg
        model = sys_model or sys_family or board_prod
    else:
        mfg = board_mfg or sys_mfg
        model = board_prod or sys_model or sys_family

    label_parts = [p for p in (mfg, model) if p]
    if is_laptop and sys_family and sys_family.lower() not in " ".join(label_parts).lower():
        if not model:
            label_parts.append(sys_family)
    device_label = " ".join(label_parts).strip() or ("Laptop" if is_laptop else "Desktop PC")

    support_url = build_official_support_url(
        is_laptop=is_laptop,
        manufacturer=sys_mfg,
        model=sys_model or sys_family,
        board_manufacturer=board_mfg,
        board_product=board_prod,
    )

    fw_list = [
        u for u in (firmware_alerts or [])
        if u.is_firmware or is_firmware_driver_update(u.title, u.driver_class)
    ]

    bios_vendor = (s.bios_vendor if s else "") or mfg
    bios_version = (s.bios_version if s else "") or ""
    bios_date_str = s.bios_date.strftime("%Y-%m-%d") if (s and s.bios_date) else ""
    bios_age_days = s.bios_age_days if (s and s.bios_age_days is not None) else -1

    if fw_list:
        bios_state = "update_available"
    elif bios_age_days >= 365:
        bios_state = "check_recommended"
    elif bios_version or bios_date_str or bios_age_days >= 0:
        bios_state = "up_to_date"
    else:
        bios_state = "unknown"

    bios_info = BiosStatusInfo(
        is_laptop=is_laptop,
        vendor=bios_vendor,
        current_version=bios_version,
        bios_date_str=bios_date_str,
        bios_age_days=bios_age_days,
        wua_firmware_updates=fw_list,
        support_url=support_url,
        status=bios_state,
    )

    tools: list[VendorToolRecommendation] = []
    seen_tools: set[str] = set()

    def _add_tool(tool: VendorToolRecommendation) -> None:
        key = (tool.winget_id or tool.download_url).lower()
        if not key or key in seen_tools:
            return
        if tool.winget_id and tool.winget_id not in _ALLOWED_WINGET_IDS:
            return
        seen_tools.add(key)
        tools.append(tool)

    vendor_key = _detect_vendor_key(f"{mfg} {model}") or _detect_vendor_key(f"{sys_mfg} {sys_model} {board_mfg} {board_prod}")
    if vendor_key == "lenovo":
        _add_tool(VendorToolRecommendation(
            name="Lenovo Vantage",
            vendor="Lenovo",
            kind="oem",
            winget_id="9WZDNCRFJ4MV",
            download_url=support_url,
            description_key="tool_desc_oem",
        ))
    elif vendor_key == "dell":
        _add_tool(VendorToolRecommendation(
            name="Dell Command | Update",
            vendor="Dell",
            kind="oem",
            winget_id="Dell.CommandUpdate",
            download_url=support_url,
            description_key="tool_desc_oem",
        ))
    elif vendor_key in {"hp", "asus", "msi", "acer", "gigabyte", "asrock", "monster", "casper", "samsung", "razer", "surface"}:
        display_names = {
            "hp": "HP Support",
            "asus": "ASUS Support",
            "msi": "MSI Support",
            "acer": "Acer Support",
            "gigabyte": "GIGABYTE Support",
            "asrock": "ASRock Support",
            "monster": "Monster Support",
            "casper": "Casper Support",
            "samsung": "Samsung Support",
            "razer": "Razer Support",
            "surface": "Surface Support",
        }
        _add_tool(VendorToolRecommendation(
            name=display_names[vendor_key],
            vendor=vendor_key.upper() if len(vendor_key) <= 3 else vendor_key.title(),
            kind="oem",
            winget_id="",
            download_url=support_url,
            description_key="tool_desc_oem",
        ))

    if drv is not None:
        gpu_vendors = {g.vendor for g in drv.gpus}
        if "NVIDIA" in gpu_vendors:
            _add_tool(VendorToolRecommendation(
                name="NVIDIA App",
                vendor="NVIDIA",
                kind="gpu",
                winget_id="Nvidia.NvidiaApp",
                download_url="https://www.nvidia.com/en-us/software/nvidia-app/",
                description_key="tool_desc_gpu",
            ))
        if "AMD" in gpu_vendors:
            _add_tool(VendorToolRecommendation(
                name="AMD Software",
                vendor="AMD",
                kind="gpu",
                winget_id="",
                download_url="https://www.amd.com/en/support",
                description_key="tool_desc_gpu",
            ))
        if "Intel" in gpu_vendors:
            _add_tool(VendorToolRecommendation(
                name="Intel Driver & Support Assistant",
                vendor="Intel",
                kind="gpu",
                winget_id="Intel.IntelDriverAndSupportAssistant",
                download_url="https://www.intel.com/content/www/us/en/support/detect.html",
                description_key="tool_desc_gpu",
            ))

    cpu_low = (s.cpu_name or "").lower() if s else ""
    if "intel" in cpu_low:
        _add_tool(VendorToolRecommendation(
            name="Intel Driver & Support Assistant",
            vendor="Intel",
            kind="chipset",
            winget_id="Intel.IntelDriverAndSupportAssistant",
            download_url="https://www.intel.com/content/www/us/en/support/detect.html",
            description_key="tool_desc_chipset",
        ))
    elif "amd" in cpu_low or "ryzen" in cpu_low or "athlon" in cpu_low or "epyc" in cpu_low:
        _add_tool(VendorToolRecommendation(
            name="AMD Chipset Drivers",
            vendor="AMD",
            kind="chipset",
            winget_id="",
            download_url="https://www.amd.com/en/support",
            description_key="tool_desc_chipset",
        ))

    return SystemDriverProfile(
        is_laptop=is_laptop,
        device_label=device_label,
        manufacturer=mfg,
        model=model,
        official_support_url=support_url,
        bios_status=bios_info,
        recommended_tools=tools,
        is_legacy_platform=(bios_age_days >= 1460),
        os_label=detect_windows_os_label(),
    )


def _lookup_driverstore_size_bytes(inf_name: str) -> int | None:
    """Fast read-only lookup of a third-party oem*.inf package folder size in DriverStore."""
    if sys.platform != "win32" or not inf_name:
        return None
    try:
        import winreg

        key_path = rf"SYSTEM\CurrentControlSet\DriverDatabase\DriverInfFiles\{inf_name}"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, "")
        if not val:
            return None
        folder_name = val[0] if isinstance(val, (list, tuple)) else str(val)
        folder_name = str(folder_name).strip()
        if not folder_name:
            return None
        sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        repo_dir = sys_root / "System32" / "DriverStore" / "FileRepository" / folder_name
        if not repo_dir.is_dir():
            return None
        total = 0
        for root, _dirs, files in os.walk(repo_dir):
            for fname in files:
                try:
                    total += (Path(root) / fname).stat().st_size
                except OSError:
                    continue
        return total if total > 0 else None
    except Exception:
        return None


def estimate_driver_backup(drv: DriverScanResult | None) -> DriverBackupEstimate:
    """Estimate 3rd-party oem*.inf driver count and backup size (Essential vs Full)."""
    if drv is None or not drv.drivers:
        return DriverBackupEstimate(0, 0, 0, 0, 0)

    seen_infs: dict[str, str] = {}
    for d in drv.drivers:
        inf = (d.inf_name or "").strip().lower()
        if not (inf.startswith("oem") and inf.endswith(".inf")):
            continue
        cls = (d.device_class or "").strip().lower()
        if inf not in seen_infs or cls == "display":
            seen_infs[inf] = cls

    essential_count = 0
    gpu_count = 0
    essential_bytes = 0
    gpu_bytes = 0

    for inf, cls in seen_infs.items():
        measured = _lookup_driverstore_size_bytes(inf)
        if cls == "display":
            gpu_count += 1
            gpu_bytes += measured if measured is not None else _GPU_FALLBACK_BYTES
        else:
            essential_count += 1
            essential_bytes += measured if measured is not None else _ESSENTIAL_FALLBACK_BYTES

    return DriverBackupEstimate(
        total_third_party_count=essential_count + gpu_count,
        essential_count=essential_count,
        gpu_count=gpu_count,
        total_estimated_bytes=essential_bytes + gpu_bytes,
        essential_estimated_bytes=essential_bytes,
    )


def _decode_console_line(raw: bytes) -> str:
    if not raw:
        return ""
    for enc in ("utf-8", "cp1254", "cp1252", "latin-1"):
        try:
            return raw.decode(enc).rstrip("\r\n")
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace").rstrip("\r\n")


def fetch_wua_driver_updates(timeout: int = 45) -> list[WuaDriverUpdate]:
    """Query Windows Update Agent for pending Driver updates (official Microsoft servers only)."""
    ps_script = (
        "$ErrorActionPreference='Stop'; "
        "$s = New-Object -ComObject Microsoft.Update.Session; "
        "$sr = $s.CreateUpdateSearcher(); "
        "$q = 'IsInstalled=0 and IsHidden=0 and Type=' + [char]39 + 'Driver' + [char]39; "
        "$res = $sr.Search($q); "
        "if (-not $res -or $res.Updates.Count -eq 0) { '[]'; exit 0 }; "
        "$out = @(); "
        "foreach ($u in $res.Updates) { "
        "  $cats = @(); foreach ($c in $u.Categories) { $cats += [string]$c.Name }; "
        "  $vdate = ''; "
        "  if ($u.DriverVerDate) { try { $vdate = ([datetime]$u.DriverVerDate).ToString('yyyy-MM-dd') } catch { $vdate = '' } }; "
        "  $uid = ''; try { $uid = [string]$u.Identity.UpdateID } catch { $uid = '' }; "
        "  $out += [PSCustomObject]@{ "
        "    UpdateID = $uid; "
        "    Title = [string]$u.Title; "
        "    DriverClass = [string]$u.DriverClass; "
        "    DriverManufacturer = [string]$u.DriverManufacturer; "
        "    DriverModel = [string]$u.DriverModel; "
        "    DriverVerDate = $vdate; "
        "    Categories = ($cats -join ', '); "
        "    SizeBytes = [int64]$u.MaxDownloadSize; "
        "    IsMandatory = [bool]$u.IsMandatory; "
        "    RebootRequired = [bool]$u.RebootRequired "
        "  } "
        "}; "
        "@($out) | ConvertTo-Json -Depth 2 -Compress"
    )
    rows = run_powershell_json(ps_script, timeout=timeout)
    updates: list[WuaDriverUpdate] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        uid = str(row.get("UpdateID") or "").strip()
        title = str(row.get("Title") or "").strip()
        if not title or not uid:
            continue
        drv_cls = str(row.get("DriverClass") or "").strip()
        cats = str(row.get("Categories") or "").strip()
        try:
            sz = max(0, int(row.get("SizeBytes") or 0))
        except (TypeError, ValueError):
            sz = 0
        is_fw = is_firmware_driver_update(title, drv_cls, cats)
        updates.append(
            WuaDriverUpdate(
                update_id=uid,
                title=title,
                driver_class=drv_cls,
                driver_manufacturer=str(row.get("DriverManufacturer") or "").strip(),
                driver_model=str(row.get("DriverModel") or "").strip(),
                driver_ver_date=str(row.get("DriverVerDate") or "").strip(),
                size_bytes=sz,
                is_mandatory=bool(row.get("IsMandatory", False)),
                is_firmware=is_fw,
                reboot_required=bool(row.get("RebootRequired", False)),
            )
        )
    updates.sort(key=lambda u: (0 if u.is_firmware else 1, u.driver_class.lower(), u.title.lower()))
    return updates


def install_wua_driver_updates(
    update_ids: list[str],
    create_restore_point: bool = False,
    progress_cb: Callable[[str, int], None] | None = None,
    demo_mode: bool = False,
) -> dict:
    """Download and install selected non-firmware WUA driver updates safely (zero shell=True).

    Every update is re-checked in PowerShell before download/install to guarantee
    BIOS/UEFI/System Firmware updates can NEVER be installed automatically.
    """
    logs: list[str] = []

    def _emit(line: str, pct: int = -1) -> None:
        logs.append(line)
        if progress_cb is not None:
            progress_cb(line, pct)

    clean_ids = [str(uid).strip() for uid in (update_ids or []) if str(uid).strip()]
    if not clean_ids:
        return {
            "ok": False,
            "installed_count": 0,
            "failed_count": 0,
            "reboot_required": False,
            "restore_point_ok": False,
            "log_lines": logs,
            "error": "No driver updates selected.",
        }

    if not demo_mode and not is_admin():
        return {
            "ok": False,
            "admin_required": True,
            "installed_count": 0,
            "failed_count": 0,
            "reboot_required": False,
            "restore_point_ok": False,
            "log_lines": logs,
            "error": "Administrator privileges are required to install Windows Update drivers.",
        }

    if demo_mode:
        _emit("[DEMO] Simulating Windows Update driver installation (no OS changes).", 5)
        rp_ok = False
        if create_restore_point:
            _emit("[DEMO] Simulated System Restore Point created.", 20)
            rp_ok = True
        time.sleep(0.05)
        for idx, uid in enumerate(clean_ids, start=1):
            pct = 20 + int((idx / max(1, len(clean_ids))) * 75)
            _emit(f"[DEMO] Downloaded & installed driver update: {uid}", pct)
            time.sleep(0.05)
        _emit(f"[DEMO] Completed: {len(clean_ids)} installed, 0 failed.", 100)
        return {
            "ok": True,
            "installed_count": len(clean_ids),
            "failed_count": 0,
            "reboot_required": False,
            "restore_point_ok": rp_ok,
            "log_lines": logs,
            "error": "",
        }

    ps_script = (
        "$ErrorActionPreference='Stop'; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$idsJson = $env:WHYCRASH_TARGET_IDS; "
        "$targetIds = @(); "
        "if ($idsJson) { $parsed = $idsJson | ConvertFrom-Json; $targetIds = @($parsed | ForEach-Object { [string]$_ }) }; "
        "$targetSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); "
        "foreach ($id in $targetIds) { if ($id) { [void]$targetSet.Add($id) } }; "
        "$createRp = ($env:WHYCRASH_CREATE_RP -eq '1'); "
        "$rpOk = $false; "
        "if ($createRp) { "
        "  try { "
        "    Checkpoint-Computer -Description 'WhyCrash Driver Update' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop; "
        "    $rpOk = $true; Write-Output 'RP_OK' "
        "  } catch { Write-Output ('RP_WARN:' + $_.Exception.Message) } "
        "}; "
        "Write-Output 'STAGE:SEARCH'; "
        "$s = New-Object -ComObject Microsoft.Update.Session; "
        "$sr = $s.CreateUpdateSearcher(); "
        "$q = 'IsInstalled=0 and IsHidden=0 and Type=' + [char]39 + 'Driver' + [char]39; "
        "$res = $sr.Search($q); "
        "$fwPattern = '(?i)(\\bbios\\b|\\buefi\\b|\\bfirmware\\b|\\bcapsule\\b|\\bembedded\\s+controller\\b|\\bsystem\\s+firmware\\b|\\bplatform\\s+firmware\\b|\\bflash\\s+update\\b|\\brom\\s+update\\b|\\bdbx\\b)'; "
        "$toInstall = New-Object -ComObject Microsoft.Update.UpdateColl; "
        "$skippedFw = 0; "
        "foreach ($u in $res.Updates) { "
        "  $uid = ''; try { $uid = [string]$u.Identity.UpdateID } catch { $uid = '' }; "
        "  if (-not $uid -or -not $targetSet.Contains($uid)) { continue }; "
        "  $cats = @(); foreach ($c in $u.Categories) { $cats += [string]$c.Name }; "
        "  $checkTxt = ([string]$u.Title) + ' ' + ([string]$u.DriverClass) + ' ' + ($cats -join ' '); "
        "  if ($checkTxt -match $fwPattern) { "
        "    $skippedFw++; "
        "    Write-Output ('SKIP_FW:' + [string]$u.Title); "
        "    continue "
        "  }; "
        "  if (-not $u.EulaAccepted) { try { $u.AcceptEula() } catch {} }; "
        "  [void]$toInstall.Add($u); "
        "  Write-Output ('QUEUED:' + [string]$u.Title) "
        "}; "
        "if ($toInstall.Count -eq 0) { "
        "  $summary = @{ installed = 0; failed = 0; reboot = $false; rp_ok = $rpOk; skipped_fw = $skippedFw } | ConvertTo-Json -Compress; "
        "  Write-Output ('RESULT_JSON:' + $summary); exit 0 "
        "}; "
        "Write-Output 'STAGE:DOWNLOAD'; "
        "$dl = $s.CreateUpdateDownloader(); $dl.Updates = $toInstall; $dlRes = $dl.Download(); "
        "Write-Output ('DOWNLOAD_CODE:' + [int]$dlRes.ResultCode); "
        "Write-Output 'STAGE:INSTALL'; "
        "$inst = $s.CreateUpdateInstaller(); $inst.Updates = $toInstall; $instRes = $inst.Install(); "
        "$okCount = 0; $failCount = 0; "
        "for ($i = 0; $i -lt $toInstall.Count; $i++) { "
        "  $itemRes = $instRes.GetUpdateResult($i); "
        "  $t = [string]$toInstall.Item($i).Title; "
        "  if ([int]$itemRes.ResultCode -eq 2) { $okCount++; Write-Output ('INSTALLED:' + $t) } "
        "  else { $failCount++; Write-Output ('FAILED:' + $t + ' (code ' + [int]$itemRes.ResultCode + ')') } "
        "}; "
        "$summary = @{ installed = $okCount; failed = $failCount; reboot = [bool]$instRes.RebootRequired; rp_ok = $rpOk; skipped_fw = $skippedFw } | ConvertTo-Json -Compress; "
        "Write-Output ('RESULT_JSON:' + $summary)"
    )

    env = os.environ.copy()
    env["WHYCRASH_TARGET_IDS"] = json.dumps(clean_ids)
    env["WHYCRASH_CREATE_RP"] = "1" if create_restore_point else "0"

    installed = 0
    failed = 0
    reboot = False
    rp_ok = False
    err_msg = ""

    try:
        proc = subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            creationflags=subprocess_flags(),
        )
        assert proc.stdout is not None
        pct = 5
        for raw_line in proc.stdout:
            line = _decode_console_line(raw_line)
            if not line:
                continue
            if line == "RP_OK":
                rp_ok = True
                pct = max(pct, 15)
                _emit("Restore point created successfully.", pct)
            elif line.startswith("RP_WARN:"):
                _emit(f"Restore point warning: {line[8:].strip()}", max(pct, 15))
            elif line == "STAGE:SEARCH":
                pct = max(pct, 25)
                _emit("Querying official Microsoft Windows Update catalog...", pct)
            elif line.startswith("SKIP_FW:"):
                _emit(f"[BLOCKED BIOS/FIRMWARE] Skipped: {line[8:].strip()}", pct)
            elif line.startswith("QUEUED:"):
                _emit(f"Queued: {line[7:].strip()}", pct)
            elif line == "STAGE:DOWNLOAD":
                pct = max(pct, 45)
                _emit("Downloading driver packages...", pct)
            elif line == "STAGE:INSTALL":
                pct = max(pct, 75)
                _emit("Installing driver packages...", pct)
            elif line.startswith("RESULT_JSON:"):
                try:
                    data = json.loads(line[12:].strip())
                    installed = int(data.get("installed", 0))
                    failed = int(data.get("failed", 0))
                    reboot = bool(data.get("reboot", False))
                    rp_ok = bool(data.get("rp_ok", rp_ok))
                except Exception:
                    pass
            else:
                _emit(line, pct)
        rc = proc.wait()
        if rc != 0 and installed == 0 and failed == 0:
            err_msg = f"PowerShell exited with code {rc}."
    except Exception as exc:
        err_msg = str(exc)
        _emit(f"Error: {err_msg}", 100)

    ok = (not err_msg) and failed == 0
    _emit(f"Finished: {installed} installed, {failed} failed.", 100)
    return {
        "ok": ok,
        "installed_count": installed,
        "failed_count": failed,
        "reboot_required": reboot,
        "restore_point_ok": rp_ok,
        "log_lines": logs,
        "error": err_msg,
    }


def _collect_enum_third_party_infs(include_gpu: bool) -> list[str]:
    """Query pnputil /enum-drivers to discover published oem*.inf names."""
    try:
        proc = subprocess.run(
            ["pnputil.exe", "/enum-drivers"],
            capture_output=True,
            timeout=30,
            creationflags=subprocess_flags(),
        )
        text = _decode_console_line(proc.stdout) if proc.stdout else ""
    except Exception:
        return []

    infs: list[str] = []
    cur_inf = ""
    cur_class = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            if cur_inf and (include_gpu or cur_class.lower() != "display"):
                infs.append(cur_inf)
            cur_inf = ""
            cur_class = ""
            continue
        low = stripped.lower()
        if ":" in stripped:
            key, val = stripped.split(":", 1)
            val_s = val.strip()
            if val_s.lower().startswith("oem") and val_s.lower().endswith(".inf"):
                cur_inf = val_s
            elif "class name" in key.lower() or "sınıf adı" in key.lower() or "nombre de clase" in key.lower():
                cur_class = val_s
        elif low.startswith("oem") and low.endswith(".inf"):
            cur_inf = stripped
    if cur_inf and (include_gpu or cur_class.lower() != "display"):
        infs.append(cur_inf)

    seen: set[str] = set()
    unique: list[str] = []
    for inf in infs:
        k = inf.lower()
        if k not in seen:
            seen.add(k)
            unique.append(inf)
    return unique


def export_drivers_backup(
    target_dir: str,
    include_gpu: bool = False,
    drv_scan: DriverScanResult | None = None,
    progress_cb: Callable[[str], None] | None = None,
    demo_mode: bool = False,
) -> dict:
    """Export 3rd-party driver packages using pnputil.exe /export-driver (zero shell=True)."""
    logs: list[str] = []

    def _emit(line: str) -> None:
        logs.append(line)
        if progress_cb is not None:
            progress_cb(line)

    dest = str(target_dir or "").strip()
    if not dest:
        return {"ok": False, "exported_count": 0, "target_dir": dest, "log_lines": logs, "error": "Target folder is empty."}

    if not demo_mode and not is_admin():
        return {
            "ok": False,
            "admin_required": True,
            "exported_count": 0,
            "target_dir": dest,
            "log_lines": logs,
            "error": "Administrator privileges are required to export drivers.",
        }

    if demo_mode:
        est = estimate_driver_backup(drv_scan)
        count = est.total_third_party_count if include_gpu else est.essential_count
        mode = "Full (includes GPU)" if include_gpu else "Essential (excludes GPU)"
        _emit(f"[DEMO] Simulating {mode} driver backup to: {dest}")
        time.sleep(0.05)
        _emit(f"[DEMO] Exported {count} driver package(s) (simulated; no files written).")
        return {"ok": True, "exported_count": count, "target_dir": dest, "log_lines": logs, "error": ""}

    dest_path = Path(dest)
    try:
        dest_path.mkdir(parents=True, exist_ok=True)
    except Exception as exc:
        return {"ok": False, "exported_count": 0, "target_dir": dest, "log_lines": logs, "error": str(exc)}

    exported = 0
    errors: list[str] = []

    if include_gpu:
        _emit(f"Exporting all 3rd-party drivers to {dest}...")
        try:
            proc = subprocess.Popen(
                ["pnputil.exe", "/export-driver", "*", str(dest_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                creationflags=subprocess_flags(),
            )
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                line = _decode_console_line(raw_line)
                if line:
                    _emit(line)
                    if "oem" in line.lower() and ".inf" in line.lower():
                        exported += 1
            rc = proc.wait()
            if rc != 0:
                errors.append(f"pnputil exited with code {rc}")
        except Exception as exc:
            errors.append(str(exc))
    else:
        target_infs: list[str] = []
        if drv_scan is not None and drv_scan.drivers:
            seen_inf: set[str] = set()
            gpu_infs = {
                d.inf_name.strip().lower()
                for d in drv_scan.drivers
                if (d.device_class or "").strip().lower() == "display" and d.inf_name
            }
            for d in drv_scan.drivers:
                inf = (d.inf_name or "").strip()
                low = inf.lower()
                if low.startswith("oem") and low.endswith(".inf") and low not in gpu_infs and low not in seen_inf:
                    seen_inf.add(low)
                    target_infs.append(inf)
        if not target_infs:
            target_infs = _collect_enum_third_party_infs(include_gpu=False)

        _emit(f"Exporting {len(target_infs)} essential driver package(s) (GPU excluded)...")
        for inf in target_infs:
            try:
                proc = subprocess.run(
                    ["pnputil.exe", "/export-driver", inf, str(dest_path)],
                    capture_output=True,
                    timeout=60,
                    creationflags=subprocess_flags(),
                )
                if proc.returncode == 0:
                    exported += 1
                    _emit(f"Exported: {inf}")
                else:
                    msg = _decode_console_line(proc.stderr or proc.stdout)
                    errors.append(f"{inf}: {msg or proc.returncode}")
                    _emit(f"Skipped {inf}: {msg or proc.returncode}")
            except Exception as exc:
                errors.append(f"{inf}: {exc}")
                _emit(f"Error exporting {inf}: {exc}")

    # Write manifest
    manifest = {
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "include_gpu": bool(include_gpu),
        "exported_count": exported,
        "tool": "WhyCrash",
    }
    try:
        (dest_path / "whycrash_backup_manifest.json").write_text(
            json.dumps(manifest, indent=2),
            encoding="utf-8",
        )
    except Exception as exc:
        _emit(f"Manifest write warning: {exc}")

    ok = exported > 0 or not errors
    return {
        "ok": ok,
        "exported_count": exported,
        "target_dir": str(dest_path),
        "log_lines": logs,
        "error": "; ".join(errors[:3]) if (not ok and errors) else "",
    }


def restore_drivers_from_folder(
    source_dir: str,
    progress_cb: Callable[[str], None] | None = None,
    demo_mode: bool = False,
) -> dict:
    """Install/restore drivers from a local folder of .inf packages via pnputil (zero shell=True)."""
    logs: list[str] = []

    def _emit(line: str) -> None:
        logs.append(line)
        if progress_cb is not None:
            progress_cb(line)

    src = str(source_dir or "").strip()
    if not src:
        return {"ok": False, "source_dir": src, "log_lines": logs, "error": "Source folder is empty."}

    if not demo_mode and not is_admin():
        return {
            "ok": False,
            "admin_required": True,
            "source_dir": src,
            "log_lines": logs,
            "error": "Administrator privileges are required to restore drivers.",
        }

    if demo_mode:
        _emit(f"[DEMO] Simulating driver restore from: {src}")
        time.sleep(0.05)
        _emit("[DEMO] Simulated pnputil /add-driver *.inf /subdirs /install completed (no OS changes).")
        return {"ok": True, "source_dir": src, "log_lines": logs, "error": ""}

    src_path = Path(src)
    if not src_path.is_dir():
        return {"ok": False, "source_dir": src, "log_lines": logs, "error": "Source folder does not exist."}

    inf_files = list(src_path.rglob("*.inf"))
    if not inf_files:
        return {"ok": False, "source_dir": src, "log_lines": logs, "error": "No .inf driver files found in folder."}

    _emit(f"Found {len(inf_files)} .inf file(s). Running pnputil...")
    pattern = str(src_path / "*.inf")
    try:
        proc = subprocess.Popen(
            ["pnputil.exe", "/add-driver", pattern, "/subdirs", "/install"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=subprocess_flags(),
        )
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = _decode_console_line(raw_line)
            if line:
                _emit(line)
        rc = proc.wait()
        ok = rc in (0, 259, 3010)  # 0=OK, 259=no more items/already installed, 3010=reboot required
        return {
            "ok": ok,
            "source_dir": str(src_path),
            "reboot_required": rc == 3010,
            "log_lines": logs,
            "error": "" if ok else f"pnputil exited with code {rc}",
        }
    except Exception as exc:
        _emit(f"Error: {exc}")
        return {"ok": False, "source_dir": str(src_path), "log_lines": logs, "error": str(exc)}


def _read_inf_text(path: Path) -> str:
    """Read an .inf file tolerating UTF-8-SIG, UTF-16, CP1252, and Latin-1 encodings."""
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-16", "cp1252", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", errors="replace")


def inspect_inf_driver_versions(folder: Path) -> list[str]:
    """Extract DriverVer entries from up to 10 .inf files under folder."""
    results: list[str] = []
    if not folder.is_dir():
        return results
    for inf in sorted(folder.rglob("*.inf"))[:10]:
        try:
            text = _read_inf_text(inf)
            m = _INF_DRIVER_VER_RE.search(text)
            if m:
                ver_val = m.group(1).strip()
                results.append(f"{inf.name}: {ver_val}")
        except OSError:
            continue
    return results


def _contains_firmware_inf(inf_files: list[Path]) -> bool:
    """Return True if any .inf declares Class=Firmware or the UEFI Firmware ClassGuid."""
    for inf in inf_files:
        try:
            text = _read_inf_text(inf)
        except OSError:
            continue
        if _INF_FW_CLASS_RE.search(text) or _INF_FW_GUID_RE.search(text):
            return True
    return False


def inspect_inf_hardware_ids(inf_files: list[Path]) -> set[str]:
    """Extract normalized uppercase hardware IDs declared in .inf files (ignoring ; comments)."""
    found: set[str] = set()
    for inf in inf_files:
        try:
            text = _read_inf_text(inf)
        except OSError:
            continue
        for raw_line in text.splitlines():
            code_part = raw_line.split(";", 1)[0]
            if not code_part:
                continue
            for m in _INF_HWID_RE.finditer(code_part):
                found.add(m.group(1).strip().upper())
    return found


def check_inf_hardware_compatibility(
    inf_files: list[Path],
    drv_scan: DriverScanResult | None,
) -> tuple[bool, list[str], str]:
    """Verify .inf hardware IDs match at least one local device (including OEM SUBSYS checks).

    Returns (is_compatible, matched_ids, error_message).
    """
    if drv_scan is None:
        return True, [], ""
    sys_hwids = {
        d.hardware_id.strip().upper()
        for d in (drv_scan.drivers or [])
        if (d.hardware_id or "").strip()
    }
    if not sys_hwids:
        return True, [], ""
    inf_hwids = inspect_inf_hardware_ids(inf_files)
    if not inf_hwids:
        return True, [], ""

    matched: set[str] = set()
    for inf_id in inf_hwids:
        prefix = inf_id + "&"
        for sys_id in sys_hwids:
            if sys_id == inf_id or sys_id.startswith(prefix):
                matched.add(inf_id)
                break

    if not matched:
        return (
            False,
            [],
            "Blocked: Hardware ID / OEM SUBSYS mismatch — this driver package does not match any device on your PC.",
        )
    return True, sorted(matched)[:10], ""


def _extract_archive_to_temp(archive_path: Path, temp_dir: Path) -> tuple[bool, str]:
    """Safely extract a .cab or .zip driver package into temp_dir (zero shell=True)."""
    suffix = archive_path.suffix.lower()
    if suffix == ".cab":
        try:
            proc = subprocess.run(
                ["expand.exe", str(archive_path), "-F:*", str(temp_dir)],
                capture_output=True,
                timeout=120,
                creationflags=subprocess_flags(),
            )
            if proc.returncode != 0:
                msg = _decode_console_line(proc.stderr or proc.stdout)
                return False, msg or f"expand.exe exited with code {proc.returncode}"
            return True, ""
        except Exception as exc:
            return False, str(exc)

    if suffix == ".zip":
        base_resolved = temp_dir.resolve()
        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                infos = zf.infolist()
                total_size = 0
                for info in infos:
                    if info.file_size < 0:
                        return False, "Invalid archive member size."
                    total_size += info.file_size
                    if total_size > _MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                        return False, "Archive exceeds the 1 GB uncompressed safety limit."
                    target = (base_resolved / info.filename).resolve()
                    try:
                        target.relative_to(base_resolved)
                    except ValueError:
                        return False, f"Blocked unsafe archive path traversal: {info.filename}"
                for info in infos:
                    target = (base_resolved / info.filename).resolve()
                    if info.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                    else:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with zf.open(info, "r") as src_f, open(target, "wb") as dst_f:
                            while True:
                                chunk = src_f.read(65536)
                                if not chunk:
                                    break
                                dst_f.write(chunk)
            return True, ""
        except zipfile.BadZipFile:
            return False, "Invalid or corrupted .zip archive."
        except Exception as exc:
            return False, str(exc)

    return False, f"Unsupported archive type: {suffix or 'unknown'}"


def install_driver_from_archive(
    archive_path: str,
    drv_scan: DriverScanResult | None = None,
    progress_cb: Callable[[str], None] | None = None,
    demo_mode: bool = False,
) -> dict:
    """Extract a .cab or .zip driver package safely and install .inf drivers via pnputil (zero shell=True).

    Strictly blocks BIOS/UEFI Firmware .inf packages and zip-slip path traversal.
    """
    logs: list[str] = []

    def _emit(line: str) -> None:
        logs.append(line)
        if progress_cb is not None:
            progress_cb(line)

    raw_path = str(archive_path or "").strip()
    if not raw_path:
        return {"ok": False, "archive_path": raw_path, "inf_versions": [], "log_lines": logs, "error": "Archive path is empty."}

    src_path = Path(raw_path)
    if src_path.suffix.lower() not in {".cab", ".zip"}:
        return {
            "ok": False,
            "archive_path": raw_path,
            "inf_versions": [],
            "log_lines": logs,
            "error": "Only .cab and .zip driver packages are supported.",
        }

    if not demo_mode and not is_admin():
        return {
            "ok": False,
            "admin_required": True,
            "archive_path": raw_path,
            "inf_versions": [],
            "log_lines": logs,
            "error": "Administrator privileges are required to install driver packages.",
        }

    if demo_mode:
        _emit(f"[DEMO] Simulating extraction of: {src_path.name}")
        time.sleep(0.05)
        _emit("[DEMO] Simulated DriverVer check passed (non-firmware).")
        _emit("[DEMO] Simulated pnputil /add-driver *.inf /subdirs /install completed (no OS changes).")
        return {
            "ok": True,
            "archive_path": raw_path,
            "reboot_required": False,
            "inf_versions": [],
            "log_lines": logs,
            "error": "",
        }

    if not src_path.is_file():
        return {
            "ok": False,
            "archive_path": raw_path,
            "inf_versions": [],
            "log_lines": logs,
            "error": "Archive file does not exist.",
        }

    with tempfile.TemporaryDirectory(prefix="whycrash_drv_") as tmp_str:
        tmp_dir = Path(tmp_str)
        _emit(f"Extracting {src_path.name}...")
        ok_ext, ext_err = _extract_archive_to_temp(src_path, tmp_dir)
        if not ok_ext:
            _emit(f"Extraction failed: {ext_err}")
            return {
                "ok": False,
                "archive_path": str(src_path),
                "inf_versions": [],
                "log_lines": logs,
                "error": ext_err,
            }

        inf_files = list(tmp_dir.rglob("*.inf"))
        if not inf_files:
            msg = "No .inf driver files found inside the archive."
            _emit(msg)
            return {
                "ok": False,
                "archive_path": str(src_path),
                "inf_versions": [],
                "log_lines": logs,
                "error": msg,
            }

        if _contains_firmware_inf(inf_files):
            msg = "Blocked: BIOS/UEFI Firmware package detected. WhyCrash never flashes firmware automatically."
            _emit(msg)
            return {
                "ok": False,
                "firmware_blocked": True,
                "archive_path": str(src_path),
                "inf_versions": [],
                "log_lines": logs,
                "error": msg,
            }

        compat_ok, matched_hwids, compat_err = check_inf_hardware_compatibility(inf_files, drv_scan)
        if not compat_ok:
            _emit(compat_err)
            return {
                "ok": False,
                "hardware_mismatch": True,
                "archive_path": str(src_path),
                "inf_versions": [],
                "log_lines": logs,
                "error": compat_err,
            }
        if matched_hwids:
            _emit(f"Verified hardware match: {', '.join(matched_hwids[:3])}")

        inf_versions = inspect_inf_driver_versions(tmp_dir)
        for ver_line in inf_versions:
            _emit(f"Detected {ver_line}")

        _emit(f"Found {len(inf_files)} .inf file(s). Running pnputil...")
        pattern = str(tmp_dir / "*.inf")
        try:
            proc = subprocess.Popen(
                ["pnputil.exe", "/add-driver", pattern, "/subdirs", "/install"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                creationflags=subprocess_flags(),
            )
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                line = _decode_console_line(raw_line)
                if line:
                    _emit(line)
            rc = proc.wait()
            ok = rc in (0, 259, 3010)
            return {
                "ok": ok,
                "archive_path": str(src_path),
                "reboot_required": rc == 3010,
                "inf_versions": inf_versions,
                "log_lines": logs,
                "error": "" if ok else f"pnputil exited with code {rc}",
            }
        except Exception as exc:
            _emit(f"Error: {exc}")
            return {
                "ok": False,
                "archive_path": str(src_path),
                "inf_versions": inf_versions,
                "log_lines": logs,
                "error": str(exc),
            }


def install_winget_tool(
    winget_id: str,
    progress_cb: Callable[[str], None] | None = None,
    demo_mode: bool = False,
) -> dict:
    """Install a strictly allowlisted official vendor tool via winget (zero shell=True)."""
    logs: list[str] = []

    def _emit(line: str) -> None:
        logs.append(line)
        if progress_cb is not None:
            progress_cb(line)

    pkg = (winget_id or "").strip()
    if pkg not in _ALLOWED_WINGET_IDS:
        return {
            "ok": False,
            "winget_id": pkg,
            "log_lines": logs,
            "error": f"Package ID is not in the WhyCrash official allowlist: {pkg}",
        }

    if demo_mode:
        _emit(f"[DEMO] Simulating winget install for official tool: {pkg}")
        time.sleep(0.05)
        _emit(f"[DEMO] Installed {pkg} (simulated; no OS changes).")
        return {"ok": True, "winget_id": pkg, "log_lines": logs, "error": ""}

    if not is_admin():
        return {
            "ok": False,
            "admin_required": True,
            "winget_id": pkg,
            "log_lines": logs,
            "error": "Administrator privileges are required to install vendor tools via winget.",
        }

    cmd = [
        "winget",
        "install",
        "--id",
        pkg,
        "--exact",
        "--accept-package-agreements",
        "--accept-source-agreements",
    ]
    _emit(f"Running: {' '.join(cmd)}")
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=subprocess_flags(),
        )
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = _decode_console_line(raw_line)
            if line:
                _emit(line)
        rc = proc.wait()
        ok = rc == 0
        return {
            "ok": ok,
            "winget_id": pkg,
            "log_lines": logs,
            "error": "" if ok else f"winget exited with code {rc}",
        }
    except FileNotFoundError:
        msg = "winget (App Installer) was not found on this system."
        _emit(msg)
        return {"ok": False, "winget_id": pkg, "log_lines": logs, "error": msg}
    except Exception as exc:
        _emit(f"Error: {exc}")
        return {"ok": False, "winget_id": pkg, "log_lines": logs, "error": str(exc)}


def _is_valid_driver_date(dt: datetime | None) -> bool:
    if dt is None or dt.year < 2000:
        return False
    return (dt.year, dt.month, dt.day) != (2006, 6, 21)


def parse_driver_version_tuple(version: str) -> tuple[int, ...] | None:
    """Parse a dotted numeric driver version (e.g. '10.79.50.1003') into an int tuple."""
    raw = (version or "").strip()
    if not raw or raw.lower() == "n/a":
        return None
    m = _VER_TUPLE_RE.search(raw)
    if not m:
        return None
    try:
        return tuple(int(part) for part in m.group(1).split("."))
    except ValueError:
        return None


def _compare_ver_tuples(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    max_len = max(len(a), len(b))
    pa = a + (0,) * (max_len - len(a))
    pb = b + (0,) * (max_len - len(b))
    if pa > pb:
        return 1
    if pa < pb:
        return -1
    return 0


def classify_catalog_entry_relation(
    entry_ver: str,
    entry_dt: datetime | None,
    installed_ver: str,
    installed_dt: datetime | None,
) -> str:
    """Compare a catalog/WUA driver entry against an installed driver ('newer'|'same'|'older'|'unknown')."""
    e_tup = parse_driver_version_tuple(entry_ver)
    i_tup = parse_driver_version_tuple(installed_ver)
    e_ok = _is_valid_driver_date(entry_dt)
    i_ok = _is_valid_driver_date(installed_dt)

    if e_tup is not None and i_tup is not None and e_tup[0] == i_tup[0]:
        cmp = _compare_ver_tuples(e_tup, i_tup)
        return "newer" if cmp > 0 else ("older" if cmp < 0 else "same")

    if e_ok and i_ok and entry_dt is not None and installed_dt is not None:
        ed = entry_dt.date()
        ind = installed_dt.date()
        if ed > ind:
            return "newer"
        if ed < ind:
            return "older"
        return "same"

    if e_tup is not None and i_tup is not None:
        cmp = _compare_ver_tuples(e_tup, i_tup)
        return "newer" if cmp > 0 else ("older" if cmp < 0 else "same")

    return "unknown"


def _strip_html_cell(fragment: str) -> str:
    text = _HTML_TAG_RE.sub(" ", fragment or "")
    text = html_mod.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def _is_products_compatible_with_os(products: str, os_label: str) -> bool:
    prod_low = (products or "").strip().lower()
    os_low = (os_label or "").strip().lower()
    if not prod_low or not os_low:
        return True
    has_win11 = "windows 11" in prod_low
    has_win10 = "windows 10" in prod_low
    has_legacy = any(tok in prod_low for tok in _LEGACY_OS_TOKENS)
    if "windows 11" in os_low:
        if has_win11 or has_win10:
            return True
        return not has_legacy
    if "windows 10" in os_low:
        if has_win10:
            return True
        if has_win11 or has_legacy:
            return False
        return True
    return True


def parse_ms_catalog_html(
    html_text: str,
    installed_ver: str = "",
    installed_dt: datetime | None = None,
    os_label: str = "",
) -> list[CatalogDriverEntry]:
    """Parse Microsoft Update Catalog search HTML into newest-first CatalogDriverEntry rows."""
    entries: list[CatalogDriverEntry] = []
    seen_ids: set[str] = set()
    for match in _CATALOG_ROW_RE.finditer(html_text or ""):
        uid = match.group(1).strip()
        if not uid or uid.lower() in seen_ids:
            continue
        tds = _CATALOG_TD_RE.findall(match.group(2))
        if len(tds) < 7:
            continue
        title = _strip_html_cell(tds[1])
        if not title:
            continue
        products = _strip_html_cell(tds[2])
        classification = _strip_html_cell(tds[3])
        raw_date = _strip_html_cell(tds[4])
        raw_ver = _strip_html_cell(tds[5])
        raw_size = _strip_html_cell(tds[6])

        parsed_dt: datetime | None = None
        date_str = raw_date
        for fmt in ("%m/%d/%Y", "%Y-%m-%d"):
            try:
                parsed_dt = datetime.strptime(raw_date, fmt)
                date_str = parsed_dt.strftime("%Y-%m-%d")
                break
            except ValueError:
                continue

        version = "" if raw_ver.lower() == "n/a" else raw_ver
        if not version:
            vm = _TITLE_VER_RE.search(title)
            if vm:
                version = vm.group(1)

        disp_m = _SIZE_DISPLAY_RE.search(raw_size)
        size_display = disp_m.group(1).strip() if disp_m else raw_size
        bytes_m = _SIZE_TRAILING_INT_RE.search(raw_size)
        size_bytes = 0
        if bytes_m:
            try:
                size_bytes = max(0, int(bytes_m.group(1)))
            except ValueError:
                size_bytes = 0

        is_fw = is_firmware_driver_update(title, classification, products)
        os_ok = _is_products_compatible_with_os(products, os_label)
        rel = classify_catalog_entry_relation(version, parsed_dt, installed_ver, installed_dt)

        seen_ids.add(uid.lower())
        entries.append(
            CatalogDriverEntry(
                update_id=uid,
                title=title,
                products=products,
                classification=classification,
                last_updated=date_str,
                last_updated_dt=parsed_dt,
                version=version,
                size_bytes=size_bytes,
                size_display=size_display,
                is_firmware=is_fw,
                version_relation=rel,
                os_compatible=os_ok,
            )
        )

    def _sort_key(e: CatalogDriverEntry) -> tuple[int, int, int, tuple[int, ...]]:
        dt_ord = -e.last_updated_dt.toordinal() if e.last_updated_dt is not None else 0
        vt = parse_driver_version_tuple(e.version) or ()
        neg_vt = tuple(-x for x in vt)
        return (1 if e.is_firmware else 0, 0 if e.os_compatible else 1, dt_ord, neg_vt)

    entries.sort(key=_sort_key)
    return entries


def search_ms_catalog(
    query: str,
    installed_ver: str = "",
    installed_dt: datetime | None = None,
    os_label: str = "",
    timeout: int = 18,
    demo_mode: bool = False,
) -> list[CatalogDriverEntry]:
    """Query Microsoft Update Catalog sorted newest-first (offline synthetic rows in Demo Mode)."""
    clean_q = (query or "").strip()
    if demo_mode:
        newer_dt = datetime(2026, 11, 9)
        older_dt = datetime(2021, 5, 14)
        fw_dt = datetime(2026, 8, 2)
        base_tup = parse_driver_version_tuple(installed_ver)
        if base_tup and len(base_tup) >= 3:
            newer_ver = ".".join(str(x + (1 if idx == len(base_tup) - 1 else 0)) for idx, x in enumerate(base_tup))
            older_ver = ".".join(str(max(0, x - (1 if idx == len(base_tup) - 1 else 0))) for idx, x in enumerate(base_tup))
        else:
            newer_ver = "10.79.50.1003"
            older_ver = "10.42.526.2020"
        demo_rows = [
            CatalogDriverEntry(
                update_id="11111111-1111-4111-8111-111111111101",
                title=f"[DEMO] Driver Update ({newer_ver}) — {clean_q or 'Hardware'}",
                products=f"{os_label or 'Windows 11'} Client, version 24H2 and later, Servicing Drivers",
                classification="Drivers",
                last_updated=newer_dt.strftime("%Y-%m-%d"),
                last_updated_dt=newer_dt,
                version=newer_ver,
                size_bytes=612400,
                size_display="598 KB",
                is_firmware=False,
                version_relation=classify_catalog_entry_relation(newer_ver, newer_dt, installed_ver, installed_dt),
                os_compatible=True,
            ),
            CatalogDriverEntry(
                update_id="11111111-1111-4111-8111-111111111102",
                title=f"[DEMO] Legacy WHQL Driver ({older_ver})",
                products="Windows 10, version 1903 and later, Servicing Drivers",
                classification="Drivers",
                last_updated=older_dt.strftime("%Y-%m-%d"),
                last_updated_dt=older_dt,
                version=older_ver,
                size_bytes=482100,
                size_display="471 KB",
                is_firmware=False,
                version_relation=classify_catalog_entry_relation(older_ver, older_dt, installed_ver, installed_dt),
                os_compatible=True,
            ),
            CatalogDriverEntry(
                update_id="11111111-1111-4111-8111-111111111103",
                title="[DEMO] System Firmware Update (1.15.0.0) — Blocked",
                products=f"{os_label or 'Windows 11'} Client, Servicing Drivers",
                classification="Firmware",
                last_updated=fw_dt.strftime("%Y-%m-%d"),
                last_updated_dt=fw_dt,
                version="1.15.0.0",
                size_bytes=12582912,
                size_display="12.0 MB",
                is_firmware=True,
                version_relation="unknown",
                os_compatible=True,
            ),
        ]
        return demo_rows

    if not clean_q:
        return []
    url = (
        f"https://www.catalog.update.microsoft.com/Search.aspx"
        f"?q={urllib.parse.quote(clean_q, safe='')}&scol=DateComputed&sdir=desc"
    )
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        html_text = resp.read().decode("utf-8", errors="replace")
    return parse_ms_catalog_html(
        html_text,
        installed_ver=installed_ver,
        installed_dt=installed_dt,
        os_label=os_label,
    )


def is_allowed_ms_download_url(url: str) -> bool:
    """Allow only official Microsoft download hosts serving .cab/.msu/.exe packages."""
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
    except Exception:
        return False
    if parsed.scheme.lower() not in {"https", "http"}:
        return False
    host = (parsed.hostname or "").lower()
    if not host or not any(host.endswith(suffix) or host == suffix.lstrip(".") for suffix in _ALLOWED_MS_DOWNLOAD_HOSTS):
        return False
    path_low = (parsed.path or "").lower()
    return path_low.endswith((".cab", ".msu", ".exe"))


def fetch_ms_catalog_download_urls(
    update_id: str,
    timeout: int = 18,
    demo_mode: bool = False,
) -> list[str]:
    """Fetch official Microsoft Update Catalog download URLs for a validated update UUID."""
    uid = (update_id or "").strip()
    if not _UUID_RE.match(uid):
        return []
    if demo_mode:
        return ["https://catalog.s.download.windowsupdate.com/demo/whycrash_demo_driver.cab"]

    payload = urllib.parse.urlencode(
        {
            "updateIDs": json.dumps([{"size": 0, "languages": "", "uidInfo": uid, "updateID": uid}]),
            "updateIDsBlockedForImport": "",
            "wsusApiPresent": "",
            "contentImport": "",
            "sku": "",
            "serverName": "",
            "ssl": "",
            "portNumber": "",
            "version": "",
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        "https://www.catalog.update.microsoft.com/DownloadDialog.aspx",
        data=payload,
        headers={
            "User-Agent": "Mozilla/5.0",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        dhtml = resp.read().decode("utf-8", errors="replace")

    raw_urls = re.findall(r"https?://[^'\"\s<>\\]+\.(?:cab|exe|msu)", dhtml, re.IGNORECASE)
    seen: set[str] = set()
    cleaned: list[str] = []
    for u in raw_urls:
        if not is_allowed_ms_download_url(u):
            continue
        low = u.lower()
        if low in seen:
            continue
        seen.add(low)
        cleaned.append(u)
    cleaned.sort(key=lambda u: 0 if u.lower().split("?", 1)[0].endswith(".cab") else 1)
    return cleaned


def download_and_install_catalog_driver(
    entry: CatalogDriverEntry,
    drv_scan: DriverScanResult | None = None,
    progress_cb: Callable[[str, int], None] | None = None,
    demo_mode: bool = False,
) -> dict:
    """Download an official Microsoft Catalog .cab package and install safely via pnputil."""
    logs: list[str] = []

    def _emit(line: str, pct: int = -1) -> None:
        logs.append(line)
        if progress_cb is not None:
            progress_cb(line, pct)

    if entry.is_firmware or is_firmware_driver_update(entry.title, entry.classification, entry.products):
        msg = "Blocked: BIOS/UEFI Firmware package detected. WhyCrash never flashes firmware automatically."
        _emit(msg, 0)
        return {"ok": False, "firmware_blocked": True, "log_lines": logs, "error": msg}

    if not demo_mode and not is_admin():
        msg = "Administrator privileges are required to install driver packages."
        return {"ok": False, "admin_required": True, "log_lines": logs, "error": msg}

    if demo_mode:
        _emit(f"[DEMO] Simulating download from Microsoft Update Catalog: {entry.title}", 20)
        time.sleep(0.05)
        res = install_driver_from_archive(
            "demo_catalog_driver.cab",
            drv_scan=drv_scan,
            progress_cb=lambda line: _emit(line, -1),
            demo_mode=True,
        )
        _emit("[DEMO] Completed.", 100)
        res["log_lines"] = logs
        return res

    _emit(f"Resolving official download link for: {entry.title}", 10)
    try:
        urls = fetch_ms_catalog_download_urls(entry.update_id, demo_mode=False)
    except Exception as exc:
        msg = f"Failed to resolve download link: {exc}"
        _emit(msg, 0)
        return {"ok": False, "log_lines": logs, "error": msg}

    if not urls:
        msg = "No official Microsoft download link was found for this package."
        _emit(msg, 0)
        return {"ok": False, "log_lines": logs, "error": msg}

    cab_urls = [u for u in urls if u.lower().split("?", 1)[0].endswith(".cab")]
    if not cab_urls:
        msg = "This package is only distributed as an .exe/.msu installer; opening official link is recommended."
        _emit(msg, 100)
        return {
            "ok": False,
            "non_cab_only": True,
            "direct_urls": urls,
            "log_lines": logs,
            "error": msg,
        }

    cab_url = cab_urls[0]
    with tempfile.TemporaryDirectory(prefix="whycrash_cat_") as tmp_str:
        cab_path = Path(tmp_str) / "driver_update.cab"
        _emit("Downloading official .cab from Microsoft servers...", 20)
        try:
            req = urllib.request.Request(cab_url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                cl_header = resp.headers.get("Content-Length")
                total_len = int(cl_header) if (cl_header and cl_header.isdigit()) else 0
                if total_len > _MAX_CATALOG_CAB_BYTES:
                    msg = "Package exceeds the 512 MB download safety limit."
                    _emit(msg, 0)
                    return {"ok": False, "log_lines": logs, "error": msg}
                downloaded = 0
                last_pct = 20
                with open(cab_path, "wb") as out_f:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        downloaded += len(chunk)
                        if downloaded > _MAX_CATALOG_CAB_BYTES:
                            msg = "Package exceeds the 512 MB download safety limit."
                            _emit(msg, 0)
                            return {"ok": False, "log_lines": logs, "error": msg}
                        out_f.write(chunk)
                        if total_len > 0:
                            pct = 20 + int((downloaded / total_len) * 50)
                            if pct >= last_pct + 5:
                                last_pct = pct
                                _emit(f"Downloaded {downloaded // 1024} KB / {total_len // 1024} KB...", pct)
        except Exception as exc:
            msg = f"Download failed: {exc}"
            _emit(msg, 0)
            return {"ok": False, "log_lines": logs, "error": msg}

        _emit("Download complete. Verifying hardware match and installing...", 75)
        res = install_driver_from_archive(
            str(cab_path),
            drv_scan=drv_scan,
            progress_cb=lambda line: _emit(line, -1),
            demo_mode=False,
        )
        _emit("Done." if res.get("ok") else "Finished with errors.", 100)
        res["log_lines"] = logs
        return res


def _meaningful_wua_tokens(text: str) -> set[str]:
    return {
        tok
        for tok in _WUA_TOKEN_RE.findall((text or "").lower())
        if len(tok) >= 3 and tok not in _WUA_GENERIC_TOKENS
    }


def annotate_wua_updates_against_installed(
    updates: list[WuaDriverUpdate],
    drv_scan: DriverScanResult | None,
) -> list[WuaDriverUpdate]:
    """Flag pending WUA driver updates that appear older than the currently installed driver."""
    if drv_scan is None or not updates:
        return updates

    drivers = list(drv_scan.drivers or [])
    gpus = list(drv_scan.gpus or [])

    for u in updates:
        u.is_older_than_installed = False
        u.installed_version = ""
        u.installed_date = ""
        if u.is_firmware or is_firmware_driver_update(u.title, u.driver_class):
            continue

        u_dt: datetime | None = None
        if u.driver_ver_date:
            try:
                u_dt = datetime.strptime(u.driver_ver_date[:10], "%Y-%m-%d")
            except ValueError:
                u_dt = None
        ver_m = _VER_TUPLE_RE.search(u.title or "")
        u_ver = ver_m.group(1) if ver_m else ""
        if not u_dt and not u_ver:
            continue

        u_model = (u.driver_model or "").strip().lower()
        u_cls = (u.driver_class or "").strip().lower()
        u_tokens = _meaningful_wua_tokens(f"{u.driver_manufacturer} {u.driver_model} {u.title}")

        matched_ver = ""
        matched_dt: datetime | None = None

        if u_cls == "display" and gpus:
            for g in gpus:
                g_vendor = (g.vendor or "").strip().lower()
                if g_vendor and g_vendor != "other" and g_vendor in f"{u.driver_manufacturer} {u.title}".lower():
                    matched_ver = g.driver_version
                    matched_dt = g.driver_date
                    break

        if not matched_ver and matched_dt is None:
            best_score = 0
            for d in drivers:
                d_name = (d.device_name or "").strip().lower()
                d_cls = (d.device_class or "").strip().lower()
                score = 0
                if u_model and len(u_model) >= 8 and (u_model in d_name or d_name in u_model):
                    score = 10
                else:
                    d_tokens = _meaningful_wua_tokens(f"{d.manufacturer} {d.device_name}")
                    overlap = len(u_tokens & d_tokens)
                    if u_cls and d_cls and u_cls == d_cls and overlap >= 2:
                        score = 4 + overlap
                if score > best_score:
                    best_score = score
                    matched_ver = d.driver_version
                    matched_dt = d.driver_date

        if not matched_ver and matched_dt is None:
            continue

        rel = classify_catalog_entry_relation(u_ver, u_dt, matched_ver, matched_dt)
        if rel == "older":
            u.is_older_than_installed = True
            u.installed_version = matched_ver or ""
            u.installed_date = matched_dt.strftime("%Y-%m-%d") if matched_dt else ""

    return updates


class CatalogSearchWorker(QThread):
    """Background worker querying Microsoft Update Catalog sorted newest-first."""

    finished_ok = pyqtSignal(list)
    failed = pyqtSignal(str)

    def __init__(
        self,
        query: str,
        installed_ver: str = "",
        installed_dt: datetime | None = None,
        os_label: str = "",
        timeout: int = 18,
        demo_mode: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.query = query
        self.installed_ver = installed_ver
        self.installed_dt = installed_dt
        self.os_label = os_label
        self.timeout = timeout
        self.demo_mode = demo_mode

    def run(self) -> None:
        try:
            entries = search_ms_catalog(
                self.query,
                installed_ver=self.installed_ver,
                installed_dt=self.installed_dt,
                os_label=self.os_label,
                timeout=self.timeout,
                demo_mode=self.demo_mode,
            )
            self.finished_ok.emit(entries)
        except Exception as exc:
            self.failed.emit(str(exc))


class CatalogInstallWorker(QThread):
    """Background worker downloading and safely installing a Microsoft Catalog .cab driver."""

    log_line = pyqtSignal(str)
    progress_pct = pyqtSignal(int)
    finished_result = pyqtSignal(dict)

    def __init__(
        self,
        entry: CatalogDriverEntry,
        drv_scan: DriverScanResult | None = None,
        demo_mode: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.entry = entry
        self.drv_scan = drv_scan
        self.demo_mode = demo_mode

    def run(self) -> None:
        res = download_and_install_catalog_driver(
            self.entry,
            drv_scan=self.drv_scan,
            progress_cb=lambda line, pct: (
                self.log_line.emit(line),
                self.progress_pct.emit(pct) if pct >= 0 else None,
            ),
            demo_mode=self.demo_mode,
        )
        self.finished_result.emit(res)


class WuaDriverScanWorker(QThread):
    """Background worker querying pending Windows Update driver & firmware alerts."""

    finished_ok = pyqtSignal(list)
    failed = pyqtSignal(str)

    def __init__(self, timeout: int = 45, demo_mode: bool = False, parent=None) -> None:
        super().__init__(parent)
        self.timeout = timeout
        self.demo_mode = demo_mode

    def run(self) -> None:
        try:
            if self.demo_mode:
                from .demo_data import generate_demo_wua_drivers

                updates = generate_demo_wua_drivers()
            else:
                updates = fetch_wua_driver_updates(timeout=self.timeout)
            self.finished_ok.emit(updates)
        except Exception as exc:
            self.failed.emit(str(exc))


class WuaDriverInstallWorker(QThread):
    """Background worker installing selected non-firmware Windows Update drivers."""

    log_line = pyqtSignal(str)
    progress_pct = pyqtSignal(int)
    finished_result = pyqtSignal(dict)

    def __init__(
        self,
        update_ids: list[str],
        create_restore_point: bool = False,
        demo_mode: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.update_ids = list(update_ids)
        self.create_restore_point = create_restore_point
        self.demo_mode = demo_mode

    def run(self) -> None:
        res = install_wua_driver_updates(
            self.update_ids,
            create_restore_point=self.create_restore_point,
            progress_cb=lambda line, pct: (
                self.log_line.emit(line),
                self.progress_pct.emit(pct) if pct >= 0 else None,
            ),
            demo_mode=self.demo_mode,
        )
        self.finished_result.emit(res)


class DriverBackupWorker(QThread):
    """Background worker for exporting or restoring driver packages via pnputil."""

    log_line = pyqtSignal(str)
    finished_result = pyqtSignal(dict)

    def __init__(
        self,
        action: str,
        target_dir: str,
        include_gpu: bool = False,
        drv_scan: DriverScanResult | None = None,
        demo_mode: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.action = (action or "").strip().lower()
        self.target_dir = target_dir
        self.include_gpu = include_gpu
        self.drv_scan = drv_scan
        self.demo_mode = demo_mode

    def run(self) -> None:
        if self.action == "export":
            res = export_drivers_backup(
                self.target_dir,
                include_gpu=self.include_gpu,
                drv_scan=self.drv_scan,
                progress_cb=self.log_line.emit,
                demo_mode=self.demo_mode,
            )
        elif self.action == "restore":
            res = restore_drivers_from_folder(
                self.target_dir,
                progress_cb=self.log_line.emit,
                demo_mode=self.demo_mode,
            )
        elif self.action == "install_archive":
            res = install_driver_from_archive(
                self.target_dir,
                drv_scan=self.drv_scan,
                progress_cb=self.log_line.emit,
                demo_mode=self.demo_mode,
            )
        else:
            res = {"ok": False, "log_lines": [], "error": f"Unknown action: {self.action}"}
        self.finished_result.emit(res)


class WingetToolInstallWorker(QThread):
    """Background worker installing an allowlisted official vendor tool via winget."""

    log_line = pyqtSignal(str)
    finished_result = pyqtSignal(dict)

    def __init__(self, winget_id: str, demo_mode: bool = False, parent=None) -> None:
        super().__init__(parent)
        self.winget_id = winget_id
        self.demo_mode = demo_mode

    def run(self) -> None:
        res = install_winget_tool(
            self.winget_id,
            progress_cb=self.log_line.emit,
            demo_mode=self.demo_mode,
        )
        self.finished_result.emit(res)
