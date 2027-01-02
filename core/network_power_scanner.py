"""Read-only Network & Power Management diagnostics and Win32 IcmpSendEcho Dual-Ping worker.

Zero shell=True, zero kernel drivers, zero subprocess ping spam.
Uses iphlpapi.dll IcmpSendEcho via ctypes for live Gateway vs Internet diagnostics,
and read-only CIM / powercfg / winreg / Get-WinEvent queries for adapter & power reports.
"""

from __future__ import annotations

import ctypes
import re
import socket
import struct
import subprocess
import sys
import time
from collections import deque
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Sequence

from PyQt6.QtCore import QThread, pyqtSignal

from .event_reader import run_powershell_json
from .utils import parse_iso_datetime, subprocess_flags

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover - non-Windows safety
    winreg = None  # type: ignore[assignment]


_PCIE_SUBGROUP_GUID = "501a4d13-42af-4429-9fd1-a8218c268e20"
_PCIE_ASPM_GUID = "ee12f906-d277-404b-b6da-e5fa1a576df5"
_USB_SUBGROUP_GUID = "2a737441-1930-4402-8d77-b2bebba308a3"
_USB_SELECTIVE_SUSPEND_GUID = "48e6b7a6-50f5-4782-a5d4-53bb8f07e226"

_FAST_STARTUP_REG_PATH = r"SYSTEM\CurrentControlSet\Control\Session Manager\Power"
_FAST_STARTUP_REG_VALUE = "HiberbootEnabled"

_NETWORK_RESET_EVENT_IDS = (27, 5002, 5005, 10400)
_PUBLIC_DNS_TARGETS = ("1.1.1.1", "8.8.8.8")
_PING_PAYLOAD = b"WhyCrashPingProbe"
_IP_SUCCESS = 0

_GUID_RE = re.compile(
    r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
)
_HEX_INDEX_RE = re.compile(r"0x([0-9a-fA-F]{1,8})")
_SLEEP_STATE_TOKEN_RE = re.compile(r"\b(S[0-4])\b", re.IGNORECASE)
_LINK_SPEED_RE = re.compile(r"([\d.,]+)\s*(gbps|mbps|kbps|bps)", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class NetworkAdapterInfo:
    name: str = ""
    description: str = ""
    media_type: str = "other"  # "ethernet" | "wifi" | "other"
    link_speed_mbps: float | None = None
    default_gateway: str = ""
    status: str = ""
    eee_status: str = "unknown"  # "enabled" | "disabled" | "unsupported" | "unknown"
    power_saving_status: str = "unknown"  # "enabled" | "disabled" | "unsupported" | "unknown"
    raw_power_properties: list[dict[str, str]] = field(default_factory=list)


@dataclass(slots=True)
class NetworkResetEvent:
    time_created: datetime | None = None
    event_id: int = 0
    provider: str = ""
    log_name: str = ""
    adapter_hint: str = ""
    message: str = ""
    severity: str = "warning"  # "critical" | "warning" | "info"


@dataclass(slots=True)
class PowerManagementInfo:
    active_plan_name: str = ""
    active_plan_guid: str = ""
    standby_mode: str = "unknown"  # "s0_modern_standby" | "s3_classic" | "hybrid" | "unknown"
    supported_sleep_states: list[str] = field(default_factory=list)
    pcie_aspm_ac: str = "unknown"  # "off" | "moderate" | "max" | "unknown"
    pcie_aspm_dc: str = "unknown"
    usb_selective_suspend_ac: str = "unknown"  # "enabled" | "disabled" | "unknown"
    usb_selective_suspend_dc: str = "unknown"
    fast_startup_enabled: bool | None = None


@dataclass(slots=True)
class PingSample:
    timestamp: float = 0.0
    gateway_ip: str = ""
    internet_ip: str = "1.1.1.1"
    gateway_rtt_ms: float | None = None
    internet_rtt_ms: float | None = None
    gateway_loss_pct: float = 0.0
    internet_loss_pct: float = 0.0
    gateway_jitter_ms: float | None = None
    internet_jitter_ms: float | None = None
    gateway_avg_ms: float | None = None
    internet_avg_ms: float | None = None
    diagnosis: str = "stable"  # "stable" | "local_network_issue" | "isp_issue" | "offline"
    sample_count: int = 0


@dataclass(slots=True)
class NetworkPowerReport:
    adapters: list[NetworkAdapterInfo] = field(default_factory=list)
    primary_adapter: NetworkAdapterInfo | None = None
    reset_events: list[NetworkResetEvent] = field(default_factory=list)
    reset_count_7d: int = 0
    reset_count_30d: int = 0
    power: PowerManagementInfo = field(default_factory=PowerManagementInfo)
    scanned_days: int = 30
    scanned_at: datetime | None = None


# ---------------------------------------------------------------------------
# Pure helpers & parsers
# ---------------------------------------------------------------------------


def _run_cmd_text(args: list[str], timeout: int = 12) -> str:
    """Run a read-only CLI command safely without shell=True and decode robustly."""
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            creationflags=subprocess_flags(),
        )
    except Exception:
        return ""
    raw = proc.stdout or b""
    if not raw:
        return ""
    # Prefer UTF-8 first, then Windows OEM console codepage (fixes cp857 Turkish 'ü' = 0x81).
    encodings: list[str] = ["utf-8"]
    if sys.platform == "win32":
        encodings.append("oem")
    encodings.extend(["cp1254", "cp1252", "latin-1"])
    for enc in encodings:
        try:
            text = raw.decode(enc)
            if "\ufffd" not in text:
                return text
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", errors="replace")


def parse_link_speed_mbps(raw: Any) -> float | None:
    """Convert numeric bps or strings like '1 Gbps' / '866.7 Mbps' into Mbps."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        if val <= 0:
            return None
        # WMI Speed is usually bits/sec; small numbers (< 100000) may already be Mbps
        return round(val / 1_000_000.0, 1) if val >= 100_000 else round(val, 1)
    text = str(raw).strip()
    if not text:
        return None
    m = _LINK_SPEED_RE.search(text)
    if not m:
        try:
            return parse_link_speed_mbps(float(text.replace(",", ".")))
        except ValueError:
            return None
    num = float(m.group(1).replace(",", "."))
    unit = m.group(2).lower()
    if unit == "gbps":
        return round(num * 1000.0, 1)
    if unit == "mbps":
        return round(num, 1)
    if unit == "kbps":
        return round(num / 1000.0, 2)
    return round(num / 1_000_000.0, 2)


def classify_adapter_media(name: str, description: str, physical_media_type: str = "") -> str:
    """Classify a network adapter as 'ethernet', 'wifi', or 'other'."""
    blob = f"{name} {description} {physical_media_type}".lower()
    if any(tok in blob for tok in ("wi-fi", "wifi", "wireless", "802.11", "wlan", "native 802.11")):
        return "wifi"
    if any(tok in blob for tok in ("ethernet", "802.3", "realtek pcie", "intel(r) ethernet", "lan", "gbe", "igc", "i225", "i226")):
        return "ethernet"
    return "other"


def _interpret_power_prop_value(display_value: str, registry_value: str = "") -> str:
    """Interpret a localized Get-NetAdapterAdvancedProperty value into enabled/disabled/unknown."""
    dv = (display_value or "").strip().lower()
    rv = (registry_value or "").strip().lower()
    if rv in ("0",):
        # For most EEE/PowerSaving keys 0=disabled, 1=enabled (check text first when available)
        if any(tok in dv for tok in ("enabled", "on", "etkin", "açık", "habilitado", "activado", "max", "power saving")):
            return "enabled"
        return "disabled"
    if any(
        tok in dv
        for tok in ("disabled", "off", "devre dışı", "kapalı", "deshabilitado", "desactivado", "not supported", "desteklenmiyor")
    ):
        return "disabled"
    if any(
        tok in dv
        for tok in ("enabled", "on", "etkin", "açık", "habilitado", "activado", "low power", "power saving", "maximum")
    ):
        return "enabled"
    if rv in ("1", "2"):
        return "enabled"
    return "unknown"


def extract_adapter_power_flags(props: Sequence[dict[str, Any]]) -> tuple[str, str, list[dict[str, str]]]:
    """Extract EEE and Power Saving statuses from Get-NetAdapterAdvancedProperty entries."""
    eee = "unknown"
    power_save = "unknown"
    matched: list[dict[str, str]] = []

    for prop in props:
        if not isinstance(prop, dict):
            continue
        disp_name = str(prop.get("DisplayName") or "").strip()
        reg_kw = str(prop.get("RegistryKeyword") or "").strip()
        disp_val = str(prop.get("DisplayValue") or "").strip()
        reg_val = str(prop.get("RegistryValue") or "").strip()
        if not disp_name and not reg_kw:
            continue
        hay = f"{disp_name} {reg_kw}".lower()
        is_eee = any(
            tok in hay
            for tok in ("energy-efficient", "energy efficient", "*eee", "eee ", "green ethernet", "enerji tasarruflu", "eficiente de energía", "gigabit lite")
        )
        is_ps = any(
            tok in hay
            for tok in ("power saving", "powersaving", "power save", "selective suspend", "reduce speed on power down", "ultra low power", "güç tasarrufu", "ahorro de energía", "pme")
        )
        if is_eee or is_ps:
            state = _interpret_power_prop_value(disp_val, reg_val)
            matched.append({"name": disp_name or reg_kw, "keyword": reg_kw, "value": disp_val or reg_val, "state": state})
            if is_eee and eee == "unknown":
                eee = state
            elif is_eee and state == "enabled":
                eee = "enabled"
            if is_ps and power_save == "unknown":
                power_save = state
            elif is_ps and state == "enabled":
                power_save = "enabled"

    return eee, power_save, matched


def parse_powercfg_active_scheme(raw: str) -> tuple[str, str]:
    """Parse (guid, friendly_name) from `powercfg /getactivescheme` across locales."""
    text = (raw or "").strip()
    if not text:
        return "", ""
    guid_match = _GUID_RE.search(text)
    guid = guid_match.group(1).lower() if guid_match else ""
    name = ""
    if "(" in text and text.endswith(")"):
        start = text.rfind("(")
        name = text[start + 1 : -1].strip()
    else:
        m = re.search(r"\(([^)]+)\)", text)
        if m:
            name = m.group(1).strip()
    return guid, name


def parse_powercfg_sleep_states(raw: str) -> tuple[str, list[str]]:
    """Parse `powercfg /a` language-agnostically into (standby_mode, available_states).

    Only considers the first (available) section before the 'not available' block.
    Returns standby_mode in {"s0_modern_standby", "s3_classic", "hybrid", "unknown"}.
    """
    text = (raw or "").strip()
    if not text:
        return "unknown", []

    available_lines: list[str] = []
    header_seen = False
    for line in text.splitlines():
        stripped = line.strip()
        low = stripped.lower()
        # Explicit unavailable markers across EN / TR / ES / DE / FR
        if any(
            marker in low
            for marker in (
                "not available",
                "kullanılamıyor",
                "no están disponibles",
                "nicht verfügbar",
                "ne sont pas disponibles",
            )
        ):
            break
        if stripped.endswith(":"):
            if header_seen:
                break
            header_seen = True
            continue
        if not stripped:
            if available_lines:
                break
            continue
        available_lines.append(stripped)

    available_blob = "\n".join(available_lines)
    states: list[str] = []
    for tok in _SLEEP_STATE_TOKEN_RE.findall(available_blob):
        up = tok.upper()
        if up not in states:
            states.append(up)

    low_blob = available_blob.lower()
    if "hibernate" in low_blob or "hazırda beklet" in low_blob or "hibernar" in low_blob:
        if "Hibernate" not in states:
            states.append("Hibernate")
    if "hybrid" in low_blob or "karma" in low_blob or "híbrida" in low_blob:
        if "Hybrid Sleep" not in states:
            states.append("Hybrid Sleep")
    if "fast startup" in low_blob or "hızlı başlatma" in low_blob or "inicio rápido" in low_blob:
        if "Fast Startup" not in states:
            states.append("Fast Startup")

    has_s0 = "S0" in states or "low power idle" in low_blob
    has_s3 = "S3" in states
    if has_s0 and has_s3:
        return "hybrid", states
    if has_s0:
        return "s0_modern_standby", states
    if has_s3:
        return "s3_classic", states
    return "unknown", states


def parse_powercfg_setting_indices(raw: str) -> tuple[int | None, int | None]:
    """Parse (ac_index, dc_index) from `powercfg /q ...` output language-agnostically."""
    text = (raw or "").strip()
    if not text:
        return None, None

    ac_idx: int | None = None
    dc_idx: int | None = None
    fallback_hexes: list[int] = []

    for line in text.splitlines():
        m = _HEX_INDEX_RE.search(line)
        if not m:
            continue
        val = int(m.group(1), 16)
        fallback_hexes.append(val)
        low = line.lower()
        if re.search(r"\bac\b", low):
            ac_idx = val
        elif re.search(r"\bdc\b", low):
            dc_idx = val

    if ac_idx is None and dc_idx is None and len(fallback_hexes) >= 2:
        ac_idx, dc_idx = fallback_hexes[-2], fallback_hexes[-1]
    elif ac_idx is None and len(fallback_hexes) == 1:
        ac_idx = fallback_hexes[0]

    return ac_idx, dc_idx


def map_pcie_aspm_index(idx: int | None) -> str:
    if idx is None:
        return "unknown"
    return {0: "off", 1: "moderate", 2: "max"}.get(idx, "unknown")


def map_usb_suspend_index(idx: int | None) -> str:
    if idx is None:
        return "unknown"
    return {0: "disabled", 1: "enabled"}.get(idx, "unknown")


def read_fast_startup_enabled() -> bool | None:
    """Read Fast Startup (HiberbootEnabled) from HKLM without admin privileges."""
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _FAST_STARTUP_REG_PATH, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, _FAST_STARTUP_REG_VALUE)
            return bool(int(val))
    except Exception:
        return None


def _extract_adapter_hint(provider: str, message: str) -> str:
    msg = (message or "").strip()
    m = re.search(
        r"\b(e1dexpress|e1i65x64|e1r\w+|igc\w*|rt640x64|rtux64w10|rtwlane\w*|netwtw\w*|athw\w*|bcmdhd\w*|ndis|mtkwl\w*|qcamain\w*)\b",
        f"{provider} {msg}",
        re.IGNORECASE,
    )
    if m:
        return m.group(1)
    if ":" in msg:
        head = msg.split(":", 1)[0].strip()
        if 3 <= len(head) <= 64:
            return head
    return provider.strip()


def _reset_severity(event_id: int) -> str:
    if event_id in (5002, 5005):
        return "critical"
    if event_id in (27, 10400):
        return "warning"
    return "info"


# ---------------------------------------------------------------------------
# Win32 IcmpSendEcho (iphlpapi.dll) — zero subprocess spam
# ---------------------------------------------------------------------------


class _IPOptionInformation(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte),
        ("Tos", ctypes.c_ubyte),
        ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte),
        ("OptionsData", ctypes.c_void_p),
    ]


class _IcmpEchoReply(ctypes.Structure):
    _fields_ = [
        ("Address", wintypes.DWORD),
        ("Status", wintypes.DWORD),
        ("RoundTripTime", wintypes.DWORD),
        ("DataSize", wintypes.WORD),
        ("Reserved", wintypes.WORD),
        ("Data", ctypes.c_void_p),
        ("Options", _IPOptionInformation),
    ]


def _configure_icmp_dll() -> Any | None:
    if sys.platform != "win32":
        return None
    try:
        iphlp = ctypes.windll.iphlpapi
        iphlp.IcmpCreateFile.argtypes = []
        iphlp.IcmpCreateFile.restype = ctypes.c_void_p
        iphlp.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
        iphlp.IcmpCloseHandle.restype = wintypes.BOOL
        iphlp.IcmpSendEcho.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.WORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        iphlp.IcmpSendEcho.restype = wintypes.DWORD
        return iphlp
    except Exception:
        return None


def _is_valid_ipv4(ip: str) -> bool:
    try:
        socket.inet_aton(ip)
        parts = ip.split(".")
        return len(parts) == 4 and all(0 <= int(p) <= 255 for p in parts)
    except OSError:
        return False
    except ValueError:
        return False


def ping_ipv4_once(ip: str, timeout_ms: int = 1000) -> float | None:
    """Send a single ICMP Echo Request via Win32 iphlpapi.dll IcmpSendEcho.

    Returns round-trip time in milliseconds (float >= 0.0), or None on timeout/failure.
    Never spawns ping.exe and requires no administrator privileges.
    """
    target = (ip or "").strip()
    if not _is_valid_ipv4(target):
        return None
    iphlp = _configure_icmp_dll()
    if iphlp is None:
        return None

    handle = None
    try:
        handle = iphlp.IcmpCreateFile()
        if not handle or handle == ctypes.c_void_p(-1).value:
            return None
        addr_bytes = socket.inet_aton(target)
        dest_addr = struct.unpack("=I", addr_bytes)[0]
        reply_size = max(128, ctypes.sizeof(_IcmpEchoReply) + len(_PING_PAYLOAD) + 32)
        reply_buf = ctypes.create_string_buffer(reply_size)
        req_buf = ctypes.create_string_buffer(_PING_PAYLOAD, len(_PING_PAYLOAD))
        count = iphlp.IcmpSendEcho(
            handle,
            wintypes.DWORD(dest_addr),
            req_buf,
            wintypes.WORD(len(_PING_PAYLOAD)),
            None,
            reply_buf,
            wintypes.DWORD(reply_size),
            wintypes.DWORD(max(100, int(timeout_ms))),
        )
        if count == 0:
            return None
        reply = _IcmpEchoReply.from_buffer_copy(reply_buf)
        if int(reply.Status) != _IP_SUCCESS:
            return None
        return float(reply.RoundTripTime)
    except Exception:
        return None
    finally:
        if handle and handle != ctypes.c_void_p(-1).value:
            try:
                iphlp.IcmpCloseHandle(handle)
            except Exception:
                pass


def _window_stats(samples: Sequence[float | None]) -> tuple[float, float | None, float | None]:
    """Return (loss_pct, avg_ms, jitter_ms) for a rolling sequence of RTT samples."""
    total = len(samples)
    if total == 0:
        return 0.0, None, None
    valid = [float(x) for x in samples if x is not None]
    loss_pct = round(((total - len(valid)) / total) * 100.0, 1)
    if not valid:
        return loss_pct, None, None
    avg_ms = round(sum(valid) / len(valid), 1)
    if len(valid) < 2:
        jitter_ms = 0.0
    else:
        diffs = [abs(valid[i] - valid[i - 1]) for i in range(1, len(valid))]
        jitter_ms = round(sum(diffs) / len(diffs), 1)
    return loss_pct, avg_ms, jitter_ms


def diagnose_ping_quality(
    gateway_ip: str,
    gw_loss_pct: float,
    gw_avg_ms: float | None,
    gw_jitter_ms: float | None,
    net_loss_pct: float,
    net_avg_ms: float | None,
    net_jitter_ms: float | None,
) -> str:
    """Classify ping health into 'stable' | 'local_network_issue' | 'isp_issue' | 'offline'."""
    has_gw = bool((gateway_ip or "").strip())

    if not has_gw:
        if net_loss_pct >= 80.0:
            return "offline"
        if net_loss_pct >= 10.0 or (net_avg_ms is not None and net_avg_ms >= 120.0) or (
            net_jitter_ms is not None and net_jitter_ms >= 30.0
        ):
            return "isp_issue"
        return "stable"

    if gw_loss_pct >= 80.0 and net_loss_pct >= 80.0:
        return "offline"

    # Some routers block ICMP echo while forwarding internet traffic cleanly.
    if gw_loss_pct >= 90.0 and net_loss_pct < 5.0 and (net_avg_ms is not None and net_avg_ms < 60.0):
        return "stable"

    if (
        gw_loss_pct >= 10.0
        or (gw_avg_ms is not None and gw_avg_ms >= 25.0)
        or (gw_jitter_ms is not None and gw_jitter_ms >= 15.0)
    ):
        return "local_network_issue"

    if (
        net_loss_pct >= 10.0
        or (net_avg_ms is not None and net_avg_ms >= 120.0)
        or (net_jitter_ms is not None and net_jitter_ms >= 30.0)
    ):
        return "isp_issue"

    return "stable"


def compute_ping_stats(
    gateway_history: Sequence[float | None],
    internet_history: Sequence[float | None],
    gateway_ip: str = "",
    internet_ip: str = "1.1.1.1",
    timestamp: float | None = None,
) -> PingSample:
    """Build a PingSample with rolling loss, average, jitter, and root-cause diagnosis."""
    gw_loss, gw_avg, gw_jitter = _window_stats(gateway_history)
    net_loss, net_avg, net_jitter = _window_stats(internet_history)
    diagnosis = diagnose_ping_quality(
        gateway_ip=gateway_ip,
        gw_loss_pct=gw_loss,
        gw_avg_ms=gw_avg,
        gw_jitter_ms=gw_jitter,
        net_loss_pct=net_loss,
        net_avg_ms=net_avg,
        net_jitter_ms=net_jitter,
    )
    gw_last = gateway_history[-1] if gateway_history else None
    net_last = internet_history[-1] if internet_history else None
    return PingSample(
        timestamp=time.time() if timestamp is None else float(timestamp),
        gateway_ip=gateway_ip,
        internet_ip=internet_ip,
        gateway_rtt_ms=None if gw_last is None else round(float(gw_last), 1),
        internet_rtt_ms=None if net_last is None else round(float(net_last), 1),
        gateway_loss_pct=gw_loss,
        internet_loss_pct=net_loss,
        gateway_jitter_ms=gw_jitter,
        internet_jitter_ms=net_jitter,
        gateway_avg_ms=gw_avg,
        internet_avg_ms=net_avg,
        diagnosis=diagnosis,
        sample_count=max(len(gateway_history), len(internet_history)),
    )


def detect_default_gateway_ip() -> str:
    """Detect the primary IPv4 default gateway cleanly via PowerShell/CIM."""
    if sys.platform != "win32":
        return ""
    script = (
        "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
        "Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1 -Property NextHop; "
        "if ($r) { @{ gateway = [string]$r.NextHop } | ConvertTo-Json -Compress }"
    )
    try:
        rows = run_powershell_json(script, timeout=10)
        if rows:
            gw = str(rows[0].get("gateway") or "").strip()
            if _is_valid_ipv4(gw):
                return gw
    except Exception:
        pass
    return ""


# ---------------------------------------------------------------------------
# Live scanners
# ---------------------------------------------------------------------------


def _scan_network_adapters() -> list[NetworkAdapterInfo]:
    if sys.platform != "win32":
        return []
    script = r"""
$routes = @{}
try {
    Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
      Sort-Object RouteMetric, InterfaceMetric |
      ForEach-Object {
          if (-not $routes.ContainsKey($_.InterfaceIndex)) {
              $routes[$_.InterfaceIndex] = [string]$_.NextHop
          }
      }
} catch {}

$out = @()
$adapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
if ($adapters.Count -eq 0) {
    $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.Virtual -ne $true })
}
foreach ($a in $adapters) {
    $props = @()
    try {
        $adv = Get-NetAdapterAdvancedProperty -Name $a.Name -ErrorAction SilentlyContinue
        foreach ($p in $adv) {
            $props += @{
                DisplayName = [string]$p.DisplayName
                RegistryKeyword = [string]$p.RegistryKeyword
                DisplayValue = [string]$p.DisplayValue
                RegistryValue = ($p.RegistryValue -join ',')
            }
        }
    } catch {}
    $gw = ''
    if ($routes.ContainsKey($a.ifIndex)) { $gw = $routes[$a.ifIndex] }
    $out += @{
        Name = [string]$a.Name
        Description = [string]$a.InterfaceDescription
        MediaType = [string]$a.PhysicalMediaType
        LinkSpeed = [string]$a.LinkSpeed
        Status = [string]$a.Status
        DefaultGateway = $gw
        AdvancedProperties = $props
    }
}
$out | ConvertTo-Json -Depth 4 -Compress
"""
    try:
        rows = run_powershell_json(script, timeout=20)
    except Exception:
        return []

    adapters: list[NetworkAdapterInfo] = []
    for row in rows:
        name = str(row.get("Name") or "").strip()
        desc = str(row.get("Description") or "").strip()
        media_raw = str(row.get("MediaType") or "").strip()
        gw = str(row.get("DefaultGateway") or "").strip()
        if not _is_valid_ipv4(gw):
            gw = ""
        adv = row.get("AdvancedProperties") or []
        if isinstance(adv, dict):
            adv = [adv]
        eee, power_save, matched = extract_adapter_power_flags(adv)
        adapters.append(
            NetworkAdapterInfo(
                name=name,
                description=desc,
                media_type=classify_adapter_media(name, desc, media_raw),
                link_speed_mbps=parse_link_speed_mbps(row.get("LinkSpeed")),
                default_gateway=gw,
                status=str(row.get("Status") or "").strip(),
                eee_status=eee,
                power_saving_status=power_save,
                raw_power_properties=matched,
            )
        )

    # Prefer adapters with a default gateway, then ethernet/wifi
    adapters.sort(key=lambda a: (0 if a.default_gateway else 1, 0 if a.media_type in ("ethernet", "wifi") else 1))
    return adapters


def _scan_network_reset_events(days: int = 30) -> list[NetworkResetEvent]:
    if sys.platform != "win32":
        return []
    safe_days = max(1, min(int(days), 365))
    ids_csv = ", ".join(str(i) for i in _NETWORK_RESET_EVENT_IDS)
    script = rf"""
$start = (Get-Date).AddDays(-{safe_days})
$events = @()
$queries = @(
    @{{ LogName='System'; Id=@({ids_csv}); StartTime=$start }},
    @{{ LogName='Microsoft-Windows-WLAN-AutoConfig/Operational'; Id=@(8002, 8003, 11002, 11004, 12011); StartTime=$start }}
)
foreach ($q in $queries) {{
    try {{
        $batch = Get-WinEvent -FilterHashtable $q -MaxEvents 120 -ErrorAction SilentlyContinue
        foreach ($e in $batch) {{
            if ($q.LogName -eq 'System') {{
                $prov = ([string]$e.ProviderName).ToLowerInvariant()
                $isNet = (
                    $e.Id -in @(5002, 5005, 10400) -or
                    $prov -match 'ndis|e1d|e1i|e1r|igc|rt640|rtux|rtw|netwtw|bcmdhd|athw|mtkwl|qcamain|wlan|wifi|lan|ethernet'
                )
                if (-not $isNet) {{ continue }}
            }}
            $msg = ([string]$e.Message) -replace "\r?\n", " "
            if ($msg.Length -gt 320) {{ $msg = $msg.Substring(0, 320) }}
            $events += @{{
                TimeCreated = $e.TimeCreated.ToString('o')
                Id = [int]$e.Id
                ProviderName = [string]$e.ProviderName
                LogName = [string]$e.LogName
                Message = $msg
            }}
        }}
    }} catch {{}}
}}
$events | Sort-Object TimeCreated -Descending | Select-Object -First 80 | ConvertTo-Json -Depth 3 -Compress
"""
    try:
        rows = run_powershell_json(script, timeout=25)
    except Exception:
        return []

    out: list[NetworkResetEvent] = []
    for row in rows:
        eid = int(row.get("Id") or 0)
        provider = str(row.get("ProviderName") or "").strip()
        msg = str(row.get("Message") or "").strip()
        dt = parse_iso_datetime(row.get("TimeCreated"))
        out.append(
            NetworkResetEvent(
                time_created=dt,
                event_id=eid,
                provider=provider,
                log_name=str(row.get("LogName") or "").strip(),
                adapter_hint=_extract_adapter_hint(provider, msg),
                message=msg,
                severity=_reset_severity(eid),
            )
        )
    return out


def _scan_power_management() -> PowerManagementInfo:
    if sys.platform != "win32":
        return PowerManagementInfo()
    scheme_raw = _run_cmd_text(["powercfg", "/getactivescheme"])
    guid, plan_name = parse_powercfg_active_scheme(scheme_raw)

    sleep_raw = _run_cmd_text(["powercfg", "/a"])
    standby_mode, sleep_states = parse_powercfg_sleep_states(sleep_raw)

    pcie_raw = _run_cmd_text(["powercfg", "/q", "SCHEME_CURRENT", _PCIE_SUBGROUP_GUID, _PCIE_ASPM_GUID])
    pcie_ac, pcie_dc = parse_powercfg_setting_indices(pcie_raw)

    usb_raw = _run_cmd_text(["powercfg", "/q", "SCHEME_CURRENT", _USB_SUBGROUP_GUID, _USB_SELECTIVE_SUSPEND_GUID])
    usb_ac, usb_dc = parse_powercfg_setting_indices(usb_raw)

    return PowerManagementInfo(
        active_plan_name=plan_name,
        active_plan_guid=guid,
        standby_mode=standby_mode,
        supported_sleep_states=sleep_states,
        pcie_aspm_ac=map_pcie_aspm_index(pcie_ac),
        pcie_aspm_dc=map_pcie_aspm_index(pcie_dc),
        usb_selective_suspend_ac=map_usb_suspend_index(usb_ac),
        usb_selective_suspend_dc=map_usb_suspend_index(usb_dc),
        fast_startup_enabled=read_fast_startup_enabled(),
    )


def scan_network_and_power(days: int = 30) -> NetworkPowerReport:
    """Perform a read-only scan of network adapters, reset events, and power management."""
    safe_days = max(1, min(int(days), 365))
    adapters = _scan_network_adapters()
    primary = adapters[0] if adapters else None
    resets = _scan_network_reset_events(days=safe_days)
    power = _scan_power_management()

    now = datetime.now()
    cutoff_7d = now - timedelta(days=7)
    cutoff_30d = now - timedelta(days=30)
    count_7d = 0
    count_30d = 0
    for ev in resets:
        if ev.time_created is None:
            continue
        ev_naive = ev.time_created.replace(tzinfo=None) if ev.time_created.tzinfo else ev.time_created
        if ev_naive >= cutoff_30d:
            count_30d += 1
        if ev_naive >= cutoff_7d:
            count_7d += 1

    return NetworkPowerReport(
        adapters=adapters,
        primary_adapter=primary,
        reset_events=resets,
        reset_count_7d=count_7d,
        reset_count_30d=count_30d,
        power=power,
        scanned_days=safe_days,
        scanned_at=now,
    )


# ---------------------------------------------------------------------------
# Dual-Ping QThread Worker
# ---------------------------------------------------------------------------


class DualPingWorker(QThread):
    """Pings default Gateway + public DNS (1.1.1.1 / 8.8.8.8) every 2s via IcmpSendEcho."""

    sample_ready = pyqtSignal(object)  # PingSample

    def __init__(
        self,
        gateway_ip: str = "",
        internet_targets: Sequence[str] = _PUBLIC_DNS_TARGETS,
        interval_sec: float = 2.0,
        window_size: int = 30,
        timeout_ms: int = 900,
        demo_mode: bool = False,
        parent: Any | None = None,
    ) -> None:
        super().__init__(parent)
        self._gateway_ip = (gateway_ip or "").strip()
        self._internet_targets = tuple(t for t in internet_targets if _is_valid_ipv4(t)) or _PUBLIC_DNS_TARGETS
        self._interval_sec = max(0.5, float(interval_sec))
        self._window_size = max(5, int(window_size))
        self._timeout_ms = max(200, int(timeout_ms))
        self._demo_mode = bool(demo_mode)
        self._stop_flag = False
        self._gw_history: deque[float | None] = deque(maxlen=self._window_size)
        self._net_history: deque[float | None] = deque(maxlen=self._window_size)

    def stop(self) -> None:
        self._stop_flag = True

    def cancel(self) -> None:
        self.stop()

    def _sleep_interruptible(self, seconds: float) -> None:
        end = time.monotonic() + seconds
        while not self._stop_flag and time.monotonic() < end:
            self.msleep(100)

    def run(self) -> None:
        if self._demo_mode:
            tick = 0
            while not self._stop_flag:
                self.sample_ready.emit(generate_demo_ping_sample(tick))
                tick += 1
                self._sleep_interruptible(self._interval_sec)
            return

        gw_ip = self._gateway_ip or detect_default_gateway_ip()
        active_dns = self._internet_targets[0]

        while not self._stop_flag:
            gw_rtt = ping_ipv4_once(gw_ip, timeout_ms=self._timeout_ms) if gw_ip else None
            net_rtt = ping_ipv4_once(active_dns, timeout_ms=self._timeout_ms)
            if net_rtt is None and len(self._internet_targets) > 1:
                fallback = self._internet_targets[1]
                alt_rtt = ping_ipv4_once(fallback, timeout_ms=self._timeout_ms)
                if alt_rtt is not None:
                    active_dns = fallback
                    net_rtt = alt_rtt

            if self._stop_flag:
                break

            self._gw_history.append(gw_rtt)
            self._net_history.append(net_rtt)
            sample = compute_ping_stats(
                gateway_history=list(self._gw_history),
                internet_history=list(self._net_history),
                gateway_ip=gw_ip,
                internet_ip=active_dns,
            )
            self.sample_ready.emit(sample)
            self._sleep_interruptible(self._interval_sec)


# ---------------------------------------------------------------------------
# Demo generators
# ---------------------------------------------------------------------------


def generate_demo_network_power() -> NetworkPowerReport:
    now = datetime.now()
    primary = NetworkAdapterInfo(
        name="Ethernet",
        description="Intel(R) Ethernet Controller (3) I225-V",
        media_type="ethernet",
        link_speed_mbps=2500.0,
        default_gateway="192.168.1.1",
        status="Up",
        eee_status="enabled",
        power_saving_status="enabled",
        raw_power_properties=[
            {"name": "Energy Efficient Ethernet", "keyword": "*EEE", "value": "On", "state": "enabled"},
            {"name": "Reduce Speed On Power Down", "keyword": "*SpeedOnPowerDown", "value": "Enabled", "state": "enabled"},
        ],
    )
    wifi = NetworkAdapterInfo(
        name="Wi-Fi",
        description="Intel(R) Wi-Fi 6E AX211 160MHz",
        media_type="wifi",
        link_speed_mbps=1201.0,
        default_gateway="",
        status="Up",
        eee_status="unsupported",
        power_saving_status="enabled",
        raw_power_properties=[
            {"name": "Roaming Aggressiveness", "keyword": "RoamAggressiveness", "value": "3. Medium", "state": "unknown"},
        ],
    )
    resets = [
        NetworkResetEvent(
            time_created=now - timedelta(hours=14),
            event_id=27,
            provider="e2fnexpress",
            log_name="System",
            adapter_hint="e2fnexpress",
            message="Intel(R) Ethernet Controller I225-V : Network link is disconnected.",
            severity="warning",
        ),
        NetworkResetEvent(
            time_created=now - timedelta(days=3, hours=5),
            event_id=10400,
            provider="Microsoft-Windows-NDIS",
            log_name="System",
            adapter_hint="NDIS",
            message="The network interface has begun resetting. There will be a momentary disruption in network connectivity.",
            severity="warning",
        ),
        NetworkResetEvent(
            time_created=now - timedelta(days=11),
            event_id=5002,
            provider="Netwtw14",
            log_name="System",
            adapter_hint="Netwtw14",
            message="Intel(R) Wi-Fi 6E AX211 160MHz : Has determined that the network adapter is not functioning properly.",
            severity="critical",
        ),
    ]
    power = PowerManagementInfo(
        active_plan_name="Balanced",
        active_plan_guid="381b4222-f694-41f0-9685-ff5bb260df2e",
        standby_mode="s0_modern_standby",
        supported_sleep_states=["S0", "Hibernate", "Fast Startup"],
        pcie_aspm_ac="moderate",
        pcie_aspm_dc="max",
        usb_selective_suspend_ac="enabled",
        usb_selective_suspend_dc="enabled",
        fast_startup_enabled=True,
    )
    return NetworkPowerReport(
        adapters=[primary, wifi],
        primary_adapter=primary,
        reset_events=resets,
        reset_count_7d=2,
        reset_count_30d=3,
        power=power,
        scanned_days=30,
        scanned_at=now,
    )


def generate_demo_ping_sample(tick: int) -> PingSample:
    """Deterministic cycling demo ping sample showing stable -> ISP spike -> recovery."""
    phase = tick % 20
    gw_rtt = 1.0 + (phase % 3) * 0.4
    if phase in (12, 13, 14):
        net_rtt: float | None = 148.0 + (phase - 12) * 18.0
        net_loss = 10.0
        net_jitter = 34.5
        net_avg = 128.4
        diag = "isp_issue"
    elif phase == 15:
        net_rtt = None
        net_loss = 15.0
        net_jitter = 38.0
        net_avg = 132.0
        diag = "isp_issue"
    else:
        net_rtt = 18.2 + (phase % 5) * 1.3
        net_loss = 0.0
        net_jitter = 2.1
        net_avg = 20.4
        diag = "stable"
    return PingSample(
        timestamp=time.time(),
        gateway_ip="192.168.1.1",
        internet_ip="1.1.1.1",
        gateway_rtt_ms=round(gw_rtt, 1),
        internet_rtt_ms=None if net_rtt is None else round(net_rtt, 1),
        gateway_loss_pct=0.0,
        internet_loss_pct=net_loss,
        gateway_jitter_ms=0.6,
        internet_jitter_ms=net_jitter,
        gateway_avg_ms=1.4,
        internet_avg_ms=net_avg,
        diagnosis=diag,
        sample_count=min(30, tick + 1),
    )
