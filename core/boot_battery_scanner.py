"""Windows Boot Performance (Events 100/101), Battery Health, and Wake Source scanner."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from PyQt6.QtCore import QThread, pyqtSignal

from .event_reader import run_powershell_json
from .utils import parse_iso_datetime, subprocess_flags

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover - non-Windows safety
    winreg = None  # type: ignore[assignment]


@dataclass(slots=True)
class BootCulprit:
    name: str
    friendly_name: str
    total_ms: int
    degradation_ms: int


@dataclass(slots=True)
class BootPerformanceInfo:
    boot_time_ms: int = 0
    main_path_ms: int = 0
    post_boot_ms: int = 0
    bios_post_ms: int | None = None
    boot_timestamp: datetime | None = None
    is_degraded: bool = False
    culprits: list[BootCulprit] = field(default_factory=list)
    available: bool = False


def read_bios_post_time_ms() -> int | None:
    """Read UEFI BIOS POST duration (FwPOSTTime, ms) from HKLM via pure winreg without admin."""
    if winreg is None:
        return None
    subkey = r"SYSTEM\CurrentControlSet\Control\Session Manager\Power"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, "FwPOSTTime")
            ms = _to_int(val)
            if ms is not None and 0 < ms < 600_000:
                return ms
    except OSError:
        return None
    return None


@dataclass(slots=True)
class BatteryHealthInfo:
    present: bool = False
    name: str = ""
    design_capacity_mwh: int | None = None
    full_charge_capacity_mwh: int | None = None
    health_pct: int | None = None
    cycle_count: int | None = None
    charge_pct: int | None = None
    is_charging: bool | None = None
    last_wake_summary: str = ""
    wake_timers: list[str] = field(default_factory=list)


@dataclass(slots=True)
class SystemDiagnosticsExtras:
    boot: BootPerformanceInfo = field(default_factory=BootPerformanceInfo)
    battery: BatteryHealthInfo = field(default_factory=BatteryHealthInfo)


def _to_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(str(val).strip())
    except (TypeError, ValueError):
        return None


def _parse_last_wake_output(raw: str) -> str:
    """Extract concise last-wake device/reason summary from powercfg /lastwake output."""
    text = (raw or "").strip()
    if not text:
        return ""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    hits: list[str] = []
    for ln in lines:
        low = ln.lower()
        if any(
            tok in low
            for tok in ("friendly name", "kolay ad", "nombre descriptivo", "description", "açıklama", "type:", "tür:")
        ):
            parts = ln.split(":", 1)
            val = parts[1].strip() if len(parts) == 2 else ln
            if val and val not in hits:
                hits.append(val)
    if hits:
        return " · ".join(hits[:2])
    if any(tok in text.lower() for tok in ("history count - 0", "count - 0", "0")):
        return ""
    return lines[-1][:120] if lines else ""


def _clean_wake_timer_target(text: str) -> str:
    """Turn a raw powercfg timer source line into a concise process/service label."""
    s = re.sub(
        r"^(?:Timer set by|Zamanlayıcı(?:\s+ayarlayan)?|Temporizador(?:\s+establecido\s+por)?)\s*",
        "",
        text.strip(),
        flags=re.IGNORECASE,
    )
    # Strip bracketed markers like [PROCESS] or [SERVICE]
    s = re.sub(r"^\[[^\]]+\]\s*", "", s).strip()
    # Extract trailing basename from NT device paths (\Device\HarddiskVolumeX\...\foo.exe)
    exe_match = re.search(r"([A-Za-z0-9_.\-]+\.exe)", s, re.IGNORECASE)
    svc_match = re.search(r"\(([^()]+)\)", s)
    if exe_match:
        exe = exe_match.group(1)
        if svc_match and svc_match.group(1).strip().lower() != exe.lower():
            return f"{exe} ({svc_match.group(1).strip()})"
        return exe
    if "\\device\\" in s.lower():
        parts = [p for p in re.split(r"[\\/]+", s) if p]
        # Drop leading Device / HarddiskVolumeX tokens
        tail = [p for p in parts if p.lower() != "device" and not p.lower().startswith("harddiskvolume")]
        if tail:
            return tail[-1][:60]
    return s.strip()[:80]


def _clean_wake_reason(text: str) -> str:
    """Extract a short task/reason name from a powercfg Reason/Neden/Razón line."""
    s = re.sub(r"^(?:Reason|Neden|Razón|Motivo)\s*:\s*", "", text.strip(), flags=re.IGNORECASE)
    quoted = re.search(r"'([^']+)'|\"([^\"]+)\"", s)
    if quoted:
        s = (quoted.group(1) or quoted.group(2) or "").strip()
    # Strip leading NT TASK\Microsoft\Windows\ prefix for readability
    s = re.sub(r"^NT TASK\\(?:Microsoft\\Windows\\)?", "", s, flags=re.IGNORECASE).strip()
    parts = [p.strip() for p in s.split("\\") if p.strip()]
    if len(parts) >= 2:
        # Prefer folder\task when concise, else just the folder or task name
        pair = f"{parts[-2]}\\{parts[-1]}"
        return pair if len(pair) <= 46 else parts[-1][:46]
    if parts:
        return parts[0][:46]
    # Remove noisy trailing localized "will wake the computer" fragments
    s = re.split(r"\s+(?:will wake|bilgisayarı uyandır|despertará)\b", s, flags=re.IGNORECASE)[0].strip()
    return s[:46]


def _parse_wake_timers_output(raw: str) -> list[str]:
    """Extract clean, human-readable active wake timer entries from powercfg /waketimers."""
    text = (raw or "").strip()
    if not text:
        return []
    low = text.lower()
    if "no active wake timers" in low or "etkin uyandırma" in low or "no hay temporizadores" in low:
        return []

    timers: list[str] = []
    seen: set[str] = set()
    pending_target: str | None = None

    def _commit(target: str | None, reason: str = "") -> None:
        if not target and not reason:
            return
        if target and reason:
            # Avoid duplicating if reason is already embedded in target
            if reason.lower() in target.lower():
                entry = target
            else:
                entry = f"{target} ({reason})"
        else:
            entry = target or reason
        entry = entry.strip()
        if len(entry) > 110:
            entry = entry[:109].rstrip() + "…"
        key = entry.lower()
        if entry and key not in seen:
            seen.add(key)
            timers.append(entry)

    for ln in text.splitlines():
        clean = ln.strip()
        if not clean:
            continue
        if re.match(r"^(?:Timer set by|Zamanlayıcı|Temporizador)\b", clean, re.IGNORECASE):
            if pending_target is not None:
                _commit(pending_target)
            pending_target = _clean_wake_timer_target(clean)
        elif re.match(r"^(?:Reason|Neden|Razón|Motivo)\s*:", clean, re.IGNORECASE):
            reason = _clean_wake_reason(clean)
            if pending_target is not None:
                _commit(pending_target, reason)
                pending_target = None
            elif reason:
                _commit(None, reason)

    if pending_target is not None:
        _commit(pending_target)
    return timers[:6]


def parse_boot_and_battery_payload(payload: dict[str, Any]) -> SystemDiagnosticsExtras:
    """Pure parser turning PowerShell/powercfg payload into typed diagnostics."""
    extras = SystemDiagnosticsExtras()
    if not isinstance(payload, dict):
        return extras

    # 1) Boot Performance (Events 100 / 101) + optional FwPOSTTime
    boot_raw = payload.get("Boot")
    bios_post_raw = payload.get("BiosPostMs")
    if bios_post_raw is None and isinstance(boot_raw, dict):
        bios_post_raw = boot_raw.get("BiosPostMs")
    bios_ms = _to_int(bios_post_raw)
    bios_post_ms = bios_ms if (bios_ms is not None and 0 < bios_ms < 600_000) else None

    if isinstance(boot_raw, dict):
        total_ms = max(0, _to_int(boot_raw.get("BootTime")) or 0)
        main_ms = max(0, _to_int(boot_raw.get("MainPathBootTime")) or 0)
        post_ms = max(0, _to_int(boot_raw.get("BootPostBootTime")) or 0)
        ts = parse_iso_datetime(boot_raw.get("TimeCreated"))
        is_deg = bool(boot_raw.get("IsDegradation", False))
        extras.boot = BootPerformanceInfo(
            boot_time_ms=total_ms,
            main_path_ms=main_ms,
            post_boot_ms=post_ms,
            bios_post_ms=bios_post_ms,
            boot_timestamp=ts,
            is_degraded=is_deg,
            available=(total_ms > 0),
        )
    else:
        extras.boot.bios_post_ms = bios_post_ms

    culprits_raw = payload.get("Culprits") or []
    if isinstance(culprits_raw, dict):
        culprits_raw = [culprits_raw]
    culprit_map: dict[str, BootCulprit] = {}
    if isinstance(culprits_raw, list):
        for item in culprits_raw:
            if not isinstance(item, dict):
                continue
            name = str(item.get("Name") or "").strip()
            friendly = str(item.get("FriendlyName") or "").strip() or name
            if not name and not friendly:
                continue
            key = (friendly or name).lower()
            tot = max(0, _to_int(item.get("TotalTime")) or 0)
            deg = max(0, _to_int(item.get("DegradationTime")) or 0)
            existing = culprit_map.get(key)
            if existing is None or (deg, tot) > (existing.degradation_ms, existing.total_ms):
                culprit_map[key] = BootCulprit(
                    name=name or friendly,
                    friendly_name=friendly or name,
                    total_ms=tot,
                    degradation_ms=deg,
                )

    sorted_culprits = sorted(
        culprit_map.values(),
        key=lambda c: (-c.degradation_ms, -c.total_ms, c.friendly_name.lower()),
    )[:5]
    extras.boot.culprits = sorted_culprits

    # 2) Battery Health + Wake Sources
    bat_raw = payload.get("Battery")
    bat = BatteryHealthInfo()
    if isinstance(bat_raw, dict) and bool(bat_raw.get("Present", False)):
        bat.present = True
        bat.name = str(bat_raw.get("Name") or "").strip()
        design = _to_int(bat_raw.get("DesignCapacity"))
        full = _to_int(bat_raw.get("FullChargeCapacity"))
        cycles = _to_int(bat_raw.get("CycleCount"))
        charge = _to_int(bat_raw.get("ChargePct"))
        status_code = _to_int(bat_raw.get("BatteryStatus"))

        bat.design_capacity_mwh = design if (design is not None and design > 0) else None
        bat.full_charge_capacity_mwh = full if (full is not None and full > 0) else None
        if bat.design_capacity_mwh and bat.full_charge_capacity_mwh:
            pct = round((bat.full_charge_capacity_mwh / bat.design_capacity_mwh) * 100)
            bat.health_pct = max(0, min(100, int(pct)))
        bat.cycle_count = cycles if (cycles is not None and cycles > 0) else None
        bat.charge_pct = max(0, min(100, charge)) if charge is not None else None
        if status_code is not None:
            bat.is_charging = status_code in (2, 6, 7, 8, 9)

    bat.last_wake_summary = str(payload.get("LastWake") or "").strip()
    raw_timers = payload.get("WakeTimers") or []
    if isinstance(raw_timers, list):
        bat.wake_timers = [str(t).strip() for t in raw_timers if str(t).strip()][:6]
    extras.battery = bat
    return extras


def _run_powercfg(args: list[str], timeout: int = 8) -> str:
    if os.name != "nt":
        return ""
    try:
        proc = subprocess.run(
            ["powercfg.exe", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=subprocess_flags(),
        )
        return (proc.stdout or "").strip()
    except Exception:
        return ""


def scan_boot_and_battery(timeout: int = 20) -> SystemDiagnosticsExtras:
    """Collect Windows Boot Performance (Events 100/101), Battery Health, and Wake Sources."""
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue'; "
        "$res = @{ Boot = $null; Culprits = @(); Battery = @{ Present = $false } }; "
        "try { "
        "  $e100 = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=100} -MaxEvents 1 -ErrorAction SilentlyContinue; "
        "  if ($e100) { "
        "    $xml = [xml]$e100.ToXml(); $ed = @{}; "
        "    foreach ($n in $xml.Event.EventData.Data) { if ($n.Name) { $ed[[string]$n.Name] = [string]$n.'#text' } }; "
        "    $res.Boot = @{ "
        "      BootTime = [int64]($ed['BootTime']); "
        "      MainPathBootTime = [int64]($ed['MainPathBootTime']); "
        "      BootPostBootTime = [int64]($ed['BootPostBootTime']); "
        "      IsDegradation = ([string]$ed['BootIsDegradation'] -eq 'true'); "
        "      TimeCreated = $e100.TimeCreated.ToString('o') "
        "    } "
        "  } "
        "} catch {}; "
        "try { "
        "  $cut = (Get-Date).AddDays(-30); "
        "  $e101 = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=101; StartTime=$cut} -MaxEvents 15 -ErrorAction SilentlyContinue; "
        "  $culps = @(); "
        "  foreach ($ev in $e101) { "
        "    $xml = [xml]$ev.ToXml(); $ed = @{}; "
        "    foreach ($n in $xml.Event.EventData.Data) { if ($n.Name) { $ed[[string]$n.Name] = [string]$n.'#text' } }; "
        "    $culps += @{ "
        "      Name = [string]$ed['Name']; "
        "      FriendlyName = [string]$ed['FriendlyName']; "
        "      TotalTime = [int64]($ed['TotalTime']); "
        "      DegradationTime = [int64]($ed['DegradationTime']) "
        "    } "
        "  }; "
        "  $res.Culprits = @($culps) "
        "} catch {}; "
        "try { "
        "  $wb = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue) | Select-Object -First 1; "
        "  if ($wb) { "
        "    $sd = @(Get-CimInstance -Namespace root/WMI -ClassName BatteryStaticData -ErrorAction SilentlyContinue) | Select-Object -First 1; "
        "    $fc = @(Get-CimInstance -Namespace root/WMI -ClassName BatteryFullChargedCapacity -ErrorAction SilentlyContinue) | Select-Object -First 1; "
        "    $cc = @(Get-CimInstance -Namespace root/WMI -ClassName BatteryCycleCount -ErrorAction SilentlyContinue) | Select-Object -First 1; "
        "    $res.Battery = @{ "
        "      Present = $true; "
        "      Name = [string]$wb.Name; "
        "      ChargePct = [int]$wb.EstimatedChargeRemaining; "
        "      BatteryStatus = [int]$wb.BatteryStatus; "
        "      DesignCapacity = if ($sd) { [int64]$sd.DesignedCapacity } else { 0 }; "
        "      FullChargeCapacity = if ($fc) { [int64]$fc.FullChargedCapacity } else { 0 }; "
        "      CycleCount = if ($cc) { [int]$cc.CycleCount } else { 0 } "
        "    } "
        "  } "
        "} catch {}; "
        "$res | ConvertTo-Json -Depth 4 -Compress"
    )
    payload: dict[str, Any] = {}
    try:
        rows = run_powershell_json(ps_script, timeout=timeout)
        if rows and isinstance(rows[0], dict):
            payload = rows[0]
    except Exception:
        payload = {}

    last_wake = _parse_last_wake_output(_run_powercfg(["/lastwake"]))
    wake_timers = _parse_wake_timers_output(_run_powercfg(["/waketimers"]))
    payload["LastWake"] = last_wake
    payload["WakeTimers"] = wake_timers
    payload["BiosPostMs"] = read_bios_post_time_ms()
    return parse_boot_and_battery_payload(payload)


def generate_demo_boot_and_battery() -> SystemDiagnosticsExtras:
    """Return realistic simulated Boot Performance & Battery Health data for Demo Mode."""
    return SystemDiagnosticsExtras(
        boot=BootPerformanceInfo(
            boot_time_ms=34200,
            main_path_ms=14800,
            post_boot_ms=19400,
            bios_post_ms=8900,
            boot_timestamp=datetime.now() - timedelta(hours=3),
            is_degraded=True,
            available=True,
            culprits=[
                BootCulprit("Discord.exe", "Discord Startup", 6400, 3200),
                BootCulprit("LGHUB.exe", "Logitech G HUB", 4800, 2100),
                BootCulprit("Steam.exe", "Steam Client", 3900, 1400),
            ],
        ),
        battery=BatteryHealthInfo(
            present=True,
            name="L20M4PC1",
            design_capacity_mwh=80000,
            full_charge_capacity_mwh=69600,
            health_pct=87,
            cycle_count=184,
            charge_pct=92,
            is_charging=True,
            last_wake_summary="USB Root Hub (USB 3.0)",
            wake_timers=["Timer set by Windows Update Medic Service"],
        ),
    )


class BootBatteryScanWorker(QThread):
    """Non-blocking worker fetching boot performance, battery health, and wake sources."""

    finished_ok = pyqtSignal(object)

    def __init__(self, demo_mode: bool = False, parent=None) -> None:
        super().__init__(parent)
        self.demo_mode = bool(demo_mode)

    def run(self) -> None:
        if self.demo_mode:
            self.finished_ok.emit(generate_demo_boot_and_battery())
            return
        try:
            res = scan_boot_and_battery()
        except Exception:
            res = SystemDiagnosticsExtras()
        self.finished_ok.emit(res)
