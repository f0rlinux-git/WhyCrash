"""Driverless LatencyMon-Lite stutter monitor, gaming pitfalls scanner, Black Box ring buffer,
and App Crash Module Detective.

Zero shell=True, zero kernel drivers, 100% read-only diagnostics.
Uses language-independent PDH English counters (pdh.dll), NtQueryTimerResolution (ntdll.dll),
pure Win32 process delta tracking, winreg, CIM, and Event Log queries.
"""

from __future__ import annotations

import collections
import ctypes
import math
import os
import re
import sys
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import PureWindowsPath
from typing import Any, Sequence

from .event_reader import run_powershell_json
from .utils import parse_iso_datetime

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover - non-Windows safety
    winreg = None  # type: ignore[assignment]


_PDH_FMT_DOUBLE = 0x00000200
_PDH_ERROR_SUCCESS = 0
_TH32CS_SNAPPROCESS = 0x00000002
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class StutterSample:
    timestamp: float = 0.0
    dpc_pct: float | None = None
    interrupt_pct: float | None = None
    hard_page_faults_per_sec: float | None = None
    timer_min_ms: float | None = None
    timer_max_ms: float | None = None
    timer_current_ms: float | None = None
    cpu_pct: float | None = None
    ram_pct: float | None = None
    top_process: str = ""
    top_process_cpu_pct: float | None = None
    source: str = "PDH"  # "PDH" | "DEMO" | ""


@dataclass(slots=True)
class GamingStabilityInfo:
    ram_stick_count: int = 0
    ram_channel_mode: str = "unknown"  # "single" | "dual" | "quad" | "unknown"
    ram_channel_warning: bool = False
    ram_slots: list[str] = field(default_factory=list)
    ram_banks: list[str] = field(default_factory=list)
    mpo_status: str = "unknown"  # "enabled" | "disabled" | "unknown"
    mpo_overlay_test_mode: int | None = None
    tdr_delay: int | None = None
    tdr_level: int | None = None
    tdr_customized: bool = False
    rebar_status: str = "unknown"  # "enabled" | "disabled" | "unknown"
    thermal_throttle_count_7d: int = 0
    thermal_throttle_count_30d: int = 0
    last_throttle_time: datetime | None = None
    scanned_days: int = 30
    warnings: list[str] = field(default_factory=list)


@dataclass(slots=True)
class BlackBoxSample:
    timestamp: float = 0.0
    cpu_pct: float | None = None
    ram_pct: float | None = None
    dpc_pct: float | None = None
    interrupt_pct: float | None = None
    hard_page_faults_per_sec: float | None = None
    timer_current_ms: float | None = None
    gateway_rtt_ms: float | None = None
    internet_rtt_ms: float | None = None
    top_process: str = ""
    top_process_cpu_pct: float | None = None


@dataclass(slots=True)
class BlackBoxSnapshot:
    snapshot_id: str = ""
    captured_at: float = 0.0
    trigger_title: str = ""
    trigger_module: str = ""
    detail: str = ""
    samples: list[BlackBoxSample] = field(default_factory=list)
    peak_cpu_pct: float | None = None
    peak_ram_pct: float | None = None
    peak_dpc_pct: float | None = None
    peak_interrupt_pct: float | None = None
    peak_hard_faults: float | None = None
    peak_gateway_rtt_ms: float | None = None
    peak_internet_rtt_ms: float | None = None


@dataclass(slots=True)
class ModuleDiagnosis:
    module_name: str = ""
    exception_code: str = ""
    app_name: str = ""
    category: str = "unknown"
    severity: str = "info"  # "critical" | "warning" | "info"
    title_key: str = ""
    tip_key: str = ""
    summary_en: str = ""
    summary_tr: str = ""
    summary_es: str = ""
    tip_en: str = ""
    tip_tr: str = ""
    tip_es: str = ""
    app_center_winget_id: str | None = None
    matched_by: str = "fallback"  # "module" | "exception" | "module+exception" | "fallback"


# ---------------------------------------------------------------------------
# Win32 structs for PDH, CPU/RAM & Top Process Spike
# ---------------------------------------------------------------------------


class _PdhCounterValueUnion(ctypes.Union):
    _fields_ = [
        ("longValue", ctypes.c_long),
        ("doubleValue", ctypes.c_double),
        ("largeValue", ctypes.c_longlong),
        ("ansiStringValue", ctypes.c_char_p),
        ("wideStringValue", ctypes.c_wchar_p),
    ]


class _PdhFmtCounterValue(ctypes.Structure):
    _fields_ = [
        ("CStatus", wintypes.DWORD),
        ("value", _PdhCounterValueUnion),
    ]


class _FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    ]

    def to_int(self) -> int:
        return (int(self.dwHighDateTime) << 32) | int(self.dwLowDateTime)


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def _read_memory_pct() -> float | None:
    if sys.platform != "win32":
        return None
    try:
        mem = _MEMORYSTATUSEX()
        mem.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
            return float(mem.dwMemoryLoad)
    except Exception:
        return None
    return None


def query_timer_resolution() -> tuple[float | None, float | None, float | None]:
    """Query Windows system timer resolution via ntdll.NtQueryTimerResolution.

    Returns (min_ms, max_ms, current_ms) where min_ms is finest (e.g. 0.50 ms),
    max_ms is coarsest (e.g. 15.62 ms), and current_ms is the active interval.
    """
    if sys.platform != "win32":
        return None, None, None
    try:
        ntdll = ctypes.windll.ntdll
        ntdll.NtQueryTimerResolution.argtypes = [
            ctypes.POINTER(wintypes.ULONG),
            ctypes.POINTER(wintypes.ULONG),
            ctypes.POINTER(wintypes.ULONG),
        ]
        ntdll.NtQueryTimerResolution.restype = ctypes.c_long
        coarsest = wintypes.ULONG(0)  # Windows "MaximumResolution" (largest 100ns value)
        finest = wintypes.ULONG(0)    # Windows "MinimumResolution" (smallest 100ns value)
        current = wintypes.ULONG(0)
        status = ntdll.NtQueryTimerResolution(
            ctypes.byref(coarsest),
            ctypes.byref(finest),
            ctypes.byref(current),
        )
        if status != 0:
            return None, None, None
        return (
            round(finest.value / 10_000.0, 2),
            round(coarsest.value / 10_000.0, 2),
            round(current.value / 10_000.0, 2),
        )
    except Exception:
        return None, None, None


class _TopProcessTracker:
    """Lightweight Win32 Toolhelp32 + GetProcessTimes delta tracker (zero admin, zero PS)."""

    def __init__(self) -> None:
        self._prev_times: dict[int, tuple[int, str]] = {}
        self._prev_wall: float = 0.0
        self._cpu_count = max(1, os.cpu_count() or 1)

    def sample(self) -> tuple[str, float | None]:
        if sys.platform != "win32":
            return "", None
        try:
            k32 = ctypes.windll.kernel32
            k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
            k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
            k32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
            k32.Process32FirstW.restype = wintypes.BOOL
            k32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
            k32.Process32NextW.restype = wintypes.BOOL
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.GetProcessTimes.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
            ]
            k32.GetProcessTimes.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = wintypes.BOOL
        except Exception:
            return "", None

        snap = k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
        if not snap or snap == _INVALID_HANDLE_VALUE:
            return "", None

        now = time.monotonic()
        curr: dict[int, tuple[int, str]] = {}
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)

        try:
            ok = k32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                pid = int(entry.th32ProcessID)
                name = str(entry.szExeFile or "").strip()
                if pid > 4 and name:
                    hproc = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                    if hproc:
                        try:
                            ct, et, kt, ut = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
                            if k32.GetProcessTimes(hproc, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                                total_100ns = kt.to_int() + ut.to_int()
                                curr[pid] = (total_100ns, name)
                        finally:
                            k32.CloseHandle(hproc)
                ok = k32.Process32NextW(snap, ctypes.byref(entry))
        except Exception:
            pass
        finally:
            try:
                k32.CloseHandle(snap)
            except Exception:
                pass

        dt = now - self._prev_wall
        prev = self._prev_times
        self._prev_times = curr
        self._prev_wall = now

        if not prev or dt <= 0.1:
            return "", None

        denom_100ns = dt * 10_000_000.0 * self._cpu_count
        best_name = ""
        best_pct = 0.0
        for pid, (total_now, name) in curr.items():
            old = prev.get(pid)
            if old is None:
                continue
            delta = total_now - old[0]
            if delta > 0:
                pct = (delta / denom_100ns) * 100.0
                if pct > best_pct:
                    best_pct = pct
                    best_name = name

        if not best_name:
            return "", None
        return best_name, round(min(100.0, best_pct), 1)


_DEFAULT_PROC_TRACKER = _TopProcessTracker()


def get_top_process_spike() -> tuple[str, float | None]:
    """Return (process_exe, approx_cpu_pct) of the top user-mode CPU spike since last call."""
    return _DEFAULT_PROC_TRACKER.sample()


class StutterTelemetryReader:
    """Driverless LatencyMon-Lite PDH counter reader using PdhAddEnglishCounterW."""

    def __init__(self) -> None:
        self._pdh: Any | None = None
        self._query = ctypes.c_void_p()
        self._dpc_counter = ctypes.c_void_p()
        self._int_counter = ctypes.c_void_p()
        self._fault_counter = ctypes.c_void_p()
        self._prev_cpu: tuple[int, int, int] | None = None
        self._active = False
        self._proc_tracker = _TopProcessTracker()
        self._open_pdh()

    def _open_pdh(self) -> None:
        if sys.platform != "win32":
            return
        try:
            pdh = ctypes.windll.pdh
            pdh.PdhOpenQueryW.argtypes = [wintypes.LPCWSTR, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
            pdh.PdhOpenQueryW.restype = ctypes.c_long
            pdh.PdhAddEnglishCounterW.argtypes = [
                ctypes.c_void_p,
                wintypes.LPCWSTR,
                ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            pdh.PdhAddEnglishCounterW.restype = ctypes.c_long
            pdh.PdhCollectQueryData.argtypes = [ctypes.c_void_p]
            pdh.PdhCollectQueryData.restype = ctypes.c_long
            pdh.PdhGetFormattedCounterValue.argtypes = [
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(_PdhFmtCounterValue),
            ]
            pdh.PdhGetFormattedCounterValue.restype = ctypes.c_long
            pdh.PdhCloseQuery.argtypes = [ctypes.c_void_p]
            pdh.PdhCloseQuery.restype = ctypes.c_long

            if pdh.PdhOpenQueryW(None, 0, ctypes.byref(self._query)) != _PDH_ERROR_SUCCESS:
                return

            rc_dpc = pdh.PdhAddEnglishCounterW(
                self._query, r"\Processor(_Total)\% DPC Time", 0, ctypes.byref(self._dpc_counter)
            )
            rc_int = pdh.PdhAddEnglishCounterW(
                self._query, r"\Processor(_Total)\% Interrupt Time", 0, ctypes.byref(self._int_counter)
            )
            rc_flt = pdh.PdhAddEnglishCounterW(
                self._query, r"\Memory\Pages Input/sec", 0, ctypes.byref(self._fault_counter)
            )
            if rc_dpc != _PDH_ERROR_SUCCESS:
                self._dpc_counter = ctypes.c_void_p()
            if rc_int != _PDH_ERROR_SUCCESS:
                self._int_counter = ctypes.c_void_p()
            if rc_flt != _PDH_ERROR_SUCCESS:
                self._fault_counter = ctypes.c_void_p()

            if not (self._dpc_counter.value or self._int_counter.value or self._fault_counter.value):
                pdh.PdhCloseQuery(self._query)
                self._query = ctypes.c_void_p()
                return

            self._pdh = pdh
            pdh.PdhCollectQueryData(self._query)
            self._active = True
        except Exception:
            self.close()

    @property
    def active(self) -> bool:
        return self._active

    def _read_double(self, counter: ctypes.c_void_p, max_val: float | None = None) -> float | None:
        if not self._active or self._pdh is None or not counter.value:
            return None
        try:
            ctype = wintypes.DWORD(0)
            fmt = _PdhFmtCounterValue()
            rc = self._pdh.PdhGetFormattedCounterValue(
                counter, _PDH_FMT_DOUBLE, ctypes.byref(ctype), ctypes.byref(fmt)
            )
            if rc != _PDH_ERROR_SUCCESS or fmt.CStatus not in (0, 1):
                return None
            val = float(fmt.value.doubleValue)
            if not math.isfinite(val) or val < 0:
                return None
            if max_val is not None:
                val = min(max_val, val)
            return round(val, 2)
        except Exception:
            return None

    def _read_cpu_pct(self) -> float | None:
        if sys.platform != "win32":
            return None
        try:
            idle, kernel, user = _FILETIME(), _FILETIME(), _FILETIME()
            if not ctypes.windll.kernel32.GetSystemTimes(
                ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
            ):
                return None
            curr = (idle.to_int(), kernel.to_int(), user.to_int())
            prev = self._prev_cpu
            self._prev_cpu = curr
            if prev is None:
                return None
            d_idle = curr[0] - prev[0]
            d_total = (curr[1] - prev[1]) + (curr[2] - prev[2])
            if d_total <= 0:
                return None
            pct = max(0.0, min(100.0, (1.0 - (d_idle / d_total)) * 100.0))
            return round(pct, 1)
        except Exception:
            return None

    def sample(self, include_top_process: bool = True) -> StutterSample:
        dpc = intr = faults = None
        if self._active and self._pdh is not None:
            try:
                if self._pdh.PdhCollectQueryData(self._query) == _PDH_ERROR_SUCCESS:
                    dpc = self._read_double(self._dpc_counter, max_val=100.0)
                    intr = self._read_double(self._int_counter, max_val=100.0)
                    faults = self._read_double(self._fault_counter)
            except Exception:
                pass
        t_min, t_max, t_cur = query_timer_resolution()
        top_name, top_pct = self._proc_tracker.sample() if include_top_process else ("", None)
        return StutterSample(
            timestamp=time.time(),
            dpc_pct=dpc,
            interrupt_pct=intr,
            hard_page_faults_per_sec=faults,
            timer_min_ms=t_min,
            timer_max_ms=t_max,
            timer_current_ms=t_cur,
            cpu_pct=self._read_cpu_pct(),
            ram_pct=_read_memory_pct(),
            top_process=top_name,
            top_process_cpu_pct=top_pct,
            source="PDH" if self._active else "",
        )

    def close(self) -> None:
        if self._pdh is not None and self._query.value:
            try:
                self._pdh.PdhCloseQuery(self._query)
            except Exception:
                pass
        self._query = ctypes.c_void_p()
        self._dpc_counter = ctypes.c_void_p()
        self._int_counter = ctypes.c_void_p()
        self._fault_counter = ctypes.c_void_p()
        self._pdh = None
        self._active = False

    def __enter__(self) -> "StutterTelemetryReader":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Gaming & Stability Pitfalls scanner
# ---------------------------------------------------------------------------


_CHAN_PATTERNS = (
    re.compile(r"(?:channel|ch|kanal)\s*[-_]?\s*([A-D])\b", re.IGNORECASE),
    re.compile(r"\bDIMM[_\-\s]*([A-D])\s*[0-9]\b", re.IGNORECASE),
    re.compile(r"\b([A-D])[0-9]\b"),
)


def _extract_channel_token(text: str) -> str:
    raw = (text or "").strip()
    if not raw:
        return ""
    for pat in _CHAN_PATTERNS:
        m = pat.search(raw)
        if m:
            return m.group(1).upper()
    return ""


def infer_ram_channel_mode(sticks: Sequence[dict[str, Any]]) -> tuple[str, bool, list[str], list[str]]:
    """Infer RAM channel mode ('single' | 'dual' | 'quad' | 'unknown') and warning flag.

    Returns (channel_mode, warning_flag, slot_labels, bank_labels).
    """
    slots: list[str] = []
    banks: list[str] = []
    detected_channels: set[str] = set()

    for stick in sticks:
        if not isinstance(stick, dict):
            continue
        loc = str(stick.get("DeviceLocator") or "").strip()
        bank = str(stick.get("BankLabel") or "").strip()
        if loc:
            slots.append(loc)
        if bank:
            banks.append(bank)
        ch = _extract_channel_token(loc) or _extract_channel_token(bank)
        if ch:
            detected_channels.add(ch)

    count = len(sticks)
    if count == 0:
        return "unknown", False, slots, banks
    if count == 1:
        return "single", True, slots, banks

    if detected_channels:
        distinct = len(detected_channels)
        if distinct == 1:
            return "single", True, slots, banks
        if distinct >= 4:
            return "quad", False, slots, banks
        return "dual", False, slots, banks

    # Fallback: check distinct bank labels
    distinct_banks = {b.upper() for b in banks if b}
    if len(distinct_banks) >= 4:
        return "quad", False, slots, banks
    if len(distinct_banks) >= 2:
        return "dual", False, slots, banks
    if count >= 4:
        return "quad", False, slots, banks
    if count == 2:
        return "dual", False, slots, banks
    return "unknown", False, slots, banks


def parse_mpo_overlay_test_mode(value: Any) -> tuple[str, int | None]:
    """Interpret HKLM\\SOFTWARE\\Microsoft\\Windows\\Dwm\\OverlayTestMode.

    5 = disabled, absent/0 = enabled, other int = unknown/custom.
    """
    if value is None:
        return "enabled", None
    try:
        iv = int(value)
    except (TypeError, ValueError):
        return "unknown", None
    if iv == 5:
        return "disabled", iv
    if iv == 0:
        return "enabled", iv
    return "unknown", iv


def _read_reg_dword(subkey: str, name: str) -> int | None:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return int(val)
    except Exception:
        return None


def _read_mpo_status() -> tuple[str, int | None]:
    val = _read_reg_dword(r"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode")
    return parse_mpo_overlay_test_mode(val)


def _read_tdr_settings() -> tuple[int | None, int | None, bool]:
    subkey = r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers"
    delay = _read_reg_dword(subkey, "TdrDelay")
    level = _read_reg_dword(subkey, "TdrLevel")
    customized = (delay is not None and delay != 2) or (level is not None and level != 3)
    return delay, level, customized


def _scan_thermal_throttle_events(days: int = 30) -> tuple[int, int, datetime | None]:
    if sys.platform != "win32":
        return 0, 0, None
    safe_days = max(1, min(int(days), 365))
    script = rf"""
$start = (Get-Date).AddDays(-{safe_days})
try {{
    Get-WinEvent -FilterHashtable @{{
        LogName='System'
        ProviderName='Microsoft-Windows-Kernel-Processor-Power'
        Id=37
        StartTime=$start
    }} -MaxEvents 200 -ErrorAction SilentlyContinue |
    Select-Object @{{n='TimeCreated';e={{$_.TimeCreated.ToString('o')}}}} |
    ConvertTo-Json -Compress
}} catch {{}}
"""
    try:
        rows = run_powershell_json(script, timeout=18)
    except Exception:
        return 0, 0, None
    now = datetime.now()
    cutoff_7d = now - timedelta(days=7)
    cutoff_30d = now - timedelta(days=30)
    c7 = 0
    c30 = 0
    latest: datetime | None = None
    for row in rows:
        dt = parse_iso_datetime(row.get("TimeCreated"))
        if dt is None:
            continue
        dt_naive = dt.replace(tzinfo=None) if dt.tzinfo else dt
        if dt_naive >= cutoff_30d:
            c30 += 1
        if dt_naive >= cutoff_7d:
            c7 += 1
        if latest is None or dt > latest:
            latest = dt
    return c7, c30, latest


def _scan_ram_sticks() -> list[dict[str, Any]]:
    if sys.platform != "win32":
        return []
    script = (
        "Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue | "
        "Select-Object DeviceLocator, BankLabel, Capacity, ConfiguredClockSpeed | "
        "ConvertTo-Json -Compress"
    )
    try:
        return run_powershell_json(script, timeout=15)
    except Exception:
        return []


def _check_rebar_non_admin() -> str:
    """Safe non-admin Resizable BAR check. Returns 'unknown' when not definitively readable."""
    # Standard Windows non-admin APIs/WMI do not expose Resizable BAR state reliably
    # across NVIDIA/AMD/Intel without vendor APIs or admin PCI config space access.
    return "unknown"


def scan_gaming_stability(days: int = 30) -> GamingStabilityInfo:
    """Scan RAM channel mode, MPO, GPU TDR, ReBAR (honest fallback), and Event 37 throttling."""
    safe_days = max(1, min(int(days), 365))
    sticks = _scan_ram_sticks()
    ch_mode, ch_warn, slots, banks = infer_ram_channel_mode(sticks)
    mpo_status, mpo_val = _read_mpo_status()
    tdr_delay, tdr_level, tdr_custom = _read_tdr_settings()
    rebar = _check_rebar_non_admin()
    th7, th30, last_th = _scan_thermal_throttle_events(days=safe_days)

    warnings: list[str] = []
    if ch_warn:
        warnings.append("single_channel_ram" if len(sticks) <= 1 else "same_channel_ram")
    if tdr_level == 0:
        warnings.append("tdr_disabled")
    if th7 > 0:
        warnings.append("cpu_thermal_throttling")

    return GamingStabilityInfo(
        ram_stick_count=len(sticks),
        ram_channel_mode=ch_mode,
        ram_channel_warning=ch_warn,
        ram_slots=slots,
        ram_banks=banks,
        mpo_status=mpo_status,
        mpo_overlay_test_mode=mpo_val,
        tdr_delay=tdr_delay,
        tdr_level=tdr_level,
        tdr_customized=tdr_custom,
        rebar_status=rebar,
        thermal_throttle_count_7d=th7,
        thermal_throttle_count_30d=th30,
        last_throttle_time=last_th,
        scanned_days=safe_days,
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# Black Box 60-second in-memory ring buffer
# ---------------------------------------------------------------------------


def _peak(values: Sequence[float | None]) -> float | None:
    valid = [float(v) for v in values if v is not None]
    return round(max(valid), 2) if valid else None


class BlackBoxRecorder:
    """Zero-disk-write 60-second rolling telemetry ring buffer (30 x 2s samples)."""

    def __init__(self, max_samples: int = 30, max_snapshots: int = 5) -> None:
        self._max_samples = max(5, int(max_samples))
        self._max_snapshots = max(1, int(max_snapshots))
        self.buffer: collections.deque[BlackBoxSample] = collections.deque(maxlen=self._max_samples)
        self.snapshots: collections.deque[BlackBoxSnapshot] = collections.deque(maxlen=self._max_snapshots)
        self._seq = 0

    def record(self, sample: BlackBoxSample) -> None:
        self.buffer.append(sample)

    def get_buffer(self) -> list[BlackBoxSample]:
        return list(self.buffer)

    def get_snapshots(self) -> list[BlackBoxSnapshot]:
        return list(self.snapshots)

    def clear(self) -> None:
        self.buffer.clear()

    def freeze_snapshot(
        self,
        trigger_title: str,
        trigger_module: str = "",
        detail: str = "",
    ) -> BlackBoxSnapshot:
        self._seq += 1
        captured = list(self.buffer)
        snap = BlackBoxSnapshot(
            snapshot_id=f"bb-{self._seq:03d}-{int(time.time())}",
            captured_at=time.time(),
            trigger_title=(trigger_title or "Incident").strip(),
            trigger_module=(trigger_module or "").strip(),
            detail=(detail or "").strip(),
            samples=captured,
            peak_cpu_pct=_peak([s.cpu_pct for s in captured]),
            peak_ram_pct=_peak([s.ram_pct for s in captured]),
            peak_dpc_pct=_peak([s.dpc_pct for s in captured]),
            peak_interrupt_pct=_peak([s.interrupt_pct for s in captured]),
            peak_hard_faults=_peak([s.hard_page_faults_per_sec for s in captured]),
            peak_gateway_rtt_ms=_peak([s.gateway_rtt_ms for s in captured]),
            peak_internet_rtt_ms=_peak([s.internet_rtt_ms for s in captured]),
        )
        self.snapshots.appendleft(snap)
        return snap


# ---------------------------------------------------------------------------
# App Crash Module Detective
# ---------------------------------------------------------------------------


_MODULE_RULES: list[tuple[tuple[str, ...], dict[str, Any]]] = [
    (
        ("nvwgf2umx.dll", "nvd3dumx.dll", "nvlddmkm.sys"),
        {
            "category": "gpu_nvidia",
            "severity": "critical",
            "title_key": "detective.gpu_nvidia.title",
            "tip_key": "detective.gpu_nvidia.tip",
            "summary_en": "NVIDIA GPU driver module fault",
            "summary_tr": "NVIDIA GPU sürücü modülü hatası",
            "summary_es": "Fallo del módulo del controlador GPU NVIDIA",
            "tip_en": "Perform a clean NVIDIA driver install (or DDU in Safe Mode), disable GPU overclock/undervolt, and check TDR/MPO settings.",
            "tip_tr": "Temiz bir NVIDIA sürücü kurulumu yapın (gerekirse Güvenli Mod'da DDU), GPU hız aşırtmasını kapatın ve TDR/MPO ayarlarını kontrol edin.",
            "tip_es": "Realice una instalación limpia del controlador NVIDIA (o use DDU en Modo Seguro), desactive el overclock y revise TDR/MPO.",
            "winget": None,
        },
    ),
    (
        ("amdwddmg.sys", "atidxx64.dll", "amdxx64.dll"),
        {
            "category": "gpu_amd",
            "severity": "critical",
            "title_key": "detective.gpu_amd.title",
            "tip_key": "detective.gpu_amd.tip",
            "summary_en": "AMD Radeon GPU driver module fault",
            "summary_tr": "AMD Radeon GPU sürücü modülü hatası",
            "summary_es": "Fallo del módulo del controlador GPU AMD Radeon",
            "tip_en": "Clean-install the latest WHQL AMD Adrenalin driver, disable aggressive undervolts, and test with MPO disabled if stuttering persists.",
            "tip_tr": "En güncel WHQL AMD Adrenalin sürücüsünü temiz kurun, agresif undervolt ayarlarını kapatın ve sorun sürerse MPO'yu devre dışı bırakmayı deneyin.",
            "tip_es": "Instale de forma limpia el controlador WHQL AMD Adrenalin más reciente y desactive undervolts agresivos.",
            "winget": None,
        },
    ),
    (
        ("d3d11.dll", "d3d12.dll", "dxgi.dll"),
        {
            "category": "directx",
            "severity": "warning",
            "title_key": "detective.directx.title",
            "tip_key": "detective.directx.tip",
            "summary_en": "DirectX / graphics runtime layer crash",
            "summary_tr": "DirectX / grafik çalışma zamanı katmanı çökmesi",
            "summary_es": "Fallo en la capa gráfica DirectX",
            "tip_en": "Disable third-party overlays (Discord, GeForce/RTSS, Xbox Game Bar), verify game files, and update your GPU driver.",
            "tip_tr": "Üçüncü taraf katmanları (Discord, RTSS, Xbox Game Bar) kapatın, oyun dosyalarını doğrulayın ve GPU sürücüsünü güncelleyin.",
            "tip_es": "Desactive las superposiciones de terceros, verifique los archivos del juego y actualice el controlador GPU.",
            "winget": None,
        },
    ),
    (
        ("vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "msvcp140_1.dll"),
        {
            "category": "vcredist",
            "severity": "warning",
            "title_key": "detective.vcredist.title",
            "tip_key": "detective.vcredist.tip",
            "summary_en": "Microsoft Visual C++ Redistributable runtime fault",
            "summary_tr": "Microsoft Visual C++ Redistributable çalışma zamanı hatası",
            "summary_es": "Fallo de Visual C++ Redistributable",
            "tip_en": "Repair or reinstall Microsoft Visual C++ 2015-2022 Redistributable (x64) from App Center.",
            "tip_tr": "App Center üzerinden Microsoft Visual C++ 2015-2022 Redistributable (x64) paketini onarın veya yeniden yükleyin.",
            "tip_es": "Repare o reinstale Microsoft Visual C++ 2015-2022 Redistributable (x64) desde App Center.",
            "winget": "Microsoft.VCRedist.2015+.x64",
        },
    ),
    (
        ("ucrtbase.dll",),
        {
            "category": "crt",
            "severity": "warning",
            "title_key": "detective.ucrtbase.title",
            "tip_key": "detective.ucrtbase.tip",
            "summary_en": "Windows Universal C Runtime (ucrtbase.dll) abort/crash",
            "summary_tr": "Windows Universal C Runtime (ucrtbase.dll) çökmesi",
            "summary_es": "Cierre inesperado en Universal C Runtime (ucrtbase.dll)",
            "tip_en": "Usually triggered by an app bug, corrupted config, or missing VC++ runtime. Update the app and run SFC/DISM if multiple apps crash.",
            "tip_tr": "Genellikle uygulama hatası, bozuk yapılandırma veya eksik VC++ paketinden kaynaklanır. Uygulamayı güncelleyin, birden fazla uygulama çöküyorsa SFC/DISM çalıştırın.",
            "tip_es": "Suele deberse a un error de la aplicación o biblioteca dañada. Actualice la app y ejecute SFC/DISM si afecta a varias apps.",
            "winget": "Microsoft.VCRedist.2015+.x64",
        },
    ),
    (
        ("ntdll.dll", "kernelbase.dll"),
        {
            "category": "os_core",
            "severity": "warning",
            "title_key": "detective.os_core.title",
            "tip_key": "detective.os_core.tip",
            "summary_en": "Windows core library received invalid call or memory state",
            "summary_tr": "Windows çekirdek kitaplığı geçersiz çağrı veya bellek durumu aldı",
            "summary_es": "La biblioteca principal de Windows recibió una llamada o estado de memoria inválido",
            "tip_en": "The OS library is normally the victim, not the culprit. Check plugins/overlays, RAM XMP stability, and run sfc /scannow.",
            "tip_tr": "İşletim sistemi kitaplığı genelde asıl suçlu değil kurbandır. Eklentileri/katmanları, RAM XMP kararlılığını kontrol edin ve sfc /scannow çalıştırın.",
            "tip_es": "La biblioteca del sistema suele ser la víctima. Revise complementos, estabilidad RAM XMP y ejecute sfc /scannow.",
            "winget": None,
        },
    ),
    (
        ("unityplayer.dll",),
        {
            "category": "game_engine",
            "severity": "warning",
            "title_key": "detective.unity.title",
            "tip_key": "detective.unity.tip",
            "summary_en": "Unity game engine crash",
            "summary_tr": "Unity oyun motoru çökmesi",
            "summary_es": "Fallo del motor gráfico Unity",
            "tip_en": "Verify game integrity, clear shader/temp cache, disable overlays, and check GPU driver & RAM stability.",
            "tip_tr": "Oyun dosyalarını doğrulayın, gölgelendirici/temp önbelleğini temizleyin, katmanları kapatın ve GPU/RAM kararlılığını kontrol edin.",
            "tip_es": "Verifique la integridad del juego, limpie la caché de shaders y desactive superposiciones.",
            "winget": None,
        },
    ),
    (
        ("easyanticheat", "vgk.sys", "faceit"),
        {
            "category": "anticheat",
            "severity": "critical",
            "title_key": "detective.anticheat.title",
            "tip_key": "detective.anticheat.tip",
            "summary_en": "Kernel anti-cheat conflict or driver fault",
            "summary_tr": "Çekirdek seviye anti-cheat çakışması veya sürücü hatası",
            "summary_es": "Conflicto o fallo del controlador anti-cheat",
            "tip_en": "Close RGB/tuning utilities (WinRing0, ICUE, Armoury, Afterburner), verify Secure Boot/TPM/HVCI readiness, and repair the anti-cheat service.",
            "tip_tr": "RGB/tuning araçlarını kapatın, Secure Boot/TPM/HVCI uyumluluğunu kontrol edin ve anti-cheat hizmetini onarın.",
            "tip_es": "Cierre utilidades RGB/tuning, revise Secure Boot/TPM/HVCI y repare el servicio anti-cheat.",
            "winget": None,
        },
    ),
]

_EXCEPTION_RULES: dict[str, dict[str, Any]] = {
    "0xc0000005": {
        "category": "memory_access",
        "severity": "warning",
        "title_key": "detective.exc_0xc0000005.title",
        "tip_key": "detective.exc_0xc0000005.tip",
        "summary_en": "Access Violation (invalid memory read/write)",
        "summary_tr": "Erişim İhlali (geçersiz bellek okuma/yazma)",
        "summary_es": "Violación de acceso (lectura/escritura de memoria inválida)",
        "tip_en": "Check RAM stability (XMP/EXPO), outdated plugins/mods, overlays, and GPU drivers.",
        "tip_tr": "RAM kararlılığını (XMP/EXPO), eski eklenti/modları, katmanları ve GPU sürücülerini kontrol edin.",
        "tip_es": "Revise la estabilidad RAM (XMP/EXPO), complementos/mods antiguos y controladores GPU.",
    },
    "0xc0000409": {
        "category": "stack_overrun",
        "severity": "critical",
        "title_key": "detective.exc_0xc0000409.title",
        "tip_key": "detective.exc_0xc0000409.tip",
        "summary_en": "Stack Buffer Overrun / Fast-Fail security abort",
        "summary_tr": "Yığın Arabellek Taşması / Fast-Fail güvenlik durdurması",
        "summary_es": "Desbordamiento de búfer de pila / interrupción Fast-Fail",
        "tip_en": "Often caused by a corrupted DLL/app build or unstable CPU/RAM overclock. Reinstall the app and check system integrity.",
        "tip_tr": "Genellikle bozuk DLL/uygulama sürümünden veya kararsız CPU/RAM hız aşırtmasından kaynaklanır. Uygulamayı yeniden kurun ve sistem bütünlüğünü kontrol edin.",
        "tip_es": "Suele deberse a una DLL dañada o a un overclock inestable. Reinstale la aplicación y verifique la integridad del sistema.",
    },
    "0xc0000374": {
        "category": "heap_corruption",
        "severity": "critical",
        "title_key": "detective.exc_0xc0000374.title",
        "tip_key": "detective.exc_0xc0000374.tip",
        "summary_en": "Heap Corruption (memory structure damaged)",
        "summary_tr": "Heap Bozulması (bellek yapısı hasarlı)",
        "summary_es": "Corrupción de montículo (estructura de memoria dañada)",
        "tip_en": "Typically points to conflicting shell extensions/hooks, unstable RAM, or a bug in the crashing module.",
        "tip_tr": "Genellikle çakışan eklenti/hook yazılımlarına, kararsız RAM'e veya çöken modüldeki bir hataya işaret eder.",
        "tip_es": "Suele apuntar a extensiones en conflicto, RAM inestable o un defecto en el módulo afectado.",
    },
    "0x80000003": {
        "category": "breakpoint",
        "severity": "info",
        "title_key": "detective.exc_0x80000003.title",
        "tip_key": "detective.exc_0x80000003.tip",
        "summary_en": "Hardcoded Breakpoint / Assertion trap",
        "summary_tr": "Sabit Kodlu Kesme Noktası (Breakpoint) / Assertion tuzağı",
        "summary_es": "Punto de interrupción (Breakpoint) / aserción interna",
        "tip_en": "The application intentionally aborted due to an unexpected internal state or resource limit (often VRAM/RAM exhaustion in Electron/Chromium apps).",
        "tip_tr": "Uygulama beklenmeyen bir iç durum veya kaynak sınırı (Electron/Chromium'da sıklıkla VRAM/RAM dolması) nedeniyle kasıtlı olarak durduruldu.",
        "tip_es": "La aplicación se detuvo por un estado interno inesperado o agotamiento de recursos (RAM/VRAM).",
    },
}


def analyze_crash_module(
    module_name: str,
    exception_code: str = "",
    app_name: str = "",
) -> ModuleDiagnosis:
    """Map a faulting module name and/or exception code to a structured trilingual diagnosis."""
    raw_mod = (module_name or "").strip()
    mod_base = PureWindowsPath(raw_mod).name if raw_mod else ""
    mod_low = mod_base.lower()
    exc_norm = (exception_code or "").strip().lower()
    if exc_norm and not exc_norm.startswith("0x") and re.fullmatch(r"[0-9a-f]{8}", exc_norm):
        exc_norm = f"0x{exc_norm}"

    mod_rule: dict[str, Any] | None = None
    for tokens, rule in _MODULE_RULES:
        if any(
            (mod_low == tok) or (tok in ("easyanticheat", "faceit") and tok in mod_low)
            for tok in tokens
        ):
            mod_rule = rule
            break

    exc_rule = _EXCEPTION_RULES.get(exc_norm)

    if mod_rule and exc_rule:
        return ModuleDiagnosis(
            module_name=mod_base,
            exception_code=exc_norm,
            app_name=(app_name or "").strip(),
            category=mod_rule["category"],
            severity=mod_rule["severity"] if mod_rule["severity"] == "critical" else exc_rule["severity"],
            title_key=mod_rule["title_key"],
            tip_key=mod_rule["tip_key"],
            summary_en=f"{mod_rule['summary_en']} — {exc_rule['summary_en']}",
            summary_tr=f"{mod_rule['summary_tr']} — {exc_rule['summary_tr']}",
            summary_es=f"{mod_rule['summary_es']} — {exc_rule['summary_es']}",
            tip_en=mod_rule["tip_en"],
            tip_tr=mod_rule["tip_tr"],
            tip_es=mod_rule["tip_es"],
            app_center_winget_id=mod_rule["winget"],
            matched_by="module+exception",
        )
    if mod_rule:
        return ModuleDiagnosis(
            module_name=mod_base,
            exception_code=exc_norm,
            app_name=(app_name or "").strip(),
            category=mod_rule["category"],
            severity=mod_rule["severity"],
            title_key=mod_rule["title_key"],
            tip_key=mod_rule["tip_key"],
            summary_en=mod_rule["summary_en"],
            summary_tr=mod_rule["summary_tr"],
            summary_es=mod_rule["summary_es"],
            tip_en=mod_rule["tip_en"],
            tip_tr=mod_rule["tip_tr"],
            tip_es=mod_rule["tip_es"],
            app_center_winget_id=mod_rule["winget"],
            matched_by="module",
        )
    if exc_rule:
        return ModuleDiagnosis(
            module_name=mod_base,
            exception_code=exc_norm,
            app_name=(app_name or "").strip(),
            category=exc_rule["category"],
            severity=exc_rule["severity"],
            title_key=exc_rule["title_key"],
            tip_key=exc_rule["tip_key"],
            summary_en=exc_rule["summary_en"],
            summary_tr=exc_rule["summary_tr"],
            summary_es=exc_rule["summary_es"],
            tip_en=exc_rule["tip_en"],
            tip_tr=exc_rule["tip_tr"],
            tip_es=exc_rule["tip_es"],
            app_center_winget_id=None,
            matched_by="exception",
        )
    return ModuleDiagnosis(
        module_name=mod_base,
        exception_code=exc_norm,
        app_name=(app_name or "").strip(),
        category="unknown",
        severity="info",
        title_key="detective.unknown.title",
        tip_key="detective.unknown.tip",
        summary_en="Unclassified application module fault",
        summary_tr="Sınıflandırılmamış uygulama modülü hatası",
        summary_es="Fallo de módulo de aplicación no clasificado",
        tip_en="Update or repair the application, verify any plugins/mods, and inspect recent Windows/driver updates.",
        tip_tr="Uygulamayı güncelleyin veya onarın, eklenti/modları kontrol edin ve son Windows/sürücü güncellemelerini inceleyin.",
        tip_es="Actualice o repare la aplicación, revise complementos/mods y verifique las actualizaciones recientes.",
        app_center_winget_id=None,
        matched_by="fallback",
    )


# ---------------------------------------------------------------------------
# Demo generators
# ---------------------------------------------------------------------------


def generate_demo_gaming_stability() -> GamingStabilityInfo:
    return GamingStabilityInfo(
        ram_stick_count=2,
        ram_channel_mode="single",
        ram_channel_warning=True,
        ram_slots=["DIMM_A1", "DIMM_A2"],
        ram_banks=["BANK 0", "BANK 0"],
        mpo_status="enabled",
        mpo_overlay_test_mode=None,
        tdr_delay=2,
        tdr_level=3,
        tdr_customized=False,
        rebar_status="unknown",
        thermal_throttle_count_7d=4,
        thermal_throttle_count_30d=11,
        last_throttle_time=datetime.now() - timedelta(hours=6),
        scanned_days=30,
        warnings=["same_channel_ram", "cpu_thermal_throttling"],
    )


def generate_demo_stutter_sample(tick: int) -> StutterSample:
    phase = tick % 18
    spike = phase in (10, 11)
    return StutterSample(
        timestamp=time.time(),
        dpc_pct=round(4.8 if spike else 0.35 + (phase % 4) * 0.12, 2),
        interrupt_pct=round(2.4 if spike else 0.22 + (phase % 3) * 0.08, 2),
        hard_page_faults_per_sec=round(340.0 if spike else 12.0 + (phase % 5) * 4.5, 1),
        timer_min_ms=0.50,
        timer_max_ms=15.62,
        timer_current_ms=1.00,
        cpu_pct=round(68.0 if spike else 19.0 + (phase % 6) * 2.5, 1),
        ram_pct=round(61.5 + (phase % 4) * 0.8, 1),
        top_process="chrome.exe" if spike else "GameBar.exe",
        top_process_cpu_pct=round(24.3 if spike else 4.2, 1),
        source="DEMO",
    )


def generate_demo_black_box() -> BlackBoxSnapshot:
    now = time.time()
    recorder = BlackBoxRecorder(max_samples=30, max_snapshots=5)
    for i in range(30):
        spike = i in (24, 25, 26)
        recorder.record(
            BlackBoxSample(
                timestamp=now - (29 - i) * 2.0,
                cpu_pct=round(82.0 if spike else 24.0 + (i % 5) * 3.0, 1),
                ram_pct=round(74.0 if spike else 62.0 + (i % 4) * 1.1, 1),
                dpc_pct=round(5.4 if spike else 0.4 + (i % 3) * 0.1, 2),
                interrupt_pct=round(2.6 if spike else 0.25 + (i % 3) * 0.05, 2),
                hard_page_faults_per_sec=round(410.0 if spike else 15.0 + (i % 4) * 6.0, 1),
                timer_current_ms=1.0,
                gateway_rtt_ms=round(1.4 + (i % 3) * 0.3, 1),
                internet_rtt_ms=round(142.0 if spike else 19.5 + (i % 4) * 1.2, 1),
                top_process="dwm.exe" if spike else "explorer.exe",
                top_process_cpu_pct=round(31.2 if spike else 3.8, 1),
            )
        )
    return recorder.freeze_snapshot(
        trigger_title="Demo GPU TDR Stutter Spike",
        trigger_module="nvlddmkm.sys",
        detail="Simulated 60-second pre-incident telemetry capture.",
    )
