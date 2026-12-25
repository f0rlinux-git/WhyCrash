"""Windows Error Reporting (WER) / Reliability Monitor app crash collector."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from .event_reader import run_powershell_json
from .utils import parse_iso_datetime

SYSTEM_SHELL_APPS = frozenset(
    {
        "explorer.exe",
        "dwm.exe",
        "shellexperiencehost.exe",
        "searchhost.exe",
        "startmenuexperiencehost.exe",
        "svchost.exe",
        "taskhostw.exe",
    }
)

_HEX_CODE_RE = re.compile(r"\b(0x[0-9a-fA-F]{8})\b")
_EXE_RE = re.compile(r"([A-Za-z0-9_\-\.]+\.exe)\b", re.IGNORECASE)
_MOD_RE = re.compile(r"([A-Za-z0-9_\-\.]+\.(?:dll|sys|ocx|exe))\b", re.IGNORECASE)
_FAULT_MOD_LABEL_RE = re.compile(
    r"(?:faulting module name|hatalı modül adı|nombre del módulo con errores|module name)\s*[:\-]\s*([A-Za-z0-9_\-\.]+\.(?:dll|sys|ocx|exe))",
    re.IGNORECASE,
)


@dataclass(slots=True)
class AppCrashSummary:
    app_name: str
    faulting_module: str
    exception_code: str
    crash_count: int
    last_seen: datetime
    is_system_shell: bool
    sample_message: str = ""


def _extract_app_and_module(product_name: str, message: str) -> tuple[str, str]:
    app_name = (product_name or "").strip()
    if app_name and not app_name.lower().endswith(".exe"):
        m_exe = _EXE_RE.search(message or "")
        if m_exe:
            app_name = m_exe.group(1)
    elif not app_name:
        m_exe = _EXE_RE.search(message or "")
        app_name = m_exe.group(1) if m_exe else "Unknown"

    fault_mod = ""
    m_lbl = _FAULT_MOD_LABEL_RE.search(message or "")
    if m_lbl:
        fault_mod = m_lbl.group(1)
    else:
        tokens = [m.group(1) for m in _MOD_RE.finditer(message or "")]
        for tok in tokens:
            if tok.lower() != app_name.lower():
                fault_mod = tok
                break

    return app_name.strip() or "Unknown", fault_mod.strip() or "unknown"


def parse_wer_records(
    rows: list[dict],
    days: int = 14,
    ref_now: datetime | None = None,
) -> list[AppCrashSummary]:
    """Parse and deduplicate ReliabilityRecords rows into AppCrashSummary objects."""
    now = ref_now or datetime.now()
    cutoff = now - timedelta(days=max(1, int(days)))
    buckets: dict[tuple[str, str], AppCrashSummary] = {}

    for row in rows:
        if not isinstance(row, dict):
            continue
        ts = parse_iso_datetime(row.get("TimeGenerated")) or now
        if ts < cutoff:
            continue
        product = str(row.get("ProductName") or "").strip()
        msg = str(row.get("Message") or "").strip()
        app_name, fault_mod = _extract_app_and_module(product, msg)
        m_code = _HEX_CODE_RE.search(msg)
        exc_code = m_code.group(1).lower() if m_code else ""
        key = (app_name.lower(), fault_mod.lower())
        is_shell = app_name.lower() in SYSTEM_SHELL_APPS

        existing = buckets.get(key)
        if existing is None:
            buckets[key] = AppCrashSummary(
                app_name=app_name,
                faulting_module=fault_mod,
                exception_code=exc_code,
                crash_count=1,
                last_seen=ts,
                is_system_shell=is_shell,
                sample_message=msg[:600],
            )
        else:
            existing.crash_count += 1
            if ts > existing.last_seen:
                existing.last_seen = ts
                if msg:
                    existing.sample_message = msg[:600]
            if not existing.exception_code and exc_code:
                existing.exception_code = exc_code

    results = list(buckets.values())
    results.sort(key=lambda c: (0 if c.is_system_shell else 1, -c.crash_count, -c.last_seen.timestamp()))
    return results[:25]


def scan_wer_crashes(days: int = 14, timeout: int = 20) -> list[AppCrashSummary]:
    """Query Win32_ReliabilityRecords for recent application crashes gracefully."""
    ps_script = (
        f"$cutoff = (Get-Date).AddDays(-{max(1, int(days))}); "
        "$out = @(); "
        "try { "
        "  $recs = @(Get-CimInstance Win32_ReliabilityRecords -ErrorAction SilentlyContinue | "
        "    Where-Object { $_.TimeGenerated -ge $cutoff -and "
        "      ($_.SourceName -eq 'Application Error' -or $_.EventIdentifier -eq 1000 -or $_.EventIdentifier -eq 1002) } | "
        "    Select-Object -First 150); "
        "  $out = @($recs | ForEach-Object { "
        "    $dt = ''; if ($_.TimeGenerated) { $dt = ([datetime]$_.TimeGenerated).ToString('o') }; "
        "    [PSCustomObject]@{ "
        "      TimeGenerated = $dt; "
        "      ProductName = [string]$_.ProductName; "
        "      SourceName = [string]$_.SourceName; "
        "      EventIdentifier = [int]$_.EventIdentifier; "
        "      Message = [string]$_.Message "
        "    } "
        "  }) "
        "} catch {}; "
        "if ($out.Count -eq 0) { '[]' } else { @($out) | ConvertTo-Json -Depth 3 -Compress }"
    )
    try:
        rows = run_powershell_json(ps_script, timeout=timeout)
    except Exception:
        return []
    return parse_wer_records(rows, days=days)
