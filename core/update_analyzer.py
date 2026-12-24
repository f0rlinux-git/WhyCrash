"""Windows Update history analyzer, category classifier, before/after impact engine, and pending checker."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Iterable

from PyQt6.QtCore import QThread, pyqtSignal

from .event_reader import EventRecord, HotfixRecord, run_powershell_json
from .utils import parse_iso_datetime

if TYPE_CHECKING:
    from .analyzer import DiagnosticFinding

_KB_RE = re.compile(r"\b(KB\d{5,8})\b", re.IGNORECASE)


@dataclass(slots=True)
class UpdateEntry:
    title: str
    kb_id: str
    category: str  # security | driver | normal | optional
    installed_on: datetime | None
    result_status: str = "succeeded"  # succeeded | failed | aborted | unknown
    source: str = "WUA"  # WUA | HotFix
    before_error_count: int = 0
    after_error_count: int = 0
    resolved_issues: list[str] = field(default_factory=list)
    new_issues: list[str] = field(default_factory=list)
    has_enough_window: bool = False


@dataclass(slots=True)
class PendingUpdate:
    title: str
    kb_id: str
    category: str  # security | driver | normal | optional
    is_mandatory: bool = False
    size_bytes: int = 0


def extract_kb_id(text: str) -> str:
    if not text:
        return ""
    m = _KB_RE.search(text)
    return m.group(1).upper() if m else ""


def classify_update_category(title: str, raw_categories: str = "") -> str:
    """Classify an update into: driver, security, optional, or normal (EN/TR/ES keywords)."""
    low = f"{title} {raw_categories}".lower()

    # Optional / Preview first if explicitly marked
    if any(
        tok in low
        for tok in (
            "preview",
            "önizleme",
            "vista previa",
            "optional",
            "isteğe bağlı",
            "opcional",
        )
    ):
        return "optional"

    # Driver / Firmware
    if any(
        tok in low
        for tok in (
            "driver",
            "sürücü",
            "controlador",
            "softwarecomponent",
            "extension driver",
            "firmware",
            "display -",
            "net -",
            "bluetooth",
            "realtek",
            "nvidia",
            "intel corporation -",
            "advanced micro devices",
            "amd -",
        )
    ):
        return "driver"

    # Security / Defender / Malicious Software Removal Tool
    if any(
        tok in low
        for tok in (
            "security",
            "güvenlik",
            "seguridad",
            "defender",
            "antivirus",
            "security intelligence",
            "malicious software",
            "kötü amaçlı",
            "software malintencionado",
            "kb890830",
        )
    ):
        return "security"

    return "normal"


def _result_code_to_status(code: int | str | None) -> str:
    try:
        val = int(code) if code is not None else -1
    except (ValueError, TypeError):
        return "unknown"
    if val == 2:
        return "succeeded"
    if val == 3:
        return "succeeded"  # succeeded with errors
    if val == 4:
        return "failed"
    if val == 5:
        return "aborted"
    return "unknown"


def fetch_update_history(days: int = 120, hotfixes: Iterable[HotfixRecord] | None = None) -> list[UpdateEntry]:
    """Fetch Windows Update history via Microsoft.Update.Session and merge with Get-HotFix."""
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue'; "
        "$s = New-Object -ComObject Microsoft.Update.Session; "
        "$sr = $s.CreateUpdateSearcher(); "
        "$cnt = [int]$sr.GetTotalHistoryCount(); "
        "$take = [Math]::Min($cnt, 120); "
        "if ($take -le 0) { '[]'; exit 0 }; "
        "$items = $sr.QueryHistory(0, $take) | ForEach-Object { "
        "  $dt = ''; "
        "  if ($_.Date) { try { $dt = $_.Date.ToLocalTime().ToString('yyyy-MM-ddTHH:mm:ss') } catch { $dt = '' } }; "
        "  [PSCustomObject]@{ "
        "    Title = [string]$_.Title; "
        "    Date = $dt; "
        "    ResultCode = [int]$_.ResultCode; "
        "    Operation = [int]$_.Operation "
        "  } "
        "}; "
        "@($items) | ConvertTo-Json -Depth 2 -Compress"
    )
    entries: list[UpdateEntry] = []
    seen_keys: set[tuple[str, str]] = set()
    seen_kbs: set[str] = set()
    cutoff = datetime.now() - timedelta(days=max(1, days)) if days > 0 else None

    try:
        rows = run_powershell_json(ps_script, timeout=30)
    except Exception:
        rows = []

    for row in rows:
        # Operation 1 = Installation
        op = row.get("Operation")
        if op not in (None, 1, "1"):
            continue
        title = str(row.get("Title") or "").strip()
        if not title:
            continue
        dt = parse_iso_datetime(row.get("Date"))
        if cutoff and dt and dt < cutoff:
            continue
        kb = extract_kb_id(title)
        day_key = dt.strftime("%Y-%m-%d") if dt else ""
        dedup_key = (kb or title.lower(), day_key)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        if kb:
            seen_kbs.add(kb)

        entries.append(
            UpdateEntry(
                title=title,
                kb_id=kb,
                category=classify_update_category(title),
                installed_on=dt,
                result_status=_result_code_to_status(row.get("ResultCode")),
                source="WUA",
            )
        )

    # Merge any HotFix records not already represented in WUA history
    for hf in hotfixes or ():
        kb = (hf.hotfix_id or "").strip().upper()
        if not kb or kb in seen_kbs:
            continue
        if cutoff and hf.installed_on and hf.installed_on < cutoff:
            continue
        seen_kbs.add(kb)
        desc = hf.description or "Update"
        entries.append(
            UpdateEntry(
                title=f"{desc} ({kb})" if kb not in desc.upper() else desc,
                kb_id=kb,
                category=classify_update_category(desc),
                installed_on=hf.installed_on,
                result_status="succeeded",
                source="HotFix",
            )
        )

    entries.sort(key=lambda u: u.installed_on or datetime.min, reverse=True)
    return entries


def analyze_update_impacts(
    updates: list[UpdateEntry],
    raw_events: Iterable[EventRecord],
    findings: Iterable[DiagnosticFinding],
    scan_days: int = 7,
    window_hours: int = 72,
    now: datetime | None = None,
) -> list[UpdateEntry]:
    """Compare non-noise event counts in [T-72h, T) vs [T, T+72h] for each update."""
    ref_now = now or datetime.now()
    window_start = ref_now - timedelta(days=max(1, int(scan_days)))

    noise_keys: set[tuple[str, int, str]] = set()
    title_map: dict[tuple[str, int, str], str] = {}
    for f in findings:
        key = f.group.key
        if f.is_noise:
            noise_keys.add(key)
        else:
            if f.kb_entry and isinstance(f.kb_entry.get("title"), dict):
                title_map[key] = str(
                    f.kb_entry["title"].get("en")
                    or next(iter(f.kb_entry["title"].values()), "")
                )
            else:
                title_map[key] = f"{f.group.provider} (Event {f.group.event_id})"

    relevant_events = [
        ev
        for ev in raw_events
        if ev.level in (1, 2, 3) and (ev.provider, ev.event_id, ev.log_name) not in noise_keys
    ]

    span = timedelta(hours=window_hours)
    for u in updates:
        u.before_error_count = 0
        u.after_error_count = 0
        u.resolved_issues = []
        u.new_issues = []
        if not u.installed_on:
            u.has_enough_window = False
            continue

        t = u.installed_on
        u.has_enough_window = (window_start + timedelta(hours=12) <= t <= ref_now - timedelta(hours=6))
        if not u.has_enough_window:
            continue

        before_keys: set[tuple[str, int, str]] = set()
        after_keys: set[tuple[str, int, str]] = set()
        for ev in relevant_events:
            ev_key = (ev.provider, ev.event_id, ev.log_name)
            if t - span <= ev.time_created < t:
                u.before_error_count += 1
                before_keys.add(ev_key)
            elif t <= ev.time_created <= t + span:
                u.after_error_count += 1
                after_keys.add(ev_key)

        resolved_keys = sorted(before_keys - after_keys, key=lambda k: title_map.get(k, k[0]))
        new_keys = sorted(after_keys - before_keys, key=lambda k: title_map.get(k, k[0]))
        u.resolved_issues = [title_map.get(k, f"{k[0]} ({k[1]})") for k in resolved_keys[:8]]
        u.new_issues = [title_map.get(k, f"{k[0]} ({k[1]})") for k in new_keys[:8]]

    return updates


def fetch_pending_updates(timeout: int = 35) -> list[PendingUpdate]:
    """Query Windows Update Agent for non-installed, non-hidden updates."""
    ps_script = (
        "$ErrorActionPreference='Stop'; "
        "$s = New-Object -ComObject Microsoft.Update.Session; "
        "$sr = $s.CreateUpdateSearcher(); "
        "$res = $sr.Search('IsInstalled=0 and IsHidden=0'); "
        "if (-not $res -or $res.Updates.Count -eq 0) { '[]'; exit 0 }; "
        "$out = @(); "
        "foreach ($u in $res.Updates) { "
        "  $cats = @(); foreach ($c in $u.Categories) { $cats += [string]$c.Name }; "
        "  $kbs = @(); foreach ($k in $u.KBArticleIDs) { $kbs += ('KB' + [string]$k) }; "
        "  $out += [PSCustomObject]@{ "
        "    Title = [string]$u.Title; "
        "    KB = ($kbs -join ', '); "
        "    Categories = ($cats -join ', '); "
        "    IsMandatory = [bool]$u.IsMandatory; "
        "    SizeBytes = [int64]$u.MaxDownloadSize "
        "  } "
        "}; "
        "@($out) | ConvertTo-Json -Depth 2 -Compress"
    )
    rows = run_powershell_json(ps_script, timeout=timeout)
    results: list[PendingUpdate] = []
    for row in rows:
        title = str(row.get("Title") or "").strip()
        if not title:
            continue
        kb = str(row.get("KB") or "").strip() or extract_kb_id(title)
        cats = str(row.get("Categories") or "")
        cat = classify_update_category(title, cats)
        try:
            sz = int(row.get("SizeBytes") or 0)
        except (ValueError, TypeError):
            sz = 0
        results.append(
            PendingUpdate(
                title=title,
                kb_id=kb,
                category=cat,
                is_mandatory=bool(row.get("IsMandatory", False)),
                size_bytes=sz,
            )
        )
    order = {"security": 0, "driver": 1, "normal": 2, "optional": 3}
    results.sort(key=lambda u: (order.get(u.category, 9), u.title.lower()))
    return results


class PendingUpdatesWorker(QThread):
    """Background worker checking Windows Update for pending Security / Driver / Normal updates."""

    finished_check = pyqtSignal(list)
    failed_check = pyqtSignal(str)

    def __init__(self, timeout: int = 35, parent=None) -> None:
        super().__init__(parent)
        self.timeout = timeout

    def run(self) -> None:
        try:
            pending = fetch_pending_updates(timeout=self.timeout)
            self.finished_check.emit(pending)
        except Exception as exc:
            self.failed_check.emit(str(exc))
