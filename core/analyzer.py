"""Diagnostic analyzer: KB matcher, noise filter, Windows Update correlation, and scan worker."""

from __future__ import annotations

import json
import math
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Iterable

from PyQt6.QtCore import QThread, pyqtSignal

from .driver_scanner import DriverScanResult, cross_reference_drivers, scan_drivers
from .dump_scanner import DumpScanResult, MinidumpInfo, scan_minidumps
from .event_reader import (
    EventRecord,
    GroupedEvent,
    HotfixRecord,
    fetch_events,
    fetch_hotfixes,
    group_events,
)
from .hardware_scanner import HardwareScanResult, scan_hardware
from .incident_engine import CorrelatedIncident, build_incidents
from .update_analyzer import UpdateEntry, analyze_update_impacts, fetch_update_history
from .utils import resource_path
from .wer_scanner import AppCrashSummary, scan_wer_crashes

_BUGCHECK_RE = re.compile(r"\b(0x[0-9a-fA-F]{3,8})\b")
_MODULE_RE = re.compile(r"\b([A-Za-z0-9_\-]{2,48}\.(?:sys|dll|exe))\b", re.IGNORECASE)

_SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


@dataclass(slots=True)
class UpdateCorrelation:
    hotfix: HotfixRecord
    hours_after: int


@dataclass(slots=True)
class DiagnosticFinding:
    group: GroupedEvent
    kb_entry: dict | None
    severity: str  # critical | high | medium | low
    is_noise: bool
    detected_drivers: list[str] = field(default_factory=list)
    bugcheck_code: str = ""
    correlations: list[UpdateCorrelation] = field(default_factory=list)
    is_custom_muted: bool = False

    @property
    def severity_rank(self) -> int:
        return _SEVERITY_RANK.get(self.severity, 3)

    @property
    def finding_id(self) -> str:
        return f"evt:{self.group.provider}:{self.group.event_id}:{self.group.log_name}"


@dataclass(slots=True)
class DailyTrendPoint:
    day: date
    critical: int = 0
    error: int = 0
    warning: int = 0

    @property
    def total(self) -> int:
        return self.critical + self.error + self.warning


@dataclass(slots=True)
class DumpFinding:
    dump: MinidumpInfo
    kb_entry: dict | None
    correlations: list[UpdateCorrelation] = field(default_factory=list)

    @property
    def is_external(self) -> bool:
        return self.dump.is_external

    @property
    def is_user_mode(self) -> bool:
        fmt = (self.dump.dump_format or "").lower()
        path = (self.dump.path or "").lower()
        if "user-mode" in fmt:
            return True
        if "crashdumps" in path and "kernel" not in fmt:
            return True
        return False

    @property
    def is_live_kernel(self) -> bool:
        return self.dump.is_live_kernel

    @property
    def finding_id(self) -> str:
        if self.dump.is_external:
            return f"dmp:ext:{self.dump.path}"
        if self.dump.is_live_kernel:
            return f"dmp:lkr:{self.dump.filename}"
        return f"dmp:{self.dump.filename}"


@dataclass(slots=True)
class CategoryHealth:
    key: str  # stability | drivers | network | apps
    score: int
    status: str  # healthy | attention | critical
    issue_count: int


@dataclass(slots=True)
class AnalysisReport:
    days: int
    generated_at: datetime
    is_demo: bool
    raw_events: list[EventRecord]
    findings: list[DiagnosticFinding]
    hotfixes: list[HotfixRecord]
    dump_result: DumpScanResult
    dump_findings: list[DumpFinding]
    daily_trends: list[DailyTrendPoint]
    noise_event_count: int
    noise_keys: set[tuple[str, int, str]]
    health_score: int
    health_status: str  # healthy | attention | critical
    category_scores: list[CategoryHealth] = field(default_factory=list)
    recent_dump_count: int = 0
    incidents: list[CorrelatedIncident] = field(default_factory=list)
    update_entries: list[UpdateEntry] = field(default_factory=list)
    driver_scan: DriverScanResult | None = None
    hardware_scan: HardwareScanResult | None = None
    app_crashes: list[AppCrashSummary] = field(default_factory=list)

    @property
    def actionable_findings(self) -> list[DiagnosticFinding]:
        return [f for f in self.findings if not f.is_noise]

    @property
    def critical_event_count(self) -> int:
        return sum(f.group.count for f in self.findings if not f.is_noise and f.severity == "critical")

    @property
    def bsod_dump_count(self) -> int:
        return sum(
            1 for d in self.dump_findings if not d.is_external and not d.is_user_mode and not d.is_live_kernel
        )

    @property
    def live_kernel_dump_count(self) -> int:
        return sum(1 for d in self.dump_findings if not d.is_external and d.is_live_kernel)

    @property
    def app_dump_count(self) -> int:
        return sum(1 for d in self.dump_findings if not d.is_external and d.is_user_mode)

    @property
    def correlated_count(self) -> int:
        return sum(1 for f in self.findings if not f.is_noise and f.correlations) + sum(
            1 for d in self.dump_findings if d.correlations
        )


def _normalize_hex(code: str) -> str:
    raw = (code or "").strip().lower()
    if not raw.startswith("0x"):
        return ""
    try:
        return f"0x{int(raw, 16):08x}"
    except ValueError:
        return raw


def extract_drivers(text: str) -> list[str]:
    """Extract unique .sys / .dll / .exe filenames mentioned in an event message."""
    if not text:
        return []
    seen: set[str] = set()
    ordered: list[str] = []
    for match in _MODULE_RE.finditer(text):
        name = match.group(1)
        low = name.lower()
        if low in seen or low in {"windows.exe", "system.dll"}:
            continue
        seen.add(low)
        ordered.append(name)
    return ordered[:10]


def extract_bugcheck_code(text: str) -> str:
    """Detect common Windows BugCheck stop code (excluding generic 0x800... HRESULTs)."""
    if not text:
        return ""
    for match in _BUGCHECK_RE.finditer(text):
        norm = _normalize_hex(match.group(1))
        if norm and not norm.startswith("0x800") and not norm.startswith("0xc00"):
            val = int(norm, 16)
            if 0 < val <= 0x0000FFFF:
                return norm.upper().replace("0X", "0x")
    return ""


class KnowledgeBase:
    """Loads and queries the built-in bilingual error_kb.json catalog."""

    def __init__(self) -> None:
        self.entries: list[dict] = []
        self._load()

    def _load(self) -> None:
        path = resource_path("data/error_kb.json")
        try:
            with path.open("r", encoding="utf-8") as fh:
                payload = json.load(fh)
            entries = payload.get("entries", [])
            if isinstance(entries, list):
                self.entries = [e for e in entries if isinstance(e, dict)]
        except Exception:
            self.entries = []

    def match_event(self, group: GroupedEvent) -> dict | None:
        prov_low = group.provider.lower()
        msg_low = group.sample_message.lower()
        bug_hex = _normalize_hex(extract_bugcheck_code(group.sample_message))

        # Pass 1: exact (event_id + provider) match — prefer entries with a matching keyword
        # (e.g. specific GameInput / WHEA 17 / DXGI / Audio rules over generic catch-alls).
        generic_match: dict | None = None
        generic_id_count = 999
        specific_match: dict | None = None
        specific_kw_len = 0
        for entry in self.entries:
            rule = entry.get("match", {})
            ids = rule.get("event_ids", [])
            provs = [p.lower() for p in rule.get("providers", [])]
            if group.event_id in ids and provs and any(p in prov_low or prov_low in p for p in provs):
                # If BugCheck 1001 contains a specific known stop code, prefer that entry
                if group.event_id == 1001 and bug_hex:
                    bc_match = self.match_bugcheck(bug_hex, msg_low)
                    if bc_match:
                        return bc_match
                keywords = [k.lower() for k in rule.get("keywords", []) if k]
                hit_len = max((len(k) for k in keywords if k in msg_low), default=0)
                if hit_len > 0:
                    if hit_len > specific_kw_len:
                        specific_kw_len = hit_len
                        specific_match = entry
                elif not keywords and (generic_match is None or len(ids) < generic_id_count):
                    # Prefer event-specific rules (fewer IDs) like whea-pcie-17 over generic whea-hardware
                    generic_match = entry
                    generic_id_count = len(ids)
                elif generic_match is None:
                    generic_match = entry
                    generic_id_count = len(ids)

        if specific_match is not None:
            return specific_match

        # Pass 1b: specific driver/anti-cheat/error keyword-only rules (no event_id/provider restriction)
        # beat generic catch-all event rules such as scm-service-crash or app-error-1000.
        kw_only_match: dict | None = None
        kw_only_len = 0
        for entry in self.entries:
            rule = entry.get("match", {})
            if rule.get("event_ids") or rule.get("providers"):
                continue
            keywords = [k.lower() for k in rule.get("keywords", []) if k]
            hit_len = max((len(k) for k in keywords if k in msg_low), default=0)
            if hit_len > kw_only_len:
                kw_only_len = hit_len
                kw_only_match = entry

        # If a keyword-only entry matches a known high-specificity signature (anti-cheat / DXGI / driver),
        # prefer it over a generic catch-all provider rule when generic_match is a broad catch-all.
        if kw_only_match is not None and (
            generic_match is None
            or generic_match.get("id") in {"scm-service-crash", "app-error-1000", "app-hang-1002", "whea-hardware"}
        ):
            return kw_only_match

        if generic_match is not None:
            return generic_match

        # Pass 2: event_id + keyword match
        for entry in self.entries:
            rule = entry.get("match", {})
            ids = rule.get("event_ids", [])
            keywords = [k.lower() for k in rule.get("keywords", [])]
            if group.event_id in ids and keywords and any(k in msg_low for k in keywords):
                return entry

        # Pass 3: BugCheck hex or keyword inside message
        if bug_hex:
            bc_match = self.match_bugcheck(bug_hex, msg_low)
            if bc_match:
                return bc_match

        if kw_only_match is not None:
            return kw_only_match

        # Pass 4: provider-only match if no event_ids restricted
        for entry in self.entries:
            rule = entry.get("match", {})
            provs = [p.lower() for p in rule.get("providers", [])]
            keywords = [k.lower() for k in rule.get("keywords", [])]
            if not rule.get("event_ids") and provs and any(p in prov_low for p in provs):
                if not keywords or any(k in msg_low for k in keywords):
                    return entry

        return None

    def match_bugcheck(self, code: str, extra_text: str = "") -> dict | None:
        norm_code = _normalize_hex(code)
        low_text = (extra_text or "").lower()
        # Pass 1: exact BugCheck / NTSTATUS hex match across all entries
        if norm_code:
            for entry in self.entries:
                rule = entry.get("match", {})
                bugchecks = [_normalize_hex(b) for b in rule.get("bugchecks", [])]
                if norm_code in bugchecks:
                    return entry
        # Pass 2: keyword fallback (prefer longest/most specific matching keyword)
        if low_text:
            best_entry: dict | None = None
            best_len = 0
            for entry in self.entries:
                rule = entry.get("match", {})
                keywords = [k.lower() for k in rule.get("keywords", [])]
                for kw in keywords:
                    if kw and kw in low_text and len(kw) > best_len:
                        best_len = len(kw)
                        best_entry = entry
            if best_entry is not None:
                return best_entry
        return None


def correlate_hotfixes(
    event_time: datetime,
    hotfixes: Iterable[HotfixRecord],
    window_hours: int = 72,
) -> list[UpdateCorrelation]:
    """Return hotfixes installed 0..window_hours prior to event_time."""
    matches: list[UpdateCorrelation] = []
    for hf in hotfixes:
        if not hf.installed_on:
            continue
        delta = event_time - hf.installed_on
        hours = delta.total_seconds() / 3600.0
        if 0 <= hours <= window_hours:
            matches.append(UpdateCorrelation(hotfix=hf, hours_after=max(1, round(hours))))
    matches.sort(key=lambda c: c.hours_after)
    return matches


def compute_daily_trends(
    events: Iterable[EventRecord],
    days: int,
    hide_noise: bool = False,
    noise_keys: set[tuple[str, int, str]] | None = None,
) -> list[DailyTrendPoint]:
    """Build contiguous daily Critical/Error/Warning counts."""
    span = max(1, int(days))
    today = date.today()
    points_map: dict[date, DailyTrendPoint] = {
        (today - timedelta(days=offset)): DailyTrendPoint(day=(today - timedelta(days=offset)))
        for offset in range(span - 1, -1, -1)
    }

    skip = noise_keys or set()
    for ev in events:
        if hide_noise and (ev.provider, ev.event_id, ev.log_name) in skip:
            continue
        pt = points_map.get(ev.time_created.date())
        if not pt:
            continue
        if ev.level == 1:
            pt.critical += 1
        elif ev.level == 2:
            pt.error += 1
        elif ev.level == 3:
            pt.warning += 1

    return [points_map[d] for d in sorted(points_map.keys())]


_NETWORK_TERMS = (
    "ndis",
    "netw",
    "wlan",
    "wi-fi",
    "wifi",
    "e1d",
    "e2f",
    "rtwlan",
    "rtk",
    "tcpip",
    "dns",
    "dhcp",
    "ethernet",
)
_DRIVER_HW_TERMS = (
    "display",
    "nvlddmkm",
    "amdkmdag",
    "igdkmd",
    "whea",
    "disk",
    "nvme",
    "storahci",
    "ntfs",
    "pci",
    "usb",
    "driver",
)
_STABILITY_TERMS = (
    "kernel-power",
    "bugcheck",
    "wer-systemerrorreporting",
    "volmgr",
)


def _status_for_score(score: int) -> str:
    if score >= 80:
        return "healthy"
    if score >= 55:
        return "attention"
    return "critical"


def classify_finding_category(f: DiagnosticFinding) -> str:
    """Classify a finding into one of: stability, drivers, network, apps."""
    if f.kb_entry:
        cat = str(f.kb_entry.get("category") or "").strip().lower()
        if cat == "network":
            return "network"
        if cat in {"driver", "gpu", "hardware", "storage", "memory"}:
            return "drivers"
        if cat in {"bsod", "power", "system", "security", "update"}:
            return "stability"
        if cat in {"app", "application", "service"}:
            return "apps"

    prov_low = (f.group.provider or "").lower()
    msg_low = (f.group.sample_message or "").lower()
    combined = f"{prov_low} {msg_low}"

    if any(term in combined for term in _NETWORK_TERMS):
        return "network"
    if any(term in combined for term in _DRIVER_HW_TERMS) or any(
        d.lower().endswith(".sys") for d in f.detected_drivers
    ):
        return "drivers"
    if any(term in prov_low for term in _STABILITY_TERMS) or (
        prov_low == "eventlog" and f.group.event_id == 6008
    ):
        return "stability"
    return "apps"


def detect_new_bsod_dumps(
    dump_findings: Iterable[DumpFinding],
    prev_open_ts: datetime | None,
    seen_keys: set[str] | None = None,
) -> list[DumpFinding]:
    """Return local BSOD dumps newer than prev_open_ts that haven't been seen yet."""
    if prev_open_ts is None:
        return []
    seen = seen_keys or set()
    fresh: list[DumpFinding] = []
    for df in dump_findings:
        if df.is_external or df.is_user_mode or df.is_live_kernel:
            continue
        ts = df.dump.timestamp
        if ts <= prev_open_ts:
            continue
        key = f"{df.dump.filename}|{int(ts.timestamp())}"
        if key in seen:
            continue
        fresh.append(df)
    fresh.sort(key=lambda d: d.dump.timestamp, reverse=True)
    return fresh


class Analyzer:
    """Combines Event Logs, Minidumps, Windows Updates, and the bilingual KB."""

    def __init__(self) -> None:
        self.kb = KnowledgeBase()

    def _infer_severity(self, group: GroupedEvent, kb_entry: dict | None) -> str:
        if kb_entry and kb_entry.get("severity"):
            return str(kb_entry["severity"])
        if group.level == 1:
            return "critical"
        if group.level == 2:
            return "high" if group.count >= 10 else "medium"
        return "low"

    def analyze(
        self,
        events: list[EventRecord],
        hotfixes: list[HotfixRecord],
        dump_result: DumpScanResult,
        days: int = 7,
        is_demo: bool = False,
        update_entries: list[UpdateEntry] | None = None,
        driver_scan: DriverScanResult | None = None,
        hardware_scan: HardwareScanResult | None = None,
        custom_ignores: set[tuple[str, int]] | None = None,
        app_crashes: list[AppCrashSummary] | None = None,
    ) -> AnalysisReport:
        grouped = group_events(events)
        ignores = custom_ignores or set()
        findings: list[DiagnosticFinding] = []
        noise_keys: set[tuple[str, int, str]] = set()
        noise_event_count = 0

        for grp in grouped:
            kb_entry = self.kb.match_event(grp)
            is_muted = (grp.provider.strip().lower(), int(grp.event_id)) in ignores
            is_noise = bool(kb_entry and kb_entry.get("noise", False)) or is_muted
            if is_noise:
                noise_keys.add(grp.key)
                noise_event_count += grp.count

            severity = self._infer_severity(grp, kb_entry)
            drivers = extract_drivers(grp.sample_message)
            bug_code = extract_bugcheck_code(grp.sample_message)
            is_ext_log = grp.log_name.startswith("[EXT]")
            correlations = (
                []
                if (is_noise or is_ext_log)
                else correlate_hotfixes(grp.last_seen, hotfixes, window_hours=72)
            )

            findings.append(
                DiagnosticFinding(
                    group=grp,
                    kb_entry=kb_entry,
                    severity=severity,
                    is_noise=is_noise,
                    detected_drivers=drivers,
                    bugcheck_code=bug_code,
                    correlations=correlations,
                    is_custom_muted=is_muted,
                )
            )

        findings.sort(
            key=lambda f: (
                1 if f.is_noise else 0,
                f.severity_rank,
                -f.group.count,
                -f.group.last_seen.timestamp(),
            )
        )

        dump_findings: list[DumpFinding] = []
        for dmp in dump_result.dumps:
            kb_match = self.kb.match_bugcheck(dmp.bugcheck_code, dmp.bugcheck_name)
            corrs = [] if dmp.is_external else correlate_hotfixes(dmp.timestamp, hotfixes, window_hours=72)
            dump_findings.append(DumpFinding(dump=dmp, kb_entry=kb_match, correlations=corrs))

        resolved_wer = list(app_crashes) if app_crashes is not None else []
        health_score, health_status, category_scores, recent_dump_count = self._compute_health_scores(
            findings,
            dump_findings,
            hardware_scan=hardware_scan,
            app_crashes=resolved_wer,
        )

        trends = compute_daily_trends(events, days=days, hide_noise=True, noise_keys=noise_keys)
        incidents = build_incidents(findings, dump_findings)

        resolved_updates: list[UpdateEntry]
        if update_entries is not None:
            resolved_updates = list(update_entries)
        else:
            resolved_updates = [
                UpdateEntry(
                    title=hf.description,
                    kb_id=hf.hotfix_id,
                    category="normal",
                    installed_on=hf.installed_on,
                    source="HotFix",
                )
                for hf in hotfixes
            ]
        analyze_update_impacts(resolved_updates, events, findings, scan_days=days)

        resolved_drivers: DriverScanResult | None = None
        if driver_scan is not None:
            resolved_drivers = cross_reference_drivers(driver_scan, findings, dump_findings)

        return AnalysisReport(
            days=days,
            generated_at=datetime.now(),
            is_demo=is_demo,
            raw_events=events,
            findings=findings,
            hotfixes=hotfixes,
            dump_result=dump_result,
            dump_findings=dump_findings,
            daily_trends=trends,
            noise_event_count=noise_event_count,
            noise_keys=noise_keys,
            health_score=health_score,
            health_status=health_status,
            category_scores=category_scores,
            recent_dump_count=recent_dump_count,
            incidents=incidents,
            update_entries=resolved_updates,
            driver_scan=resolved_drivers,
            hardware_scan=hardware_scan,
            app_crashes=resolved_wer,
        )

    @staticmethod
    def _compute_health_scores(
        findings: list[DiagnosticFinding],
        dump_findings: list[DumpFinding],
        now: datetime | None = None,
        hardware_scan: HardwareScanResult | None = None,
        app_crashes: list[AppCrashSummary] | None = None,
    ) -> tuple[int, str, list[CategoryHealth], int]:
        ref_now = now or datetime.now()
        raw_pen: dict[str, float] = {
            "stability": 0.0,
            "drivers": 0.0,
            "network": 0.0,
            "apps": 0.0,
        }
        issue_counts: dict[str, int] = {
            "stability": 0,
            "drivers": 0,
            "network": 0,
            "apps": 0,
        }

        recent_dump_count = 0
        recent_driver_dump_count = 0
        app_dump_counts: dict[str, int] = {}
        for df in dump_findings:
            if df.is_external:
                continue
            age_days = max(0.0, (ref_now - df.dump.timestamp).total_seconds() / 86400.0)
            if df.is_user_mode:
                # User-mode app crash dumps (e.g. CrashDumps\pythonw.exe.1234.dmp) affect ONLY Apps lightly
                if age_days <= 14.0:
                    app_stem = re.sub(r"\.\d+\.dmp$", "", df.dump.filename, flags=re.IGNORECASE).lower()
                    app_key = app_stem or df.dump.filename.lower()
                    app_dump_counts[app_key] = app_dump_counts.get(app_key, 0) + 1
                continue

            if df.is_live_kernel:
                # Silent LiveKernelReports dumps carry lighter stability/driver weight than full BSODs
                if age_days <= 7.0:
                    raw_pen["stability"] += 7.0
                elif age_days <= 30.0:
                    raw_pen["stability"] += 3.0
                code_u = (df.dump.bugcheck_code or "").upper()
                suspected_lkr = (df.dump.suspected_driver or "").lower()
                if age_days <= 30.0 and (
                    suspected_lkr.endswith(".sys") or code_u in {"0X00000141", "0X00000117", "0X00000193", "0X000001A8"}
                ):
                    raw_pen["drivers"] += 4.0
                    issue_counts["drivers"] += 1
                continue

            if age_days <= 7.0:
                weight = 1.0
                raw_pen["stability"] += 18.0
                recent_dump_count += 1
            elif age_days <= 30.0:
                weight = 0.45
                raw_pen["stability"] += 8.0
                recent_dump_count += 1
            elif age_days <= 90.0:
                weight = 0.15
                raw_pen["stability"] += 2.0
            else:
                weight = 0.0

            suspected = (df.dump.suspected_driver or "").lower()
            if age_days <= 30.0 and suspected.endswith(".sys"):
                raw_pen["drivers"] += round(weight * 8.0)
                recent_driver_dump_count += 1

        if app_dump_counts:
            app_pen = 0.0
            for cnt in app_dump_counts.values():
                app_pen += 4.0 + min(4.0, float(max(0, cnt - 1)))
            raw_pen["apps"] += min(16.0, app_pen)
            issue_counts["apps"] += len(app_dump_counts)

        if recent_driver_dump_count:
            issue_counts["drivers"] += recent_driver_dump_count

        for f in findings:
            if f.is_noise:
                continue
            age_days = max(0.0, (ref_now - f.group.last_seen).total_seconds() / 86400.0)
            if age_days <= 2.0:
                weight = 1.0
            elif age_days <= 7.0:
                weight = 0.8
            elif age_days <= 14.0:
                weight = 0.55
            elif age_days <= 30.0:
                weight = 0.3
            else:
                weight = 0.1

            cnt = f.group.count
            if f.severity == "critical":
                base = 18.0 + min(10.0, (cnt - 1) * 2.0)
            elif f.severity == "high":
                base = 7.0 + min(5.0, float(cnt - 1))
            elif f.severity == "medium":
                base = 3.0 + min(3.0, float(cnt // 3))
            else:
                base = 1.0 if cnt >= 3 else 0.0

            cat = classify_finding_category(f)
            raw_pen[cat] += base * weight
            issue_counts[cat] += 1

        issue_counts["stability"] += recent_dump_count

        if app_crashes:
            # Deduplicate WER records against CrashDumps & Application Error 1000/1002 events
            seen_apps = set(app_dump_counts.keys())
            for f in findings:
                if f.is_noise:
                    continue
                if f.group.event_id in (1000, 1002) or "application error" in (f.group.provider or "").lower():
                    for m in re.finditer(r"([A-Za-z0-9_\-\.]+\.exe)\b", f.group.sample_message or "", re.IGNORECASE):
                        seen_apps.add(m.group(1).lower())
            wer_pen = 0.0
            wer_counted = 0
            counted_wer_apps: set[str] = set()
            for c in app_crashes:
                app_low = c.app_name.lower()
                if app_low in seen_apps or app_low in counted_wer_apps:
                    continue
                counted_wer_apps.add(app_low)
                wer_counted += 1
                if c.is_system_shell:
                    wer_pen += 6.0
                elif c.crash_count >= 5:
                    wer_pen += 4.5
                else:
                    wer_pen += 1.5
            if wer_pen > 0.0:
                raw_pen["apps"] += min(12.0, wer_pen)
                issue_counts["apps"] += wer_counted

        if hardware_scan is not None:
            if hardware_scan.unhealthy_disk_count > 0:
                raw_pen["stability"] += 22.0
                issue_counts["stability"] += 1
            elif hardware_scan.warning_disk_count > 0:
                raw_pen["stability"] += 10.0
                issue_counts["stability"] += 1

        cat_scores: dict[str, int] = {}
        category_list: list[CategoryHealth] = []
        for key in ("stability", "drivers", "network", "apps"):
            eff_penalty = round(88.0 * (1.0 - math.exp(-raw_pen[key] / 65.0)))
            score = max(10, min(100, 100 - eff_penalty))
            cat_scores[key] = score
            category_list.append(
                CategoryHealth(
                    key=key,
                    score=score,
                    status=_status_for_score(score),
                    issue_count=issue_counts[key],
                )
            )

        overall = round(
            0.40 * cat_scores["stability"]
            + 0.25 * cat_scores["drivers"]
            + 0.15 * cat_scores["network"]
            + 0.20 * cat_scores["apps"]
        )
        overall = max(10, min(100, overall))
        return overall, _status_for_score(overall), category_list, recent_dump_count


class FullScanWorker(QThread):
    """Runs Event Log collection, HotFix lookup, Minidump scanning, and KB analysis off the UI thread."""

    progress = pyqtSignal(str)
    scan_finished = pyqtSignal(object)
    scan_failed = pyqtSignal(str)

    def __init__(
        self,
        days: int = 7,
        custom_ignores: set[tuple[str, int]] | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.days = days
        self.custom_ignores = set(custom_ignores) if custom_ignores else set()

    def run(self) -> None:
        try:
            self.progress.emit("status.scan_events")

            def _scan_updates():
                try:
                    hotfixes = fetch_hotfixes(days=max(60, self.days + 14))
                except Exception:
                    hotfixes = []
                try:
                    update_entries = fetch_update_history(
                        days=max(120, self.days + 30), hotfixes=hotfixes
                    )
                except Exception:
                    update_entries = []
                return hotfixes, update_entries

            def _safe_call(fn, default):
                try:
                    return fn()
                except Exception:
                    return default

            with ThreadPoolExecutor(max_workers=6) as pool:
                f_events = pool.submit(fetch_events, days=self.days, max_events=800)
                f_updates = pool.submit(_scan_updates)
                f_dumps = pool.submit(scan_minidumps)
                f_drivers = pool.submit(_safe_call, scan_drivers, None)
                f_hw = pool.submit(_safe_call, scan_hardware, None)
                f_wer = pool.submit(_safe_call, lambda: scan_wer_crashes(days=max(14, self.days)), [])

                events = f_events.result()
                hotfixes, update_entries = f_updates.result()
                dump_result = f_dumps.result()
                driver_scan = f_drivers.result()
                hardware_scan = f_hw.result()
                app_crashes = f_wer.result()

            self.progress.emit("status.scan_analyze")
            analyzer = Analyzer()
            report = analyzer.analyze(
                events=events,
                hotfixes=hotfixes,
                dump_result=dump_result,
                days=self.days,
                is_demo=False,
                update_entries=update_entries,
                driver_scan=driver_scan,
                hardware_scan=hardware_scan,
                custom_ignores=self.custom_ignores,
                app_crashes=app_crashes,
            )
            self.scan_finished.emit(report)
        except Exception as exc:
            self.scan_failed.emit(str(exc))
