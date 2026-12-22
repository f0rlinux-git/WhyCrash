"""Diagnostic analyzer: KB matcher, noise filter, Windows Update correlation, and scan worker."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Iterable

from PyQt6.QtCore import QThread, pyqtSignal

from .dump_scanner import DumpScanResult, MinidumpInfo, scan_minidumps
from .event_reader import (
    EventRecord,
    GroupedEvent,
    HotfixRecord,
    fetch_events,
    fetch_hotfixes,
    group_events,
)
from .utils import resource_path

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
    def finding_id(self) -> str:
        if self.dump.is_external:
            return f"dmp:ext:{self.dump.path}"
        return f"dmp:{self.dump.filename}"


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

    @property
    def actionable_findings(self) -> list[DiagnosticFinding]:
        return [f for f in self.findings if not f.is_noise]

    @property
    def critical_event_count(self) -> int:
        return sum(f.group.count for f in self.findings if not f.is_noise and f.severity == "critical")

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

        # Pass 1: exact (event_id + provider) match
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
                return entry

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
            return "high" if group.count >= 3 else "medium"
        return "low"

    def analyze(
        self,
        events: list[EventRecord],
        hotfixes: list[HotfixRecord],
        dump_result: DumpScanResult,
        days: int = 7,
        is_demo: bool = False,
    ) -> AnalysisReport:
        grouped = group_events(events)
        findings: list[DiagnosticFinding] = []
        noise_keys: set[tuple[str, int, str]] = set()
        noise_event_count = 0

        for grp in grouped:
            kb_entry = self.kb.match_event(grp)
            is_noise = bool(kb_entry and kb_entry.get("noise", False))
            if is_noise:
                noise_keys.add(grp.key)
                noise_event_count += grp.count

            severity = self._infer_severity(grp, kb_entry)
            drivers = extract_drivers(grp.sample_message)
            bug_code = extract_bugcheck_code(grp.sample_message)
            correlations = correlate_hotfixes(grp.last_seen, hotfixes, window_hours=72) if not is_noise else []

            findings.append(
                DiagnosticFinding(
                    group=grp,
                    kb_entry=kb_entry,
                    severity=severity,
                    is_noise=is_noise,
                    detected_drivers=drivers,
                    bugcheck_code=bug_code,
                    correlations=correlations,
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

        health_score = self._compute_health_score(findings, dump_findings)
        if health_score >= 80:
            health_status = "healthy"
        elif health_score >= 55:
            health_status = "attention"
        else:
            health_status = "critical"

        trends = compute_daily_trends(events, days=days, hide_noise=True, noise_keys=noise_keys)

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
        )

    @staticmethod
    def _compute_health_score(
        findings: list[DiagnosticFinding],
        dump_findings: list[DumpFinding],
    ) -> int:
        penalty = 0
        local_dumps = [df for df in dump_findings if not df.is_external]
        penalty += min(36, len(local_dumps) * 14)

        for f in findings:
            if f.is_noise:
                continue
            if f.severity == "critical":
                penalty += 12 + min(10, (f.group.count - 1) * 2)
            elif f.severity == "high":
                penalty += 6 + min(8, (f.group.count - 1))
            elif f.severity == "medium":
                penalty += 3 + min(4, f.group.count // 3)
            else:
                penalty += 1 if f.group.count >= 5 else 0

        return max(10, min(100, 100 - penalty))


class FullScanWorker(QThread):
    """Runs Event Log collection, HotFix lookup, Minidump scanning, and KB analysis off the UI thread."""

    progress = pyqtSignal(str)
    scan_finished = pyqtSignal(object)
    scan_failed = pyqtSignal(str)

    def __init__(self, days: int = 7, parent=None) -> None:
        super().__init__(parent)
        self.days = days

    def run(self) -> None:
        try:
            self.progress.emit("status.scan_events")
            events = fetch_events(days=self.days, max_events=800)

            self.progress.emit("status.scan_hotfixes")
            try:
                hotfixes = fetch_hotfixes(days=max(60, self.days + 14))
            except Exception:
                hotfixes = []

            self.progress.emit("status.scan_dumps")
            dump_result = scan_minidumps()

            self.progress.emit("status.scan_analyze")
            analyzer = Analyzer()
            report = analyzer.analyze(
                events=events,
                hotfixes=hotfixes,
                dump_result=dump_result,
                days=self.days,
                is_demo=False,
            )
            self.scan_finished.emit(report)
        except Exception as exc:
            self.scan_failed.emit(str(exc))
