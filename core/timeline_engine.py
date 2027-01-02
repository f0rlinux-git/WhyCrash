"""Unified crash/change timeline builder and causality hint detector for WhyCrash."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any, Iterable

from .utils import parse_iso_datetime

# Tab indices matching ui/main_window.py QStackedWidget order
TAB_OVERVIEW = 0
TAB_EVENTS = 1
TAB_BSOD = 2
TAB_UPDATES = 3
TAB_DRIVERS = 4
TAB_HARDWARE = 5
TAB_STORAGE = 6
TAB_KERNEL = 7
TAB_APP_CENTER = 8


@dataclass(slots=True)
class TimelineItem:
    timestamp: datetime
    lane: str  # "change" | "incident"
    category: str  # "update" | "driver" | "app" | "bsod" | "lkr" | "whea" | "wer" | "network"
    severity: str  # "critical" | "high" | "medium" | "info"
    title: str
    detail: str
    target_tab: int
    target_key: str


@dataclass(slots=True)
class CausalityHint:
    change_item: TimelineItem
    incident_items: list[TimelineItem]
    hours_delta: float
    summary: str


def _normalize_dt(value: Any) -> datetime | None:
    """Convert datetime, date, or ISO string to naive local datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.astimezone().replace(tzinfo=None)
        return value
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day)
    if isinstance(value, str):
        return parse_iso_datetime(value)
    return None


def _short(text: str, limit: int = 120) -> str:
    clean = " ".join(str(text or "").split())
    if len(clean) <= limit:
        return clean
    return clean[: max(0, limit - 1)].rstrip() + "…"


def _extract_network_item(entry: Any) -> TimelineItem | None:
    """Duck-type a network reset record (EventRecord, dict, or custom dataclass)."""
    if entry is None:
        return None

    if isinstance(entry, dict):
        ts = (
            _normalize_dt(entry.get("timestamp"))
            or _normalize_dt(entry.get("time_created"))
            or _normalize_dt(entry.get("last_seen"))
        )
        title = str(
            entry.get("title")
            or entry.get("name")
            or entry.get("provider")
            or "Network Reset"
        ).strip()
        detail = str(
            entry.get("detail")
            or entry.get("message")
            or entry.get("reason")
            or ""
        ).strip()
        sev = str(entry.get("severity") or "medium").lower().strip()
        key = str(entry.get("target_key") or entry.get("key") or title).strip()
        tab = int(entry.get("target_tab", TAB_HARDWARE))
    else:
        ts = (
            _normalize_dt(getattr(entry, "timestamp", None))
            or _normalize_dt(getattr(entry, "time_created", None))
            or _normalize_dt(getattr(entry, "last_seen", None))
        )
        title = str(
            getattr(entry, "title", None)
            or getattr(entry, "name", None)
            or getattr(entry, "provider", None)
            or "Network Reset"
        ).strip()
        detail = str(
            getattr(entry, "detail", None)
            or getattr(entry, "message", None)
            or getattr(entry, "reason", None)
            or ""
        ).strip()
        sev = str(getattr(entry, "severity", None) or "medium").lower().strip()
        key = str(getattr(entry, "target_key", None) or title).strip()
        raw_tab = getattr(entry, "target_tab", None)
        tab = int(raw_tab) if isinstance(raw_tab, int) else TAB_HARDWARE

    if ts is None:
        return None
    if sev not in ("critical", "high", "medium", "info"):
        sev = "medium"

    return TimelineItem(
        timestamp=ts,
        lane="incident",
        category="network",
        severity=sev,
        title=_short(title or "Network Reset", 80),
        detail=_short(detail, 180),
        target_tab=tab,
        target_key=key or "network",
    )


def _in_window(ts: datetime | None, cutoff: datetime, upper: datetime) -> bool:
    return ts is not None and cutoff <= ts <= upper


def build_unified_timeline(
    report: Any,
    days: int = 30,
    network_resets: Iterable[Any] | None = None,
) -> list[TimelineItem]:
    """Chronologically merge updates, driver installs, BSODs, LKRs, WHEA, WER, and network resets."""
    if report is None:
        return []

    win_days = max(1, int(days))
    ref_now = _normalize_dt(getattr(report, "generated_at", None)) or datetime.now()
    cutoff = ref_now - timedelta(days=win_days)
    upper = ref_now + timedelta(hours=2)

    items: list[TimelineItem] = []

    # 1. Windows Updates (prefer rich update_entries, fall back to hotfixes)
    seen_updates: set[tuple[str, date]] = set()
    update_entries = getattr(report, "update_entries", None) or []
    for ue in update_entries:
        ts = _normalize_dt(getattr(ue, "installed_on", None))
        if not _in_window(ts, cutoff, upper) or ts is None:
            continue
        kb_id = str(getattr(ue, "kb_id", "") or "").strip()
        title = str(getattr(ue, "title", "") or kb_id or "Windows Update").strip()
        dedup_key = ((kb_id or title).upper(), ts.date())
        if dedup_key in seen_updates:
            continue
        seen_updates.add(dedup_key)
        cat = str(getattr(ue, "category", "") or "normal").strip()
        status = str(getattr(ue, "result_status", "") or "succeeded").strip()
        detail_parts = [p for p in (kb_id, cat.title() if cat else "", status) if p]
        items.append(
            TimelineItem(
                timestamp=ts,
                lane="change",
                category="update",
                severity="info",
                title=_short(f"{kb_id}: {title}" if kb_id and kb_id not in title else title, 84),
                detail=_short(" • ".join(detail_parts) or title, 160),
                target_tab=TAB_UPDATES,
                target_key=kb_id or title,
            )
        )

    hotfixes = getattr(report, "hotfixes", None) or []
    for hf in hotfixes:
        ts = _normalize_dt(getattr(hf, "installed_on", None))
        if not _in_window(ts, cutoff, upper) or ts is None:
            continue
        kb_id = str(getattr(hf, "hotfix_id", "") or getattr(hf, "kb_id", "") or "").strip()
        desc = str(getattr(hf, "description", "") or "Windows Update").strip()
        dedup_key = ((kb_id or desc).upper(), ts.date())
        if dedup_key in seen_updates:
            continue
        seen_updates.add(dedup_key)
        items.append(
            TimelineItem(
                timestamp=ts,
                lane="change",
                category="update",
                severity="info",
                title=_short(f"{kb_id} ({desc})" if kb_id else desc, 84),
                detail=_short(desc, 160),
                target_tab=TAB_UPDATES,
                target_key=kb_id or desc,
            )
        )

    # 2. Driver install dates (GPUs + signed PnP drivers within window)
    seen_drivers: set[tuple[str, date]] = set()
    driver_scan = getattr(report, "driver_scan", None)
    if driver_scan is not None:
        for gpu in getattr(driver_scan, "gpus", None) or []:
            ts = _normalize_dt(getattr(gpu, "driver_date", None))
            if not _in_window(ts, cutoff, upper) or ts is None:
                continue
            name = str(getattr(gpu, "name", "") or "GPU Driver").strip()
            dedup_key = (name.lower(), ts.date())
            if dedup_key in seen_drivers:
                continue
            seen_drivers.add(dedup_key)
            ver = str(getattr(gpu, "friendly_version", "") or getattr(gpu, "driver_version", "") or "").strip()
            vendor = str(getattr(gpu, "vendor", "") or "").strip()
            detail = " • ".join(p for p in (vendor, f"v{ver}" if ver else "") if p)
            items.append(
                TimelineItem(
                    timestamp=ts,
                    lane="change",
                    category="driver",
                    severity="info",
                    title=_short(name, 84),
                    detail=_short(detail or name, 160),
                    target_tab=TAB_DRIVERS,
                    target_key=name,
                )
            )

        for drv in getattr(driver_scan, "drivers", None) or []:
            ts = _normalize_dt(getattr(drv, "driver_date", None))
            if not _in_window(ts, cutoff, upper) or ts is None:
                continue
            name = str(getattr(drv, "device_name", "") or getattr(drv, "inf_name", "") or "Driver").strip()
            dedup_key = (name.lower(), ts.date())
            if dedup_key in seen_drivers:
                continue
            seen_drivers.add(dedup_key)
            ver = str(getattr(drv, "driver_version", "") or "").strip()
            cls = str(getattr(drv, "device_class", "") or "").strip()
            inf = str(getattr(drv, "inf_name", "") or "").strip()
            detail = " • ".join(p for p in (cls, f"v{ver}" if ver else "", inf) if p)
            items.append(
                TimelineItem(
                    timestamp=ts,
                    lane="change",
                    category="driver",
                    severity="info",
                    title=_short(name, 84),
                    detail=_short(detail or name, 160),
                    target_tab=TAB_DRIVERS,
                    target_key=name or inf,
                )
            )

    # 3. BSODs & LiveKernelReports (local only; skip external imports)
    bsod_timestamps: list[datetime] = []
    dump_findings = getattr(report, "dump_findings", None) or []
    for df in dump_findings:
        if getattr(df, "is_external", False):
            continue
        dump = getattr(df, "dump", None)
        if dump is None:
            continue
        ts = _normalize_dt(getattr(dump, "timestamp", None))
        if not _in_window(ts, cutoff, upper) or ts is None:
            continue

        is_lkr = bool(getattr(df, "is_live_kernel", False) or getattr(dump, "is_live_kernel", False))
        is_um = bool(getattr(df, "is_user_mode", False))
        code = str(getattr(dump, "bugcheck_code", "") or "").strip()
        bc_name = str(getattr(dump, "bugcheck_name", "") or "").strip()
        driver = str(getattr(dump, "suspected_driver", "") or "").strip()
        filename = str(getattr(dump, "filename", "") or "").strip()
        finding_id = str(getattr(df, "finding_id", "") or filename).strip()

        if is_lkr:
            cat = "lkr"
            sev = "high"
            prefix = "LiveKernel"
        elif is_um:
            cat = "wer"
            sev = "medium"
            prefix = "App Dump"
        else:
            cat = "bsod"
            sev = "critical"
            prefix = "BSOD"
            bsod_timestamps.append(ts)

        title = f"{prefix}: {code}" if code else f"{prefix}: {filename}"
        detail_parts = [p for p in (bc_name, driver, filename) if p]
        items.append(
            TimelineItem(
                timestamp=ts,
                lane="incident",
                category=cat,
                severity=sev,
                title=_short(title, 84),
                detail=_short(" • ".join(detail_parts) or filename, 180),
                target_tab=TAB_BSOD,
                target_key=finding_id,
            )
        )

    # 4. WHEA events, Kernel-Power 41 (when not already covered by a dump), and app installs
    raw_events = getattr(report, "raw_events", None) or []
    whea_bucket: dict[datetime, list[Any]] = {}
    kp41_seen: list[datetime] = []
    seen_app_changes: set[tuple[str, date]] = set()
    found_whea_in_raw = False

    for ev in raw_events:
        ts = _normalize_dt(getattr(ev, "time_created", None))
        if not _in_window(ts, cutoff, upper) or ts is None:
            continue
        provider = str(getattr(ev, "provider", "") or "").strip()
        prov_low = provider.lower()
        event_id = int(getattr(ev, "event_id", 0) or 0)
        level = int(getattr(ev, "level", 4) or 4)
        msg = str(getattr(ev, "message", "") or "").strip()

        if "whea" in prov_low:
            found_whea_in_raw = True
            # Bucket bursts within the same 10-minute window so the timeline stays readable
            bucket = ts.replace(minute=(ts.minute // 10) * 10, second=0, microsecond=0)
            whea_bucket.setdefault(bucket, []).append(ev)
        elif "kernel-power" in prov_low and event_id == 41:
            # Skip if a BSOD dump is within 5 minutes (same crash)
            if any(abs((ts - bt).total_seconds()) <= 300 for bt in bsod_timestamps):
                continue
            if any(abs((ts - kt).total_seconds()) <= 120 for kt in kp41_seen):
                continue
            kp41_seen.append(ts)
            items.append(
                TimelineItem(
                    timestamp=ts,
                    lane="incident",
                    category="bsod",
                    severity="critical",
                    title="Kernel-Power 41",
                    detail=_short(msg or "Unexpected shutdown / reboot without clean shutdown", 180),
                    target_tab=TAB_EVENTS,
                    target_key="Kernel-Power:41",
                )
            )
        elif "msiinstaller" in prov_low and event_id in (1033, 11707):
            title = _short(msg.split(".")[0] if msg else f"MSI Install ({event_id})", 80)
            dk = (title.lower(), ts.date())
            if dk not in seen_app_changes and len(seen_app_changes) < 20:
                seen_app_changes.add(dk)
                items.append(
                    TimelineItem(
                        timestamp=ts,
                        lane="change",
                        category="app",
                        severity="info",
                        title=title,
                        detail=_short(msg or f"{provider} Event {event_id}", 160),
                        target_tab=TAB_APP_CENTER,
                        target_key=title,
                    )
                )

    for bucket_ts, evs in sorted(whea_bucket.items()):
        first_ev = evs[0]
        min_level = min(int(getattr(e, "level", 4) or 4) for e in evs)
        ev_id = int(getattr(first_ev, "event_id", 0) or 0)
        count = len(evs)
        title = f"WHEA-Logger {ev_id}" + (f" (×{count})" if count > 1 else "")
        msg = str(getattr(first_ev, "message", "") or "").strip()
        items.append(
            TimelineItem(
                timestamp=_normalize_dt(getattr(first_ev, "time_created", None)) or bucket_ts,
                lane="incident",
                category="whea",
                severity="critical" if min_level <= 1 else "high",
                title=_short(title, 84),
                detail=_short(msg or f"Hardware error event ×{count}", 180),
                target_tab=TAB_EVENTS,
                target_key=f"WHEA-Logger:{ev_id}",
            )
        )

    # Fallback: check grouped findings for WHEA if raw_events omitted them
    if not found_whea_in_raw:
        for finding in getattr(report, "findings", None) or []:
            grp = getattr(finding, "group", None)
            if grp is None:
                continue
            provider = str(getattr(grp, "provider", "") or "")
            if "whea" not in provider.lower():
                continue
            ts = _normalize_dt(getattr(grp, "last_seen", None))
            if not _in_window(ts, cutoff, upper) or ts is None:
                continue
            ev_id = int(getattr(grp, "event_id", 0) or 0)
            count = int(getattr(grp, "count", 1) or 1)
            msg = str(getattr(grp, "sample_message", "") or "")
            items.append(
                TimelineItem(
                    timestamp=ts,
                    lane="incident",
                    category="whea",
                    severity="critical" if getattr(finding, "severity", "") == "critical" else "high",
                    title=_short(f"WHEA-Logger {ev_id}" + (f" (×{count})" if count > 1 else ""), 84),
                    detail=_short(msg or f"Hardware error event ×{count}", 180),
                    target_tab=TAB_EVENTS,
                    target_key=f"WHEA-Logger:{ev_id}",
                )
            )

    # 5. WER App Crashes
    for crash in getattr(report, "app_crashes", None) or []:
        ts = _normalize_dt(getattr(crash, "last_seen", None))
        if not _in_window(ts, cutoff, upper) or ts is None:
            continue
        app_name = str(getattr(crash, "app_name", "") or "App").strip()
        mod = str(getattr(crash, "faulting_module", "") or "").strip()
        code = str(getattr(crash, "exception_code", "") or "").strip()
        cnt = int(getattr(crash, "crash_count", 1) or 1)
        title = f"{app_name}" + (f" (×{cnt})" if cnt > 1 else "")
        detail_parts = [p for p in (mod, code, f"{cnt}x" if cnt > 1 else "") if p]
        items.append(
            TimelineItem(
                timestamp=ts,
                lane="incident",
                category="wer",
                severity="medium",
                title=_short(title, 84),
                detail=_short(" • ".join(detail_parts) or "Application crash (WER)", 180),
                target_tab=TAB_EVENTS,
                target_key=app_name,
            )
        )

    # 6. Optional Network Resets
    if network_resets:
        for nr in network_resets:
            item = _extract_network_item(nr)
            if item is not None and _in_window(item.timestamp, cutoff, upper):
                items.append(item)

    items.sort(
        key=lambda x: (
            x.timestamp,
            0 if x.lane == "change" else 1,
            x.title.lower(),
        )
    )
    return items


def find_causality_hints(
    items: list[TimelineItem],
    max_hours: int = 48,
) -> list[CausalityHint]:
    """Identify change events (update/driver/app) that precede incident clusters within max_hours."""
    if not items:
        return []
    limit_sec = max(1, int(max_hours)) * 3600.0
    changes = [it for it in items if it.lane == "change"]
    incidents = [it for it in items if it.lane == "incident"]
    if not changes or not incidents:
        return []

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "info": 3}
    hints: list[CausalityHint] = []

    for ch in changes:
        matched: list[TimelineItem] = []
        for inc in incidents:
            delta_sec = (inc.timestamp - ch.timestamp).total_seconds()
            if 0.0 <= delta_sec <= limit_sec:
                matched.append(inc)
        if not matched:
            continue
        matched.sort(key=lambda x: x.timestamp)
        hours_delta = max(0.0, (matched[0].timestamp - ch.timestamp).total_seconds() / 3600.0)
        cats = ", ".join(dict.fromkeys(m.category.upper() for m in matched))
        summary = (
            f"{ch.title} preceded {len(matched)} incident(s) ({cats}) "
            f"within {hours_delta:.1f}h."
        )
        hints.append(
            CausalityHint(
                change_item=ch,
                incident_items=matched,
                hours_delta=round(hours_delta, 1),
                summary=summary,
            )
        )

    hints.sort(
        key=lambda h: (
            min(sev_rank.get(m.severity, 3) for m in h.incident_items),
            -len(h.incident_items),
            h.hours_delta,
        )
    )
    return hints
