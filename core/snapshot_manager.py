"""Local Baseline Snapshot & Diff engine (strictly sanitized, zero PII)."""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from .utils import APP_NAME

if TYPE_CHECKING:
    from .analyzer import AnalysisReport


@dataclass(slots=True)
class SnapshotDiff:
    before_label: str
    before_ts: str
    after_label: str
    after_ts: str
    health_before: int
    health_after: int
    health_delta: int
    category_deltas: dict[str, tuple[int, int, int]] = field(default_factory=dict)
    new_updates: list[str] = field(default_factory=list)
    changed_drivers: list[tuple[str, str, str]] = field(default_factory=list)
    new_incidents: list[str] = field(default_factory=list)
    resolved_incidents: list[str] = field(default_factory=list)
    new_dumps: list[str] = field(default_factory=list)
    disk_changes: list[str] = field(default_factory=list)
    app_crash_delta: int = 0


def default_snapshots_dir() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / APP_NAME / "snapshots"
    return base


def build_snapshot(report: AnalysisReport, label: str = "", is_baseline: bool = False) -> dict:
    """Build a lightweight, privacy-safe JSON snapshot dictionary (no host/user/serials)."""
    categories = {c.key: int(c.score) for c in report.category_scores}
    incidents = [
        {
            "id": inc.incident_id,
            "title": str(inc.title.get("en") or inc.incident_id),
            "severity": inc.severity,
            "hardware": inc.affected_hardware,
        }
        for inc in report.incidents
    ]
    dumps = [
        {
            "filename": df.dump.filename,
            "bugcheck": df.dump.bugcheck_code,
            "driver": df.dump.suspected_driver,
            "is_lkr": df.is_live_kernel,
        }
        for df in report.dump_findings
        if not df.is_external
    ]
    updates = [
        {
            "kb_id": u.kb_id,
            "title": u.title,
            "category": u.category,
            "installed_on": u.installed_on.strftime("%Y-%m-%d") if u.installed_on else "",
        }
        for u in report.update_entries
    ]
    gpus = []
    drivers = []
    if report.driver_scan:
        gpus = [
            {
                "name": g.name,
                "version": g.friendly_version or g.driver_version,
                "health_state": g.health_state,
            }
            for g in report.driver_scan.gpus
        ]
        drivers = [
            {
                "device_name": d.device_name,
                "version": d.driver_version,
                "device_class": d.device_class,
            }
            for d in report.driver_scan.drivers
        ]
    disks = []
    if report.hardware_scan:
        disks = [
            {
                "name": dk.friendly_name,
                "health_status": dk.health_status,
                "wear_pct": dk.wear_pct,
                "read_errors": dk.read_errors or 0,
                "write_errors": dk.write_errors or 0,
            }
            for dk in report.hardware_scan.disks
        ]

    app_crash_total = sum(c.crash_count for c in getattr(report, "app_crashes", []) or [])
    ts = report.generated_at.isoformat(timespec="seconds")
    return {
        "snapshot_id": uuid.uuid4().hex[:12],
        "created_at": ts,
        "label": label.strip(),
        "is_baseline": bool(is_baseline),
        "days": int(report.days),
        "health_score": int(report.health_score),
        "health_status": report.health_status,
        "categories": categories,
        "bsod_count": int(report.bsod_dump_count),
        "lkr_count": int(report.live_kernel_dump_count),
        "app_crash_count": int(app_crash_total),
        "critical_events": int(report.critical_event_count),
        "incidents": incidents,
        "dumps": dumps,
        "updates": updates,
        "gpus": gpus,
        "drivers": drivers,
        "disks": disks,
    }


def save_snapshot(snapshot: dict, base_dir: Path | None = None, keep_max: int = 20) -> Path:
    folder = base_dir if base_dir is not None else default_snapshots_dir()
    folder.mkdir(parents=True, exist_ok=True)
    snap_id = str(snapshot.get("snapshot_id") or uuid.uuid4().hex[:12])
    ts_clean = str(snapshot.get("created_at") or datetime.now().isoformat()).replace(":", "").replace("-", "")
    prefix = "baseline" if snapshot.get("is_baseline") else "snap"
    out_path = folder / f"{prefix}_{ts_clean[:15]}_{snap_id}.json"
    out_path.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2), encoding="utf-8")

    # Prune oldest non-baseline snapshots beyond keep_max
    non_baselines: list[tuple[str, Path]] = []
    for p in folder.glob("*.json"):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.get("is_baseline"):
                continue
            non_baselines.append((str(data.get("created_at") or ""), p))
        except Exception:
            continue
    non_baselines.sort(key=lambda item: item[0], reverse=True)
    for _ts, old_path in non_baselines[max(1, keep_max):]:
        try:
            old_path.unlink()
        except OSError:
            pass

    return out_path


def list_snapshots(base_dir: Path | None = None) -> list[dict]:
    folder = base_dir if base_dir is not None else default_snapshots_dir()
    if not folder.exists():
        return []
    snaps: list[dict] = []
    for p in folder.glob("*.json"):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "health_score" in data:
                snaps.append(data)
        except Exception:
            continue
    snaps.sort(key=lambda s: str(s.get("created_at") or ""), reverse=True)
    return snaps


def get_baseline_snapshot(base_dir: Path | None = None) -> dict | None:
    snaps = list_snapshots(base_dir=base_dir)
    if not snaps:
        return None
    for s in snaps:
        if s.get("is_baseline"):
            return s
    return snaps[0]


def compute_snapshot_diff(before: dict, after: dict) -> SnapshotDiff:
    h_before = int(before.get("health_score", 0))
    h_after = int(after.get("health_score", 0))

    b_cats = before.get("categories") or {}
    a_cats = after.get("categories") or {}
    cat_deltas: dict[str, tuple[int, int, int]] = {}
    for key in ("stability", "drivers", "network", "apps"):
        bv = int(b_cats.get(key, 100))
        av = int(a_cats.get(key, 100))
        cat_deltas[key] = (bv, av, av - bv)

    b_upd_keys = {
        (str(u.get("kb_id") or "").upper(), str(u.get("title") or "").strip().lower())
        for u in (before.get("updates") or [])
    }
    new_updates: list[str] = []
    for u in after.get("updates") or []:
        kb = str(u.get("kb_id") or "").strip()
        title = str(u.get("title") or "").strip()
        uk = (kb.upper(), title.lower())
        if uk not in b_upd_keys and (kb or title):
            new_updates.append(f"{kb} — {title}" if kb and title else (kb or title))

    b_drvs: dict[str, str] = {}
    for g in before.get("gpus") or []:
        name = str(g.get("name") or "").strip()
        if name:
            b_drvs[name] = str(g.get("version") or "")
    for d in before.get("drivers") or []:
        name = str(d.get("device_name") or "").strip()
        if name and name not in b_drvs:
            b_drvs[name] = str(d.get("version") or "")

    a_drvs: dict[str, str] = {}
    for g in after.get("gpus") or []:
        name = str(g.get("name") or "").strip()
        if name:
            a_drvs[name] = str(g.get("version") or "")
    for d in after.get("drivers") or []:
        name = str(d.get("device_name") or "").strip()
        if name and name not in a_drvs:
            a_drvs[name] = str(d.get("version") or "")

    changed_drivers: list[tuple[str, str, str]] = []
    for name, new_ver in a_drvs.items():
        if name in b_drvs and b_drvs[name] != new_ver:
            changed_drivers.append((name, b_drvs[name], new_ver))

    b_inc_map = {str(i.get("id") or i.get("title")): str(i.get("title") or "") for i in (before.get("incidents") or [])}
    a_inc_map = {str(i.get("id") or i.get("title")): str(i.get("title") or "") for i in (after.get("incidents") or [])}
    new_incidents = [title for iid, title in a_inc_map.items() if iid not in b_inc_map]
    resolved_incidents = [title for iid, title in b_inc_map.items() if iid not in a_inc_map]

    b_dump_files = {str(d.get("filename") or "") for d in (before.get("dumps") or [])}
    new_dumps: list[str] = []
    for d in after.get("dumps") or []:
        fn = str(d.get("filename") or "")
        if fn and fn not in b_dump_files:
            tag = "[LKR] " if d.get("is_lkr") else ""
            code = str(d.get("bugcheck") or "")
            new_dumps.append(f"{tag}{fn} ({code})" if code else f"{tag}{fn}")

    b_disks = {str(dk.get("name") or ""): dk for dk in (before.get("disks") or [])}
    disk_changes: list[str] = []
    for dk in after.get("disks") or []:
        name = str(dk.get("name") or "")
        prev = b_disks.get(name)
        if not prev:
            continue
        notes: list[str] = []
        if prev.get("health_status") != dk.get("health_status"):
            notes.append(f"{prev.get('health_status')} -> {dk.get('health_status')}")
        bw, aw = prev.get("wear_pct"), dk.get("wear_pct")
        if bw is not None and aw is not None and bw != aw:
            notes.append(f"wear {bw}% -> {aw}%")
        be = int(prev.get("read_errors") or 0) + int(prev.get("write_errors") or 0)
        ae = int(dk.get("read_errors") or 0) + int(dk.get("write_errors") or 0)
        if be != ae:
            notes.append(f"errors {be} -> {ae}")
        if notes:
            disk_changes.append(f"{name}: {', '.join(notes)}")

    return SnapshotDiff(
        before_label=str(before.get("label") or ""),
        before_ts=str(before.get("created_at") or "")[:16].replace("T", " "),
        after_label=str(after.get("label") or ""),
        after_ts=str(after.get("created_at") or "")[:16].replace("T", " "),
        health_before=h_before,
        health_after=h_after,
        health_delta=h_after - h_before,
        category_deltas=cat_deltas,
        new_updates=new_updates,
        changed_drivers=changed_drivers,
        new_incidents=new_incidents,
        resolved_incidents=resolved_incidents,
        new_dumps=new_dumps,
        disk_changes=disk_changes,
        app_crash_delta=int(after.get("app_crash_count", 0)) - int(before.get("app_crash_count", 0)),
    )
