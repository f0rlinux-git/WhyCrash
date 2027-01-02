"""Native Windows PowerShell Event Log & HotFix collector, grouper, and Live Watch worker."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable, Sequence

from PyQt6.QtCore import QThread, pyqtSignal

from .utils import parse_iso_datetime, subprocess_flags

LEVEL_NAMES = {
    1: "Critical",
    2: "Error",
    3: "Warning",
    4: "Information",
}


@dataclass(slots=True)
class EventRecord:
    record_id: int
    time_created: datetime
    log_name: str
    provider: str
    event_id: int
    level: int
    message: str
    event_data: dict[str, str] = field(default_factory=dict)

    @property
    def level_name(self) -> str:
        return LEVEL_NAMES.get(self.level, "Information")


def _parse_event_data(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in raw.items():
        ks = str(k or "").strip()
        if ks and v is not None:
            out[ks] = str(v).strip()
    return out


@dataclass(slots=True)
class GroupedEvent:
    provider: str
    event_id: int
    log_name: str
    level: int
    count: int
    first_seen: datetime
    last_seen: datetime
    sample_message: str
    records: list[EventRecord] = field(default_factory=list)

    @property
    def key(self) -> tuple[str, int, str]:
        return (self.provider, self.event_id, self.log_name)

    @property
    def level_name(self) -> str:
        return LEVEL_NAMES.get(self.level, "Information")


@dataclass(slots=True)
class HotfixRecord:
    hotfix_id: str
    description: str
    installed_on: datetime | None
    installed_by: str = ""


def run_powershell_json(script: str, timeout: int = 45) -> list[dict]:
    """Execute a PowerShell snippet and parse UTF-8 JSON output safely without flashing CMD."""
    wrapped = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        + script
    )
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        wrapped,
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=subprocess_flags(),
    )
    raw = (proc.stdout or "").strip()
    if not raw:
        return []

    # Strip accidental BOM or leading non-JSON warnings
    if raw.startswith("\ufeff"):
        raw = raw.lstrip("\ufeff").strip()
    if raw[0] not in "[{":
        idx_arr = raw.find("[")
        idx_obj = raw.find("{")
        candidates = [i for i in (idx_arr, idx_obj) if i != -1]
        if not candidates:
            return []
        raw = raw[min(candidates):]

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return []

    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    if isinstance(parsed, dict):
        return [parsed]
    return []


def fetch_events(
    days: int = 7,
    logs: Sequence[str] = ("System", "Application"),
    levels: Sequence[int] = (1, 2, 3),
    max_events: int = 800,
    since: datetime | None = None,
) -> list[EventRecord]:
    """Fetch Windows Event Log records via Get-WinEvent."""
    if since is not None:
        start_dt = since
    else:
        start_dt = datetime.now() - timedelta(days=max(1, days))
    start_iso = start_dt.strftime("%Y-%m-%dT%H:%M:%S")

    safe_logs = ",".join(f"'{log}'" for log in logs)
    safe_levels = ",".join(str(int(lvl)) for lvl in levels)
    per_log_limit = max(10, int(max_events))

    ps_script = (
        f"$start = [datetime]::Parse('{start_iso}'); "
        f"$logs = @({safe_logs}); "
        "$out = New-Object System.Collections.Generic.List[object]; "
        "foreach ($ln in $logs) { "
        f"  $evts = Get-WinEvent -FilterHashtable @{{LogName=$ln; Level=@({safe_levels}); StartTime=$start}} "
        f"    -MaxEvents {per_log_limit} -ErrorAction SilentlyContinue; "
        "  if ($evts) { "
        "    foreach ($e in $evts) { "
        "      $msg = ''; "
        "      if ($e.Message) { "
        "        $msg = $e.Message.Trim(); "
        "      } elseif ($e.Properties -and $e.Properties.Count -gt 0) { "
        "        $parts = @($e.Properties | ForEach-Object { "
        "          if ($null -ne $_.Value -and $_.Value -isnot [byte[]]) { "
        "            $s = $_.Value.ToString().Trim(); "
        "            if ($s) { $s } "
        "          } "
        "        }); "
        "        if ($parts.Count -gt 0) { $msg = ($parts -join ' | ') } "
        "      }; "
        "      if ($msg.Length -gt 2500) { $msg = $msg.Substring(0, 2500) }; "
        "      $ed = @{}; "
        "      if ($e.Id -eq 41 -or $e.ProviderName -like '*WHEA-Logger*') { "
        "        try { "
        "          $xml = [xml]$e.ToXml(); "
        "          foreach ($n in $xml.Event.EventData.Data) { if ($n.Name) { $ed[[string]$n.Name] = [string]$n.'#text' } } "
        "        } catch {} "
        "      }; "
        "      $out.Add([PSCustomObject]@{ "
        "        RecordId = [int64]$e.RecordId; "
        "        TimeCreated = $e.TimeCreated.ToString('o'); "
        "        LogName = $e.LogName; "
        "        ProviderName = $e.ProviderName; "
        "        Id = [int]$e.Id; "
        "        Level = [int]$e.Level; "
        "        Message = $msg; "
        "        EventData = $ed "
        "      }) "
        "    } "
        "  } "
        "}; "
        "if ($out.Count -eq 0) { '[]' } else { "
        "  $out | Sort-Object TimeCreated -Descending | ConvertTo-Json -Depth 3 -Compress "
        "}"
    )

    rows = run_powershell_json(ps_script, timeout=60)
    records: list[EventRecord] = []
    for row in rows:
        ts = parse_iso_datetime(row.get("TimeCreated")) or datetime.now()
        try:
            event_id = int(row.get("Id") or 0)
        except (TypeError, ValueError):
            event_id = 0
        try:
            record_id = int(row.get("RecordId") or 0)
        except (TypeError, ValueError):
            record_id = 0
        try:
            level = int(row.get("Level") or 3)
        except (TypeError, ValueError):
            level = 3

        records.append(
            EventRecord(
                record_id=record_id,
                time_created=ts,
                log_name=str(row.get("LogName") or "System"),
                provider=str(row.get("ProviderName") or "Unknown"),
                event_id=event_id,
                level=level,
                message=str(row.get("Message") or ""),
                event_data=_parse_event_data(row.get("EventData")),
            )
        )
    records.sort(key=lambda r: r.time_created, reverse=True)
    return records


def fetch_hotfixes(days: int = 90) -> list[HotfixRecord]:
    """Fetch installed Windows updates via Get-HotFix."""
    ps_script = (
        "$hfs = Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object { "
        "  $dt = $null; "
        "  if ($_.InstalledOn) { "
        "    try { $dt = $_.InstalledOn.ToString('yyyy-MM-dd') } catch { $dt = [string]$_.InstalledOn } "
        "  }; "
        "  [PSCustomObject]@{ "
        "    HotFixID = [string]$_.HotFixID; "
        "    Description = [string]$_.Description; "
        "    InstalledOn = $dt; "
        "    InstalledBy = [string]$_.InstalledBy "
        "  } "
        "}; "
        "if (-not $hfs) { '[]' } else { @($hfs) | ConvertTo-Json -Depth 2 -Compress }"
    )
    rows = run_powershell_json(ps_script, timeout=30)
    cutoff = datetime.now() - timedelta(days=max(1, days)) if days > 0 else None
    results: list[HotfixRecord] = []
    for row in rows:
        kb = str(row.get("HotFixID") or "").strip()
        if not kb:
            continue
        installed_on = parse_iso_datetime(row.get("InstalledOn"))
        if cutoff and installed_on and installed_on < cutoff:
            continue
        results.append(
            HotfixRecord(
                hotfix_id=kb,
                description=str(row.get("Description") or "Update").strip(),
                installed_on=installed_on,
                installed_by=str(row.get("InstalledBy") or "").strip(),
            )
        )
    results.sort(key=lambda h: h.installed_on or datetime.min, reverse=True)
    return results


def group_events(events: Iterable[EventRecord]) -> list[GroupedEvent]:
    """Group events by (provider, event_id, log_name) ordered by severity and frequency."""
    buckets: dict[tuple[str, int, str], list[EventRecord]] = {}
    for ev in events:
        key = (ev.provider, ev.event_id, ev.log_name)
        buckets.setdefault(key, []).append(ev)

    groups: list[GroupedEvent] = []
    for (provider, event_id, log_name), recs in buckets.items():
        recs.sort(key=lambda r: r.time_created, reverse=True)
        worst_level = min(r.level for r in recs)
        sample_msg = next((r.message for r in recs if r.message.strip()), "")
        groups.append(
            GroupedEvent(
                provider=provider,
                event_id=event_id,
                log_name=log_name,
                level=worst_level,
                count=len(recs),
                first_seen=recs[-1].time_created,
                last_seen=recs[0].time_created,
                sample_message=sample_msg,
                records=recs,
            )
        )

    groups.sort(key=lambda g: (g.level, -g.count, -g.last_seen.timestamp()))
    return groups


def fetch_events_from_evtx(
    path: Path,
    max_events: int = 800,
    timeout: int = 45,
) -> list[EventRecord]:
    """Import Critical/Error/Warning records from an external exported .evtx log file."""
    escaped = str(path).replace("'", "''")
    limit = max(10, int(max_events))
    ps_script = (
        f"$out = New-Object System.Collections.Generic.List[object]; "
        f"$evts = Get-WinEvent -Path '{escaped}' -MaxEvents {limit} -ErrorAction SilentlyContinue | "
        "  Where-Object { $_.Level -in @(1,2,3) }; "
        "if ($evts) { "
        "  foreach ($e in $evts) { "
        "    $msg = ''; "
        "    if ($e.Message) { $msg = $e.Message.Trim() } "
        "    elseif ($e.Properties -and $e.Properties.Count -gt 0) { "
        "      $parts = @($e.Properties | ForEach-Object { "
        "        if ($null -ne $_.Value -and $_.Value -isnot [byte[]]) { $s = $_.Value.ToString().Trim(); if ($s) { $s } } "
        "      }); "
        "      if ($parts.Count -gt 0) { $msg = ($parts -join ' | ') } "
        "    }; "
        "    if ($msg.Length -gt 2500) { $msg = $msg.Substring(0, 2500) }; "
        "    $ed = @{}; "
        "    if ($e.Id -eq 41 -or $e.ProviderName -like '*WHEA-Logger*') { "
        "      try { "
        "        $xml = [xml]$e.ToXml(); "
        "        foreach ($n in $xml.Event.EventData.Data) { if ($n.Name) { $ed[[string]$n.Name] = [string]$n.'#text' } } "
        "      } catch {} "
        "    }; "
        "    $out.Add([PSCustomObject]@{ "
        "      RecordId = [int64]$e.RecordId; "
        "      TimeCreated = $e.TimeCreated.ToString('o'); "
        "      LogName = [string]$e.LogName; "
        "      ProviderName = [string]$e.ProviderName; "
        "      Id = [int]$e.Id; "
        "      Level = [int]$e.Level; "
        "      Message = $msg; "
        "      EventData = $ed "
        "    }) "
        "  } "
        "}; "
        "if ($out.Count -eq 0) { '[]' } else { "
        "  $out | Sort-Object TimeCreated -Descending | ConvertTo-Json -Depth 3 -Compress "
        "}"
    )
    rows = run_powershell_json(ps_script, timeout=timeout)
    tag_name = f"[EXT] {path.name}"
    records: list[EventRecord] = []
    for row in rows:
        ts = parse_iso_datetime(row.get("TimeCreated")) or datetime.now()
        try:
            event_id = int(row.get("Id") or 0)
        except (TypeError, ValueError):
            event_id = 0
        try:
            record_id = int(row.get("RecordId") or 0)
        except (TypeError, ValueError):
            record_id = 0
        try:
            level = int(row.get("Level") or 3)
        except (TypeError, ValueError):
            level = 3
        records.append(
            EventRecord(
                record_id=record_id,
                time_created=ts,
                log_name=tag_name,
                provider=str(row.get("ProviderName") or "Unknown"),
                event_id=event_id,
                level=level,
                message=str(row.get("Message") or ""),
                event_data=_parse_event_data(row.get("EventData")),
            )
        )
    records.sort(key=lambda r: r.time_created, reverse=True)
    return records


class LiveWatchWorker(QThread):
    """Background polling worker that streams newly arrived Event Log entries, crash dumps, and disk SMART alerts."""

    new_events = pyqtSignal(list)
    new_dumps = pyqtSignal(list)
    smart_alert = pyqtSignal(dict)
    status_changed = pyqtSignal(str)
    error_occurred = pyqtSignal(str)

    def __init__(
        self,
        interval_sec: int = 5,
        smart_check_every: int = 6,
        demo_mode: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.interval_sec = max(2, interval_sec)
        self._smart_check_every = max(1, int(smart_check_every))
        self._demo_mode = bool(demo_mode)
        self._running = True
        self._seen: set[tuple[str, int]] = set()
        self._seen_dumps: set[str] = set()
        self._disk_states: dict[str, tuple[str, bool]] = {}
        self._last_poll = datetime.now() - timedelta(seconds=10)
        self._poll_counter = 0

    def seed_seen(self, events: Iterable[EventRecord]) -> None:
        for ev in events:
            self._seen.add((ev.log_name, ev.record_id))
        self._last_poll = datetime.now() - timedelta(seconds=5)

    def seed_seen_dumps(self, paths: Iterable[str]) -> None:
        for p in paths:
            if p:
                self._seen_dumps.add(str(p).lower())

    def seed_seen_disks(self, disks: Iterable) -> None:
        for dk in disks:
            dev_id = str(getattr(dk, "device_id", "") or getattr(dk, "friendly_name", "")).strip()
            if not dev_id:
                continue
            status = str(getattr(dk, "health_status", "unknown") or "unknown").lower()
            temp = getattr(dk, "temperature_c", None)
            is_hot = temp is not None and int(temp) >= 60
            self._disk_states[dev_id] = (status, is_hot)

    def stop(self) -> None:
        self._running = False

    def _scan_smart_alerts(self) -> list[dict]:
        from .hardware_scanner import scan_disks_only

        alerts: list[dict] = []
        disks = scan_disks_only()
        for dk in disks:
            dev_id = str(dk.device_id or dk.friendly_name or "").strip()
            if not dev_id:
                continue
            status = str(dk.health_status or "unknown").lower()
            temp = dk.temperature_c
            is_hot = temp is not None and int(temp) >= 60
            prev_status, prev_hot = self._disk_states.get(dev_id, ("healthy", False))
            health_degraded = status in ("warning", "unhealthy") and status != prev_status
            temp_crossed = is_hot and not prev_hot
            self._disk_states[dev_id] = (status, is_hot)
            if health_degraded or temp_crossed:
                alerts.append(
                    {
                        "device_id": dev_id,
                        "name": dk.friendly_name or dev_id,
                        "health_status": status,
                        "temperature_c": temp,
                        "wear_pct": dk.wear_pct,
                        "reason": "health" if health_degraded else "temp",
                    }
                )
        return alerts

    def _scan_new_dumps(self) -> list:
        from .dump_scanner import parse_minidump

        candidates: list[Path] = []
        for root in (Path(r"C:\Windows\Minidump"), Path(r"C:\Windows\LiveKernelReports")):
            if not root.exists():
                continue
            dirs = [root]
            if root.name.lower() == "livekernelreports":
                try:
                    for ch in root.iterdir():
                        if ch.is_dir():
                            dirs.append(ch)
                except (PermissionError, OSError):
                    pass
            for d in dirs:
                try:
                    for entry in d.iterdir():
                        if entry.is_file() and entry.suffix.lower() == ".dmp":
                            key = str(entry).lower()
                            if key not in self._seen_dumps:
                                candidates.append(entry)
                except (PermissionError, OSError):
                    continue

        parsed = []
        for entry in candidates:
            self._seen_dumps.add(str(entry).lower())
            try:
                parsed.append(parse_minidump(entry))
            except Exception:
                continue
        return parsed

    def run(self) -> None:
        self.status_changed.emit("running")
        while self._running:
            self._poll_counter += 1
            try:
                now = datetime.now()
                fetched = fetch_events(since=self._last_poll, max_events=50)
                self._last_poll = now - timedelta(seconds=2)

                fresh: list[EventRecord] = []
                for ev in fetched:
                    token = (ev.log_name, ev.record_id)
                    if token not in self._seen:
                        self._seen.add(token)
                        fresh.append(ev)

                if fresh and self._running:
                    self.new_events.emit(fresh)
            except Exception as exc:
                if self._running:
                    self.error_occurred.emit(str(exc))

            if self._running and self._poll_counter % 3 == 0:
                try:
                    fresh_dumps = self._scan_new_dumps()
                    if fresh_dumps and self._running:
                        self.new_dumps.emit(fresh_dumps)
                except Exception:
                    pass

            if self._running and not self._demo_mode and self._poll_counter % self._smart_check_every == 0:
                try:
                    for alert in self._scan_smart_alerts():
                        if self._running:
                            self.smart_alert.emit(alert)
                except Exception:
                    pass

            # Sleep in small slices so stop() responds immediately
            slices = int(self.interval_sec * 4)
            for _ in range(slices):
                if not self._running:
                    break
                self.msleep(250)
        self.status_changed.emit("stopped")
