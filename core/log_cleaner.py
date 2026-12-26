"""Safe crash dump cleanup (Recycle Bin) and Windows Event Log clearing (System/Application only)."""

from __future__ import annotations

import ctypes
import os
import subprocess
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

from PyQt6.QtCore import QThread, pyqtSignal

from .dump_scanner import MinidumpInfo
from .utils import is_admin, subprocess_flags

# Strict allowlist: Security log is NEVER cleared to avoid AV/EDR false positives.
ALLOWED_CLEAR_CHANNELS: tuple[str, ...] = ("System", "Application")

_FO_DELETE = 3
_FOF_SILENT = 0x0004
_FOF_NOCONFIRMATION = 0x0010
_FOF_ALLOWUNDO = 0x0040
_FOF_NOERRORUI = 0x0400


class _SHFILEOPSTRUCTW(ctypes.Structure):
    if ctypes.sizeof(ctypes.c_void_p) == 4:
        _pack_ = 1
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("wFunc", wintypes.UINT),
        ("pFrom", wintypes.LPCWSTR),
        ("pTo", wintypes.LPCWSTR),
        ("fFlags", wintypes.WORD),
        ("fAnyOperationsAborted", wintypes.BOOL),
        ("hNameMappings", wintypes.LPVOID),
        ("lpszProgressTitle", wintypes.LPCWSTR),
    ]


@dataclass(slots=True)
class DumpDeleteResult:
    path: str
    ok: bool
    error: str = ""
    needs_admin: bool = False
    recycled: bool = False
    bytes_freed: int = 0


@dataclass(slots=True)
class BulkDumpDeleteResult:
    deleted_paths: list[str] = field(default_factory=list)
    failed_paths: list[tuple[str, str]] = field(default_factory=list)
    needs_admin_paths: list[str] = field(default_factory=list)
    total_bytes_freed: int = 0


@dataclass(slots=True)
class EventLogClearResult:
    ok: bool
    cleared_channels: list[str] = field(default_factory=list)
    backup_files: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    needs_admin: bool = False
    simulated: bool = False


def _allowed_dump_roots() -> list[Path]:
    roots = [
        Path(r"C:\Windows\Minidump").resolve(),
        Path(r"C:\Windows\LiveKernelReports").resolve(),
    ]
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        roots.append((Path(local_app) / "CrashDumps").resolve())
    return roots


def is_allowed_local_dump(path: Path) -> bool:
    """Return True only for .dmp files inside Windows crash dump directories."""
    if path.suffix.lower() != ".dmp":
        return False
    try:
        resolved = path.resolve()
    except OSError:
        return False
    for root in _allowed_dump_roots():
        try:
            if resolved.is_relative_to(root):
                return True
        except (ValueError, TypeError):
            continue
    return False


def requires_admin_for_dump(path: Path) -> bool:
    """Return True if deleting the dump requires elevated Administrator privileges."""
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    for root in (
        Path(r"C:\Windows\Minidump").resolve(),
        Path(r"C:\Windows\LiveKernelReports").resolve(),
    ):
        try:
            if resolved.is_relative_to(root):
                return True
        except (ValueError, TypeError):
            continue
    return False


def send_to_recycle_bin(path: Path) -> tuple[bool, str]:
    """Send a file to the Windows Recycle Bin via SHFileOperationW (FOF_ALLOWUNDO)."""
    if os.name != "nt":
        return False, "Recycle Bin is only supported on Windows."
    try:
        resolved = str(path.resolve())
        op = _SHFILEOPSTRUCTW()
        op.hwnd = None
        op.wFunc = _FO_DELETE
        op.pFrom = resolved + "\0\0"
        op.pTo = None
        op.fFlags = _FOF_ALLOWUNDO | _FOF_NOCONFIRMATION | _FOF_NOERRORUI | _FOF_SILENT
        op.fAnyOperationsAborted = False
        op.hNameMappings = None
        op.lpszProgressTitle = None
        rc = int(ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op)))
        if rc == 0 and not op.fAnyOperationsAborted and not path.exists():
            return True, ""
        if rc in (5, 0x78, 120):
            return False, "access_denied"
        return False, f"Recycle Bin operation failed (code {rc})"
    except PermissionError:
        return False, "access_denied"
    except Exception as exc:
        return False, str(exc)


def delete_dump_file(
    path: Path,
    *,
    use_recycle_bin: bool = True,
    allow_any_path_for_test: bool = False,
) -> DumpDeleteResult:
    """Safely remove a single local crash dump file (preferring the Windows Recycle Bin)."""
    path_str = str(path)
    if not allow_any_path_for_test and not is_allowed_local_dump(path):
        return DumpDeleteResult(
            path=path_str,
            ok=False,
            error="Path is outside allowed Windows crash dump directories.",
        )

    if not path.exists():
        return DumpDeleteResult(path=path_str, ok=True, recycled=False, bytes_freed=0)

    try:
        size = int(path.stat().st_size)
    except OSError:
        size = 0

    if not allow_any_path_for_test and requires_admin_for_dump(path) and not is_admin():
        return DumpDeleteResult(
            path=path_str,
            ok=False,
            error="access_denied",
            needs_admin=True,
        )

    if use_recycle_bin:
        ok, err = send_to_recycle_bin(path)
        return DumpDeleteResult(
            path=path_str,
            ok=ok,
            error=err,
            needs_admin=(err == "access_denied"),
            recycled=ok,
            bytes_freed=(size if ok else 0),
        )

    try:
        path.unlink()
        return DumpDeleteResult(
            path=path_str,
            ok=True,
            recycled=False,
            bytes_freed=size,
        )
    except PermissionError:
        return DumpDeleteResult(path=path_str, ok=False, error="access_denied", needs_admin=True)
    except OSError as exc:
        return DumpDeleteResult(path=path_str, ok=False, error=str(exc))


def find_old_dumps(
    dumps: Iterable[MinidumpInfo],
    older_than_days: int = 30,
    now: datetime | None = None,
) -> list[MinidumpInfo]:
    """Return local (non-external) crash dumps older than the specified number of days."""
    days = max(1, int(older_than_days))
    cutoff = (now or datetime.now()) - timedelta(days=days)
    return [d for d in dumps if not d.is_external and d.timestamp <= cutoff]


def delete_old_dumps(
    dumps: Iterable[MinidumpInfo],
    older_than_days: int = 30,
    *,
    now: datetime | None = None,
    use_recycle_bin: bool = True,
    allow_any_path_for_test: bool = False,
) -> BulkDumpDeleteResult:
    """Move all local crash dumps older than older_than_days to the Recycle Bin."""
    targets = find_old_dumps(dumps, older_than_days=older_than_days, now=now)
    bulk = BulkDumpDeleteResult()
    for info in targets:
        res = delete_dump_file(
            Path(info.path),
            use_recycle_bin=use_recycle_bin,
            allow_any_path_for_test=allow_any_path_for_test,
        )
        if res.ok:
            bulk.deleted_paths.append(res.path)
            bulk.total_bytes_freed += res.bytes_freed
        elif res.needs_admin:
            bulk.needs_admin_paths.append(res.path)
        else:
            bulk.failed_paths.append((res.path, res.error))
    return bulk


def default_event_backup_dir() -> Path:
    """Default folder for optional .evtx backups before clearing Windows Event Logs."""
    return Path.home() / "Documents" / "WhyCrash_Backups"


def _unique_backup_path(backup_dir: Path, channel: str, timestamp: str) -> Path:
    base = backup_dir / f"WhyCrash_{channel}_{timestamp}.evtx"
    if not base.exists():
        return base
    idx = 1
    while True:
        cand = backup_dir / f"WhyCrash_{channel}_{timestamp}_{idx}.evtx"
        if not cand.exists():
            return cand
        idx += 1


def clear_windows_event_logs(
    channels: Iterable[str],
    *,
    backup_dir: Path | None = None,
    demo_mode: bool = False,
    timeout: int = 30,
) -> EventLogClearResult:
    """Clear only allowed Windows Event Log channels (System / Application) with optional .evtx backup.

    Security audit logs and any channel outside ALLOWED_CLEAR_CHANNELS are strictly rejected.
    """
    valid: list[str] = []
    seen: set[str] = set()
    for raw in channels:
        ch = str(raw).strip()
        if ch not in ALLOWED_CLEAR_CHANNELS:
            raise ValueError(
                f"Channel '{ch}' is not allowed. Only {ALLOWED_CLEAR_CHANNELS} may be cleared."
            )
        if ch not in seen:
            seen.add(ch)
            valid.append(ch)

    if not valid:
        raise ValueError("At least one allowed event log channel must be selected.")

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    if demo_mode:
        sim_backups = (
            [str(backup_dir / f"WhyCrash_{ch}_{ts}.evtx") for ch in valid]
            if backup_dir is not None
            else []
        )
        return EventLogClearResult(
            ok=True,
            cleared_channels=valid,
            backup_files=sim_backups,
            errors=[],
            simulated=True,
        )

    if not is_admin():
        return EventLogClearResult(
            ok=False,
            cleared_channels=[],
            backup_files=[],
            errors=["Administrator privileges required."],
            needs_admin=True,
        )

    if backup_dir is not None:
        try:
            backup_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            return EventLogClearResult(
                ok=False,
                cleared_channels=[],
                backup_files=[],
                errors=[f"Failed to create backup directory: {exc}"],
            )

    cleared: list[str] = []
    backups: list[str] = []
    errors: list[str] = []

    for channel in valid:
        cmd = ["wevtutil.exe", "cl", channel]
        backup_path: Path | None = None
        if backup_dir is not None:
            backup_path = _unique_backup_path(backup_dir, channel, ts)
            cmd.append(f"/bu:{backup_path}")
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                creationflags=subprocess_flags(),
            )
            if proc.returncode == 0:
                cleared.append(channel)
                if backup_path is not None:
                    backups.append(str(backup_path))
            else:
                detail = (proc.stderr or proc.stdout or "").strip() or f"Exit code {proc.returncode}"
                errors.append(f"{channel}: {detail}")
        except subprocess.TimeoutExpired:
            errors.append(f"{channel}: timed out after {timeout}s.")
        except Exception as exc:
            errors.append(f"{channel}: {exc}")

    return EventLogClearResult(
        ok=(len(errors) == 0 and len(cleared) > 0),
        cleared_channels=cleared,
        backup_files=backups,
        errors=errors,
    )


class EventLogClearWorker(QThread):
    """Background worker that clears System/Application event logs without freezing the UI."""

    finished_clear = pyqtSignal(object)

    def __init__(
        self,
        channels: Iterable[str],
        backup_dir: Path | None = None,
        demo_mode: bool = False,
        timeout: int = 30,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._channels = list(channels)
        self._backup_dir = backup_dir
        self._demo_mode = bool(demo_mode)
        self._timeout = int(timeout)

    def run(self) -> None:
        try:
            res = clear_windows_event_logs(
                self._channels,
                backup_dir=self._backup_dir,
                demo_mode=self._demo_mode,
                timeout=self._timeout,
            )
        except Exception as exc:
            res = EventLogClearResult(ok=False, errors=[str(exc)])
        self.finished_clear.emit(res)
