"""Pure-Python storage volume discovery, disk space analyzer, and installed apps scanner."""

from __future__ import annotations

import ctypes
import os
import re
import shutil
import stat
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PyQt6.QtCore import QObject, QThread, pyqtSignal

if TYPE_CHECKING:
    from .hardware_scanner import HardwareScanResult

_DRIVE_REMOVABLE = 2
_DRIVE_FIXED = 3
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

_DRIVE_LETTER_RE = re.compile(r'(?:^|[\s"\'])([A-Za-z]):[\\/]')

_WINDOWS_ROOT_NAMES = frozenset({
    "windows",
    "programdata",
    "system volume information",
    "$recycle.bin",
    "recovery",
    "msocache",
    "config.msi",
    "$windows.~bt",
    "$windows.~ws",
    "windows.old",
    "perflogs",
})

_WINDOWS_ROOT_FILES = frozenset({
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "dumpstack.log.tmp",
    "bootmgr",
})

_GAME_MARKERS = (
    "steamapps",
    "epic games",
    "riot games",
    "xboxgames",
    "ea games",
    "origin games",
    "ubisoft",
    "gog galaxy",
    "gog games",
    "battle.net",
    "blizzard",
)

_APP_ROOT_NAMES = frozenset({
    "program files",
    "program files (x86)",
    "windowsapps",
})

_TEMP_SEGMENTS = frozenset({
    "temp",
    "tmp",
    "cache",
    "caches",
    "code cache",
    "gpucache",
    "shadercache",
    "inetcache",
    "crashdumps",
})

_INSTALLER_EXTS = frozenset({
    ".exe",
    ".msi",
    ".msix",
    ".msixbundle",
    ".appx",
    ".cab",
})

_VIDEO_EXTS = frozenset({
    ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm",
    ".m4v", ".mpg", ".mpeg", ".ts", ".m2ts", ".3gp",
})

_IMAGE_EXTS = frozenset({
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".heif",
    ".tif", ".tiff", ".raw", ".cr2", ".nef", ".arw", ".svg", ".ico", ".psd",
})

_DOC_EXTS = frozenset({
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".odt", ".ods", ".odp", ".txt", ".md", ".rtf", ".csv", ".tsv",
    ".json", ".xml", ".epub", ".log",
})

_ARCHIVE_EXTS = frozenset({
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz",
    ".iso", ".img", ".vhd", ".vhdx", ".wim",
})

CATEGORY_KEYS: tuple[str, ...] = (
    "games",
    "apps",
    "videos",
    "images",
    "documents",
    "archives",
    "temp_cache",
    "windows_system",
    "other",
)

_SKIP_RELEASE_TYPES = frozenset({"update", "hotfix", "security update"})


@dataclass(slots=True)
class DriveVolumeInfo:
    letter: str
    label: str
    media_type: str  # "NVMe" | "SSD" | "HDD" | "USB" | "Disk"
    bus_type: str
    fs_type: str
    total_bytes: int
    used_bytes: int
    free_bytes: int
    used_pct: float
    is_system: bool
    is_removable: bool


@dataclass(slots=True)
class StorageCategoryItem:
    key: str
    bytes_used: int
    file_count: int
    is_windows_system: bool


@dataclass(slots=True)
class FolderUsageItem:
    path: str
    name: str
    bytes_used: int
    is_windows_system: bool


@dataclass(slots=True)
class DiskSpaceAnalysis:
    drive_letter: str
    total_scanned_bytes: int = 0
    total_files: int = 0
    categories: list[StorageCategoryItem] = field(default_factory=list)
    top_folders_all: list[FolderUsageItem] = field(default_factory=list)
    top_folders_non_windows: list[FolderUsageItem] = field(default_factory=list)
    cancelled: bool = False
    error: str = ""


@dataclass(slots=True)
class InstalledAppInfo:
    name: str
    publisher: str = ""
    version: str = ""
    size_bytes: int = 0
    install_location: str = ""
    drive_letter: str = ""
    install_date: str = ""


def _normalize_letter(drive_letter: str) -> str:
    cleaned = (drive_letter or "").strip().upper()
    for ch in cleaned:
        if "A" <= ch <= "Z":
            return ch
    return ""


def get_logical_drive_mask() -> int:
    """Return Win32 logical drive bitmask (0 on non-Windows or error)."""
    if os.name != "nt":
        return 0
    try:
        k32 = ctypes.windll.kernel32
        k32.GetLogicalDrives.restype = wintypes.DWORD
        return int(k32.GetLogicalDrives())
    except Exception:
        return 0


def _get_volume_info_win32(root: str) -> tuple[str, str]:
    """Return (label, fs_type) for a Windows volume root like 'C:\\'."""
    if os.name != "nt":
        return "", ""
    try:
        k32 = ctypes.windll.kernel32
        k32.GetVolumeInformationW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR,
            wintypes.DWORD,
        ]
        k32.GetVolumeInformationW.restype = wintypes.BOOL
        label_buf = ctypes.create_unicode_buffer(261)
        fs_buf = ctypes.create_unicode_buffer(261)
        ok = k32.GetVolumeInformationW(
            root,
            label_buf,
            len(label_buf),
            None,
            None,
            None,
            fs_buf,
            len(fs_buf),
        )
        if not ok:
            return "", ""
        return label_buf.value.strip(), fs_buf.value.strip()
    except Exception:
        return "", ""


def _get_drive_type_win32(root: str) -> int:
    if os.name != "nt":
        return 0
    try:
        k32 = ctypes.windll.kernel32
        k32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
        k32.GetDriveTypeW.restype = wintypes.UINT
        return int(k32.GetDriveTypeW(root))
    except Exception:
        return 0


def _infer_media_for_volume(
    total_bytes: int,
    is_removable: bool,
    hw: HardwareScanResult | None,
) -> tuple[str, str]:
    """Infer (media_type, bus_type) using removable flag and optional hardware scan."""
    if is_removable:
        return "USB", "USB"
    if hw is not None and hw.disks and total_bytes > 0:
        best_disk = None
        best_diff = 1.0
        for disk in hw.disks:
            if disk.size_bytes <= 0:
                continue
            diff = abs(disk.size_bytes - total_bytes) / float(max(disk.size_bytes, total_bytes))
            if diff <= 0.15 and diff < best_diff:
                best_diff = diff
                best_disk = disk
        if best_disk is not None:
            mt = best_disk.media_type if best_disk.media_type != "Unspecified" else "Disk"
            return mt, best_disk.bus_type or ""
    return "Disk", ""


def list_drive_volumes(hw: HardwareScanResult | None = None) -> list[DriveVolumeInfo]:
    """Enumerate fixed and removable Windows drive volumes purely via Win32 APIs."""
    if os.name != "nt":
        return []
    mask = get_logical_drive_mask()
    if mask == 0:
        return []

    sys_drive = _normalize_letter(os.environ.get("SystemDrive", "C:"))
    volumes: list[DriveVolumeInfo] = []

    for idx in range(26):
        if not (mask & (1 << idx)):
            continue
        letter = chr(ord("A") + idx)
        root = f"{letter}:\\"
        dtype = _get_drive_type_win32(root)
        if dtype not in (_DRIVE_FIXED, _DRIVE_REMOVABLE):
            continue

        is_removable = dtype == _DRIVE_REMOVABLE
        try:
            usage = shutil.disk_usage(root)
            total = int(usage.total)
            used = int(usage.used)
            free = int(usage.free)
        except OSError:
            continue

        if total <= 0:
            continue

        label, fs_type = _get_volume_info_win32(root)
        media_type, bus_type = _infer_media_for_volume(total, is_removable, hw)
        used_pct = round(max(0.0, min(100.0, (used / float(total)) * 100.0)), 1)
        is_system = (letter == sys_drive) and not is_removable

        volumes.append(
            DriveVolumeInfo(
                letter=letter,
                label=label,
                media_type=media_type,
                bus_type=bus_type,
                fs_type=fs_type or "Unknown",
                total_bytes=total,
                used_bytes=used,
                free_bytes=free,
                used_pct=used_pct,
                is_system=is_system,
                is_removable=is_removable,
            )
        )

    volumes.sort(key=lambda v: (not v.is_system, v.is_removable, v.letter))
    return volumes


def _is_windows_rel_parts(parts_lower: tuple[str, ...]) -> bool:
    if not parts_lower:
        return False
    if len(parts_lower) == 1 and parts_lower[0] in _WINDOWS_ROOT_FILES:
        return True
    return parts_lower[0] in _WINDOWS_ROOT_NAMES


def classify_file_category(rel_path: str, file_name: str) -> str:
    """Classify a file relative to the drive root into one of CATEGORY_KEYS."""
    rel_norm = rel_path.replace("/", "\\").strip("\\")
    parts_lower = tuple(p.lower() for p in rel_norm.split("\\") if p)
    name_lower = (file_name or (parts_lower[-1] if parts_lower else "")).lower()
    ext = os.path.splitext(name_lower)[1]

    if _is_windows_rel_parts(parts_lower):
        return "windows_system"
    if len(parts_lower) == 1 and name_lower in _WINDOWS_ROOT_FILES:
        return "windows_system"

    dir_parts = parts_lower[:-1] if len(parts_lower) > 1 else ()
    rel_lower = "\\".join(dir_parts)

    # Check games before generic apps so Steam/Epic under Program Files count as games.
    for marker in _GAME_MARKERS:
        if marker in rel_lower:
            return "games"

    # Temp, caches, and installer packages inside Downloads.
    for seg in dir_parts:
        if seg in _TEMP_SEGMENTS:
            return "temp_cache"
    if "softwaredistribution\\download" in rel_lower:
        return "temp_cache"
    if "downloads" in dir_parts and ext in _INSTALLER_EXTS:
        return "temp_cache"

    # Installed application binaries & resources.
    if parts_lower and parts_lower[0] in _APP_ROOT_NAMES:
        return "apps"
    if "appdata\\local\\programs" in rel_lower:
        return "apps"

    if ext in _VIDEO_EXTS:
        return "videos"
    if ext in _IMAGE_EXTS:
        return "images"
    if ext in _DOC_EXTS:
        return "documents"
    if ext in _ARCHIVE_EXTS:
        return "archives"
    return "other"


def _is_reparse_or_symlink(entry: os.DirEntry[str]) -> bool:
    try:
        if entry.is_symlink():
            return True
    except OSError:
        return True
    try:
        st = entry.stat(follow_symlinks=False)
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
            return True
        if stat.S_ISLNK(st.st_mode):
            return True
    except OSError:
        return True
    return False


class DiskSpaceScanWorker(QThread):
    """Iterative, cancellable os.scandir disk usage analyzer with category & folder tracking."""

    progress_updated = pyqtSignal(int, int)  # (files_scanned, bytes_scanned)
    scan_finished = pyqtSignal(object)  # DiskSpaceAnalysis

    def __init__(
        self,
        drive_letter: str = "C",
        root_path: str | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._drive_letter = _normalize_letter(drive_letter) or "C"
        self._root_path = root_path if root_path is not None else f"{self._drive_letter}:\\"
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        """Request cooperative cancellation of the active scan."""
        self._cancel_event.set()

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def run(self) -> None:
        result = self._scan()
        self.scan_finished.emit(result)

    def _scan(self) -> DiskSpaceAnalysis:
        root = os.path.normpath(self._root_path)
        analysis = DiskSpaceAnalysis(drive_letter=self._drive_letter)

        if not root or not os.path.exists(root):
            analysis.error = f"Path not accessible: {root}"
            return analysis

        cat_bytes: dict[str, int] = {k: 0 for k in CATEGORY_KEYS}
        cat_files: dict[str, int] = {k: 0 for k in CATEGORY_KEYS}
        folder_bytes: dict[str, int] = {}
        folder_meta: dict[str, tuple[str, bool]] = {}  # path -> (display_name, is_windows_system)

        total_bytes = 0
        total_files = 0
        last_emit = time.monotonic()

        # Stack items: (full_dir_path, rel_parts_tuple, rel_parts_lower_tuple)
        stack: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [(root, (), ())]

        while stack:
            if self._cancel_event.is_set():
                analysis.cancelled = True
                break

            cur_dir, cur_parts, cur_parts_lower = stack.pop()
            try:
                it = os.scandir(cur_dir)
            except (PermissionError, FileNotFoundError, OSError):
                continue

            with it:
                for entry in it:
                    if self._cancel_event.is_set():
                        analysis.cancelled = True
                        break

                    if _is_reparse_or_symlink(entry):
                        continue

                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        continue

                    if is_dir:
                        next_parts = cur_parts + (entry.name,)
                        next_lower = cur_parts_lower + (entry.name.lower(),)
                        if len(next_parts) <= 3:
                            fpath = entry.path
                            if fpath not in folder_meta:
                                folder_meta[fpath] = (
                                    "\\".join(next_parts),
                                    _is_windows_rel_parts(next_lower),
                                )
                                folder_bytes[fpath] = 0
                        stack.append((entry.path, next_parts, next_lower))
                        continue

                    try:
                        size = int(entry.stat(follow_symlinks=False).st_size)
                    except (PermissionError, FileNotFoundError, OSError):
                        continue

                    rel_parts = cur_parts + (entry.name,)
                    rel_path = "\\".join(rel_parts)
                    cat = classify_file_category(rel_path, entry.name)
                    cat_bytes[cat] += size
                    cat_files[cat] += 1
                    total_bytes += size
                    total_files += 1

                    # Attribute file size to ancestor folders at depth 1..3.
                    max_d = min(3, len(cur_parts))
                    if max_d > 0:
                        acc_path = root
                        for depth_idx in range(max_d):
                            acc_path = os.path.join(acc_path, cur_parts[depth_idx])
                            if acc_path in folder_bytes:
                                folder_bytes[acc_path] += size

                    now = time.monotonic()
                    if now - last_emit >= 0.15:
                        last_emit = now
                        self.progress_updated.emit(total_files, total_bytes)

        self.progress_updated.emit(total_files, total_bytes)

        analysis.total_scanned_bytes = total_bytes
        analysis.total_files = total_files
        analysis.categories = sorted(
            (
                StorageCategoryItem(
                    key=k,
                    bytes_used=cat_bytes[k],
                    file_count=cat_files[k],
                    is_windows_system=(k == "windows_system"),
                )
                for k in CATEGORY_KEYS
                if cat_files[k] > 0 or cat_bytes[k] > 0
            ),
            key=lambda c: c.bytes_used,
            reverse=True,
        )

        all_items = [
            FolderUsageItem(
                path=path,
                name=folder_meta[path][0],
                bytes_used=b,
                is_windows_system=folder_meta[path][1],
            )
            for path, b in folder_bytes.items()
            if b > 0
        ]
        all_items.sort(key=lambda f: f.bytes_used, reverse=True)
        analysis.top_folders_all = all_items[:25]
        analysis.top_folders_non_windows = [f for f in all_items if not f.is_windows_system][:25]
        return analysis


def _extract_drive_letter(*candidates: str) -> str:
    for text in candidates:
        if not text:
            continue
        m = _DRIVE_LETTER_RE.search(str(text))
        if m:
            return m.group(1).upper()
    return ""


def _reg_str(winreg_mod: Any, key: Any, name: str) -> str:
    try:
        val, _ = winreg_mod.QueryValueEx(key, name)
        return str(val or "").strip()
    except OSError:
        return ""


def _reg_int(winreg_mod: Any, key: Any, name: str) -> int | None:
    try:
        val, _ = winreg_mod.QueryValueEx(key, name)
        if isinstance(val, int):
            return val
        return int(str(val).strip())
    except (OSError, TypeError, ValueError):
        return None


def _format_install_date(raw: str) -> str:
    s = (raw or "").strip()
    if len(s) == 8 and s.isdigit():
        return f"{s[:4]}-{s[4:6]}-{s[6:8]}"
    return s


def list_installed_apps() -> list[InstalledAppInfo]:
    """Read installed desktop applications from Windows Uninstall registry keys."""
    if os.name != "nt":
        return []
    try:
        import winreg
    except ImportError:
        return []

    roots = (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    )

    dedup: dict[tuple[str, str], InstalledAppInfo] = {}

    for hive, subkey_path in roots:
        try:
            parent_key = winreg.OpenKey(hive, subkey_path, 0, winreg.KEY_READ)
        except OSError:
            continue

        with parent_key:
            idx = 0
            while True:
                try:
                    child_name = winreg.EnumKey(parent_key, idx)
                    idx += 1
                except OSError:
                    break

                try:
                    child = winreg.OpenKey(parent_key, child_name, 0, winreg.KEY_READ)
                except OSError:
                    continue

                with child:
                    name = _reg_str(winreg, child, "DisplayName")
                    if not name:
                        continue
                    if _reg_int(winreg, child, "SystemComponent") == 1:
                        continue
                    if _reg_str(winreg, child, "ParentKeyName"):
                        continue
                    rel_type = _reg_str(winreg, child, "ReleaseType").lower()
                    if rel_type in _SKIP_RELEASE_TYPES:
                        continue

                    publisher = _reg_str(winreg, child, "Publisher")
                    version = _reg_str(winreg, child, "DisplayVersion")
                    est_kb = _reg_int(winreg, child, "EstimatedSize")
                    size_bytes = est_kb * 1024 if (est_kb is not None and est_kb > 0) else 0
                    install_loc = _reg_str(winreg, child, "InstallLocation")
                    display_icon = _reg_str(winreg, child, "DisplayIcon")
                    uninstall_str = _reg_str(winreg, child, "UninstallString")
                    install_date = _format_install_date(_reg_str(winreg, child, "InstallDate"))
                    drive_letter = _extract_drive_letter(install_loc, display_icon, uninstall_str)

                    app = InstalledAppInfo(
                        name=name,
                        publisher=publisher,
                        version=version,
                        size_bytes=size_bytes,
                        install_location=install_loc,
                        drive_letter=drive_letter,
                        install_date=install_date,
                    )

                    sig = (name.lower(), version.lower())
                    prev = dedup.get(sig)
                    if prev is None:
                        dedup[sig] = app
                    else:
                        if app.size_bytes > prev.size_bytes:
                            prev.size_bytes = app.size_bytes
                        if not prev.publisher and app.publisher:
                            prev.publisher = app.publisher
                        if not prev.install_location and app.install_location:
                            prev.install_location = app.install_location
                        if not prev.drive_letter and app.drive_letter:
                            prev.drive_letter = app.drive_letter
                        if not prev.install_date and app.install_date:
                            prev.install_date = app.install_date

    apps = list(dedup.values())
    apps.sort(key=lambda a: (-a.size_bytes, a.name.lower()))
    return apps


def generate_demo_drive_volumes() -> list[DriveVolumeInfo]:
    """Generate realistic demo drive volumes including NVMe, SSD, and a nearly-full USB."""
    gb = 1024 ** 3
    return [
        DriveVolumeInfo(
            letter="C",
            label="Windows",
            media_type="NVMe",
            bus_type="NVMe",
            fs_type="NTFS",
            total_bytes=int(953.9 * gb),
            used_bytes=int(744.0 * gb),
            free_bytes=int(209.9 * gb),
            used_pct=78.0,
            is_system=True,
            is_removable=False,
        ),
        DriveVolumeInfo(
            letter="D",
            label="Games & Media",
            media_type="SSD",
            bus_type="SATA",
            fs_type="NTFS",
            total_bytes=int(1863.0 * gb),
            used_bytes=int(1006.0 * gb),
            free_bytes=int(857.0 * gb),
            used_pct=54.0,
            is_system=False,
            is_removable=False,
        ),
        DriveVolumeInfo(
            letter="E",
            label="Backup USB",
            media_type="USB",
            bus_type="USB",
            fs_type="exFAT",
            total_bytes=int(64.0 * gb),
            used_bytes=int(58.9 * gb),
            free_bytes=int(5.1 * gb),
            used_pct=92.0,
            is_system=False,
            is_removable=True,
        ),
    ]


def generate_demo_space_analysis(drive_letter: str = "C") -> DiskSpaceAnalysis:
    """Generate realistic demo disk usage analysis for the selected drive."""
    gb = 1024 ** 3
    letter = _normalize_letter(drive_letter) or "C"

    if letter == "D":
        cats = [
            StorageCategoryItem("games", int(642.0 * gb), 184320, False),
            StorageCategoryItem("videos", int(218.5 * gb), 412, False),
            StorageCategoryItem("archives", int(68.2 * gb), 156, False),
            StorageCategoryItem("images", int(41.0 * gb), 9430, False),
            StorageCategoryItem("documents", int(18.4 * gb), 2180, False),
            StorageCategoryItem("other", int(17.9 * gb), 3490, False),
        ]
        all_folders = [
            FolderUsageItem(r"D:\SteamLibrary", "SteamLibrary", int(412.0 * gb), False),
            FolderUsageItem(r"D:\SteamLibrary\steamapps", "SteamLibrary\\steamapps", int(409.6 * gb), False),
            FolderUsageItem(r"D:\Epic Games", "Epic Games", int(230.0 * gb), False),
            FolderUsageItem(r"D:\Captures\4K", "Captures\\4K", int(152.0 * gb), False),
            FolderUsageItem(r"D:\Backups\ISOs", "Backups\\ISOs", int(68.2 * gb), False),
            FolderUsageItem(r"D:\Photos", "Photos", int(41.0 * gb), False),
            FolderUsageItem(r"D:\Projects", "Projects", int(18.4 * gb), False),
        ]
    elif letter == "E":
        cats = [
            StorageCategoryItem("archives", int(28.4 * gb), 34, False),
            StorageCategoryItem("videos", int(16.2 * gb), 19, False),
            StorageCategoryItem("documents", int(8.1 * gb), 1240, False),
            StorageCategoryItem("images", int(4.3 * gb), 812, False),
            StorageCategoryItem("other", int(1.9 * gb), 95, False),
        ]
        all_folders = [
            FolderUsageItem(r"E:\SystemBackup", "SystemBackup", int(28.4 * gb), False),
            FolderUsageItem(r"E:\TravelVideos", "TravelVideos", int(16.2 * gb), False),
            FolderUsageItem(r"E:\WorkDocs", "WorkDocs", int(8.1 * gb), False),
            FolderUsageItem(r"E:\Photos", "Photos", int(4.3 * gb), False),
        ]
    else:
        cats = [
            StorageCategoryItem("games", int(286.4 * gb), 92410, False),
            StorageCategoryItem("apps", int(134.8 * gb), 68120, False),
            StorageCategoryItem("videos", int(88.2 * gb), 245, False),
            StorageCategoryItem("windows_system", int(76.5 * gb), 142890, True),
            StorageCategoryItem("temp_cache", int(48.6 * gb), 38210, False),
            StorageCategoryItem("documents", int(39.4 * gb), 14320, False),
            StorageCategoryItem("images", int(27.8 * gb), 6810, False),
            StorageCategoryItem("archives", int(22.1 * gb), 118, False),
            StorageCategoryItem("other", int(20.2 * gb), 9140, False),
        ]
        all_folders = [
            FolderUsageItem(r"C:\Program Files (x86)\Steam", "Program Files (x86)\\Steam", int(198.4 * gb), False),
            FolderUsageItem(r"C:\Users\Demo\Videos", "Users\\Demo\\Videos", int(88.2 * gb), False),
            FolderUsageItem(r"C:\Program Files", "Program Files", int(86.1 * gb), False),
            FolderUsageItem(r"C:\Program Files\Epic Games", "Program Files\\Epic Games", int(88.0 * gb), False),
            FolderUsageItem(r"C:\Windows", "Windows", int(48.2 * gb), True),
            FolderUsageItem(r"C:\Users\Demo\Downloads", "Users\\Demo\\Downloads", int(36.7 * gb), False),
            FolderUsageItem(r"C:\Users\Demo\Documents", "Users\\Demo\\Documents", int(34.2 * gb), False),
            FolderUsageItem(r"C:\Users\Demo\Pictures", "Users\\Demo\\Pictures", int(27.8 * gb), False),
            FolderUsageItem(r"C:\ProgramData", "ProgramData", int(16.9 * gb), True),
            FolderUsageItem(r"C:\Users\Demo\AppData", "Users\\Demo\\AppData", int(31.4 * gb), False),
            FolderUsageItem(r"C:\System Volume Information", "System Volume Information", int(11.4 * gb), True),
        ]

    all_folders.sort(key=lambda f: f.bytes_used, reverse=True)
    return DiskSpaceAnalysis(
        drive_letter=letter,
        total_scanned_bytes=sum(c.bytes_used for c in cats),
        total_files=sum(c.file_count for c in cats),
        categories=cats,
        top_folders_all=all_folders[:25],
        top_folders_non_windows=[f for f in all_folders if not f.is_windows_system][:25],
    )


def generate_demo_installed_apps() -> list[InstalledAppInfo]:
    """Generate realistic demo installed applications across C: and D: drives."""
    mb = 1024 ** 2
    apps = [
        InstalledAppInfo("Cyberpunk 2077", "CD PROJEKT RED", "2.12", 78400 * mb, r"D:\SteamLibrary\steamapps\common\Cyberpunk 2077", "D", "2025-11-14"),
        InstalledAppInfo("Red Dead Redemption 2", "Rockstar Games", "1.0.1491", 119200 * mb, r"D:\SteamLibrary\steamapps\common\Red Dead Redemption 2", "D", "2025-09-02"),
        InstalledAppInfo("Unreal Engine 5.4", "Epic Games", "5.4.3", 54800 * mb, r"D:\Epic Games\UE_5.4", "D", "2025-10-18"),
        InstalledAppInfo("Adobe Premiere Pro 2025", "Adobe Inc.", "25.0", 9820 * mb, r"C:\Program Files\Adobe\Adobe Premiere Pro 2025", "C", "2025-12-01"),
        InstalledAppInfo("Docker Desktop", "Docker Inc.", "4.36.0", 4250 * mb, r"C:\Program Files\Docker\Docker", "C", "2025-11-28"),
        InstalledAppInfo("Visual Studio Community 2022", "Microsoft Corporation", "17.12.1", 14200 * mb, r"C:\Program Files\Microsoft Visual Studio\2022", "C", "2025-10-05"),
        InstalledAppInfo("Blender", "Blender Foundation", "4.2.3", 1480 * mb, r"C:\Program Files\Blender Foundation\Blender 4.2", "C", "2025-08-19"),
        InstalledAppInfo("DaVinci Resolve", "Blackmagic Design", "19.1", 6120 * mb, r"C:\Program Files\Blackmagic Design\DaVinci Resolve", "C", "2025-09-25"),
        InstalledAppInfo("Google Chrome", "Google LLC", "131.0.6778", 920 * mb, r"C:\Program Files\Google\Chrome\Application", "C", "2025-12-10"),
        InstalledAppInfo("Mozilla Firefox", "Mozilla", "133.0", 610 * mb, r"C:\Program Files\Mozilla Firefox", "C", "2025-12-08"),
        InstalledAppInfo("Discord", "Discord Inc.", "1.0.9175", 495 * mb, r"C:\Users\Demo\AppData\Local\Discord", "C", "2025-11-04"),
        InstalledAppInfo("OBS Studio", "OBS Project", "30.2.3", 580 * mb, r"C:\Program Files\obs-studio", "C", "2025-10-11"),
        InstalledAppInfo("Spotify", "Spotify AB", "1.2.52", 420 * mb, r"C:\Users\Demo\AppData\Roaming\Spotify", "C", "2025-12-02"),
        InstalledAppInfo("Visual Studio Code", "Microsoft Corporation", "1.96.0", 415 * mb, r"C:\Users\Demo\AppData\Local\Programs\Microsoft VS Code", "C", "2025-12-12"),
        InstalledAppInfo("Steam", "Valve Corporation", "2.10.91", 1180 * mb, r"C:\Program Files (x86)\Steam", "C", "2024-06-20"),
        InstalledAppInfo("VLC media player", "VideoLAN", "3.0.21", 185 * mb, r"C:\Program Files\VideoLAN\VLC", "C", "2025-04-14"),
        InstalledAppInfo("7-Zip 24.08 (x64)", "Igor Pavlov", "24.08", 6 * mb, r"C:\Program Files\7-Zip", "C", "2025-03-03"),
        InstalledAppInfo("Git", "The Git Development Community", "2.47.1", 340 * mb, r"C:\Program Files\Git", "C", "2025-11-22"),
    ]
    apps.sort(key=lambda a: (-a.size_bytes, a.name.lower()))
    return apps


def list_drive_volumes_safe(hw: HardwareScanResult | None = None, is_demo: bool = False) -> list[DriveVolumeInfo]:
    """Convenience helper returning demo volumes when is_demo=True, else live volumes."""
    if is_demo:
        return generate_demo_drive_volumes()
    return list_drive_volumes(hw=hw)


def format_drive_badge(vol: DriveVolumeInfo) -> str:
    """Return compact uppercase media badge label for UI cards."""
    if vol.is_removable:
        return "USB"
    if vol.media_type in ("NVMe", "SSD", "HDD"):
        return vol.media_type
    return "Disk"
