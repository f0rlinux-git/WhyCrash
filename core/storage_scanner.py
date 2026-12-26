"""Pure-Python storage volume discovery, disk space analyzer, and installed apps scanner."""

from __future__ import annotations

import ctypes
import heapq
import os
import re
import shutil
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PyQt6.QtCore import QObject, QThread, pyqtSignal

from .ntfs_mft import MftUnavailableError, scan_ntfs_mft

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
class FileTreeNode:
    name: str
    rel_path: str
    is_dir: bool
    size_bytes: int = 0
    non_windows_bytes: int = 0
    file_count: int = 0
    non_windows_files: int = 0
    dir_count: int = 0
    non_windows_dirs: int = 0
    mtime: float = 0.0
    category: str = "other"
    is_windows_system: bool = False
    parent: FileTreeNode | None = None
    children: list[FileTreeNode] = field(default_factory=list)

    def effective_size(self, include_windows: bool = True) -> int:
        return self.size_bytes if include_windows else self.non_windows_bytes

    def effective_files(self, include_windows: bool = True) -> int:
        return self.file_count if include_windows else self.non_windows_files

    def effective_dirs(self, include_windows: bool = True) -> int:
        return self.dir_count if include_windows else self.non_windows_dirs

    def visible_children(self, include_windows: bool = True) -> list[FileTreeNode]:
        if include_windows:
            return self.children
        return [
            ch for ch in self.children
            if (not ch.is_windows_system) and (ch.non_windows_bytes > 0 or ch.non_windows_files > 0)
        ]


@dataclass(slots=True)
class ExtensionUsageItem:
    ext: str
    category: str
    bytes_all: int
    files_all: int
    bytes_non_windows: int
    files_non_windows: int


@dataclass(slots=True)
class LargeFileItem:
    name: str
    path: str
    folder: str
    ext: str
    size_bytes: int
    mtime: float
    category: str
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
    scan_engine: str = "parallel_scan"  # "ntfs_mft" | "parallel_scan" | "demo"
    scan_duration_s: float = 0.0
    mft_fallback_reason: str = ""
    root_node: FileTreeNode | None = None
    extensions: list[ExtensionUsageItem] = field(default_factory=list)
    largest_files_all: list[LargeFileItem] = field(default_factory=list)
    largest_files_non_windows: list[LargeFileItem] = field(default_factory=list)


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
    first = parts_lower[0]
    if first.startswith("$"):
        return True
    if len(parts_lower) == 1 and first in _WINDOWS_ROOT_FILES:
        return True
    return first in _WINDOWS_ROOT_NAMES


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


def _aggregate_tree_and_stats(
    drive_letter: str,
    root_path: str,
    root_node: FileTreeNode,
    scan_engine: str,
    duration_s: float,
    mft_fallback_reason: str = "",
    cancelled: bool = False,
) -> DiskSpaceAnalysis:
    """Compute bottom-up folder totals, categories, top folders, extensions & top-100 files."""
    cat_bytes: dict[str, int] = {k: 0 for k in CATEGORY_KEYS}
    cat_files: dict[str, int] = {k: 0 for k in CATEGORY_KEYS}
    ext_stats: dict[str, list[Any]] = {}  # ext -> [cat_bytes_dict, bytes_all, files_all, bytes_nw, files_nw]
    top_all_heap: list[tuple[int, int, LargeFileItem]] = []
    top_nw_heap: list[tuple[int, int, LargeFileItem]] = []
    folder_items: list[FolderUsageItem] = []
    seq = 0

    # Iterative post-order traversal
    stack: list[tuple[FileTreeNode, int, bool]] = [(root_node, 0, False)]
    while stack:
        node, depth, visited = stack.pop()
        if not node.is_dir:
            continue
        if not visited:
            stack.append((node, depth, True))
            for ch in node.children:
                if ch.is_dir:
                    stack.append((ch, depth + 1, False))
            continue

        s_all = 0
        s_nw = 0
        f_all = 0
        f_nw = 0
        d_all = 0
        d_nw = 0
        max_mtime = node.mtime
        cat_contrib: dict[str, int] = {}

        for ch in node.children:
            if ch.is_dir:
                s_all += ch.size_bytes
                f_all += ch.file_count
                d_all += 1 + ch.dir_count
                if not ch.is_windows_system:
                    s_nw += ch.non_windows_bytes
                    f_nw += ch.non_windows_files
                    d_nw += 1 + ch.non_windows_dirs
                if ch.mtime > max_mtime:
                    max_mtime = ch.mtime
            else:
                sz = ch.size_bytes
                s_all += sz
                f_all += 1
                cat = ch.category
                cat_bytes[cat] += sz
                cat_files[cat] += 1
                cat_contrib[cat] = cat_contrib.get(cat, 0) + sz
                is_win = ch.is_windows_system
                if not is_win:
                    s_nw += sz
                    f_nw += 1
                if ch.mtime > max_mtime:
                    max_mtime = ch.mtime

                # Extension bucket
                _, raw_ext = os.path.splitext(ch.name)
                ext = raw_ext.lower() if raw_ext else ""
                bucket = ext_stats.get(ext)
                if bucket is None:
                    bucket = [{}, 0, 0, 0, 0]
                    ext_stats[ext] = bucket
                ecats: dict[str, int] = bucket[0]
                ecats[cat] = ecats.get(cat, 0) + sz
                bucket[1] += sz
                bucket[2] += 1
                if not is_win:
                    bucket[3] += sz
                    bucket[4] += 1

                # Top-100 largest files (min-heap)
                if sz > 0 and (len(top_all_heap) < 100 or sz > top_all_heap[0][0]):
                    full_path = os.path.join(root_path, ch.rel_path) if ch.rel_path else root_path
                    folder_path = os.path.dirname(full_path)
                    item = LargeFileItem(
                        name=ch.name,
                        path=full_path,
                        folder=folder_path,
                        ext=ext,
                        size_bytes=sz,
                        mtime=ch.mtime,
                        category=cat,
                        is_windows_system=is_win,
                    )
                    seq += 1
                    if len(top_all_heap) < 100:
                        heapq.heappush(top_all_heap, (sz, seq, item))
                    else:
                        heapq.heapreplace(top_all_heap, (sz, seq, item))
                if (not is_win) and sz > 0 and (len(top_nw_heap) < 100 or sz > top_nw_heap[0][0]):
                    full_path = os.path.join(root_path, ch.rel_path) if ch.rel_path else root_path
                    folder_path = os.path.dirname(full_path)
                    item = LargeFileItem(
                        name=ch.name,
                        path=full_path,
                        folder=folder_path,
                        ext=ext,
                        size_bytes=sz,
                        mtime=ch.mtime,
                        category=cat,
                        is_windows_system=False,
                    )
                    seq += 1
                    if len(top_nw_heap) < 100:
                        heapq.heappush(top_nw_heap, (sz, seq, item))
                    else:
                        heapq.heapreplace(top_nw_heap, (sz, seq, item))

        node.size_bytes = s_all
        node.non_windows_bytes = s_nw
        node.file_count = f_all
        node.non_windows_files = f_nw
        node.dir_count = d_all
        node.non_windows_dirs = d_nw
        node.mtime = max_mtime
        if node.is_windows_system:
            node.category = "windows_system"
        elif cat_contrib:
            node.category = max(cat_contrib.items(), key=lambda kv: kv[1])[0]
        elif node.children:
            best_ch = max(node.children, key=lambda c: c.size_bytes)
            node.category = best_ch.category

        # Sort children descending by total size
        node.children.sort(key=lambda c: c.size_bytes, reverse=True)

        if 1 <= depth <= 3 and s_all > 0:
            full_path = os.path.join(root_path, node.rel_path)
            folder_items.append(
                FolderUsageItem(
                    path=full_path,
                    name=node.rel_path,
                    bytes_used=s_all,
                    is_windows_system=node.is_windows_system,
                )
            )

    folder_items.sort(key=lambda f: f.bytes_used, reverse=True)
    extensions: list[ExtensionUsageItem] = []
    for ext, bucket in ext_stats.items():
        ecats = bucket[0]
        dom_cat = max(ecats.items(), key=lambda kv: kv[1])[0] if ecats else "other"
        extensions.append(
            ExtensionUsageItem(
                ext=ext,
                category=dom_cat,
                bytes_all=int(bucket[1]),
                files_all=int(bucket[2]),
                bytes_non_windows=int(bucket[3]),
                files_non_windows=int(bucket[4]),
            )
        )
    extensions.sort(key=lambda e: e.bytes_all, reverse=True)

    categories = sorted(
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

    largest_all = [t[2] for t in sorted(top_all_heap, key=lambda x: x[0], reverse=True)]
    largest_nw = [t[2] for t in sorted(top_nw_heap, key=lambda x: x[0], reverse=True)]

    return DiskSpaceAnalysis(
        drive_letter=drive_letter,
        total_scanned_bytes=root_node.size_bytes,
        total_files=root_node.file_count,
        categories=categories,
        top_folders_all=folder_items[:25],
        top_folders_non_windows=[f for f in folder_items if not f.is_windows_system][:25],
        cancelled=cancelled,
        error="",
        scan_engine=scan_engine,
        scan_duration_s=duration_s,
        mft_fallback_reason=mft_fallback_reason,
        root_node=root_node,
        extensions=extensions[:200],
        largest_files_all=largest_all,
        largest_files_non_windows=largest_nw,
    )


def build_analysis_from_mft(
    drive_letter: str,
    dirs: dict[int, tuple[int, str, float]],
    files: list[tuple[int, int, str, int, float]],
    duration_s: float = 0.0,
    cancelled: bool = False,
) -> DiskSpaceAnalysis:
    """Assemble a full FileTreeNode hierarchy and DiskSpaceAnalysis from raw NTFS $MFT records."""
    dl = _normalize_letter(drive_letter) or "C"
    root_path = f"{dl}:\\"
    root_node = FileTreeNode(name=root_path, rel_path="", is_dir=True)

    # NTFS root directory is always MFT record 5
    nodes: dict[int, FileTreeNode] = {5: root_node}
    for rec_id, (_parent_id, name, mtime) in dirs.items():
        if rec_id == 5:
            root_node.mtime = mtime
            continue
        nodes[rec_id] = FileTreeNode(name=name, rel_path="", is_dir=True, mtime=mtime)

    # Link directory parent -> child (guard against orphaned/cyclic refs)
    for rec_id, (parent_id, _name, _mtime) in dirs.items():
        if rec_id == 5 or parent_id == rec_id:
            continue
        parent = nodes.get(parent_id)
        child = nodes.get(rec_id)
        if parent is not None and child is not None:
            child.parent = parent
            parent.children.append(child)

    # Compute rel_path and is_windows_system top-down from root_node (ignores orphans/unlinked!)
    path_stack: list[tuple[FileTreeNode, tuple[str, ...], bool]] = [(root_node, (), False)]
    linked_dirs: set[int] = {5}
    dir_id_by_node = {id(v): k for k, v in nodes.items()}
    while path_stack:
        cur, parts_lower, parent_win = path_stack.pop()
        for ch in cur.children:
            rid = dir_id_by_node.get(id(ch))
            if rid is not None:
                linked_dirs.add(rid)
            ch.rel_path = f"{cur.rel_path}\\{ch.name}" if cur.rel_path else ch.name
            ch_parts = parts_lower + (ch.name.lower(),)
            ch.is_windows_system = parent_win or _is_windows_rel_parts(ch_parts)
            path_stack.append((ch, ch_parts, ch.is_windows_system))

    # Attach files to linked directories only
    for _rec_id, parent_id, name, size_bytes, mtime in files:
        if parent_id not in linked_dirs:
            continue
        parent = nodes.get(parent_id)
        if parent is None:
            continue
        rel_path = f"{parent.rel_path}\\{name}" if parent.rel_path else name
        cat = classify_file_category(rel_path, name)
        is_win = parent.is_windows_system or (cat == "windows_system")
        fnode = FileTreeNode(
            name=name,
            rel_path=rel_path,
            is_dir=False,
            size_bytes=max(0, int(size_bytes)),
            non_windows_bytes=0 if is_win else max(0, int(size_bytes)),
            file_count=1,
            non_windows_files=0 if is_win else 1,
            mtime=mtime,
            category=cat,
            is_windows_system=is_win,
            parent=parent,
        )
        parent.children.append(fnode)

    return _aggregate_tree_and_stats(
        drive_letter=dl,
        root_path=root_path,
        root_node=root_node,
        scan_engine="ntfs_mft",
        duration_s=duration_s,
        cancelled=cancelled,
    )


class DiskSpaceScanWorker(QThread):
    """Hybrid NTFS $MFT + parallel os.scandir disk analyzer producing full tree & stats."""

    progress_updated = pyqtSignal(int, object)  # (files_scanned, bytes_scanned as Python int)
    scan_finished = pyqtSignal(object)  # DiskSpaceAnalysis

    def __init__(
        self,
        drive_letter: str = "C",
        root_path: str | None = None,
        prefer_mft: bool = True,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._drive_letter = _normalize_letter(drive_letter) or "C"
        self._has_root_override = root_path is not None
        self._root_path = root_path if root_path is not None else f"{self._drive_letter}:\\"
        self._prefer_mft = bool(prefer_mft) and (not self._has_root_override)
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        """Request cooperative cancellation of the active scan."""
        self._cancel_event.set()

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def run(self) -> None:
        result = self._scan()
        self.scan_finished.emit(result)

    def _scan_subtree(
        self,
        start_dir: str,
        start_node: FileTreeNode,
        start_parts: tuple[str, ...],
        start_lower: tuple[str, ...],
        counter_lock: threading.Lock,
        shared_counters: list[float],
    ) -> None:
        # [files_count, bytes_sum, last_emit_monotonic]
        stack: list[tuple[str, FileTreeNode, tuple[str, ...], tuple[str, ...]]] = [
            (start_dir, start_node, start_parts, start_lower)
        ]
        local_files = 0
        local_bytes = 0

        while stack:
            if self._cancel_event.is_set():
                return

            cur_dir, cur_node, cur_parts, cur_lower = stack.pop()
            try:
                it = os.scandir(cur_dir)
            except (PermissionError, FileNotFoundError, OSError):
                continue

            with it:
                for entry in it:
                    if self._cancel_event.is_set():
                        return
                    if _is_reparse_or_symlink(entry):
                        continue
                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        continue

                    next_parts = cur_parts + (entry.name,)
                    next_lower = cur_lower + (entry.name.lower(),)
                    rel_path = "\\".join(next_parts)

                    if is_dir:
                        is_win = cur_node.is_windows_system or _is_windows_rel_parts(next_lower)
                        try:
                            d_mtime = float(entry.stat(follow_symlinks=False).st_mtime)
                        except OSError:
                            d_mtime = 0.0
                        child_dir = FileTreeNode(
                            name=entry.name,
                            rel_path=rel_path,
                            is_dir=True,
                            mtime=d_mtime,
                            is_windows_system=is_win,
                            parent=cur_node,
                        )
                        cur_node.children.append(child_dir)
                        stack.append((entry.path, child_dir, next_parts, next_lower))
                        continue

                    try:
                        st = entry.stat(follow_symlinks=False)
                        size = int(st.st_size)
                        f_mtime = float(st.st_mtime)
                    except (PermissionError, FileNotFoundError, OSError):
                        continue

                    cat = classify_file_category(rel_path, entry.name)
                    is_win = cur_node.is_windows_system or (cat == "windows_system")
                    fnode = FileTreeNode(
                        name=entry.name,
                        rel_path=rel_path,
                        is_dir=False,
                        size_bytes=max(0, size),
                        non_windows_bytes=0 if is_win else max(0, size),
                        file_count=1,
                        non_windows_files=0 if is_win else 1,
                        mtime=f_mtime,
                        category=cat,
                        is_windows_system=is_win,
                        parent=cur_node,
                    )
                    cur_node.children.append(fnode)
                    local_files += 1
                    local_bytes += size

                    if local_files >= 64 or (time.monotonic() - shared_counters[2]) >= 0.15:
                        with counter_lock:
                            shared_counters[0] += local_files
                            shared_counters[1] += local_bytes
                            local_files = 0
                            local_bytes = 0
                            now = time.monotonic()
                            if now - shared_counters[2] >= 0.15:
                                shared_counters[2] = now
                                self.progress_updated.emit(int(shared_counters[0]), int(shared_counters[1]))

        if local_files or local_bytes:
            with counter_lock:
                shared_counters[0] += local_files
                shared_counters[1] += local_bytes

    def _scan_parallel(self, root: str, fallback_reason: str, t0: float) -> DiskSpaceAnalysis:
        root_node = FileTreeNode(name=root, rel_path="", is_dir=True)
        counter_lock = threading.Lock()
        shared_counters = [0.0, 0.0, time.monotonic()]
        top_dirs: list[tuple[str, FileTreeNode, tuple[str, ...], tuple[str, ...]]] = []

        try:
            with os.scandir(root) as it:
                for entry in it:
                    if self._cancel_event.is_set():
                        break
                    if _is_reparse_or_symlink(entry):
                        continue
                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        continue
                    name = entry.name
                    if is_dir:
                        lower_t = (name.lower(),)
                        is_win = _is_windows_rel_parts(lower_t)
                        try:
                            d_mtime = float(entry.stat(follow_symlinks=False).st_mtime)
                        except OSError:
                            d_mtime = 0.0
                        child_dir = FileTreeNode(
                            name=name,
                            rel_path=name,
                            is_dir=True,
                            mtime=d_mtime,
                            is_windows_system=is_win,
                            parent=root_node,
                        )
                        root_node.children.append(child_dir)
                        top_dirs.append((entry.path, child_dir, (name,), lower_t))
                    else:
                        try:
                            st = entry.stat(follow_symlinks=False)
                            size = int(st.st_size)
                            f_mtime = float(st.st_mtime)
                        except (PermissionError, FileNotFoundError, OSError):
                            continue
                        cat = classify_file_category(name, name)
                        is_win = cat == "windows_system"
                        root_node.children.append(
                            FileTreeNode(
                                name=name,
                                rel_path=name,
                                is_dir=False,
                                size_bytes=max(0, size),
                                non_windows_bytes=0 if is_win else max(0, size),
                                file_count=1,
                                non_windows_files=0 if is_win else 1,
                                mtime=f_mtime,
                                category=cat,
                                is_windows_system=is_win,
                                parent=root_node,
                            )
                        )
                        with counter_lock:
                            shared_counters[0] += 1
                            shared_counters[1] += size
        except (PermissionError, FileNotFoundError, OSError):
            pass

        if not self._cancel_event.is_set() and top_dirs:
            max_workers = min(8, max(2, os.cpu_count() or 4), len(top_dirs))
            if max_workers <= 1:
                for d_path, d_node, d_parts, d_lower in top_dirs:
                    self._scan_subtree(d_path, d_node, d_parts, d_lower, counter_lock, shared_counters)
            else:
                with ThreadPoolExecutor(max_workers=max_workers) as pool:
                    futures = [
                        pool.submit(
                            self._scan_subtree,
                            d_path,
                            d_node,
                            d_parts,
                            d_lower,
                            counter_lock,
                            shared_counters,
                        )
                        for d_path, d_node, d_parts, d_lower in top_dirs
                    ]
                    for fut in futures:
                        try:
                            fut.result()
                        except Exception:
                            pass

        self.progress_updated.emit(int(shared_counters[0]), int(shared_counters[1]))
        duration = max(0.0, time.monotonic() - t0)
        return _aggregate_tree_and_stats(
            drive_letter=self._drive_letter,
            root_path=root,
            root_node=root_node,
            scan_engine="parallel_scan",
            duration_s=duration,
            mft_fallback_reason=fallback_reason,
            cancelled=self._cancel_event.is_set(),
        )

    def _scan(self) -> DiskSpaceAnalysis:
        t0 = time.monotonic()
        root = os.path.normpath(self._root_path)
        if not root or not os.path.exists(root):
            return DiskSpaceAnalysis(drive_letter=self._drive_letter, error=f"Path not accessible: {root}")

        fallback_reason = ""
        if self._prefer_mft:
            try:
                dirs, files, _total_bytes = scan_ntfs_mft(
                    self._drive_letter,
                    cancel_check=self._cancel_event.is_set,
                    progress_cb=lambda f, b: self.progress_updated.emit(f, b),
                )
                if self._cancel_event.is_set():
                    return DiskSpaceAnalysis(
                        drive_letter=self._drive_letter,
                        cancelled=True,
                        scan_engine="ntfs_mft",
                        scan_duration_s=max(0.0, time.monotonic() - t0),
                    )
                return build_analysis_from_mft(
                    drive_letter=self._drive_letter,
                    dirs=dirs,
                    files=files,
                    duration_s=max(0.0, time.monotonic() - t0),
                )
            except MftUnavailableError as exc:
                fallback_reason = exc.reason
            except Exception as exc:
                fallback_reason = f"error:{type(exc).__name__}"

        return self._scan_parallel(root, fallback_reason=fallback_reason, t0=t0)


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


def _demo_add_file(
    parent: FileTreeNode,
    name: str,
    size_bytes: int,
    mtime: float,
    category: str | None = None,
) -> FileTreeNode:
    rel = f"{parent.rel_path}\\{name}" if parent.rel_path else name
    cat = category or classify_file_category(rel, name)
    is_win = parent.is_windows_system or (cat == "windows_system")
    node = FileTreeNode(
        name=name,
        rel_path=rel,
        is_dir=False,
        size_bytes=size_bytes,
        non_windows_bytes=0 if is_win else size_bytes,
        file_count=1,
        non_windows_files=0 if is_win else 1,
        mtime=mtime,
        category=cat,
        is_windows_system=is_win,
        parent=parent,
    )
    parent.children.append(node)
    return node


def _demo_add_dir(parent: FileTreeNode, name: str, mtime: float, is_win: bool | None = None) -> FileTreeNode:
    rel = f"{parent.rel_path}\\{name}" if parent.rel_path else name
    win_flag = parent.is_windows_system if is_win is None else (parent.is_windows_system or is_win)
    node = FileTreeNode(
        name=name,
        rel_path=rel,
        is_dir=True,
        mtime=mtime,
        is_windows_system=win_flag,
        parent=parent,
    )
    parent.children.append(node)
    return node


def generate_demo_space_analysis(drive_letter: str = "C") -> DiskSpaceAnalysis:
    """Generate realistic demo disk usage analysis with full folder tree, treemap & files."""
    gb = 1024 ** 3
    mb = 1024 ** 2
    now = time.time()
    letter = _normalize_letter(drive_letter) or "C"
    root_path = f"{letter}:\\"
    root = FileTreeNode(name=root_path, rel_path="", is_dir=True, mtime=now - 3600)

    if letter == "D":
        steam = _demo_add_dir(root, "SteamLibrary", now - 86400)
        sapps = _demo_add_dir(steam, "steamapps", now - 86400)
        common = _demo_add_dir(sapps, "common", now - 86400)
        cp = _demo_add_dir(common, "Cyberpunk 2077", now - 172800)
        _demo_add_file(cp, "basegame_4_gamedata.archive", int(62.4 * gb), now - 172800, "games")
        _demo_add_file(cp, "ep1_phantom.archive", int(24.8 * gb), now - 200000, "games")
        rdr = _demo_add_dir(common, "Red Dead Redemption 2", now - 300000)
        _demo_add_file(rdr, "levels_1.rpf", int(58.5 * gb), now - 300000, "games")
        _demo_add_file(rdr, "textures_0.rpf", int(60.7 * gb), now - 300000, "games")
        epic = _demo_add_dir(root, "Epic Games", now - 400000)
        ue = _demo_add_dir(epic, "UE_5.4", now - 400000)
        _demo_add_file(ue, "Engine.pak", int(54.8 * gb), now - 400000, "games")
        caps = _demo_add_dir(root, "Captures", now - 7200)
        _demo_add_file(caps, "match_4k_hdr.mp4", int(42.5 * gb), now - 7200, "videos")
        _demo_add_file(caps, "stream_archive_01.mkv", int(38.0 * gb), now - 86400, "videos")
        backs = _demo_add_dir(root, "Backups", now - 500000)
        _demo_add_file(backs, "workstation_image.vhdx", int(48.2 * gb), now - 500000, "archives")
        _demo_add_file(backs, "win11_24h2.iso", int(5.4 * gb), now - 600000, "archives")
        photos = _demo_add_dir(root, "Photos", now - 120000)
        _demo_add_file(photos, "raw_shoot_pack.dng", int(18.6 * gb), now - 120000, "images")
    elif letter == "E":
        bkp = _demo_add_dir(root, "SystemBackup", now - 86400)
        _demo_add_file(bkp, "backup_full.vhdx", int(28.4 * gb), now - 86400, "archives")
        vids = _demo_add_dir(root, "TravelVideos", now - 172800)
        _demo_add_file(vids, "istanbul_4k.mp4", int(16.2 * gb), now - 172800, "videos")
        docs = _demo_add_dir(root, "WorkDocs", now - 250000)
        _demo_add_file(docs, "annual_reports.zip", int(6.1 * gb), now - 250000, "archives")
        _demo_add_file(docs, "notes.pdf", int(2.0 * gb), now - 250000, "documents")
    else:
        pf86 = _demo_add_dir(root, "Program Files (x86)", now - 86400)
        steam = _demo_add_dir(pf86, "Steam", now - 86400)
        sapps = _demo_add_dir(steam, "steamapps", now - 86400)
        common = _demo_add_dir(sapps, "common", now - 86400)
        g1 = _demo_add_dir(common, "Counter-Strike 2", now - 43200)
        _demo_add_file(g1, "pak01_dir.vpk", int(38.6 * gb), now - 43200, "games")
        g2 = _demo_add_dir(common, "Baldur's Gate 3", now - 180000)
        _demo_add_file(g2, "VirtualTextures.pak", int(84.2 * gb), now - 180000, "games")
        _demo_add_file(g2, "Sound.pak", int(21.4 * gb), now - 180000, "games")

        pf = _demo_add_dir(root, "Program Files", now - 90000)
        epic = _demo_add_dir(pf, "Epic Games", now - 110000)
        _demo_add_file(epic, "UnrealContent.pak", int(46.0 * gb), now - 110000, "games")
        adobe = _demo_add_dir(pf, "Adobe", now - 90000)
        _demo_add_file(adobe, "PremierePro.dll", int(12.4 * gb), now - 90000, "apps")
        vs = _demo_add_dir(pf, "Microsoft Visual Studio", now - 200000)
        _demo_add_file(vs, "ToolchainBundle.bin", int(14.2 * gb), now - 200000, "apps")
        docker = _demo_add_dir(pf, "Docker", now - 50000)
        _demo_add_file(docker, "ext4.vhdx", int(22.5 * gb), now - 50000, "archives")

        users = _demo_add_dir(root, "Users", now - 1800)
        demo = _demo_add_dir(users, "Demo", now - 1800)
        vids = _demo_add_dir(demo, "Videos", now - 7200)
        _demo_add_file(vids, "project_master_4k.mp4", int(31.8 * gb), now - 7200, "videos")
        _demo_add_file(vids, "screen_recording.mkv", int(14.4 * gb), now - 28800, "videos")
        dl = _demo_add_dir(demo, "Downloads", now - 3600)
        _demo_add_file(dl, "Win11_24H2_x64.iso", int(5.4 * gb), now - 3600, "archives")
        _demo_add_file(dl, "DriverPack_Setup.exe", int(1280 * mb), now - 14400, "temp_cache")
        _demo_add_file(dl, "sdk_archive.zip", int(2.6 * gb), now - 86400, "archives")
        docs = _demo_add_dir(demo, "Documents", now - 20000)
        _demo_add_file(docs, "dataset_export.csv", int(4.8 * gb), now - 20000, "documents")
        _demo_add_file(docs, "design_spec.pdf", int(640 * mb), now - 40000, "documents")
        pics = _demo_add_dir(demo, "Pictures", now - 60000)
        _demo_add_file(pics, "vacation_raw.png", int(8.2 * gb), now - 60000, "images")
        appdata = _demo_add_dir(demo, "AppData", now - 1800)
        local = _demo_add_dir(appdata, "Local", now - 1800)
        temp = _demo_add_dir(local, "Temp", now - 1800)
        _demo_add_file(temp, "shader_cache.bin", int(6.4 * gb), now - 1800, "temp_cache")

        win = _demo_add_dir(root, "Windows", now - 3600, is_win=True)
        sys32 = _demo_add_dir(win, "System32", now - 3600, is_win=True)
        _demo_add_file(sys32, "ntoskrnl.exe", int(14 * mb), now - 3600, "windows_system")
        winsxs = _demo_add_dir(win, "WinSxS", now - 7200, is_win=True)
        _demo_add_file(winsxs, "component_store.pack", int(16.8 * gb), now - 7200, "windows_system")
        _demo_add_file(win, "MEMORY.DMP", int(3.2 * gb), now - 10800, "windows_system")

        pdata = _demo_add_dir(root, "ProgramData", now - 12000, is_win=True)
        _demo_add_file(pdata, "PackageCache.dat", int(8.4 * gb), now - 12000, "windows_system")

        _demo_add_file(root, "pagefile.sys", int(16.0 * gb), now - 600, "windows_system")
        _demo_add_file(root, "hiberfil.sys", int(12.8 * gb), now - 600, "windows_system")

    return _aggregate_tree_and_stats(
        drive_letter=letter,
        root_path=root_path,
        root_node=root,
        scan_engine="demo",
        duration_s=0.42,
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
