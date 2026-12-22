"""Windows Minidump scanner & pure-Python binary parser (MDMP + Kernel PAGEDU64/PAGEDUMP)."""

from __future__ import annotations

import os
import re
import struct
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable

BUGCHECK_NAMES: dict[str, str] = {
    "0x0000000A": "IRQL_NOT_LESS_OR_EQUAL",
    "0x0000001A": "MEMORY_MANAGEMENT",
    "0x0000001E": "KMODE_EXCEPTION_NOT_HANDLED",
    "0x00000024": "NTFS_FILE_SYSTEM",
    "0x0000003B": "SYSTEM_SERVICE_EXCEPTION",
    "0x0000004E": "PFN_LIST_CORRUPT",
    "0x00000050": "PAGE_FAULT_IN_NONPAGED_AREA",
    "0x0000007A": "KERNEL_DATA_INPAGE_ERROR",
    "0x0000007B": "INACCESSIBLE_BOOT_DEVICE",
    "0x0000007E": "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
    "0x0000007F": "UNEXPECTED_KERNEL_MODE_TRAP",
    "0x0000009F": "DRIVER_POWER_STATE_FAILURE",
    "0x000000BE": "ATTEMPTED_WRITE_TO_READONLY_MEMORY",
    "0x000000C2": "BAD_POOL_CALLER",
    "0x000000D1": "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
    "0x000000EF": "CRITICAL_PROCESS_DIED",
    "0x000000F4": "CRITICAL_OBJECT_TERMINATION",
    "0x00000101": "CLOCK_WATCHDOG_TIMEOUT",
    "0x00000109": "CRITICAL_STRUCTURE_CORRUPTION",
    "0x00000116": "VIDEO_TDR_FAILURE",
    "0x00000119": "VIDEO_SCHEDULER_INTERNAL_ERROR",
    "0x00000124": "WHEA_UNCORRECTABLE_ERROR",
    "0x00000133": "DPC_WATCHDOG_VIOLATION",
    "0x00000139": "KERNEL_SECURITY_CHECK_FAILURE",
    "0x00000154": "UNEXPECTED_STORE_EXCEPTION",
    "0x0000019C": "WIN32K_POWER_WATCHDOG_TIMEOUT",
}

_ARCH_NAMES = {
    0: "x86",
    5: "ARM",
    6: "IA-64",
    9: "x64 (AMD64)",
    12: "ARM64",
}

# Common Windows kernel core modules kept at lower priority than third-party drivers
_CORE_OS_DRIVERS = {
    "ntoskrnl.exe",
    "ntkrnlmp.exe",
    "hal.dll",
    "kd.dll",
    "bootvid.dll",
    "ci.dll",
    "clfs.sys",
    "tm.sys",
    "pshed.dll",
    "fltmgr.sys",
    "win32k.sys",
    "win32kbase.sys",
    "win32kfull.sys",
    "wdf01000.sys",
    "wdfldr.sys",
    "acpi.sys",
    "pci.sys",
    "msrpc.sys",
    "ksecdd.sys",
    "cng.sys",
    "ndis.sys",
    "tcpip.sys",
    "fwpkclnt.sys",
    "ntfs.sys",
    "storport.sys",
    "volmgr.sys",
    "volsnap.sys",
    "dxgkrnl.sys",
    "dxgmms2.sys",
    "watchdog.sys",
    "partmgr.sys",
    "spaceport.sys",
    "mountmgr.sys",
    "classpnp.sys",
    "disk.sys",
    "usbd.sys",
    "wpprecorder.sys",
}

_DRIVER_ASCII_RE = re.compile(rb"\b([A-Za-z0-9_\-]{2,40}\.sys)\b", re.IGNORECASE)
_DRIVER_UTF16_RE = re.compile(
    rb"(?:[A-Za-z0-9_\-]\x00){2,40}\.\x00[sS]\x00[yY]\x00[sS]\x00"
)
_KNOWN_INTERESTING_DRIVERS = (
    "nvlddmkm.sys",
    "amdkmdag.sys",
    "amdwddmg.sys",
    "igdkmd64.sys",
    "igdkmdn64.sys",
    "rt640x64.sys",
    "e1d68x64.sys",
    "e2f68.sys",
    "netwtw10.sys",
    "netwtw12.sys",
    "netwtw14.sys",
    "stornvme.sys",
    "iastorac.sys",
    "iastorvd.sys",
    "vgk.sys",
    "easyanticheat.sys",
    "easyanticheat_eos.sys",
    "bedaisy.sys",
    "rtkv64.sys",
    "nvvad64v.sys",
)


@dataclass(slots=True)
class MinidumpInfo:
    path: str
    filename: str
    size_bytes: int
    timestamp: datetime
    dump_format: str  # "MDMP (User-Mode)" | "PAGEDU64 (Kernel x64)" | "PAGEDUMP (Kernel x86)" | "Unknown"
    architecture: str = "Unknown"
    os_version: str = "Unknown"
    bugcheck_code: str = ""
    bugcheck_name: str = ""
    parameters: list[str] = field(default_factory=list)
    exception_code: str = ""
    exception_address: str = ""
    suspected_driver: str = ""
    modules: list[str] = field(default_factory=list)
    parse_error: str = ""


@dataclass(slots=True)
class DumpScanResult:
    dumps: list[MinidumpInfo] = field(default_factory=list)
    access_denied: bool = False
    scanned_dirs: list[str] = field(default_factory=list)
    error: str = ""


def _read_minidump_string(data: bytes, rva: int) -> str:
    if rva <= 0 or rva + 4 > len(data):
        return ""
    length = struct.unpack_from("<I", data, rva)[0]
    if length == 0 or length > 2048 or rva + 4 + length > len(data):
        return ""
    try:
        return data[rva + 4 : rva + 4 + length].decode("utf-16-le", errors="ignore").rstrip("\x00")
    except Exception:
        return ""


def _extract_embedded_drivers(data: bytes) -> list[str]:
    """Scan a binary dump for .sys driver names, prioritizing third-party modules."""
    # Cap scan window at 4 MB so very large dumps parse instantaneously
    blob = data[:4 * 1024 * 1024]
    found: dict[str, str] = {}

    for match in _DRIVER_ASCII_RE.finditer(blob):
        name = match.group(1).decode("ascii", errors="ignore").strip()
        key = name.lower()
        if key not in found and len(key) >= 5:
            found[key] = name

    for match in _DRIVER_UTF16_RE.finditer(blob):
        name = match.group(0).decode("utf-16-le", errors="ignore").strip()
        key = name.lower()
        if key not in found and len(key) >= 5:
            found[key] = name

    def _sort_key(item: tuple[str, str]) -> tuple[int, str]:
        low = item[0]
        if low in _KNOWN_INTERESTING_DRIVERS:
            return (0, low)
        if low in _CORE_OS_DRIVERS:
            return (2, low)
        return (1, low)

    ordered = [orig for _, orig in sorted(found.items(), key=_sort_key)]
    return ordered[:60]


def _parse_mdmp(data: bytes, info: MinidumpInfo) -> None:
    """Parse Microsoft user-mode Minidump ('MDMP') header and key streams."""
    if len(data) < 32:
        info.parse_error = "Truncated MDMP header"
        return

    _sig, _ver, num_streams, dir_rva, _checksum, ts = struct.unpack_from("<4sIIIII", data, 0)
    info.dump_format = "MDMP (User-Mode)"
    if ts > 0:
        try:
            info.timestamp = datetime.fromtimestamp(ts)
        except (OSError, OverflowError, ValueError):
            pass

    if dir_rva + num_streams * 12 > len(data):
        num_streams = max(0, (len(data) - dir_rva) // 12)

    streams: dict[int, tuple[int, int]] = {}
    for i in range(num_streams):
        s_type, s_size, s_rva = struct.unpack_from("<III", data, dir_rva + i * 12)
        if s_type != 0 and s_rva > 0 and s_size > 0:
            streams[s_type] = (s_size, s_rva)

    # SystemInfoStream (type 7)
    if 7 in streams:
        s_size, s_rva = streams[7]
        if s_size >= 24 and s_rva + 24 <= len(data):
            arch, _level, _rev, _num_proc, _prod = struct.unpack_from("<HHHBb", data, s_rva)
            major, minor, build, _platform = struct.unpack_from("<IIII", data, s_rva + 8)
            info.architecture = _ARCH_NAMES.get(arch, f"Arch {arch}")
            info.os_version = f"{major}.{minor}.{build}"

    # ExceptionStream (type 6)
    exc_addr = 0
    if 6 in streams:
        s_size, s_rva = streams[6]
        if s_size >= 32 and s_rva + 32 <= len(data):
            exc_code = struct.unpack_from("<I", data, s_rva + 8)[0]
            exc_addr = struct.unpack_from("<Q", data, s_rva + 24)[0]
            info.exception_code = f"0x{exc_code:08X}"
            info.exception_address = f"0x{exc_addr:016X}"
            if exc_code == 0xC0000005:
                info.bugcheck_name = "ACCESS_VIOLATION"
            elif exc_code == 0xC00000FD:
                info.bugcheck_name = "STACK_OVERFLOW"
            elif exc_code == 0x80000003:
                info.bugcheck_name = "BREAKPOINT"
            elif exc_code == 0xC0000409:
                info.bugcheck_name = "STACK_BUFFER_OVERRUN"
            info.bugcheck_code = info.exception_code

    # ModuleListStream (type 4)
    if 4 in streams:
        s_size, s_rva = streams[4]
        if s_size >= 4 and s_rva + 4 <= len(data):
            num_mods = struct.unpack_from("<I", data, s_rva)[0]
            entry_size = 108  # sizeof(MINIDUMP_MODULE)
            modules: list[str] = []
            culprit = ""
            offset = s_rva + 4
            for _ in range(min(num_mods, 400)):
                if offset + entry_size > len(data):
                    break
                base_addr, mod_size = struct.unpack_from("<QI", data, offset)
                name_rva = struct.unpack_from("<I", data, offset + 20)[0]
                full_name = _read_minidump_string(data, name_rva)
                short_name = full_name.split("\\")[-1].split("/")[-1] if full_name else ""
                if short_name:
                    modules.append(short_name)
                    if exc_addr and base_addr <= exc_addr < base_addr + mod_size:
                        culprit = short_name
                offset += entry_size
            info.modules = modules[:80]
            if culprit:
                info.suspected_driver = culprit
            elif modules:
                info.suspected_driver = modules[0]


def _parse_kernel_dump(data: bytes, info: MinidumpInfo, is_64: bool) -> None:
    """Parse Windows Kernel BSOD dump headers ('PAGEDU64' / 'PAGEDUMP')."""
    if is_64:
        info.dump_format = "PAGEDU64 (Kernel x64)"
        info.architecture = "x64 (AMD64)"
        if len(data) < 0x60:
            info.parse_error = "Truncated PAGEDU64 header"
            return
        major_ver, build_num = struct.unpack_from("<II", data, 0x08)
        info.os_version = f"{major_ver}.{build_num}"
        bugcheck_code = struct.unpack_from("<I", data, 0x38)[0]
        params = struct.unpack_from("<QQQQ", data, 0x40)
        info.parameters = [f"0x{p:016X}" for p in params]
    else:
        info.dump_format = "PAGEDUMP (Kernel x86)"
        info.architecture = "x86"
        if len(data) < 0x38:
            info.parse_error = "Truncated PAGEDUMP header"
            return
        major_ver, build_num = struct.unpack_from("<II", data, 0x08)
        info.os_version = f"{major_ver}.{build_num}"
        bugcheck_code = struct.unpack_from("<I", data, 0x20)[0]
        params = struct.unpack_from("<IIII", data, 0x24)
        info.parameters = [f"0x{p:08X}" for p in params]

    code_hex = f"0x{bugcheck_code:08X}"
    info.bugcheck_code = code_hex
    info.bugcheck_name = BUGCHECK_NAMES.get(code_hex, "KERNEL_BUGCHECK")

    drivers = _extract_embedded_drivers(data)
    info.modules = drivers
    if drivers:
        # Prefer first non-core driver as suspected culprit
        suspected = next((d for d in drivers if d.lower() not in _CORE_OS_DRIVERS), drivers[0])
        info.suspected_driver = suspected


def parse_minidump(path: Path) -> MinidumpInfo:
    """Inspect a Windows .dmp file (either MDMP user-mode or PAGEDU64/PAGEDUMP kernel dump)."""
    stat = path.stat()
    info = MinidumpInfo(
        path=str(path),
        filename=path.name,
        size_bytes=stat.st_size,
        timestamp=datetime.fromtimestamp(stat.st_mtime),
        dump_format="Unknown",
    )

    try:
        # Read up to 4 MB; both headers and driver strings live at the front of minidumps
        with path.open("rb") as fh:
            data = fh.read(4 * 1024 * 1024)
    except PermissionError:
        info.parse_error = "Access denied"
        return info
    except OSError as exc:
        info.parse_error = str(exc)
        return info

    if data.startswith(b"MDMP"):
        _parse_mdmp(data, info)
    elif data.startswith(b"PAGEDU64"):
        _parse_kernel_dump(data, info, is_64=True)
    elif data.startswith(b"PAGEDUMP"):
        _parse_kernel_dump(data, info, is_64=False)
    else:
        sig = data[:8].decode("ascii", errors="replace").strip()
        info.dump_format = f"Unknown ({sig or 'N/A'})"
        info.parse_error = "Unrecognized dump signature"
        drivers = _extract_embedded_drivers(data)
        info.modules = drivers
        if drivers:
            info.suspected_driver = drivers[0]

    return info


def scan_minidumps(extra_dirs: Iterable[Path] | None = None) -> DumpScanResult:
    """Scan C:\\Windows\\Minidump and %LOCALAPPDATA%\\CrashDumps gracefully."""
    result = DumpScanResult()
    dirs_to_scan: list[Path] = [Path(r"C:\Windows\Minidump")]

    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        crash_dumps = Path(local_app) / "CrashDumps"
        if crash_dumps.exists():
            dirs_to_scan.append(crash_dumps)

    if extra_dirs:
        dirs_to_scan.extend(extra_dirs)

    seen_paths: set[str] = set()
    for directory in dirs_to_scan:
        result.scanned_dirs.append(str(directory))
        if not directory.exists():
            continue
        try:
            entries = list(directory.iterdir())
        except PermissionError:
            if "minidump" in str(directory).lower():
                result.access_denied = True
            continue
        except OSError as exc:
            result.error = str(exc)
            continue

        for entry in entries:
            if not entry.is_file() or entry.suffix.lower() != ".dmp":
                continue
            resolved = str(entry)
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            try:
                info = parse_minidump(entry)
                if info.parse_error == "Access denied":
                    result.access_denied = True
                result.dumps.append(info)
            except PermissionError:
                result.access_denied = True
            except OSError:
                continue

    result.dumps.sort(key=lambda d: d.timestamp, reverse=True)
    return result
