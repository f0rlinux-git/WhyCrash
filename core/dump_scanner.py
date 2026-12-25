"""Windows Minidump scanner & pure-Python binary parser (MDMP + Kernel PAGEDU64/PAGEDUMP)."""

from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable

from PyQt6.QtCore import QThread, pyqtSignal

from .utils import subprocess_flags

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
    "0x00000117": "VIDEO_TDR_TIMEOUT_DETECTED",
    "0x00000119": "VIDEO_SCHEDULER_INTERNAL_ERROR",
    "0x00000124": "WHEA_UNCORRECTABLE_ERROR",
    "0x00000133": "DPC_WATCHDOG_VIOLATION",
    "0x00000139": "KERNEL_SECURITY_CHECK_FAILURE",
    "0x00000141": "VIDEO_ENGINE_TIMEOUT_DETECTED",
    "0x00000144": "BUGCODE_USB3_DRIVER",
    "0x00000154": "UNEXPECTED_STORE_EXCEPTION",
    "0x00000193": "VIDEO_DXGKRNL_LIVEDUMP",
    "0x0000019C": "WIN32K_POWER_WATCHDOG_TIMEOUT",
    "0x000001A8": "VIDEO_DXGKRNL_BLACK_SCREEN_LIVEDUMP",
    "0x000001B8": "VIDEO_MINIPORT_BLACK_SCREEN_LIVEDUMP",
    "0x000001CC": "EXRESOURCE_TIMEOUT_LIVEDUMP",
    "0x000001CE": "HYPERVISOR_WATCHDOG_TIMEOUT",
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
    is_external: bool = False
    is_live_kernel: bool = False
    dump_source: str = ""
    windbg_output: str = ""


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
            elif exc_code == 0xC0000374:
                info.bugcheck_name = "HEAP_CORRUPTION"
            elif exc_code == 0xC000001D:
                info.bugcheck_name = "ILLEGAL_INSTRUCTION"
            elif exc_code == 0xC0000094:
                info.bugcheck_name = "INTEGER_DIVIDE_BY_ZERO"
            elif exc_code == 0xE0434352:
                info.bugcheck_name = "CLR_DOTNET_EXCEPTION"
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


def _infer_live_kernel_bugcheck(path: Path) -> tuple[str, str]:
    """Infer fallback bugcheck metadata for LiveKernelReports dumps when header omits it."""
    joined = f"{path.parent.name} {path.name}".upper()
    if "WATCHDOG" in joined:
        return "0x00000141", "VIDEO_ENGINE_TIMEOUT_DETECTED"
    if "WHEA" in joined:
        return "0x00000124", "WHEA_UNCORRECTABLE_ERROR"
    if "USBHUB3" in joined or "USBXHCI" in joined:
        return "0x00000144", "BUGCODE_USB3_DRIVER"
    if "POW32K" in joined:
        return "0x0000019C", "WIN32K_POWER_WATCHDOG_TIMEOUT"
    return "", ""


def parse_minidump(path: Path) -> MinidumpInfo:
    """Inspect a Windows .dmp file (MDMP user-mode, LiveKernelReports, or PAGEDU64/PAGEDUMP kernel dump)."""
    stat = path.stat()
    path_str = str(path)
    low_path = path_str.lower()
    is_lkr = "livekernelreports" in low_path
    if is_lkr:
        parent_name = path.parent.name
        dump_source = (
            f"LiveKernelReports/{parent_name}"
            if parent_name and parent_name.lower() != "livekernelreports"
            else "LiveKernelReports"
        )
    elif "crashdumps" in low_path:
        dump_source = "CrashDumps"
    else:
        dump_source = "Minidump"

    info = MinidumpInfo(
        path=path_str,
        filename=path.name,
        size_bytes=stat.st_size,
        timestamp=datetime.fromtimestamp(stat.st_mtime),
        dump_format="Unknown",
        is_live_kernel=is_lkr,
        dump_source=dump_source,
    )

    try:
        # Read up to 4 MB; both headers and driver strings live at the front of minidumps
        with path.open("rb") as fh:
            data = fh.read(4 * 1024 * 1024)
    except PermissionError:
        info.parse_error = "Access denied"
        if is_lkr and not info.bugcheck_code:
            code, name = _infer_live_kernel_bugcheck(path)
            info.bugcheck_code = code
            info.bugcheck_name = name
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

    if is_lkr and not info.bugcheck_code:
        code, name = _infer_live_kernel_bugcheck(path)
        info.bugcheck_code = code
        info.bugcheck_name = name

    return info


def scan_minidumps(extra_dirs: Iterable[Path] | None = None) -> DumpScanResult:
    """Scan C:\\Windows\\Minidump, C:\\Windows\\LiveKernelReports (depth 1-2), and %LOCALAPPDATA%\\CrashDumps."""
    result = DumpScanResult()
    minidump_dir = Path(r"C:\Windows\Minidump")
    lkr_dir = Path(r"C:\Windows\LiveKernelReports")
    dirs_to_scan: list[Path] = [minidump_dir]

    if lkr_dir.exists():
        dirs_to_scan.append(lkr_dir)
        try:
            for child in lkr_dir.iterdir():
                if child.is_dir():
                    dirs_to_scan.append(child)
                    try:
                        for grandchild in child.iterdir():
                            if grandchild.is_dir():
                                dirs_to_scan.append(grandchild)
                    except (PermissionError, OSError):
                        continue
        except (PermissionError, OSError):
            pass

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
        is_minidump_root = "minidump" in str(directory).lower()
        try:
            entries = list(directory.iterdir())
        except PermissionError:
            if is_minidump_root:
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
                if info.parse_error == "Access denied" and is_minidump_root:
                    result.access_denied = True
                result.dumps.append(info)
            except PermissionError:
                if is_minidump_root:
                    result.access_denied = True
            except OSError:
                continue

    result.dumps.sort(key=lambda d: d.timestamp, reverse=True)
    return result


_WINDBG_KEY_PREFIXES = (
    "BUGCHECK_CODE:",
    "BUGCHECK_STR:",
    "BUGCHECK_P1:",
    "BUGCHECK_P2:",
    "BUGCHECK_P3:",
    "BUGCHECK_P4:",
    "PROCESS_NAME:",
    "MODULE_NAME:",
    "IMAGE_NAME:",
    "SYMBOL_NAME:",
    "FAULTING_MODULE:",
    "DEFAULT_BUCKET_ID:",
    "FAILURE_BUCKET_ID:",
)


WINDBG_DOWNLOAD_URL = "https://aka.ms/windbg/download"
_WINGET_ALREADY_INSTALLED_CODES = {0x8A15002B, -1978335189}


def find_cdb_exe() -> Path | None:
    """Locate optional WinDbg / Windows SDK cdb.exe debugger if installed (including MSIX Store WinDbg)."""
    for name in ("cdbX64.exe", "cdb.exe", "cdbX86.exe"):
        found = shutil.which(name)
        if found:
            p = Path(found)
            if p.exists():
                return p

    candidates: list[Path] = []
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        win_apps = Path(local_app) / "Microsoft" / "WindowsApps"
        candidates.extend([win_apps / "cdbX64.exe", win_apps / "cdb.exe"])
        if win_apps.exists():
            for pkg_dir in sorted(win_apps.glob("Microsoft.WinDbg_*")):
                candidates.extend([pkg_dir / "cdbX64.exe", pkg_dir / "cdb.exe"])

    candidates.extend([
        Path(r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe"),
        Path(r"C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe"),
        Path(r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\cdb.exe"),
        Path(r"C:\Program Files (x86)\Windows Kits\10\Debuggers\arm64\cdb.exe"),
    ])

    for cand in candidates:
        if cand.exists():
            return cand

    # Fallback: resolve MSIX package InstallLocation via PowerShell in case execution alias isn't registered yet
    if os.name == "nt":
        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-AppxPackage -Name 'Microsoft.WinDbg' -ErrorAction SilentlyContinue | Select-Object -First 1).InstallLocation",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
                creationflags=subprocess_flags(),
            )
            install_dir = (proc.stdout or "").strip()
            if install_dir:
                root = Path(install_dir)
                for sub in ("amd64/cdb.exe", "x86/cdb.exe", "arm64/cdb.exe", "cdb.exe"):
                    cand = root / sub
                    if cand.exists():
                        return cand
        except Exception:
            pass
    return None


def install_windbg(progress_cb=None, timeout: int = 300) -> tuple[bool, str]:
    """Install Microsoft WinDbg (with cdb.exe) automatically via winget."""
    if os.name != "nt":
        return False, "Automatic WinDbg installation is only supported on Windows."
    winget = shutil.which("winget")
    if not winget:
        return False, "winget_missing"

    cmd = [
        winget,
        "install",
        "--id",
        "Microsoft.WinDbg",
        "--exact",
        "--source",
        "winget",
        "--accept-package-agreements",
        "--accept-source-agreements",
        "--disable-interactivity",
    ]
    lines: list[str] = []
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=subprocess_flags(),
        )
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            clean = raw_line.strip().replace("\r", "")
            if not clean or set(clean) <= {"-", "\\", "|", "/", " "}:
                continue
            lines.append(clean)
            if progress_cb is not None:
                progress_cb(clean)
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except Exception:
            pass
        return False, f"winget install timed out after {timeout}s."
    except Exception as exc:
        return False, str(exc)

    cdb = find_cdb_exe()
    if cdb is not None and (rc == 0 or rc in _WINGET_ALREADY_INSTALLED_CODES):
        return True, str(cdb)
    if rc == 0 or rc in _WINGET_ALREADY_INSTALLED_CODES:
        return True, "Microsoft.WinDbg installed."
    tail = "\n".join(lines[-8:]) or f"winget exited with code {rc}."
    return False, tail


class WinDbgInstallWorker(QThread):
    """Background worker that installs Microsoft.WinDbg via winget."""

    progress_line = pyqtSignal(str)
    finished_install = pyqtSignal(bool, str)

    def __init__(self, timeout: int = 300, parent=None) -> None:
        super().__init__(parent)
        self.timeout = timeout

    def run(self) -> None:
        ok, msg = install_windbg(progress_cb=self.progress_line.emit, timeout=self.timeout)
        self.finished_install.emit(ok, msg)


def _extract_windbg_summary(raw_output: str) -> str:
    """Extract concise diagnostic fields and STACK_TEXT from WinDbg !analyze -v output."""
    lines = raw_output.splitlines()
    summary: list[str] = []
    stack_lines: list[str] = []
    in_stack = False

    for line in lines:
        stripped = line.strip()
        if any(stripped.startswith(pref) for pref in _WINDBG_KEY_PREFIXES):
            summary.append(stripped)
            continue
        if stripped.startswith("STACK_TEXT:"):
            in_stack = True
            stack_lines.append("STACK_TEXT:")
            continue
        if in_stack:
            if not stripped or stripped.startswith(("SYMBOL_NAME:", "MODULE_NAME:", "IMAGE_NAME:", "STACK_COMMAND:", "FAILURE_BUCKET_ID:", "BUCKET_ID:", "Followup:")):
                in_stack = False
            elif len(stack_lines) < 28:
                stack_lines.append(stripped)

    combined = summary + ([""] + stack_lines if stack_lines else [])
    if combined:
        return "\n".join(combined).strip()
    return "\n".join(lines[-50:]).strip()


def run_windbg_analyze(dump_path: Path, timeout: int = 35) -> tuple[bool, str]:
    """Run optional WinDbg cdb.exe '!analyze -v; q' against a .dmp file."""
    cdb = find_cdb_exe()
    if cdb is None:
        return False, "WinDbg (cdb.exe) not found on this system."
    if not dump_path.exists():
        return False, f"Dump file not found: {dump_path}"

    cmd = [str(cdb), "-z", str(dump_path), "-c", "!analyze -v; q"]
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
        raw = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        cleaned = _extract_windbg_summary(raw)
        if not cleaned:
            return False, f"cdb.exe returned no output (exit code {proc.returncode})."
        return True, cleaned
    except subprocess.TimeoutExpired:
        return False, f"WinDbg analysis timed out after {timeout}s."
    except Exception as exc:
        return False, str(exc)


class WinDbgWorker(QThread):
    """Background worker for optional WinDbg !analyze -v dump inspection."""

    finished_analysis = pyqtSignal(str, bool, str)

    def __init__(self, dump_path: Path, timeout: int = 35, parent=None) -> None:
        super().__init__(parent)
        self.dump_path = dump_path
        self.timeout = timeout

    def run(self) -> None:
        ok, output = run_windbg_analyze(self.dump_path, timeout=self.timeout)
        self.finished_analysis.emit(str(self.dump_path), ok, output)
