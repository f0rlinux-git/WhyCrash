"""Shared utilities: PyInstaller-safe paths, UAC elevation, anonymization, system info."""

from __future__ import annotations

import ctypes
import getpass
import os
import platform
import re
import socket
import subprocess
import sys
from datetime import datetime
from pathlib import Path

APP_NAME = "WhyCrash"
APP_VERSION = "1.6.0"
APP_AUTHOR = "f0rlinux"
APP_GITHUB_USER = "f0rlinux-git"
APP_AUTHOR_URL = "https://github.com/f0rlinux-git"
APP_REPO_URL = "https://github.com/f0rlinux-git/WhyCrash"

_SID_RE = re.compile(r"\bS-1-\d+(?:-\d+)+\b", re.IGNORECASE)
_USER_PATH_RE = re.compile(r"([A-Za-z]:[\\/]Users[\\/])([^\\/:*?\"<>|\r\n]+)", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")


def resource_path(relative_path: str) -> Path:
    """Resolve a bundled resource path cleanly in both dev and PyInstaller --onefile mode."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        base_dir = Path(sys._MEIPASS)  # type: ignore[attr-defined]
    else:
        base_dir = Path(__file__).resolve().parent.parent
    return base_dir / relative_path


def subprocess_flags() -> int:
    """Return CREATE_NO_WINDOW on Windows so PowerShell never flashes a console window."""
    return int(getattr(subprocess, "CREATE_NO_WINDOW", 0))


def is_admin() -> bool:
    """Return True if the current Windows process is elevated."""
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    """Request UAC elevation and relaunch WhyCrash. Returns True if ShellExecute succeeded."""
    if os.name != "nt":
        return False
    try:
        if getattr(sys, "frozen", False):
            executable = sys.executable
            params = " ".join(f'"{arg}"' for arg in sys.argv[1:])
        else:
            executable = sys.executable
            script = str(Path(sys.argv[0]).resolve())
            extra = " ".join(f'"{arg}"' for arg in sys.argv[1:])
            params = f'"{script}"' + (f" {extra}" if extra else "")
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", executable, params, None, 1)
        return int(rc) > 32
    except Exception:
        return False


def _replace_ipv4(match: re.Match[str]) -> str:
    ip = match.group(0)
    if ip in {"127.0.0.1", "0.0.0.0", "255.255.255.255"}:
        return ip
    octets = ip.split(".")
    if any(not o.isdigit() or int(o) > 255 for o in octets):
        return ip
    return "[REDACTED_IP]"


def anonymize_text(text: str) -> str:
    """Redact personal identifiers while keeping error codes, KB IDs, and driver names."""
    if not text:
        return ""
    out = _USER_PATH_RE.sub(r"\1[USER]", text)
    out = _SID_RE.sub("[REDACTED_SID]", out)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = _MAC_RE.sub("[REDACTED_MAC]", out)
    out = _IPV4_RE.sub(_replace_ipv4, out)

    try:
        username = getpass.getuser()
    except Exception:
        username = ""
    try:
        hostname = socket.gethostname()
    except Exception:
        hostname = ""

    for token, replacement in ((username, "[USER]"), (hostname, "[PC-NAME]")):
        if token and len(token) >= 3:
            # Avoid corrupting hex codes or common short English words
            pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(token)}(?![A-Za-z0-9_])", re.IGNORECASE)
            out = pattern.sub(replacement, out)

    return out


def get_system_info(anonymize: bool = False) -> dict[str, str]:
    """Collect lightweight local OS metadata without invoking slow external tools."""
    win_ver = platform.version()
    release = platform.release()
    arch = platform.machine() or os.environ.get("PROCESSOR_ARCHITECTURE", "Unknown")
    try:
        hostname = socket.gethostname()
    except Exception:
        hostname = "Unknown"
    try:
        username = getpass.getuser()
    except Exception:
        username = "Unknown"

    if anonymize:
        hostname = "[PC-NAME]"
        username = "[USER]"

    return {
        "os": f"Windows {release}",
        "version": win_ver,
        "architecture": arch,
        "hostname": hostname,
        "username": username,
        "admin": "Yes" if is_admin() else "No",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def format_bytes(size: int) -> str:
    """Format byte counts cleanly."""
    if size < 0:
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.1f} {unit}"
        size /= 1024  # type: ignore[assignment]
    return f"{size:.1f} TB"


def parse_iso_datetime(value: str | None) -> datetime | None:
    """Parse ISO-8601 or PowerShell date strings into naive local datetime objects."""
    if not value:
        return None
    raw = str(value).strip()
    if not raw:
        return None

    # Handle PowerShell /Date(1700000000000)/ notation if it ever appears
    ms_match = re.match(r"^/Date\((-?\d+)\)/$", raw)
    if ms_match:
        try:
            return datetime.fromtimestamp(int(ms_match.group(1)) / 1000.0)
        except Exception:
            return None

    normalized = raw.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is not None:
            dt = dt.astimezone().replace(tzinfo=None)
        return dt
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y"):
        try:
            return datetime.strptime(raw, fmt)
        except ValueError:
            continue
    return None


def _startup_command() -> str:
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --tray'
    script = str(Path(__file__).resolve().parent.parent / "main.py")
    return f'"{sys.executable}" "{script}" --tray'


def is_startup_enabled() -> bool:
    """Return True if WhyCrash is registered in HKCU Run to launch with --tray."""
    if os.name != "nt":
        return False
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0,
            winreg.KEY_READ,
        ) as key:
            val, _ = winreg.QueryValueEx(key, APP_NAME)
            return bool(str(val or "").strip())
    except Exception:
        return False


def set_startup_enabled(enabled: bool) -> bool:
    """Enable or disable launching WhyCrash minimized to tray at Windows login."""
    if os.name != "nt":
        return False
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            if enabled:
                winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, _startup_command())
            else:
                try:
                    winreg.DeleteValue(key, APP_NAME)
                except FileNotFoundError:
                    pass
        return True
    except Exception:
        return False


def enable_uipi_file_drop(hwnd: int) -> bool:
    """Allow Explorer WM_DROPFILES into an elevated (Administrator) top-level window on Windows.

    Returns False on non-Windows, invalid HWND, or non-elevated processes (where Qt OLE DnD works normally).
    """
    if os.name != "nt" or not hwnd or not is_admin():
        return False
    try:
        ole32 = ctypes.windll.ole32
        user32 = ctypes.windll.user32
        shell32 = ctypes.windll.shell32

        hwnd_v = ctypes.c_void_p(int(hwnd))

        ole32.RevokeDragDrop.argtypes = [ctypes.c_void_p]
        ole32.RevokeDragDrop.restype = ctypes.c_long
        ole32.RevokeDragDrop(hwnd_v)

        user32.ChangeWindowMessageFilterEx.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_uint,
            ctypes.c_void_p,
        ]
        user32.ChangeWindowMessageFilterEx.restype = ctypes.c_int
        for msg_id in (0x0233, 0x004A, 0x0049):  # WM_DROPFILES, WM_COPYDATA, WM_COPYGLOBALDATA
            user32.ChangeWindowMessageFilterEx(hwnd_v, msg_id, 1, None)

        shell32.DragAcceptFiles.argtypes = [ctypes.c_void_p, ctypes.c_int]
        shell32.DragAcceptFiles.restype = None
        shell32.DragAcceptFiles(hwnd_v, 1)
        return True
    except Exception:
        return False


def extract_wm_dropfiles(hdrop: int) -> list[Path]:
    """Extract local file paths from a Windows WM_DROPFILES HDROP handle and release it safely."""
    if os.name != "nt" or not hdrop:
        return []
    paths: list[Path] = []
    hdrop_v = ctypes.c_void_p(int(hdrop))
    try:
        shell32 = ctypes.windll.shell32
        shell32.DragQueryFileW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_wchar_p, ctypes.c_uint]
        shell32.DragQueryFileW.restype = ctypes.c_uint
        shell32.DragFinish.argtypes = [ctypes.c_void_p]
        shell32.DragFinish.restype = None

        count = int(shell32.DragQueryFileW(hdrop_v, 0xFFFFFFFF, None, 0))
        for i in range(max(0, count)):
            length = int(shell32.DragQueryFileW(hdrop_v, i, None, 0))
            if length <= 0:
                continue
            buf = ctypes.create_unicode_buffer(length + 1)
            copied = int(shell32.DragQueryFileW(hdrop_v, i, buf, length + 1))
            if copied > 0 and buf.value:
                paths.append(Path(buf.value))
    except Exception:
        return []
    finally:
        try:
            ctypes.windll.shell32.DragFinish(hdrop_v)
        except Exception:
            pass
    return paths
