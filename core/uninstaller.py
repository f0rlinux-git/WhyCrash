"""Deep Application Uninstaller & Orphan/Ghost Leftover Cleaner backend.

Safety guarantees:
- ZERO shell=True anywhere in this module.
- Hard path & registry blocklists enforced at BOTH scan time AND right before deletion.
- Sibling-App Guard prevents targeting shared publisher folders/registry keys.
- Generic/short token guard prevents fuzzy false positives.
- Mounted fixed-drive guard prevents flagging unplugged USB/external drives as ghosts.
- Files/folders/shortcuts are sent to the Windows Recycle Bin (FOF_ALLOWUNDO).
- Registry keys/values are automatically backed up to a UTF-16-LE .reg file before removal.
- Demo Mode simulates uninstalls and cleanups without touching disk, registry, or apps.
"""

from __future__ import annotations

import base64
import ctypes
import json
import os
import re
import shlex
import struct
import subprocess
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QThread, pyqtSignal

from .log_cleaner import send_to_recycle_bin
from .utils import is_admin, subprocess_flags

if os.name == "nt":
    import winreg
else:  # pragma: no cover - non-Windows safety
    winreg = None  # type: ignore[assignment]

_DRIVE_FIXED = 3
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

_GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")
_EXE_PATH_RE = re.compile(r'([A-Za-z]:\\[^"\'|<>?*]+?\.exe)\b', re.IGNORECASE)
_DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:\\?$")
_PKG_NAME_RE = re.compile(r"^[A-Za-z0-9._+\-]{4,200}$")
_SAFE_LABEL_RE = re.compile(r"[^A-Za-z0-9 _\-]+")
_TRAILING_VERSION_RE = re.compile(
    r"\s+(?:v?\d+(?:\.\d+)+|\(\s*(?:x64|x86|64-bit|32-bit|arm64)\s*\)|x64|x86|64-bit|32-bit)\s*$",
    re.IGNORECASE,
)

_SKIP_RELEASE_TYPES = frozenset({"update", "hotfix", "security update"})
_SYSTEM_INSTALLER_EXES = frozenset({
    "msiexec.exe",
    "rundll32.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "regsvr32.exe",
    "conhost.exe",
    "explorer.exe",
})

_GENERIC_APP_TOKENS = frozenset({
    "app", "apps", "data", "core", "client", "server", "setup", "install", "installer",
    "update", "updater", "helper", "service", "tools", "tool", "utility", "utils",
    "system", "windows", "microsoft", "driver", "drivers", "game", "games", "launcher",
    "runtime", "common", "shared", "temp", "cache", "config", "local", "program", "files",
    "desktop", "studio", "player", "viewer", "manager", "agent", "monitor", "control",
    "center", "suite", "sdk", "cli", "pro", "plus", "lite", "free", "home", "edition",
    "steam", "epic", "nvidia", "intel", "amd", "google", "adobe",
})

_CORP_SUFFIXES = frozenset({
    "inc", "llc", "ltd", "corp", "corporation", "gmbh", "co", "limited",
    "sa", "bv", "ab", "oy", "ag", "srl", "pte", "company", "technologies", "software",
})

_PROTECTED_WIN32_MARKERS = (
    "microsoft visual c++",
    ".net runtime",
    ".net desktop runtime",
    "windows desktop runtime",
    "directx",
    "vulkan runtime",
    "nvidia graphics driver",
    "nvidia physx",
    "amd software",
    "intel(r) graphics",
    "intel chipset",
    "windows sdk",
    "microsoft edge",
    "edge webview2",
)

_PROTECTED_STORE_PREFIXES = (
    "microsoft.windowsstore",
    "microsoft.desktopappinstaller",
    "microsoft.sechealthui",
    "microsoft.vclibs",
    "microsoft.ui.xaml",
    "microsoft.webview2",
    "microsoft.windows.",
    "microsoftwindows.",
    "microsoft.net.",
    "microsoft.services.store",
    "microsoft.aad.",
    "microsoft.accountscontrol",
    "microsoft.languageexperiencepack",
    "microsoft.heifimageextension",
    "microsoft.hevcvideoextension",
    "microsoft.vp9videoextensions",
    "microsoft.av1videoextension",
    "microsoft.avcextension",
    "microsoft.mpeg2videoextension",
    "microsoft.rawimageextension",
    "microsoft.webpimageextension",
    "microsoft.webmediaextensions",
    "microsoft.gethelp",
    "microsoft.getstarted",
    "microsoft.storepurchaseapp",
    "microsoft.windowsfeedbackhub",
)

GAME_SOURCES: frozenset[str] = frozenset({
    "steam",
    "epic",
    "riot",
    "ea",
    "ubisoft",
    "gog",
    "battlenet",
})

_STEAM_COMMON_UTILITY_DIRS = frozenset({
    "steam controller configs",
    "steamworks shared",
})

_EPIC_UTILITY_DIRS = frozenset({
    "launcher",
    "directxredist",
    "epic online services",
})

_GUID_ONLY_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$"
)

_SAFE_GENERAL_ALLOWLIST = frozenset({
    "microsoft", "windows", "packages", "temp", "d3dscache", "crashdumps", "diagnostics",
    "elevateddiagnostics", "connecteddevicesplatform", "comms", "peerdistrepub",
    "placeholdertilelogofolder", "publishers", "speech", "toastnotificationmanagercompat",
    "virtualstore", "cache", "squirreltemp", "fontconfig", "gtk-3.0", "whycrash",
    "python", "python software foundation", "pip", "uv", "npm", "npm-cache", "node", "nodejs",
    "git", "github", "github cli", "google", "mozilla", "bravesoftware", "opera software",
    "nvidia", "nvidia corporation", "amd", "ati", "intel", "realtek",
    "kaspersky", "kaspersky lab", "steam", "valve", "epic", "epic games",
    "riot games", "riot vanguard", "electronic arts", "ea", "ubisoft", "gog.com",
    "battle.net", "blizzard entertainment", "discord", "spotify", "telegram desktop", "whatsapp",
    "anthropic", "claude", "openai", "antigravity", "cursor", "code", "vscode", "jetbrains",
    "adobe", "oracle", "vmware", "virtualbox", "wireguard", "openvpn", "7-zip", "winrar",
    "logitech", "lghub", "corsair", "razer", "steelseries", "asus", "msi", "gigabyte",
    "internet explorer", "windows nt", "windows defender", "windows mail",
    "windows media player", "windows photo viewer", "windows portable devices",
    "windows security", "windows sidebar", "windowspowershell", "modifiablewindowsapps",
    "reference assemblies", "uninstall information", "common files", "msbuild", "dotnet",
    "nuget", "identities", "policies", "clients", "classes", "registeredapplications",
    "appdatalow", "khronos", "vulkan", "directx", "openal", "physx", "obs-studio", "vlc",
    "qbittorrent", "anydesk", "teamviewer", "parsec", "zerotier", "tailscale", "cloudflare",
    "docker", "wsl", "winget", "choco", "chocolatey", "scoop", "mingw", "msys64", "cygwin",
    "wslg", "android", "gradle", "maven", "rust", "cargo", "go", "ruby", "perl", "java",
    "jdk", "jre", "eclipse", "unity", "unreal", "blender foundation", "gimp", "audacity",
    "handbrake", "ffmpeg", "notepad++", "sublime text", "everything", "powertoys",
    "sysinternals", "hwinfo", "cpuid", "guru3d", "rivatuner", "msi afterburner",
    "processhacker", "wireshark", "npcap", "postman", "insomnia", "dbeaver", "heidisql",
    "winscp", "putty", "filezilla", "keepass", "bitwarden", "1password", "dropbox",
    "onedrive", "icloud", "mega", "notion", "obsidian", "slack", "zoom", "teams", "skype",
    "viber", "signal", "battleye", "easyanticheat", "faceit", "wellbia",
    "app-cache", "chromium", "edge", "webview2", "iconcache", "inetcache", "history",
    "software", "system", "programs", "programdata", "locallow", "roaming", "local",
    "wow6432node", "appx", "packagedata", "regid.1991-06.com.microsoft", "usoshared",
    "usoprivate", "ssh", "windowsapps", "microsoft shared", "windows kits",
    "softwaredistribution", "ruxim", "im providers", "downloadmanager", "dmcache",
    "gcloud", "ms-playwright", "ms-playwright-mcp", "ms-playwright-go", "matplotlib",
    "unrealengine", "crashreportclient", "sentry", "winsparkle", "gameanalytics",
    "easyanticheat_eos", "downloaded installations", "chocolateyhttpcache",
    "odbc", "qtproject", "runtime", "backup", "defaultcompany",
})


def is_game_source(source: str) -> bool:
    """Return True if an UninstallableApp source represents a game launcher."""
    return (source or "").strip().lower() in GAME_SOURCES


def _detect_win32_source(
    child_name: str,
    install_loc: str,
    uninstall_str: str,
    publisher: str,
    is_msi: bool,
) -> str:
    """Classify a Win32/MSI uninstall entry by game launcher, web app, or installer type."""
    cn_low = (child_name or "").strip().lower()
    loc_low = (install_loc or "").strip().lower().replace("/", "\\")
    uninst_low = (uninstall_str or "").strip().lower().replace("/", "\\")
    pub_low = (publisher or "").strip().lower().replace("/", "\\")

    if cn_low.startswith("steam app ") or "\\steamapps\\common\\" in loc_low or "steam://uninstall/" in uninst_low:
        return "steam"
    if "\\epic games\\" in loc_low or "com.epicgames.launcher://" in uninst_low:
        return "epic"
    if "\\riot games\\" in loc_low or "riotclientservices" in uninst_low:
        return "riot"
    if "\\ea games\\" in loc_low or "\\origin games\\" in loc_low:
        return "ea"
    if "\\ubisoft game launcher\\games\\" in loc_low or "uplay://uninstall/" in uninst_low:
        return "ubisoft"
    if "\\gog galaxy\\games\\" in loc_low or "\\gog games\\" in loc_low:
        return "gog"
    if "battle.net" in uninst_low:
        return "battlenet"
    if pub_low in ("google\\chrome", "microsoft\\edge", "brave"):
        return "web_app"
    return "msi" if is_msi else "win32"

# Direct child folder names that must NEVER be deleted as app leftovers
_PROTECTED_LEAF_NAMES = frozenset({
    "microsoft",
    "windows",
    "common files",
    "windowsapps",
    "packages",
    "temp",
    "programs",
    "system32",
    "syswow64",
    "steamapps",
    "common",
    "epic games",
    "my games",
    "saved games",
    "documents",
    "desktop",
    "downloads",
    "start menu",
})

# Explicit allowlist of Registry keys where single-value deletion is allowed
_ALLOWLISTED_VALUE_KEYS = frozenset({
    r"hkcu\software\microsoft\windows\currentversion\run",
    r"hkcu\software\microsoft\windows\currentversion\runonce",
    r"hklm\software\microsoft\windows\currentversion\run",
    r"hklm\software\microsoft\windows\currentversion\runonce",
    r"hklm\software\wow6432node\microsoft\windows\currentversion\run",
    r"hkcu\software\microsoft\windows\currentversion\explorer\startupapproved\run",
    r"hklm\software\microsoft\windows\currentversion\explorer\startupapproved\run",
    r"hklm\system\currentcontrolset\services\sharedaccess\parameters\firewallpolicy\firewallrules",
    r"hkcu\software\classes\local settings\software\microsoft\windows\shell\muicache",
    r"hkcu\software\microsoft\windows nt\currentversion\appcompatflags\compatibility assistant\store",
})

# Subkey paths that must NEVER be deleted
_FORBIDDEN_REG_SUBKEYS = frozenset({
    r"hkcu\software",
    r"hklm\software",
    r"hklm\software\wow6432node",
    r"hklm\system",
    r"hklm\system\currentcontrolset",
    r"hklm\system\currentcontrolset\services",
    r"hklm\system\currentcontrolset\control",
    r"hkcu\software\microsoft",
    r"hklm\software\microsoft",
    r"hkcu\software\classes",
    r"hklm\software\classes",
    r"hkcu\software\microsoft\windows\currentversion\uninstall",
    r"hklm\software\microsoft\windows\currentversion\uninstall",
    r"hklm\software\wow6432node\microsoft\windows\currentversion\uninstall",
    r"hkcu\software\microsoft\windows\currentversion\run",
    r"hkcu\software\microsoft\windows\currentversion\runonce",
    r"hklm\software\microsoft\windows\currentversion\run",
    r"hklm\software\microsoft\windows\currentversion\runonce",
    r"hklm\software\wow6432node\microsoft\windows\currentversion\run",
    r"hklm\system\currentcontrolset\services\sharedaccess\parameters\firewallpolicy\firewallrules",
})

_UNINSTALL_HIVES: tuple[tuple[str, str], ...] = (
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
)

_STARTUP_VALUE_HIVES: tuple[tuple[str, str, bool], ...] = (
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", False),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", False),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", True),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", True),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", True),
)

_FIREWALL_RULES_SUBKEY = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
_FIREWALL_RULES_FULL = f"HKLM\\{_FIREWALL_RULES_SUBKEY}"
_MUICACHE_SUBKEY = r"SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
_APPCOMPAT_SUBKEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store"

_SHLLINK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
_MAX_REG_BACKUPS = 50


# ----------------------------------------------------------------------
# Data Classes
# ----------------------------------------------------------------------
@dataclass(slots=True)
class UninstallableApp:
    name: str
    publisher: str = ""
    version: str = ""
    size_bytes: int = 0
    install_location: str = ""
    install_date: str = ""
    uninstall_string: str = ""
    quiet_uninstall_string: str = ""
    display_icon: str = ""
    registry_hive: str = ""  # "HKLM" | "HKCU" | ""
    registry_subkey: str = ""
    product_code: str = ""
    source: str = "win32"  # "win32" | "msi" | "store"
    package_full_name: str = ""
    is_ghost: bool = False
    is_protected: bool = False
    drive_letter: str = ""

    @property
    def full_registry_path(self) -> str:
        if self.registry_hive and self.registry_subkey:
            return f"{self.registry_hive}\\{self.registry_subkey}"
        return ""


@dataclass(slots=True)
class LeftoverItem:
    category: str  # "folder" | "file" | "registry" | "shortcut" | "startup" | "task" | "firewall" | "service"
    target: str
    display_name: str
    detail: str
    confidence: str  # "high" | "medium" | "low"
    checked_by_default: bool
    size_bytes: int = 0
    needs_admin: bool = False
    reg_value_name: str = ""
    is_user_data_risk: bool = False


@dataclass(slots=True)
class CleanupResult:
    removed_count: int = 0
    failed_items: list[tuple[str, str]] = field(default_factory=list)
    skipped_blocked: list[str] = field(default_factory=list)
    needs_admin_items: list[str] = field(default_factory=list)
    bytes_freed: int = 0
    backup_reg_path: str = ""
    simulated: bool = False


# ----------------------------------------------------------------------
# Low-level Helpers
# ----------------------------------------------------------------------
def _hive_handle(hive_name: str) -> Any:
    if winreg is None:
        return None
    up = (hive_name or "").upper()
    if up == "HKLM":
        return winreg.HKEY_LOCAL_MACHINE
    if up == "HKCU":
        return winreg.HKEY_CURRENT_USER
    return None


def _reg_str(key: Any, name: str) -> str:
    try:
        val, _ = winreg.QueryValueEx(key, name)
        return str(val).strip() if val is not None else ""
    except OSError:
        return ""


def _reg_int(key: Any, name: str) -> int | None:
    try:
        val, _ = winreg.QueryValueEx(key, name)
        return int(val)
    except (OSError, ValueError, TypeError):
        return None


def _format_install_date(raw: str) -> str:
    s = (raw or "").strip()
    if len(s) == 8 and s.isdigit():
        return f"{s[:4]}-{s[4:6]}-{s[6:8]}"
    return s


def _normalize_path(raw: str) -> str:
    s = (raw or "").strip().strip('"').strip("'")
    if not s:
        return ""
    s = os.path.expandvars(s)
    s = s.replace("/", "\\")
    return os.path.normpath(s)


def _extract_drive_letter(*values: str) -> str:
    for val in values:
        if not val:
            continue
        norm = _normalize_path(val)
        if len(norm) >= 2 and norm[1] == ":" and norm[0].isalpha():
            return norm[0].upper()
    return ""


def _extract_exe_path(raw: str) -> str:
    s = os.path.expandvars((raw or "").strip())
    if not s:
        return ""
    # Strip trailing icon index ",0" or ",-101"
    if re.search(r",\s*-?\d+$", s):
        s = re.sub(r",\s*-?\d+$", "", s).strip()
    m = _EXE_PATH_RE.search(s)
    if m:
        return os.path.normpath(m.group(1))
    cleaned = s.strip('"').strip("'")
    if cleaned.lower().endswith(".exe") and len(cleaned) >= 6 and cleaned[1] == ":":
        return os.path.normpath(cleaned)
    return ""


def _ps_encoded_args(script: str) -> list[str]:
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc]


def _is_reparse_point(path_str: str) -> bool:
    if not path_str:
        return False
    try:
        if os.path.islink(path_str):
            return True
    except OSError:
        return True
    if os.name == "nt" and os.path.exists(path_str):
        try:
            attrs = ctypes.windll.kernel32.GetFileAttributesW(wintypes.LPCWSTR(path_str))
            if attrs != 0xFFFFFFFF and (attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
                return True
        except Exception:
            pass
    return False


# ----------------------------------------------------------------------
# Hard Safety Guards
# ----------------------------------------------------------------------
def get_mounted_fixed_drives() -> set[str]:
    """Return uppercase drive letters for currently mounted fixed drives."""
    if os.name != "nt":
        return {"C"}
    drives: set[str] = set()
    try:
        k32 = ctypes.windll.kernel32
        k32.GetLogicalDrives.restype = wintypes.DWORD
        k32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
        k32.GetDriveTypeW.restype = wintypes.UINT
        mask = int(k32.GetLogicalDrives())
        for i in range(26):
            if mask & (1 << i):
                letter = chr(ord("A") + i)
                if k32.GetDriveTypeW(f"{letter}:\\") == _DRIVE_FIXED:
                    drives.add(letter)
    except Exception:
        return {"C"}
    return drives or {"C"}


def _protected_exact_paths() -> set[str]:
    roots: set[str] = set()
    for env_key in (
        "SystemDrive",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "PUBLIC",
    ):
        val = os.environ.get(env_key, "")
        if val:
            norm = _normalize_path(val).rstrip("\\").lower()
            if norm:
                roots.add(norm)

    user_prof = os.environ.get("USERPROFILE", "")
    if user_prof:
        up = Path(_normalize_path(user_prof))
        for rel in (
            "AppData",
            r"AppData\LocalLow",
            "Documents",
            r"Documents\My Games",
            "Desktop",
            "Downloads",
            "Saved Games",
            r"AppData\Roaming\Microsoft\Windows\Start Menu",
            r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
        ):
            roots.add(str(up / rel).rstrip("\\").lower())
    pub = os.environ.get("PUBLIC", "")
    if pub:
        roots.add(str(Path(_normalize_path(pub)) / "Desktop").rstrip("\\").lower())
    prog_data = os.environ.get("ProgramData", "")
    if prog_data:
        pd = Path(_normalize_path(prog_data))
        roots.add(str(pd / r"Microsoft\Windows\Start Menu").rstrip("\\").lower())
        roots.add(str(pd / r"Microsoft\Windows\Start Menu\Programs").rstrip("\\").lower())

    sys_drive = (os.environ.get("SystemDrive") or "C:").rstrip("\\").lower()
    for fixed_rel in (
        "users",
        r"users\public",
        r"users\default",
        "program files",
        "program files (x86)",
        "programdata",
        "$recycle.bin",
        "system volume information",
        "recovery",
        r"program files\windowsapps",
    ):
        roots.add(f"{sys_drive}\\{fixed_rel}")

    return roots


def is_safe_deletable_path(path_str: str) -> bool:
    """Return True only when path_str is a safe non-system leaf file or folder."""
    raw = (path_str or "").strip()
    if not raw:
        return False
    if raw.startswith("\\\\"):
        return False
    if any(ch in raw for ch in ("*", "?", "\x00")):
        return False
    if len(raw) < 4 or raw[1] != ":" or not raw[0].isalpha():
        return False
    if _DRIVE_ROOT_RE.match(raw):
        return False

    norm = _normalize_path(raw)
    if not norm or _DRIVE_ROOT_RE.match(norm):
        return False
    norm_clean = norm.rstrip("\\")
    low = norm_clean.lower()

    # Check symlink / junction / reparse point
    if _is_reparse_point(norm_clean):
        return False

    # Block anything inside Windows directory (System32, SysWOW64, WinSxS, DriverStore, Temp, etc.)
    win_dir = _normalize_path(os.environ.get("SystemRoot") or r"C:\Windows").rstrip("\\").lower()
    if low == win_dir or low.startswith(win_dir + "\\"):
        return False
    # Also guard any secondary drive :\windows
    if re.match(r"^[a-z]:\\windows(?:\\|$)", low):
        return False

    # Block protected exact roots
    if low in _protected_exact_paths():
        return False

    # Block generic / system container roots (allow a specific child INSIDE e.g. steamapps\common\<Game>)
    parts = [p for p in low.split("\\") if p]
    if len(parts) <= 1:
        return False
    leaf = parts[-1]
    if leaf in _PROTECTED_LEAF_NAMES:
        return False

    # Block direct children under Program Files\WindowsApps or Users\<name> system folders
    if "windowsapps" in parts or "$recycle.bin" in parts or "system volume information" in parts:
        return False

    # Guard direct user root folder C:\Users\<username> and its standard sub-roots
    if len(parts) == 3 and parts[1] == "users":
        return False
    if len(parts) == 4 and parts[1] == "users" and parts[3] in (
        "appdata", "documents", "desktop", "downloads", "saved games", "pictures", "videos", "music",
    ):
        return False
    if len(parts) == 5 and parts[1] == "users" and parts[3] == "appdata" and parts[4] in (
        "local", "roaming", "locallow",
    ):
        return False
    if len(parts) == 5 and parts[1] == "users" and parts[3] == "documents" and parts[4] == "my games":
        return False

    return True


def is_safe_deletable_registry(full_key: str, value_name: str = "") -> bool:
    """Return True only when a registry key (or specific allowlisted value) is safe to remove."""
    raw = (full_key or "").strip().strip("\\")
    if not raw or "\x00" in raw or ".." in raw.split("\\"):
        return False
    parts = [p for p in raw.split("\\") if p]
    if len(parts) < 2:
        return False
    hive_up = parts[0].upper()
    if hive_up not in ("HKCU", "HKLM"):
        return False
    norm_low = f"{hive_up.lower()}\\" + "\\".join(p.lower() for p in parts[1:])

    if value_name:
        if "\x00" in value_name:
            return False
        return norm_low in _ALLOWLISTED_VALUE_KEYS

    # Subkey deletion checks
    if norm_low in _FORBIDDEN_REG_SUBKEYS:
        return False
    if len(parts) <= 2:
        return False

    # Strictly forbid deleting under HKLM\SYSTEM except specific orphan service leaf
    if norm_low.startswith(r"hklm\system"):
        svc_prefix = "hklm\\system\\currentcontrolset\\services\\"
        if norm_low.startswith(svc_prefix):
            rest = norm_low[len(svc_prefix) :]
            return bool(rest) and "\\" not in rest and rest not in ("sharedaccess", "tcpip", "afd", "http")
        return False

    # Allow leaf keys under Uninstall or App Paths
    for allowed_parent in (
        "hkcu\\software\\microsoft\\windows\\currentversion\\uninstall\\",
        "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\",
        "hklm\\software\\wow6432node\\microsoft\\windows\\currentversion\\uninstall\\",
        "hkcu\\software\\microsoft\\windows\\currentversion\\app paths\\",
        "hklm\\software\\microsoft\\windows\\currentversion\\app paths\\",
    ):
        if norm_low.startswith(allowed_parent):
            rest = norm_low[len(allowed_parent) :]
            return bool(rest) and "\\" not in rest

    # Forbid anything else under ...\Microsoft\Windows\CurrentVersion\ or ...\Microsoft\
    if "\\microsoft\\windows\\currentversion" in norm_low:
        return False
    if norm_low.startswith("hklm\\software\\microsoft\\") or norm_low.startswith("hkcu\\software\\microsoft\\"):
        return False
    if norm_low.startswith("hklm\\software\\classes\\") or norm_low.startswith("hkcu\\software\\classes\\"):
        return False

    return True


def is_protected_app(name: str, publisher: str = "", package_name: str = "") -> bool:
    """Return True for core runtimes, GPU drivers, and critical Windows Store packages."""
    low_name = (name or "").strip().lower()
    low_pkg = (package_name or "").strip().lower()
    if any(tok in low_name for tok in _PROTECTED_WIN32_MARKERS):
        return True
    if low_pkg and any(low_pkg.startswith(pref) for pref in _PROTECTED_STORE_PREFIXES):
        return True
    return False


def _is_generic_token(token: str) -> bool:
    cleaned = re.sub(r"^[^A-Za-z0-9]+|[^A-Za-z0-9]+$", "", (token or "").strip()).lower()
    if len(cleaned) < 4:
        return True
    if cleaned in _GENERIC_APP_TOKENS:
        return True
    # Pure digits are never safe folder/registry match tokens
    if cleaned.isdigit():
        return True
    return False


def is_valid_custom_query(query: str) -> bool:
    """Return True if a user-typed uninstalled app/game search query is specific enough."""
    raw = (query or "").strip()
    if len(raw) < 4:
        return False
    if _is_generic_token(raw):
        return False
    return True


def _normalize_publisher(pub: str) -> str:
    low = re.sub(r"[^a-z0-9 ]+", " ", (pub or "").strip().lower())
    words = [w for w in low.split() if w and w not in _CORP_SUFFIXES]
    return " ".join(words).strip()


def _has_sibling_apps(target_app: UninstallableApp, all_apps: list[UninstallableApp]) -> bool:
    norm_pub = _normalize_publisher(target_app.publisher)
    if not norm_pub or _is_generic_token(norm_pub):
        return True  # Be conservative when publisher is empty or generic
    for other in all_apps:
        if other.name.lower() == target_app.name.lower() and other.full_registry_path.lower() == target_app.full_registry_path.lower():
            continue
        if _normalize_publisher(other.publisher) == norm_pub:
            return True
    return False


def _clean_app_name_tokens(app_name: str) -> list[str]:
    """Return ordered, specific candidate folder/registry names for an app."""
    raw = (app_name or "").strip()
    if not raw:
        return []
    candidates: list[str] = [raw]
    stripped = raw
    for _ in range(3):
        nxt = _TRAILING_VERSION_RE.sub("", stripped).strip(" -_")
        if nxt == stripped:
            break
        stripped = nxt
        if stripped:
            candidates.append(stripped)

    out: list[str] = []
    seen: set[str] = set()
    for c in candidates:
        low = c.lower()
        if low not in seen and not _is_generic_token(c):
            seen.add(low)
            out.append(c)
    return out


# ----------------------------------------------------------------------
# App Discovery
# ----------------------------------------------------------------------
def _is_path_on_mounted_fixed_non_windows(path_str: str, fixed_drives: set[str]) -> bool:
    norm = _normalize_path(path_str)
    if len(norm) < 4 or norm[1] != ":" or not norm[0].isalpha():
        return False
    drv = norm[0].upper()
    if drv not in fixed_drives:
        return False
    low = norm.lower()
    win_dir = _normalize_path(os.environ.get("SystemRoot") or r"C:\Windows").rstrip("\\").lower()
    if low == win_dir or low.startswith(win_dir + "\\"):
        return False
    if re.match(r"^[a-z]:\\windows(?:\\|$)", low):
        return False
    return True


def _detect_ghost_entry(
    install_loc: str,
    uninstall_str: str,
    display_icon: str,
    protected: bool,
    fixed_drives: set[str],
) -> bool:
    if protected:
        return False
    if install_loc:
        norm_loc = _normalize_path(install_loc)
        if _is_path_on_mounted_fixed_non_windows(norm_loc, fixed_drives):
            return not os.path.exists(norm_loc)
        return False

    # Fallback: check executable from UninstallString or DisplayIcon (ignore msiexec/rundll32/System32)
    for raw in (uninstall_str, display_icon):
        exe = _extract_exe_path(raw)
        if not exe:
            continue
        if Path(exe).name.lower() in _SYSTEM_INSTALLER_EXES:
            continue
        if _is_path_on_mounted_fixed_non_windows(exe, fixed_drives):
            return not os.path.exists(exe)
    return False


def _list_store_apps() -> list[UninstallableApp]:
    if os.name != "nt":
        return []
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$pkgs = Get-AppxPackage | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable -and $_.SignatureKind -ne 'System' };"
        "$out = @($pkgs | ForEach-Object { [pscustomobject]@{"
        " Name=$_.Name; FullName=$_.PackageFullName; Publisher=$_.Publisher;"
        " Version=$_.Version; InstallLocation=$_.InstallLocation } });"
        "ConvertTo-Json -InputObject $out -Compress -Depth 2"
    )
    try:
        res = subprocess.run(
            _ps_encoded_args(ps_script),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=12,
            shell=False,
            creationflags=subprocess_flags(),
        )
        if res.returncode != 0 or not res.stdout.strip():
            return []
        data = json.loads(res.stdout.strip())
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return []
    except Exception:
        return []

    apps: list[UninstallableApp] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        raw_name = str(row.get("Name") or "").strip()
        pkg_full = str(row.get("FullName") or "").strip()
        if not raw_name or not pkg_full or not _PKG_NAME_RE.match(pkg_full):
            continue
        pub_raw = str(row.get("Publisher") or "").strip()
        # Trim X.500 CN= prefix cleanly (handles quoted values like CN="Anthropic, Inc.")
        m_cn = re.search(r'CN=(?:"([^"]+)"|([^,]+))', pub_raw)
        pub = (m_cn.group(1) or m_cn.group(2) or "").strip().strip('"').strip() if m_cn else pub_raw.strip('"').strip()
        if _GUID_ONLY_RE.match(pub):
            pub = raw_name.split(".", 1)[0].strip() if "." in raw_name else "Microsoft Store"
        ver = str(row.get("Version") or "").strip()
        inst_loc = str(row.get("InstallLocation") or "").strip()
        if is_protected_app(raw_name, pub, package_name=raw_name):
            continue
        # Clean ugly reverse-DNS prefix slightly while keeping package identity
        disp = raw_name
        if disp.lower().startswith("microsoft.") and len(disp) > 10:
            disp = disp[10:]
        apps.append(
            UninstallableApp(
                name=disp,
                publisher=pub,
                version=ver,
                size_bytes=0,
                install_location=inst_loc,
                source="store",
                package_full_name=pkg_full,
                is_ghost=False,
                is_protected=False,
                drive_letter=_extract_drive_letter(inst_loc),
            )
        )
    return apps


def list_uninstallable_apps(include_store: bool = True) -> list[UninstallableApp]:
    """Enumerate installed Win32, MSI, and optionally Microsoft Store apps."""
    if os.name != "nt" or winreg is None:
        return []

    fixed_drives = get_mounted_fixed_drives()
    dedup: dict[tuple[str, str], UninstallableApp] = {}

    for hive_name, base_subkey in _UNINSTALL_HIVES:
        hive = _hive_handle(hive_name)
        if hive is None:
            continue
        try:
            parent = winreg.OpenKey(hive, base_subkey, 0, winreg.KEY_READ)
        except OSError:
            continue

        with parent:
            idx = 0
            while True:
                try:
                    child_name = winreg.EnumKey(parent, idx)
                    idx += 1
                except OSError:
                    break
                try:
                    child = winreg.OpenKey(parent, child_name, 0, winreg.KEY_READ)
                except OSError:
                    continue

                with child:
                    name = _reg_str(child, "DisplayName")
                    if not name:
                        continue
                    if _reg_int(child, "SystemComponent") == 1:
                        continue
                    if _reg_str(child, "ParentKeyName"):
                        continue
                    if _reg_str(child, "ReleaseType").lower() in _SKIP_RELEASE_TYPES:
                        continue

                    publisher = _reg_str(child, "Publisher")
                    version = _reg_str(child, "DisplayVersion")
                    est_kb = _reg_int(child, "EstimatedSize")
                    size_bytes = est_kb * 1024 if (est_kb is not None and est_kb > 0) else 0
                    install_loc = _reg_str(child, "InstallLocation")
                    display_icon = _reg_str(child, "DisplayIcon")
                    uninstall_str = _reg_str(child, "UninstallString")
                    quiet_str = _reg_str(child, "QuietUninstallString")
                    install_date = _format_install_date(_reg_str(child, "InstallDate"))
                    is_msi = _reg_int(child, "WindowsInstaller") == 1 or "msiexec" in uninstall_str.lower()
                    guid_m = _GUID_RE.search(child_name) or _GUID_RE.search(uninstall_str)
                    product_code = guid_m.group(0).upper() if guid_m else ""
                    protected = is_protected_app(name, publisher)
                    ghost = _detect_ghost_entry(install_loc, uninstall_str, display_icon, protected, fixed_drives)
                    drive_letter = _extract_drive_letter(install_loc, display_icon, uninstall_str)

                    app = UninstallableApp(
                        name=name,
                        publisher=publisher,
                        version=version,
                        size_bytes=size_bytes,
                        install_location=install_loc,
                        install_date=install_date,
                        uninstall_string=uninstall_str,
                        quiet_uninstall_string=quiet_str,
                        display_icon=display_icon,
                        registry_hive=hive_name,
                        registry_subkey=f"{base_subkey}\\{child_name}",
                        product_code=product_code,
                        source=_detect_win32_source(child_name, install_loc, uninstall_str, publisher, is_msi),
                        is_ghost=ghost,
                        is_protected=protected,
                        drive_letter=drive_letter,
                    )

                    sig = (name.lower(), version.lower())
                    prev = dedup.get(sig)
                    if prev is None:
                        dedup[sig] = app
                    else:
                        if app.size_bytes > prev.size_bytes:
                            prev.size_bytes = app.size_bytes
                        if not prev.install_location and app.install_location:
                            prev.install_location = app.install_location
                            prev.is_ghost = app.is_ghost
                        if not prev.uninstall_string and app.uninstall_string:
                            prev.uninstall_string = app.uninstall_string
                        if not prev.quiet_uninstall_string and app.quiet_uninstall_string:
                            prev.quiet_uninstall_string = app.quiet_uninstall_string
                        if not prev.publisher and app.publisher:
                            prev.publisher = app.publisher

    apps = list(dedup.values())
    if include_store:
        apps.extend(_list_store_apps())

    apps.sort(key=lambda a: (0 if a.is_ghost else 1, -a.size_bytes, a.name.lower()))
    return apps


# ----------------------------------------------------------------------
# Official Uninstaller Command Parsing & Execution
# ----------------------------------------------------------------------
def parse_uninstall_command(
    uninstall_string: str,
    quiet_string: str = "",
    prefer_quiet: bool = False,
) -> list[str]:
    """Parse an UninstallString into a safe argv list (never uses shell=True)."""
    raw = (quiet_string if (prefer_quiet and quiet_string.strip()) else uninstall_string).strip()
    if not raw:
        return []
    expanded = os.path.expandvars(raw).strip()

    # Normalize MsiExec.exe /I{GUID} -> ["msiexec.exe", "/x", "{GUID}"]
    low = expanded.lower()
    if "msiexec" in low:
        gm = _GUID_RE.search(expanded)
        if gm:
            cmd = ["msiexec.exe", "/x", gm.group(0)]
            if prefer_quiet:
                cmd.extend(["/qn", "/norestart"])
            return cmd

    # Handle quoted executable first: "C:\Path With Spaces\unins000.exe" /S
    if expanded.startswith('"'):
        end_q = expanded.find('"', 1)
        if end_q > 1:
            exe = expanded[1:end_q].strip()
            rest = expanded[end_q + 1 :].strip()
            extra = [t.strip('"') for t in shlex.split(rest, posix=False)] if rest else []
            return [exe, *extra]

    # Handle unquoted Windows paths with spaces (probe up to .exe / .msi)
    m_exe = re.match(r"^([A-Za-z]:\\.+?\.(?:exe|msi|bat|cmd))(?:\s+(.*))?$", expanded, re.IGNORECASE)
    if m_exe:
        exe = m_exe.group(1).strip()
        rest = (m_exe.group(2) or "").strip()
        extra = [t.strip('"') for t in shlex.split(rest, posix=False)] if rest else []
        return [exe, *extra]

    try:
        return [t.strip('"') for t in shlex.split(expanded, posix=False) if t.strip()]
    except ValueError:
        return []


def create_uninstall_restore_point(app_name: str, demo_mode: bool = False) -> tuple[bool, str]:
    """Create a Windows System Restore Point before uninstalling (admin required)."""
    if demo_mode:
        return (True, "demo_simulated")
    if os.name != "nt":
        return (False, "unsupported_os")
    if not is_admin():
        return (False, "admin_required")
    safe_name = _SAFE_LABEL_RE.sub("", (app_name or "App")).strip()[:40] or "App"
    ps = (
        "$ErrorActionPreference='Stop';"
        f"Checkpoint-Computer -Description 'WhyCrash Uninstall: {safe_name}' -RestorePointType APPLICATION_UNINSTALL"
    )
    try:
        res = subprocess.run(
            _ps_encoded_args(ps),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=45,
            shell=False,
            creationflags=subprocess_flags(),
        )
        if res.returncode == 0:
            return (True, "")
        return (False, (res.stderr or res.stdout or f"exit_{res.returncode}").strip()[:200])
    except Exception as exc:
        return (False, str(exc)[:200])


def run_official_uninstaller(
    app: UninstallableApp,
    prefer_quiet: bool = False,
    demo_mode: bool = False,
) -> tuple[bool, str]:
    """Launch the app's official uninstaller without shell=True and wait for exit."""
    if demo_mode:
        time.sleep(0.35)
        return (True, "demo_simulated")
    if os.name != "nt":
        return (False, "unsupported_os")

    if app.source == "store":
        pkg = (app.package_full_name or "").strip()
        if not _PKG_NAME_RE.match(pkg):
            return (False, "invalid_package_name")
        ps = f"$ErrorActionPreference='Stop'; Remove-AppxPackage -Package '{pkg}' -ErrorAction Stop"
        try:
            res = subprocess.run(
                _ps_encoded_args(ps),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                shell=False,
                creationflags=subprocess_flags(),
            )
            return (res.returncode == 0, (res.stderr or res.stdout or "").strip()[:240])
        except Exception as exc:
            return (False, str(exc)[:240])

    argv = parse_uninstall_command(app.uninstall_string, app.quiet_uninstall_string, prefer_quiet=prefer_quiet)
    if not argv:
        return (False, "no_uninstall_command")
    try:
        proc = subprocess.Popen(argv, shell=False)
        rc = proc.wait()
        return (rc in (0, 3010, 1641), f"exit_code={rc}")
    except PermissionError:
        return (False, "admin_required")
    except FileNotFoundError:
        return (False, "uninstaller_not_found")
    except Exception as exc:
        return (False, str(exc)[:240])


# ----------------------------------------------------------------------
# Pure-Python MS-SHLLINK (.lnk) Target Resolver
# ----------------------------------------------------------------------
def resolve_lnk_local_target(lnk_path: str) -> str:
    """Extract the local target file path from a Windows .lnk shortcut (pure Python)."""
    try:
        with open(lnk_path, "rb") as fh:
            data = fh.read(65536)
    except OSError:
        return ""
    if len(data) < 0x4C:
        return ""
    hdr_size = struct.unpack_from("<I", data, 0)[0]
    if hdr_size != 0x4C or data[4:20] != _SHLLINK_CLSID:
        return ""
    link_flags = struct.unpack_from("<I", data, 0x14)[0]
    has_id_list = bool(link_flags & 0x01)
    has_link_info = bool(link_flags & 0x02)
    if not has_link_info:
        return ""

    pos = 0x4C
    if has_id_list:
        if pos + 2 > len(data):
            return ""
        id_list_size = struct.unpack_from("<H", data, pos)[0]
        pos += 2 + id_list_size
    if pos + 28 > len(data):
        return ""

    li_size, li_hdr_size, li_flags = struct.unpack_from("<III", data, pos)
    if li_size < 28 or pos + li_size > len(data):
        return ""
    if not (li_flags & 0x01):  # VolumeIDAndLocalBasePath
        return ""

    local_base_off = struct.unpack_from("<I", data, pos + 16)[0]
    common_suffix_off = struct.unpack_from("<I", data, pos + 24)[0]

    def _read_cstr_ansi(offset: int) -> str:
        start = pos + offset
        if offset == 0 or start >= pos + li_size:
            return ""
        end = data.find(b"\x00", start, pos + li_size)
        if end < 0:
            end = pos + li_size
        return data[start:end].decode("mbcs" if os.name == "nt" else "latin-1", errors="ignore").strip()

    def _read_cstr_utf16(offset: int) -> str:
        start = pos + offset
        if offset == 0 or start + 1 >= pos + li_size:
            return ""
        raw = data[start : pos + li_size]
        end = len(raw)
        for i in range(0, len(raw) - 1, 2):
            if raw[i] == 0 and raw[i + 1] == 0:
                end = i
                break
        return raw[:end].decode("utf-16-le", errors="ignore").strip()

    base_path = ""
    suffix = ""
    if li_hdr_size >= 0x24 and pos + 36 <= len(data):
        u_base_off, u_suffix_off = struct.unpack_from("<II", data, pos + 28)
        base_path = _read_cstr_utf16(u_base_off)
        suffix = _read_cstr_utf16(u_suffix_off)
    if not base_path:
        base_path = _read_cstr_ansi(local_base_off)
    if not suffix:
        suffix = _read_cstr_ansi(common_suffix_off)

    full = os.path.join(base_path, suffix) if (base_path and suffix) else base_path
    if not full or len(full) < 4 or full[1] != ":" or not full[0].isalpha():
        return ""
    return _normalize_path(full)


# ----------------------------------------------------------------------
# Size Estimator & Leftover Scanning Helpers
# ----------------------------------------------------------------------
def _estimate_path_size(path_str: str, max_files: int = 5000) -> int:
    if not path_str or not os.path.exists(path_str):
        return 0
    if _is_reparse_point(path_str):
        return 0
    if os.path.isfile(path_str):
        try:
            return int(os.path.getsize(path_str))
        except OSError:
            return 0
    total = 0
    seen = 0
    stack = [path_str]
    while stack and seen < max_files:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if seen >= max_files:
                        break
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_file(follow_symlinks=False):
                            total += int(entry.stat(follow_symlinks=False).st_size)
                            seen += 1
                        elif entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def _shortcut_roots() -> list[str]:
    roots: list[str] = []
    app_data = os.environ.get("APPDATA", "")
    prog_data = os.environ.get("ProgramData", "")
    user_prof = os.environ.get("USERPROFILE", "")
    pub = os.environ.get("PUBLIC", "")
    if app_data:
        roots.append(os.path.join(app_data, r"Microsoft\Windows\Start Menu\Programs"))
    if prog_data:
        roots.append(os.path.join(prog_data, r"Microsoft\Windows\Start Menu\Programs"))
    if user_prof:
        roots.append(os.path.join(user_prof, "Desktop"))
    if pub:
        roots.append(os.path.join(pub, "Desktop"))
    return [r for r in roots if r and os.path.isdir(r)]


def _iter_lnk_files(root: str, max_depth: int = 3) -> list[str]:
    found: list[str] = []
    stack: list[tuple[str, int]] = [(root, 0)]
    while stack:
        cur, depth = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_file(follow_symlinks=False) and entry.name.lower().endswith(".lnk"):
                            found.append(entry.path)
                        elif entry.is_dir(follow_symlinks=False) and depth < max_depth:
                            stack.append((entry.path, depth + 1))
                    except OSError:
                        continue
        except OSError:
            continue
    return found


def _extract_firewall_app_path(rule_value: str) -> str:
    m = re.search(r"\|App=([^|]+)", rule_value or "", re.IGNORECASE)
    if not m:
        return ""
    raw = os.path.expandvars(m.group(1).strip())
    if raw.lower() == "system":
        return ""
    if len(raw) >= 4 and raw[1] == ":" and raw[0].isalpha():
        return _normalize_path(raw)
    return ""


def _list_non_ms_scheduled_tasks() -> list[tuple[str, str]]:
    """Return list of (TaskFullName, ExecutePath) for non-Microsoft tasks."""
    if os.name != "nt":
        return []
    ps = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$tasks = Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' };"
        "$out = @();"
        "foreach ($t in $tasks) {"
        "  foreach ($a in $t.Actions) {"
        "    if ($a.Execute) { $out += [pscustomobject]@{ Name=($t.TaskPath + $t.TaskName); Execute=$a.Execute } }"
        "  }"
        "};"
        "ConvertTo-Json -InputObject $out -Compress -Depth 2"
    )
    try:
        res = subprocess.run(
            _ps_encoded_args(ps),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            shell=False,
            creationflags=subprocess_flags(),
        )
        if res.returncode != 0 or not res.stdout.strip():
            return []
        data = json.loads(res.stdout.strip())
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return []
        out: list[tuple[str, str]] = []
        for row in data:
            if not isinstance(row, dict):
                continue
            tn = str(row.get("Name") or "").strip()
            ex = _extract_exe_path(str(row.get("Execute") or ""))
            if tn and ex and not tn.lower().startswith("\\microsoft\\"):
                out.append((tn, ex))
        return out
    except Exception:
        return []


def _is_under_dir(path_str: str, dir_prefix: str) -> bool:
    if not path_str or not dir_prefix:
        return False
    p = _normalize_path(path_str).rstrip("\\").lower()
    d = _normalize_path(dir_prefix).rstrip("\\").lower()
    return p == d or p.startswith(d + "\\")


def _app_data_roots() -> tuple[list[str], list[str]]:
    """Return (normal_roots, user_data_caution_roots)."""
    normal: list[str] = []
    for env_key in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "APPDATA", "ProgramData", "TEMP"):
        val = os.environ.get(env_key, "")
        if val:
            normal.append(_normalize_path(val))
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        low_dir = _normalize_path(os.path.join(local_app, "..", "LocalLow"))
        if os.path.isdir(low_dir):
            normal.append(low_dir)

    caution: list[str] = []
    user_prof = os.environ.get("USERPROFILE", "")
    if user_prof:
        up = _normalize_path(user_prof)
        for rel in ("Documents", r"Documents\My Games", "Saved Games"):
            cand = os.path.join(up, rel)
            if os.path.isdir(cand):
                caution.append(cand)
    return normal, caution


# ----------------------------------------------------------------------
# 6-Layer Leftover Scanner (Installed App / Custom Uninstalled Game)
# ----------------------------------------------------------------------
def scan_app_leftovers(
    app: UninstallableApp,
    all_apps: list[UninstallableApp] | None = None,
    custom_query: str = "",
) -> list[LeftoverItem]:
    """Scan 6 leftover layers safely for a specific app or an uninstalled app/game name."""
    items: list[LeftoverItem] = []
    seen: set[tuple[str, str, str]] = set()
    all_list = all_apps if all_apps is not None else []

    def _add(item: LeftoverItem) -> None:
        if item.category in ("folder", "file", "shortcut"):
            if not is_safe_deletable_path(item.target):
                return
        elif item.category in ("registry", "startup", "firewall", "service"):
            if not is_safe_deletable_registry(item.target, item.reg_value_name):
                return
        key = (item.category, item.target.lower(), item.reg_value_name.lower())
        if key in seen:
            return
        seen.add(key)
        items.append(item)

    if custom_query:
        if not is_valid_custom_query(custom_query):
            return []
        name_tokens = _clean_app_name_tokens(custom_query)
        has_siblings = True  # Never target publisher roots in manual custom-query mode
        inst_loc = ""
    else:
        name_tokens = _clean_app_name_tokens(app.name)
        has_siblings = _has_sibling_apps(app, all_list) if all_list else True
        inst_loc = _normalize_path(app.install_location) if app.install_location else ""
        if inst_loc and not is_safe_deletable_path(inst_loc):
            inst_loc = ""

    token_lows = {t.lower() for t in name_tokens}
    pub_norm = _normalize_publisher(app.publisher) if (not custom_query and app.publisher) else ""

    # Layer 1: Files & Folders
    if inst_loc and os.path.exists(inst_loc):
        _add(
            LeftoverItem(
                category="folder",
                target=inst_loc,
                display_name=Path(inst_loc).name or inst_loc,
                detail="InstallLocation",
                confidence="high",
                checked_by_default=True,
                size_bytes=_estimate_path_size(inst_loc),
                needs_admin=inst_loc.lower().startswith((os.environ.get("ProgramFiles", r"C:\Program Files").lower(), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)").lower())),
            )
        )

    normal_roots, caution_roots = _app_data_roots()
    for root in normal_roots:
        if not os.path.isdir(root):
            continue
        try:
            with os.scandir(root) as it:
                for entry in it:
                    try:
                        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                            continue
                        en_low = entry.name.lower()
                        if en_low in token_lows:
                            _add(
                                LeftoverItem(
                                    category="folder",
                                    target=entry.path,
                                    display_name=entry.name,
                                    detail=f"App data match ({Path(root).name})",
                                    confidence="medium",
                                    checked_by_default=True,
                                    size_bytes=_estimate_path_size(entry.path),
                                    needs_admin="program files" in root.lower() or "programdata" in root.lower(),
                                )
                            )
                        # Check Publisher\<AppName> subfolder if publisher is known & safe
                        elif pub_norm and not _is_generic_token(pub_norm) and en_low == pub_norm:
                            for tok in name_tokens:
                                sub = os.path.join(entry.path, tok)
                                if os.path.isdir(sub) and not _is_reparse_point(sub):
                                    _add(
                                        LeftoverItem(
                                            category="folder",
                                            target=sub,
                                            display_name=f"{entry.name}\\{tok}",
                                            detail=f"Publisher subfolder ({Path(root).name})",
                                            confidence="medium",
                                            checked_by_default=True,
                                            size_bytes=_estimate_path_size(sub),
                                            needs_admin="program files" in root.lower() or "programdata" in root.lower(),
                                        )
                                    )
                    except OSError:
                        continue
        except OSError:
            continue

    # Documents / My Games / Saved Games -> ALWAYS low confidence & UNCHECKED by default!
    for root in caution_roots:
        if not os.path.isdir(root):
            continue
        try:
            with os.scandir(root) as it:
                for entry in it:
                    try:
                        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                            continue
                        if entry.name.lower() in token_lows:
                            _add(
                                LeftoverItem(
                                    category="folder",
                                    target=entry.path,
                                    display_name=entry.name,
                                    detail=f"User data / saves ({Path(root).name})",
                                    confidence="low",
                                    checked_by_default=False,
                                    size_bytes=_estimate_path_size(entry.path),
                                    is_user_data_risk=True,
                                )
                            )
                    except OSError:
                        continue
        except OSError:
            continue

    # Layer 2: Registry keys (exact Uninstall ghost key + matching Software\<AppName> leaf keys)
    if winreg is not None:
        if not custom_query and app.full_registry_path and (app.is_ghost or not inst_loc or not os.path.exists(inst_loc)):
            hive = _hive_handle(app.registry_hive)
            if hive is not None:
                try:
                    with winreg.OpenKey(hive, app.registry_subkey, 0, winreg.KEY_READ):
                        pass
                    _add(
                        LeftoverItem(
                            category="registry",
                            target=app.full_registry_path,
                            display_name=Path(app.registry_subkey).name,
                            detail="Uninstall entry",
                            confidence="high",
                            checked_by_default=True,
                            needs_admin=app.registry_hive == "HKLM",
                        )
                    )
                except OSError:
                    pass

        sw_roots = (
            ("HKCU", r"SOFTWARE", False),
            ("HKLM", r"SOFTWARE", True),
            ("HKLM", r"SOFTWARE\WOW6432Node", True),
        )
        for hive_name, sw_sub, needs_adm in sw_roots:
            hive = _hive_handle(hive_name)
            if hive is None:
                continue
            for tok in name_tokens:
                cand_sub = f"{sw_sub}\\{tok}"
                try:
                    with winreg.OpenKey(hive, cand_sub, 0, winreg.KEY_READ):
                        pass
                    _add(
                        LeftoverItem(
                            category="registry",
                            target=f"{hive_name}\\{cand_sub}",
                            display_name=tok,
                            detail=f"Software key ({hive_name})",
                            confidence="medium",
                            checked_by_default=True,
                            needs_admin=needs_adm,
                        )
                    )
                except OSError:
                    pass
                # Publisher\<AppName> (NEVER delete Publisher itself when sibling apps exist)
                if not custom_query and app.publisher and not _is_generic_token(app.publisher):
                    pub_sub = f"{sw_sub}\\{app.publisher}\\{tok}"
                    try:
                        with winreg.OpenKey(hive, pub_sub, 0, winreg.KEY_READ):
                            pass
                        _add(
                            LeftoverItem(
                                category="registry",
                                target=f"{hive_name}\\{pub_sub}",
                                display_name=f"{app.publisher}\\{tok}",
                                detail=f"Publisher app key ({hive_name})",
                                confidence="medium",
                                checked_by_default=True,
                                needs_admin=needs_adm,
                            )
                        )
                    except OSError:
                        pass
            # Only consider Publisher root if NO siblings exist AND not generic
            if (
                not custom_query
                and not has_siblings
                and app.publisher
                and not _is_generic_token(pub_norm)
                and app.publisher.lower() not in token_lows
            ):
                pub_only = f"{sw_sub}\\{app.publisher}"
                try:
                    with winreg.OpenKey(hive, pub_only, 0, winreg.KEY_READ):
                        pass
                    _add(
                        LeftoverItem(
                            category="registry",
                            target=f"{hive_name}\\{pub_only}",
                            display_name=app.publisher,
                            detail=f"Publisher root ({hive_name})",
                            confidence="low",
                            checked_by_default=False,
                            needs_admin=needs_adm,
                        )
                    )
                except OSError:
                    pass

        # MuiCache & AppCompatFlags referencing InstallLocation
        if inst_loc:
            for sub in (_MUICACHE_SUBKEY, _APPCOMPAT_SUBKEY):
                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_READ) as k:
                        idx = 0
                        while True:
                            try:
                                v_name, _v_data, _v_type = winreg.EnumValue(k, idx)
                                idx += 1
                            except OSError:
                                break
                            if _is_under_dir(v_name, inst_loc):
                                _add(
                                    LeftoverItem(
                                        category="registry",
                                        target=f"HKCU\\{sub}",
                                        display_name=v_name,
                                        detail="Shell/AppCompat cache",
                                        confidence="high",
                                        checked_by_default=True,
                                        reg_value_name=v_name,
                                    )
                                )
                except OSError:
                    pass

    # Layer 3: Broken / matching shortcuts (.lnk)
    for sc_root in _shortcut_roots():
        for lnk in _iter_lnk_files(sc_root):
            target_exe = resolve_lnk_local_target(lnk)
            if inst_loc and target_exe and _is_under_dir(target_exe, inst_loc):
                _add(
                    LeftoverItem(
                        category="shortcut",
                        target=lnk,
                        display_name=Path(lnk).name,
                        detail=f"Target: {target_exe}",
                        confidence="high",
                        checked_by_default=True,
                        size_bytes=_estimate_path_size(lnk),
                        needs_admin="programdata" in sc_root.lower() or "public" in sc_root.lower(),
                    )
                )
            elif custom_query and target_exe and not os.path.exists(target_exe):
                stem_low = Path(lnk).stem.lower()
                if any(t in stem_low for t in token_lows):
                    _add(
                        LeftoverItem(
                            category="shortcut",
                            target=lnk,
                            display_name=Path(lnk).name,
                            detail=f"Broken target: {target_exe}",
                            confidence="high",
                            checked_by_default=True,
                            size_bytes=_estimate_path_size(lnk),
                            needs_admin="programdata" in sc_root.lower() or "public" in sc_root.lower(),
                        )
                    )

    # Layer 4: Startup Run / RunOnce values referencing InstallLocation
    if winreg is not None and inst_loc:
        for hive_name, sub, needs_adm in _STARTUP_VALUE_HIVES:
            hive = _hive_handle(hive_name)
            if hive is None:
                continue
            try:
                with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ) as k:
                    idx = 0
                    while True:
                        try:
                            v_name, v_data, _ = winreg.EnumValue(k, idx)
                            idx += 1
                        except OSError:
                            break
                        exe = _extract_exe_path(str(v_data or ""))
                        if exe and _is_under_dir(exe, inst_loc):
                            _add(
                                LeftoverItem(
                                    category="startup",
                                    target=f"{hive_name}\\{sub}",
                                    display_name=v_name,
                                    detail=f"Startup: {exe}",
                                    confidence="high",
                                    checked_by_default=True,
                                    needs_admin=needs_adm,
                                    reg_value_name=v_name,
                                )
                            )
            except OSError:
                pass

    # Layer 5: Firewall rules referencing InstallLocation
    if winreg is not None and inst_loc:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _FIREWALL_RULES_SUBKEY, 0, winreg.KEY_READ) as k:
                idx = 0
                while True:
                    try:
                        v_name, v_data, _ = winreg.EnumValue(k, idx)
                        idx += 1
                    except OSError:
                        break
                    app_exe = _extract_firewall_app_path(str(v_data or ""))
                    if app_exe and _is_under_dir(app_exe, inst_loc):
                        _add(
                            LeftoverItem(
                                category="firewall",
                                target=_FIREWALL_RULES_FULL,
                                display_name=Path(app_exe).name,
                                detail=f"Firewall rule: {app_exe}",
                                confidence="high",
                                checked_by_default=True,
                                needs_admin=True,
                                reg_value_name=v_name,
                            )
                        )
        except OSError:
            pass

    # Layer 6: Scheduled Tasks & Orphan Services referencing InstallLocation
    if inst_loc:
        for task_name, task_exe in _list_non_ms_scheduled_tasks():
            if _is_under_dir(task_exe, inst_loc):
                _add(
                    LeftoverItem(
                        category="task",
                        target=task_name,
                        display_name=task_name.lstrip("\\"),
                        detail=f"Task: {task_exe}",
                        confidence="high",
                        checked_by_default=True,
                        needs_admin=True,
                    )
                )

        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services", 0, winreg.KEY_READ
                ) as svcs:
                    idx = 0
                    while True:
                        try:
                            sname = winreg.EnumKey(svcs, idx)
                            idx += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(svcs, sname, 0, winreg.KEY_READ) as sk:
                                img = _reg_str(sk, "ImagePath")
                        except OSError:
                            continue
                        exe = _extract_exe_path(img)
                        if exe and _is_under_dir(exe, inst_loc) and not os.path.exists(exe):
                            _add(
                                LeftoverItem(
                                    category="service",
                                    target=f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{sname}",
                                    display_name=sname,
                                    detail=f"Missing service binary: {exe}",
                                    confidence="medium",
                                    checked_by_default=False,
                                    needs_admin=True,
                                )
                            )
            except OSError:
                pass

    return items


# ----------------------------------------------------------------------
# Orphan / Ghost Leftover Scanner (100% Verifiable Dead Pointers Only)
# ----------------------------------------------------------------------
def scan_orphan_ghost_leftovers(all_apps: list[UninstallableApp] | None = None) -> list[LeftoverItem]:
    """Find strictly verifiable dead pointers on mounted fixed drives (never guesses AppData)."""
    if os.name != "nt":
        return []
    fixed_drives = get_mounted_fixed_drives()
    items: list[LeftoverItem] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(item: LeftoverItem) -> None:
        if item.category in ("folder", "file", "shortcut"):
            if not is_safe_deletable_path(item.target):
                return
        elif item.category in ("registry", "startup", "firewall", "service"):
            if not is_safe_deletable_registry(item.target, item.reg_value_name):
                return
        key = (item.category, item.target.lower(), item.reg_value_name.lower())
        if key in seen:
            return
        seen.add(key)
        items.append(item)

    # 1. Ghost Uninstall registry keys
    apps = all_apps if all_apps is not None else list_uninstallable_apps(include_store=False)
    for app in apps:
        if app.is_ghost and not app.is_protected and app.full_registry_path:
            _add(
                LeftoverItem(
                    category="registry",
                    target=app.full_registry_path,
                    display_name=app.name,
                    detail="Ghost Uninstall entry (missing folder/uninstaller)",
                    confidence="high",
                    checked_by_default=True,
                    needs_admin=app.registry_hive == "HKLM",
                )
            )

    # 2. Broken .lnk shortcuts
    for sc_root in _shortcut_roots():
        for lnk in _iter_lnk_files(sc_root):
            target_exe = resolve_lnk_local_target(lnk)
            if (
                target_exe
                and _is_path_on_mounted_fixed_non_windows(target_exe, fixed_drives)
                and not os.path.exists(target_exe)
            ):
                _add(
                    LeftoverItem(
                        category="shortcut",
                        target=lnk,
                        display_name=Path(lnk).name,
                        detail=f"Broken target: {target_exe}",
                        confidence="high",
                        checked_by_default=True,
                        size_bytes=_estimate_path_size(lnk),
                        needs_admin="programdata" in sc_root.lower() or "public" in sc_root.lower(),
                    )
                )

    # 3. Dead Startup Run/RunOnce values
    if winreg is not None:
        for hive_name, sub, needs_adm in _STARTUP_VALUE_HIVES:
            hive = _hive_handle(hive_name)
            if hive is None:
                continue
            try:
                with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ) as k:
                    idx = 0
                    while True:
                        try:
                            v_name, v_data, _ = winreg.EnumValue(k, idx)
                            idx += 1
                        except OSError:
                            break
                        exe = _extract_exe_path(str(v_data or ""))
                        if (
                            exe
                            and Path(exe).name.lower() not in _SYSTEM_INSTALLER_EXES
                            and _is_path_on_mounted_fixed_non_windows(exe, fixed_drives)
                            and not os.path.exists(exe)
                        ):
                            _add(
                                LeftoverItem(
                                    category="startup",
                                    target=f"{hive_name}\\{sub}",
                                    display_name=v_name,
                                    detail=f"Missing startup binary: {exe}",
                                    confidence="high",
                                    checked_by_default=True,
                                    needs_admin=needs_adm,
                                    reg_value_name=v_name,
                                )
                            )
            except OSError:
                pass

    # 4. Dead Firewall rules
    if winreg is not None:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _FIREWALL_RULES_SUBKEY, 0, winreg.KEY_READ) as k:
                idx = 0
                while True:
                    try:
                        v_name, v_data, _ = winreg.EnumValue(k, idx)
                        idx += 1
                    except OSError:
                        break
                    app_exe = _extract_firewall_app_path(str(v_data or ""))
                    if (
                        app_exe
                        and _is_path_on_mounted_fixed_non_windows(app_exe, fixed_drives)
                        and not os.path.exists(app_exe)
                    ):
                        _add(
                            LeftoverItem(
                                category="firewall",
                                target=_FIREWALL_RULES_FULL,
                                display_name=Path(app_exe).name,
                                detail=f"Orphan firewall rule: {app_exe}",
                                confidence="high",
                                checked_by_default=True,
                                needs_admin=True,
                                reg_value_name=v_name,
                            )
                        )
        except OSError:
            pass

    # 5. Dead non-Microsoft Scheduled Tasks
    for task_name, task_exe in _list_non_ms_scheduled_tasks():
        if (
            Path(task_exe).name.lower() not in _SYSTEM_INSTALLER_EXES
            and _is_path_on_mounted_fixed_non_windows(task_exe, fixed_drives)
            and not os.path.exists(task_exe)
        ):
            _add(
                LeftoverItem(
                    category="task",
                    target=task_name,
                    display_name=task_name.lstrip("\\"),
                    detail=f"Missing task binary: {task_exe}",
                    confidence="high",
                    checked_by_default=True,
                    needs_admin=True,
                )
            )

    return items


# ----------------------------------------------------------------------
# Uninstalled Game Leftover & General Forgotten Leftover Discovery
# ----------------------------------------------------------------------
def _format_mtime(path_str: str) -> str:
    try:
        ts = os.path.getmtime(path_str)
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d")
    except OSError:
        return ""


def _discover_steam_libraries(steam_libs: list[Path] | None = None) -> list[Path]:
    if steam_libs is not None:
        return [Path(p) for p in steam_libs if Path(p).is_dir()]
    if os.name != "nt":
        return []
    fixed_drives = get_mounted_fixed_drives()
    steam_root = Path(r"C:\Program Files (x86)\Steam")
    if winreg is not None:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", 0, winreg.KEY_READ) as k:
                sp = _reg_str(k, "SteamPath")
                if sp:
                    cand = Path(_normalize_path(sp))
                    if cand.is_dir():
                        steam_root = cand
        except OSError:
            pass

    libs: list[Path] = []
    seen: set[str] = set()

    def _add_lib(p: Path) -> None:
        norm = _normalize_path(str(p))
        if not norm or norm.lower() in seen:
            return
        if not _is_path_on_mounted_fixed_non_windows(norm, fixed_drives):
            return
        if Path(norm).is_dir():
            seen.add(norm.lower())
            libs.append(Path(norm))

    _add_lib(steam_root)
    vdf = steam_root / "steamapps" / "libraryfolders.vdf"
    if vdf.is_file():
        try:
            text = vdf.read_text(encoding="utf-8", errors="ignore")
            for m in re.finditer(r'"path"\s+"([^"]+)"', text):
                raw = m.group(1).replace("\\\\", "\\")
                _add_lib(Path(raw))
        except OSError:
            pass
    return libs


def _collect_steam_installed_dirs(libs: list[Path]) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    for lib in libs:
        sa = lib / "steamapps"
        installed: set[str] = set()
        if sa.is_dir():
            try:
                for entry in os.scandir(sa):
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    en_low = entry.name.lower()
                    if en_low.startswith("appmanifest_") and en_low.endswith(".acf"):
                        try:
                            text = Path(entry.path).read_text(encoding="utf-8", errors="ignore")
                            m = re.search(r'"installdir"\s+"([^"]+)"', text)
                            if m:
                                installed.add(m.group(1).strip().lower())
                        except OSError:
                            continue
            except OSError:
                pass
        result[_normalize_path(str(lib)).lower()] = installed
    return result


def scan_uninstalled_game_leftovers(
    steam_libs: list[Path] | None = None,
    epic_manifests_dir: Path | None = None,
) -> list[LeftoverItem]:
    """Discover uninstalled Steam and Epic game folders via launcher manifest cross-checks."""
    items: list[LeftoverItem] = []
    seen: set[str] = set()

    # 1. Steam libraries
    libs = _discover_steam_libraries(steam_libs)
    installed_map = _collect_steam_installed_dirs(libs)
    for lib in libs:
        key = _normalize_path(str(lib)).lower()
        installed = installed_map.get(key, set())
        common_dir = lib / "steamapps" / "common"
        if not common_dir.is_dir():
            continue
        try:
            with os.scandir(common_dir) as it:
                for entry in it:
                    try:
                        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                            continue
                        if _is_reparse_point(entry.path):
                            continue
                        en_low = entry.name.lower()
                        if en_low in _STEAM_COMMON_UTILITY_DIRS:
                            continue
                        if en_low in installed:
                            continue
                        norm = _normalize_path(entry.path)
                        if norm.lower() in seen or not is_safe_deletable_path(norm):
                            continue
                        seen.add(norm.lower())
                        mtime = _format_mtime(norm)
                        detail = f"Steam: uninstalled (not in appmanifest)" + (f" · {mtime}" if mtime else "")
                        items.append(
                            LeftoverItem(
                                category="game_leftover",
                                target=norm,
                                display_name=entry.name,
                                detail=detail,
                                confidence="medium",
                                checked_by_default=False,
                                size_bytes=_estimate_path_size(norm),
                                needs_admin="program files" in norm.lower(),
                            )
                        )
                    except OSError:
                        continue
        except OSError:
            continue

    # 2. Epic Games manifests
    m_dir = Path(epic_manifests_dir) if epic_manifests_dir is not None else Path(
        r"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests"
    )
    if m_dir.is_dir():
        fixed_drives = get_mounted_fixed_drives() if epic_manifests_dir is None else None
        epic_installed_locs: set[str] = set()
        epic_parent_dirs: set[Path] = set()
        try:
            for entry in os.scandir(m_dir):
                if not entry.is_file(follow_symlinks=False) or not entry.name.lower().endswith(".item"):
                    continue
                try:
                    data = json.loads(Path(entry.path).read_text(encoding="utf-8", errors="ignore"))
                    loc = str(data.get("InstallLocation") or "").strip()
                    if not loc:
                        continue
                    norm_loc = _normalize_path(loc).rstrip("\\")
                    if fixed_drives is not None and not _is_path_on_mounted_fixed_non_windows(norm_loc, fixed_drives):
                        continue
                    epic_installed_locs.add(norm_loc.lower())
                    parent = Path(norm_loc).parent
                    if parent.is_dir() and parent.name.lower() not in ("program files", "program files (x86)"):
                        epic_parent_dirs.add(parent)
                except Exception:
                    continue
        except OSError:
            pass

        for parent in epic_parent_dirs:
            try:
                with os.scandir(parent) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                                continue
                            if _is_reparse_point(entry.path):
                                continue
                            en_low = entry.name.lower()
                            if en_low in _EPIC_UTILITY_DIRS or en_low.startswith("ue_"):
                                continue
                            norm = _normalize_path(entry.path).rstrip("\\")
                            if norm.lower() in epic_installed_locs or norm.lower() in seen:
                                continue
                            if not is_safe_deletable_path(norm):
                                continue
                            seen.add(norm.lower())
                            mtime = _format_mtime(norm)
                            detail = "Epic Games: uninstalled" + (f" · {mtime}" if mtime else "")
                            items.append(
                                LeftoverItem(
                                    category="game_leftover",
                                    target=norm,
                                    display_name=entry.name,
                                    detail=detail,
                                    confidence="medium",
                                    checked_by_default=False,
                                    size_bytes=_estimate_path_size(norm),
                                    needs_admin="program files" in norm.lower(),
                                )
                            )
                        except OSError:
                            continue
            except OSError:
                continue

    items.sort(key=lambda x: (-x.size_bytes, x.display_name.lower()))
    return items


def _norm_alnum(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (text or "").lower())


def _build_active_fingerprint_tokens(apps: list[UninstallableApp], steam_dirs: set[str]) -> set[str]:
    tokens: set[str] = set()

    def _add_tok(val: str) -> None:
        raw = (val or "").strip().lower()
        if len(raw) >= 3:
            tokens.add(raw)
        alnum = _norm_alnum(raw)
        if len(alnum) >= 4:
            tokens.add(alnum)

    for s in steam_dirs:
        _add_tok(s)

    for app in apps:
        _add_tok(app.name)
        for tok in _clean_app_name_tokens(app.name):
            _add_tok(tok)
        _add_tok(app.publisher)
        _add_tok(_normalize_publisher(app.publisher))
        if app.package_full_name:
            for seg in re.split(r"[._]", app.package_full_name):
                _add_tok(seg)
        for raw_path in (app.install_location, _extract_exe_path(app.display_icon), _extract_exe_path(app.uninstall_string)):
            if not raw_path:
                continue
            norm = _normalize_path(raw_path)
            for seg in norm.split("\\"):
                sl = seg.lower()
                if not sl or (len(sl) == 2 and sl[1] == ":") or sl in (
                    "program files", "program files (x86)", "programdata", "users",
                    "appdata", "local", "roaming", "locallow", "windowsapps",
                    "steamapps", "common",
                ):
                    continue
                if sl.endswith(".exe"):
                    _add_tok(Path(seg).stem)
                else:
                    _add_tok(seg)
    return tokens


def _matches_active_or_safe(name: str, active_tokens: set[str]) -> bool:
    raw = (name or "").strip()
    if len(raw) < 4:
        return True
    if raw.startswith(".") or (raw.startswith("{") and raw.endswith("}")) or _GUID_ONLY_RE.match(raw):
        return True
    low = raw.lower()
    if low in _SAFE_GENERAL_ALLOWLIST or low in active_tokens:
        return True
    alnum = _norm_alnum(low)
    if alnum in _SAFE_GENERAL_ALLOWLIST or alnum in active_tokens:
        return True
    for tok in active_tokens:
        if len(tok) >= 5 and (tok in low or (alnum and tok in alnum)):
            return True
    return False


def scan_general_leftovers(
    all_apps: list[UninstallableApp] | None = None,
    *,
    normal_roots: list[str] | None = None,
    caution_roots: list[str] | None = None,
    steam_libs: list[Path] | None = None,
    epic_manifests_dir: Path | None = None,
    include_registry: bool = True,
) -> list[LeftoverItem]:
    """Discover forgotten leftovers (uninstalled Steam/Epic games + unmatched folders/HKCU keys)."""
    apps = all_apps if all_apps is not None else list_uninstallable_apps(include_store=True)
    game_items = scan_uninstalled_game_leftovers(steam_libs=steam_libs, epic_manifests_dir=epic_manifests_dir)

    libs = _discover_steam_libraries(steam_libs)
    steam_active: set[str] = set()
    for dset in _collect_steam_installed_dirs(libs).values():
        steam_active.update(dset)
    active_tokens = _build_active_fingerprint_tokens(apps, steam_active)

    now_ts = time.time()
    week_secs = 7 * 86400
    folder_candidates: list[LeftoverItem] = []
    seen_paths: set[str] = {it.target.lower() for it in game_items}

    def _scan_dir_list(roots: list[str], is_caution: bool) -> None:
        for root in roots:
            if not root or not os.path.isdir(root):
                continue
            r_low = root.lower()
            is_pf = "program files" in r_low
            root_label = Path(root).name or root
            try:
                with os.scandir(root) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                                continue
                            if _is_reparse_point(entry.path):
                                continue
                            if _matches_active_or_safe(entry.name, active_tokens):
                                continue
                            norm = _normalize_path(entry.path)
                            if norm.lower() in seen_paths or not is_safe_deletable_path(norm):
                                continue
                            size_b = _estimate_path_size(norm, max_files=2000)
                            # Skip tiny brand-new transient cache stubs outside Program Files
                            if not is_pf and not is_caution and size_b < 4096:
                                try:
                                    if (now_ts - os.path.getmtime(norm)) < week_secs:
                                        continue
                                except OSError:
                                    pass
                            seen_paths.add(norm.lower())
                            mtime = _format_mtime(norm)
                            prefix = "Unmatched game data" if is_caution else "Unmatched candidate"
                            detail = f"{prefix} ({root_label})" + (f" · {mtime}" if mtime else "")
                            folder_candidates.append(
                                LeftoverItem(
                                    category="folder",
                                    target=norm,
                                    display_name=entry.name,
                                    detail=detail,
                                    confidence="low",
                                    checked_by_default=False,
                                    size_bytes=size_b,
                                    needs_admin=is_pf or "programdata" in r_low,
                                    is_user_data_risk=is_caution,
                                )
                            )
                        except OSError:
                            continue
            except OSError:
                continue

    if normal_roots is None or caution_roots is None:
        auto_normal, auto_caution = _app_data_roots()
        use_normal = (
            [r for r in auto_normal if Path(r).name.lower() != "temp"]
            if normal_roots is None
            else normal_roots
        )
        use_caution = (
            [r for r in auto_caution if Path(r).name.lower() in ("my games", "saved games")]
            if caution_roots is None
            else caution_roots
        )
    else:
        use_normal = normal_roots
        use_caution = caution_roots

    _scan_dir_list(use_normal, is_caution=False)
    _scan_dir_list(use_caution, is_caution=True)
    folder_candidates.sort(key=lambda x: (-x.size_bytes, x.display_name.lower()))
    folder_candidates = folder_candidates[:80]

    reg_candidates: list[LeftoverItem] = []
    if include_registry and winreg is not None:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "SOFTWARE", 0, winreg.KEY_READ) as sw:
                idx = 0
                while True:
                    try:
                        sub_name = winreg.EnumKey(sw, idx)
                        idx += 1
                    except OSError:
                        break
                    if _matches_active_or_safe(sub_name, active_tokens):
                        continue
                    full_key = f"HKCU\\SOFTWARE\\{sub_name}"
                    if not is_safe_deletable_registry(full_key):
                        continue
                    reg_candidates.append(
                        LeftoverItem(
                            category="registry",
                            target=full_key,
                            display_name=sub_name,
                            detail="Unmatched registry key (HKCU\\Software)",
                            confidence="low",
                            checked_by_default=False,
                        )
                    )
        except OSError:
            pass
    reg_candidates.sort(key=lambda x: x.display_name.lower())
    reg_candidates = reg_candidates[:50]

    return [*game_items, *folder_candidates, *reg_candidates]


# ----------------------------------------------------------------------
# Automatic .reg Backup & Safe Cleanup Executor
# ----------------------------------------------------------------------
def get_backup_dir() -> Path:
    local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    d = Path(local_app) / "WhyCrash" / "uninstall_backups"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _prune_reg_backups(backup_dir: Path, keep: int = _MAX_REG_BACKUPS) -> None:
    try:
        files = sorted(backup_dir.glob("*.reg"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old in files[keep:]:
            try:
                old.unlink()
            except OSError:
                pass
    except OSError:
        pass


def backup_registry_items(items: list[LeftoverItem], label: str = "cleanup") -> str:
    """Export targeted registry keys into a single UTF-16-LE .reg backup file."""
    if os.name != "nt":
        return ""
    keys: list[str] = []
    seen: set[str] = set()
    for it in items:
        if it.category in ("registry", "startup", "firewall", "service") and it.target:
            low = it.target.lower()
            if low not in seen:
                seen.add(low)
                keys.append(it.target)
    if not keys:
        return ""

    bdir = get_backup_dir()
    safe_label = _SAFE_LABEL_RE.sub("_", (label or "cleanup")).strip("_")[:40] or "cleanup"
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = bdir / f"{safe_label}_{stamp}.reg"

    chunks: list[str] = ["Windows Registry Editor Version 5.00\r\n"]
    for idx, full_key in enumerate(keys):
        tmp = bdir / f".tmp_{stamp}_{idx}.reg"
        try:
            res = subprocess.run(
                ["reg.exe", "export", full_key, str(tmp), "/y"],
                capture_output=True,
                timeout=15,
                shell=False,
                creationflags=subprocess_flags(),
            )
            if res.returncode == 0 and tmp.is_file():
                text = tmp.read_text(encoding="utf-16", errors="ignore")
                # Strip duplicate header
                lines = text.splitlines()
                body = "\r\n".join(
                    ln for ln in lines if not ln.strip().lower().startswith("windows registry editor version")
                ).strip()
                if body:
                    chunks.append(body + "\r\n")
        except Exception:
            pass
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass

    if len(chunks) <= 1:
        return ""
    try:
        out_path.write_text("\r\n".join(chunks), encoding="utf-16")
        _prune_reg_backups(bdir)
        return str(out_path)
    except OSError:
        return ""


def _delete_reg_tree(hive: Any, subkey: str) -> None:
    """Recursively delete a registry subkey tree using winreg."""
    with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
        children: list[str] = []
        idx = 0
        while True:
            try:
                children.append(winreg.EnumKey(key, idx))
                idx += 1
            except OSError:
                break
        for child in children:
            _delete_reg_tree(hive, f"{subkey}\\{child}")
    winreg.DeleteKey(hive, subkey)


def clean_leftover_items(
    items: list[LeftoverItem],
    label: str = "cleanup",
    demo_mode: bool = False,
) -> CleanupResult:
    """Safely clean selected leftover items (Recycle Bin + .reg backup + blocklist re-check)."""
    if demo_mode:
        return CleanupResult(
            removed_count=len(items),
            bytes_freed=sum(max(0, int(i.size_bytes)) for i in items),
            backup_reg_path="(Demo Mode)",
            simulated=True,
        )

    result = CleanupResult()
    if not items:
        return result

    # 1. Always back up targeted registry keys BEFORE deleting anything
    reg_items = [i for i in items if i.category in ("registry", "startup", "firewall", "service")]
    if reg_items:
        result.backup_reg_path = backup_registry_items(reg_items, label=label)

    # 2. Re-validate and remove each item safely
    for item in items:
        if item.category in ("folder", "file", "shortcut", "game_leftover"):
            if not is_safe_deletable_path(item.target):
                result.skipped_blocked.append(item.target)
                continue
            p = Path(item.target)
            if not p.exists():
                result.removed_count += 1
                continue
            ok, err = send_to_recycle_bin(p)
            if ok:
                result.removed_count += 1
                result.bytes_freed += max(0, int(item.size_bytes))
            elif err == "access_denied":
                result.needs_admin_items.append(item.target)
            else:
                result.failed_items.append((item.target, err))

        elif item.category in ("registry", "startup", "firewall", "service"):
            if not is_safe_deletable_registry(item.target, item.reg_value_name):
                result.skipped_blocked.append(
                    f"{item.target}\\{item.reg_value_name}" if item.reg_value_name else item.target
                )
                continue
            if winreg is None:
                continue
            parts = item.target.split("\\", 1)
            if len(parts) != 2:
                result.skipped_blocked.append(item.target)
                continue
            hive = _hive_handle(parts[0])
            subkey = parts[1]
            if hive is None:
                result.skipped_blocked.append(item.target)
                continue
            try:
                if item.reg_value_name:
                    with winreg.OpenKey(hive, subkey, 0, winreg.KEY_SET_VALUE) as k:
                        winreg.DeleteValue(k, item.reg_value_name)
                else:
                    _delete_reg_tree(hive, subkey)
                result.removed_count += 1
            except FileNotFoundError:
                result.removed_count += 1
            except PermissionError:
                result.needs_admin_items.append(
                    f"{item.target} -> {item.reg_value_name}" if item.reg_value_name else item.target
                )
            except OSError as exc:
                if getattr(exc, "winerror", None) in (5, 1314):
                    result.needs_admin_items.append(
                        f"{item.target} -> {item.reg_value_name}" if item.reg_value_name else item.target
                    )
                else:
                    result.failed_items.append((item.target, str(exc)))

        elif item.category == "task":
            tn = (item.target or "").strip()
            if not tn or tn.lower().startswith("\\microsoft\\"):
                result.skipped_blocked.append(tn)
                continue
            try:
                res = subprocess.run(
                    ["schtasks.exe", "/Delete", "/TN", tn, "/F"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                    shell=False,
                    creationflags=subprocess_flags(),
                )
                if res.returncode == 0:
                    result.removed_count += 1
                else:
                    err_txt = (res.stderr or res.stdout or "").strip()
                    if "access" in err_txt.lower() or "erişim" in err_txt.lower() or "acceso" in err_txt.lower():
                        result.needs_admin_items.append(tn)
                    else:
                        result.failed_items.append((tn, err_txt[:160]))
            except Exception as exc:
                result.failed_items.append((tn, str(exc)[:160]))

    return result


# ----------------------------------------------------------------------
# Demo Mode Generators
# ----------------------------------------------------------------------
def generate_demo_uninstallable_apps() -> list[UninstallableApp]:
    mb = 1024 * 1024
    return [
        UninstallableApp(
            name="Old RGB Control Center",
            publisher="SampleLights Co.",
            version="2.4.1",
            size_bytes=185 * mb,
            install_location=r"C:\Program Files (x86)\Old RGB Control Center",
            install_date="2024-09-14",
            uninstall_string=r'"C:\Program Files (x86)\Old RGB Control Center\unins000.exe"',
            registry_hive="HKLM",
            registry_subkey=r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\OldRgbControlCenter",
            source="win32",
            is_ghost=True,
            drive_letter="C",
        ),
        UninstallableApp(
            name="Example Game Studio Launcher",
            publisher="Example Interactive",
            version="4.12.0",
            size_bytes=1420 * mb,
            install_location=r"C:\Program Files\Example Game Studio Launcher",
            install_date="2026-06-22",
            uninstall_string=r'"C:\Program Files\Example Game Studio Launcher\uninstall.exe"',
            quiet_uninstall_string=r'"C:\Program Files\Example Game Studio Launcher\uninstall.exe" /S',
            registry_hive="HKLM",
            registry_subkey=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ExampleLauncher",
            source="win32",
            drive_letter="C",
        ),
        UninstallableApp(
            name="Sample Video Editor Pro",
            publisher="MediaTools Inc.",
            version="18.3.0",
            size_bytes=890 * mb,
            install_location=r"C:\Program Files\Sample Video Editor Pro",
            install_date="2026-10-05",
            uninstall_string=r"MsiExec.exe /I{11111111-2222-3333-4444-555555555555}",
            registry_hive="HKLM",
            registry_subkey=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{11111111-2222-3333-4444-555555555555}",
            product_code="{11111111-2222-3333-4444-555555555555}",
            source="msi",
            drive_letter="C",
        ),
        UninstallableApp(
            name="7-Zip File Manager",
            publisher="Igor Pavlov",
            version="24.09",
            size_bytes=6 * mb,
            install_location=r"C:\Program Files\7-Zip",
            install_date="2026-02-11",
            uninstall_string=r'"C:\Program Files\7-Zip\Uninstall.exe"',
            registry_hive="HKLM",
            registry_subkey=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\7-Zip",
            source="win32",
            drive_letter="C",
        ),
        UninstallableApp(
            name="Quick Notes App",
            publisher="DemoWorks",
            version="3.1.2",
            size_bytes=120 * mb,
            install_location=r"C:\Program Files\WindowsApps\DemoWorks.QuickNotes_3.1.2",
            install_date="2026-11-01",
            source="store",
            package_full_name="DemoWorks.QuickNotes_3.1.2_x64__demo",
            drive_letter="C",
        ),
        UninstallableApp(
            name="Sample Fishing Co-op",
            publisher="Dazed Demo Studio",
            version="1.2.0",
            size_bytes=640 * mb,
            install_location=r"C:\Program Files (x86)\Steam\steamapps\common\Sample Fishing Co-op",
            install_date="2026-08-19",
            uninstall_string=r'"C:\Program Files (x86)\Steam\steam.exe" steam://uninstall/999001',
            registry_hive="HKLM",
            registry_subkey=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Steam App 999001",
            source="steam",
            drive_letter="C",
        ),
        UninstallableApp(
            name="Rocket Arena Demo",
            publisher="Epic Demo Games",
            version="2.0.5",
            size_bytes=2100 * mb,
            install_location=r"D:\Epic Games\RocketArenaDemo",
            install_date="2026-07-03",
            uninstall_string=r'com.epicgames.launcher://apps/demo?action=uninstall',
            source="epic",
            drive_letter="D",
        ),
        UninstallableApp(
            name="Microsoft Visual C++ 2015-2022 Redistributable (x64)",
            publisher="Microsoft Corporation",
            version="14.40.33810",
            size_bytes=24 * mb,
            uninstall_string=r"MsiExec.exe /X{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
            registry_hive="HKLM",
            registry_subkey=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
            product_code="{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
            source="msi",
            is_protected=True,
            drive_letter="C",
        ),
    ]


def generate_demo_leftovers(mode: str = "app", app_name: str = "Old RGB Control Center") -> list[LeftoverItem]:
    mb = 1024 * 1024
    safe_name = (app_name or "Old RGB Control Center").strip()
    if mode == "general":
        return [
            LeftoverItem(
                category="game_leftover",
                target=r"D:\Steam\steamapps\common\Old Space Shooter",
                display_name="Old Space Shooter",
                detail="Steam: uninstalled (not in appmanifest) · 2025-11-12",
                confidence="medium",
                checked_by_default=False,
                size_bytes=320 * mb,
            ),
            LeftoverItem(
                category="folder",
                target=r"C:\Users\Demo\AppData\Local\ForgottenChatApp",
                display_name="ForgottenChatApp",
                detail="Unmatched candidate (Local) · 2025-04-02",
                confidence="low",
                checked_by_default=False,
                size_bytes=64 * mb,
            ),
            LeftoverItem(
                category="folder",
                target=r"C:\Users\Demo\Documents\My Games\OldFantasyRPG",
                display_name="OldFantasyRPG",
                detail="Unmatched game data (My Games) · 2024-12-19",
                confidence="low",
                checked_by_default=False,
                size_bytes=18 * mb,
                is_user_data_risk=True,
            ),
            LeftoverItem(
                category="registry",
                target=r"HKCU\SOFTWARE\ForgottenChatApp",
                display_name="ForgottenChatApp",
                detail="Unmatched registry key (HKCU\\Software)",
                confidence="low",
                checked_by_default=False,
            ),
        ]
    if mode == "ghost":
        return [
            LeftoverItem(
                category="registry",
                target=r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\OldRgbControlCenter",
                display_name="Old RGB Control Center",
                detail="Ghost Uninstall entry (missing folder/uninstaller)",
                confidence="high",
                checked_by_default=True,
                needs_admin=True,
            ),
            LeftoverItem(
                category="shortcut",
                target=r"C:\Users\Demo\Desktop\Old RGB Control.lnk",
                display_name="Old RGB Control.lnk",
                detail=r"Broken target: C:\Program Files (x86)\Old RGB Control Center\rgb.exe",
                confidence="high",
                checked_by_default=True,
                size_bytes=2048,
            ),
            LeftoverItem(
                category="startup",
                target=r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                display_name="OldRgbAgent",
                detail=r"Missing startup binary: C:\Program Files (x86)\Old RGB Control Center\agent.exe",
                confidence="high",
                checked_by_default=True,
                reg_value_name="OldRgbAgent",
            ),
            LeftoverItem(
                category="firewall",
                target=_FIREWALL_RULES_FULL,
                display_name="old_rgb_updater.exe",
                detail=r"Orphan firewall rule: C:\Program Files (x86)\Old RGB Control Center\updater.exe",
                confidence="high",
                checked_by_default=True,
                needs_admin=True,
                reg_value_name="{DEMO-FW-RULE-1}",
            ),
            LeftoverItem(
                category="task",
                target=r"\OldRgbAutoUpdate",
                display_name="OldRgbAutoUpdate",
                detail=r"Missing task binary: C:\Program Files (x86)\Old RGB Control Center\updater.exe",
                confidence="high",
                checked_by_default=True,
                needs_admin=True,
            ),
        ]

    return [
        LeftoverItem(
            category="folder",
            target=rf"C:\Users\Demo\AppData\Local\{safe_name}",
            display_name=safe_name,
            detail="App data match (Local)",
            confidence="medium",
            checked_by_default=True,
            size_bytes=48 * mb,
        ),
        LeftoverItem(
            category="folder",
            target=rf"C:\ProgramData\{safe_name}",
            display_name=safe_name,
            detail="App data match (ProgramData)",
            confidence="medium",
            checked_by_default=True,
            size_bytes=12 * mb,
            needs_admin=True,
        ),
        LeftoverItem(
            category="folder",
            target=rf"C:\Users\Demo\Documents\My Games\{safe_name}",
            display_name=safe_name,
            detail="User data / saves (My Games)",
            confidence="low",
            checked_by_default=False,
            size_bytes=6 * mb,
            is_user_data_risk=True,
        ),
        LeftoverItem(
            category="registry",
            target=rf"HKCU\SOFTWARE\{safe_name}",
            display_name=safe_name,
            detail="Software key (HKCU)",
            confidence="medium",
            checked_by_default=True,
        ),
        LeftoverItem(
            category="shortcut",
            target=rf"C:\Users\Demo\Desktop\{safe_name}.lnk",
            display_name=f"{safe_name}.lnk",
            detail=rf"Broken target: C:\Program Files\{safe_name}\app.exe",
            confidence="high",
            checked_by_default=True,
            size_bytes=2048,
        ),
    ]


# ----------------------------------------------------------------------
# Background QThread Workers
# ----------------------------------------------------------------------
class InstalledAppsLoadWorker(QThread):
    finished_ok = pyqtSignal(list)

    def __init__(self, include_store: bool = True, demo_mode: bool = False, parent: Any = None) -> None:
        super().__init__(parent)
        self._include_store = bool(include_store)
        self._demo = bool(demo_mode)

    def run(self) -> None:
        try:
            apps = generate_demo_uninstallable_apps() if self._demo else list_uninstallable_apps(self._include_store)
        except Exception:
            apps = []
        self.finished_ok.emit(apps)


class UninstallProcessWorker(QThread):
    finished_ok = pyqtSignal(bool, str, bool, str)  # (uninstall_ok, msg, rp_ok, rp_msg)

    def __init__(
        self,
        app: UninstallableApp,
        *,
        create_restore_point: bool = False,
        prefer_quiet: bool = False,
        demo_mode: bool = False,
        parent: Any = None,
    ) -> None:
        super().__init__(parent)
        self._app = app
        self._create_rp = bool(create_restore_point)
        self._prefer_quiet = bool(prefer_quiet)
        self._demo = bool(demo_mode)

    def run(self) -> None:
        rp_ok = False
        rp_msg = ""
        if self._create_rp:
            rp_ok, rp_msg = create_uninstall_restore_point(self._app.name, demo_mode=self._demo)
        ok, msg = run_official_uninstaller(self._app, prefer_quiet=self._prefer_quiet, demo_mode=self._demo)
        self.finished_ok.emit(ok, msg, rp_ok, rp_msg)


class LeftoverScanWorker(QThread):
    finished_ok = pyqtSignal(list)

    def __init__(
        self,
        *,
        mode: str = "app",  # "app" | "ghost" | "general" | "custom"
        app: UninstallableApp | None = None,
        all_apps: list[UninstallableApp] | None = None,
        custom_query: str = "",
        demo_mode: bool = False,
        parent: Any = None,
    ) -> None:
        super().__init__(parent)
        self._mode = mode
        self._app = app
        self._all_apps = list(all_apps) if all_apps is not None else []
        self._custom_query = custom_query
        self._demo = bool(demo_mode)

    def run(self) -> None:
        try:
            if self._demo:
                name = self._custom_query or (self._app.name if self._app else "Old RGB Control Center")
                demo_mode_key = self._mode if self._mode in ("ghost", "general") else "app"
                items = generate_demo_leftovers(mode=demo_mode_key, app_name=name)
            elif self._mode == "general":
                items = scan_general_leftovers(self._all_apps or None)
            elif self._mode == "ghost":
                items = scan_orphan_ghost_leftovers(self._all_apps or None)
            elif self._mode == "custom":
                dummy = UninstallableApp(name=self._custom_query)
                items = scan_app_leftovers(dummy, self._all_apps, custom_query=self._custom_query)
            elif self._app is not None:
                items = scan_app_leftovers(self._app, self._all_apps)
            else:
                items = []
        except Exception:
            items = []
        self.finished_ok.emit(items)


class LeftoverCleanupWorker(QThread):
    finished_ok = pyqtSignal(object)  # CleanupResult

    def __init__(
        self,
        items: list[LeftoverItem],
        *,
        label: str = "cleanup",
        demo_mode: bool = False,
        parent: Any = None,
    ) -> None:
        super().__init__(parent)
        self._items = list(items)
        self._label = label
        self._demo = bool(demo_mode)

    def run(self) -> None:
        res = clean_leftover_items(self._items, label=self._label, demo_mode=self._demo)
        self.finished_ok.emit(res)
