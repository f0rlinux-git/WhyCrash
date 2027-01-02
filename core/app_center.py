"""App Center backend: curated winget catalog, installed detection, bulk queue, upgrades, and profile export/import."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QThread, pyqtSignal

from core.utils import APP_VERSION, resource_path, subprocess_flags

PROFILE_SCHEMA = "whycrash-app-profile-v1"
WINGET_STORE_URI = "ms-windows-store://pdp/?ProductId=9NBLGGH4NNS1"
MAX_PROFILE_BYTES = 5 * 1024 * 1024

_WINGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{1,127}$")
_SEPARATOR_RE = re.compile(r"^-{10,}\s*$")
_COL_TOKEN_RE = re.compile(r"(?:^|\s{2,})(\S+)")

# Known winget exit codes meaning "already installed / no applicable upgrade"
_ALREADY_INSTALLED_CODES = {
    -1978335189,  # 0x8A15002B APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE
    2316632107,
    -1978335135,  # 0x8A150061 APPINSTALLER_CLI_ERROR_PACKAGE_ALREADY_INSTALLED
    2316632161,
    -1978335212,  # 0x8A150014 APPINSTALLER_CLI_ERROR_NO_APPLICATIONS_FOUND
}

# Windows Installer / winget reboot-required exit codes (operation succeeded!)
_REBOOT_REQUIRED_CODES = {
    3010,         # ERROR_SUCCESS_REBOOT_REQUIRED
    1641,         # ERROR_SUCCESS_REBOOT_INITIATED
    -1978335187,  # 0x8A15002D APPINSTALLER_CLI_ERROR_INSTALL_REBOOT_REQUIRED
    2316632109,
}

# winget blocks user-scope packages from an Administrator context
_USER_SCOPE_ADMIN_CODES = {
    -1978335133,  # 0x8A150063
    2316632163,
}

# Packages that briefly disconnect DNS/network while updating -> run last in queue
_NETWORK_LAST_IDS = {
    "cloudflare.warp",
    "tailscale.tailscale",
    "wireguard.wireguard",
    "openvpntechnologies.openvpnconnect",
    "proton.protonvpn",
    "mullvadvpn.mullvadvpn",
    "nordsecurity.nordvpn",
    "surfshark.surfshark",
    "expressvpn.expressvpn",
    "zerotier.zerotierone",
    "adguard.adguardvpn",
    "cisco.anyconnect",
}

_MOJIBAKE_MARKERS = ("Ã§", "Ã¶", "Ã¼", "Ä±", "ÅŸ", "ÄŸ", "Ã‡", "Ã–", "Ãœ", "Ä°", "Åž", "Äž", "Ã©", "Ã¡", "Ã³")

_HEADER_MAP: dict[str, str] = {
    "name": "name",
    "ad": "name",
    "isim": "name",
    "nombre": "name",
    "id": "id",
    "kimlik": "id",
    "version": "version",
    "sürüm": "version",
    "surum": "version",
    "versión": "version",
    "available": "available",
    "kullanılabilir": "available",
    "kullanilabilir": "available",
    "disponible": "available",
    "source": "source",
    "kaynak": "source",
    "origen": "source",
    "match": "match",
    "eşleşme": "match",
    "eslesme": "match",
    "coincidencia": "match",
}

_DEMO_INSTALLED: dict[str, str] = {
    "Google.Chrome.EXE": "131.0.6778.205",
    "Mozilla.Firefox": "133.0.3",
    "7zip.7zip": "24.09",
    "voidtools.Everything": "1.4.1.1026",
    "Notepad++.Notepad++": "8.7.4",
    "Microsoft.WindowsTerminal": "1.21.3231.0",
    "Microsoft.VCRedist.2015+.x64": "14.42.34433.0",
    "Microsoft.VCRedist.2015+.x86": "14.42.34433.0",
    "Microsoft.DotNet.DesktopRuntime.8": "8.0.11",
    "Valve.Steam": "2.10.91.91",
    "Discord.Discord": "1.0.9175",
    "Git.Git": "2.47.1",
    "Microsoft.VisualStudioCode": "1.96.2",
    "VideoLAN.VLC": "3.0.21",
}


_WINGET_EXE_CACHE: str | None = None


def _resolve_winget_exe() -> str | None:
    """Resolve and cache the winget executable path to avoid repeated PATH scans."""
    global _WINGET_EXE_CACHE
    if _WINGET_EXE_CACHE and os.path.exists(_WINGET_EXE_CACHE):
        return _WINGET_EXE_CACHE
    found = shutil.which("winget")
    if found:
        _WINGET_EXE_CACHE = found
    return found


def validate_winget_id(pkg_id: str) -> bool:
    """Strictly validate a winget package identifier (blocks flags, spaces, shell metacharacters)."""
    text = (pkg_id or "").strip()
    if not text or text.startswith("-"):
        return False
    if "…" in text or "..." in text:
        return False
    return bool(_WINGET_ID_RE.fullmatch(text))


_VARIANT_PKG_SUFFIXES = (".exe", ".msi", ".msix", ".appx", ".user", ".machine")
_LOCALE_SUFFIX_RE = re.compile(r"\.[a-z]{2}(?:-[a-z]{2})?$")
_PAREN_TAG_RE = re.compile(r"\([^)]*\)")
_TRAILING_VER_RE = re.compile(r"(?:\s+v?\d+(?:\.\d+)+(?:[+\-][\w.]+)?)+$", re.IGNORECASE)
_GENERIC_PUB_TOKENS = {
    "inc",
    "llc",
    "ltd",
    "corp",
    "corporation",
    "software",
    "foundation",
    "team",
    "project",
    "technologies",
    "gmbh",
    "the",
    "co",
    "company",
    "studio",
    "studios",
    "labs",
}
_SERVICE_ONLY_MARKERS = ("maintenance service", "update helper", "crash handler", "updater")


def _strip_variant_suffix(pkg_id: str) -> str:
    low = (pkg_id or "").strip().lower()
    changed = True
    while changed:
        changed = False
        for suf in _VARIANT_PKG_SUFFIXES:
            if low.endswith(suf):
                cand = low[: -len(suf)]
                if "." in cand:
                    low = cand
                    changed = True
                    break
        if not changed:
            m = _LOCALE_SUFFIX_RE.search(low)
            if m:
                cand = low[: m.start()]
                if "." in cand:
                    low = cand
                    changed = True
    return low


def _norm_app_name(name: str) -> str:
    text = _PAREN_TAG_RE.sub(" ", name or "")
    text = text.replace("-", " ").replace("_", " ")
    text = re.sub(r"\s+", " ", text).strip()
    text = _TRAILING_VER_RE.sub("", text).strip()
    text = re.sub(r"\s+", " ", text).strip().lower()
    return text


def _publisher_tokens(publisher: str) -> set[str]:
    parts = re.split(r"[^a-z0-9]+", (publisher or "").lower())
    return {t for t in parts if len(t) >= 3 and t not in _GENERIC_PUB_TOKENS}


def match_registry_installed(app: CatalogApp, reg_apps: list[Any]) -> tuple[bool, str]:
    """Conservative fallback matching catalog apps against Windows Registry InstalledApp entries."""
    app_clean = _norm_app_name(app.name)
    if not app_clean or not reg_apps:
        return False, ""
    app_pub_tokens = _publisher_tokens(app.publisher)
    if not app_pub_tokens and "." in app.id:
        app_pub_tokens = _publisher_tokens(app.id.split(".", 1)[0])
    app_pub_first = next(iter(_publisher_tokens(app.publisher)), "")
    if not app_pub_first and app_pub_tokens:
        app_pub_first = next(iter(app_pub_tokens))

    app_words = app_clean.split()
    app_has_service_marker = any(mk in app_clean for mk in _SERVICE_ONLY_MARKERS)
    pinned_ver_m = re.search(r"\b(\d+\.\d+)\b$", (app.name or "").strip())
    pinned_major_minor = pinned_ver_m.group(1) if pinned_ver_m else ""

    for entry in reg_apps:
        if isinstance(entry, dict):
            reg_name = str(entry.get("name", ""))
            reg_pub = str(entry.get("publisher", ""))
            reg_ver = str(entry.get("version", ""))
        else:
            reg_name = str(getattr(entry, "name", "") or "")
            reg_pub = str(getattr(entry, "publisher", "") or "")
            reg_ver = str(getattr(entry, "version", "") or "")

        reg_clean = _norm_app_name(reg_name)
        if not reg_clean:
            continue
        if not app_has_service_marker and any(mk in reg_clean for mk in _SERVICE_ONLY_MARKERS):
            continue
        if pinned_major_minor:
            in_name = re.search(rf"\b{re.escape(pinned_major_minor)}(?:\.|\b)", reg_name)
            in_ver = reg_ver.startswith(f"{pinned_major_minor}.") or reg_ver == pinned_major_minor
            if not (in_name or in_ver):
                continue

        reg_pub_tokens = _publisher_tokens(reg_pub)
        pub_overlap = bool(app_pub_tokens & reg_pub_tokens)

        if len(app_clean) < 4:
            if reg_clean == app_clean and pub_overlap:
                return True, reg_ver or "Installed"
            continue

        if reg_clean == app_clean:
            if pub_overlap or len(app_words) >= 2:
                return True, reg_ver or "Installed"
            continue

        if len(app_clean) >= 5 and pub_overlap:
            if reg_clean.startswith(app_clean + " "):
                return True, reg_ver or "Installed"
            if app_pub_first and reg_clean == f"{app_pub_first} {app_clean}":
                return True, reg_ver or "Installed"
            if app_pub_first and reg_clean.startswith(f"{app_pub_first} {app_clean} "):
                return True, reg_ver or "Installed"

    return False, ""


def fix_console_mojibake(text: str) -> str:
    """Repair common UTF-8-as-Latin1 mojibake from Windows WinHTTP/CLI messages."""
    if not text or not any(mk in text for mk in _MOJIBAKE_MARKERS):
        return text
    try:
        fixed = text.encode("latin-1").decode("utf-8")
        return fixed
    except Exception:
        return text


def _clean_console_line(raw: str) -> str:
    if "\r" in raw:
        parts = [p for p in raw.split("\r") if p.strip()]
        line = parts[-1].rstrip() if parts else ""
    else:
        line = raw.rstrip()
    return fix_console_mojibake(line)


def order_queue_items(items: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Stably move VPN/network-disrupting packages to the end of the queue."""
    normal: list[tuple[str, str]] = []
    network_last: list[tuple[str, str]] = []
    for pkg_id, name in items:
        low = (pkg_id or "").strip().lower()
        if low in _NETWORK_LAST_IDS or any(low.startswith(nid + ".") for nid in _NETWORK_LAST_IDS):
            network_last.append((pkg_id, name))
        else:
            normal.append((pkg_id, name))
    return normal + network_last


def is_user_scope_admin_error(code: int, output_text: str) -> bool:
    """Return True if winget rejected a user-scope package from an Administrator context."""
    if code in _USER_SCOPE_ADMIN_CODES:
        return True
    low = (output_text or "").lower()
    if "not permitted from an administrator context" in low:
        return True
    if "within the user scope" in low:
        return True
    if "user scope" in low and "administrator" in low:
        return True
    return False


def is_transient_network_error(code: int, output_text: str) -> bool:
    """Return True if winget output indicates a temporary DNS or network drop."""
    _ = code
    low = (output_text or "").lower()
    markers = (
        "0x80072ee7",
        "0x80072efd",
        "0x80072efe",
        "0x80072ee2",
        "winhttpsendrequest: 12007",
        "winhttpsendrequest: 12002",
        "winhttpsendrequest: 12029",
        "failed to resolve",
    )
    if any(mk in low for mk in markers):
        return True
    return "internet" in low and "connection" in low


@dataclass
class CatalogCategory:
    id: str
    icon: str
    name: dict[str, str] = field(default_factory=dict)

    def label(self, lang: str = "en") -> str:
        return self.name.get(lang) or self.name.get("en") or self.id


@dataclass
class CatalogPreset:
    id: str
    icon: str
    name: dict[str, str] = field(default_factory=dict)
    desc: dict[str, str] = field(default_factory=dict)
    app_ids: list[str] = field(default_factory=list)

    def label(self, lang: str = "en") -> str:
        return self.name.get(lang) or self.name.get("en") or self.id

    def description(self, lang: str = "en") -> str:
        return self.desc.get(lang) or self.desc.get("en") or ""


@dataclass
class CatalogApp:
    id: str
    name: str
    publisher: str
    category: str
    desc: dict[str, str] = field(default_factory=dict)
    popular: bool = False
    source: str = "winget"
    is_installed: bool = False
    installed_version: str = ""
    available_version: str = ""
    is_custom: bool = False

    def description(self, lang: str = "en") -> str:
        return self.desc.get(lang) or self.desc.get("en") or ""


@dataclass
class WingetUpgradeItem:
    id: str
    name: str
    installed_version: str
    available_version: str
    source: str = "winget"


@dataclass
class QueueResultItem:
    app_id: str
    name: str
    status: str  # "installed" | "upgraded" | "reboot_required" | "already_installed" | "needs_user_scope" | "failed" | "cancelled"
    exit_code: int
    message: str
    duration_sec: float
    log_lines: list[str] = field(default_factory=list)


@dataclass
class WingetStatus:
    available: bool
    version: str = ""
    error: str = ""


@dataclass
class ProfileImportResult:
    ok: bool
    profile_name: str = ""
    created_at: str = ""
    matched_catalog_ids: list[str] = field(default_factory=list)
    custom_apps: list[CatalogApp] = field(default_factory=list)
    skipped_count: int = 0
    error: str = ""


def load_app_catalog(
    path: Path | None = None,
) -> tuple[list[CatalogCategory], list[CatalogPreset], list[CatalogApp]]:
    """Load the curated trilingual app catalog from data/app_catalog.json."""
    target = path if path is not None else resource_path("data/app_catalog.json")
    if not target.exists():
        return [], [], []
    raw = json.loads(target.read_text(encoding="utf-8"))

    categories = [
        CatalogCategory(
            id=str(c.get("id", "")).strip(),
            icon=str(c.get("icon", "tool")).strip(),
            name={str(k): str(v) for k, v in (c.get("name") or {}).items()},
        )
        for c in (raw.get("categories") or [])
        if str(c.get("id", "")).strip()
    ]

    presets = [
        CatalogPreset(
            id=str(p.get("id", "")).strip(),
            icon=str(p.get("icon", "overview")).strip(),
            name={str(k): str(v) for k, v in (p.get("name") or {}).items()},
            desc={str(k): str(v) for k, v in (p.get("desc") or {}).items()},
            app_ids=[str(aid).strip() for aid in (p.get("app_ids") or []) if validate_winget_id(str(aid))],
        )
        for p in (raw.get("presets") or [])
        if str(p.get("id", "")).strip()
    ]

    seen: set[str] = set()
    apps: list[CatalogApp] = []
    for a in raw.get("apps") or []:
        aid = str(a.get("id", "")).strip()
        if not validate_winget_id(aid) or aid.lower() in seen:
            continue
        seen.add(aid.lower())
        apps.append(
            CatalogApp(
                id=aid,
                name=str(a.get("name", aid)).strip(),
                publisher=str(a.get("publisher", "")).strip(),
                category=str(a.get("category", "utilities")).strip(),
                desc={str(k): str(v) for k, v in (a.get("desc") or {}).items()},
                popular=bool(a.get("popular", False)),
                source=str(a.get("source", "winget")).strip() or "winget",
            )
        )

    return categories, presets, apps


def parse_winget_table(stdout: str) -> list[dict[str, str]]:
    """Parse locale-independent fixed-width winget list/upgrade/search output."""
    if not stdout:
        return []
    lines = [_clean_console_line(ln) for ln in stdout.splitlines()]

    sep_idx = -1
    for i, ln in enumerate(lines):
        if _SEPARATOR_RE.match(ln.strip()):
            sep_idx = i
            break
    if sep_idx <= 0:
        return []

    header_line = ""
    for j in range(sep_idx - 1, -1, -1):
        if lines[j].strip():
            header_line = lines[j]
            break
    if not header_line:
        return []

    # Detect column starts from header line tokens separated by >= 2 spaces
    col_defs: list[tuple[int, str]] = []
    for m in _COL_TOKEN_RE.finditer(header_line):
        start = m.start(1)
        token = m.group(1).strip()
        key = _HEADER_MAP.get(token.lower(), token.lower())
        col_defs.append((start, key))

    if len(col_defs) < 2:
        return []

    # Positional fallback if localized headers were unrecognized
    canonical_order = ("name", "id", "version", "available", "source")
    known_keys = {k for _, k in col_defs}
    if "id" not in known_keys:
        col_defs = [
            (start, canonical_order[idx] if idx < len(canonical_order) else f"col_{idx}")
            for idx, (start, _k) in enumerate(col_defs)
        ]

    rows: list[dict[str, str]] = []
    for ln in lines[sep_idx + 1 :]:
        if not ln.strip():
            continue
        # Stop cleanly on winget footer counts (e.g., "12 upgrades available.")
        if ln.strip().startswith("--"):
            continue
        entry: dict[str, str] = {}
        for idx, (start, key) in enumerate(col_defs):
            end = col_defs[idx + 1][0] if idx + 1 < len(col_defs) else len(ln)
            val = ln[start:end].strip() if start < len(ln) else ""
            entry[key] = val
        pkg_id = entry.get("id", "")
        if not pkg_id or pkg_id.startswith("<"):
            continue
        rows.append(entry)
    return rows


class InstalledLookupIndex:
    """Pre-indexed lookup structure for O(1) winget & fast registry installed-app matching."""

    def __init__(self, installed_map: dict[str, str], reg_apps: list[Any] | None = None) -> None:
        self._exact: dict[str, str] = {}
        self._base: dict[str, str] = {}
        for k, v in (installed_map or {}).items():
            kl = k.strip().lower()
            if not kl:
                continue
            self._exact[kl] = v
            base = _strip_variant_suffix(kl)
            if base and base not in self._base:
                self._base[base] = v

        # Pre-normalize registry app entries once instead of running regexes per catalog app
        self._reg_norm: list[tuple[str, str, str, set[str], bool]] = []
        for entry in (reg_apps or []):
            if isinstance(entry, dict):
                reg_name = str(entry.get("name", ""))
                reg_pub = str(entry.get("publisher", ""))
                reg_ver = str(entry.get("version", ""))
            else:
                reg_name = str(getattr(entry, "name", "") or "")
                reg_pub = str(getattr(entry, "publisher", "") or "")
                reg_ver = str(getattr(entry, "version", "") or "")
            reg_clean = _norm_app_name(reg_name)
            if not reg_clean:
                continue
            is_service = any(mk in reg_clean for mk in _SERVICE_ONLY_MARKERS)
            self._reg_norm.append(
                (reg_clean, reg_name, reg_ver, _publisher_tokens(reg_pub), is_service)
            )

    def match_winget(self, app_id: str) -> tuple[bool, str]:
        if not app_id or not self._exact:
            return False, ""
        key = app_id.strip().lower()
        if key in self._exact:
            return True, self._exact[key]
        for suffix in (".exe", ".msi"):
            cand = f"{key}{suffix}"
            if cand in self._exact:
                return True, self._exact[cand]
        base = _strip_variant_suffix(key)
        if base in self._exact:
            return True, self._exact[base]
        if base in self._base:
            return True, self._base[base]
        return False, ""

    def match_app(self, app: CatalogApp) -> tuple[bool, str]:
        found, ver = self.match_winget(app.id)
        if found or not self._reg_norm:
            return found, ver

        app_clean = _norm_app_name(app.name)
        if not app_clean:
            return False, ""
        app_pub_tokens = _publisher_tokens(app.publisher)
        if not app_pub_tokens and "." in app.id:
            app_pub_tokens = _publisher_tokens(app.id.split(".", 1)[0])
        app_pub_first = next(iter(_publisher_tokens(app.publisher)), "")
        if not app_pub_first and app_pub_tokens:
            app_pub_first = next(iter(app_pub_tokens))

        app_words = app_clean.split()
        app_has_service_marker = any(mk in app_clean for mk in _SERVICE_ONLY_MARKERS)
        pinned_ver_m = re.search(r"\b(\d+\.\d+)\b$", (app.name or "").strip())
        pinned_major_minor = pinned_ver_m.group(1) if pinned_ver_m else ""
        pinned_re = (
            re.compile(rf"\b{re.escape(pinned_major_minor)}(?:\.|\b)") if pinned_major_minor else None
        )

        for reg_clean, reg_name, reg_ver, reg_pub_tokens, is_service in self._reg_norm:
            if not app_has_service_marker and is_service:
                continue
            if pinned_re is not None:
                in_name = pinned_re.search(reg_name)
                in_ver = reg_ver.startswith(f"{pinned_major_minor}.") or reg_ver == pinned_major_minor
                if not (in_name or in_ver):
                    continue

            pub_overlap = bool(app_pub_tokens & reg_pub_tokens)

            if len(app_clean) < 4:
                if reg_clean == app_clean and pub_overlap:
                    return True, reg_ver or "Installed"
                continue

            if reg_clean == app_clean:
                if pub_overlap or len(app_words) >= 2:
                    return True, reg_ver or "Installed"
                continue

            if len(app_clean) >= 5 and pub_overlap:
                if reg_clean.startswith(app_clean + " "):
                    return True, reg_ver or "Installed"
                if app_pub_first and reg_clean == f"{app_pub_first} {app_clean}":
                    return True, reg_ver or "Installed"
                if app_pub_first and reg_clean.startswith(f"{app_pub_first} {app_clean} "):
                    return True, reg_ver or "Installed"

        return False, ""


def build_installed_lookup(
    installed_map: dict[str, str],
    reg_apps: list[Any] | None = None,
) -> InstalledLookupIndex:
    """Create a reusable O(1)/pre-normalized index for checking catalog apps."""
    return InstalledLookupIndex(installed_map, reg_apps)


def check_winget_status(demo_mode: bool = False) -> WingetStatus:
    """Check whether winget CLI is available and retrieve its version."""
    if demo_mode:
        return WingetStatus(available=True, version="v1.30.320 (Demo)")
    winget_exe = _resolve_winget_exe()
    if not winget_exe:
        return WingetStatus(available=False, error="winget CLI was not found on PATH.")
    try:
        proc = subprocess.run(
            [winget_exe, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            shell=False,
            creationflags=subprocess_flags(),
        )
        ver = _clean_console_line(proc.stdout).strip()
        if proc.returncode == 0 and ver:
            return WingetStatus(available=True, version=ver)
        err = _clean_console_line(proc.stderr or proc.stdout).strip()
        return WingetStatus(available=False, error=err or f"winget exited with code {proc.returncode}")
    except Exception as exc:
        return WingetStatus(available=False, error=str(exc))


def is_catalog_app_installed(app_id: str, installed_map: dict[str, str]) -> tuple[bool, str]:
    """Match a catalog winget ID against installed IDs (case-insensitive + .EXE/.MSI normalization)."""
    if not app_id or not installed_map:
        return False, ""
    lower_map = {k.lower(): v for k, v in installed_map.items()}
    key = app_id.strip().lower()
    if key in lower_map:
        return True, lower_map[key]
    for suffix in (".exe", ".msi"):
        if f"{key}{suffix}" in lower_map:
            return True, lower_map[f"{key}{suffix}"]
    base = _strip_variant_suffix(key)
    if base in lower_map:
        return True, lower_map[base]
    for inst_key, ver in lower_map.items():
        if _strip_variant_suffix(inst_key) == base:
            return True, ver
    return False, ""


def detect_installed_winget_ids(demo_mode: bool = False) -> dict[str, str]:
    """Return {winget_id: version} of installed winget packages using locale-independent JSON export."""
    if demo_mode:
        return dict(_DEMO_INSTALLED)

    winget_exe = _resolve_winget_exe()
    if not winget_exe:
        return {}

    # Primary: winget export JSON (no truncation, locale-independent)
    try:
        with tempfile.TemporaryDirectory(prefix="whycrash_wg_") as td:
            out_file = Path(td) / "installed.json"
            proc = subprocess.run(
                [
                    winget_exe,
                    "export",
                    "-o",
                    str(out_file),
                    "--source",
                    "winget",
                    "--include-versions",
                    "--accept-source-agreements",
                    "--disable-interactivity",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=45,
                shell=False,
                creationflags=subprocess_flags(),
            )
            if out_file.exists() and proc.returncode in (0, 1):
                data = json.loads(out_file.read_text(encoding="utf-8-sig"))
                found: dict[str, str] = {}
                for src in data.get("Sources") or []:
                    for pkg in src.get("Packages") or []:
                        pid = str(pkg.get("PackageIdentifier", "")).strip()
                        if validate_winget_id(pid):
                            ver = str(pkg.get("Version", "")).strip() or "Installed"
                            found[pid] = ver
                if found:
                    return found
    except Exception:
        pass

    # Fallback: winget list table parsing
    try:
        proc = subprocess.run(
            [
                "winget",
                "list",
                "--source",
                "winget",
                "--accept-source-agreements",
                "--disable-interactivity",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=45,
            shell=False,
            creationflags=subprocess_flags(),
        )
        rows = parse_winget_table(proc.stdout)
        found = {}
        for row in rows:
            pid = row.get("id", "").strip()
            if validate_winget_id(pid):
                found[pid] = row.get("version", "").strip() or "Installed"
        return found
    except Exception:
        return {}


def list_winget_upgrades(demo_mode: bool = False) -> tuple[list[WingetUpgradeItem], str]:
    """Scan installed winget packages for available updates."""
    if demo_mode:
        return [
            WingetUpgradeItem("Mozilla.Firefox", "Mozilla Firefox", "133.0.3", "134.0.1", "winget"),
            WingetUpgradeItem("7zip.7zip", "7-Zip", "24.09", "24.10", "winget"),
            WingetUpgradeItem("Git.Git", "Git", "2.47.1", "2.47.2", "winget"),
            WingetUpgradeItem("Microsoft.VisualStudioCode", "Visual Studio Code", "1.96.2", "1.97.0", "winget"),
            WingetUpgradeItem("Microsoft.DotNet.DesktopRuntime.8", ".NET Desktop Runtime 8", "8.0.11", "8.0.12", "winget"),
            WingetUpgradeItem("VideoLAN.VLC", "VLC media player", "3.0.21", "3.0.22", "winget"),
        ], ""

    if not shutil.which("winget"):
        return [], "winget CLI was not found."

    try:
        proc = subprocess.run(
            [
                "winget",
                "upgrade",
                "--accept-source-agreements",
                "--disable-interactivity",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            shell=False,
            creationflags=subprocess_flags(),
        )
        rows = parse_winget_table(proc.stdout)
        items: list[WingetUpgradeItem] = []
        seen: set[str] = set()
        for row in rows:
            pid = row.get("id", "").strip()
            if not validate_winget_id(pid) or pid.lower() in seen:
                continue
            cur = row.get("version", "").strip()
            avail = row.get("available", "").strip()
            if not avail or avail == cur or avail == "Unknown":
                continue
            seen.add(pid.lower())
            items.append(
                WingetUpgradeItem(
                    id=pid,
                    name=row.get("name", pid).strip() or pid,
                    installed_version=cur or "Unknown",
                    available_version=avail,
                    source=row.get("source", "winget").strip() or "winget",
                )
            )
        return items, ""
    except Exception as exc:
        return [], str(exc)


def search_winget_packages(
    query: str,
    limit: int = 25,
    demo_mode: bool = False,
) -> tuple[list[CatalogApp], str]:
    """Run a live winget search for packages outside the curated catalog."""
    q = (query or "").strip()
    if len(q) < 2:
        return [], ""

    if demo_mode:
        _, _, catalog = load_app_catalog()
        ql = q.lower()
        hits = [
            CatalogApp(
                id=a.id,
                name=a.name,
                publisher=a.publisher,
                category="custom",
                desc=dict(a.desc),
                source="winget",
                is_custom=True,
            )
            for a in catalog
            if ql in a.name.lower() or ql in a.id.lower() or ql in a.publisher.lower()
        ]
        if not hits:
            safe_tok = re.sub(r"[^A-Za-z0-9]", "", q.title()) or "Sample"
            hits.append(
                CatalogApp(
                    id=f"Demo.{safe_tok}",
                    name=f"{q.title()} (Demo)",
                    publisher="Demo Publisher",
                    category="custom",
                    desc={"en": "Simulated winget search result", "tr": "Simüle winget arama sonucu", "es": "Resultado simulado de winget"},
                    source="winget",
                    is_custom=True,
                )
            )
        return hits[:limit], ""

    if not shutil.which("winget"):
        return [], "winget CLI was not found."

    try:
        proc = subprocess.run(
            [
                "winget",
                "search",
                q,
                "--source",
                "winget",
                "--count",
                str(max(1, min(limit, 50))),
                "--accept-source-agreements",
                "--disable-interactivity",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            shell=False,
            creationflags=subprocess_flags(),
        )
        rows = parse_winget_table(proc.stdout)
        results: list[CatalogApp] = []
        seen: set[str] = set()
        for row in rows:
            pid = row.get("id", "").strip()
            if not validate_winget_id(pid) or pid.lower() in seen:
                continue
            seen.add(pid.lower())
            ver = row.get("version", "").strip()
            results.append(
                CatalogApp(
                    id=pid,
                    name=row.get("name", pid).strip() or pid,
                    publisher=pid.split(".", 1)[0] if "." in pid else "",
                    category="custom",
                    desc={
                        "en": f"Live winget search ({ver})" if ver else "Live winget search result",
                        "tr": f"Canlı winget araması ({ver})" if ver else "Canlı winget arama sonucu",
                        "es": f"Búsqueda en vivo de winget ({ver})" if ver else "Resultado de búsqueda de winget",
                    },
                    source=row.get("source", "winget").strip() or "winget",
                    available_version=ver,
                    is_custom=True,
                )
            )
        return results, ""
    except Exception as exc:
        return [], str(exc)


def export_app_profile(
    path: Path,
    apps: list[CatalogApp],
    profile_name: str = "",
    source_mode: str = "catalog_selection",
) -> tuple[bool, str]:
    """Export a privacy-safe WhyCrash app profile JSON (no username, hostname, or local paths)."""
    try:
        packages: list[dict[str, str]] = []
        seen: set[str] = set()
        for app in apps:
            if not validate_winget_id(app.id) or app.id.lower() in seen:
                continue
            seen.add(app.id.lower())
            packages.append(
                {
                    "id": app.id,
                    "name": app.name or app.id,
                    "publisher": app.publisher or "",
                    "category": app.category or "custom",
                }
            )
        payload = {
            "schema": PROFILE_SCHEMA,
            "app_version": APP_VERSION,
            "profile_name": (profile_name or "WhyCrash App Profile").strip(),
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "source_mode": source_mode,
            "packages": packages,
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return True, ""
    except Exception as exc:
        return False, str(exc)


def export_installed_pc_profile(
    path: Path,
    catalog_apps: list[CatalogApp],
    installed_map: dict[str, str],
    profile_name: str = "",
) -> tuple[bool, int, str]:
    """Export all winget-detected installed applications for pre-format backup."""
    by_base: dict[str, CatalogApp] = {}
    for a in catalog_apps:
        by_base[a.id.lower()] = a
        by_base[_strip_variant_suffix(a.id)] = a

    export_list: list[CatalogApp] = []
    seen: set[str] = set()
    for pid in sorted(installed_map.keys(), key=lambda s: s.lower()):
        if not validate_winget_id(pid):
            continue
        match = by_base.get(pid.lower()) or by_base.get(_strip_variant_suffix(pid))
        if match is not None:
            if match.id.lower() in seen:
                continue
            seen.add(match.id.lower())
            export_list.append(match)
        else:
            if pid.lower() in seen:
                continue
            seen.add(pid.lower())
            export_list.append(
                CatalogApp(
                    id=pid,
                    name=pid.split(".", 1)[-1].replace(".", " ") if "." in pid else pid,
                    publisher=pid.split(".", 1)[0] if "." in pid else "",
                    category="imported",
                    desc={},
                    is_custom=True,
                )
            )

    ok, err = export_app_profile(
        path,
        export_list,
        profile_name=profile_name or "Pre-Format PC Backup",
        source_mode="installed_pc",
    )
    return ok, len(export_list), err


def is_app_profile_json(path: Path) -> bool:
    """Quickly detect whether a JSON file is a WhyCrash app profile or standard winget export."""
    try:
        if not path.exists() or path.suffix.lower() != ".json":
            return False
        if path.stat().st_size > MAX_PROFILE_BYTES or path.stat().st_size == 0:
            return False
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            return False
        if data.get("schema") == PROFILE_SCHEMA and isinstance(data.get("packages"), list):
            return True
        sources = data.get("Sources")
        if isinstance(sources, list) and any(isinstance(s, dict) and isinstance(s.get("Packages"), list) for s in sources):
            return True
        return False
    except Exception:
        return False


def import_app_profile(
    path: Path,
    catalog_apps: list[CatalogApp],
) -> ProfileImportResult:
    """Import a WhyCrash profile JSON or standard Microsoft winget export JSON."""
    if not path.exists():
        return ProfileImportResult(ok=False, error="File does not exist.")
    try:
        if path.stat().st_size > MAX_PROFILE_BYTES:
            return ProfileImportResult(ok=False, error="Profile file exceeds 5 MB limit.")
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return ProfileImportResult(ok=False, error=str(exc))

    if not isinstance(data, dict):
        return ProfileImportResult(ok=False, error="Unrecognized JSON structure.")

    raw_entries: list[dict[str, str]] = []
    profile_name = ""
    created_at = ""

    if data.get("schema") == PROFILE_SCHEMA and isinstance(data.get("packages"), list):
        profile_name = str(data.get("profile_name", "")).strip()
        created_at = str(data.get("created_at", "")).strip()
        for pkg in data["packages"]:
            if isinstance(pkg, dict):
                raw_entries.append(
                    {
                        "id": str(pkg.get("id", "")).strip(),
                        "name": str(pkg.get("name", "")).strip(),
                        "publisher": str(pkg.get("publisher", "")).strip(),
                    }
                )
    elif isinstance(data.get("Sources"), list):
        profile_name = "winget export"
        created_at = str(data.get("CreationDate", "")).strip()
        for src in data["Sources"]:
            if not isinstance(src, dict):
                continue
            for pkg in src.get("Packages") or []:
                if isinstance(pkg, dict):
                    raw_entries.append(
                        {
                            "id": str(pkg.get("PackageIdentifier", "")).strip(),
                            "name": "",
                            "publisher": "",
                        }
                    )
    else:
        return ProfileImportResult(ok=False, error="Not a valid WhyCrash app profile or winget export JSON.")

    by_key: dict[str, CatalogApp] = {}
    for a in catalog_apps:
        by_key[a.id.lower()] = a
        by_key[_strip_variant_suffix(a.id)] = a

    matched_ids: list[str] = []
    matched_seen: set[str] = set()
    custom_apps: list[CatalogApp] = []
    custom_seen: set[str] = set()
    skipped = 0

    for item in raw_entries:
        pid = item["id"]
        if not validate_winget_id(pid):
            skipped += 1
            continue
        match = by_key.get(pid.lower()) or by_key.get(_strip_variant_suffix(pid))
        if match is not None:
            if match.id.lower() not in matched_seen:
                matched_seen.add(match.id.lower())
                matched_ids.append(match.id)
        else:
            if pid.lower() not in custom_seen:
                custom_seen.add(pid.lower())
                pub = item["publisher"] or (pid.split(".", 1)[0] if "." in pid else "")
                display_name = item["name"] or (pid.split(".", 1)[-1].replace(".", " ") if "." in pid else pid)
                custom_apps.append(
                    CatalogApp(
                        id=pid,
                        name=display_name,
                        publisher=pub,
                        category="imported",
                        desc={
                            "en": "Imported from profile JSON",
                            "tr": "Profil JSON dosyasından içe aktarıldı",
                            "es": "Importado desde el perfil JSON",
                        },
                        is_custom=True,
                    )
                )

    return ProfileImportResult(
        ok=True,
        profile_name=profile_name or path.stem,
        created_at=created_at,
        matched_catalog_ids=matched_ids,
        custom_apps=custom_apps,
        skipped_count=skipped,
    )


def build_powershell_install_script(app_ids: list[str]) -> str:
    """Build a safe, copyable PowerShell winget batch-install script."""
    clean_ids: list[str] = []
    seen: set[str] = set()
    for raw in app_ids:
        pid = (raw or "").strip()
        if validate_winget_id(pid) and pid.lower() not in seen:
            seen.add(pid.lower())
            clean_ids.append(pid)

    if not clean_ids:
        return ""

    lines = [
        "# WhyCrash App Center - Winget Batch Install Script",
        "$packages = @(",
    ]
    for pid in clean_ids:
        lines.append(f'    "{pid}"')
    lines.extend(
        [
            ")",
            "foreach ($id in $packages) {",
            '    Write-Host "Installing $id..." -ForegroundColor Cyan',
            "    winget install --exact --id $id --silent --accept-package-agreements --accept-source-agreements",
            "}",
            'Write-Host "Done!" -ForegroundColor Green',
        ]
    )
    return "\n".join(lines)


def build_powershell_command_for_items(app_ids: list[str], mode: str = "upgrade") -> str:
    """Build a safe PowerShell command (one-liner for 1-3 items, loop for 4+) targeting --source winget."""
    action = "upgrade" if mode == "upgrade" else "install"
    clean_ids: list[str] = []
    seen: set[str] = set()
    for raw in app_ids:
        pid = (raw or "").strip()
        if validate_winget_id(pid) and pid.lower() not in seen:
            seen.add(pid.lower())
            clean_ids.append(pid)

    if not clean_ids:
        return ""

    if len(clean_ids) <= 3:
        cmds = [
            f"winget {action} --exact --id {pid} --source winget --silent --accept-package-agreements --accept-source-agreements"
            for pid in clean_ids
        ]
        return "; ".join(cmds)

    lines = [
        f"# WhyCrash App Center - Winget Batch {action.title()} Script",
        "$packages = @(",
    ]
    for pid in clean_ids:
        lines.append(f'    "{pid}"')
    lines.extend(
        [
            ")",
            "foreach ($id in $packages) {",
            f'    Write-Host "{action.title()} $id..." -ForegroundColor Cyan',
            f"    winget {action} --exact --id $id --source winget --silent --accept-package-agreements --accept-source-agreements",
            "}",
            'Write-Host "Done!" -ForegroundColor Green',
        ]
    )
    return "\n".join(lines)


def classify_queue_outcome(code: int, mode: str, output_text: str = "") -> str:
    """Classify winget exit code and output into a user-friendly queue status."""
    if code == 0:
        return "upgraded" if mode == "upgrade" else "installed"
    if code in _REBOOT_REQUIRED_CODES:
        return "reboot_required"
    if code in _ALREADY_INSTALLED_CODES:
        return "already_installed"
    if is_user_scope_admin_error(code, output_text):
        return "needs_user_scope"
    return "failed"


def _classify_exit_code(code: int, mode: str) -> str:
    return classify_queue_outcome(code, mode, "")


class WingetEnvScanWorker(QThread):
    """Checks winget availability and detects installed packages in the background."""

    scan_finished = pyqtSignal(object, dict, list)

    def __init__(self, demo_mode: bool = False, parent: Any = None) -> None:
        super().__init__(parent)
        self._demo = bool(demo_mode)

    def run(self) -> None:
        status = check_winget_status(demo_mode=self._demo)
        installed = detect_installed_winget_ids(demo_mode=self._demo) if status.available else {}
        reg_apps: list[Any] = []
        if not self._demo:
            try:
                from core.storage_scanner import list_installed_apps

                reg_apps = list_installed_apps()
            except Exception:
                reg_apps = []
        self.scan_finished.emit(status, installed, reg_apps)


class WingetSourceRefreshWorker(QThread):
    """Runs `winget source update` cleanly via argv execution."""

    refresh_finished = pyqtSignal(bool, str)

    def __init__(self, demo_mode: bool = False, parent: Any = None) -> None:
        super().__init__(parent)
        self._demo = bool(demo_mode)

    def run(self) -> None:
        if self._demo:
            time.sleep(0.35)
            self.refresh_finished.emit(True, "[DEMO] Sources refreshed.")
            return
        if not shutil.which("winget"):
            self.refresh_finished.emit(False, "winget CLI was not found.")
            return
        try:
            proc = subprocess.run(
                ["winget", "source", "update", "--disable-interactivity"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                shell=False,
                creationflags=subprocess_flags(),
            )
            out = _clean_console_line(proc.stdout or proc.stderr)
            self.refresh_finished.emit(proc.returncode == 0, out)
        except Exception as exc:
            self.refresh_finished.emit(False, str(exc))


class WingetSearchWorker(QThread):
    """Runs live `winget search` in the background."""

    search_finished = pyqtSignal(list, str)

    def __init__(self, query: str, demo_mode: bool = False, parent: Any = None) -> None:
        super().__init__(parent)
        self._query = query
        self._demo = bool(demo_mode)

    def run(self) -> None:
        items, err = search_winget_packages(self._query, demo_mode=self._demo)
        self.search_finished.emit(items, err)


class WingetUpgradeScanWorker(QThread):
    """Scans available winget package upgrades in the background."""

    upgrades_loaded = pyqtSignal(list, str)

    def __init__(self, demo_mode: bool = False, parent: Any = None) -> None:
        super().__init__(parent)
        self._demo = bool(demo_mode)

    def run(self) -> None:
        items, err = list_winget_upgrades(demo_mode=self._demo)
        self.upgrades_loaded.emit(items, err)


class WingetQueueWorker(QThread):
    """Sequential silent winget install/upgrade queue with live output & cancellation."""

    item_started = pyqtSignal(int, int, str, str)
    log_line = pyqtSignal(str)
    item_finished = pyqtSignal(object)
    queue_finished = pyqtSignal(list, bool)

    def __init__(
        self,
        items: list[tuple[str, str]],
        mode: str = "install",
        demo_mode: bool = False,
        parent: Any = None,
    ) -> None:
        super().__init__(parent)
        self._items = order_queue_items(list(items))
        self._mode = "upgrade" if mode == "upgrade" else "install"
        self._demo = bool(demo_mode)
        self._cancel_requested = False
        self._active_proc: subprocess.Popen[str] | None = None

    @property
    def ordered_items(self) -> list[tuple[str, str]]:
        return list(self._items)

    def _run_winget_once(self, cmd: list[str], item_logs: list[str]) -> tuple[int, str]:
        last_msg = ""
        rc = -1
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                creationflags=subprocess_flags(),
            )
            self._active_proc = proc
            if proc.stdout is not None:
                for raw_line in proc.stdout:
                    if self._cancel_requested:
                        try:
                            proc.terminate()
                        except Exception:
                            pass
                    cleaned = _clean_console_line(raw_line).strip()
                    if cleaned and len(cleaned) > 1 and cleaned not in ("-", "\\", "|", "/"):
                        last_msg = cleaned
                        item_logs.append(cleaned)
                        self.log_line.emit(cleaned)
            rc = proc.wait()
        except FileNotFoundError:
            last_msg = "winget CLI was not found."
            line = f"[ERROR] {last_msg}"
            item_logs.append(line)
            self.log_line.emit(line)
        except Exception as exc:
            last_msg = str(exc)
            line = f"[ERROR] {last_msg}"
            item_logs.append(line)
            self.log_line.emit(line)
        finally:
            self._active_proc = None
        return rc, last_msg

    def request_cancel(self) -> None:
        self._cancel_requested = True
        proc = self._active_proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass

    def run(self) -> None:
        results: list[QueueResultItem] = []
        total = len(self._items)
        cancelled = False

        for idx, (pkg_id, name) in enumerate(self._items):
            if self._cancel_requested:
                cancelled = True
                break

            self.item_started.emit(idx, total, pkg_id, name)
            t0 = time.monotonic()
            item_logs: list[str] = []

            if not validate_winget_id(pkg_id):
                msg = f"[SKIP] Invalid ID rejected: {pkg_id}"
                item_logs.append(msg)
                self.log_line.emit(msg)
                res = QueueResultItem(
                    app_id=pkg_id,
                    name=name,
                    status="failed",
                    exit_code=-1,
                    message="Invalid winget package ID.",
                    duration_sec=0.0,
                    log_lines=item_logs,
                )
                results.append(res)
                self.item_finished.emit(res)
                continue

            if self._demo:
                verb = "Upgrading" if self._mode == "upgrade" else "Installing"
                l1 = f"[DEMO] {verb} {name} ({pkg_id})..."
                item_logs.append(l1)
                self.log_line.emit(l1)
                time.sleep(0.25)
                if self._cancel_requested:
                    cancelled = True
                    res = QueueResultItem(
                        app_id=pkg_id,
                        name=name,
                        status="cancelled",
                        exit_code=-1,
                        message="Cancelled by user.",
                        duration_sec=time.monotonic() - t0,
                        log_lines=item_logs,
                    )
                    results.append(res)
                    self.item_finished.emit(res)
                    break
                status = "upgraded" if self._mode == "upgrade" else "installed"
                l2 = f"[DEMO] Successfully completed {pkg_id}."
                item_logs.append(l2)
                self.log_line.emit(l2)
                res = QueueResultItem(
                    app_id=pkg_id,
                    name=name,
                    status=status,
                    exit_code=0,
                    message="OK (Demo)",
                    duration_sec=time.monotonic() - t0,
                    log_lines=item_logs,
                )
                results.append(res)
                self.item_finished.emit(res)
                continue

            cmd = [
                "winget",
                self._mode,
                "--exact",
                "--id",
                pkg_id,
                "--source",
                "winget",
                "--silent",
                "--accept-package-agreements",
                "--accept-source-agreements",
                "--disable-interactivity",
            ]
            hdr = f"> winget {self._mode} --exact --id {pkg_id} --source winget"
            item_logs.append(hdr)
            self.log_line.emit(hdr)

            rc, last_msg = self._run_winget_once(cmd, item_logs)
            combined_out = "\n".join(item_logs)

            # Auto-retry once on transient DNS / network drop (cancel-aware 5s wait)
            if (
                not self._cancel_requested
                and rc != 0
                and is_transient_network_error(rc, combined_out)
            ):
                retry_line = "[RETRY] Transient network/DNS error detected — waiting 5s before retrying..."
                item_logs.append(retry_line)
                self.log_line.emit(retry_line)
                for _ in range(20):
                    if self._cancel_requested:
                        break
                    time.sleep(0.25)
                if not self._cancel_requested:
                    rc, last_msg = self._run_winget_once(cmd, item_logs)
                    combined_out = "\n".join(item_logs)

            dur = time.monotonic() - t0
            if self._cancel_requested:
                cancelled = True
                res = QueueResultItem(
                    app_id=pkg_id,
                    name=name,
                    status="cancelled",
                    exit_code=rc,
                    message="Cancelled by user.",
                    duration_sec=dur,
                    log_lines=item_logs,
                )
                results.append(res)
                self.item_finished.emit(res)
                break

            status = classify_queue_outcome(rc, self._mode, combined_out)
            res = QueueResultItem(
                app_id=pkg_id,
                name=name,
                status=status,
                exit_code=rc,
                message=last_msg or f"exit {rc}",
                duration_sec=dur,
                log_lines=item_logs,
            )
            results.append(res)
            self.item_finished.emit(res)

        self.queue_finished.emit(results, cancelled)
