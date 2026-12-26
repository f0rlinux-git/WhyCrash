"""Zero-PowerShell startup item scanner and background software conflict detector.

Reads Run registry keys via pure winreg, scans User/Common Startup folders, and
enumerates running process names via Win32 CreateToolhelp32Snapshot (ctypes).
"""

from __future__ import annotations

import ctypes
import os
import re
import sys
from collections.abc import Iterable
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover - non-Windows safety
    winreg = None  # type: ignore[assignment]

_TH32CS_SNAPPROCESS = 0x00000002
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_MAX_PATH = 260


@dataclass(slots=True)
class StartupItem:
    name: str
    command: str
    location: str
    scope: str  # "User" | "Machine"
    publisher_hint: str = ""


@dataclass(slots=True)
class ConflictFinding:
    conflict_id: str
    severity: str  # "warning" | "info"
    title: dict[str, str]
    detail: dict[str, str]
    items: list[str] = field(default_factory=list)


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", ctypes.c_wchar * _MAX_PATH),
    ]


_PUBLISHER_PATTERNS: list[tuple[tuple[str, ...], str]] = [
    (("nvidia", "nvcontainer", "nvbackend", "shadowplay"), "NVIDIA"),
    (("discord",), "Discord"),
    (("riot", "vgtray", "vgc", "vanguard"), "Riot Games"),
    (("faceit",), "FACEIT"),
    (("easyanticheat", "epicgames"), "Epic Games"),
    (("steam", "valve"), "Valve"),
    (("overwolf",), "Overwolf"),
    (("afterburner", "msi ", "\\msi\\", "rtss", "rivatuner"), "MSI / Guru3D"),
    (("corsair", "icue"), "Corsair"),
    (("asus", "armoury", "aura"), "ASUS"),
    (("gigabyte", "rgbfusion", "aorus"), "Gigabyte"),
    (("lianli", "lian li", "l-connect"), "Lian Li"),
    (("logitech", "lghub"), "Logitech"),
    (("razer",), "Razer"),
    (("realtek",), "Realtek"),
    (("intel",), "Intel"),
    (("amd", "radeon"), "AMD"),
    (("kaspersky", "avp.exe", "avpui"), "Kaspersky"),
    (("bitdefender", "bdagent", "vsserv"), "Bitdefender"),
    (("norton",), "Norton"),
    (("avast",), "Avast"),
    (("avg",), "AVG"),
    (("eset", "ekrn", "egui"), "ESET"),
    (("malwarebytes", "mbam"), "Malwarebytes"),
    (("mcafee",), "McAfee"),
    (("microsoft", "onedrive", "edge", "teams", "securityhealth"), "Microsoft"),
]

_OVERLAY_FAMILIES: dict[str, tuple[str, ...]] = {
    "Discord Overlay": ("discord.exe", "discordptb.exe", "discordcanary.exe", "update.exe --processstart discord"),
    "NVIDIA Overlay": ("nvcontainer.exe", "nvidia share.exe", "nvidia overlay.exe"),
    "RTSS / MSI Afterburner": ("rtss.exe", "rtsshooksloader.exe", "rtsshooksloader64.exe", "msiafterburner.exe"),
    "Overwolf": ("overwolf.exe", "overwolfbrowser.exe"),
    "Xbox Game Bar": ("gamebar.exe", "gamebarftserver.exe", "xboxgamebarwidgets.exe"),
}

_ANTICHEAT_FAMILIES: dict[str, tuple[str, ...]] = {
    "Riot Vanguard": ("vgtray.exe", "vgc.exe", "vanguard"),
    "FACEIT Anti-Cheat": ("faceitclient.exe", "faceitservice.exe", "faceit"),
    "EasyAntiCheat": ("easyanticheat.exe", "easyanticheat_eos.exe", "easyanticheat"),
}

_TUNING_RGB_FAMILIES: dict[str, tuple[str, ...]] = {
    "MSI Afterburner / RTSS": ("msiafterburner.exe", "rtss.exe", "rivatuner", "afterburner"),
    "Corsair iCUE": ("icue.exe", "icue"),
    "ASUS Armoury Crate": ("armourycrate", "acpowernotification.exe", "asuscertservice.exe", "armoury crate"),
    "Gigabyte RGB Fusion": ("rgbfusion.exe", "rgbfusion", "gcc.exe"),
    "Lian Li L-Connect": ("l-connect", "lconnectservice.exe"),
}

_ANTIVIRUS_FAMILIES: dict[str, tuple[str, ...]] = {
    "Kaspersky": ("avp.exe", "avpui.exe", "kaspersky"),
    "Bitdefender": ("bdagent.exe", "vsserv.exe", "bitdefender"),
    "Norton": ("nortonsecurity.exe", "ns.exe", "norton"),
    "Avast": ("avastsvc.exe", "avastui.exe", "avast"),
    "AVG": ("avgsvc.exe", "avgui.exe", "avg antivirus"),
    "ESET": ("ekrn.exe", "egui.exe", "eset"),
    "Malwarebytes": ("mbamservice.exe", "mbam.exe", "malwarebytes"),
    "McAfee": ("mcshield.exe", "mfemms.exe", "mcafee"),
}


def _infer_publisher_hint(name: str, command: str) -> str:
    hay = f"{name} {command}".lower()
    for tokens, pub in _PUBLISHER_PATTERNS:
        if any(tok in hay for tok in tokens):
            return pub
    m = re.search(r"([A-Za-z0-9_.\- ]+\.(?:exe|lnk|bat|cmd))", command, re.IGNORECASE)
    if m:
        return Path(m.group(1).strip()).stem[:32]
    return ""


def _read_registry_run_key(hive: Any, subkey: str, scope: str, location: str) -> list[StartupItem]:
    if winreg is None:
        return []
    items: list[StartupItem] = []
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    val_name, val_data, _ = winreg.EnumValue(key, idx)
                    idx += 1
                except OSError:
                    break
                cmd = str(val_data or "").strip()
                name = str(val_name or "").strip()
                if not name and not cmd:
                    continue
                items.append(
                    StartupItem(
                        name=name or Path(cmd.strip('"')).name,
                        command=cmd,
                        location=location,
                        scope=scope,
                        publisher_hint=_infer_publisher_hint(name, cmd),
                    )
                )
    except OSError:
        return []
    return items


def _read_startup_folder(folder: Path, scope: str, location: str) -> list[StartupItem]:
    items: list[StartupItem] = []
    try:
        if not folder.exists() or not folder.is_dir():
            return []
        for entry in sorted(folder.iterdir(), key=lambda p: p.name.lower()):
            if not entry.is_file():
                continue
            if entry.name.lower() == "desktop.ini":
                continue
            items.append(
                StartupItem(
                    name=entry.stem,
                    command=str(entry),
                    location=location,
                    scope=scope,
                    publisher_hint=_infer_publisher_hint(entry.stem, str(entry)),
                )
            )
    except OSError:
        return []
    return items


def scan_startup_items() -> list[StartupItem]:
    """Scan HKCU/HKLM Run registry keys and Startup folders using pure Python (<20ms)."""
    results: list[StartupItem] = []
    if winreg is not None:
        reg_targets = [
            (
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                "User",
                r"HKCU\...\Run",
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                "Machine",
                r"HKLM\...\Run",
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                "Machine",
                r"HKLM\WOW6432Node\...\Run",
            ),
        ]
        for hive, subkey, scope, label in reg_targets:
            results.extend(_read_registry_run_key(hive, subkey, scope, label))

    appdata = os.environ.get("APPDATA", "")
    if appdata:
        user_startup = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        results.extend(_read_startup_folder(user_startup, "User", "Startup (User)"))

    programdata = os.environ.get("PROGRAMDATA", "")
    if programdata:
        common_startup = Path(programdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp"
        results.extend(_read_startup_folder(common_startup, "Machine", "Startup (Common)"))

    return results


def _list_running_process_names() -> set[str]:
    """Enumerate running process exe names via Win32 CreateToolhelp32Snapshot."""
    if sys.platform != "win32":
        return set()
    names: set[str] = set()
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    snap = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if snap in (None, 0, _INVALID_HANDLE_VALUE):
        return names
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                exe = (entry.szExeFile or "").strip().lower()
                if exe:
                    names.add(exe)
                if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    except Exception:
        pass
    finally:
        kernel32.CloseHandle(snap)
    return names


def _match_families(
    families: dict[str, tuple[str, ...]],
    proc_names: set[str],
    startup_blobs: list[str],
) -> list[str]:
    matched: list[str] = []
    for label, patterns in families.items():
        found = False
        for pat in patterns:
            if pat.endswith(".exe"):
                if pat in proc_names or any(pat in blob for blob in startup_blobs):
                    found = True
                    break
            else:
                if any(pat in pn for pn in proc_names) or any(pat in blob for blob in startup_blobs):
                    found = True
                    break
        if found:
            matched.append(label)
    return matched


def detect_conflicts(
    startup_items: list[StartupItem],
    running_procs: Iterable[str] | None = None,
) -> list[ConflictFinding]:
    """Detect overlay, kernel anti-cheat/tuning, and multi-antivirus conflicts."""
    if running_procs is None:
        proc_names = _list_running_process_names()
    else:
        proc_names = {str(p).strip().lower() for p in running_procs if str(p).strip()}

    startup_blobs = [f"{it.name} {it.command}".lower() for it in startup_items]
    findings: list[ConflictFinding] = []

    # 1. Multiple active/configured overlays
    overlays = _match_families(_OVERLAY_FAMILIES, proc_names, startup_blobs)
    if len(overlays) >= 2:
        joined = ", ".join(overlays)
        findings.append(
            ConflictFinding(
                conflict_id="multiple_overlays",
                severity="warning",
                title={
                    "en": f"Multiple Overlays Detected ({len(overlays)})",
                    "tr": f"Birden Fazla Katman (Overlay) Algılandı ({len(overlays)})",
                    "es": f"Múltiples Superposiciones (Overlays) Detectadas ({len(overlays)})",
                },
                detail={
                    "en": (
                        f"Detected: {joined}. Running multiple graphics hooks simultaneously can trigger "
                        "GPU TDR resets (nvlddmkm/amdkmdag), stutters, or game crashes."
                    ),
                    "tr": (
                        f"Algılananlar: {joined}. Birden fazla grafik katmanının aynı anda çalışması "
                        "GPU TDR sıfırlamalarına (nvlddmkm/amdkmdag), takılmalara veya oyun çökmelerine yol açabilir."
                    ),
                    "es": (
                        f"Detectados: {joined}. Ejecutar múltiples hooks gráficos a la vez puede provocar "
                        "reinicios TDR de GPU, tirones o cierres inesperados en juegos."
                    ),
                },
                items=overlays,
            )
        )

    # 2. Kernel anti-cheat paired with low-level tuning/RGB tools (or standalone note)
    anticheats = _match_families(_ANTICHEAT_FAMILIES, proc_names, startup_blobs)
    tuning_tools = _match_families(_TUNING_RGB_FAMILIES, proc_names, startup_blobs)
    if anticheats and tuning_tools:
        ac_str = ", ".join(anticheats)
        tun_str = ", ".join(tuning_tools)
        findings.append(
            ConflictFinding(
                conflict_id="anticheat_tuning_conflict",
                severity="warning",
                title={
                    "en": "Kernel Anti-Cheat + Tuning/RGB Tool Conflict Risk",
                    "tr": "Çekirdek Anti-Cheat + Kontrol/RGB Aracı Çakışma Riski",
                    "es": "Riesgo de Conflicto: Anti-Cheat Kernel + Herramientas Tuning/RGB",
                },
                detail={
                    "en": (
                        f"Anti-cheat ({ac_str}) is paired with low-level hardware/RGB software ({tun_str}). "
                        "Kernel anti-cheats frequently block or conflict with unsigned/legacy sensor drivers "
                        "(WinRing0/inpoutx64), which may cause BSODs or game launch blocks."
                    ),
                    "tr": (
                        f"Anti-cheat ({ac_str}) ile düşük seviyeli donanım/RGB yazılımları ({tun_str}) bir arada bulundu. "
                        "Çekirdek anti-cheat sistemleri eski sensör sürücüleriyle (WinRing0/inpoutx64) çakışıp "
                        "mavi ekran veya oyun açılış engellerine neden olabilir."
                    ),
                    "es": (
                        f"Anti-cheat ({ac_str}) coexiste con software de hardware/RGB de bajo nivel ({tun_str}). "
                        "Los anti-cheats de kernel pueden entrar en conflicto con drivers de sensores antiguos "
                        "(WinRing0/inpoutx64), provocando pantallazos azules o bloqueos."
                    ),
                },
                items=anticheats + tuning_tools,
            )
        )
    elif anticheats:
        ac_str = ", ".join(anticheats)
        findings.append(
            ConflictFinding(
                conflict_id="anticheat_kernel_note",
                severity="info",
                title={
                    "en": "Kernel-Level Anti-Cheat Active",
                    "tr": "Çekirdek Seviyesi Anti-Cheat Etkin",
                    "es": "Anti-Cheat a Nivel de Kernel Activo",
                },
                detail={
                    "en": (
                        f"Detected: {ac_str}. These components install kernel-level hooks; "
                        "if you experience sudden BSODs, check for driver updates or recent anti-cheat patches."
                    ),
                    "tr": (
                        f"Algılanan: {ac_str}. Bu bileşenler çekirdek seviyesinde kanca (hook) kurar; "
                        "ani mavi ekran yaşarsanız sürücü ve anti-cheat güncellemelerini kontrol edin."
                    ),
                    "es": (
                        f"Detectado: {ac_str}. Estos componentes instalan hooks en el kernel; "
                        "si aparecen BSOD repentinos, revise actualizaciones de controladores o del anti-cheat."
                    ),
                },
                items=anticheats,
            )
        )

    # 3. Multiple third-party antivirus suites
    antiviruses = _match_families(_ANTIVIRUS_FAMILIES, proc_names, startup_blobs)
    if len(antiviruses) >= 2:
        av_str = ", ".join(antiviruses)
        findings.append(
            ConflictFinding(
                conflict_id="multiple_antivirus",
                severity="warning",
                title={
                    "en": f"Multiple Antivirus Suites Detected ({len(antiviruses)})",
                    "tr": f"Birden Fazla Antivirüs Yazılımı Algılandı ({len(antiviruses)})",
                    "es": f"Múltiples Antivirus Detectados ({len(antiviruses)})",
                },
                detail={
                    "en": (
                        f"Detected: {av_str}. Running two real-time antivirus filter drivers at once "
                        "causes severe disk/CPU overhead, deadlocks, and random freezes."
                    ),
                    "tr": (
                        f"Algılananlar: {av_str}. İki gerçek zamanlı antivirüs sürücüsünün aynı anda çalışması "
                        "yüksek disk/CPU yüküne, kilitlenmelere ve donmalara yol açar."
                    ),
                    "es": (
                        f"Detectados: {av_str}. Ejecutar dos filtros antivirus en tiempo real simultáneamente "
                        "provoca alta carga de disco/CPU, bloqueos y congelamientos."
                    ),
                },
                items=antiviruses,
            )
        )

    return findings


def generate_demo_startup_items() -> list[StartupItem]:
    """Return realistic startup items for Demo Mode."""
    return [
        StartupItem(
            name="Discord",
            command=r'"C:\Users\DemoUser\AppData\Local\Discord\Update.exe" --processStart Discord.exe',
            location=r"HKCU\...\Run",
            scope="User",
            publisher_hint="Discord",
        ),
        StartupItem(
            name="Riot Vanguard",
            command=r'"C:\Program Files\Riot Vanguard\vgtray.exe"',
            location=r"HKLM\...\Run",
            scope="Machine",
            publisher_hint="Riot Games",
        ),
        StartupItem(
            name="MSI Afterburner",
            command=r'"C:\Program Files (x86)\MSI Afterburner\MSIAfterburner.exe" -s',
            location="Startup (User)",
            scope="User",
            publisher_hint="MSI / Guru3D",
        ),
        StartupItem(
            name="Corsair iCUE",
            command=r'"C:\Program Files\Corsair\Corsair iCUE5 Software\iCUE Launcher.exe" --autorun',
            location=r"HKLM\...\Run",
            scope="Machine",
            publisher_hint="Corsair",
        ),
        StartupItem(
            name="NVIDIA Share / Container",
            command=r'"C:\Program Files\NVIDIA Corporation\NvContainer\nvcontainer.exe"',
            location=r"HKLM\...\Run",
            scope="Machine",
            publisher_hint="NVIDIA",
        ),
        StartupItem(
            name="OneDrive",
            command=r'"C:\Users\DemoUser\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background',
            location=r"HKCU\...\Run",
            scope="User",
            publisher_hint="Microsoft",
        ),
    ]


def generate_demo_conflicts() -> list[ConflictFinding]:
    """Return realistic conflict findings matching the Demo Mode startup items."""
    return detect_conflicts(
        generate_demo_startup_items(),
        running_procs=[
            "discord.exe",
            "nvcontainer.exe",
            "rtss.exe",
            "msiafterburner.exe",
            "vgtray.exe",
            "icue.exe",
        ],
    )
