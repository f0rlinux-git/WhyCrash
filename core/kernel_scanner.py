"""Read-only Ring 0 kernel-level running driver scanner (zero PowerShell, zero shell=True).

Uses Win32 advapi32 OpenSCManagerW + EnumServicesStatusExW (works without admin),
winreg for HKLM\\SYSTEM\\CurrentControlSet\\Services\\<name>, and version.dll
for embedded PE CompanyName/FileDescription metadata.
"""

from __future__ import annotations

import ctypes
import os
import sys
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import QThread, pyqtSignal

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover - non-Windows safety
    winreg = None  # type: ignore[assignment]

_SC_MANAGER_ENUMERATE_SERVICE = 0x0004
_SC_ENUM_PROCESS_INFO = 0
_SERVICE_DRIVER = 0x0000000B
_SERVICE_ACTIVE = 0x00000001
_ERROR_MORE_DATA = 234

_START_TYPE_MAP = {
    0: "boot",
    1: "system",
    2: "auto",
    3: "manual",
    4: "disabled",
}

CATEGORY_ORDER = {
    "anticheat": 0,
    "hardware_oc": 1,
    "security": 2,
    "virtualization": 3,
    "network_vpn": 4,
    "driver_hw": 5,
    "third_party": 6,
    "microsoft": 7,
}

# filename (lowercase) -> (category, default_publisher, default_description)
_KNOWN_KERNEL_DRIVERS: dict[str, tuple[str, str, str]] = {
    # Anti-Cheat
    "vgk.sys": ("anticheat", "Riot Games, Inc.", "Riot Vanguard Kernel Anti-Cheat"),
    "easyanticheat.sys": ("anticheat", "Epic Games", "Easy Anti-Cheat Kernel Driver"),
    "easyanticheat_eos.sys": ("anticheat", "Epic Games", "Easy Anti-Cheat EOS Kernel Driver"),
    "bedaisy.sys": ("anticheat", "BattlEye Innovations", "BattlEye Anti-Cheat Driver"),
    "faceit.sys": ("anticheat", "FACEIT", "FACEIT Anti-Cheat Kernel Driver"),
    "randgrid.sys": ("anticheat", "Activision", "RICOCHET Anti-Cheat Kernel Driver"),
    "eaanticheat.sys": ("anticheat", "Electronic Arts", "EA AntiCheat Kernel Driver"),
    "xhunter1.sys": ("anticheat", "Wellbia.com", "XIGNCODE3 Anti-Cheat Driver"),
    "mhyprot2.sys": ("anticheat", "HoYoverse", "Anti-Cheat Kernel Driver"),
    "hoyokprotect.sys": ("anticheat", "HoYoverse", "HoYoKProtect Anti-Cheat Driver"),
    "navagio.sys": ("anticheat", "PUBG / Krafton", "PUBG Anti-Cheat Driver"),
    "npggnt64.sys": ("anticheat", "INCA Internet", "nProtect GameGuard Driver"),
    "ace-base.sys": ("anticheat", "Tencent", "Anti-Cheat Expert Base Driver"),
    "ace-game.sys": ("anticheat", "Tencent", "Anti-Cheat Expert Game Driver"),
    # Security / Antivirus
    "klif.sys": ("security", "AO Kaspersky Lab", "Kaspersky Interceptor Kernel Driver"),
    "klhk.sys": ("security", "AO Kaspersky Lab", "Kaspersky Hooking Driver"),
    "kl1.sys": ("security", "AO Kaspersky Lab", "Kaspersky Core Filter Driver"),
    "klflt.sys": ("security", "AO Kaspersky Lab", "Kaspersky File Filter Driver"),
    "kneps.sys": ("security", "AO Kaspersky Lab", "Kaspersky Network Filter"),
    "klpd.sys": ("security", "AO Kaspersky Lab", "Kaspersky Format Filter"),
    "cm_km.sys": ("security", "AO Kaspersky Lab", "Kaspersky Cryptographic Module"),
    "eamonm.sys": ("security", "ESET", "ESET Real-Time File Monitor"),
    "edevmon.sys": ("security", "ESET", "ESET Device Control Driver"),
    "ehdrv.sys": ("security", "ESET", "ESET Helper Driver"),
    "epfwwfp.sys": ("security", "ESET", "ESET Firewall WFP Driver"),
    "avc3.sys": ("security", "Bitdefender", "Bitdefender Active Virus Control"),
    "gzflt.sys": ("security", "Bitdefender", "Bitdefender Mini-Filter Driver"),
    "trufos.sys": ("security", "Bitdefender", "Bitdefender Trufos Filter"),
    "atc.sys": ("security", "Bitdefender", "Bitdefender Threat Control"),
    "mbamswissarmy.sys": ("security", "Malwarebytes", "Malwarebytes Anti-Malware Driver"),
    "mwac.sys": ("security", "Malwarebytes", "Malwarebytes Web Protection"),
    "mbae64.sys": ("security", "Malwarebytes", "Malwarebytes Exploit Protection"),
    "farflt.sys": ("security", "Malwarebytes", "Malwarebytes Ransomware Filter"),
    "aswsnx.sys": ("security", "Avast Software", "Avast Virtualization Driver"),
    "aswsp.sys": ("security", "Avast Software", "Avast Self-Protection Driver"),
    "srtsp64.sys": ("security", "NortonLifeLock", "Norton Auto-Protect Driver"),
    # Hardware / OC / RGB / Sensor
    "winring0x64.sys": ("hardware_oc", "OpenLibSys", "Low-Level Hardware Access Driver (WinRing0)"),
    "winring0.sys": ("hardware_oc", "OpenLibSys", "Low-Level Hardware Access Driver (WinRing0)"),
    "rtcore64.sys": ("hardware_oc", "MSI / Guru3D", "MSI Afterburner / RivaTuner Kernel Driver"),
    "hwinfo64a.sys": ("hardware_oc", "REALiX", "HWiNFO64 Hardware Monitor Driver"),
    "hwinfo32.sys": ("hardware_oc", "REALiX", "HWiNFO32 Hardware Monitor Driver"),
    "ene.sys": ("hardware_oc", "ENE Technology", "RGB / Lighting Control Driver"),
    "asio.sys": ("hardware_oc", "ASUSTeK", "ASUS Hardware IO Driver"),
    "asio2.sys": ("hardware_oc", "ASUSTeK", "ASUS Armoury/AI Suite IO Driver"),
    "asio3.sys": ("hardware_oc", "ASUSTeK", "ASUS Armoury Crate IO Driver"),
    "gdrv2.sys": ("hardware_oc", "GIGABYTE", "GIGABYTE Hardware Control Driver"),
    "gdrv3.sys": ("hardware_oc", "GIGABYTE", "GIGABYTE Control Center Driver"),
    "corsairvbusdriver.sys": ("hardware_oc", "Corsair", "Corsair iCUE Virtual Bus Driver"),
    "corsairllaccess64.sys": ("hardware_oc", "Corsair", "Corsair iCUE Low-Level Sensor Driver"),
    "inpoutx64.sys": ("hardware_oc", "Highrez", "Direct Port I/O Driver (InpOutx64)"),
    "iocbios2.sys": ("hardware_oc", "Intel", "Intel XTU / Tuning Driver"),
    # Virtualization
    "vboxdrv.sys": ("virtualization", "Oracle", "VirtualBox Support Driver"),
    "vboxnetlwf.sys": ("virtualization", "Oracle", "VirtualBox Bridged Networking"),
    "vboxsup.sys": ("virtualization", "Oracle", "VirtualBox Support Driver"),
    "vmx86.sys": ("virtualization", "VMware", "VMware Virtual Machine Monitor"),
    "vmmemctl.sys": ("virtualization", "VMware", "VMware Balloon Driver"),
    "vmnetbridge.sys": ("virtualization", "VMware", "VMware Bridged Networking"),
    # VPN / Virtual Network
    "wintun.sys": ("network_vpn", "WireGuard LLC", "Wintun Virtual Network Adapter"),
    "wireguard.sys": ("network_vpn", "WireGuard LLC", "WireGuard Kernel VPN Tunnel"),
    "tap0901.sys": ("network_vpn", "OpenVPN Inc.", "TAP-Windows Virtual VPN Adapter"),
    "taponwindows.sys": ("network_vpn", "OpenVPN Inc.", "TAP-Windows Virtual VPN Adapter"),
    "ovpn-dco.sys": ("network_vpn", "OpenVPN Inc.", "OpenVPN Data Channel Offload"),
    "npcap.sys": ("network_vpn", "Npcap / Insecure.org", "Npcap Packet Capture Driver"),
    "idmwfp.sys": ("network_vpn", "Tonec Inc.", "Internet Download Manager WFP Network Filter"),
    # GPU / Chipset / Audio / NIC / Peripherals
    "nvlddmkm.sys": ("driver_hw", "NVIDIA Corporation", "NVIDIA Display Kernel Driver"),
    "nvhda64v.sys": ("driver_hw", "NVIDIA Corporation", "NVIDIA HDMI/DP Audio Driver"),
    "nvvad64v.sys": ("driver_hw", "NVIDIA Corporation", "NVIDIA Virtual Audio Driver"),
    "nvvhci.sys": ("driver_hw", "NVIDIA Corporation", "NVIDIA Virtual Host Controller"),
    "amdkmdag.sys": ("driver_hw", "AMD", "AMD Radeon Display Kernel Driver"),
    "amdkmdap.sys": ("driver_hw", "AMD", "AMD Radeon Display Driver"),
    "igdkmd64.sys": ("driver_hw", "Intel Corporation", "Intel Graphics Kernel Driver"),
    "igdkmdn64.sys": ("driver_hw", "Intel Corporation", "Intel Graphics Kernel Driver"),
    "teedriverw10x64.sys": ("driver_hw", "Intel Corporation", "Intel Management Engine Interface"),
    "e1d68x64.sys": ("driver_hw", "Intel Corporation", "Intel Ethernet Adapter Driver"),
    "e1d.sys": ("driver_hw", "Intel Corporation", "Intel Ethernet Adapter Driver"),
    "rtkvhd64.sys": ("driver_hw", "Realtek Semiconductor", "Realtek HD Audio Driver"),
    "rt640x64.sys": ("driver_hw", "Realtek Semiconductor", "Realtek PCIe Ethernet Driver"),
    "rtwlanu.sys": ("driver_hw", "Realtek Semiconductor", "Realtek Wireless LAN Driver"),
    "ssdevfactory.sys": ("driver_hw", "SteelSeries ApS", "SteelSeries Peripheral Virtual Bus"),
    "sshid.sys": ("driver_hw", "SteelSeries ApS", "SteelSeries HID Peripheral Driver"),
}

_HARDWARE_VENDOR_TOKENS: tuple[str, ...] = (
    "nvidia",
    "intel",
    "advanced micro devices",
    "amd",
    "realtek",
    "steelseries",
    "logitech",
    "razer",
    "corsair",
    "asustek",
    "asus",
    "micro-star",
    "msi",
    "gigabyte",
    "broadcom",
    "qualcomm",
    "mediatek",
    "synaptics",
    "elan",
    "samsung",
    "western digital",
    "kingston",
    "crucial",
    "creative",
    "asmedia",
    "marvell",
    "lenovo",
    "dell",
    "hp inc",
    "hewlett-packard",
    "acer",
    "c-media",
)

_CORE_WINDOWS_INBOX_SERVICES: frozenset[str] = frozenset({
    "beep", "null", "msfs", "npfs", "ntfs", "fastfat", "exfat", "cdfs", "udfs",
    "cimfs", "wof", "mup", "fltmgr", "ksecdd", "cng", "condrv", "mountmgr",
    "volmgr", "partmgr", "ndis", "tcpip", "afd", "http",
})

_SUSPICIOUS_PATH_TOKENS: tuple[str, ...] = (
    "\\temp\\",
    "\\tmp\\",
    "\\appdata\\",
    "\\users\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
)

_KNOWN_PREFIXES: list[tuple[str, str, str, str]] = [
    ("cpuz", "hardware_oc", "CPUID", "CPU-Z Kernel Reader Driver"),
    ("amdryzenmasterdriver", "hardware_oc", "AMD", "AMD Ryzen Master Kernel Driver"),
    ("rzdev_", "driver_hw", "Razer", "Razer Peripheral Driver"),
    ("lghub_", "driver_hw", "Logitech", "Logitech G HUB Kernel Driver"),
    ("netwtw", "driver_hw", "Intel Corporation", "Intel Wi-Fi Kernel Driver"),
    ("kl", "security", "AO Kaspersky Lab", "Kaspersky Security Kernel Driver"),
]


@dataclass(slots=True)
class KernelDriverInfo:
    service_name: str
    display_name: str
    file_name: str
    file_path: str
    start_type: str  # "boot" | "system" | "auto" | "manual" | "unknown"
    category: str  # anticheat | security | hardware_oc | network_vpn | virtualization | driver_hw | microsoft | third_party
    publisher: str
    description: str
    is_microsoft: bool
    running_since_boot: bool
    uptime_seconds: int | None
    file_modified: str  # YYYY-MM-DD or ""
    risk_flag: str = ""  # "" | "unusual_path" | "missing_file" | "no_publisher"


class _SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
        ("dwProcessId", wintypes.DWORD),
        ("dwServiceFlags", wintypes.DWORD),
    ]


class _ENUM_SERVICE_STATUS_PROCESSW(ctypes.Structure):
    _fields_ = [
        ("lpServiceName", wintypes.LPWSTR),
        ("lpDisplayName", wintypes.LPWSTR),
        ("ServiceStatusProcess", _SERVICE_STATUS_PROCESS),
    ]


def get_system_uptime_seconds() -> int:
    """Return Windows system uptime in seconds via GetTickCount64 (0 on non-Windows)."""
    if sys.platform != "win32":
        return 0
    try:
        fn = ctypes.windll.kernel32.GetTickCount64
        fn.restype = ctypes.c_uint64
        return int(fn() // 1000)
    except Exception:
        return 0


def resolve_driver_image_path(raw_path: str) -> str:
    """Normalize SCM/Registry driver ImagePath into a real Windows file path."""
    raw = str(raw_path or "").strip().strip('"').strip("'")
    if not raw:
        return ""
    # Strip trailing arguments when quoted path wasn't used
    low = raw.lower()
    if low.startswith("\\??\\"):
        raw = raw[4:]
        low = raw.lower()

    sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
    if low.startswith("\\systemroot\\"):
        raw = sys_root + raw[len("\\SystemRoot") :]
    elif low.startswith("system32\\") or low.startswith("syswow64\\"):
        raw = os.path.join(sys_root, raw)
    elif low.startswith("\\windows\\"):
        drive = os.path.splitdrive(sys_root)[0] or "C:"
        raw = drive + raw
    elif "%" in raw:
        raw = os.path.expandvars(raw)

    # Normalise slashes
    return os.path.normpath(raw)


def read_pe_version_info(file_path: str) -> tuple[str, str]:
    """Read embedded (CompanyName, FileDescription) from a PE file via version.dll."""
    if sys.platform != "win32" or not file_path or not os.path.isfile(file_path):
        return ("", "")
    try:
        ver = ctypes.windll.version
        dummy = wintypes.DWORD(0)
        size = ver.GetFileVersionInfoSizeW(wintypes.LPCWSTR(file_path), ctypes.byref(dummy))
        if not size:
            return ("", "")
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(wintypes.LPCWSTR(file_path), 0, size, buf):
            return ("", "")

        def _query(sub_block: str) -> str:
            ptr = ctypes.c_void_p()
            length = wintypes.UINT(0)
            ok = ver.VerQueryValueW(buf, wintypes.LPCWSTR(sub_block), ctypes.byref(ptr), ctypes.byref(length))
            if ok and ptr.value and length.value:
                return ctypes.wstring_at(ptr.value, max(0, length.value - 1)).strip()
            return ""

        lang_codepages: list[str] = []
        tr_ptr = ctypes.c_void_p()
        tr_len = wintypes.UINT(0)
        if ver.VerQueryValueW(buf, r"\VarFileInfo\Translation", ctypes.byref(tr_ptr), ctypes.byref(tr_len)):
            if tr_ptr.value and tr_len.value >= 4:
                pair = (ctypes.c_uint16 * 2).from_address(tr_ptr.value)
                lang_codepages.append(f"{pair[0]:04X}{pair[1]:04X}")
        for fb in ("040904B0", "040904E4", "000004B0"):
            if fb not in lang_codepages:
                lang_codepages.append(fb)

        company = ""
        desc = ""
        for lcp in lang_codepages:
            if not company:
                company = _query(rf"\StringFileInfo\{lcp}\CompanyName")
            if not desc:
                desc = _query(rf"\StringFileInfo\{lcp}\FileDescription")
            if company and desc:
                break
        return (company, desc)
    except Exception:
        return ("", "")


def _detect_risk_flag(file_path: str, publisher: str, is_microsoft: bool, file_exists: bool) -> str:
    """Return a factual anomaly flag for a running kernel driver without false virus claims."""
    if is_microsoft:
        return ""
    low = (file_path or "").lower()
    if any(tok in low for tok in _SUSPICIOUS_PATH_TOKENS):
        return "unusual_path"
    if file_path and not file_exists:
        return "missing_file"
    if (
        (not publisher or publisher == "—")
        and "\\windows\\system32\\drivers\\" not in low
        and "\\windows\\system32\\driverstore\\" not in low
    ):
        return "no_publisher"
    return ""


def classify_kernel_driver(
    file_name: str,
    publisher: str = "",
    description: str = "",
    service_name: str = "",
    file_path: str = "",
) -> tuple[str, str, str, bool]:
    """Return (category, publisher, description, is_microsoft) for a kernel driver."""
    fn = (file_name or "").strip().lower()
    pub = (publisher or "").strip()
    desc = (description or "").strip()

    if fn in _KNOWN_KERNEL_DRIVERS:
        cat, def_pub, def_desc = _KNOWN_KERNEL_DRIVERS[fn]
        return (cat, pub or def_pub, desc or def_desc, False)

    for prefix, cat, def_pub, def_desc in _KNOWN_PREFIXES:
        if fn.startswith(prefix):
            # Guard against short 'kl' matching unrelated Microsoft drivers
            if prefix == "kl" and "microsoft" in pub.lower():
                break
            return (cat, pub or def_pub, desc or def_desc, False)

    hay = f"{pub} {desc} {service_name}".lower()
    if "microsoft" in pub.lower() or "windows (r)" in hay or "microsoft corporation" in hay:
        return ("microsoft", pub or "Microsoft Corporation", desc or service_name, True)

    if any(tok in hay for tok in ("anti-cheat", "anticheat", "vanguard", "battleye", "easyanticheat", "faceit")):
        return ("anticheat", pub or "—", desc or service_name, False)
    if any(tok in hay for tok in ("kaspersky", "eset", "bitdefender", "malwarebytes", "avast", "norton", "antivirus")):
        return ("security", pub or "—", desc or service_name, False)
    if any(tok in hay for tok in ("winring", "rtcore", "hwinfo", "afterburner", "icue", "armoury", "inpout")):
        return ("hardware_oc", pub or "—", desc or service_name, False)
    if any(tok in hay for tok in ("wireguard", "wintun", "openvpn", "npcap", "vpn")):
        return ("network_vpn", pub or "—", desc or service_name, False)
    if any(tok in hay for tok in ("virtualbox", "vmware")):
        return ("virtualization", pub or "—", desc or service_name, False)

    svc_low = (service_name or "").strip().lower()
    fn_stem = Path(fn).stem.lower()
    if svc_low in _CORE_WINDOWS_INBOX_SERVICES or fn_stem in _CORE_WINDOWS_INBOX_SERVICES:
        return ("microsoft", pub or "Microsoft Corporation", desc or service_name, True)

    pub_low = pub.lower()
    if pub_low and any(tok in pub_low for tok in _HARDWARE_VENDOR_TOKENS):
        return ("driver_hw", pub, desc or service_name, False)

    # Drivers living under System32\drivers with no publisher string are usually inbox Microsoft
    if not pub and "windows\\system32\\drivers" in (file_path or "").lower():
        return ("microsoft", "Microsoft Corporation", desc or service_name, True)

    return ("third_party", pub or "—", desc or service_name, False)


def _read_service_registry(service_name: str) -> tuple[str, str, str]:
    """Return (ImagePath, StartType, DisplayName) from HKLM\\...\\Services\\<name>."""
    if winreg is None:
        return ("", "unknown", service_name)
    subkey = rf"SYSTEM\CurrentControlSet\Services\{service_name}"
    img_path = ""
    start_type = "unknown"
    disp_name = service_name
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
            try:
                val, _ = winreg.QueryValueEx(key, "ImagePath")
                img_path = str(val or "").strip()
            except OSError:
                pass
            try:
                sval, _ = winreg.QueryValueEx(key, "Start")
                start_type = _START_TYPE_MAP.get(int(sval), "unknown")
            except (OSError, ValueError, TypeError):
                pass
            try:
                dval, _ = winreg.QueryValueEx(key, "DisplayName")
                d_str = str(dval or "").strip()
                if d_str and not d_str.startswith("@"):
                    disp_name = d_str
            except OSError:
                pass
    except OSError:
        pass
    return (img_path, start_type, disp_name)


def _file_mtime_date(file_path: str) -> str:
    if not file_path:
        return ""
    try:
        st = os.stat(file_path)
        return datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d")
    except OSError:
        return ""


def _enumerate_active_driver_services() -> list[tuple[str, str]]:
    """Return list of (service_name, display_name) for active kernel drivers via advapi32."""
    if sys.platform != "win32":
        return []
    adv = ctypes.windll.advapi32
    adv.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    adv.OpenSCManagerW.restype = wintypes.HANDLE
    adv.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    adv.CloseServiceHandle.restype = wintypes.BOOL
    adv.EnumServicesStatusExW.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPCWSTR,
    ]
    adv.EnumServicesStatusExW.restype = wintypes.BOOL

    scm = adv.OpenSCManagerW(None, None, _SC_MANAGER_ENUMERATE_SERVICE)
    if not scm:
        return []
    try:
        bytes_needed = wintypes.DWORD(0)
        services_returned = wintypes.DWORD(0)
        resume_handle = wintypes.DWORD(0)
        # Initial probe to size buffer
        adv.EnumServicesStatusExW(
            scm,
            _SC_ENUM_PROCESS_INFO,
            _SERVICE_DRIVER,
            _SERVICE_ACTIVE,
            None,
            0,
            ctypes.byref(bytes_needed),
            ctypes.byref(services_returned),
            ctypes.byref(resume_handle),
            None,
        )
        buf_size = max(int(bytes_needed.value) + 4096, 65536)
        results: list[tuple[str, str]] = []
        for _ in range(3):
            buf = ctypes.create_string_buffer(buf_size)
            bytes_needed.value = 0
            services_returned.value = 0
            resume_handle.value = 0
            ok = adv.EnumServicesStatusExW(
                scm,
                _SC_ENUM_PROCESS_INFO,
                _SERVICE_DRIVER,
                _SERVICE_ACTIVE,
                buf,
                buf_size,
                ctypes.byref(bytes_needed),
                ctypes.byref(services_returned),
                ctypes.byref(resume_handle),
                None,
            )
            if ok:
                count = int(services_returned.value)
                arr = ctypes.cast(buf, ctypes.POINTER(_ENUM_SERVICE_STATUS_PROCESSW))
                for i in range(count):
                    s_name = (arr[i].lpServiceName or "").strip()
                    d_name = (arr[i].lpDisplayName or "").strip() or s_name
                    if s_name:
                        results.append((s_name, d_name))
                return results
            err = ctypes.GetLastError()
            if err == _ERROR_MORE_DATA and bytes_needed.value > 0:
                buf_size = int(bytes_needed.value) + 4096
                continue
            break
        return results
    finally:
        adv.CloseServiceHandle(scm)


def scan_running_kernel_drivers() -> list[KernelDriverInfo]:
    """Scan all currently running kernel-mode (.sys) drivers in read-only mode."""
    services = _enumerate_active_driver_services()
    if not services:
        return []
    uptime = get_system_uptime_seconds()
    sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
    results: list[KernelDriverInfo] = []
    for svc_name, scm_disp in services:
        raw_img, start_type, reg_disp = _read_service_registry(svc_name)
        file_path = resolve_driver_image_path(raw_img)
        if not file_path:
            candidate = os.path.normpath(os.path.join(sys_root, "System32", "drivers", f"{svc_name}.sys"))
            if os.path.isfile(candidate):
                file_path = candidate
        file_exists = bool(file_path and os.path.isfile(file_path))
        file_name = Path(file_path).name if file_path else f"{svc_name}.sys"
        pub, pe_desc = read_pe_version_info(file_path) if file_exists else ("", "")
        disp = reg_disp or scm_disp or svc_name
        cat, f_pub, f_desc, is_ms = classify_kernel_driver(
            file_name=file_name,
            publisher=pub,
            description=pe_desc or disp,
            service_name=svc_name,
            file_path=file_path,
        )
        risk_flag = _detect_risk_flag(file_path, f_pub, is_ms, file_exists)
        since_boot = start_type in ("boot", "system")
        results.append(
            KernelDriverInfo(
                service_name=svc_name,
                display_name=disp,
                file_name=file_name,
                file_path=file_path,
                start_type=start_type,
                category=cat,
                publisher=f_pub,
                description=f_desc,
                is_microsoft=is_ms,
                running_since_boot=since_boot,
                uptime_seconds=uptime if since_boot and uptime > 0 else None,
                file_modified=_file_mtime_date(file_path) if file_exists else "",
                risk_flag=risk_flag,
            )
        )
    results.sort(
        key=lambda d: (
            -1 if d.risk_flag in ("unusual_path", "missing_file") else CATEGORY_ORDER.get(d.category, 9),
            d.file_name.lower(),
        )
    )
    return results


def generate_demo_kernel_drivers() -> list[KernelDriverInfo]:
    """Return realistic sample Ring 0 kernel drivers for Demo Mode."""
    uptime = 12_900  # 3h 35m
    return [
        KernelDriverInfo(
            service_name="vgk",
            display_name="Riot Vanguard",
            file_name="vgk.sys",
            file_path=r"C:\Program Files\Riot Vanguard\vgk.sys",
            start_type="system",
            category="anticheat",
            publisher="Riot Games, Inc.",
            description="Riot Vanguard Kernel Anti-Cheat",
            is_microsoft=False,
            running_since_boot=True,
            uptime_seconds=uptime,
            file_modified="2026-12-10",
        ),
        KernelDriverInfo(
            service_name="RTCore64",
            display_name="RTCore64",
            file_name="RTCore64.sys",
            file_path=r"C:\Program Files (x86)\MSI Afterburner\RTCore64.sys",
            start_type="manual",
            category="hardware_oc",
            publisher="MSI / Guru3D",
            description="MSI Afterburner / RivaTuner Kernel Driver",
            is_microsoft=False,
            running_since_boot=False,
            uptime_seconds=None,
            file_modified="2025-11-18",
        ),
        KernelDriverInfo(
            service_name="CorsairLLAccess64",
            display_name="Corsair LLAccess",
            file_name="CorsairLLAccess64.sys",
            file_path=r"C:\Program Files\Corsair\Corsair iCUE5 Software\CorsairLLAccess64.sys",
            start_type="auto",
            category="hardware_oc",
            publisher="Corsair Memory, Inc.",
            description="Corsair iCUE Low-Level Sensor Driver",
            is_microsoft=False,
            running_since_boot=False,
            uptime_seconds=None,
            file_modified="2026-06-02",
        ),
        KernelDriverInfo(
            service_name="klif",
            display_name="Kaspersky System Interceptor",
            file_name="klif.sys",
            file_path=r"C:\Windows\System32\drivers\klif.sys",
            start_type="system",
            category="security",
            publisher="AO Kaspersky Lab",
            description="Kaspersky Interceptor Kernel Driver",
            is_microsoft=False,
            running_since_boot=True,
            uptime_seconds=uptime,
            file_modified="2026-11-28",
        ),
        KernelDriverInfo(
            service_name="wintun",
            display_name="Wintun Userspace Tunnel",
            file_name="wintun.sys",
            file_path=r"C:\Windows\System32\drivers\wintun.sys",
            start_type="manual",
            category="network_vpn",
            publisher="WireGuard LLC",
            description="Wintun Virtual Network Adapter",
            is_microsoft=False,
            running_since_boot=False,
            uptime_seconds=None,
            file_modified="2026-04-14",
        ),
        KernelDriverInfo(
            service_name="nvlddmkm",
            display_name="NVIDIA Display Driver",
            file_name="nvlddmkm.sys",
            file_path=r"C:\Windows\System32\DriverStore\FileRepository\nv_dispi.inf_amd64_demo\nvlddmkm.sys",
            start_type="manual",
            category="driver_hw",
            publisher="NVIDIA Corporation",
            description="NVIDIA Display Kernel Driver",
            is_microsoft=False,
            running_since_boot=False,
            uptime_seconds=None,
            file_modified="2026-12-05",
        ),
        KernelDriverInfo(
            service_name="Ntfs",
            display_name="NTFS File System Driver",
            file_name="ntfs.sys",
            file_path=r"C:\Windows\System32\drivers\ntfs.sys",
            start_type="boot",
            category="microsoft",
            publisher="Microsoft Corporation",
            description="NT File System Driver",
            is_microsoft=True,
            running_since_boot=True,
            uptime_seconds=uptime,
            file_modified="2026-10-15",
        ),
        KernelDriverInfo(
            service_name="DXGKrnl",
            display_name="LDDM Graphics Subsystem",
            file_name="dxgkrnl.sys",
            file_path=r"C:\Windows\System32\drivers\dxgkrnl.sys",
            start_type="boot",
            category="microsoft",
            publisher="Microsoft Corporation",
            description="DirectX Graphics Kernel",
            is_microsoft=True,
            running_since_boot=True,
            uptime_seconds=uptime,
            file_modified="2026-10-15",
        ),
    ]


class KernelDriversScanWorker(QThread):
    """Background worker enumerating running Ring 0 kernel drivers."""

    finished_ok = pyqtSignal(list)

    def __init__(self, demo_mode: bool = False, parent=None) -> None:
        super().__init__(parent)
        self._demo = bool(demo_mode)

    def run(self) -> None:
        try:
            drivers = generate_demo_kernel_drivers() if self._demo else scan_running_kernel_drivers()
        except Exception:
            drivers = []
        self.finished_ok.emit(drivers)
