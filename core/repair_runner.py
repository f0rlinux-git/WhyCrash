"""Curated safe diagnostic & guided repair command runner (zero shell=True)."""

from __future__ import annotations

import codecs
import ctypes
import os
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from PyQt6.QtCore import QThread, pyqtSignal

from .utils import subprocess_flags


@dataclass(slots=True)
class RepairAction:
    action_id: str
    safety: str  # "readonly" | "repair"
    requires_admin: bool
    command_display: str
    title: dict[str, str]
    description: dict[str, str]
    confirm_warning: dict[str, str]
    generates_html_report: bool = False
    launches_external_ui: bool = False


REPAIR_ACTIONS: list[RepairAction] = [
    RepairAction(
        action_id="dism_check",
        safety="readonly",
        requires_admin=True,
        command_display="DISM /Online /Cleanup-Image /CheckHealth",
        title={
            "en": "DISM Component Store Check",
            "tr": "DISM Bileşen Deposu Kontrolü",
            "es": "Comprobación del almacén de componentes DISM",
        },
        description={
            "en": "Checks whether the Windows component store is flagged as corrupted (fast, read-only).",
            "tr": "Windows bileşen deposunun bozuk olarak işaretlenip işaretlenmediğini kontrol eder (hızlı, salt-okunur).",
            "es": "Comprueba si el almacén de componentes de Windows está marcado como dañado (rápido, solo lectura).",
        },
        confirm_warning={
            "en": "Read-only check; no files will be modified.",
            "tr": "Salt-okunur kontroldür; hiçbir dosya değiştirilmez.",
            "es": "Comprobación de solo lectura; no se modificará ningún archivo.",
        },
    ),
    RepairAction(
        action_id="sfc_verify",
        safety="readonly",
        requires_admin=True,
        command_display="sfc /verifyonly",
        title={
            "en": "System File Integrity Verify",
            "tr": "Sistem Dosyası Bütünlük Doğrulaması",
            "es": "Verificación de integridad de archivos del sistema",
        },
        description={
            "en": "Scans protected Windows system files and reports violations without modifying them.",
            "tr": "Korumalı Windows sistem dosyalarını tarar ve değişiklik yapmadan bozulmaları raporlar.",
            "es": "Analiza archivos protegidos del sistema Windows e informa errores sin modificarlos.",
        },
        confirm_warning={
            "en": "Read-only scan; no files will be modified.",
            "tr": "Salt-okunur taramadır; hiçbir dosya değiştirilmez.",
            "es": "Análisis de solo lectura; no se modificará ningún archivo.",
        },
    ),
    RepairAction(
        action_id="chkdsk_scan",
        safety="readonly",
        requires_admin=True,
        command_display="chkdsk C: /scan",
        title={
            "en": "Online Disk Scan",
            "tr": "Çevrimiçi Disk Taraması",
            "es": "Análisis de disco en línea",
        },
        description={
            "en": "Runs an online NTFS file system check on the selected drive without rebooting (Windows drive recommended).",
            "tr": "Yeniden başlatma gerektirmeden seçili diskte çevrimiçi NTFS dosya sistemi kontrolü yapar (Windows diski önerilir).",
            "es": "Ejecuta una comprobación NTFS en línea en la unidad seleccionada sin reiniciar (se recomienda la unidad de Windows).",
        },
        confirm_warning={
            "en": "Online read-only scan on the selected drive; no reboot required.",
            "tr": "Seçili diskte çevrimiçi taramadır; yeniden başlatma gerekmez.",
            "es": "Análisis en línea en la unidad seleccionada; no requiere reinicio.",
        },
    ),
    RepairAction(
        action_id="sleepstudy",
        safety="readonly",
        requires_admin=True,
        command_display="powercfg /sleepstudy /output <temp>\\whycrash_sleepstudy.html",
        title={
            "en": "Generate Sleep & Wake Study",
            "tr": "Uyku ve Uyanma Raporu Oluştur",
            "es": "Generar informe de suspensión y reactivación",
        },
        description={
            "en": "Creates an HTML report of Modern Standby / sleep transitions to diagnose wake crashes.",
            "tr": "Uyanma çökmelerini teşhis etmek için Modern Standby / uyku geçişlerinin HTML raporunu üretir.",
            "es": "Genera un informe HTML de transiciones de suspensión para diagnosticar fallos al reactivar.",
        },
        confirm_warning={
            "en": "Generates a local HTML diagnostic report in your temp folder.",
            "tr": "Geçici klasörde yerel bir HTML teşhis raporu oluşturur.",
            "es": "Genera un informe HTML de diagnóstico en la carpeta temporal.",
        },
        generates_html_report=True,
    ),
    RepairAction(
        action_id="batteryreport",
        safety="readonly",
        requires_admin=False,
        command_display="powercfg /batteryreport /output <temp>\\whycrash_batteryreport.html",
        title={
            "en": "Generate Battery Health Report",
            "tr": "Pil Sağlığı Raporu Oluştur",
            "es": "Generar informe de salud de la batería",
        },
        description={
            "en": "Exports battery design vs. full charge capacity and power history to HTML.",
            "tr": "Pil tasarım/tam şarj kapasitesini ve güç geçmişini HTML raporu olarak dışa aktarır.",
            "es": "Exporta la capacidad de diseño frente a la carga completa y el historial en HTML.",
        },
        confirm_warning={
            "en": "Generates a local HTML battery report in your temp folder.",
            "tr": "Geçici klasörde yerel bir HTML pil raporu oluşturur.",
            "es": "Genera un informe HTML de batería en la carpeta temporal.",
        },
        generates_html_report=True,
    ),
    RepairAction(
        action_id="sfc_scannow",
        safety="repair",
        requires_admin=True,
        command_display="sfc /scannow",
        title={
            "en": "Repair System Files (SFC)",
            "tr": "Sistem Dosyalarını Onar (SFC)",
            "es": "Reparar archivos del sistema (SFC)",
        },
        description={
            "en": "Scans and automatically replaces corrupted protected Windows system files.",
            "tr": "Bozuk korumalı Windows sistem dosyalarını tarar ve otomatik olarak onarır.",
            "es": "Analiza y reemplaza automáticamente archivos protegidos de Windows dañados.",
        },
        confirm_warning={
            "en": "This will modify and replace corrupted Windows system files using cached originals. It may take several minutes.",
            "tr": "Bu işlem bozuk Windows sistem dosyalarını önbellekteki orijinalleriyle değiştirip onaracaktır. Birkaç dakika sürebilir.",
            "es": "Esto modificará y reemplazará archivos dañados del sistema Windows con copias originales. Puede tardar varios minutos.",
        },
    ),
    RepairAction(
        action_id="dism_restore",
        safety="repair",
        requires_admin=True,
        command_display="DISM /Online /Cleanup-Image /RestoreHealth",
        title={
            "en": "Repair Windows Image (DISM)",
            "tr": "Windows İmajını Onar (DISM)",
            "es": "Reparar imagen de Windows (DISM)",
        },
        description={
            "en": "Downloads clean replacement files via Windows Update to repair the component store.",
            "tr": "Bileşen deposunu onarmak için Windows Update üzerinden temiz dosyalar indirir.",
            "es": "Descarga archivos limpios mediante Windows Update para reparar el almacén de componentes.",
        },
        confirm_warning={
            "en": "This modifies the Windows component store and may use internet bandwidth to fetch clean files. It can take 5-15 minutes.",
            "tr": "Bu işlem Windows bileşen deposunu değiştirir ve temiz dosyalar için internet kullanabilir. 5-15 dakika sürebilir.",
            "es": "Esto modifica el almacén de componentes de Windows y puede usar internet. Puede tardar entre 5 y 15 minutos.",
        },
    ),
    RepairAction(
        action_id="flush_dns",
        safety="repair",
        requires_admin=False,
        command_display="ipconfig /flushdns",
        title={
            "en": "Flush DNS Resolver Cache",
            "tr": "DNS Önbelleğini Temizle",
            "es": "Vaciar caché DNS",
        },
        description={
            "en": "Clears stale DNS records that can cause intermittent network or update timeouts.",
            "tr": "Aralıklı ağ veya güncelleme zaman aşımına neden olabilen eski DNS kayıtlarını temizler.",
            "es": "Limpia registros DNS obsoletos que causan tiempos de espera de red o actualizaciones.",
        },
        confirm_warning={
            "en": "This clears the local DNS cache. Active connections remain intact.",
            "tr": "Yerel DNS önbelleği temizlenir. Aktif bağlantılar korunur.",
            "es": "Esto vacía la caché DNS local. Las conexiones activas no se interrumpen.",
        },
    ),
    RepairAction(
        action_id="mdsched",
        safety="repair",
        requires_admin=False,
        command_display="mdsched.exe",
        title={
            "en": "Windows Memory Diagnostic",
            "tr": "Windows Bellek Tanılama",
            "es": "Diagnóstico de memoria de Windows",
        },
        description={
            "en": "Opens the built-in Windows tool to schedule a RAM hardware check on reboot.",
            "tr": "Yeniden başlatmada RAM donanım testi planlamak için yerleşik Windows aracını açar.",
            "es": "Abre la herramienta integrada de Windows para probar la RAM al reiniciar.",
        },
        confirm_warning={
            "en": "This launches Windows Memory Diagnostic (mdsched.exe). No reboot happens unless you choose it in that window.",
            "tr": "Windows Bellek Tanılama (mdsched.exe) açılır. Siz seçmedikçe sistem yeniden başlatılmaz.",
            "es": "Se abrirá el Diagnóstico de memoria de Windows (mdsched.exe). No reiniciará sin tu confirmación.",
        },
        launches_external_ui=True,
    ),
]


def get_repair_action(action_id: str) -> RepairAction | None:
    for act in REPAIR_ACTIONS:
        if act.action_id == action_id:
            return act
    return None


def _valid_action_ids(ids: list[str]) -> list[str]:
    known = {a.action_id for a in REPAIR_ACTIONS}
    out: list[str] = []
    for aid in ids:
        if aid in known and aid not in out:
            out.append(aid)
        if len(out) >= 2:
            break
    return out


def recommend_actions_for_finding(finding) -> list[str]:
    """Return up to 2 relevant toolbox action_ids for a DiagnosticFinding."""
    prov = (finding.group.provider or "").lower()
    eid = int(finding.group.event_id or 0)
    msg = (finding.group.sample_message or "").lower()
    bug = (finding.bugcheck_code or "").upper()
    blob = f"{prov} {msg}"

    if any(k in blob for k in ("ntfs", "stornvme", "volsnap", "disk")) and (
        eid in (7, 51, 55, 129, 153) or any(k in prov for k in ("disk", "ntfs", "stornvme", "volsnap"))
    ):
        return _valid_action_ids(["chkdsk_scan", "sfc_verify"])
    if "kernel-power" in prov or eid in (41, 6008) or "power-troubleshooter" in prov:
        return _valid_action_ids(["sleepstudy", "sfc_verify"])
    if "whea" in prov or bug in {"0X0000001A", "0X0000004E", "0X00000050", "0X00000124"}:
        return _valid_action_ids(["mdsched", "dism_check"])
    if (
        any(k in prov for k in ("windowsupdateclient", "cbs", "servicing", "trustedinstaller"))
        or "0x8007" in msg
        or "0x800f" in msg
    ):
        return _valid_action_ids(["dism_check", "sfc_verify"])
    if any(k in prov for k in ("dns-client", "ndis", "netwtw", "tcpip", "wlan")):
        return _valid_action_ids(["flush_dns"])
    return []


def recommend_actions_for_dump(dump_finding) -> list[str]:
    """Return up to 2 relevant toolbox action_ids for a DumpFinding."""
    code = (dump_finding.dump.bugcheck_code or "").upper()
    drv = (dump_finding.dump.suspected_driver or "").lower()
    if code in {"0X00000024", "0X0000007A", "0X0000007B", "0X00000154"} or "stornvme" in drv or "ntfs" in drv:
        return _valid_action_ids(["chkdsk_scan", "sfc_verify"])
    if code in {"0X0000009F", "0X0000019C"}:
        return _valid_action_ids(["sleepstudy", "sfc_verify"])
    if code in {"0X0000001A", "0X0000004E", "0X00000050", "0X00000124"}:
        return _valid_action_ids(["mdsched", "dism_check"])
    if code in {"0X0000003B", "0X000000EF", "0X00000109", "0X00000139"}:
        return _valid_action_ids(["dism_check", "sfc_verify"])
    if any(k in drv for k in ("netwtw", "rt640", "rtwlan", "e1d", "e2f")):
        return _valid_action_ids(["flush_dns"])
    return []


def recommend_actions_for_incident(incident) -> list[str]:
    """Return up to 2 relevant toolbox action_ids for a CorrelatedIncident."""
    iid = (incident.incident_id or "").lower()
    if iid == "storage_stack":
        return _valid_action_ids(["chkdsk_scan", "sfc_verify"])
    if iid == "kernel_power_crash":
        return _valid_action_ids(["sleepstudy", "sfc_verify"])
    if iid == "whea_hardware":
        return _valid_action_ids(["mdsched", "dism_check"])
    if iid in {"network_stack", "wifi_intel", "net_realtek"}:
        return _valid_action_ids(["flush_dns"])
    if iid in {"gpu_nvidia", "gpu_amd", "gpu_intel", "gpu_watchdog"}:
        return _valid_action_ids(["sfc_verify", "dism_check"])
    return []


def sanitize_drive_letter(drive_letter: str | None) -> str:
    """Normalize a drive letter to a single uppercase ASCII letter, defaulting to system drive."""
    if drive_letter:
        cleaned = str(drive_letter).strip().rstrip(":\\/")
        if len(cleaned) == 1 and cleaned.isascii() and cleaned.isalpha():
            return cleaned.upper()
    sys_drv = (os.environ.get("SystemDrive") or "C:").strip().rstrip(":\\/")
    if len(sys_drv) == 1 and sys_drv.isascii() and sys_drv.isalpha():
        return sys_drv.upper()
    return "C"


def list_local_drives() -> list[tuple[str, str, bool]]:
    """Return fixed local NTFS/ReFS drives as (letter, label, is_system), system drive first."""
    sys_letter = sanitize_drive_letter(os.environ.get("SystemDrive"))
    if os.name != "nt":
        return [(sys_letter, "", True)]
    drives: list[tuple[str, str, bool]] = []
    try:
        k32 = ctypes.windll.kernel32
        mask = int(k32.GetLogicalDrives())
        for i in range(26):
            if not (mask & (1 << i)):
                continue
            ltr = chr(65 + i)
            root = f"{ltr}:\\"
            if int(k32.GetDriveTypeW(root)) != 3:  # DRIVE_FIXED
                continue
            vol_buf = ctypes.create_unicode_buffer(261)
            fs_buf = ctypes.create_unicode_buffer(261)
            ok = k32.GetVolumeInformationW(root, vol_buf, 261, None, None, None, fs_buf, 261)
            label = vol_buf.value.strip() if ok else ""
            fs_name = fs_buf.value.strip().upper() if ok else ""
            if fs_name not in ("", "NTFS", "REFS"):
                continue
            drives.append((ltr, label, ltr == sys_letter))
    except Exception:
        pass
    if not drives:
        return [(sys_letter, "", True)]
    drives.sort(key=lambda item: (0 if item[2] else 1, item[0]))
    return drives


def build_command_args(action_id: str, drive_letter: str = "C") -> tuple[list[str], Path | None]:
    """Return a safe argv list (no shell=True) and optional generated HTML report path."""
    tmp = Path(tempfile.gettempdir())
    if action_id == "dism_check":
        return ["DISM", "/Online", "/Cleanup-Image", "/CheckHealth"], None
    if action_id == "sfc_verify":
        return ["sfc", "/verifyonly"], None
    if action_id == "chkdsk_scan":
        dl = sanitize_drive_letter(drive_letter)
        return ["chkdsk", f"{dl}:", "/scan"], None
    if action_id == "sleepstudy":
        out = tmp / "whycrash_sleepstudy.html"
        return ["powercfg", "/sleepstudy", "/output", str(out)], out
    if action_id == "batteryreport":
        out = tmp / "whycrash_batteryreport.html"
        return ["powercfg", "/batteryreport", "/output", str(out)], out
    if action_id == "sfc_scannow":
        return ["sfc", "/scannow"], None
    if action_id == "dism_restore":
        return ["DISM", "/Online", "/Cleanup-Image", "/RestoreHealth"], None
    if action_id == "flush_dns":
        return ["ipconfig", "/flushdns"], None
    if action_id == "mdsched":
        return ["mdsched.exe"], None
    raise ValueError(f"Unknown repair action: {action_id}")


def build_chkdsk_fallback_args(drive_letter: str = "C") -> list[str]:
    """Return PowerShell Storage WMI fallback command when chkdsk.exe is blocked."""
    dl = sanitize_drive_letter(drive_letter)
    return [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        "$ErrorActionPreference = 'Stop'; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        f"$r = Repair-Volume -DriveLetter {dl} -Scan; "
        f"Write-Output ('Repair-Volume ({dl}: -Scan): ' + ($r -join ', '))",
    ]


_CHKDSK_FALLBACK_NOTICE: dict[str, tuple[str, ...]] = {
    "en": (
        "[!] chkdsk.exe was blocked at launch ([WinError 5] Access is denied).",
        "    This is usually caused by kernel-level security/anti-cheat software (e.g. Riot Vanguard, Kaspersky), not BitLocker.",
        "    Switching to built-in Windows Storage API: Repair-Volume -DriveLetter {drive} -Scan",
    ),
    "tr": (
        "[!] chkdsk.exe başlatılırken engellendi ([WinError 5] Erişim engellendi).",
        "    Bu genellikle BitLocker kaynaklı değil; çekirdek düzeyindeki güvenlik/anti-cheat yazılımlarından (ör. Riot Vanguard, Kaspersky) kaynaklanır.",
        "    Yerleşik Windows Depolama API'sine geçiliyor: Repair-Volume -DriveLetter {drive} -Scan",
    ),
    "es": (
        "[!] chkdsk.exe fue bloqueado al iniciarse ([WinError 5] Acceso denegado).",
        "    Esto suele deberse a software de seguridad o anti-cheat a nivel de kernel (p. ej. Riot Vanguard, Kaspersky), no a BitLocker.",
        "    Cambiando a la API integrada de almacenamiento de Windows: Repair-Volume -DriveLetter {drive} -Scan",
    ),
}


def _decode_console_bytes(raw: bytes) -> str:
    """Decode Windows console bytes safely (handling sfc.exe UTF-16-LE NUL bytes)."""
    if not raw:
        return ""
    if b"\x00" in raw:
        try:
            text = raw.decode("utf-16-le", errors="replace")
            return text.replace("\x00", "")
        except Exception:
            return raw.replace(b"\x00", b"").decode("utf-8", errors="replace")
    for enc in ("utf-8", "oem", "cp857", "cp1254", "cp1252"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


class _ConsoleStreamDecoder:
    """Incremental stdout decoder supporting UTF-16-LE (sfc.exe) and \\r progress updates."""

    def __init__(self, force_utf16: bool = False) -> None:
        self._mode: str | None = "utf-16-le" if force_utf16 else None
        self._utf16_dec = codecs.getincrementaldecoder("utf-16-le")(errors="replace")
        self._bom_stripped = False
        self._text_buf = ""
        self._byte_buf = bytearray()
        self._last_emitted = ""

    def _emit(self, line: str, out: list[str]) -> None:
        cleaned = line.rstrip("\r\n")
        if not cleaned.strip():
            return
        if cleaned == self._last_emitted:
            return
        self._last_emitted = cleaned
        out.append(cleaned)

    def _drain_text_buf(self, final: bool = False) -> list[str]:
        out: list[str] = []
        buf = self._text_buf.replace("\r\n", "\n")
        start = 0
        n = len(buf)
        i = 0
        while i < n:
            ch = buf[i]
            if ch == "\n":
                self._emit(buf[start:i], out)
                start = i + 1
            elif ch == "\r" and (final or i < n - 1):
                self._emit(buf[start:i], out)
                start = i + 1
            i += 1
        rem = buf[start:]
        if final:
            if rem:
                self._emit(rem, out)
            self._text_buf = ""
        else:
            self._text_buf = rem
        return out

    def _drain_byte_buf(self, final: bool = False) -> list[str]:
        out: list[str] = []
        buf = bytes(self._byte_buf).replace(b"\r\n", b"\n")
        start = 0
        n = len(buf)
        i = 0
        while i < n:
            b = buf[i]
            if b == 0x0A:
                self._emit(_decode_console_bytes(buf[start:i]), out)
                start = i + 1
            elif b == 0x0D and (final or i < n - 1):
                self._emit(_decode_console_bytes(buf[start:i]), out)
                start = i + 1
            i += 1
        rem = buf[start:]
        if final:
            if rem:
                self._emit(_decode_console_bytes(rem), out)
            self._byte_buf.clear()
        else:
            self._byte_buf = bytearray(rem)
        return out

    def feed(self, chunk: bytes) -> list[str]:
        if not chunk:
            return []
        if self._mode is None:
            if chunk.startswith(b"\xff\xfe") or (len(chunk) >= 2 and b"\x00" in chunk):
                self._mode = "utf-16-le"
            else:
                self._mode = "byte"

        if self._mode == "utf-16-le":
            decoded = self._utf16_dec.decode(chunk, final=False)
            if not self._bom_stripped and decoded:
                if decoded.startswith("\ufeff"):
                    decoded = decoded[1:]
                self._bom_stripped = True
            if decoded:
                self._text_buf += decoded
            return self._drain_text_buf(final=False)

        self._byte_buf.extend(chunk)
        return self._drain_byte_buf(final=False)

    def flush(self) -> list[str]:
        if self._mode == "utf-16-le":
            tail = self._utf16_dec.decode(b"", final=True)
            if not self._bom_stripped and tail:
                if tail.startswith("\ufeff"):
                    tail = tail[1:]
                self._bom_stripped = True
            if tail:
                self._text_buf += tail
            return self._drain_text_buf(final=True)
        return self._drain_byte_buf(final=True)


class RepairCommandWorker(QThread):
    """Streams output from a curated diagnostic/repair command off the UI thread."""

    output_line = pyqtSignal(str)
    finished_command = pyqtSignal(bool, int, str)  # (ok, return_code, detail_or_html_path)

    def __init__(
        self,
        action_id: str,
        demo_mode: bool = False,
        lang: str = "en",
        drive_letter: str = "C",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.action_id = action_id
        self.demo_mode = demo_mode
        self.lang = lang if lang in ("en", "tr", "es") else "en"
        self.drive_letter = sanitize_drive_letter(drive_letter)
        self._cancelled = False
        self._proc: subprocess.Popen | None = None

    def cancel(self) -> None:
        self._cancelled = True
        proc = self._proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass

    def _run_demo(self, action: RepairAction) -> None:
        args, report_path = build_command_args(action.action_id, drive_letter=self.drive_letter)
        sample_lines = [
            f"[DEMO] > {' '.join(args)}",
            "[DEMO] Simulating diagnostic execution (no system commands were run).",
            "[DEMO] Checking subsystem status... 100%",
        ]
        if action.action_id in ("dism_check", "dism_restore"):
            sample_lines.append("[DEMO] No component store corruption detected.")
        elif action.action_id in ("sfc_verify", "sfc_scannow"):
            sample_lines.append("[DEMO] Windows Resource Protection did not find any integrity violations.")
        elif action.action_id == "chkdsk_scan":
            sample_lines.append("[DEMO] Windows has scanned the file system and found no problems.")
        elif action.action_id == "flush_dns":
            sample_lines.append("[DEMO] Successfully flushed the DNS Resolver Cache.")
        elif action.action_id == "mdsched":
            sample_lines.append("[DEMO] Would launch Windows Memory Diagnostic (mdsched.exe).")
        elif report_path is not None:
            sample_lines.append(f"[DEMO] Would generate HTML report at: {report_path}")

        for line in sample_lines:
            if self._cancelled:
                self.finished_command.emit(False, -1, "cancelled")
                return
            self.output_line.emit(line)
            time.sleep(0.08)

        self.finished_command.emit(True, 0, "")

    def _run_process(self, args: list[str], force_utf16: bool = False) -> int:
        try:
            self._proc = subprocess.Popen(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                creationflags=subprocess_flags(),
            )
            assert self._proc.stdout is not None
            decoder = _ConsoleStreamDecoder(force_utf16=force_utf16)
            read_fn = getattr(self._proc.stdout, "read1", self._proc.stdout.read)
            while True:
                chunk = read_fn(4096)
                if not chunk:
                    break
                if self._cancelled:
                    self._proc.terminate()
                    break
                for line in decoder.feed(chunk):
                    self.output_line.emit(line)
            if not self._cancelled:
                for line in decoder.flush():
                    self.output_line.emit(line)
            return self._proc.wait(timeout=10)
        finally:
            self._proc = None

    def run(self) -> None:
        action = get_repair_action(self.action_id)
        if action is None:
            self.finished_command.emit(False, -1, f"Unknown action: {self.action_id}")
            return

        if self.demo_mode:
            self._run_demo(action)
            return

        try:
            args, report_path = build_command_args(action.action_id, drive_letter=self.drive_letter)
        except Exception as exc:
            self.finished_command.emit(False, -1, str(exc))
            return

        if action.launches_external_ui:
            try:
                subprocess.Popen(args, creationflags=subprocess_flags() if os.name == "nt" else 0)
                self.output_line.emit(f"Launched: {' '.join(args)}")
                self.finished_command.emit(True, 0, "")
            except Exception as exc:
                self.output_line.emit(f"Error: {exc}")
                self.finished_command.emit(False, -1, str(exc))
            return

        force_utf16 = action.action_id in ("sfc_verify", "sfc_scannow")
        self.output_line.emit(f"> {' '.join(args)}")
        try:
            rc = self._run_process(args, force_utf16=force_utf16)
        except PermissionError as exc:
            if action.action_id == "chkdsk_scan" and not self._cancelled:
                for notice in _CHKDSK_FALLBACK_NOTICE.get(self.lang, _CHKDSK_FALLBACK_NOTICE["en"]):
                    self.output_line.emit(notice.format(drive=self.drive_letter))
                self.output_line.emit(f"> Repair-Volume -DriveLetter {self.drive_letter} -Scan")
                try:
                    rc = self._run_process(
                        build_chkdsk_fallback_args(self.drive_letter),
                        force_utf16=False,
                    )
                except Exception as fb_exc:
                    self.output_line.emit(f"Error: {fb_exc}")
                    self.finished_command.emit(False, -1, str(fb_exc))
                    return
                if self._cancelled:
                    self.finished_command.emit(False, rc, "cancelled")
                    return
                self.finished_command.emit(rc == 0, rc, "")
                return
            self.output_line.emit(f"Error: {exc}")
            self.finished_command.emit(False, -1, str(exc))
            return
        except Exception as exc:
            self.output_line.emit(f"Error: {exc}")
            self.finished_command.emit(False, -1, str(exc))
            return

        if self._cancelled:
            self.finished_command.emit(False, rc, "cancelled")
            return
        detail = str(report_path) if (rc == 0 and report_path is not None and report_path.exists()) else ""
        if detail:
            self.output_line.emit(f"Report saved: {detail}")
        self.finished_command.emit(rc == 0, rc, detail)
