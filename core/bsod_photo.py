"""Local Windows OCR BSOD photo analyzer (zero extra dependencies)."""

from __future__ import annotations

import base64
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from PyQt6.QtCore import QThread, pyqtSignal
from PyQt6.QtGui import QImage

from .analyzer import KnowledgeBase
from .dump_scanner import BUGCHECK_NAMES
from .utils import subprocess_flags

SUPPORTED_IMAGE_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".jfif", ".bmp", ".webp", ".tif", ".tiff"})

_TR_ASCII_MAP = str.maketrans({
    "İ": "I",
    "I": "I",
    "ı": "i",
    "Ş": "S",
    "ş": "s",
    "Ğ": "G",
    "ğ": "g",
    "Ü": "U",
    "ü": "u",
    "Ö": "O",
    "ö": "o",
    "Ç": "C",
    "ç": "c",
})

_HEX_CODE_RE = re.compile(r"\b(0[xX][0-9a-fA-F]{1,8})\b")
_WHAT_FAILED_RE = re.compile(
    r"(?:what\s*failed|failed|ba[sş]ar[iı]s[iı]z\s*olan|hatal[iı]\s*(?:dosya|s[uü]r[uü]c[uü]))\s*[:\-]?\s*([A-Za-z0-9_\-]{2,48}\.(?:sys|dll|exe))",
    re.IGNORECASE,
)
_DRIVER_TOKEN_RE = re.compile(r"\b([A-Za-z0-9_\-]{2,40}\.(?:sys|dll))\b", re.IGNORECASE)

_PS_OCR_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics.Imaging,ContentType=WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine,Windows.Foundation,ContentType=WindowsRuntime]

$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]

function Await($WinRtTask, $ResultType) {
    $netTask = $asTaskGeneric.MakeGenericMethod($ResultType).Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    $netTask.Result
}

$imgPath = $env:WHYCRASH_OCR_IMG
$file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($imgPath)) ([Windows.Storage.StorageFile])
$stream = Await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bitmap = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if (-not $engine) {
    $langs = [Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages
    if ($langs.Count -gt 0) {
        $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($langs[0])
    }
}
if (-not $engine) {
    throw 'No Windows OCR language packs are installed.'
}
$result = Await ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
$lines = $result.Lines | ForEach-Object { $_.Text }
Write-Output ($lines -join [Environment]::NewLine)
"""


@dataclass(slots=True)
class BSODPhotoAnalysis:
    image_path: str
    ocr_text: str = ""
    stop_code_hex: str = ""
    stop_code_name: str = ""
    failed_driver: str = ""
    kb_entry: dict | None = None
    ocr_error: str = ""


def _normalize_ascii_upper(text: str) -> str:
    return text.translate(_TR_ASCII_MAP).upper()


def _collapse_token(text: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "", _normalize_ascii_upper(text))


def run_windows_ocr(image_path: Path, timeout: int = 20) -> tuple[bool, str, str]:
    """Run native Windows.Media.Ocr on an image file without any third-party packages."""
    if os.name != "nt":
        return False, "", "Native Windows OCR is only available on Windows."
    if not image_path.exists():
        return False, "", f"Image file not found: {image_path}"

    temp_png: Path | None = None
    target_path = image_path
    try:
        if image_path.suffix.lower() in {".webp", ".jfif", ".tif", ".tiff"}:
            img = QImage(str(image_path))
            if img.isNull():
                return False, "", f"Could not decode image: {image_path.name}"
            fd, tmp_name = tempfile.mkstemp(prefix="whycrash_ocr_", suffix=".png")
            os.close(fd)
            temp_png = Path(tmp_name)
            if not img.save(str(temp_png), "PNG"):
                return False, "", f"Could not convert image to PNG: {image_path.name}"
            target_path = temp_png

        encoded = base64.b64encode(_PS_OCR_SCRIPT.encode("utf-16-le")).decode("ascii")
        env = os.environ.copy()
        env["WHYCRASH_OCR_IMG"] = str(target_path.resolve())

        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                encoded,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=timeout,
            creationflags=subprocess_flags(),
        )
        if proc.returncode != 0:
            err_msg = (proc.stderr or proc.stdout or f"Exit code {proc.returncode}").strip()
            return False, "", err_msg[:400]
        return True, (proc.stdout or "").strip(), ""
    except subprocess.TimeoutExpired:
        return False, "", f"Windows OCR timed out after {timeout}s."
    except Exception as exc:
        return False, "", str(exc)
    finally:
        if temp_png is not None and temp_png.exists():
            try:
                temp_png.unlink()
            except OSError:
                pass


def parse_bsod_ocr_text(text: str, kb: KnowledgeBase) -> tuple[str, str, str, dict | None]:
    """Extract (stop_code_hex, stop_code_name, failed_driver, kb_entry) from noisy BSOD OCR text."""
    raw = text or ""
    if not raw.strip():
        return "", "", "", None

    norm_upper = _normalize_ascii_upper(raw)
    collapsed = _collapse_token(raw)

    stop_hex = ""
    stop_name = ""

    # 1. Match symbolic BSOD names (tolerating spaces/hyphens/Turkish İ->I OCR quirks)
    # Match longest names first so DRIVER_IRQL_NOT_LESS_OR_EQUAL beats IRQL_NOT_LESS_OR_EQUAL
    for code_hex, sym_name in sorted(BUGCHECK_NAMES.items(), key=lambda item: len(item[1]), reverse=True):
        sym_collapsed = _collapse_token(sym_name)
        if sym_collapsed and sym_collapsed in collapsed:
            stop_hex = code_hex
            stop_name = sym_name
            break

    # 2. Match explicit hex code if symbolic name wasn't found (or fill missing hex)
    if not stop_hex:
        for match in _HEX_CODE_RE.finditer(norm_upper):
            val_str = match.group(1)
            try:
                val = int(val_str, 16)
            except ValueError:
                continue
            if 0 < val <= 0xFFFF:
                cand_hex = f"0x{val:08X}"
                stop_hex = cand_hex
                stop_name = BUGCHECK_NAMES.get(cand_hex, "")
                break

    # 3. Extract failed driver / module name
    failed_driver = ""
    m_what = _WHAT_FAILED_RE.search(norm_upper)
    if m_what:
        # Preserve original casing slice where possible
        failed_driver = raw[m_what.start(1) : m_what.end(1)].strip()
    else:
        drivers = _DRIVER_TOKEN_RE.findall(norm_upper)
        if drivers:
            # Prefer .sys over .dll
            sys_first = sorted(drivers, key=lambda d: (0 if d.lower().endswith(".sys") else 1, d.lower()))
            failed_driver = sys_first[0].lower()

    # 4. Match Knowledge Base
    extra_text = f"{stop_name} {failed_driver} {norm_upper}"
    kb_entry = kb.match_bugcheck(stop_hex, extra_text) if (stop_hex or stop_name or failed_driver) else None
    return stop_hex, stop_name, failed_driver, kb_entry


class BSODPhotoOCRWorker(QThread):
    """Background worker that runs local Windows OCR and matches the built-in KB."""

    finished_ocr = pyqtSignal(object)

    def __init__(self, image_path: Path, kb: KnowledgeBase, parent=None) -> None:
        super().__init__(parent)
        self.image_path = image_path
        self.kb = kb

    def run(self) -> None:
        ok, ocr_text, err = run_windows_ocr(self.image_path)
        if not ok:
            self.finished_ocr.emit(
                BSODPhotoAnalysis(
                    image_path=str(self.image_path),
                    ocr_text="",
                    ocr_error=err,
                )
            )
            return
        stop_hex, stop_name, failed_driver, kb_entry = parse_bsod_ocr_text(ocr_text, self.kb)
        self.finished_ocr.emit(
            BSODPhotoAnalysis(
                image_path=str(self.image_path),
                ocr_text=ocr_text,
                stop_code_hex=stop_hex,
                stop_code_name=stop_name,
                failed_driver=failed_driver,
                kb_entry=kb_entry,
            )
        )
