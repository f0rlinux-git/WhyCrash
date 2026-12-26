"""Automated multi-resolution icon generator and single-file PyInstaller builder for WhyCrash."""

from __future__ import annotations

import argparse
import os
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOGO_PNG_PATH = ROOT / "assets" / "logo.png"
ICON_PATH = ROOT / "assets" / "icon.ico"
DIST_EXE = ROOT / "dist" / "WhyCrash.exe"


def _render_icon_png(size: int) -> bytes:
    """Render a crisp PNG icon frame from assets/logo.png (with vector Black-Box Sentinel fallback)."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PyQt6.QtCore import QBuffer, QIODevice, QPointF, QRectF, Qt
    from PyQt6.QtGui import QBrush, QColor, QImage, QLinearGradient, QPainter, QPainterPath, QPen

    img = QImage(size, size, QImage.Format.Format_ARGB32)
    img.fill(Qt.GlobalColor.transparent)

    p = QPainter(img)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)

    if LOGO_PNG_PATH.exists():
        src = QImage(str(LOGO_PNG_PATH))
        if not src.isNull():
            scaled = src.scaled(
                size,
                size,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            ox = (size - scaled.width()) / 2.0
            oy = (size - scaled.height()) / 2.0
            p.drawImage(QPointF(ox, oy), scaled)
            p.end()
            buf = QBuffer()
            buf.open(QIODevice.OpenModeFlag.WriteOnly)
            img.save(buf, "PNG")
            return bytes(buf.data())

    # Fallback vector Black-Box Sentinel mark if assets/logo.png is missing
    s = size / 128.0
    bg_grad = QLinearGradient(0.0, 0.0, float(size), float(size))
    bg_grad.setColorAt(0.0, QColor("#182238"))
    bg_grad.setColorAt(0.55, QColor("#0e1422"))
    bg_grad.setColorAt(1.0, QColor("#090d16"))
    rim_grad = QLinearGradient(0.0, 0.0, float(size), float(size))
    rim_grad.setColorAt(0.0, QColor("#38bdf8"))
    rim_grad.setColorAt(0.55, QColor("#6366f1"))
    rim_grad.setColorAt(1.0, QColor("#818cf8"))
    p.setBrush(QBrush(bg_grad))
    p.setPen(QPen(QBrush(rim_grad), max(1.2, 4.0 * s)))
    pad = 8.0 * s
    p.drawRoundedRect(QRectF(pad, pad, size - 2 * pad, size - 2 * pad), 26.0 * s, 26.0 * s)

    ring_rect = QRectF(28 * s, 28 * s, 72 * s, 72 * s)
    ring_pen = QPen(QBrush(rim_grad), max(2.0, 8.5 * s), Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap)
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.setPen(ring_pen)
    for start_deg, span_deg in ((25, 58), (97, 76), (187, 78), (279, 56)):
        p.drawArc(ring_rect, int(start_deg * 16), int(span_deg * 16))

    pulse = QPainterPath()
    pulse.moveTo(64 * s, 64 * s)
    pulse.lineTo(75 * s, 64 * s)
    pulse.lineTo(81 * s, 49 * s)
    pulse.lineTo(89 * s, 78 * s)
    pulse.lineTo(95 * s, 64 * s)
    pulse.lineTo(106 * s, 64 * s)
    pulse_pen = QPen(QColor("#818cf8"), max(1.6, 6.0 * s), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    p.setPen(pulse_pen)
    p.drawPath(pulse)

    p.setBrush(QColor("#ef4444"))
    p.setPen(Qt.PenStyle.NoPen)
    p.drawEllipse(QPointF(72 * s, 79 * s), max(2.0, 6.5 * s), max(2.0, 6.5 * s))
    p.end()

    buf = QBuffer()
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    img.save(buf, "PNG")
    return bytes(buf.data())


def generate_icon(output_path: Path = ICON_PATH) -> Path:
    """Write a Windows multi-resolution PNG-in-ICO file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sizes = (256, 64, 48, 32, 16)
    frames = [_render_icon_png(sz) for sz in sizes]

    # ICONDIR header (reserved=0, type=1 icon, count)
    header = struct.pack("<HHH", 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    entries = bytearray()
    for sz, png in zip(sizes, frames):
        w = 0 if sz >= 256 else sz
        h = 0 if sz >= 256 else sz
        entries.extend(struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(png), offset))
        offset += len(png)

    output_path.write_bytes(header + bytes(entries) + b"".join(frames))
    print(f"[WhyCrash] Generated icon: {output_path} ({output_path.stat().st_size:,} bytes)")
    return output_path


def build() -> int:
    if not ICON_PATH.exists():
        generate_icon(ICON_PATH)

    sep = ";" if os.name == "nt" else ":"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--onefile",
        "--windowed",
        "--clean",
        "--noconfirm",
        "--name",
        "WhyCrash",
        "--icon",
        str(ICON_PATH),
        "--add-data",
        f"{ROOT / 'locales'}{sep}locales",
        "--add-data",
        f"{ROOT / 'data'}{sep}data",
        "--add-data",
        f"{ROOT / 'assets'}{sep}assets",
        "--exclude-module",
        "matplotlib",
        "--exclude-module",
        "numpy",
        "--exclude-module",
        "scipy",
        "--exclude-module",
        "pandas",
        "--exclude-module",
        "tkinter",
        str(ROOT / "main.py"),
    ]
    print("[WhyCrash] Running PyInstaller:", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=str(ROOT))
    if proc.returncode != 0:
        print(f"[WhyCrash] Build failed with exit code {proc.returncode}", file=sys.stderr)
        return proc.returncode

    if not DIST_EXE.exists():
        print(f"[WhyCrash] Expected output not found: {DIST_EXE}", file=sys.stderr)
        return 1

    size_mb = DIST_EXE.stat().st_size / (1024 * 1024)
    print(f"[WhyCrash] Build succeeded: {DIST_EXE} ({size_mb:.1f} MB)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Build WhyCrash standalone executable")
    parser.add_argument("--icon-only", action="store_true", help="Only generate assets/icon.ico")
    args = parser.parse_args()
    if args.icon_only:
        generate_icon(ICON_PATH)
        return 0
    return build()


if __name__ == "__main__":
    raise SystemExit(main())
