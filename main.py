"""WhyCrash entry point: High-DPI setup, global exception hook, and app bootstrap."""

from __future__ import annotations

import argparse
import os
import sys
import traceback
from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import QPointF, Qt
from PyQt6.QtGui import QColor, QIcon, QImage, QPainter, QPainterPath, QPen, QPixmap
from PyQt6.QtWidgets import QApplication, QMessageBox

from core.i18n import get_translator
from core.utils import APP_NAME, APP_VERSION, resource_path
from ui.main_window import MainWindow


def _log_crash(exc_text: str) -> Path | None:
    try:
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / APP_NAME
        base.mkdir(parents=True, exist_ok=True)
        log_path = base / "crash.log"
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"\n=== {datetime.now().isoformat()} (v{APP_VERSION}) ===\n{exc_text}\n")
        return log_path
    except Exception:
        return None


def _install_exception_hook() -> None:
    def _hook(exc_type, exc_value, exc_tb) -> None:
        tb_text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        log_path = _log_crash(tb_text)
        sys.stderr.write(tb_text)
        try:
            if QApplication.instance() is not None:
                detail = f"{exc_value}\n\nLog: {log_path}" if log_path else str(exc_value)
                QMessageBox.critical(None, f"{APP_NAME} — Unexpected Error", detail)
        except Exception:
            pass

    sys.excepthook = _hook


def _build_fallback_icon() -> QIcon:
    """Create a crisp dark-slate shield + pulse icon in memory if assets/icon.ico is absent."""
    img = QImage(128, 128, QImage.Format.Format_ARGB32)
    img.fill(Qt.GlobalColor.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    p.setBrush(QColor("#0f172a"))
    p.setPen(QPen(QColor("#38bdf8"), 6))
    p.drawRoundedRect(10, 10, 108, 108, 26, 26)

    pulse = QPainterPath()
    pulse.moveTo(22, 68)
    pulse.lineTo(44, 68)
    pulse.lineTo(56, 36)
    pulse.lineTo(72, 92)
    pulse.lineTo(84, 58)
    pulse.lineTo(92, 68)
    pulse.lineTo(106, 68)
    p.setBrush(Qt.BrushStyle.NoBrush)
    pen = QPen(QColor("#38bdf8"), 7)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.drawPath(pulse)

    p.setBrush(QColor("#ef4444"))
    p.setPen(Qt.PenStyle.NoPen)
    p.drawEllipse(QPointF(56, 36), 5.5, 5.5)
    p.end()

    return QIcon(QPixmap.fromImage(img))


def _load_app_icon() -> QIcon:
    for rel in ("assets/icon.ico", "assets/logo.png"):
        icon_file = resource_path(rel)
        if icon_file.exists():
            icon = QIcon(str(icon_file))
            if not icon.isNull():
                return icon
    return _build_fallback_icon()


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="WhyCrash — Windows Event Log & Minidump Analyzer")
    parser.add_argument("--demo", action="store_true", help="Launch with realistic synthetic demo data.")
    parser.add_argument("--tray", action="store_true", help="Start minimized in the system tray with Live Sentinel.")
    return parser.parse_args(argv)


def main() -> int:
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setOrganizationName(APP_NAME)

    _install_exception_hook()
    args = parse_args(sys.argv[1:])

    icon = _load_app_icon()
    app.setWindowIcon(icon)

    translator = get_translator()
    window = MainWindow(translator=translator, demo=args.demo, icon=icon, start_in_tray=args.tray)
    if args.tray and window.has_tray_icon():
        app.setQuitOnLastWindowClosed(False)
    else:
        window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
