"""Obsidian Slate Dark and Swiss Clean Light QSS themes for WhyCrash."""

from __future__ import annotations

import tempfile
from pathlib import Path

_CHECKMARK_URL: str | None = None


def _get_checkmark_icon_url() -> str:
    """Render a crisp 14x14 white checkmark PNG once in temp dir for QSS checkbox indicators."""
    global _CHECKMARK_URL
    if _CHECKMARK_URL is not None:
        return _CHECKMARK_URL
    try:
        from PyQt6.QtCore import QPointF, Qt
        from PyQt6.QtGui import QColor, QImage, QPainter, QPainterPath, QPen

        out = Path(tempfile.gettempdir()) / "whycrash_check_white_v1.png"
        if not out.exists() or out.stat().st_size == 0:
            img = QImage(28, 28, QImage.Format.Format_ARGB32)
            img.fill(Qt.GlobalColor.transparent)
            p = QPainter(img)
            p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            pen = QPen(QColor("#ffffff"), 3.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
            p.setPen(pen)
            path = QPainterPath()
            path.moveTo(QPointF(6.2, 14.8))
            path.lineTo(QPointF(11.6, 20.2))
            path.lineTo(QPointF(21.8, 8.2))
            p.drawPath(path)
            p.end()
            img.save(str(out), "PNG")
        _CHECKMARK_URL = out.as_posix() if out.exists() else ""
    except Exception:
        _CHECKMARK_URL = ""
    return _CHECKMARK_URL

DARK_PALETTE: dict[str, str] = {
    "bg": "#090d16",
    "sidebar_bg": "#0e1422",
    "sidebar_border": "#1e293b",
    "surface": "#0f1626",
    "card": "#131b2c",
    "card_alt": "#192338",
    "border": "#24324d",
    "text": "#f1f5f9",
    "text_muted": "#94a3b8",
    "primary": "#6366f1",
    "primary_hover": "#4f46e5",
    "primary_soft": "rgba(99, 102, 241, 0.18)",
    "accent": "#38bdf8",
    "accent_hover": "#0ea5e9",
    "accent_soft": "rgba(56, 189, 248, 0.16)",
    "critical": "#f87171",
    "critical_soft": "rgba(239, 68, 68, 0.16)",
    "high": "#fb923c",
    "high_soft": "rgba(249, 115, 22, 0.16)",
    "medium": "#facc15",
    "medium_soft": "rgba(234, 179, 8, 0.15)",
    "warning": "#f59e0b",
    "low": "#38bdf8",
    "low_soft": "rgba(56, 189, 248, 0.15)",
    "healthy": "#34d399",
    "healthy_soft": "rgba(34, 197, 94, 0.16)",
    "noise": "#94a3b8",
    "grid": "#1e293b",
    "hover_col": "rgba(99, 102, 241, 0.10)",
    "input_bg": "#0b1120",
    "code_bg": "#080c17",
    "banner_bg": "#2e210b",
    "banner_border": "#d97706",
    "banner_text": "#fde68a",
    "danger_bg": "#2f1419",
    "danger_border": "#ef4444",
    "danger_text": "#fecaca",
}

LIGHT_PALETTE: dict[str, str] = {
    "bg": "#f4f6fb",
    "sidebar_bg": "#ffffff",
    "sidebar_border": "#dce3f0",
    "surface": "#ffffff",
    "card": "#ffffff",
    "card_alt": "#f8fafc",
    "border": "#dce3f0",
    "text": "#0f172a",
    "text_muted": "#475569",
    "primary": "#4f46e5",
    "primary_hover": "#4338ca",
    "primary_soft": "rgba(79, 70, 229, 0.12)",
    "accent": "#0284c7",
    "accent_hover": "#0369a1",
    "accent_soft": "rgba(2, 132, 199, 0.12)",
    "critical": "#dc2626",
    "critical_soft": "rgba(220, 38, 38, 0.12)",
    "high": "#ea580c",
    "high_soft": "rgba(234, 88, 12, 0.12)",
    "medium": "#b45309",
    "medium_soft": "rgba(217, 119, 6, 0.12)",
    "warning": "#d97706",
    "low": "#0284c7",
    "low_soft": "rgba(2, 132, 199, 0.12)",
    "healthy": "#15803d",
    "healthy_soft": "rgba(22, 163, 74, 0.12)",
    "noise": "#64748b",
    "grid": "#e2e8f0",
    "hover_col": "rgba(79, 70, 229, 0.08)",
    "input_bg": "#f8fafc",
    "code_bg": "#f1f5f9",
    "banner_bg": "#fef3c7",
    "banner_border": "#d97706",
    "banner_text": "#78350f",
    "danger_bg": "#fee2e2",
    "danger_border": "#dc2626",
    "danger_text": "#7f1d1d",
}


def get_palette(theme: str) -> dict[str, str]:
    """Return the color token dictionary for the given theme ('dark' or 'light')."""
    return LIGHT_PALETTE if theme == "light" else DARK_PALETTE


def get_stylesheet(theme: str) -> str:
    """Build the complete application QSS stylesheet for the active theme."""
    p = get_palette(theme)
    is_light = theme == "light"
    row_hover = "rgba(79, 70, 229, 0.06)" if is_light else "rgba(99, 102, 241, 0.10)"
    primary_focus = p["accent"] if is_light else p["accent"]
    border_strong = "#cbd5e1" if is_light else "#334155"
    chk_url = _get_checkmark_icon_url()
    chk_image_rule = f'image: url("{chk_url}");' if chk_url else ""
    return f"""
/* ── Base Canvas & Typography ─────────────────────────────────────────── */
QMainWindow, QDialog {{
    background-color: {p['bg']};
    color: {p['text']};
    font-family: "Segoe UI Variable Text", "Segoe UI", "Inter", system-ui, sans-serif;
    font-size: 13px;
}}

QWidget {{
    color: {p['text']};
    font-family: "Segoe UI Variable Text", "Segoe UI", "Inter", system-ui, sans-serif;
}}

QLabel {{
    background: transparent;
}}

/* ── App Shell Structural Frames ──────────────────────────────────────── */
QFrame#sidebar {{
    background-color: {p['sidebar_bg']};
    border: none;
    border-right: 1px solid {p['sidebar_border']};
}}

QFrame#topBar {{
    background-color: {p['surface']};
    border: none;
    border-bottom: 1px solid {p['border']};
}}

QFrame[card="true"] {{
    background-color: {p['card']};
    border: 1px solid {p['border']};
    border-radius: 12px;
}}

QFrame#inspectorCard {{
    background-color: {p['card_alt']};
    border: 1px solid {p['border']};
    border-radius: 10px;
}}

QFrame#filterBar {{
    background-color: {p['card']};
    border: 1px solid {p['border']};
    border-radius: 10px;
}}

QFrame#segmentedFrame {{
    background-color: {p['input_bg']};
    border: 1px solid {p['border']};
    border-radius: 9px;
}}

QFrame#uacBanner {{
    background-color: {p['banner_bg']};
    border: 1px solid {p['banner_border']};
    border-radius: 10px;
}}

QFrame#uacBanner QLabel {{
    color: {p['banner_text']};
    font-weight: 500;
}}

QFrame#accessBanner {{
    background-color: {p['danger_bg']};
    border: 1px solid {p['danger_border']};
    border-radius: 10px;
}}

QFrame#accessBanner QLabel {{
    color: {p['danger_text']};
    font-weight: 500;
}}

QFrame#corrBox {{
    background-color: {p['banner_bg']};
    border: 1px solid {p['banner_border']};
    border-left: 3px solid {p['banner_border']};
    border-radius: 8px;
}}

QFrame#corrBox QLabel {{
    color: {p['banner_text']};
}}

/* ── Typography Hierarchy ─────────────────────────────────────────────── */
QLabel#brandTitle {{
    font-size: 17px;
    font-weight: 700;
    color: {p['text']};
    letter-spacing: -0.2px;
}}

QLabel#brandSub {{
    font-size: 11px;
    font-weight: 500;
    color: {p['text_muted']};
}}

QLabel#viewTitle {{
    font-size: 19px;
    font-weight: 700;
    color: {p['text']};
    letter-spacing: -0.3px;
}}

QLabel#viewSubtitle {{
    font-size: 12px;
    font-weight: 400;
    color: {p['text_muted']};
}}

QLabel#kpiLabel {{
    font-size: 11px;
    font-weight: 600;
    color: {p['text_muted']};
    text-transform: uppercase;
    letter-spacing: 0.4px;
}}

QLabel#kpiValue {{
    font-size: 27px;
    font-weight: 700;
    color: {p['text']};
    letter-spacing: -0.5px;
}}

QLabel#kpiSub {{
    font-size: 12px;
    color: {p['text_muted']};
}}

QLabel#sectionTitle {{
    font-size: 12px;
    font-weight: 700;
    color: {p['text_muted']};
    text-transform: uppercase;
    letter-spacing: 0.5px;
}}

QLabel#mutedLabel {{
    color: {p['text_muted']};
    font-size: 12px;
}}

QLabel#devBadge, QPushButton#devBadge {{
    background-color: {p['card_alt']};
    color: {p['text_muted']};
    border: 1px solid {p['border']};
    border-radius: 8px;
    padding: 5px 8px;
    font-size: 11px;
    font-weight: 600;
    text-align: center;
}}

QPushButton#devBadge:hover {{
    background-color: {p['primary_soft']};
    border-color: {p['accent']};
    color: {p['accent']};
}}

QPushButton#statusDevLink {{
    background-color: transparent;
    color: {p['text_muted']};
    border: none;
    padding: 0px 4px;
    font-size: 12px;
    font-weight: 500;
}}

QPushButton#statusDevLink:hover {{
    color: {p['accent']};
    text-decoration: underline;
}}

QLabel#badgePill {{
    border-radius: 10px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 700;
}}

/* ── Buttons & Navigation ─────────────────────────────────────────────── */
QPushButton {{
    background-color: {p['card_alt']};
    color: {p['text']};
    border: 1px solid {p['border']};
    border-radius: 8px;
    padding: 6px 12px;
    font-weight: 600;
    font-size: 12px;
}}

QPushButton:hover {{
    border-color: {p['primary']};
    background-color: {p['primary_soft']};
}}

QPushButton:pressed {{
    background-color: {p['primary_hover']};
    border-color: {p['primary_hover']};
    color: #ffffff;
}}

QPushButton:focus {{
    outline: none;
    border-color: {primary_focus};
}}

QPushButton:disabled {{
    color: {p['text_muted']};
    background-color: {p['input_bg']};
    border-color: {p['border']};
}}

QPushButton[role="nav"] {{
    background-color: transparent;
    color: {p['text_muted']};
    border: none;
    border-left: 3px solid transparent;
    border-radius: 8px;
    padding: 10px 12px;
    text-align: left;
    font-size: 13px;
    font-weight: 500;
}}

QPushButton[role="nav"]:hover {{
    background-color: {p['primary_soft']};
    color: {p['text']};
}}

QPushButton[role="nav"]:pressed {{
    background-color: {p['primary_soft']};
    color: {p['primary']};
}}

QPushButton[role="nav"]:focus {{
    outline: none;
    background-color: {p['primary_soft']};
}}

QPushButton[role="nav"][active="true"] {{
    background-color: {p['primary_soft']};
    color: {p['text']};
    border-left: 3px solid {p['primary']};
    font-weight: 700;
}}

QPushButton[role="nav"][active="true"]:hover {{
    background-color: {p['primary_soft']};
    color: {p['text']};
    border-left: 3px solid {p['primary']};
}}

QPushButton[variant="primary"] {{
    background-color: {p['primary']};
    color: #ffffff;
    border: 1px solid {p['primary']};
    padding: 7px 14px;
}}

QPushButton[variant="primary"]:hover {{
    background-color: {p['primary_hover']};
    border-color: {p['primary_hover']};
    color: #ffffff;
}}

QPushButton[variant="primary"]:pressed {{
    background-color: {p['primary_hover']};
    border-color: {p['primary_hover']};
    color: #ffffff;
}}

QPushButton[variant="primary"]:focus {{
    outline: none;
    border: 2px solid {p['accent']};
}}

QPushButton[variant="primary"]:disabled {{
    background-color: {p['card_alt']};
    border-color: {p['border']};
    color: {p['text_muted']};
}}

QPushButton[variant="secondary"] {{
    background-color: {p['card_alt']};
    color: {p['text']};
    border: 1px solid {p['border']};
}}

QPushButton[variant="secondary"]:hover {{
    background-color: {p['primary_soft']};
    border-color: {p['primary']};
    color: {p['text']};
}}

QPushButton[variant="activeToggle"] {{
    background-color: {p['card_alt']};
    color: {p['text_muted']};
    border: 1px solid {p['border']};
}}

QPushButton[variant="activeToggle"]:hover {{
    background-color: {p['accent_soft']};
    border-color: {p['accent']};
    color: {p['text']};
}}

QPushButton[variant="activeToggle"]:checked {{
    background-color: {p['accent_soft']};
    border: 1px solid {p['accent']};
    color: {p['accent']};
    font-weight: 700;
}}

QPushButton[variant="ghost"] {{
    background-color: transparent;
    color: {p['text_muted']};
    border: 1px solid transparent;
    padding: 5px 8px;
}}

QPushButton[variant="ghost"]:hover {{
    background-color: {p['primary_soft']};
    border-color: {p['border']};
    color: {p['text']};
}}

QPushButton[variant="danger"] {{
    background-color: {p['critical']};
    border: 1px solid {p['critical']};
    color: #ffffff;
}}

QPushButton[variant="danger"]:hover {{
    background-color: {p['danger_border']};
    border-color: {p['danger_border']};
    color: #ffffff;
}}

QPushButton[variant="chip"] {{
    background-color: {p['input_bg']};
    color: {p['text']};
    border: 1px solid {p['border']};
    border-radius: 11px;
    padding: 4px 10px;
    font-size: 11px;
    font-weight: 600;
}}

QPushButton[variant="chip"]:hover {{
    background-color: {p['primary_soft']};
    border-color: {p['primary']};
    color: {p['text']};
}}

QPushButton[variant="chip"]:checked {{
    background-color: {p['primary_soft']};
    border: 1px solid {p['primary']};
    color: {p['primary']};
}}

/* ── Inputs, Selects & Toggles ────────────────────────────────────────── */
QLineEdit, QComboBox {{
    background-color: {p['input_bg']};
    color: {p['text']};
    border: 1px solid {p['border']};
    border-radius: 8px;
    padding: 6px 10px;
    min-height: 20px;
    font-size: 12px;
    selection-background-color: {p['primary_soft']};
    selection-color: {p['text']};
}}

QLineEdit:hover, QComboBox:hover {{
    border-color: {p['text_muted']};
}}

QLineEdit:focus, QComboBox:focus {{
    border: 2px solid {p['primary']};
}}

QComboBox::drop-down {{
    border: none;
    width: 24px;
}}

QComboBox QAbstractItemView {{
    background-color: {p['card']};
    color: {p['text']};
    border: 1px solid {p['border']};
    border-radius: 8px;
    padding: 4px;
    selection-background-color: {p['primary_soft']};
    selection-color: {p['text']};
    outline: 0;
}}

QCheckBox {{
    spacing: 8px;
    font-size: 12px;
    color: {p['text']};
}}

QCheckBox:focus {{
    outline: none;
}}

QCheckBox::indicator, QTableWidget::indicator, QTreeView::indicator {{
    width: 16px;
    height: 16px;
    border-radius: 4px;
    background-color: {p['input_bg']};
    border: 1.5px solid {border_strong};
}}

QCheckBox::indicator:hover, QTableWidget::indicator:hover, QTreeView::indicator:hover {{
    border-color: {p['primary']};
}}

QCheckBox::indicator:checked, QTableWidget::indicator:checked, QTreeView::indicator:checked {{
    background-color: {p['primary']};
    border: 1.5px solid {p['primary']};
    {chk_image_rule}
}}

QCheckBox::indicator:disabled, QTableWidget::indicator:disabled, QTreeView::indicator:disabled {{
    background-color: {p['surface']};
    border-color: {p['border']};
}}

QListWidget {{
    background-color: {p['card']};
    color: {p['text']};
    border: 1px solid {p['border']};
    border-radius: 10px;
    padding: 6px;
    outline: 0;
    font-size: 12px;
}}

QListWidget:focus {{
    border-color: {p['primary']};
}}

QListWidget::item {{
    padding: 7px 10px;
    margin-bottom: 2px;
    border-radius: 7px;
    color: {p['text']};
    background-color: transparent;
}}

QListWidget::item:hover {{
    background-color: {row_hover};
}}

QListWidget::item:selected {{
    background-color: {p['primary_soft']};
    color: {p['primary']};
    font-weight: 700;
}}

/* ── Tabs (storage sub-tabs & fallback) ───────────────────────────────── */
QTabWidget {{
    background-color: {p['bg']};
    border: none;
}}

QTabWidget::pane {{
    border: none;
    background-color: {p['bg']};
    top: 0px;
}}

QTabBar {{
    background-color: {p['bg']};
    border: none;
    border-bottom: 1px solid {p['border']};
}}

QTabBar::tab {{
    background-color: transparent;
    color: {p['text_muted']};
    padding: 8px 16px;
    margin-right: 4px;
    border: none;
    border-bottom: 2px solid transparent;
    font-weight: 600;
    font-size: 13px;
}}

QTabBar::tab:hover {{
    color: {p['text']};
}}

QTabBar::tab:selected {{
    color: {p['primary']};
    border-bottom: 2px solid {p['primary']};
}}

/* ── Tables & Headers ─────────────────────────────────────────────────── */
QTableWidget, QTreeView {{
    background-color: {p['card']};
    alternate-background-color: {p['card_alt']};
    color: {p['text']};
    border: 1px solid {p['border']};
    border-radius: 10px;
    gridline-color: transparent;
    selection-background-color: {p['primary_soft']};
    selection-color: {p['text']};
    outline: 0;
    font-size: 12px;
}}

QTableWidget:focus, QTreeView:focus {{
    border-color: {p['primary']};
}}

QTableWidget::item, QTreeView::item {{
    padding: 6px 10px;
    border-bottom: 1px solid {p['grid']};
}}

QTableWidget::item:hover, QTreeView::item:hover {{
    background-color: {row_hover};
}}

QTableWidget::item:selected, QTreeView::item:selected {{
    background-color: {p['primary_soft']};
    color: {p['text']};
}}

QTreeView::branch {{
    background-color: transparent;
}}

QTreeView::branch:hover {{
    background-color: {row_hover};
}}

QTreeView::branch:selected {{
    background-color: {p['primary_soft']};
}}

QTableCornerButton::section {{
    background-color: {p['surface']};
    border: none;
    border-bottom: 1px solid {p['border']};
}}

QHeaderView {{
    background-color: {p['surface']};
    border: none;
}}

QHeaderView::section {{
    background-color: {p['surface']};
    color: {p['text_muted']};
    padding: 8px 10px;
    border: none;
    border-bottom: 1px solid {p['border']};
    font-weight: 700;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.35px;
}}

/* ── Code & AI Text Views ─────────────────────────────────────────────── */
QTextEdit, QPlainTextEdit {{
    background-color: {p['code_bg']};
    color: {p['text']};
    border: 1px solid {p['border']};
    border-radius: 8px;
    padding: 10px;
    font-family: "Cascadia Mono", Consolas, monospace;
    font-size: 12px;
    selection-background-color: {p['primary_soft']};
    selection-color: {p['text']};
}}

QTextEdit:focus, QPlainTextEdit:focus {{
    border-color: {p['primary']};
}}

QTextEdit#aiOutput {{
    font-family: "Segoe UI Variable Text", "Segoe UI", "Inter", system-ui, sans-serif;
    font-size: 13px;
    background-color: {p['input_bg']};
    line-height: 1.45;
}}

/* ── Scroll Areas & Thin Scrollbars ───────────────────────────────────── */
QScrollArea {{
    border: none;
    background-color: transparent;
}}

QScrollArea > QWidget > QWidget {{
    background-color: transparent;
}}

QScrollBar:vertical {{
    background: transparent;
    width: 8px;
    margin: 2px 1px;
}}

QScrollBar::handle:vertical {{
    background: {p['border']};
    border-radius: 4px;
    min-height: 28px;
}}

QScrollBar::handle:vertical:hover {{
    background: {p['text_muted']};
}}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
    height: 0px;
    background: transparent;
}}

QScrollBar:horizontal {{
    background: transparent;
    height: 8px;
    margin: 1px 2px;
}}

QScrollBar::handle:horizontal {{
    background: {p['border']};
    border-radius: 4px;
    min-width: 28px;
}}

QScrollBar::handle:horizontal:hover {{
    background: {p['text_muted']};
}}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
    width: 0px;
    background: transparent;
}}

/* ── Splitters, Progress, Status Bar, Menus & Tooltips ────────────────── */
QSplitter::handle {{
    background-color: transparent;
    width: 8px;
    height: 8px;
}}

QSplitter::handle:hover {{
    background-color: {p['primary_soft']};
    border-radius: 3px;
}}

QProgressBar {{
    background-color: {p['input_bg']};
    border: 1px solid {p['border']};
    border-radius: 4px;
    height: 6px;
    text-align: center;
}}

QProgressBar::chunk {{
    background-color: {p['primary']};
    border-radius: 3px;
}}

QProgressBar#healthMiniBar {{
    background-color: {p['input_bg']};
    border: none;
    border-radius: 3px;
    max-height: 6px;
    min-height: 6px;
}}

QProgressBar#healthMiniBar::chunk {{
    border-radius: 3px;
}}

QStatusBar {{
    background-color: {p['surface']};
    border-top: 1px solid {p['border']};
    color: {p['text_muted']};
    font-size: 11px;
    padding: 3px 10px;
}}

QStatusBar::item {{
    border: none;
}}

QMenu {{
    background-color: {p['card']};
    color: {p['text']};
    border: 1px solid {p['border']};
    border-radius: 10px;
    padding: 5px;
}}

QMenu::item {{
    padding: 7px 14px;
    border-radius: 6px;
    font-size: 12px;
}}

QMenu::item:selected {{
    background-color: {p['primary_soft']};
    color: {p['text']};
}}

QMenu::separator {{
    height: 1px;
    background-color: {p['grid']};
    margin: 4px 8px;
}}

QToolTip {{
    background-color: {p['card']};
    color: {p['text']};
    border: 1px solid {p['border']};
    border-radius: 8px;
    padding: 7px 10px;
    font-size: 12px;
}}
"""
