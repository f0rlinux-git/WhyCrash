"""Storage Volumes, Interactive Disk Space Analyzer, and Installed Applications tab."""

from __future__ import annotations

import ctypes
import os
import subprocess
from datetime import datetime
from typing import Any

from PyQt6.QtCore import (
    QAbstractItemModel,
    QModelIndex,
    QPoint,
    QRectF,
    QSize,
    Qt,
    QTimer,
    QUrl,
    pyqtSignal,
)
from PyQt6.QtGui import (
    QAction,
    QColor,
    QDesktopServices,
    QFont,
    QFontMetrics,
    QMouseEvent,
    QPainter,
    QPen,
)
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QToolTip,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

from core.hardware_scanner import HardwareScanResult
from core.i18n import Translator
from core.storage_scanner import (
    DiskSpaceAnalysis,
    DiskSpaceScanWorker,
    DriveVolumeInfo,
    FileTreeNode,
    FolderUsageItem,
    InstalledAppInfo,
    LargeFileItem,
    StorageCategoryItem,
    format_drive_badge,
    generate_demo_installed_apps,
    generate_demo_space_analysis,
    get_logical_drive_mask,
    list_drive_volumes_safe,
    list_installed_apps,
)
from core.utils import format_bytes, subprocess_flags
from ui.icons import make_icon, make_pixmap
from ui.styles import FlowLayout, get_palette

_CATEGORY_COLORS_DARK: dict[str, str] = {
    "games": "#8b5cf6",
    "apps": "#38bdf8",
    "videos": "#fb7185",
    "images": "#2dd4bf",
    "documents": "#facc15",
    "archives": "#c084fc",
    "temp_cache": "#fb923c",
    "windows_system": "#64748b",
    "other": "#94a3b8",
}

_CATEGORY_COLORS_LIGHT: dict[str, str] = {
    "games": "#7c3aed",
    "apps": "#0284c7",
    "videos": "#e11d48",
    "images": "#0d9488",
    "documents": "#d97706",
    "archives": "#9333ea",
    "temp_cache": "#ea580c",
    "windows_system": "#475569",
    "other": "#64748b",
}


def category_color(key: str, theme: str) -> str:
    cmap = _CATEGORY_COLORS_LIGHT if theme == "light" else _CATEGORY_COLORS_DARK
    return cmap.get(key, cmap["other"])


def _format_mtime(ts: float) -> str:
    if ts <= 0:
        return "—"
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return "—"


def _reveal_in_explorer(path: str) -> None:
    if not path:
        return
    norm = os.path.normpath(path)
    if os.name == "nt":
        # Prefer Win32 SHOpenFolderAndSelectItems (handles spaces, commas & Unicode natively)
        try:
            ole32 = ctypes.windll.ole32
            shell32 = ctypes.windll.shell32
            shell32.ILCreateFromPathW.restype = ctypes.c_void_p
            shell32.ILCreateFromPathW.argtypes = [ctypes.c_wchar_p]
            shell32.SHOpenFolderAndSelectItems.restype = ctypes.c_long
            shell32.SHOpenFolderAndSelectItems.argtypes = [
                ctypes.c_void_p,
                ctypes.c_uint,
                ctypes.c_void_p,
                ctypes.c_ulong,
            ]
            shell32.ILFree.argtypes = [ctypes.c_void_p]
            try:
                ole32.CoInitialize(None)
            except Exception:
                pass
            pidl = shell32.ILCreateFromPathW(norm)
            if pidl:
                try:
                    hr = shell32.SHOpenFolderAndSelectItems(ctypes.c_void_p(pidl), 0, None, 0)
                    if hr == 0:
                        return
                finally:
                    shell32.ILFree(ctypes.c_void_p(pidl))
        except Exception:
            pass

        # Fallback: raw command string so /select, stays OUTSIDE quotes (Explorer parses it directly)
        try:
            if os.path.isdir(norm):
                os.startfile(norm)  # type: ignore[attr-defined]
                return
            if os.path.exists(norm):
                subprocess.Popen(f'explorer.exe /select,"{norm}"')
                return
        except Exception:
            pass

    parent = norm if os.path.isdir(norm) else os.path.dirname(norm)
    if parent:
        QDesktopServices.openUrl(QUrl.fromLocalFile(parent))


def squarify_rects(
    values: list[float],
    x: float,
    y: float,
    w: float,
    h: float,
) -> list[tuple[float, float, float, float]]:
    """Compute a squarified treemap layout returning (rx, ry, rw, rh) for each positive value."""
    if w <= 0.0 or h <= 0.0 or not values:
        return []

    total = sum(v for v in values if v > 0.0)
    if total <= 0.0:
        return []

    # Pair positive entries with original index; preserve order when descending
    items: list[tuple[int, float]] = [(i, v) for i, v in enumerate(values) if v > 0.0]
    scale = (w * h) / total
    areas = [(idx, val * scale) for idx, val in items]

    out_map: dict[int, tuple[float, float, float, float]] = {}

    def _worst_aspect(row: list[tuple[int, float]], short_side: float) -> float:
        if not row or short_side <= 0.0:
            return float("inf")
        s = sum(a for _, a in row)
        if s <= 0.0:
            return float("inf")
        s2 = s * s
        w2 = short_side * short_side
        worst = 0.0
        for _, a in row:
            if a <= 0.0:
                continue
            r1 = (w2 * a) / s2
            r2 = s2 / (w2 * a)
            worst = max(worst, r1, r2)
        return worst

    def _layout_row(
        row: list[tuple[int, float]],
        rx: float,
        ry: float,
        rw: float,
        rh: float,
    ) -> tuple[float, float, float, float]:
        row_area = sum(a for _, a in row)
        if row_area <= 0.0 or rw <= 0.0 or rh <= 0.0:
            return rx, ry, rw, rh
        if rw >= rh:
            # Lay out vertically along the left edge
            col_w = min(rw, row_area / rh)
            cy = ry
            for idx, a in row:
                ch = min((ry + rh) - cy, a / col_w if col_w > 0 else 0.0)
                out_map[idx] = (rx, cy, col_w, max(0.0, ch))
                cy += ch
            return rx + col_w, ry, max(0.0, rw - col_w), rh
        # Lay out horizontally along the top edge
        row_h = min(rh, row_area / rw)
        cx = rx
        for idx, a in row:
            cw = min((rx + rw) - cx, a / row_h if row_h > 0 else 0.0)
            out_map[idx] = (cx, ry, max(0.0, cw), row_h)
            cx += cw
        return rx, ry + row_h, rw, max(0.0, rh - row_h)

    rx, ry, rw, rh = x, y, w, h
    row: list[tuple[int, float]] = []
    idx_pos = 0
    while idx_pos < len(areas):
        cand = areas[idx_pos]
        short_side = min(rw, rh)
        if not row:
            row.append(cand)
            idx_pos += 1
            continue
        if _worst_aspect(row + [cand], short_side) <= _worst_aspect(row, short_side):
            row.append(cand)
            idx_pos += 1
        else:
            rx, ry, rw, rh = _layout_row(row, rx, ry, rw, rh)
            row = []
    if row:
        _layout_row(row, rx, ry, rw, rh)

    return [out_map.get(i, (x, y, 0.0, 0.0)) for i in range(len(values))]


class _NumericTableItem(QTableWidgetItem):
    """QTableWidgetItem that sorts numerically by a stored float/int value."""

    def __init__(self, display: str, sort_value: float) -> None:
        super().__init__(display)
        self._sort_value = float(sort_value)

    def __lt__(self, other: object) -> bool:
        if isinstance(other, _NumericTableItem):
            return self._sort_value < other._sort_value
        return super().__lt__(other)


class PercentBarDelegate(QStyledItemDelegate):
    """Draws a crisp proportional fill bar behind percentage text in table/tree views."""

    def __init__(self, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._theme = theme

    def set_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"

    def paint(self, painter: QPainter | None, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        if painter is None:
            return
        pct_val = index.data(Qt.ItemDataRole.UserRole)
        color_hex = index.data(Qt.ItemDataRole.UserRole + 1)
        if pct_val is None:
            super().paint(painter, option, index)
            return

        p = get_palette(self._theme)
        painter.save()
        is_sel = bool(option.state & option.state.State_Selected)  # type: ignore[attr-defined]
        if is_sel:
            painter.fillRect(option.rect, QColor(p["primary_soft"]))
        else:
            is_alt = (index.row() % 2) == 1
            bg_hex = p.get("card_alt", p["input_bg"]) if is_alt else p["card"]
            painter.fillRect(option.rect, QColor(bg_hex))

        rect = option.rect.adjusted(4, 5, -4, -5)
        pct = max(0.0, min(100.0, float(pct_val)))
        track_col = QColor(p["border"])
        track_col.setAlpha(110)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(track_col)
        painter.drawRoundedRect(QRectF(rect), 3.0, 3.0)

        if pct > 0.2:
            bar_w = max(2.0, rect.width() * (pct / 100.0))
            fill_col = QColor(str(color_hex or p["primary"]))
            fill_col.setAlpha(185)
            painter.setBrush(fill_col)
            painter.drawRoundedRect(QRectF(rect.x(), rect.y(), bar_w, rect.height()), 3.0, 3.0)

        txt = f"{pct:.1f}%"
        painter.setPen(QColor(p["text"]))
        font = QFont(option.font)
        font.setPointSize(max(8, font.pointSize() - 1))
        font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, txt)
        painter.restore()


class StorageTreeModel(QAbstractItemModel):
    """Lightweight lazy tree model backed directly by FileTreeNode hierarchy."""

    COLS = 6  # Name, %, Size, Files, Folders, Modified

    def __init__(self, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._root: FileTreeNode | None = None
        self._include_windows = True
        self._theme = theme
        self._headers = ["Name", "%", "Size", "Files", "Folders", "Modified"]
        self._drive_root_path = "C:\\"
        self._mono_font = QFont("Consolas", 9)

    def set_headers(self, headers: list[str]) -> None:
        if len(headers) == self.COLS:
            self._headers = list(headers)
            self.headerDataChanged.emit(Qt.Orientation.Horizontal, 0, self.COLS - 1)

    def set_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        self.dataChanged.emit(
            self.index(0, 0),
            self.index(max(0, self.rowCount() - 1), self.COLS - 1),
        )

    def set_analysis_root(
        self,
        root_node: FileTreeNode | None,
        drive_letter: str,
        include_windows: bool,
    ) -> None:
        self.beginResetModel()
        self._root = root_node
        self._drive_root_path = f"{drive_letter}:\\"
        self._include_windows = bool(include_windows)
        self.endResetModel()

    def set_include_windows(self, include_windows: bool) -> None:
        if bool(include_windows) == self._include_windows:
            return
        self.beginResetModel()
        self._include_windows = bool(include_windows)
        self.endResetModel()

    def node_from_index(self, index: QModelIndex) -> FileTreeNode | None:
        if not index.isValid():
            return None
        ptr = index.internalPointer()
        return ptr if isinstance(ptr, FileTreeNode) else None

    def index_for_node(self, target: FileTreeNode | None) -> QModelIndex:
        if target is None or self._root is None or target is self._root:
            return QModelIndex()
        chain: list[FileTreeNode] = []
        cur: FileTreeNode | None = target
        while cur is not None and cur is not self._root:
            chain.append(cur)
            cur = cur.parent
        chain.reverse()
        parent_idx = QModelIndex()
        for step in chain:
            parent_node = step.parent or self._root
            siblings = parent_node.visible_children(self._include_windows)
            try:
                row = siblings.index(step)
            except ValueError:
                return QModelIndex()
            parent_idx = self.index(row, 0, parent_idx)
        return parent_idx

    def full_path(self, node: FileTreeNode) -> str:
        if not node.rel_path:
            return self._drive_root_path
        return os.path.join(self._drive_root_path, node.rel_path)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        return self.COLS

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        if self._root is None or parent.column() > 0:
            return 0
        node = self._root if not parent.isValid() else self.node_from_index(parent)
        if node is None or not node.is_dir:
            return 0
        return len(node.visible_children(self._include_windows))

    def index(self, row: int, column: int, parent: QModelIndex = QModelIndex()) -> QModelIndex:
        if self._root is None or row < 0 or column < 0 or column >= self.COLS:
            return QModelIndex()
        parent_node = self._root if not parent.isValid() else self.node_from_index(parent)
        if parent_node is None or not parent_node.is_dir:
            return QModelIndex()
        kids = parent_node.visible_children(self._include_windows)
        if row >= len(kids):
            return QModelIndex()
        return self.createIndex(row, column, kids[row])

    def parent(self, child: QModelIndex) -> QModelIndex:  # type: ignore[override]
        if not child.isValid() or self._root is None:
            return QModelIndex()
        node = self.node_from_index(child)
        if node is None or node.parent is None or node.parent is self._root:
            return QModelIndex()
        grand = node.parent.parent or self._root
        siblings = grand.visible_children(self._include_windows)
        try:
            row = siblings.index(node.parent)
        except ValueError:
            return QModelIndex()
        return self.createIndex(row, 0, node.parent)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:  # noqa: N802
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            if 0 <= section < len(self._headers):
                return self._headers[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid() or self._root is None:
            return None
        node = self.node_from_index(index)
        if node is None:
            return None
        col = index.column()
        inc_w = self._include_windows
        node_sz = node.effective_size(inc_w)
        parent_sz = (node.parent or self._root).effective_size(inc_w)
        pct = (node_sz / parent_sz * 100.0) if parent_sz > 0 else 0.0

        if role == Qt.ItemDataRole.DecorationRole and col == 0:
            p = get_palette(self._theme)
            ic_col = category_color(node.category, self._theme) if node.is_dir else p["text_muted"]
            return make_icon("folder" if node.is_dir else "disk", ic_col, 14)

        if role == Qt.ItemDataRole.FontRole and col in (2, 3, 4, 5):
            return self._mono_font

        if role == Qt.ItemDataRole.TextAlignmentRole:
            if col in (2, 3, 4):
                return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            if col in (1, 5):
                return int(Qt.AlignmentFlag.AlignCenter)

        if role == Qt.ItemDataRole.UserRole and col == 1:
            return pct

        if role == Qt.ItemDataRole.UserRole + 1 and col == 1:
            return category_color(node.category, self._theme)

        if role == Qt.ItemDataRole.ToolTipRole:
            return f"{self.full_path(node)}\n{format_bytes(node_sz)} ({pct:.1f}%)"

        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                return node.name
            if col == 1:
                return f"{pct:.1f}%"
            if col == 2:
                return format_bytes(node_sz)
            if col == 3:
                return f"{node.effective_files(inc_w):,}"
            if col == 4:
                return f"{node.effective_dirs(inc_w):,}" if node.is_dir else "—"
            if col == 5:
                return _format_mtime(node.mtime)
        return None


class SquarifiedTreemapWidget(QWidget):
    """Pure-PyQt6 QPainter interactive squarified treemap for folder/file visualization."""

    node_clicked = pyqtSignal(object)  # FileTreeNode | None
    node_activated = pyqtSignal(object)  # FileTreeNode (directory drill-down)
    node_context_requested = pyqtSignal(object, QPoint)  # (FileTreeNode, globalPos)

    def __init__(self, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._theme = "light" if theme == "light" else "dark"
        self._root_node: FileTreeNode | None = None
        self._drive_root_path = "C:\\"
        self._include_windows = True
        self._empty_text = ""
        self._small_items_fmt = "{count} smaller items"
        self._tiles: list[tuple[QRectF, FileTreeNode | None, str, int, float, QColor]] = []
        self._hovered_idx = -1
        self._selected_node: FileTreeNode | None = None
        self.setMinimumHeight(210)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setMouseTracking(True)

    def set_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        self._recompute_tiles()
        self.update()

    def set_texts(self, empty_text: str, small_items_fmt: str) -> None:
        self._empty_text = empty_text
        self._small_items_fmt = small_items_fmt
        self._recompute_tiles()
        self.update()

    def set_selected_node(self, node: FileTreeNode | None) -> None:
        self._selected_node = node
        self.update()

    def set_folder(
        self,
        folder: FileTreeNode | None,
        drive_root_path: str,
        include_windows: bool,
    ) -> None:
        self._root_node = folder
        self._drive_root_path = drive_root_path
        self._include_windows = bool(include_windows)
        self._hovered_idx = -1
        self._recompute_tiles()
        self.update()

    def resizeEvent(self, event: Any) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._recompute_tiles()

    def _recompute_tiles(self) -> None:
        self._tiles = []
        if self._root_node is None or self.width() < 20 or self.height() < 20:
            return
        inc_w = self._include_windows
        kids = [
            c for c in self._root_node.visible_children(inc_w)
            if c.effective_size(inc_w) > 0
        ]
        if not kids:
            return
        kids.sort(key=lambda c: c.effective_size(inc_w), reverse=True)
        total = sum(c.effective_size(inc_w) for c in kids)
        if total <= 0:
            return

        # Keep up to top 120 items crisp; group tail into one compact tile
        display_entries: list[tuple[FileTreeNode | None, str, int, QColor]] = []
        limit = 120
        for ch in kids[:limit]:
            sz = ch.effective_size(inc_w)
            col = QColor(category_color(ch.category, self._theme))
            display_entries.append((ch, ch.name, sz, col))
        if len(kids) > limit:
            tail = kids[limit:]
            tail_sz = sum(c.effective_size(inc_w) for c in tail)
            if tail_sz > 0:
                p = get_palette(self._theme)
                lbl = self._small_items_fmt.format(count=len(tail))
                display_entries.append((None, lbl, tail_sz, QColor(p["text_muted"])))

        pad = 2.0
        rects = squarify_rects(
            [float(e[2]) for e in display_entries],
            pad,
            pad,
            float(self.width()) - pad * 2,
            float(self.height()) - pad * 2,
        )
        for (node, label, sz, col), (rx, ry, rw, rh) in zip(display_entries, rects):
            if rw >= 1.5 and rh >= 1.5:
                pct = (sz / total) * 100.0
                self._tiles.append((QRectF(rx, ry, rw, rh), node, label, sz, pct, col))

    def _tile_at(self, pos: QPoint) -> int:
        for i, (rect, *_rest) in enumerate(self._tiles):
            if rect.contains(float(pos.x()), float(pos.y())):
                return i
        return -1

    def mouseMoveEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event is None:
            return
        idx = self._tile_at(event.position().toPoint())
        if idx != self._hovered_idx:
            self._hovered_idx = idx
            self.update()
        if idx >= 0:
            _rect, node, label, sz, pct, _col = self._tiles[idx]
            if node is not None:
                full_p = os.path.join(self._drive_root_path, node.rel_path) if node.rel_path else self._drive_root_path
                files_n = node.effective_files(self._include_windows)
                tip = f"{full_p}\n{format_bytes(sz)} ({pct:.1f}%) • {files_n:,} files"
            else:
                tip = f"{label}\n{format_bytes(sz)} ({pct:.1f}%)"
            QToolTip.showText(event.globalPosition().toPoint(), tip, self)
        else:
            QToolTip.hideText()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event: Any) -> None:  # noqa: N802
        if self._hovered_idx != -1:
            self._hovered_idx = -1
            self.update()
        QToolTip.hideText()
        super().leaveEvent(event)

    def mousePressEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event is None:
            return
        idx = self._tile_at(event.position().toPoint())
        if idx >= 0:
            node = self._tiles[idx][1]
            if event.button() == Qt.MouseButton.RightButton and node is not None:
                self._selected_node = node
                self.update()
                self.node_context_requested.emit(node, event.globalPosition().toPoint())
                return
            if event.button() == Qt.MouseButton.LeftButton:
                self._selected_node = node
                self.update()
                self.node_clicked.emit(node)
                return
        super().mousePressEvent(event)

    def mouseDoubleClickEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event is None:
            return
        idx = self._tile_at(event.position().toPoint())
        if idx >= 0 and event.button() == Qt.MouseButton.LeftButton:
            node = self._tiles[idx][1]
            if node is not None:
                self.node_activated.emit(node)
                return
        super().mouseDoubleClickEvent(event)

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p = get_palette(self._theme)

        painter.setPen(QPen(QColor(p["border"]), 1.0))
        painter.setBrush(QColor(p["input_bg"]))
        painter.drawRoundedRect(QRectF(0.5, 0.5, self.width() - 1.0, self.height() - 1.0), 8.0, 8.0)

        if not self._tiles:
            painter.setPen(QColor(p["text_muted"]))
            painter.drawText(self.rect().adjusted(16, 0, -16, 0), Qt.AlignmentFlag.AlignCenter, self._empty_text)
            painter.end()
            return

        bg_border = QColor(p["card"])
        title_font = QFont()
        title_font.setPointSize(9)
        title_font.setWeight(QFont.Weight.DemiBold)
        sub_font = QFont()
        sub_font.setPointSize(8)
        fm_title = QFontMetrics(title_font)
        fm_sub = QFontMetrics(sub_font)

        for idx, (rect, node, label, sz, _pct, base_col) in enumerate(self._tiles):
            inner = rect.adjusted(1.0, 1.0, -1.0, -1.0)
            if inner.width() < 1.0 or inner.height() < 1.0:
                continue
            fill = QColor(base_col)
            fill.setAlpha(220 if self._theme == "dark" else 205)
            is_hover = idx == self._hovered_idx
            is_sel = node is not None and node is self._selected_node
            if is_hover:
                fill = fill.lighter(115)

            pen_col = QColor("#ffffff") if (is_sel or is_hover) else bg_border
            pen_w = 2.0 if is_sel else (1.5 if is_hover else 1.0)
            painter.setPen(QPen(pen_col, pen_w))
            painter.setBrush(fill)
            painter.drawRoundedRect(inner, 3.0, 3.0)

            if inner.width() >= 54 and inner.height() >= 22:
                text_col = QColor("#ffffff")
                painter.setPen(text_col)
                painter.setFont(title_font)
                pad_r = inner.adjusted(5.0, 3.0, -5.0, -2.0)
                elided = fm_title.elidedText(label, Qt.TextElideMode.ElideRight, max(10, int(pad_r.width())))
                painter.drawText(pad_r, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop, elided)
                if inner.height() >= 38 and inner.width() >= 68:
                    sub_col = QColor(255, 255, 255, 210)
                    painter.setPen(sub_col)
                    painter.setFont(sub_font)
                    sz_txt = fm_sub.elidedText(
                        format_bytes(sz),
                        Qt.TextElideMode.ElideRight,
                        max(10, int(pad_r.width())),
                    )
                    sub_r = QRectF(pad_r.x(), pad_r.y() + fm_title.height() + 1, pad_r.width(), pad_r.height())
                    painter.drawText(sub_r, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop, sz_txt)

        painter.end()


class DonutChartWidget(QWidget):
    """Pure-PyQt6 antialiased donut chart displaying storage categories and total size."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._segments: list[tuple[str, float, QColor]] = []
        self._total_text = "—"
        self._sub_text = ""
        self._bg_ring = QColor("#1e293b")
        self._text_color = QColor("#f8fafc")
        self._muted_color = QColor("#94a3b8")
        self.setMinimumSize(160, 160)
        self.setMaximumSize(208, 208)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def set_theme_colors(self, bg_ring: str, text_color: str, muted_color: str) -> None:
        self._bg_ring = QColor(bg_ring)
        self._text_color = QColor(text_color)
        self._muted_color = QColor(muted_color)
        self.update()

    def set_data(self, segments: list[tuple[str, float, str]], total_text: str, sub_text: str = "") -> None:
        self._segments = [(lbl, max(0.0, float(val)), QColor(col)) for lbl, val, col in segments if val > 0]
        self._total_text = total_text
        self._sub_text = sub_text
        self.update()

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        side = min(self.width(), self.height())
        stroke = max(18.0, side * 0.13)
        pad = stroke / 2.0 + 8.0
        rect = QRectF(
            (self.width() - side) / 2.0 + pad,
            (self.height() - side) / 2.0 + pad,
            side - pad * 2.0,
            side - pad * 2.0,
        )

        # Base ring
        base_pen = QPen(self._bg_ring, stroke, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap)
        painter.setPen(base_pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawEllipse(rect)

        total = sum(v for _, v, _ in self._segments)
        if total > 0:
            start_angle = 90 * 16
            gap = 20 if len(self._segments) > 1 else 0
            for _lbl, val, col in self._segments:
                span = int(round((val / total) * 360 * 16))
                if span <= 0:
                    continue
                draw_span = max(8, span - gap) if span > gap else span
                seg_pen = QPen(col, stroke, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap)
                painter.setPen(seg_pen)
                painter.drawArc(rect, start_angle, -draw_span)
                start_angle -= span

        # Center total readout
        inner = rect.adjusted(stroke * 0.65, stroke * 0.65, -stroke * 0.65, -stroke * 0.65)
        total_font = QFont()
        total_font.setPointSize(14)
        total_font.setWeight(QFont.Weight.Bold)
        painter.setFont(total_font)
        painter.setPen(self._text_color)
        text_rect = inner.adjusted(0, -10, 0, -6) if self._sub_text else inner
        painter.drawText(text_rect, Qt.AlignmentFlag.AlignCenter, self._total_text)

        if self._sub_text:
            sub_font = QFont()
            sub_font.setPointSize(8)
            painter.setFont(sub_font)
            painter.setPen(self._muted_color)
            painter.drawText(inner.adjusted(0, 22, 0, 0), Qt.AlignmentFlag.AlignCenter, self._sub_text)

        painter.end()


class _DriveCardWidget(QFrame):
    """Selectable drive volume summary card with media badge, usage bar, and warning state."""

    clicked = pyqtSignal(str)

    def __init__(self, vol: DriveVolumeInfo, translator: Translator, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.volume = vol
        self._tr = translator
        self._selected = False
        self._theme = "dark"
        self.setObjectName("driveCard")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumWidth(180)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(6)
        self.icon_lbl = QLabel()
        self.icon_lbl.setFixedSize(16, 16)
        self.title_lbl = QLabel()
        self.title_lbl.setStyleSheet("font-size: 13px; font-weight: 700; border: none; background: transparent;")
        self.media_badge = QLabel(format_drive_badge(vol))
        self.warn_badge = QLabel()
        self.warn_badge.setVisible(vol.used_pct >= 90.0)
        top.addWidget(self.icon_lbl)
        top.addWidget(self.title_lbl, 1)
        top.addWidget(self.warn_badge)
        top.addWidget(self.media_badge)
        lay.addLayout(top)

        self.usage_bar = QProgressBar()
        self.usage_bar.setRange(0, 100)
        self.usage_bar.setValue(int(round(vol.used_pct)))
        self.usage_bar.setTextVisible(False)
        self.usage_bar.setFixedHeight(7)
        lay.addWidget(self.usage_bar)

        bottom = QHBoxLayout()
        bottom.setSpacing(6)
        self.detail_lbl = QLabel()
        self.detail_lbl.setStyleSheet("font-size: 11px; border: none; background: transparent;")
        self.free_lbl = QLabel()
        self.free_lbl.setStyleSheet("font-size: 11px; font-weight: 600; border: none; background: transparent;")
        bottom.addWidget(self.detail_lbl, 1)
        bottom.addWidget(self.free_lbl)
        lay.addLayout(bottom)

        self.retranslate()
        self.apply_style("dark", False)

    def retranslate(self) -> None:
        v = self.volume
        default_lbl = self._tr.t("storage.usb_drive") if v.is_removable else self._tr.t("storage.local_disk")
        lbl = v.label or default_lbl
        self.title_lbl.setText(f"{v.letter}:  {lbl}")
        self.warn_badge.setText(self._tr.t("storage.low_space_badge"))
        self.detail_lbl.setText(f"{format_bytes(v.used_bytes)} / {format_bytes(v.total_bytes)}  ({v.used_pct:.0f}%)")
        self.free_lbl.setText(self._tr.t("storage.free_short", size=format_bytes(v.free_bytes)))

    def apply_style(self, theme: str, selected: bool) -> None:
        self._theme = "light" if theme == "light" else "dark"
        self._selected = selected
        p = get_palette(self._theme)
        is_low = self.volume.used_pct >= 90.0

        if selected:
            border = p["primary"]
            bg = p.get("primary_soft", p["accent_soft"])
            bw = 2
        elif is_low:
            border = p["critical"]
            bg = p.get("critical_soft", p["input_bg"])
            bw = 1
        else:
            border = p["border"]
            bg = p["input_bg"]
            bw = 1

        self.setStyleSheet(
            f"QFrame#driveCard {{ background:{bg}; border:{bw}px solid {border}; border-radius:9px; }}"
        )
        icon_col = p["critical"] if is_low else (p["primary"] if selected else p["accent"])
        self.icon_lbl.setPixmap(make_pixmap("disk", icon_col, 16))
        self.detail_lbl.setStyleSheet(f"color:{p['text_muted']}; font-size:11px; border:none; background:transparent;")
        self.free_lbl.setStyleSheet(
            f"color:{p['critical'] if is_low else p['text']}; font-size:11px; font-weight:600; border:none; background:transparent;"
        )
        self.media_badge.setStyleSheet(
            f"background:{p['card']}; color:{p['text_muted']}; border:1px solid {p['border']}; "
            "border-radius:7px; padding:1px 6px; font-size:9px; font-weight:700;"
        )
        self.warn_badge.setStyleSheet(
            f"background:{p.get('critical_soft', p['card'])}; color:{p['critical']}; "
            f"border:1px solid {p['critical']}; border-radius:7px; padding:1px 6px; font-size:9px; font-weight:700;"
        )
        bar_col = p["critical"] if is_low else (p["warning"] if self.volume.used_pct >= 75.0 else p["primary"])
        self.usage_bar.setStyleSheet(
            f"QProgressBar {{ background:{p['card']}; border:none; border-radius:3px; }}"
            f"QProgressBar::chunk {{ background:{bar_col}; border-radius:3px; }}"
        )

    def mousePressEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event is not None and event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit(self.volume.letter)
        super().mousePressEvent(event)


class StorageAppsTabWidget(QWidget):
    """Live Drives + 4-sub-tab Disk Space Analyzer & Installed Applications tab."""

    open_in_uninstaller_requested = pyqtSignal(str)

    def __init__(self, translator: Translator, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = "light" if theme == "light" else "dark"
        self._hw: HardwareScanResult | None = None
        self._is_demo = False
        self._volumes: list[DriveVolumeInfo] = []
        self._drive_cards: dict[str, _DriveCardWidget] = {}
        self._selected_drive: str = ""
        self._analysis_cache: dict[str, DiskSpaceAnalysis] = {}
        self._active_worker: DiskSpaceScanWorker | None = None
        self._scanning_drive: str = ""
        self._treemap_folder: FileTreeNode | None = None
        self._installed_apps: list[InstalledAppInfo] = []
        self._apps_loaded = False
        self._last_drive_mask: int = 0
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)
        self._mono_font = QFont("Consolas", 9)

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(3000)
        self._poll_timer.timeout.connect(self._check_drive_mask_poll)

        self._build_ui()
        self.retranslate_ui()
        self.apply_theme(self._theme)

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        page = QWidget()
        page.setMinimumWidth(0)
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 6, 10)
        lay.setSpacing(10)

        # 1. Live Drives Card (always visible at top)
        drives_card = QFrame()
        drives_card.setProperty("card", True)
        dl = QVBoxLayout(drives_card)
        dl.setContentsMargins(14, 10, 14, 10)
        dl.setSpacing(8)

        dh = FlowLayout(margin=0, h_spacing=7, v_spacing=6)
        self.drives_icon_lbl = QLabel()
        self.drives_icon_lbl.setFixedSize(16, 16)
        self.drives_title_lbl = QLabel()
        self.drives_title_lbl.setObjectName("sectionTitle")
        self.drives_title_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.drives_count_badge = QLabel("0")
        self.drives_count_badge.setObjectName("badgePill")
        self.refresh_drives_btn = QPushButton()
        self.refresh_drives_btn.setIconSize(QSize(13, 13))
        self.refresh_drives_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_drives_btn.clicked.connect(self.refresh_drives)
        dh.addWidget(self.drives_icon_lbl)
        dh.addWidget(self.drives_title_lbl)
        dh.addWidget(self.drives_count_badge)
        dh.addWidget(self.refresh_drives_btn)
        dl.addLayout(dh)

        self.drives_grid = FlowLayout(margin=0, h_spacing=8, v_spacing=8)
        dl.addLayout(self.drives_grid)

        self.drives_empty_lbl = QLabel()
        self.drives_empty_lbl.setObjectName("mutedLabel")
        self.drives_empty_lbl.setVisible(False)
        dl.addWidget(self.drives_empty_lbl)
        lay.addWidget(drives_card)

        # 2. Analysis Control Bar + 4 Clean Sub-Tabs
        ctrl_card = QFrame()
        ctrl_card.setProperty("card", True)
        cl = QVBoxLayout(ctrl_card)
        cl.setContentsMargins(14, 10, 14, 10)
        cl.setSpacing(6)

        sh = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
        self.space_icon_lbl = QLabel()
        self.space_icon_lbl.setFixedSize(16, 16)
        self.space_title_lbl = QLabel()
        self.space_title_lbl.setObjectName("sectionTitle")
        self.space_title_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.selected_drive_badge = QLabel("—")
        self.selected_drive_badge.setObjectName("badgePill")
        self.engine_badge = QLabel()
        self.engine_badge.setObjectName("badgePill")
        self.engine_badge.setVisible(False)

        self.show_win_cb = QCheckBox()
        self.show_win_cb.setChecked(True)
        self.show_win_cb.toggled.connect(self._on_windows_toggle)

        self.analyze_btn = QPushButton()
        self.analyze_btn.setProperty("variant", "primary")
        self.analyze_btn.setIconSize(QSize(13, 13))
        self.analyze_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.analyze_btn.clicked.connect(self._start_space_scan)

        self.stop_scan_btn = QPushButton()
        self.stop_scan_btn.setIconSize(QSize(13, 13))
        self.stop_scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.stop_scan_btn.setEnabled(False)
        self.stop_scan_btn.clicked.connect(self._cancel_space_scan)

        sh.addWidget(self.space_icon_lbl)
        sh.addWidget(self.space_title_lbl)
        sh.addWidget(self.selected_drive_badge)
        sh.addWidget(self.engine_badge)
        sh.addWidget(self.show_win_cb)
        sh.addWidget(self.analyze_btn)
        sh.addWidget(self.stop_scan_btn)
        cl.addLayout(sh)

        self.scan_status_lbl = QLabel()
        self.scan_status_lbl.setObjectName("mutedLabel")
        self.scan_status_lbl.setWordWrap(True)
        cl.addWidget(self.scan_status_lbl)
        lay.addWidget(ctrl_card)

        # Sub-tabs container
        self.sub_tabs = QTabWidget()
        self.sub_tabs.setDocumentMode(True)
        self.sub_tabs.addTab(self._build_summary_subtab(), "")
        self.sub_tabs.addTab(self._build_tree_map_subtab(), "")
        self.sub_tabs.addTab(self._build_files_ext_subtab(), "")
        self.sub_tabs.addTab(self._build_apps_subtab(), "")
        lay.addWidget(self.sub_tabs, 1)

        scroll.setWidget(page)
        outer.addWidget(scroll)

    def _build_summary_subtab(self) -> QWidget:
        tab = QFrame()
        tab.setProperty("card", True)
        sl = QVBoxLayout(tab)
        sl.setContentsMargins(16, 14, 16, 14)
        sl.setSpacing(12)

        chart_row = FlowLayout(margin=0, h_spacing=14, v_spacing=10)
        self.donut = DonutChartWidget()
        chart_row.addWidget(self.donut)

        cats_wrap = QWidget()
        cats_wrap.setMinimumWidth(260)
        cats_wrap.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.cats_layout = QVBoxLayout(cats_wrap)
        self.cats_layout.setContentsMargins(0, 4, 0, 4)
        self.cats_layout.setSpacing(7)
        chart_row.addWidget(cats_wrap)
        sl.addLayout(chart_row)

        self.folders_title_lbl = QLabel()
        self.folders_title_lbl.setObjectName("kpiLabel")
        self.folders_hint_lbl = QLabel()
        self.folders_hint_lbl.setObjectName("mutedLabel")
        self.folders_hint_lbl.setWordWrap(True)
        self.folders_hint_lbl.setStyleSheet("font-size: 11px;")
        fh = FlowLayout(margin=0, h_spacing=8, v_spacing=4)
        fh.addWidget(self.folders_title_lbl)
        fh.addWidget(self.folders_hint_lbl)
        sl.addLayout(fh)

        self.folders_table = QTableWidget()
        self.folders_table.setColumnCount(4)
        self.folders_table.setAlternatingRowColors(True)
        self.folders_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.folders_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.folders_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.folders_table.verticalHeader().setVisible(False)
        self.folders_table.verticalHeader().setDefaultSectionSize(30)
        self.folders_table.setShowGrid(False)
        self.folders_table.setSortingEnabled(False)
        self.folders_table.setMinimumHeight(180)
        self.folders_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.folders_table.customContextMenuRequested.connect(self._on_folders_context_menu)
        self.folders_table.cellDoubleClicked.connect(self._on_folder_double_clicked)
        fh_hdr = self.folders_table.horizontalHeader()
        fh_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        fh_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        fh_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        fh_hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        sl.addWidget(self.folders_table, 1)
        return tab

    def _build_tree_map_subtab(self) -> QWidget:
        tab = QFrame()
        tab.setProperty("card", True)
        vl = QVBoxLayout(tab)
        vl.setContentsMargins(12, 12, 12, 12)
        vl.setSpacing(8)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setMinimumHeight(340)

        # Top: lazy folder tree
        self.tree_model = StorageTreeModel(self._theme, self)
        self.pct_delegate = PercentBarDelegate(self._theme, self)

        self.tree_view = QTreeView()
        self.tree_view.setMinimumWidth(0)
        self.tree_view.setModel(self.tree_model)
        self.tree_view.setItemDelegateForColumn(1, self.pct_delegate)
        self.tree_view.setAlternatingRowColors(True)
        self.tree_view.setUniformRowHeights(True)
        self.tree_view.setRootIsDecorated(True)
        self.tree_view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.tree_view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.tree_view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tree_view.setMinimumHeight(160)
        self.tree_view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree_view.customContextMenuRequested.connect(self._on_tree_context_menu)
        self.tree_view.clicked.connect(self._on_tree_clicked)
        self.tree_view.doubleClicked.connect(self._on_tree_double_clicked)
        hdr = self.tree_view.header()
        hdr.setStretchLastSection(False)
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.tree_view.setColumnWidth(1, 115)
        self.tree_view.setColumnWidth(2, 105)
        self.tree_view.setColumnWidth(3, 85)
        self.tree_view.setColumnWidth(4, 75)
        self.tree_view.setColumnWidth(5, 158)
        splitter.addWidget(self.tree_view)

        # Bottom: breadcrumb + interactive squarified treemap
        map_wrap = QWidget()
        ml = QVBoxLayout(map_wrap)
        ml.setContentsMargins(0, 6, 0, 0)
        ml.setSpacing(6)

        bc_row = FlowLayout(margin=0, h_spacing=6, v_spacing=4)
        self.treemap_title_lbl = QLabel()
        self.treemap_title_lbl.setObjectName("kpiLabel")
        self.treemap_up_btn = QPushButton()
        self.treemap_up_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.treemap_up_btn.setFixedHeight(24)
        self.treemap_up_btn.clicked.connect(self._treemap_go_up)
        self.breadcrumb_wrap = QWidget()
        self.breadcrumb_layout = FlowLayout(self.breadcrumb_wrap, margin=0, h_spacing=4, v_spacing=4)
        bc_row.addWidget(self.treemap_title_lbl)
        bc_row.addWidget(self.treemap_up_btn)
        bc_row.addWidget(self.breadcrumb_wrap)
        ml.addLayout(bc_row)

        self.treemap = SquarifiedTreemapWidget(self._theme, self)
        self.treemap.node_clicked.connect(self._on_treemap_clicked)
        self.treemap.node_activated.connect(self._on_treemap_activated)
        self.treemap.node_context_requested.connect(self._show_node_context_menu)
        ml.addWidget(self.treemap, 1)
        splitter.addWidget(map_wrap)
        splitter.setSizes([280, 260])

        vl.addWidget(splitter, 1)
        return tab

    def _build_files_ext_subtab(self) -> QWidget:
        tab = QFrame()
        tab.setProperty("card", True)
        vl = QVBoxLayout(tab)
        vl.setContentsMargins(14, 12, 14, 12)
        vl.setSpacing(10)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setMinimumHeight(340)

        # Top 100 Largest Files
        top_w = QWidget()
        tl = QVBoxLayout(top_w)
        tl.setContentsMargins(0, 0, 0, 4)
        tl.setSpacing(6)
        fh = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
        self.largest_title_lbl = QLabel()
        self.largest_title_lbl.setObjectName("kpiLabel")
        self.files_count_badge = QLabel("0")
        self.files_count_badge.setObjectName("badgePill")
        self.files_search_edit = QLineEdit()
        self.files_search_edit.setMinimumWidth(140)
        self.files_search_edit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.files_search_edit.setClearButtonEnabled(True)
        self.files_search_edit.setMaximumWidth(320)
        self.files_search_edit.textChanged.connect(self._render_largest_files_table)
        fh.addWidget(self.largest_title_lbl)
        fh.addWidget(self.files_count_badge)
        fh.addWidget(self.files_search_edit)
        tl.addLayout(fh)

        self.large_files_table = QTableWidget()
        self.large_files_table.setColumnCount(5)
        self.large_files_table.setAlternatingRowColors(True)
        self.large_files_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.large_files_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.large_files_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.large_files_table.verticalHeader().setVisible(False)
        self.large_files_table.verticalHeader().setDefaultSectionSize(28)
        self.large_files_table.setShowGrid(False)
        self.large_files_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.large_files_table.customContextMenuRequested.connect(self._on_large_files_context_menu)
        self.large_files_table.cellDoubleClicked.connect(self._on_large_file_double_clicked)
        lf_hdr = self.large_files_table.horizontalHeader()
        lf_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.large_files_table.setColumnWidth(0, 220)
        lf_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        lf_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        lf_hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        lf_hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        tl.addWidget(self.large_files_table, 1)
        splitter.addWidget(top_w)

        # Extensions Breakdown
        ext_w = QWidget()
        el = QVBoxLayout(ext_w)
        el.setContentsMargins(0, 6, 0, 0)
        el.setSpacing(6)
        self.ext_title_lbl = QLabel()
        self.ext_title_lbl.setObjectName("kpiLabel")
        el.addWidget(self.ext_title_lbl)

        self.ext_table = QTableWidget()
        self.ext_table.setColumnCount(5)
        self.ext_table.setAlternatingRowColors(True)
        self.ext_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.ext_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.ext_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.ext_table.verticalHeader().setVisible(False)
        self.ext_table.verticalHeader().setDefaultSectionSize(28)
        self.ext_table.setShowGrid(False)
        self.ext_pct_delegate = PercentBarDelegate(self._theme, self)
        self.ext_table.setItemDelegateForColumn(1, self.ext_pct_delegate)
        ex_hdr = self.ext_table.horizontalHeader()
        ex_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.ext_table.setColumnWidth(0, 140)
        ex_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.ext_table.setColumnWidth(1, 130)
        ex_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        ex_hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        ex_hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        el.addWidget(self.ext_table, 1)
        splitter.addWidget(ext_w)
        splitter.setSizes([290, 210])

        vl.addWidget(splitter, 1)
        return tab

    def _build_apps_subtab(self) -> QWidget:
        apps_card = QFrame()
        apps_card.setProperty("card", True)
        al = QVBoxLayout(apps_card)
        al.setContentsMargins(16, 12, 16, 14)
        al.setSpacing(10)

        ah = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
        self.apps_icon_lbl = QLabel()
        self.apps_icon_lbl.setFixedSize(16, 16)
        self.apps_title_lbl = QLabel()
        self.apps_title_lbl.setObjectName("sectionTitle")
        self.apps_summary_badge = QLabel()
        self.apps_summary_badge.setObjectName("badgePill")
        ah.addWidget(self.apps_icon_lbl)
        ah.addWidget(self.apps_title_lbl)
        ah.addWidget(self.apps_summary_badge)

        self.apps_search_edit = QLineEdit()
        self.apps_search_edit.setClearButtonEnabled(True)
        self.apps_search_edit.setMinimumWidth(140)
        self.apps_search_edit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.apps_search_edit.textChanged.connect(self._render_apps_table)
        ah.addWidget(self.apps_search_edit)

        self.apps_drive_combo = QComboBox()
        self.apps_drive_combo.setMinimumWidth(100)
        self.apps_drive_combo.currentIndexChanged.connect(self._render_apps_table)
        ah.addWidget(self.apps_drive_combo)

        self.open_uninst_btn = QPushButton()
        self.open_uninst_btn.setIconSize(QSize(13, 13))
        self.open_uninst_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_uninst_btn.setEnabled(False)
        self.open_uninst_btn.clicked.connect(self._on_open_in_uninstaller)
        ah.addWidget(self.open_uninst_btn)
        al.addLayout(ah)

        self.apps_table = QTableWidget()
        self.apps_table.setMinimumWidth(0)
        self.apps_table.setColumnCount(5)
        self.apps_table.setAlternatingRowColors(True)
        self.apps_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.apps_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.apps_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.apps_table.verticalHeader().setVisible(False)
        self.apps_table.verticalHeader().setDefaultSectionSize(30)
        self.apps_table.setShowGrid(False)
        self.apps_table.setMinimumHeight(180)
        self.apps_table.itemSelectionChanged.connect(self._sync_uninst_button)
        ap_hdr = self.apps_table.horizontalHeader()
        ap_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        ap_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.apps_table.setColumnWidth(1, 170)
        ap_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.apps_table.setColumnWidth(2, 95)
        ap_hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.apps_table.setColumnWidth(3, 64)
        ap_hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        self.apps_table.setColumnWidth(4, 86)
        al.addWidget(self.apps_table, 1)
        return apps_card

    # ------------------------------------------------------------------
    # Lifecycle & Public API
    # ------------------------------------------------------------------
    def showEvent(self, event: Any) -> None:  # noqa: N802
        super().showEvent(event)
        if not self._is_demo:
            self._last_drive_mask = get_logical_drive_mask()
            self._poll_timer.start()

    def hideEvent(self, event: Any) -> None:  # noqa: N802
        self._poll_timer.stop()
        super().hideEvent(event)

    def set_data(self, hw: HardwareScanResult | None, is_demo: bool = False) -> None:
        self._hw = hw
        was_demo = self._is_demo
        self._is_demo = bool(is_demo)
        if was_demo != self._is_demo:
            self._cancel_space_scan()
            self._analysis_cache.clear()
            self._treemap_folder = None
            self._apps_loaded = False

        if self._is_demo:
            self._poll_timer.stop()
            from core.storage_scanner import generate_demo_drive_volumes

            self._volumes = generate_demo_drive_volumes()
            self._installed_apps = generate_demo_installed_apps()
            self._apps_loaded = True
            self._rebuild_drive_cards()
            self._sync_apps_drive_filter()
            self._render_apps_table()
            if not self._selected_drive and self._volumes:
                self._selected_drive = self._volumes[0].letter
            for vol in self._volumes:
                if vol.letter not in self._analysis_cache:
                    self._analysis_cache[vol.letter] = generate_demo_space_analysis(vol.letter)
            self._update_selected_drive_ui()
            self._render_space_analysis()
        else:
            if not self._apps_loaded:
                self._installed_apps = list_installed_apps()
                self._apps_loaded = True
            self.refresh_drives()
            self._sync_apps_drive_filter()
            self._render_apps_table()
            self._last_drive_mask = get_logical_drive_mask()
            if self.isVisible():
                self._poll_timer.start()

    def refresh_drives(self) -> None:
        if self._is_demo:
            from core.storage_scanner import generate_demo_drive_volumes

            self._volumes = generate_demo_drive_volumes()
        else:
            self._volumes = list_drive_volumes_safe(self._hw)
            self._last_drive_mask = get_logical_drive_mask()

        present = {v.letter for v in self._volumes}
        if self._scanning_drive and self._scanning_drive not in present:
            self._cancel_space_scan()

        if self._selected_drive not in present:
            self._selected_drive = self._volumes[0].letter if self._volumes else ""
            self._treemap_folder = None

        self._rebuild_drive_cards()
        self._sync_apps_drive_filter()
        self._update_selected_drive_ui()
        self._render_space_analysis()

    def on_device_change(self) -> None:
        """Called by WM_DEVICECHANGE hook (or mask poll) when drives are plugged/unplugged."""
        if self._is_demo:
            return
        self.refresh_drives()

    def _check_drive_mask_poll(self) -> None:
        if self._is_demo or not self.isVisible():
            return
        cur_mask = get_logical_drive_mask()
        if cur_mask != self._last_drive_mask:
            self._last_drive_mask = cur_mask
            self.on_device_change()

    def shutdown(self) -> None:
        self._poll_timer.stop()
        if self._active_worker is not None:
            self._active_worker.cancel()
            self._active_worker.wait(2000)
            self._active_worker = None
            self._scanning_drive = ""

    # ------------------------------------------------------------------
    # Theme & Translation
    # ------------------------------------------------------------------
    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        p = get_palette(self._theme)
        self.drives_icon_lbl.setPixmap(make_pixmap("disk", p["primary"], 16))
        self.space_icon_lbl.setPixmap(make_pixmap("cluster", p["accent"], 16))
        self.apps_icon_lbl.setPixmap(make_pixmap("folder", p["primary"], 16))
        self.refresh_drives_btn.setIcon(make_icon("scan", p["text"], 13))
        self.analyze_btn.setIcon(make_icon("play", "#ffffff", 13))
        self.stop_scan_btn.setIcon(make_icon("x", p["critical"], 13))
        self.open_uninst_btn.setIcon(make_icon("trash", p["accent"], 13))
        self.donut.set_theme_colors(p["border"], p["text"], p["text_muted"])
        self.tree_model.set_theme(self._theme)
        self.pct_delegate.set_theme(self._theme)
        self.ext_pct_delegate.set_theme(self._theme)
        self.treemap.set_theme(self._theme)
        self.engine_badge.setStyleSheet(
            f"background:{p.get('accent_soft', p['input_bg'])}; color:{p['accent']}; "
            f"border:1px solid {p['border']}; border-radius:8px; padding:1px 8px; font-size:10px; font-weight:700;"
        )
        for letter, card in self._drive_cards.items():
            card.apply_style(self._theme, letter == self._selected_drive)
        self._render_space_analysis()
        self._render_apps_table()

    def retranslate_ui(self) -> None:
        tr = self._tr
        self.drives_title_lbl.setText(tr.t("storage.section_drives"))
        self.refresh_drives_btn.setText(tr.t("storage.refresh"))
        self.drives_empty_lbl.setText(tr.t("storage.no_drives"))

        self.space_title_lbl.setText(tr.t("storage.section_space"))
        self.show_win_cb.setText(tr.t("storage.show_windows").replace("&", "&&"))
        self.analyze_btn.setText(tr.t("storage.analyze"))
        self.stop_scan_btn.setText(tr.t("storage.stop"))

        self.sub_tabs.setTabText(0, tr.t("storage.tab_summary").replace("&", "&&"))
        self.sub_tabs.setTabText(1, tr.t("storage.tab_tree").replace("&", "&&"))
        self.sub_tabs.setTabText(2, tr.t("storage.tab_files").replace("&", "&&"))
        self.sub_tabs.setTabText(3, tr.t("storage.tab_apps").replace("&", "&&"))

        self.folders_title_lbl.setText(tr.t("storage.top_folders"))
        self.folders_hint_lbl.setText(tr.t("storage.double_click_open"))
        self.folders_table.setHorizontalHeaderLabels([
            tr.t("storage.col_folder"),
            tr.t("storage.col_path"),
            tr.t("storage.col_size"),
            tr.t("storage.col_type"),
        ])

        self.tree_model.set_headers([
            tr.t("storage.col_name"),
            tr.t("storage.col_pct"),
            tr.t("storage.col_size"),
            tr.t("storage.col_files"),
            tr.t("storage.col_folders"),
            tr.t("storage.col_modified"),
        ])
        self.treemap_title_lbl.setText(tr.t("storage.treemap_title"))
        self.treemap_up_btn.setText(tr.t("storage.treemap_up"))
        self.treemap.set_texts(tr.t("storage.treemap_empty"), tr.t("storage.treemap_other_small"))

        self.largest_title_lbl.setText(tr.t("storage.largest_files_title"))
        self.files_search_edit.setPlaceholderText(tr.t("storage.search_files"))
        self.large_files_table.setHorizontalHeaderLabels([
            tr.t("storage.col_file"),
            tr.t("storage.col_path"),
            tr.t("storage.col_type"),
            tr.t("storage.col_size"),
            tr.t("storage.col_modified"),
        ])

        self.ext_title_lbl.setText(tr.t("storage.extensions_title"))
        self.ext_table.setHorizontalHeaderLabels([
            tr.t("storage.col_ext"),
            tr.t("storage.col_pct"),
            tr.t("storage.col_size"),
            tr.t("storage.col_files"),
            tr.t("storage.col_category"),
        ])

        self.apps_title_lbl.setText(tr.t("storage.section_apps"))
        self.apps_search_edit.setPlaceholderText(tr.t("storage.search_apps"))
        self.open_uninst_btn.setText(tr.t("storage.btn_open_uninstaller"))
        self.apps_table.setHorizontalHeaderLabels([
            tr.t("storage.col_app"),
            tr.t("storage.col_publisher"),
            tr.t("storage.col_version"),
            tr.t("storage.col_drive"),
            tr.t("storage.col_size"),
        ])

        for card in self._drive_cards.values():
            card.retranslate()
        self._sync_apps_drive_filter()
        self._update_selected_drive_ui()
        self._render_space_analysis()
        self._render_apps_table()

    # ------------------------------------------------------------------
    # Drive Cards
    # ------------------------------------------------------------------
    def _rebuild_drive_cards(self) -> None:
        while self.drives_grid.count():
            item = self.drives_grid.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        self._drive_cards.clear()

        self.drives_count_badge.setText(str(len(self._volumes)))
        self.drives_empty_lbl.setVisible(not self._volumes)
        if not self._volumes:
            return

        for vol in self._volumes:
            card = _DriveCardWidget(vol, self._tr)
            card.apply_style(self._theme, vol.letter == self._selected_drive)
            card.clicked.connect(self._on_drive_selected)
            self.drives_grid.addWidget(card)
            self._drive_cards[vol.letter] = card

    def _on_drive_selected(self, letter: str) -> None:
        if letter == self._selected_drive:
            return
        self._selected_drive = letter
        self._treemap_folder = None
        if self._is_demo and letter not in self._analysis_cache:
            self._analysis_cache[letter] = generate_demo_space_analysis(letter)
        self._update_selected_drive_ui()
        self._render_space_analysis()

    def _update_selected_drive_ui(self) -> None:
        for letter, card in self._drive_cards.items():
            card.apply_style(self._theme, letter == self._selected_drive)
        self.selected_drive_badge.setText(f"{self._selected_drive}:" if self._selected_drive else "—")
        busy = self._active_worker is not None
        self.analyze_btn.setEnabled(bool(self._selected_drive) and not busy)
        self.stop_scan_btn.setEnabled(busy)

    # ------------------------------------------------------------------
    # Disk Space Scanning
    # ------------------------------------------------------------------
    def _start_space_scan(self) -> None:
        if not self._selected_drive or self._active_worker is not None:
            return
        if self._is_demo:
            self._analysis_cache[self._selected_drive] = generate_demo_space_analysis(self._selected_drive)
            self._treemap_folder = None
            self._render_space_analysis()
            return

        self._scanning_drive = self._selected_drive
        self._treemap_folder = None
        self.scan_status_lbl.setText(self._tr.t("storage.scan_starting", drive=f"{self._scanning_drive}:"))
        self.engine_badge.setVisible(False)
        worker = DiskSpaceScanWorker(drive_letter=self._scanning_drive, prefer_mft=True, parent=self)
        worker.progress_updated.connect(self._on_scan_progress)
        worker.scan_finished.connect(self._on_scan_finished)
        self._active_worker = worker
        self._update_selected_drive_ui()
        worker.start()

    def _cancel_space_scan(self) -> None:
        if self._active_worker is not None:
            self._active_worker.cancel()

    def _on_scan_progress(self, files: int, total_bytes: object) -> None:
        if self._scanning_drive:
            safe_bytes = max(0, int(total_bytes or 0))
            self.scan_status_lbl.setText(
                self._tr.t(
                    "storage.scan_progress",
                    drive=f"{self._scanning_drive}:",
                    files=f"{files:,}",
                    size=format_bytes(safe_bytes),
                )
            )

    def _on_scan_finished(self, result: object) -> None:
        self._active_worker = None
        self._scanning_drive = ""
        self._update_selected_drive_ui()
        if not isinstance(result, DiskSpaceAnalysis):
            return
        if result.error:
            self.scan_status_lbl.setText(result.error)
            return
        if result.cancelled:
            self.scan_status_lbl.setText(self._tr.t("storage.scan_cancelled"))
            return
        self._analysis_cache[result.drive_letter] = result
        self._treemap_folder = result.root_node
        if result.drive_letter == self._selected_drive:
            self._render_space_analysis()

    def _on_windows_toggle(self) -> None:
        self._render_space_analysis()

    # ------------------------------------------------------------------
    # Render Helpers
    # ------------------------------------------------------------------
    def _clear_categories_layout(self) -> None:
        while self.cats_layout.count():
            item = self.cats_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()
            elif item.layout() is not None:
                sub = item.layout()
                while sub.count():
                    si = sub.takeAt(0)
                    sw = si.widget()
                    if sw is not None:
                        sw.hide()
                        sw.setParent(None)
                        sw.deleteLater()

    def _update_engine_badge(self, analysis: DiskSpaceAnalysis | None) -> None:
        if analysis is None:
            self.engine_badge.setVisible(False)
            self.engine_badge.setToolTip("")
            return
        secs = f"{analysis.scan_duration_s:.1f}"
        if analysis.scan_engine == "ntfs_mft":
            self.engine_badge.setText(self._tr.t("storage.engine_mft", secs=secs))
            self.engine_badge.setToolTip("NTFS $MFT (read-only direct volume scan)")
        elif analysis.scan_engine == "demo":
            self.engine_badge.setText(self._tr.t("storage.engine_demo", secs=secs))
            self.engine_badge.setToolTip("")
        else:
            self.engine_badge.setText(self._tr.t("storage.engine_parallel", secs=secs))
            r = analysis.mft_fallback_reason
            if r == "not_admin":
                tip = self._tr.t("storage.mft_hint_not_admin")
            elif r == "access_denied":
                tip = self._tr.t("storage.mft_hint_access_denied")
            elif r == "not_ntfs":
                tip = self._tr.t("storage.mft_hint_not_ntfs")
            elif r:
                tip = self._tr.t("storage.mft_hint_fallback", reason=r)
            else:
                tip = ""
            self.engine_badge.setToolTip(tip)
        self.engine_badge.setVisible(True)

    def _render_space_analysis(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)
        include_win = self.show_win_cb.isChecked()
        analysis = self._analysis_cache.get(self._selected_drive) if self._selected_drive else None
        self._clear_categories_layout()
        self._update_engine_badge(analysis)

        if analysis is None:
            self.donut.set_data([], "—", tr.t("storage.not_scanned"))
            if not self._scanning_drive:
                self.scan_status_lbl.setText(tr.t("storage.scan_prompt"))
            empty = QLabel(tr.t("storage.scan_empty_hint"))
            empty.setObjectName("mutedLabel")
            empty.setWordWrap(True)
            self.cats_layout.addWidget(empty)
            self.cats_layout.addStretch(1)
            self.folders_table.setRowCount(0)
            self.tree_model.set_analysis_root(None, self._selected_drive or "C", include_win)
            self.treemap.set_folder(None, f"{self._selected_drive or 'C'}:\\", include_win)
            self._rebuild_breadcrumbs(None)
            self.large_files_table.setRowCount(0)
            self.files_count_badge.setText("0")
            self.ext_table.setRowCount(0)
            return

        cats: list[StorageCategoryItem] = [
            c for c in analysis.categories
            if include_win or not c.is_windows_system
        ]
        cats.sort(key=lambda c: c.bytes_used, reverse=True)
        total_visible = sum(c.bytes_used for c in cats)
        total_files = sum(c.file_count for c in cats)

        if not self._scanning_drive:
            self.scan_status_lbl.setText(
                tr.t(
                    "storage.scan_summary",
                    drive=f"{analysis.drive_letter}:",
                    files=f"{total_files:,}",
                    size=format_bytes(total_visible),
                )
            )

        segs = [
            (tr.t(f"storage.cat_{c.key}"), float(c.bytes_used), category_color(c.key, self._theme))
            for c in cats
        ]
        self.donut.set_data(segs, format_bytes(total_visible), tr.t("storage.donut_sub"))

        if not cats:
            lbl = QLabel(tr.t("storage.no_categories"))
            lbl.setObjectName("mutedLabel")
            self.cats_layout.addWidget(lbl)
        else:
            for c in cats:
                pct = (c.bytes_used / total_visible * 100.0) if total_visible > 0 else 0.0
                col = category_color(c.key, self._theme)
                row_w = QWidget()
                rl = QHBoxLayout(row_w)
                rl.setContentsMargins(0, 0, 0, 0)
                rl.setSpacing(8)

                dot = QLabel()
                dot.setFixedSize(10, 10)
                dot.setStyleSheet(f"background:{col}; border-radius:5px; border:none;")
                name_lbl = QLabel(tr.t(f"storage.cat_{c.key}"))
                name_lbl.setMinimumWidth(105)
                name_lbl.setMaximumWidth(155)
                name_lbl.setStyleSheet("font-size: 12px; font-weight: 600; border:none;")
                bar = QProgressBar()
                bar.setRange(0, 1000)
                bar.setValue(int(round(pct * 10)))
                bar.setTextVisible(False)
                bar.setFixedHeight(8)
                bar.setStyleSheet(
                    f"QProgressBar {{ background:{p['input_bg']}; border:none; border-radius:4px; }}"
                    f"QProgressBar::chunk {{ background:{col}; border-radius:4px; }}"
                )
                val_lbl = QLabel(f"{format_bytes(c.bytes_used)}  ({pct:.1f}%)")
                val_lbl.setFont(self._mono_font)
                val_lbl.setMinimumWidth(100)
                val_lbl.setMaximumWidth(135)
                val_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                val_lbl.setStyleSheet(f"color:{p['text_muted']}; font-size:11px; border:none;")

                rl.addWidget(dot)
                rl.addWidget(name_lbl)
                rl.addWidget(bar, 1)
                rl.addWidget(val_lbl)
                self.cats_layout.addWidget(row_w)
        self.cats_layout.addStretch(1)

        # Top folders table (Summary tab)
        folders: list[FolderUsageItem] = analysis.top_folders_all if include_win else analysis.top_folders_non_windows
        self.folders_table.setSortingEnabled(False)
        self.folders_table.setRowCount(len(folders))
        for row, f in enumerate(folders):
            name_i = QTableWidgetItem(f.name)
            name_i.setFont(self._bold_font)
            name_i.setData(Qt.ItemDataRole.UserRole, f.path)
            path_i = QTableWidgetItem(f.path)
            path_i.setForeground(QColor(p["text_muted"]))
            size_i = _NumericTableItem(format_bytes(f.bytes_used), f.bytes_used)
            size_i.setFont(self._mono_font)
            size_i.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            type_txt = tr.t("storage.folder_system") if f.is_windows_system else tr.t("storage.folder_user")
            type_i = QTableWidgetItem(type_txt)
            type_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if f.is_windows_system:
                type_i.setForeground(QColor(p["text_muted"]))
            self.folders_table.setItem(row, 0, name_i)
            self.folders_table.setItem(row, 1, path_i)
            self.folders_table.setItem(row, 2, size_i)
            self.folders_table.setItem(row, 3, type_i)
        self.folders_table.resizeColumnsToContents()
        hdr = self.folders_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)

        # Sub-tab 2: Folder Tree & Treemap
        root = analysis.root_node
        if self._treemap_folder is None or (
            root is not None and (not include_win) and self._treemap_folder.is_windows_system
        ):
            self._treemap_folder = root
        self.tree_model.set_analysis_root(root, analysis.drive_letter, include_win)
        self.treemap.set_folder(self._treemap_folder, f"{analysis.drive_letter}:\\", include_win)
        self._rebuild_breadcrumbs(self._treemap_folder)

        # Sub-tab 3: Largest Files & Extensions
        self._render_largest_files_table()
        self._render_extensions_table(analysis, include_win)

    def _render_largest_files_table(self) -> None:
        tr = self._tr
        p = get_palette(self._theme)
        include_win = self.show_win_cb.isChecked()
        analysis = self._analysis_cache.get(self._selected_drive) if self._selected_drive else None
        if analysis is None:
            self.large_files_table.setRowCount(0)
            self.files_count_badge.setText("0")
            return
        pool: list[LargeFileItem] = analysis.largest_files_all if include_win else analysis.largest_files_non_windows
        query = self.files_search_edit.text().strip().lower()
        if query:
            pool = [
                f for f in pool
                if query in f.name.lower() or query in f.folder.lower() or query in f.ext.lower()
            ]
        self.files_count_badge.setText(str(len(pool)))
        self.large_files_table.setSortingEnabled(False)
        self.large_files_table.setRowCount(len(pool))
        for row, f in enumerate(pool):
            nm = QTableWidgetItem(f.name)
            nm.setFont(self._bold_font)
            nm.setData(Qt.ItemDataRole.UserRole, f.path)
            fol = QTableWidgetItem(f.folder)
            fol.setForeground(QColor(p["text_muted"]))
            cat_i = QTableWidgetItem(tr.t(f"storage.cat_{f.category}"))
            cat_i.setForeground(QColor(category_color(f.category, self._theme)))
            cat_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            sz_i = _NumericTableItem(format_bytes(f.size_bytes), f.size_bytes)
            sz_i.setFont(self._mono_font)
            sz_i.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            dt_i = _NumericTableItem(_format_mtime(f.mtime), f.mtime)
            dt_i.setFont(self._mono_font)
            dt_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.large_files_table.setItem(row, 0, nm)
            self.large_files_table.setItem(row, 1, fol)
            self.large_files_table.setItem(row, 2, cat_i)
            self.large_files_table.setItem(row, 3, sz_i)
            self.large_files_table.setItem(row, 4, dt_i)
        self.large_files_table.setSortingEnabled(True)
        eh = self.large_files_table.horizontalHeader()
        eh.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.large_files_table.setColumnWidth(0, 220)
        eh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        eh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        eh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        eh.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)

    def _render_extensions_table(self, analysis: DiskSpaceAnalysis, include_win: bool) -> None:
        tr = self._tr
        rows = []
        total_bytes = 0
        for ext_item in analysis.extensions:
            b = ext_item.bytes_all if include_win else ext_item.bytes_non_windows
            f = ext_item.files_all if include_win else ext_item.files_non_windows
            if b > 0 or f > 0:
                rows.append((ext_item, b, f))
                total_bytes += b
        rows.sort(key=lambda t: t[1], reverse=True)
        rows = rows[:100]

        self.ext_table.setSortingEnabled(False)
        self.ext_table.setRowCount(len(rows))
        for r_idx, (ext_item, b, f_cnt) in enumerate(rows):
            ext_lbl = ext_item.ext if ext_item.ext else tr.t("storage.no_ext")
            e_i = QTableWidgetItem(ext_lbl)
            e_i.setFont(self._bold_font)
            pct = (b / total_bytes * 100.0) if total_bytes > 0 else 0.0
            p_i = _NumericTableItem(f"{pct:.1f}%", pct)
            p_i.setData(Qt.ItemDataRole.UserRole, pct)
            p_i.setData(Qt.ItemDataRole.UserRole + 1, category_color(ext_item.category, self._theme))
            s_i = _NumericTableItem(format_bytes(b), b)
            s_i.setFont(self._mono_font)
            s_i.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            c_i = _NumericTableItem(f"{f_cnt:,}", f_cnt)
            c_i.setFont(self._mono_font)
            c_i.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            cat_i = QTableWidgetItem(tr.t(f"storage.cat_{ext_item.category}"))
            cat_i.setForeground(QColor(category_color(ext_item.category, self._theme)))
            cat_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.ext_table.setItem(r_idx, 0, e_i)
            self.ext_table.setItem(r_idx, 1, p_i)
            self.ext_table.setItem(r_idx, 2, s_i)
            self.ext_table.setItem(r_idx, 3, c_i)
            self.ext_table.setItem(r_idx, 4, cat_i)
        self.ext_table.setSortingEnabled(True)
        eh = self.ext_table.horizontalHeader()
        eh.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.ext_table.setColumnWidth(0, 140)
        eh.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.ext_table.setColumnWidth(1, 130)
        eh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        eh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        eh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)

    # ------------------------------------------------------------------
    # Tree / Treemap Navigation & Read-Only Context Menus
    # ------------------------------------------------------------------
    def _rebuild_breadcrumbs(self, node: FileTreeNode | None) -> None:
        while self.breadcrumb_layout.count():
            it = self.breadcrumb_layout.takeAt(0)
            w = it.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        if node is None:
            self.treemap_up_btn.setEnabled(False)
            return
        chain: list[FileTreeNode] = []
        cur: FileTreeNode | None = node
        while cur is not None:
            chain.append(cur)
            cur = cur.parent
        chain.reverse()
        self.treemap_up_btn.setEnabled(node.parent is not None)
        p = get_palette(self._theme)
        for idx, seg in enumerate(chain):
            if idx > 0:
                sep = QLabel("›")
                sep.setStyleSheet(f"color:{p['text_muted']}; font-size:11px;")
                self.breadcrumb_layout.addWidget(sep)
            btn = QPushButton(seg.name)
            btn.setProperty("variant", "ghost")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setFixedHeight(22)
            btn.setStyleSheet(
                f"font-size:11px; padding:1px 6px; font-weight:{'700' if idx == len(chain) - 1 else '400'};"
            )
            btn.clicked.connect(lambda _=False, n=seg: self._focus_treemap_folder(n))
            self.breadcrumb_layout.addWidget(btn)

    def _focus_treemap_folder(self, folder: FileTreeNode | None) -> None:
        if folder is None or not folder.is_dir:
            return
        analysis = self._analysis_cache.get(self._selected_drive)
        if analysis is None:
            return
        self._treemap_folder = folder
        self.treemap.set_folder(folder, f"{analysis.drive_letter}:\\", self.show_win_cb.isChecked())
        self._rebuild_breadcrumbs(folder)
        idx = self.tree_model.index_for_node(folder)
        if idx.isValid():
            self.tree_view.setCurrentIndex(idx)
            self.tree_view.expand(idx)
            self.tree_view.scrollTo(idx)

    def _treemap_go_up(self) -> None:
        if self._treemap_folder is not None and self._treemap_folder.parent is not None:
            self._focus_treemap_folder(self._treemap_folder.parent)

    def _on_tree_clicked(self, index: QModelIndex) -> None:
        node = self.tree_model.node_from_index(index)
        if node is None:
            return
        if node.is_dir:
            self._treemap_folder = node
            analysis = self._analysis_cache.get(self._selected_drive)
            if analysis is not None:
                self.treemap.set_folder(node, f"{analysis.drive_letter}:\\", self.show_win_cb.isChecked())
            self._rebuild_breadcrumbs(node)
        else:
            self.treemap.set_selected_node(node)

    def _on_tree_double_clicked(self, index: QModelIndex) -> None:
        node = self.tree_model.node_from_index(index)
        if node is None:
            return
        if not node.is_dir:
            _reveal_in_explorer(self.tree_model.full_path(node))

    def _on_treemap_clicked(self, node: object) -> None:
        if not isinstance(node, FileTreeNode):
            return
        idx = self.tree_model.index_for_node(node)
        if idx.isValid():
            self.tree_view.setCurrentIndex(idx)
            self.tree_view.scrollTo(idx)

    def _on_treemap_activated(self, node: object) -> None:
        if not isinstance(node, FileTreeNode):
            return
        if node.is_dir:
            self._focus_treemap_folder(node)
        else:
            _reveal_in_explorer(self.tree_model.full_path(node))

    def _show_path_context_menu(self, path: str, global_pos: QPoint, zoom_node: FileTreeNode | None = None) -> None:
        if not path:
            return
        menu = QMenu(self)
        act_open = QAction(self._tr.t("storage.ctx_show_explorer"), menu)
        act_open.triggered.connect(lambda _=False, p_str=path: _reveal_in_explorer(p_str))
        menu.addAction(act_open)

        act_copy = QAction(self._tr.t("storage.ctx_copy_path"), menu)
        act_copy.triggered.connect(lambda _=False, p_str=path: QApplication.clipboard().setText(p_str))
        menu.addAction(act_copy)

        if zoom_node is not None and zoom_node.is_dir:
            menu.addSeparator()
            act_zoom = QAction(self._tr.t("storage.ctx_zoom_here"), menu)
            act_zoom.triggered.connect(lambda _=False, n=zoom_node: self._focus_treemap_folder(n))
            menu.addAction(act_zoom)
        menu.exec(global_pos)

    def _show_node_context_menu(self, node: object, global_pos: QPoint) -> None:
        if not isinstance(node, FileTreeNode):
            return
        self._show_path_context_menu(
            self.tree_model.full_path(node),
            global_pos,
            zoom_node=node if node.is_dir else None,
        )

    def _on_tree_context_menu(self, pos: QPoint) -> None:
        idx = self.tree_view.indexAt(pos)
        node = self.tree_model.node_from_index(idx)
        if node is not None:
            self._show_node_context_menu(node, self.tree_view.viewport().mapToGlobal(pos))

    def _on_folders_context_menu(self, pos: QPoint) -> None:
        item = self.folders_table.itemAt(pos)
        if item is None:
            return
        first = self.folders_table.item(item.row(), 0)
        path = str(first.data(Qt.ItemDataRole.UserRole) or "") if first is not None else ""
        self._show_path_context_menu(path, self.folders_table.viewport().mapToGlobal(pos))

    def _on_large_files_context_menu(self, pos: QPoint) -> None:
        item = self.large_files_table.itemAt(pos)
        if item is None:
            return
        first = self.large_files_table.item(item.row(), 0)
        path = str(first.data(Qt.ItemDataRole.UserRole) or "") if first is not None else ""
        self._show_path_context_menu(path, self.large_files_table.viewport().mapToGlobal(pos))

    def _on_folder_double_clicked(self, row: int, _col: int) -> None:
        item = self.folders_table.item(row, 0)
        if item is None:
            return
        path = str(item.data(Qt.ItemDataRole.UserRole) or "")
        _reveal_in_explorer(path)

    def _on_large_file_double_clicked(self, row: int, _col: int) -> None:
        item = self.large_files_table.item(row, 0)
        if item is None:
            return
        path = str(item.data(Qt.ItemDataRole.UserRole) or "")
        _reveal_in_explorer(path)

    # ------------------------------------------------------------------
    # Installed Applications
    # ------------------------------------------------------------------
    def _sync_apps_drive_filter(self) -> None:
        prev = self.apps_drive_combo.currentData()
        drives = sorted({a.drive_letter for a in self._installed_apps if a.drive_letter} | {v.letter for v in self._volumes})
        self.apps_drive_combo.blockSignals(True)
        self.apps_drive_combo.clear()
        self.apps_drive_combo.addItem(self._tr.t("storage.all_drives"), "")
        target_idx = 0
        for idx, ltr in enumerate(drives, start=1):
            self.apps_drive_combo.addItem(f"{ltr}:", ltr)
            if prev and prev == ltr:
                target_idx = idx
        self.apps_drive_combo.setCurrentIndex(target_idx)
        self.apps_drive_combo.blockSignals(False)

    def _render_apps_table(self) -> None:
        p = get_palette(self._theme)
        query = self.apps_search_edit.text().strip().lower()
        drive_filter = str(self.apps_drive_combo.currentData() or "")

        filtered: list[InstalledAppInfo] = []
        for app in self._installed_apps:
            if drive_filter and app.drive_letter != drive_filter:
                continue
            if query and query not in app.name.lower() and query not in app.publisher.lower():
                continue
            filtered.append(app)

        total_size = sum(a.size_bytes for a in filtered if a.size_bytes > 0)
        self.apps_summary_badge.setText(
            self._tr.t("storage.apps_summary", count=len(filtered), size=format_bytes(total_size))
        )

        self.apps_table.setSortingEnabled(False)
        self.apps_table.setRowCount(len(filtered))
        for row, app in enumerate(filtered):
            name_i = QTableWidgetItem(app.name)
            name_i.setFont(self._bold_font)
            pub_i = QTableWidgetItem(app.publisher or "—")
            pub_i.setForeground(QColor(p["text_muted"]))
            ver_i = QTableWidgetItem(app.version or "—")
            ver_i.setFont(self._mono_font)
            ver_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            drv_i = QTableWidgetItem(f"{app.drive_letter}:" if app.drive_letter else "—")
            drv_i.setFont(self._mono_font)
            drv_i.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            size_txt = format_bytes(app.size_bytes) if app.size_bytes > 0 else "—"
            size_i = _NumericTableItem(size_txt, app.size_bytes)
            size_i.setFont(self._mono_font)
            size_i.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.apps_table.setItem(row, 0, name_i)
            self.apps_table.setItem(row, 1, pub_i)
            self.apps_table.setItem(row, 2, ver_i)
            self.apps_table.setItem(row, 3, drv_i)
            self.apps_table.setItem(row, 4, size_i)
        self.apps_table.setSortingEnabled(True)
        ah = self.apps_table.horizontalHeader()
        ah.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        ah.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.apps_table.setColumnWidth(1, 200)
        ah.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        ah.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        ah.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self._sync_uninst_button()

    def _sync_uninst_button(self) -> None:
        row = self.apps_table.currentRow()
        has_sel = row >= 0 and self.apps_table.item(row, 0) is not None
        self.open_uninst_btn.setEnabled(has_sel)

    def _on_open_in_uninstaller(self) -> None:
        row = self.apps_table.currentRow()
        if row < 0:
            return
        item = self.apps_table.item(row, 0)
        if item is not None and item.text().strip():
            self.open_in_uninstaller_requested.emit(item.text().strip())
