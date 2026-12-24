"""Unified Driver Health & Graphic Drivers (NVIDIA/AMD/Intel) tab."""

from __future__ import annotations

import html

from PyQt6.QtCore import QSize, Qt, QUrl
from PyQt6.QtGui import QColor, QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.driver_scanner import DriverRecord, DriverScanResult, GpuDriverInfo
from core.i18n import Translator
from core.update_analyzer import PendingUpdate
from ui.icons import make_icon, make_pixmap
from ui.styles import get_palette


class DriversTabWidget(QWidget):
    """Displays featured GPU Driver Health cards and searchable PnP driver inventory."""

    def __init__(self, translator: Translator, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = theme
        self._scan: DriverScanResult | None = None
        self._filtered: list[DriverRecord] = []
        self._pending_drivers: list[PendingUpdate] = []
        self._mono_font = QFont("Consolas", 10)
        self._bold_font = QFont()
        self._bold_font.setWeight(QFont.Weight.Bold)
        self._build_ui()

    def _build_ui(self) -> None:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        # Featured Graphic Drivers Section
        self.gpu_section_card = QFrame()
        self.gpu_section_card.setProperty("card", True)
        gl = QVBoxLayout(self.gpu_section_card)
        gl.setContentsMargins(14, 12, 14, 12)
        gl.setSpacing(8)
        gh = QHBoxLayout()
        gh.setSpacing(8)
        self.gpu_icon_lbl = QLabel()
        self.gpu_icon_lbl.setFixedSize(16, 16)
        self.gpu_section_lbl = QLabel()
        self.gpu_section_lbl.setObjectName("sectionTitle")
        self.gpu_wu_badge = QLabel()
        self.gpu_wu_badge.setVisible(False)
        gh.addWidget(self.gpu_icon_lbl)
        gh.addWidget(self.gpu_section_lbl)
        gh.addWidget(self.gpu_wu_badge, 0, Qt.AlignmentFlag.AlignLeft)
        gh.addStretch(1)
        gl.addLayout(gh)

        self.gpu_cards_row = QHBoxLayout()
        self.gpu_cards_row.setSpacing(12)
        gl.addLayout(self.gpu_cards_row)
        lay.addWidget(self.gpu_section_card)

        # Summary Pills + Filter Bar
        bar = QFrame()
        bar.setObjectName("filterBar")
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(14, 8, 14, 8)
        bl.setSpacing(10)

        self.search_icon = QLabel()
        self.search_icon.setFixedSize(16, 16)
        bl.addWidget(self.search_icon)

        self.search_edit = QLineEdit()
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._apply_filters)
        bl.addWidget(self.search_edit, 1)

        self.status_filter = QComboBox()
        self.status_filter.setMinimumWidth(145)
        self.status_filter.currentIndexChanged.connect(self._apply_filters)
        bl.addWidget(self.status_filter)

        self.class_filter = QComboBox()
        self.class_filter.setMinimumWidth(140)
        self.class_filter.currentIndexChanged.connect(self._apply_filters)
        bl.addWidget(self.class_filter)

        self.stat_total_lbl = QLabel("—")
        self.stat_prob_lbl = QLabel("—")
        bl.addWidget(self.stat_total_lbl)
        bl.addWidget(self.stat_prob_lbl)
        lay.addWidget(bar)

        # Drivers Table + Detail Inspector
        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(32)
        self.table.setWordWrap(False)
        self.table.setShowGrid(False)
        self.table.horizontalHeader().setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self.table.itemSelectionChanged.connect(self._on_selected)
        splitter.addWidget(self.table)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        insp = QWidget()
        il = QVBoxLayout(insp)
        il.setContentsMargins(6, 2, 8, 12)
        il.setSpacing(10)

        self.det_card = QFrame()
        self.det_card.setProperty("card", True)
        dl = QVBoxLayout(self.det_card)
        dl.setContentsMargins(14, 12, 14, 12)
        dl.setSpacing(8)
        self.det_badge = QLabel()
        self.det_badge.setVisible(False)
        dl.addWidget(self.det_badge, 0, Qt.AlignmentFlag.AlignLeft)
        self.det_title = QLabel()
        self.det_title.setStyleSheet("font-size: 14px; font-weight: 700;")
        self.det_title.setWordWrap(True)
        dl.addWidget(self.det_title)
        self.det_meta = QLabel()
        self.det_meta.setWordWrap(True)
        self.det_meta.setTextFormat(Qt.TextFormat.RichText)
        dl.addWidget(self.det_meta)
        il.addWidget(self.det_card)
        il.addStretch(1)

        scroll.setWidget(insp)
        splitter.addWidget(scroll)
        splitter.setSizes([720, 340])
        lay.addWidget(splitter, 1)

    def _health_color(self, state: str) -> str:
        p = get_palette(self._theme)
        return {
            "healthy": p["healthy"],
            "attention": p["warning"],
            "outdated": p["warning"],
            "warning": p["high"],
            "error": p["critical"],
            "critical": p["critical"],
        }.get(state, p["text_muted"])

    def set_scan_result(self, scan: DriverScanResult | None) -> None:
        self._scan = scan
        self._rebuild_class_filter()
        self._rebuild_gpu_cards()
        self._refresh_stats()
        self._apply_filters()

    def set_pending_driver_updates(self, pending_drivers: list[PendingUpdate]) -> None:
        self._pending_drivers = list(pending_drivers)
        p = get_palette(self._theme)
        if pending_drivers:
            self.gpu_wu_badge.setText(self._tr.t("drv.wu_driver_available", count=len(pending_drivers)))
            self.gpu_wu_badge.setStyleSheet(
                f"background:{p['accent_soft']}; color:{p['accent']}; border-radius:8px; padding:2px 8px; font-size:11px; font-weight:600;"
            )
            self.gpu_wu_badge.setVisible(True)
        else:
            self.gpu_wu_badge.setVisible(False)

    def _rebuild_class_filter(self) -> None:
        prev = self.class_filter.currentData()
        self.class_filter.blockSignals(True)
        self.class_filter.clear()
        self.class_filter.addItem(self._tr.t("drv.class_all"), "all")
        if self._scan:
            classes = sorted({d.device_class for d in self._scan.drivers if d.device_class})
            for cls_name in classes:
                self.class_filter.addItem(cls_name, cls_name)
        self.class_filter.setCurrentIndex(max(0, self.class_filter.findData(prev)))
        self.class_filter.blockSignals(False)

    def _clear_gpu_cards(self) -> None:
        while self.gpu_cards_row.count():
            item = self.gpu_cards_row.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()

    def _rebuild_gpu_cards(self) -> None:
        self._clear_gpu_cards()
        p = get_palette(self._theme)
        tr = self._tr
        gpus = self._scan.gpus if self._scan else []
        if not gpus:
            lbl = QLabel(tr.t("drv.no_gpu"))
            lbl.setObjectName("kpiSub")
            self.gpu_cards_row.addWidget(lbl)
            return

        vendor_colors = {"NVIDIA": "#22c55e", "AMD": "#ef4444", "Intel": "#38bdf8"}
        for gpu in gpus:
            card = QFrame()
            card.setStyleSheet(
                f"background:{p['input_bg']}; border:1px solid {p['border']}; border-radius:10px;"
            )
            cl = QVBoxLayout(card)
            cl.setContentsMargins(12, 10, 12, 10)
            cl.setSpacing(6)

            top = QHBoxLayout()
            top.setSpacing(6)
            vcol = vendor_colors.get(gpu.vendor, p["primary"])
            v_badge = QLabel(gpu.vendor)
            v_badge.setStyleSheet(
                f"background:{p['card']}; color:{vcol}; border:1px solid {vcol}; "
                "border-radius:6px; padding:1px 7px; font-size:10px; font-weight:700;"
            )
            top.addWidget(v_badge)

            hcol = self._health_color(gpu.health_state)
            h_badge = QLabel(tr.t(f"drv.gpu_state_{gpu.health_state}").upper())
            h_badge.setStyleSheet(
                f"color:{hcol}; font-size:10px; font-weight:700; border:none;"
            )
            top.addWidget(h_badge)
            top.addStretch(1)
            cl.addLayout(top)

            name_lbl = QLabel(gpu.name)
            name_lbl.setStyleSheet("font-size:13px; font-weight:700; border:none;")
            name_lbl.setWordWrap(True)
            cl.addWidget(name_lbl)

            ver_txt = gpu.friendly_version
            if gpu.friendly_version != gpu.driver_version:
                ver_txt = f"{gpu.friendly_version} ({gpu.driver_version})"
            dt_txt = gpu.driver_date.strftime("%Y-%m-%d") if gpu.driver_date else "N/A"
            age_txt = f"{gpu.age_days} {tr.t('toolbar.days_suffix')}" if gpu.age_days >= 0 else "—"
            info_lbl = QLabel(
                f"<span style='color:{p['text_muted']}; font-size:11px;'>"
                f"{html.escape(tr.t('drv.version'))}: <b style='color:{p['text']};'>{html.escape(ver_txt)}</b><br/>"
                f"{html.escape(tr.t('col.date'))}: <b style='color:{p['text']};'>{html.escape(dt_txt)}</b> ({html.escape(age_txt)})<br/>"
                f"{html.escape(tr.t('drv.crashes'))}: <b style='color:{p['critical'] if gpu.crash_count else p['healthy']};'>{gpu.crash_count}</b>"
                f"</span>"
            )
            info_lbl.setStyleSheet("border:none;")
            info_lbl.setTextFormat(Qt.TextFormat.RichText)
            cl.addWidget(info_lbl)

            if gpu.download_url:
                btn = QPushButton(tr.t("drv.official_page"))
                btn.setIcon(make_icon("external_link", p["accent"], 13))
                btn.setIconSize(QSize(13, 13))
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                btn.clicked.connect(lambda _=False, url=gpu.download_url: QDesktopServices.openUrl(QUrl(url)))
                cl.addWidget(btn, 0, Qt.AlignmentFlag.AlignLeft)

            self.gpu_cards_row.addWidget(card, 1)

    def _refresh_stats(self) -> None:
        p = get_palette(self._theme)
        tr = self._tr
        drvs = self._scan.drivers if self._scan else []
        prob = sum(1 for d in drvs if d.health_state in {"critical", "warning", "outdated"})
        self.stat_total_lbl.setText(f"{tr.t('drv.total')}: {len(drvs)}")
        self.stat_total_lbl.setStyleSheet(
            f"background:{p['card_alt']}; color:{p['text']}; border:1px solid {p['border']}; border-radius:8px; padding:3px 9px; font-size:11px; font-weight:600;"
        )
        self.stat_prob_lbl.setText(f"{tr.t('drv.attention_count')}: {prob}")
        fg = p["warning"] if prob > 0 else p["healthy"]
        bg = p["medium_soft"] if prob > 0 else p["healthy_soft"]
        self.stat_prob_lbl.setStyleSheet(
            f"background:{bg}; color:{fg}; border-radius:8px; padding:3px 9px; font-size:11px; font-weight:600;"
        )

    def _apply_filters(self) -> None:
        p = get_palette(self._theme)
        tr = self._tr
        query = self.search_edit.text().strip().lower()
        st = self.status_filter.currentData() or "all"
        cls_f = self.class_filter.currentData() or "all"

        filtered: list[DriverRecord] = []
        for d in (self._scan.drivers if self._scan else []):
            if st == "problematic" and d.health_state not in {"critical", "warning"}:
                continue
            if st == "outdated" and d.health_state != "outdated":
                continue
            if st == "unsigned" and d.is_signed:
                continue
            if st == "healthy" and d.health_state != "healthy":
                continue
            if cls_f != "all" and d.device_class != cls_f:
                continue
            if query:
                if query not in f"{d.device_name} {d.device_class} {d.manufacturer} {d.driver_version} {d.inf_name}".lower():
                    continue
            filtered.append(d)

        self._filtered = filtered
        self.table.blockSignals(True)
        self.table.setRowCount(len(filtered))
        for row, d in enumerate(filtered):
            st_item = QTableWidgetItem(tr.t(f"drv.state_{d.health_state}").upper())
            st_item.setForeground(QColor(self._health_color(d.health_state)))
            st_item.setFont(self._bold_font)
            st_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            dev_item = QTableWidgetItem(d.device_name)
            cls_item = QTableWidgetItem(d.device_class)
            cls_item.setForeground(QColor(p["text_muted"]))
            ver_item = QTableWidgetItem(d.driver_version or "—")
            ver_item.setFont(self._mono_font)
            dt_txt = d.driver_date.strftime("%Y-%m-%d") if d.driver_date else "N/A"
            dt_item = QTableWidgetItem(dt_txt)
            dt_item.setForeground(QColor(p["text_muted"]))
            sig_item = QTableWidgetItem(tr.t("report.yes") if d.is_signed else tr.t("report.no"))
            sig_item.setForeground(QColor(p["healthy"] if d.is_signed else p["critical"]))
            sig_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            ev_item = QTableWidgetItem(str(d.related_events) if d.related_events else "—")
            ev_item.setFont(self._mono_font)
            ev_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if d.related_events > 0:
                ev_item.setForeground(QColor(p["high"]))

            self.table.setItem(row, 0, st_item)
            self.table.setItem(row, 1, dev_item)
            self.table.setItem(row, 2, cls_item)
            self.table.setItem(row, 3, ver_item)
            self.table.setItem(row, 4, dt_item)
            self.table.setItem(row, 5, sig_item)
            self.table.setItem(row, 6, ev_item)

        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.blockSignals(False)

        if filtered:
            self.table.selectRow(0)
            self._show_detail(filtered[0])
        else:
            self.det_badge.setVisible(False)
            self.det_title.setText(tr.t("drv.empty"))
            self.det_meta.setText("")

    def _on_selected(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._filtered):
            self._show_detail(self._filtered[idx])

    def _show_detail(self, d: DriverRecord) -> None:
        p = get_palette(self._theme)
        tr = self._tr
        col = self._health_color(d.health_state)
        self.det_badge.setVisible(True)
        self.det_badge.setText(tr.t(f"drv.state_{d.health_state}").upper())
        self.det_badge.setStyleSheet(
            f"background:{p['card_alt']}; color:{col}; border:1px solid {col}; "
            "border-radius:10px; padding:3px 10px; font-size:11px; font-weight:700;"
        )
        self.det_title.setText(d.device_name)
        dt_txt = d.driver_date.strftime("%Y-%m-%d") if d.driver_date else "N/A"
        age_txt = f"{d.age_days} {tr.t('toolbar.days_suffix')}" if d.age_days >= 0 else "—"
        rows = [
            (tr.t("drv.col_class"), d.device_class or "—"),
            (tr.t("drv.manufacturer"), d.manufacturer or "—"),
            (tr.t("drv.version"), d.driver_version or "—"),
            (tr.t("col.date"), f"{dt_txt} ({age_txt})"),
            (tr.t("drv.inf"), d.inf_name or "—"),
            (tr.t("drv.col_signed"), tr.t("report.yes") if d.is_signed else tr.t("report.no")),
            (tr.t("drv.signer"), d.signer or "—"),
            (tr.t("drv.error_code"), str(d.error_code) if d.error_code else "0 (OK)"),
            (tr.t("drv.col_events"), str(d.related_events)),
        ]
        self.det_meta.setText(
            "<table style='font-size:12px;'>"
            + "".join(
                f"<tr><td style='color:{p['text_muted']}; padding:2px 8px 2px 0;'>{html.escape(k)}:</td>"
                f"<td style='color:{p['text']}; font-weight:600; padding:2px 0;'>{html.escape(v)}</td></tr>"
                for k, v in rows
            )
            + "</table>"
        )

    def apply_theme(self, theme: str) -> None:
        self._theme = theme
        p = get_palette(theme)
        self.gpu_icon_lbl.setPixmap(make_pixmap("driver", p["accent"], 16))
        self.search_icon.setPixmap(make_pixmap("search", p["text_muted"], 15))
        self._rebuild_gpu_cards()
        self._refresh_stats()
        self._apply_filters()

    def retranslate_ui(self) -> None:
        tr = self._tr
        self.gpu_section_lbl.setText(tr.t("drv.gpu_section"))
        self.search_edit.setPlaceholderText(tr.t("drv.search_placeholder"))

        prev_st = self.status_filter.currentData()
        self.status_filter.blockSignals(True)
        self.status_filter.clear()
        for k, tkey in (
            ("all", "drv.filter_all"),
            ("problematic", "drv.filter_problematic"),
            ("outdated", "drv.filter_outdated"),
            ("unsigned", "drv.filter_unsigned"),
            ("healthy", "drv.filter_healthy"),
        ):
            self.status_filter.addItem(tr.t(tkey), k)
        self.status_filter.setCurrentIndex(max(0, self.status_filter.findData(prev_st)))
        self.status_filter.blockSignals(False)

        self._rebuild_class_filter()
        self.table.setHorizontalHeaderLabels(
            [
                tr.t("report.status"),
                tr.t("drv.col_device"),
                tr.t("drv.col_class"),
                tr.t("drv.version"),
                tr.t("col.date"),
                tr.t("drv.col_signed"),
                tr.t("drv.col_events"),
            ]
        )
        self._rebuild_gpu_cards()
        self._refresh_stats()
        self._apply_filters()
