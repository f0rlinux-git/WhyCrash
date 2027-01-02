"""Tests for v2.0 timeline engine, timeline widget, PC health certificate, and guide dialog."""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QObject, pyqtSignal
from PyQt6.QtGui import QImage
from PyQt6.QtWidgets import QApplication

from core.analyzer import AnalysisReport, DumpFinding
from core.driver_scanner import DriverRecord, DriverScanResult, GpuDriverInfo
from core.dump_scanner import DumpScanResult, MinidumpInfo
from core.event_reader import EventRecord, HotfixRecord
from core.hardware_scanner import DiskHealthInfo, HardwareScanResult, SystemHardwareInfo
from core.health_certificate import (
    build_health_certificate_html,
    export_health_certificate_pdf,
    export_health_certificate_png,
)
from core.timeline_engine import (
    TAB_BSOD,
    TAB_DRIVERS,
    TAB_EVENTS,
    TAB_HARDWARE,
    TAB_UPDATES,
    build_unified_timeline,
    find_causality_hints,
)
from core.update_analyzer import UpdateEntry
from core.wer_scanner import AppCrashSummary
from ui.guide_dialog import _GUIDE_TOPICS, WhyCrashGuideDialog
from ui.timeline_widget import UnifiedTimelineWidget


_QAPP: QApplication | None = None


def _ensure_app() -> QApplication:
    global _QAPP
    inst = QApplication.instance()
    if inst is not None:
        return inst  # type: ignore[return-value]
    _QAPP = QApplication([])
    return _QAPP


class _FakeTranslator(QObject):
    language_changed = pyqtSignal(str)

    def __init__(self, language: str = "en") -> None:
        super().__init__()
        self.language = language

    def set_language(self, lang: str) -> None:
        self.language = lang
        self.language_changed.emit(lang)

    def t(self, key: str, **kwargs: object) -> str:
        # Simulate missing v2.0 locale keys so fallbacks are exercised
        return key


def _make_sample_report(now: datetime | None = None) -> AnalysisReport:
    ref = now or datetime(2027, 1, 10, 14, 0, 0)

    update_recent = UpdateEntry(
        title="2027-01 Cumulative Update for Windows 11",
        kb_id="KB5099999",
        category="security",
        installed_on=ref - timedelta(hours=30),
        result_status="succeeded",
    )
    update_old = UpdateEntry(
        title="2026-12 Preview Update",
        kb_id="KB5088888",
        category="optional",
        installed_on=ref - timedelta(days=15),
        result_status="succeeded",
    )
    hotfix_dup = HotfixRecord(
        hotfix_id="KB5099999",
        description="Security Update",
        installed_on=(ref - timedelta(hours=30)).date(),
        installed_by="SYSTEM",
    )
    gpu = GpuDriverInfo(
        name="NVIDIA GeForce RTX 4080",
        vendor="NVIDIA",
        driver_version="32.0.15.6636",
        friendly_version="566.36",
        driver_date=ref - timedelta(days=10),
        age_days=10,
        status="OK",
        error_code=0,
    )
    drv_recent = DriverRecord(
        device_name="Realtek PCIe GbE Controller",
        device_class="Net",
        manufacturer="Realtek",
        driver_version="10.72.0",
        driver_date=ref - timedelta(days=2),
        age_days=2,
        inf_name="oem42.inf",
        is_signed=True,
        signer="Microsoft Windows Hardware Compatibility Publisher",
    )
    drv_ancient = DriverRecord(
        device_name="Old USB Hub",
        device_class="USB",
        manufacturer="Generic",
        driver_version="1.0.0",
        driver_date=ref - timedelta(days=200),
        age_days=200,
        inf_name="usb.inf",
        is_signed=True,
        signer="Microsoft",
    )

    bsod_dump = MinidumpInfo(
        path=r"C:\Windows\Minidump\011027-9001-01.dmp",
        filename="011027-9001-01.dmp",
        size_bytes=2_400_000,
        timestamp=ref - timedelta(hours=12),
        dump_format="PAGEDU64 (Kernel x64)",
        bugcheck_code="0x000000D1",
        bugcheck_name="DRIVER_IRQL_NOT_LESS_OR_EQUAL",
        suspected_driver="rt640x64.sys",
    )
    lkr_dump = MinidumpInfo(
        path=r"C:\Windows\LiveKernelReports\WATCHDOG\WATCHDOG-01.dmp",
        filename="WATCHDOG-01.dmp",
        size_bytes=1_500_000,
        timestamp=ref - timedelta(hours=6),
        dump_format="PAGEDU64 (Kernel x64)",
        bugcheck_code="0x00000141",
        bugcheck_name="VIDEO_ENGINE_TIMEOUT_DETECTED",
        suspected_driver="nvlddmkm.sys",
        is_live_kernel=True,
        dump_source="LiveKernelReports",
    )
    ext_dump = MinidumpInfo(
        path=r"D:\Foreign\ext.dmp",
        filename="ext.dmp",
        size_bytes=900_000,
        timestamp=ref - timedelta(hours=3),
        dump_format="PAGEDU64 (Kernel x64)",
        bugcheck_code="0x00000050",
        is_external=True,
    )

    raw_events = [
        EventRecord(
            record_id=1,
            time_created=ref - timedelta(hours=20),
            log_name="System",
            provider="Microsoft-Windows-WHEA-Logger",
            event_id=19,
            level=3,
            message="Corrected hardware error on CPU APIC ID 4.",
        ),
        EventRecord(
            record_id=2,
            time_created=ref - timedelta(hours=19, minutes=56),
            log_name="System",
            provider="Microsoft-Windows-WHEA-Logger",
            event_id=19,
            level=3,
            message="Corrected hardware error on CPU APIC ID 4.",
        ),
        # KP41 within 5 minutes of BSOD dump -> should be deduplicated
        EventRecord(
            record_id=3,
            time_created=ref - timedelta(hours=12, minutes=1),
            log_name="System",
            provider="Microsoft-Windows-Kernel-Power",
            event_id=41,
            level=1,
            message="The system has rebooted without cleanly shutting down first.",
        ),
        # Standalone KP41 far from any dump -> should appear
        EventRecord(
            record_id=4,
            time_created=ref - timedelta(days=12),
            log_name="System",
            provider="Microsoft-Windows-Kernel-Power",
            event_id=41,
            level=1,
            message="Unexpected shutdown during sleep.",
        ),
    ]

    app_crashes = [
        AppCrashSummary(
            app_name="GameClient.exe",
            faulting_module="dxgi.dll",
            exception_code="0xc0000005",
            crash_count=3,
            last_seen=ref - timedelta(days=4),
            is_system_shell=False,
        )
    ]

    hw = HardwareScanResult(
        system=SystemHardwareInfo(
            cpu_name="AMD Ryzen 7 7800X3D",
            cpu_cores=8,
            cpu_logical=16,
            ram_total_bytes=32 * 1024**3,
            ram_sticks=2,
            ram_type="DDR5",
            ram_configured_speed_mhz=6000,
            ram_xmp_expo_status="active",
            board_manufacturer="ASUS",
            board_product="ROG STRIX B650E-F",
            bios_version="3024",
            bios_age_days=45,
            tpm_status="enabled",
            tpm_version="2.0",
            secure_boot="enabled",
            vbs_enabled=True,
            hvci_enabled=True,
            iommu_enabled=True,
            test_signing_enabled=False,
        ),
        disks=[
            DiskHealthInfo(
                device_id="0",
                friendly_name="Samsung SSD 990 PRO 2TB",
                media_type="NVMe",
                bus_type="NVMe",
                size_bytes=2 * 1000**4,
                health_status="healthy",
                temperature_c=41,
                wear_pct=4,
                power_on_hours=1420,
                data_written_bytes=18_500_000_000_000,
                serial_number="S73YNJ0X999999",
            )
        ],
    )

    return AnalysisReport(
        days=30,
        generated_at=ref,
        is_demo=True,
        raw_events=raw_events,
        findings=[],
        hotfixes=[hotfix_dup],
        dump_result=DumpScanResult(dumps=[bsod_dump, lkr_dump, ext_dump]),
        dump_findings=[
            DumpFinding(dump=bsod_dump, kb_entry=None),
            DumpFinding(dump=lkr_dump, kb_entry=None),
            DumpFinding(dump=ext_dump, kb_entry=None),
        ],
        daily_trends=[],
        noise_event_count=0,
        noise_keys=set(),
        health_score=82,
        health_status="healthy",
        update_entries=[update_recent, update_old],
        driver_scan=DriverScanResult(gpus=[gpu], drivers=[drv_recent, drv_ancient]),
        hardware_scan=hw,
        app_crashes=app_crashes,
    )


class TestTimelineEngine(unittest.TestCase):
    def test_merge_sort_dedup_and_day_filter(self) -> None:
        now = datetime(2027, 1, 10, 14, 0, 0)
        report = _make_sample_report(now)
        net_resets = [
            {
                "timestamp": now - timedelta(hours=8),
                "title": "Wi-Fi Reset",
                "detail": "Adapter dropped link",
            }
        ]

        items_30 = build_unified_timeline(report, days=30, network_resets=net_resets)
        # Chronological ascending
        timestamps = [it.timestamp for it in items_30]
        self.assertEqual(timestamps, sorted(timestamps))

        # External dump and 200-day-old driver excluded
        titles_joined = " | ".join(it.title for it in items_30)
        self.assertNotIn("ext.dmp", titles_joined)
        self.assertNotIn("Old USB Hub", titles_joined)

        # Duplicate KB5099999 update/hotfix merged to 1 entry
        kb_items = [it for it in items_30 if it.target_key == "KB5099999"]
        self.assertEqual(len(kb_items), 1)
        self.assertEqual(kb_items[0].target_tab, TAB_UPDATES)

        # WHEA burst bucketed to 1 item with (×2)
        whea_items = [it for it in items_30 if it.category == "whea"]
        self.assertEqual(len(whea_items), 1)
        self.assertIn("×2", whea_items[0].title)
        self.assertEqual(whea_items[0].target_tab, TAB_EVENTS)

        # Tab mapping check
        self.assertTrue(any(it.category == "driver" and it.target_tab == TAB_DRIVERS for it in items_30))
        self.assertTrue(any(it.category == "bsod" and it.target_tab == TAB_BSOD for it in items_30))
        self.assertTrue(any(it.category == "lkr" and it.target_tab == TAB_BSOD for it in items_30))
        self.assertTrue(any(it.category == "network" and it.target_tab == TAB_HARDWARE for it in items_30))

        # 7d filter removes 15d update, 10d GPU driver, 12d KP41
        items_7 = build_unified_timeline(report, days=7, network_resets=net_resets)
        self.assertLess(len(items_7), len(items_30))
        self.assertFalse(any(it.target_key == "KB5088888" for it in items_7))

    def test_causality_hints(self) -> None:
        now = datetime(2027, 1, 10, 14, 0, 0)
        report = _make_sample_report(now)
        items = build_unified_timeline(report, days=30)
        hints = find_causality_hints(items, max_hours=48)
        self.assertTrue(hints)
        # KB5099999 (30h ago) precedes WHEA (20h ago), BSOD (12h ago), and LKR (6h ago)
        kb_hints = [h for h in hints if h.change_item.target_key == "KB5099999"]
        self.assertEqual(len(kb_hints), 1)
        self.assertGreaterEqual(len(kb_hints[0].incident_items), 3)
        self.assertAlmostEqual(kb_hints[0].hours_delta, 10.0, delta=0.2)

        # Narrow max_hours excludes incidents further away
        tight_hints = find_causality_hints(items, max_hours=1)
        self.assertEqual(len(tight_hints), 0)


class TestTimelineWidget(unittest.TestCase):
    def test_widget_render_toggle_theme_lang_and_click(self) -> None:
        _ensure_app()
        tr = _FakeTranslator("en")
        w = UnifiedTimelineWidget(translator=tr, theme="dark")
        self.assertLessEqual(w.minimumWidth(), 320)

        report = _make_sample_report()
        w.set_data(report, network_resets=[{"timestamp": report.generated_at - timedelta(hours=5), "title": "Net Drop"}])
        w.resize(620, 420)
        w.show()
        self.assertTrue(w.timeline_items)
        self.assertTrue(w.causality_hints)
        self.assertFalse(w.hint_banner.isHidden())

        # Toggle 7d / 30d
        count_30 = len(w.timeline_items)
        w.set_days(7)
        self.assertLess(len(w.timeline_items), count_30)
        w.set_days(30)
        self.assertEqual(len(w.timeline_items), count_30)

        # Click signal emission via list item
        captured: list[tuple[int, str]] = []
        w.item_clicked.connect(lambda tab, key: captured.append((tab, key)))
        first_item = w.list_widget.item(0)
        self.assertIsNotNone(first_item)
        w._on_list_item_clicked(first_item)
        self.assertEqual(len(captured), 1)
        self.assertIsInstance(captured[0][0], int)

        # Switch themes and languages cleanly
        for theme in ("light", "dark"):
            w.apply_theme(theme)
        for lang in ("tr", "es", "en"):
            tr.set_language(lang)
            self.assertTrue(w.title_lbl.text())

        # Offscreen render sanity check
        pix = w.grab()
        self.assertFalse(pix.isNull())
        w.close()


class TestHealthCertificate(unittest.TestCase):
    def test_png_and_pdf_export_privacy_and_labels(self) -> None:
        _ensure_app()
        report = _make_sample_report()
        net_power = SimpleNamespace(
            sleep_mode="S3",
            power_plan="Balanced",
            gateway_ms=1,
            isp_ms=18,
            reset_count=1,
            battery=SimpleNamespace(present=True, health_pct=88, cycle_count=114),
        )
        gaming_stab = SimpleNamespace(dpc_us=142, timer_res_ms=0.5, mpo_enabled=False)

        with tempfile.TemporaryDirectory() as tmp:
            for lang, expected_sec in (
                ("en", "System Security"),
                ("tr", "Sistem Güvenliği"),
                ("es", "Seguridad del Sistema"),
            ):
                tr = _FakeTranslator(lang)
                html_out = build_health_certificate_html(
                    report, tr, anonymize=True, net_power=net_power, gaming_stab=gaming_stab
                )
                low_html = html_out.lower()
                # Neutral label required; NEVER anti-cheat ready wording
                self.assertIn(expected_sec.upper(), html_out.upper())
                self.assertNotIn("anti-cheat", low_html)
                self.assertNotIn("anti cheat", low_html)
                # Strict anonymization: no disk serial number leaked
                self.assertNotIn("S73YNJ0X999999", html_out)
                self.assertIn("[PC-NAME]", html_out)
                # Strict HTML4/CSS2.1 safety (no grid/flex)
                self.assertNotIn("display:grid", low_html.replace(" ", ""))
                self.assertNotIn("display:flex", low_html.replace(" ", ""))
                self.assertNotIn("grid-template", low_html)
                self.assertNotIn("flex-direction", low_html)

                png_path = Path(tmp) / f"cert_{lang}.png"
                pdf_path = Path(tmp) / f"cert_{lang}.pdf"

                out_png = export_health_certificate_png(
                    report, tr, png_path, anonymize=True, net_power=net_power, gaming_stab=gaming_stab
                )
                self.assertTrue(out_png.exists())
                png_bytes = out_png.read_bytes()
                self.assertGreater(len(png_bytes), 10_000)
                self.assertTrue(png_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
                img = QImage(str(out_png))
                self.assertEqual(img.width(), 1400)
                self.assertEqual(img.height(), 920)

                out_pdf = export_health_certificate_pdf(
                    report, tr, pdf_path, anonymize=True, net_power=net_power, gaming_stab=gaming_stab
                )
                self.assertTrue(out_pdf.exists())
                pdf_bytes = out_pdf.read_bytes()
                self.assertGreater(len(pdf_bytes), 1_000)
                self.assertTrue(pdf_bytes.startswith(b"%PDF-"))


class TestGuideDialog(unittest.TestCase):
    def test_topics_complete_trilingual_and_dialog_filtering(self) -> None:
        _ensure_app()
        # All 20 topics must have non-empty en/tr/es text
        self.assertGreaterEqual(len(_GUIDE_TOPICS), 20)
        for topic in _GUIDE_TOPICS:
            for field_name in ("title", "what", "why", "action"):
                for lang in ("en", "tr", "es"):
                    self.assertTrue(str(topic[field_name].get(lang, "")).strip(), f"Missing {topic['id']}.{field_name}.{lang}")

        tr = _FakeTranslator("en")
        dlg = WhyCrashGuideDialog(translator=tr, theme="dark")
        self.assertEqual(dlg.minimumWidth(), 680)
        self.assertEqual(dlg.minimumHeight(), 460)
        self.assertEqual(len(dlg.filtered_topic_ids()), len(_GUIDE_TOPICS))

        # Search filtering
        dlg.search_input.setText("WHEA")
        self.assertIn("whea", dlg.filtered_topic_ids())
        self.assertLess(len(dlg.filtered_topic_ids()), len(_GUIDE_TOPICS))

        dlg.search_input.setText("141")
        self.assertIn("bsod_lkr", dlg.filtered_topic_ids())

        dlg.search_input.setText("zzzz_nonexistent_token_999")
        self.assertEqual(dlg.filtered_topic_ids(), [])

        # Clear search + category filter
        dlg.search_input.clear()
        dlg.cat_list.setCurrentRow(1)  # Security & Boot
        sec_ids = dlg.filtered_topic_ids()
        self.assertIn("tpm", sec_ids)
        self.assertIn("iommu", sec_ids)
        self.assertNotIn("dual_ping", sec_ids)

        # Theme & language switch
        for theme in ("light", "dark"):
            dlg.apply_theme(theme)
        for lang in ("tr", "es", "en"):
            tr.set_language(lang)
            self.assertTrue(dlg.windowTitle())
        dlg.close()


if __name__ == "__main__":
    unittest.main()
