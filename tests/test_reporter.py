"""Tests for Markdown, HTML, PDF, and Support Bundle report generation."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from PyQt6.QtWidgets import QApplication

from core.analyzer import Analyzer
from core.demo_data import (
    generate_demo_dataset,
    generate_demo_drivers,
    generate_demo_hardware,
    generate_demo_updates,
    generate_demo_wer_crashes,
)
from core.i18n import Translator
from core.reporter import (
    export_pdf_report,
    export_support_bundle,
    generate_forum_summary,
    generate_html_report,
    generate_markdown_report,
    generate_pdf_html_report,
)


_QAPP: QApplication | None = None


def _get_qapp() -> QApplication:
    global _QAPP
    inst = QApplication.instance()
    if inst is not None:
        return inst  # type: ignore[return-value]
    _QAPP = QApplication([])
    return _QAPP


def _extract_pdf_text(pdf_path: Path) -> tuple[int, str]:
    import pypdfium2 as pdfium

    doc = pdfium.PdfDocument(str(pdf_path))
    try:
        texts: list[str] = []
        for idx in range(len(doc)):
            page = doc[idx]
            tp = page.get_textpage()
            texts.append(tp.get_text_range())
            tp.close()
            page.close()
        return len(doc), "\n".join(texts)
    finally:
        doc.close()


class TestReporter(unittest.TestCase):
    def _build_demo_report(self):
        events, hotfixes, dumps = generate_demo_dataset(days=7)
        return Analyzer().analyze(
            events=events,
            hotfixes=hotfixes,
            dump_result=dumps,
            days=7,
            is_demo=True,
            update_entries=generate_demo_updates(days=7),
            driver_scan=generate_demo_drivers(),
            hardware_scan=generate_demo_hardware(),
            app_crashes=generate_demo_wer_crashes(),
        )

    def test_reports_include_full_smart_ram_security_and_ai_notes(self) -> None:
        tr = Translator("en")
        rep = self._build_demo_report()
        inc_key = f"inc:{rep.incidents[0].incident_id}"
        user = "secret_dev_user"
        host = "SECRET-HOST-9911"
        notes = {
            "sys:advisor": (
                f"Top priority: update GPU driver and back up CT1000MX500SSD1. "
                f"Path: C:\\Users\\{user}\\dump.dmp Host: {host}"
            ),
            inc_key: "Unified root cause: GPU driver TDR timeout.",
        }

        with mock.patch("core.utils.getpass.getuser", return_value=user), mock.patch(
            "core.utils.socket.gethostname", return_value=host
        ):
            md = generate_markdown_report(rep, tr, anonymize=True, ai_notes=notes)
            html_out = generate_html_report(rep, tr, anonymize=True, ai_notes=notes)
            pdf_html = generate_pdf_html_report(rep, tr, anonymize=True, ai_notes=notes)

        for doc in (md, html_out, pdf_html):
            self.assertIn("Samsung SSD 990 PRO 2TB", doc)
            # Full NVMe SMART counters
            self.assertIn("38.4 TB", doc)
            self.assertIn("24.8 TB", doc)
            self.assertIn("1,420", doc)
            self.assertIn("412", doc)
            self.assertIn("100%", doc)
            # RAM DDR/XMP & Security flags
            self.assertIn("DDR5", doc)
            self.assertIn("XMP/EXPO", doc)
            self.assertIn("TPM", doc)
            self.assertIn("Secure Boot", doc)
            self.assertIn("VBS", doc)
            self.assertIn("HVCI", doc)
            self.assertIn("IOMMU", doc)
            self.assertIn("HAGS", doc)
            # LKR + AI + redaction
            self.assertIn("[LKR]", doc)
            self.assertIn("update GPU driver", doc)
            self.assertIn("Unified root cause", doc)
            self.assertIn("[PC-NAME]", doc)
            self.assertIn("[USER]", doc)
            self.assertNotIn("DEMO-S6Z2NJ0T123456", doc)
            if len(user) >= 4:
                self.assertNotIn(f"C:\\Users\\{user}\\", doc)

        self.assertIn("data:image/png;base64,", html_out)
        self.assertIn("data:image/png;base64,", pdf_html)
        self.assertNotIn("display: grid", pdf_html)
        self.assertNotIn("display: flex", pdf_html)

    def test_strict_anonymization_on_vs_off_across_all_four_formats(self) -> None:
        _get_qapp()
        tr = Translator("tr")
        rep = self._build_demo_report()
        user = "secret_dev_user"
        host = "SECRET-HOST-9911"
        fake_email = "private.user@example.com"
        fake_ip = "192.168.1.42"
        fake_mac = "AA:BB:CC:DD:EE:FF"
        fake_sid = "S-1-5-21-1234567890-987654321-1122334455-1001"
        disk_serial = "DEMO-S6Z2NJ0T123456"
        win_path = f"C:\\Users\\{user}\\Desktop\\secret.dmp"
        fwd_path = f"C:/Users/{user}/Documents/log.txt"

        notes = {
            "sys:advisor": (
                f"Host {host} user {user} path {win_path} fwd {fwd_path} "
                f"email {fake_email} ip {fake_ip} mac {fake_mac} sid {fake_sid} sn {disk_serial}"
            )
        }
        # Also inject PII into a finding message & dump windbg output
        if rep.actionable_findings:
            rep.actionable_findings[0].group.sample_message += f" {win_path} {fwd_path} {fake_ip} {fake_email}"
        if rep.dump_findings:
            rep.dump_findings[0].dump.windbg_output = (
                f"SYMBOL_PATH: {win_path}\nCOMPUTER: {host}\nUSER: {user}\nSN: {disk_serial}\nIP: {fake_ip}"
            )

        is_offscreen = os.environ.get("QT_QPA_PLATFORM") == "offscreen"

        with tempfile.TemporaryDirectory() as td, mock.patch(
            "core.utils.getpass.getuser", return_value=user
        ), mock.patch("core.utils.socket.gethostname", return_value=host):
            # --- ANONYMIZE = TRUE ---
            zip_on = Path(td) / "bundle_anon.zip"
            export_support_bundle(rep, tr, zip_on, anonymize=True, ai_notes=notes, include_pdf=True)
            with zipfile.ZipFile(zip_on, "r") as zf:
                names = set(zf.namelist())
                self.assertTrue({"report.md", "report.html", "report.pdf", "summary.json"}.issubset(names))
                md_on = zf.read("report.md").decode("utf-8")
                html_on = zf.read("report.html").decode("utf-8")
                json_on = zf.read("summary.json").decode("utf-8")
                pdf_on_path = Path(td) / "out_on.pdf"
                pdf_on_path.write_bytes(zf.read("report.pdf"))
                page_count_on, pdf_on_txt = _extract_pdf_text(pdf_on_path)

            pdf_html_on = generate_pdf_html_report(rep, tr, anonymize=True, ai_notes=notes)
            self.assertGreaterEqual(page_count_on, 2)
            if not is_offscreen:
                self.assertIn(f"Sayfa 1 / {page_count_on}", pdf_on_txt)
                self.assertIn("38.4 TB", pdf_on_txt)
                self.assertIn("24.8 TB", pdf_on_txt)

            parsed_on = json.loads(json_on)
            self.assertTrue(parsed_on["anonymized"])
            self.assertEqual(parsed_on["language"], "tr")
            self.assertEqual(parsed_on["system"]["hostname"], "[PC-NAME]")
            self.assertEqual(parsed_on["system"]["username"], "[USER]")
            self.assertNotIn("serial_number", parsed_on["hardware"]["disks"][0])
            self.assertEqual(parsed_on["hardware"]["disks"][0]["read_formatted"], "38.4 TB")
            self.assertEqual(parsed_on["hardware"]["disks"][0]["written_formatted"], "24.8 TB")

            checks_on: list[tuple[str, str]] = [
                ("md", md_on),
                ("html", html_on),
                ("pdf_html", pdf_html_on),
                ("summary.json", json_on),
            ]
            if not is_offscreen:
                checks_on.append(("pdf", pdf_on_txt))
            for label, content in checks_on:
                self.assertNotIn(disk_serial, content, f"Serial leaked in {label}")
                self.assertNotIn(win_path, content, f"Win path leaked in {label}")
                self.assertNotIn(fwd_path, content, f"Fwd path leaked in {label}")
                self.assertNotIn(fake_email, content, f"Email leaked in {label}")
                self.assertNotIn(fake_ip, content, f"IP leaked in {label}")
                self.assertNotIn(fake_mac, content, f"MAC leaked in {label}")
                self.assertNotIn(fake_sid, content, f"SID leaked in {label}")
                self.assertNotIn(host, content, f"Hostname leaked in {label}")
                self.assertNotIn(user, content, f"Username leaked in {label}")

            # --- ANONYMIZE = FALSE ---
            zip_off = Path(td) / "bundle_full.zip"
            export_support_bundle(rep, tr, zip_off, anonymize=False, ai_notes=notes, include_pdf=True)
            with zipfile.ZipFile(zip_off, "r") as zf:
                md_off = zf.read("report.md").decode("utf-8")
                html_off = zf.read("report.html").decode("utf-8")
                json_off = zf.read("summary.json").decode("utf-8")
                pdf_off_path = Path(td) / "out_off.pdf"
                pdf_off_path.write_bytes(zf.read("report.pdf"))
                _pc_off, pdf_off_txt = _extract_pdf_text(pdf_off_path)

            pdf_html_off = generate_pdf_html_report(rep, tr, anonymize=False, ai_notes=notes)
            parsed_off = json.loads(json_off)
            self.assertFalse(parsed_off["anonymized"])
            self.assertEqual(parsed_off["system"]["hostname"], host)
            self.assertEqual(parsed_off["system"]["username"], user)
            self.assertEqual(parsed_off["hardware"]["disks"][0]["serial_number"], disk_serial)
            checks_off: list[tuple[str, str]] = [("md", md_off), ("html", html_off), ("pdf_html", pdf_html_off)]
            if not is_offscreen:
                checks_off.append(("pdf", pdf_off_txt))
            for label, content in checks_off:
                self.assertIn(fake_email, content, f"Expected email in unredacted {label}")
                self.assertIn(fake_ip, content, f"Expected IP in unredacted {label}")
                self.assertIn(host, content, f"Expected hostname in unredacted {label}")

    def test_trilingual_report_localization(self) -> None:
        rep = self._build_demo_report()

        # Turkish: no leftover English report chrome
        tr_tr = Translator("tr")
        md_tr = generate_markdown_report(rep, tr_tr, anonymize=True)
        html_tr = generate_html_report(rep, tr_tr, anonymize=True)
        pdf_tr = generate_pdf_html_report(rep, tr_tr, anonymize=True)
        for doc in (md_tr, html_tr, pdf_tr):
            for expected in (
                "Zaman Aralığı",
                "İşletim Sistemi",
                "Bilgisayar Adı",
                "Okunan",
                "Yazılan",
                "Çalışma Saati",
                "BSOD ve Minidump Analizi",
                "Şüpheli Sürücü",
                "Kurulum Tarihi",
            ):
                self.assertIn(expected, doc)
            for forbidden in ("Window:", "Hostname", "Last Seen:", "Installed On", "Stop Code", "Architecture"):
                self.assertNotIn(forbidden, doc)
        for doc in (html_tr, pdf_tr):
            self.assertIn("Döküm Dosyası", doc)
            self.assertIn("Durdurma Kodu", doc)

        # Spanish
        tr_es = Translator("es")
        for doc in (
            generate_markdown_report(rep, tr_es, anonymize=True),
            generate_html_report(rep, tr_es, anonymize=True),
            generate_pdf_html_report(rep, tr_es, anonymize=True),
        ):
            for expected in ("Ventana", "Sistema operativo", "Leído", "Escrito", "Última vez"):
                self.assertIn(expected, doc)

    def test_export_pdf_standalone_and_pagination(self) -> None:
        _get_qapp()
        tr = Translator("tr")
        rep = self._build_demo_report()
        with tempfile.TemporaryDirectory() as td:
            out_pdf = Path(td) / "standalone.pdf"
            export_pdf_report(rep, tr, out_pdf, anonymize=True)
            self.assertTrue(out_pdf.exists())
            self.assertGreater(out_pdf.stat().st_size, 10_000)
            pages, txt = _extract_pdf_text(out_pdf)
            self.assertGreaterEqual(pages, 2)
            if os.environ.get("QT_QPA_PLATFORM") != "offscreen":
                self.assertIn(f"Sayfa {pages} / {pages}", txt)
                self.assertIn("WhyCrash Tanı Raporu", txt)

    def test_forum_summary_passive_gpu_and_ai_prompt_sync(self) -> None:
        from core.driver_scanner import DriverRecord
        from core.local_ai import build_system_advisor_prompt

        tr = Translator("tr")
        rep = self._build_demo_report()
        assert rep.driver_scan is not None
        rep.driver_scan.gpus[0].is_active_display = False
        rep.driver_scan.gpus[0].health_state = "healthy"
        rep.driver_scan.gpus[1].is_disabled = True
        rep.driver_scan.drivers.append(
            DriverRecord(
                device_name="AMD Unused Audio Codec",
                device_class="MEDIA",
                manufacturer="AMD",
                driver_version="10.0.1.0",
                driver_date=None,
                age_days=900,
                inf_name="oem9.inf",
                is_signed=False,
                signer="",
                error_code=22,
                health_state="healthy",
                is_disabled=True,
                is_unused_aux=True,
            )
        )

        with mock.patch("core.utils.getpass.getuser", return_value="secret_dev_user"), mock.patch(
            "core.utils.socket.gethostname", return_value="SECRET-HOST-9911"
        ):
            summary = generate_forum_summary(rep, tr, anonymize=True)
        self.assertIn("WhyCrash v", summary)
        self.assertIn(f"{rep.health_score}/100", summary)
        self.assertIn(tr.t("drv.gpu_state_inactive"), summary)
        self.assertIn(tr.t("drv.gpu_state_disabled"), summary)
        self.assertNotIn("secret_dev_user", summary)
        self.assertNotIn("SECRET-HOST-9911", summary)

        _sys_p, usr_p = build_system_advisor_prompt(
            rep, {"os": "Windows 11", "build": "26100", "hostname": "SECRET-HOST-9911"}, language="tr", anonymize=True
        )
        self.assertIn("state=inactive_no_display", usr_p)
        self.assertIn("state=disabled", usr_p)
        self.assertNotIn("AMD Unused Audio Codec", usr_p)


if __name__ == "__main__":
    unittest.main()
