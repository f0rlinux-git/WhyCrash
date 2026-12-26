"""Tests for Markdown, HTML, and PDF-HTML report generation."""

from __future__ import annotations

import getpass
import socket
import unittest

from core.analyzer import Analyzer
from core.demo_data import (
    generate_demo_dataset,
    generate_demo_drivers,
    generate_demo_hardware,
    generate_demo_updates,
)
from core.i18n import Translator
from core.reporter import (
    generate_html_report,
    generate_markdown_report,
    generate_pdf_html_report,
)


class TestReporter(unittest.TestCase):
    def test_reports_include_hardware_lkr_and_ai_notes_anonymized(self) -> None:
        tr = Translator("en")
        events, hotfixes, dumps = generate_demo_dataset(days=7)
        rep = Analyzer().analyze(
            events=events,
            hotfixes=hotfixes,
            dump_result=dumps,
            days=7,
            is_demo=True,
            update_entries=generate_demo_updates(days=7),
            driver_scan=generate_demo_drivers(),
            hardware_scan=generate_demo_hardware(),
        )
        inc_key = f"inc:{rep.incidents[0].incident_id}"
        notes = {
            "sys:advisor": "Top priority: update GPU driver and back up CT1000MX500SSD1.",
            inc_key: "Unified root cause: GPU driver TDR timeout.",
        }

        user = getpass.getuser()
        host = socket.gethostname()
        notes["sys:advisor"] = (
            f"Top priority: update GPU driver and back up CT1000MX500SSD1. Path: C:\\Users\\{user}\\dump.dmp Host: {host}"
        )

        md = generate_markdown_report(rep, tr, anonymize=True, ai_notes=notes)
        html_out = generate_html_report(rep, tr, anonymize=True, ai_notes=notes)
        pdf_html = generate_pdf_html_report(rep, tr, anonymize=True, ai_notes=notes)

        for doc in (md, html_out, pdf_html):
            self.assertIn("Samsung SSD 990 PRO 2TB", doc)
            self.assertIn("[LKR]", doc)
            self.assertIn("update GPU driver", doc)
            self.assertIn("Unified root cause", doc)
            self.assertIn("[PC-NAME]", doc)
            self.assertIn("[USER]", doc)
            self.assertNotIn("DEMO-S6Z2NJ0T123456", doc)
            if len(user) >= 4:
                self.assertNotIn(f"C:\\Users\\{user}\\", doc)

        # Embedded brand logo present in both HTML and PDF-HTML reports
        self.assertIn("data:image/png;base64,", html_out)
        self.assertIn("data:image/png;base64,", pdf_html)

        # PDF HTML must stay CSS2.1 table-based (no Grid/Flexbox)
        self.assertNotIn("display: grid", pdf_html)
        self.assertNotIn("display: flex", pdf_html)


if __name__ == "__main__":
    unittest.main()
