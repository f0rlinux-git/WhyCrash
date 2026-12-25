"""Tests for hardware summary anonymization, repair runner, and AI prompt builders."""

from __future__ import annotations

import unittest

from core.analyzer import Analyzer
from core.demo_data import (
    generate_demo_dataset,
    generate_demo_drivers,
    generate_demo_hardware,
    generate_demo_updates,
)
from core.hardware_scanner import format_hardware_summary
from core.local_ai import build_incident_prompt, build_system_advisor_prompt
from core.repair_runner import REPAIR_ACTIONS, RepairCommandWorker, build_command_args
from core.utils import get_system_info


class TestHardwareAndRepair(unittest.TestCase):
    def test_hardware_summary_anonymizes_serial(self) -> None:
        hw = generate_demo_hardware()
        self.assertEqual(hw.overall_disk_status, "warning")
        anon = format_hardware_summary(hw, anonymize=True)
        raw = format_hardware_summary(hw, anonymize=False)
        self.assertNotIn("DEMO-S6Z2NJ0T123456", anon)
        self.assertIn("DEMO-S6Z2NJ0T123456", raw)

    def test_repair_actions_trilingual_and_args(self) -> None:
        for act in REPAIR_ACTIONS:
            for field in (act.title, act.description, act.confirm_warning):
                for lang in ("en", "tr", "es"):
                    self.assertTrue(field.get(lang, "").strip(), f"{act.action_id} missing {lang}")
            args, out_path = build_command_args(act.action_id)
            self.assertIsInstance(args, list)
            self.assertGreater(len(args), 0)
            if act.generates_html_report:
                self.assertIsNotNone(out_path)

    def test_repair_worker_demo_mode(self) -> None:
        worker = RepairCommandWorker("dism_check", demo_mode=True)
        lines: list[str] = []
        results: list[tuple[bool, int, str]] = []
        worker.output_line.connect(lines.append)
        worker.finished_command.connect(lambda ok, rc, det: results.append((ok, rc, det)))
        worker.run()
        self.assertGreaterEqual(len(lines), 3)
        self.assertTrue(any("[DEMO]" in ln for ln in lines))
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0][0])
        self.assertEqual(results[0][1], 0)

    def test_incident_and_advisor_prompts_trilingual(self) -> None:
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
        sys_info = get_system_info(anonymize=True)
        hw_summary = format_hardware_summary(rep.hardware_scan, anonymize=True)
        inc = rep.incidents[0]

        for lang, marker in (("en", "English"), ("tr", "Türkçe"), ("es", "español")):
            sp, up = build_incident_prompt(inc, sys_info, lang, anonymize=True, hardware_summary=hw_summary)
            self.assertIn(marker, sp)
            self.assertNotIn("DEMO-S6Z2NJ0T123456", up)

            sp2, up2 = build_system_advisor_prompt(rep, sys_info, lang, anonymize=True)
            self.assertIn(marker, sp2)
            self.assertIn("Samsung SSD 990 PRO 2TB", up2)
            self.assertNotIn("DEMO-S6Z2NJ0T123456", up2)


if __name__ == "__main__":
    unittest.main()
