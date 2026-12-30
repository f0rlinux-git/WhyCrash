"""Tests for Analyzer, Health Score v2 disk impact, LiveKernelReports, and incident correlation."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta

from core.analyzer import Analyzer, DumpFinding, detect_new_bsod_dumps
from core.demo_data import (
    generate_demo_dataset,
    generate_demo_drivers,
    generate_demo_hardware,
    generate_demo_updates,
)
from core.dump_scanner import MinidumpInfo
from core.hardware_scanner import DiskHealthInfo, HardwareScanResult


class TestAnalyzerAndIncidents(unittest.TestCase):
    def test_demo_analysis_includes_lkr_and_hardware(self) -> None:
        events, hotfixes, dumps = generate_demo_dataset(days=7)
        updates = generate_demo_updates(days=7)
        drivers = generate_demo_drivers()
        hw = generate_demo_hardware()

        rep = Analyzer().analyze(
            events=events,
            hotfixes=hotfixes,
            dump_result=dumps,
            days=7,
            is_demo=True,
            update_entries=updates,
            driver_scan=drivers,
            hardware_scan=hw,
        )
        self.assertGreaterEqual(rep.live_kernel_dump_count, 1)
        self.assertGreaterEqual(rep.bsod_dump_count, 1)
        self.assertIsNotNone(rep.hardware_scan)
        self.assertGreaterEqual(len(rep.incidents), 1)
        # Verify WATCHDOG LiveKernel dump correlated with NVIDIA GPU incident
        gpu_incs = [i for i in rep.incidents if "nvlddmkm" in " ".join(i.drivers).lower()]
        self.assertGreaterEqual(len(gpu_incs), 1)
        self.assertTrue(any(ref.is_dump for ref in gpu_incs[0].timeline))

    def test_detect_new_bsod_skips_live_kernel_and_external(self) -> None:
        now = datetime.now()
        prev = now - timedelta(days=1)
        lkr = DumpFinding(
            dump=MinidumpInfo(
                path=r"C:\Windows\LiveKernelReports\WATCHDOG\W.dmp",
                filename="W.dmp",
                size_bytes=1024,
                timestamp=now,
                dump_format="PAGEDU64 (Kernel x64)",
                is_live_kernel=True,
            ),
            kb_entry=None,
        )
        ext = DumpFinding(
            dump=MinidumpInfo(
                path=r"C:\Temp\ext.dmp",
                filename="ext.dmp",
                size_bytes=1024,
                timestamp=now,
                dump_format="PAGEDU64 (Kernel x64)",
                is_external=True,
            ),
            kb_entry=None,
        )
        real = DumpFinding(
            dump=MinidumpInfo(
                path=r"C:\Windows\Minidump\real.dmp",
                filename="real.dmp",
                size_bytes=1024,
                timestamp=now,
                dump_format="PAGEDU64 (Kernel x64)",
            ),
            kb_entry=None,
        )
        fresh = detect_new_bsod_dumps([lkr, ext, real], prev_open_ts=prev)
        self.assertEqual([d.dump.filename for d in fresh], ["real.dmp"])

    def test_unhealthy_disk_penalizes_health_score(self) -> None:
        healthy_hw = HardwareScanResult(
            disks=[
                DiskHealthInfo(
                    device_id="0",
                    friendly_name="OK SSD",
                    media_type="NVMe",
                    bus_type="NVMe",
                    size_bytes=1000,
                    health_status="healthy",
                )
            ]
        )
        bad_hw = HardwareScanResult(
            disks=[
                DiskHealthInfo(
                    device_id="0",
                    friendly_name="Bad SSD",
                    media_type="NVMe",
                    bus_type="NVMe",
                    size_bytes=1000,
                    health_status="unhealthy",
                )
            ]
        )
        s_ok, _st1, _c1, _ = Analyzer._compute_health_scores([], [], hardware_scan=healthy_hw)
        s_bad, _st2, _c2, _ = Analyzer._compute_health_scores([], [], hardware_scan=bad_hw)
        self.assertEqual(s_ok, 100)
        self.assertLess(s_bad, s_ok)

    def test_full_scan_worker_runs_parallel_and_emits_report(self) -> None:
        from unittest.mock import patch
        from core.analyzer import AnalysisReport, FullScanWorker
        from core.dump_scanner import DumpScanResult

        received: list[AnalysisReport] = []
        failed: list[str] = []
        worker = FullScanWorker(days=7)
        worker.scan_finished.connect(received.append)
        worker.scan_failed.connect(failed.append)

        with patch("core.analyzer.fetch_events", return_value=[]), patch(
            "core.analyzer.fetch_hotfixes", return_value=[]
        ), patch("core.analyzer.fetch_update_history", return_value=[]), patch(
            "core.analyzer.scan_minidumps", return_value=DumpScanResult()
        ), patch("core.analyzer.scan_drivers", return_value=None), patch(
            "core.analyzer.scan_hardware", return_value=None
        ), patch("core.analyzer.scan_wer_crashes", return_value=[]):
            worker.run()

        self.assertEqual(failed, [])
        self.assertEqual(len(received), 1)
        self.assertIsInstance(received[0], AnalysisReport)


if __name__ == "__main__":
    unittest.main()
