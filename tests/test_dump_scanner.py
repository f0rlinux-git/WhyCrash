"""Tests for pure-Python minidump parsing and LiveKernelReports detection."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from core.dump_scanner import parse_minidump


class TestDumpScanner(unittest.TestCase):
    def test_parse_synthetic_mdmp(self) -> None:
        # Build minimal valid MDMP with 1 ModuleListStream (type 4) entry for nvlddmkm.sys
        buf = bytearray(512)
        dir_rva = 32
        mod_stream_rva = 64
        str_rva = 200
        # Header: sig, ver, num_streams=1, dir_rva, checksum=0, ts
        struct.pack_into("<4sIIIII", buf, 0, b"MDMP", 0xA793, 1, dir_rva, 0, 1735000000)
        # Directory entry: stream_type=4, data_size=112, rva=mod_stream_rva
        struct.pack_into("<III", buf, dir_rva, 4, 4 + 108, mod_stream_rva)
        # ModuleListStream: num_mods=1, then 108-byte MINIDUMP_MODULE
        struct.pack_into("<I", buf, mod_stream_rva, 1)
        struct.pack_into("<QI", buf, mod_stream_rva + 4, 0xFFFFF80000000000, 0x10000)
        struct.pack_into("<I", buf, mod_stream_rva + 4 + 20, str_rva)
        # MINIDUMP_STRING (UTF-16-LE with byte length prefix)
        encoded = r"C:\Windows\System32\nvlddmkm.sys".encode("utf-16-le")
        struct.pack_into("<I", buf, str_rva, len(encoded))
        buf[str_rva + 4 : str_rva + 4 + len(encoded)] = encoded

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app.exe.1234.dmp"
            p.write_bytes(bytes(buf))
            info = parse_minidump(p)
            self.assertEqual(info.dump_format, "MDMP (User-Mode)")
            self.assertFalse(info.is_live_kernel)
            self.assertEqual(info.dump_source, "Minidump")
            self.assertIn("nvlddmkm.sys", [m.lower() for m in info.modules])

    def test_parse_synthetic_pagedu64(self) -> None:
        buf = bytearray(0x200)
        buf[0:8] = b"PAGEDU64"
        struct.pack_into("<I", buf, 0x0C, 26100)  # minor / build
        struct.pack_into("<I", buf, 0x38, 0x00000133)  # bugcheck code
        buf[0x120 : 0x120 + 12] = b"stornvme.sys"
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "122526-9999-01.dmp"
            p.write_bytes(bytes(buf))
            info = parse_minidump(p)
            self.assertEqual(info.dump_format, "PAGEDU64 (Kernel x64)")
            self.assertEqual(info.bugcheck_code, "0x00000133")
            self.assertEqual(info.bugcheck_name, "DPC_WATCHDOG_VIOLATION")
            self.assertEqual(info.suspected_driver.lower(), "stornvme.sys")

    def test_live_kernel_reports_detection_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lkr_dir = Path(tmp) / "LiveKernelReports" / "WATCHDOG"
            lkr_dir.mkdir(parents=True)
            p = lkr_dir / "WATCHDOG-20261224-2114.dmp"
            # Minimal header without bugcheck code to exercise folder fallback
            p.write_bytes(b"MDMP" + struct.pack("<IIIII", 0xA793, 0, 32, 0, 1735000000) + b"\x00" * 64)
            info = parse_minidump(p)
            self.assertTrue(info.is_live_kernel)
            self.assertEqual(info.dump_source, "LiveKernelReports/WATCHDOG")
            self.assertEqual(info.bugcheck_code, "0x00000141")
            self.assertEqual(info.bugcheck_name, "VIDEO_ENGINE_TIMEOUT_DETECTED")


if __name__ == "__main__":
    unittest.main()
