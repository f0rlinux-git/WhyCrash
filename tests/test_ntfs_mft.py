"""Synthetic binary unit tests for pure-Python read-only NTFS $MFT parser."""

from __future__ import annotations

import struct
import unittest

from core.ntfs_mft import (
    apply_usa_fixup,
    decode_data_runs,
    finalize_mft_records,
    parse_mft_buffer,
    parse_mft_record,
)
from core.storage_scanner import build_analysis_from_mft


def _make_resident_attr(attr_type: int, content: bytes, name: str = "") -> bytes:
    name_bytes = name.encode("utf-16-le")
    name_off = 24
    val_off = (name_off + len(name_bytes) + 7) & ~7
    total_len = (val_off + len(content) + 7) & ~7
    buf = bytearray(total_len)
    struct.pack_into("<IIBBHHHIH", buf, 0, attr_type, total_len, 0, len(name), name_off, 0, 0, len(content), val_off)
    if name_bytes:
        buf[name_off : name_off + len(name_bytes)] = name_bytes
    buf[val_off : val_off + len(content)] = content
    return bytes(buf)


def _make_nonresident_data_attr(real_size: int, run_bytes: bytes = b"", lowest_vcn: int = 0) -> bytes:
    run_off = 64
    total_len = (run_off + len(run_bytes) + 7) & ~7
    buf = bytearray(total_len)
    struct.pack_into("<IIBBHHH", buf, 0, 0x80, total_len, 1, 0, 0, 0, 0)
    struct.pack_into("<QQ", buf, 16, lowest_vcn, lowest_vcn + 10)
    struct.pack_into("<H", buf, 32, run_off)
    struct.pack_into("<QQQ", buf, 40, real_size, real_size, real_size)
    if run_bytes:
        buf[run_off : run_off + len(run_bytes)] = run_bytes
    return bytes(buf)


def _make_fn_content(parent_id: int, name: str, namespace: int = 1, mtime_ft: int = 133000000000000000) -> bytes:
    name_b = name.encode("utf-16-le")
    buf = bytearray(66 + len(name_b))
    struct.pack_into("<Q", buf, 0, parent_id)
    struct.pack_into("<Q", buf, 16, mtime_ft)
    buf[64] = len(name)
    buf[65] = namespace
    buf[66:] = name_b
    return bytes(buf)


def _build_mft_record(
    attrs: list[bytes],
    *,
    is_dir: bool = False,
    in_use: bool = True,
    base_rec: int = 0,
    record_size: int = 1024,
    sector_size: int = 512,
    seq_num: int = 0x1234,
) -> bytes:
    buf = bytearray(record_size)
    buf[0:4] = b"FILE"
    usa_off = 48
    usa_count = (record_size // sector_size) + 1
    first_attr = (usa_off + usa_count * 2 + 7) & ~7
    flags = (0x01 if in_use else 0x00) | (0x02 if is_dir else 0x00)
    struct.pack_into("<HH", buf, 4, usa_off, usa_count)
    struct.pack_into("<HH", buf, 20, first_attr, flags)
    struct.pack_into("<Q", buf, 32, base_rec)

    pos = first_attr
    for a in attrs:
        buf[pos : pos + len(a)] = a
        pos += len(a)
    struct.pack_into("<I", buf, pos, 0xFFFFFFFF)
    pos += 4
    struct.pack_into("<I", buf, 24, pos)  # bytes in use

    # Write USA array and stamp end-of-sector bytes
    struct.pack_into("<H", buf, usa_off, seq_num)
    for i in range(usa_count - 1):
        sec_end = (i + 1) * sector_size
        orig = buf[sec_end - 2 : sec_end]
        buf[usa_off + (i + 1) * 2 : usa_off + (i + 2) * 2] = orig
        struct.pack_into("<H", buf, sec_end - 2, seq_num)
    return bytes(buf)


class TestNtfsMft(unittest.TestCase):
    def test_apply_usa_fixup_valid_and_invalid(self) -> None:
        raw = _build_mft_record([_make_resident_attr(0x30, _make_fn_content(5, "hello.txt"))])
        buf = bytearray(raw)
        self.assertTrue(apply_usa_fixup(buf))
        # Corrupt magic rejected
        bad = bytearray(raw)
        bad[0:4] = b"BAAD"
        self.assertFalse(apply_usa_fixup(bad))
        # Corrupt sector trailer rejected
        bad_sec = bytearray(raw)
        bad_sec[510:512] = b"\xff\xff"
        self.assertFalse(apply_usa_fixup(bad_sec))

    def test_decode_data_runs_single_negative_and_sparse(self) -> None:
        # Run 1: len=0x10 (16 clusters), lcn_delta=+0x100 (256)
        r1 = bytes([0x21, 0x10, 0x00, 0x01])
        # Run 2: sparse len=0x08 (8 clusters), off_len=0
        r2 = bytes([0x01, 0x08])
        # Run 3: len=0x20 (32 clusters), lcn_delta=-0x0050 (-80 -> LCN 176)
        r3 = bytes([0x21, 0x20, 0xB0, 0xFF])
        runs = decode_data_runs(r1 + r2 + r3 + b"\x00")
        self.assertEqual(runs, [(256, 16), (176, 32)])

    def test_parse_mft_record_namespace_preference_and_data_streams(self) -> None:
        dos_fn = _make_resident_attr(0x30, _make_fn_content(5, "MYFILE~1.TXT", namespace=2))
        win32_fn = _make_resident_attr(0x30, _make_fn_content(5, "MyLongFileName.txt", namespace=1))
        ads_data = _make_resident_attr(0x80, b"Z" * 120, name="Zone.Identifier")
        main_data = _make_resident_attr(0x80, b"A" * 42)
        raw = _build_mft_record([dos_fn, win32_fn, ads_data, main_data])

        rec = parse_mft_record(raw)
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertFalse(rec["is_dir"])
        self.assertEqual(rec["name"], "MyLongFileName.txt")
        self.assertEqual(rec["parent_rec"], 5)
        self.assertEqual(rec["size_bytes"], 42)

        # Unused record returns None
        unused = _build_mft_record([win32_fn], in_use=False)
        self.assertIsNone(parse_mft_record(unused))

        # Non-resident run extraction for Record 0
        run_bytes = bytes([0x21, 0x10, 0x00, 0x01, 0x00])
        nr = _build_mft_record([win32_fn, _make_nonresident_data_attr(1024 * 1024, run_bytes=run_bytes)])
        rec_nr = parse_mft_record(nr, want_runs=True)
        assert rec_nr is not None
        self.assertEqual(rec_nr["size_bytes"], 1024 * 1024)
        self.assertEqual(rec_nr["data_runs"], [(256, 16)])

    def test_mft_buffer_extension_record_and_tree_assembly(self) -> None:
        rec_empty = b"\x00" * 1024
        # Record 5: root directory
        rec5 = _build_mft_record([_make_resident_attr(0x30, _make_fn_content(5, "."))], is_dir=True)
        # Record 6: Games dir
        rec6 = _build_mft_record([_make_resident_attr(0x30, _make_fn_content(5, "SteamLibrary"))], is_dir=True)
        # Record 7: Windows dir
        rec7 = _build_mft_record([_make_resident_attr(0x30, _make_fn_content(5, "Windows"))], is_dir=True)
        # Record 8: Base file in SteamLibrary (size in extension record 9)
        rec8 = _build_mft_record([_make_resident_attr(0x30, _make_fn_content(6, "game.pak"))], is_dir=False)
        # Record 9: Extension record referencing base record 8 with non-resident $DATA size
        rec9 = _build_mft_record([_make_nonresident_data_attr(5000)], base_rec=8)
        # Record 10: File in Windows
        rec10 = _build_mft_record(
            [_make_resident_attr(0x30, _make_fn_content(7, "kernel.dll")), _make_resident_attr(0x80, b"X" * 200)],
            is_dir=False,
        )

        blob = (rec_empty * 5) + rec5 + rec6 + rec7 + rec8 + rec9 + rec10
        dirs, files, ext_sizes, next_id = parse_mft_buffer(blob, record_size=1024, sector_size=512)
        self.assertEqual(next_id, 11)
        flat_files = finalize_mft_records(dirs, files, ext_sizes)

        analysis = build_analysis_from_mft("C", dirs, flat_files, duration_s=0.12)
        self.assertEqual(analysis.scan_engine, "ntfs_mft")
        self.assertEqual(analysis.total_files, 2)
        self.assertEqual(analysis.total_scanned_bytes, 5200)
        self.assertIsNotNone(analysis.root_node)
        assert analysis.root_node is not None
        self.assertEqual(analysis.root_node.effective_size(include_windows=True), 5200)
        self.assertEqual(analysis.root_node.effective_size(include_windows=False), 5000)
        self.assertEqual(len(analysis.largest_files_all), 2)
        self.assertEqual(analysis.largest_files_all[0].name, "game.pak")
        self.assertEqual(analysis.largest_files_all[0].size_bytes, 5000)
        self.assertEqual(len(analysis.largest_files_non_windows), 1)
        self.assertEqual(analysis.extensions[0].ext, ".pak")


if __name__ == "__main__":
    unittest.main()
