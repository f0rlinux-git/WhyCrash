"""Pure-Python read-only NTFS Master File Table ($MFT) volume reader.

Requires Administrator privileges on Windows and an NTFS volume. Opens the
volume handle strictly with GENERIC_READ and full sharing flags; never writes
or modifies disk data. Raises MftUnavailableError whenever raw access is not
possible so callers can seamlessly fall back to parallel directory traversal.
"""

from __future__ import annotations

import ctypes
import os
import struct
import time
from ctypes import wintypes
from typing import Callable

from .utils import is_admin

_GENERIC_READ = 0x80000000
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004
_OPEN_EXISTING = 3
_FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_ERROR_ACCESS_DENIED = 5
_FILE_BEGIN = 0
_FSCTL_GET_NTFS_VOLUME_DATA = 0x00090064

_FILETIME_UNIX_EPOCH_DIFF = 116444736000000000
_READ_CHUNK_BYTES = 4 * 1024 * 1024  # 4 MiB aligned chunk reads

# Attribute type IDs
_ATTR_STANDARD_INFO = 0x10
_ATTR_ATTRIBUTE_LIST = 0x20
_ATTR_FILE_NAME = 0x30
_ATTR_DATA = 0x80
_ATTR_END_MARKER = 0xFFFFFFFF

# $FILE_NAME namespace preference (higher is better)
_NS_PRIORITY = {
    3: 4,  # Win32 + DOS
    1: 3,  # Win32
    0: 2,  # POSIX
    2: 1,  # DOS 8.3
}

_REC_REF_MASK = 0xFFFFFFFFFFFF  # lower 48 bits hold the MFT record index


class MftUnavailableError(RuntimeError):
    """Raised when direct read-only NTFS $MFT scanning cannot be performed."""

    def __init__(self, reason: str, message: str = "") -> None:
        self.reason = reason
        super().__init__(message or reason)


def _filetime_to_unix(ft: int) -> float:
    if ft <= _FILETIME_UNIX_EPOCH_DIFF:
        return 0.0
    try:
        return (ft - _FILETIME_UNIX_EPOCH_DIFF) / 10_000_000.0
    except Exception:
        return 0.0


def apply_usa_fixup(record: bytearray, sector_size: int = 512) -> bool:
    """Validate and apply the NTFS Update Sequence Array (USA) fixup in place."""
    if len(record) < 48 or record[0:4] != b"FILE":
        return False
    if sector_size < 512 or (sector_size & (sector_size - 1)) != 0:
        return False

    usa_offset, usa_count = struct.unpack_from("<HH", record, 4)
    if usa_count < 2 or usa_offset < 42:
        return False
    usa_end = usa_offset + usa_count * 2
    if usa_end > len(record):
        return False

    seq_num = record[usa_offset : usa_offset + 2]
    sectors = usa_count - 1
    for i in range(sectors):
        sec_end = (i + 1) * sector_size
        if sec_end > len(record):
            return False
        if record[sec_end - 2 : sec_end] != seq_num:
            return False
        saved_off = usa_offset + (i + 1) * 2
        record[sec_end - 2 : sec_end] = record[saved_off : saved_off + 2]
    return True


def decode_data_runs(run_bytes: bytes) -> list[tuple[int, int]]:
    """Decode NTFS variable-length non-resident data runs into [(lcn, cluster_count), ...].

    Sparse runs (offset length == 0) are skipped. Negative signed LCN deltas
    are decoded accurately relative to the previous LCN.
    """
    runs: list[tuple[int, int]] = []
    pos = 0
    total = len(run_bytes)
    cur_lcn = 0

    while pos < total:
        header = run_bytes[pos]
        pos += 1
        if header == 0:
            break
        len_size = header & 0x0F
        off_size = (header >> 4) & 0x0F
        if len_size == 0 or pos + len_size + off_size > total:
            break

        cluster_count = int.from_bytes(run_bytes[pos : pos + len_size], "little", signed=False)
        pos += len_size
        if off_size == 0:
            # Sparse run — skip without updating cur_lcn
            continue

        lcn_delta = int.from_bytes(run_bytes[pos : pos + off_size], "little", signed=True)
        pos += off_size
        cur_lcn += lcn_delta
        if cur_lcn >= 0 and cluster_count > 0:
            runs.append((cur_lcn, cluster_count))

    return runs


def parse_mft_record(
    raw_record: bytes,
    sector_size: int = 512,
    want_runs: bool = False,
) -> dict[str, object] | None:
    """Parse a single raw NTFS FILE record into a lightweight dict.

    Returns None when the record is corrupt, invalid, or not currently in use.
    """
    buf = bytearray(raw_record)
    if not apply_usa_fixup(buf, sector_size=sector_size):
        return None

    flags = struct.unpack_from("<H", buf, 22)[0]
    if (flags & 0x01) == 0:  # not in use
        return None
    is_dir = bool(flags & 0x02)

    first_attr_off = struct.unpack_from("<H", buf, 20)[0]
    used_size = struct.unpack_from("<I", buf, 24)[0]
    rec_limit = min(len(buf), used_size) if used_size >= first_attr_off else len(buf)

    base_rec_ref = struct.unpack_from("<Q", buf, 32)[0]
    base_rec = base_rec_ref & _REC_REF_MASK

    std_mtime = 0.0
    fn_mtime = 0.0
    best_ns_prio = -1
    best_name = ""
    best_parent = 0
    size_bytes = 0
    has_attr_list = False
    data_runs: list[tuple[int, int]] = []

    off = first_attr_off
    while off + 16 <= rec_limit:
        attr_type = struct.unpack_from("<I", buf, off)[0]
        if attr_type == _ATTR_END_MARKER:
            break
        attr_len = struct.unpack_from("<I", buf, off + 4)[0]
        if attr_len < 16 or off + attr_len > len(buf):
            break

        non_resident = buf[off + 8]
        attr_name_len = buf[off + 9]

        if attr_type == _ATTR_ATTRIBUTE_LIST:
            has_attr_list = True

        elif attr_type == _ATTR_STANDARD_INFO and non_resident == 0:
            if off + 24 <= len(buf):
                val_len = struct.unpack_from("<I", buf, off + 16)[0]
                val_off = struct.unpack_from("<H", buf, off + 20)[0]
                c_off = off + val_off
                if val_len >= 16 and c_off + 16 <= off + attr_len:
                    ft_mtime = struct.unpack_from("<Q", buf, c_off + 8)[0]
                    std_mtime = _filetime_to_unix(ft_mtime)

        elif attr_type == _ATTR_FILE_NAME and non_resident == 0:
            if off + 24 <= len(buf):
                val_len = struct.unpack_from("<I", buf, off + 16)[0]
                val_off = struct.unpack_from("<H", buf, off + 20)[0]
                c_off = off + val_off
                if val_len >= 66 and c_off + 66 <= off + attr_len:
                    name_len = buf[c_off + 64]
                    namespace = buf[c_off + 65]
                    prio = _NS_PRIORITY.get(namespace, 0)
                    name_end = c_off + 66 + name_len * 2
                    if name_end <= off + attr_len and prio > best_ns_prio:
                        parent_ref = struct.unpack_from("<Q", buf, c_off)[0]
                        ft_mtime = struct.unpack_from("<Q", buf, c_off + 16)[0]
                        try:
                            decoded_name = buf[c_off + 66 : name_end].decode("utf-16-le", errors="replace")
                        except Exception:
                            decoded_name = ""
                        best_ns_prio = prio
                        best_name = decoded_name
                        best_parent = parent_ref & _REC_REF_MASK
                        fn_mtime = _filetime_to_unix(ft_mtime)

        elif attr_type == _ATTR_DATA and attr_name_len == 0:
            # Primary unnamed $DATA stream only (skip alternate data streams)
            if non_resident == 0:
                if off + 20 <= len(buf):
                    val_len = struct.unpack_from("<I", buf, off + 16)[0]
                    if val_len > size_bytes:
                        size_bytes = val_len
            else:
                if off + 56 <= len(buf):
                    lowest_vcn = struct.unpack_from("<Q", buf, off + 16)[0]
                    if lowest_vcn == 0:
                        real_size = struct.unpack_from("<Q", buf, off + 48)[0]
                        if real_size > size_bytes:
                            size_bytes = real_size
                    if want_runs and lowest_vcn == 0:
                        run_off = struct.unpack_from("<H", buf, off + 32)[0]
                        r_start = off + run_off
                        r_end = off + attr_len
                        if r_start < r_end:
                            data_runs.extend(decode_data_runs(bytes(buf[r_start:r_end])))

        off += attr_len

    return {
        "is_dir": is_dir,
        "base_rec": base_rec,
        "parent_rec": best_parent,
        "name": best_name,
        "size_bytes": size_bytes,
        "mtime": std_mtime if std_mtime > 0 else fn_mtime,
        "has_attr_list": has_attr_list,
        "data_runs": data_runs,
    }


def _check_is_ntfs(drive_letter: str) -> bool:
    if os.name != "nt":
        return False
    try:
        fs_buf = ctypes.create_unicode_buffer(64)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            f"{drive_letter}:\\",
            None,
            0,
            None,
            None,
            None,
            fs_buf,
            64,
        )
        return bool(ok and fs_buf.value.strip().upper() == "NTFS")
    except Exception:
        return False


def _seek_handle(kernel32: ctypes.WinDLL, handle: int, offset: int) -> bool:
    new_pos = ctypes.c_longlong(0)
    ok = kernel32.SetFilePointerEx(
        ctypes.c_void_p(handle),
        ctypes.c_longlong(offset),
        ctypes.byref(new_pos),
        _FILE_BEGIN,
    )
    return bool(ok)


def _read_exact(
    kernel32: ctypes.WinDLL,
    handle: int,
    buf: ctypes.Array[ctypes.c_char],
    nbytes: int,
) -> int:
    read_cnt = wintypes.DWORD(0)
    ok = kernel32.ReadFile(
        ctypes.c_void_p(handle),
        buf,
        wintypes.DWORD(nbytes),
        ctypes.byref(read_cnt),
        None,
    )
    if not ok:
        return -1
    return int(read_cnt.value)


def parse_mft_buffer(
    mft_bytes: bytes,
    record_size: int = 1024,
    sector_size: int = 512,
    start_rec_id: int = 0,
    dirs: dict[int, tuple[int, str, float]] | None = None,
    files: dict[int, list[object]] | None = None,
    ext_sizes: dict[int, int] | None = None,
) -> tuple[dict[int, tuple[int, str, float]], dict[int, list[object]], dict[int, int], int]:
    """Parse a contiguous slice of $MFT records (pure-Python, unit-testable)."""
    if dirs is None:
        dirs = {}
    if files is None:
        files = {}
    if ext_sizes is None:
        ext_sizes = {}

    total = len(mft_bytes)
    rec_id = start_rec_id
    pos = 0
    while pos + record_size <= total:
        chunk = mft_bytes[pos : pos + record_size]
        if chunk[0:4] == b"FILE":
            parsed = parse_mft_record(chunk, sector_size=sector_size, want_runs=False)
            if parsed is not None:
                base_rec = int(parsed["base_rec"])
                size_bytes = int(parsed["size_bytes"])
                if base_rec != 0:
                    # Extension record: merge primary $DATA size into its base record
                    if size_bytes > 0:
                        ext_sizes[base_rec] = max(ext_sizes.get(base_rec, 0), size_bytes)
                else:
                    name = str(parsed["name"])
                    if name:
                        parent_rec = int(parsed["parent_rec"])
                        mtime = float(parsed["mtime"])
                        if bool(parsed["is_dir"]):
                            dirs[rec_id] = (parent_rec, name, mtime)
                        else:
                            files[rec_id] = [parent_rec, name, size_bytes, mtime]
        pos += record_size
        rec_id += 1
    return dirs, files, ext_sizes, rec_id


def finalize_mft_records(
    dirs: dict[int, tuple[int, str, float]],
    files: dict[int, list[object]],
    ext_sizes: dict[int, int],
) -> list[tuple[int, int, str, int, float]]:
    """Merge extension record sizes into base file records and return flat file tuples."""
    for base_rec, sz in ext_sizes.items():
        entry = files.get(base_rec)
        if entry is not None and sz > int(entry[2]):
            entry[2] = sz
    out: list[tuple[int, int, str, int, float]] = []
    for rec_id, entry in files.items():
        out.append((rec_id, int(entry[0]), str(entry[1]), int(entry[2]), float(entry[3])))
    return out


def scan_ntfs_mft(
    drive_letter: str,
    cancel_check: Callable[[], bool] | None = None,
    progress_cb: Callable[[int, int], None] | None = None,
) -> tuple[dict[int, tuple[int, str, float]], list[tuple[int, int, str, int, float]], int]:
    """Read an NTFS volume's $MFT directly using read-only Win32 calls.

    Returns ``(dirs, files, total_file_bytes)`` where:
    - ``dirs`` maps ``rec_id -> (parent_rec_id, name, mtime)``
    - ``files`` is a list of ``(rec_id, parent_rec_id, name, size_bytes, mtime)``
    - ``total_file_bytes`` is the sum of parsed file sizes

    Raises ``MftUnavailableError`` if direct reading is unavailable or blocked.
    """
    if os.name != "nt":
        raise MftUnavailableError("non_windows", "Direct NTFS volume read requires Windows.")

    dl = (drive_letter or "C").strip().upper()[:1]
    if not ("A" <= dl <= "Z"):
        raise MftUnavailableError("not_ntfs", f"Invalid drive letter: {drive_letter}")

    if not is_admin():
        raise MftUnavailableError("not_admin", "Administrator privileges are required for direct NTFS $MFT read.")

    if not _check_is_ntfs(dl):
        raise MftUnavailableError("not_ntfs", f"Drive {dl}: is not an NTFS volume.")

    kernel32 = ctypes.windll.kernel32
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    kernel32.DeviceIoControl.restype = wintypes.BOOL
    kernel32.DeviceIoControl.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.SetFilePointerEx.restype = wintypes.BOOL
    kernel32.SetFilePointerEx.argtypes = [
        ctypes.c_void_p,
        ctypes.c_longlong,
        ctypes.POINTER(ctypes.c_longlong),
        wintypes.DWORD,
    ]
    kernel32.ReadFile.restype = wintypes.BOOL
    kernel32.ReadFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

    handle = kernel32.CreateFileW(
        f"\\\\.\\{dl}:",
        _GENERIC_READ,
        _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_SEQUENTIAL_SCAN,
        None,
    )
    if handle is None or handle == _INVALID_HANDLE_VALUE:
        err = int(ctypes.windll.kernel32.GetLastError())
        if err == _ERROR_ACCESS_DENIED:
            raise MftUnavailableError("access_denied", f"Access denied opening volume {dl}: (WinError {err}).")
        raise MftUnavailableError("open_failed", f"Could not open volume {dl}: (WinError {err}).")

    try:
        # Query NTFS_VOLUME_DATA_BUFFER (96 bytes)
        vol_buf = ctypes.create_string_buffer(96)
        bytes_ret = wintypes.DWORD(0)
        ok = kernel32.DeviceIoControl(
            ctypes.c_void_p(handle),
            _FSCTL_GET_NTFS_VOLUME_DATA,
            None,
            0,
            vol_buf,
            len(vol_buf),
            ctypes.byref(bytes_ret),
            None,
        )
        if not ok or int(bytes_ret.value) < 72:
            err = int(kernel32.GetLastError())
            raise MftUnavailableError("ioctl_failed", f"FSCTL_GET_NTFS_VOLUME_DATA failed (WinError {err}).")

        (
            _vol_serial,
            _num_sectors,
            _total_clusters,
            _free_clusters,
            _total_reserved,
            bytes_per_sector,
            bytes_per_cluster,
            bytes_per_file_rec,
            _clusters_per_idx,
            mft_valid_data_len,
            mft_start_lcn,
        ) = struct.unpack_from("<qqqqqIIIIqq", vol_buf.raw, 0)

        if (
            bytes_per_sector < 512
            or bytes_per_cluster < bytes_per_sector
            or bytes_per_file_rec < 512
            or bytes_per_file_rec > 16384
            or mft_start_lcn <= 0
            or mft_valid_data_len <= bytes_per_file_rec
        ):
            raise MftUnavailableError("corrupt_mft", "Unexpected NTFS volume geometry.")

        # Read Record 0 ($MFT itself) to get all data runs
        mft_offset = mft_start_lcn * bytes_per_cluster
        if not _seek_handle(kernel32, handle, mft_offset):
            raise MftUnavailableError("open_failed", "Failed to seek to $MFT start LCN.")

        rec0_buf = ctypes.create_string_buffer(bytes_per_file_rec)
        got = _read_exact(kernel32, handle, rec0_buf, bytes_per_file_rec)
        if got < bytes_per_file_rec:
            raise MftUnavailableError("corrupt_mft", "Failed to read $MFT record 0.")

        rec0 = parse_mft_record(rec0_buf.raw, sector_size=bytes_per_sector, want_runs=True)
        if rec0 is None:
            raise MftUnavailableError("corrupt_mft", "$MFT record 0 is invalid.")
        runs: list[tuple[int, int]] = list(rec0["data_runs"])  # type: ignore[arg-type]
        if bool(rec0["has_attr_list"]) or not runs:
            raise MftUnavailableError(
                "fragmented_attr_list",
                "$MFT uses an attribute list or has no inline data runs.",
            )

        # Ensure chunk buffer is an exact multiple of both record size and sector size
        aligned_chunk = (_READ_CHUNK_BYTES // bytes_per_file_rec) * bytes_per_file_rec
        aligned_chunk = max(bytes_per_file_rec, (aligned_chunk // bytes_per_sector) * bytes_per_sector)
        io_buf = ctypes.create_string_buffer(aligned_chunk)

        dirs: dict[int, tuple[int, str, float]] = {}
        files: dict[int, list[object]] = {}
        ext_sizes: dict[int, int] = {}

        rec_id = 0
        total_bytes_read = 0
        last_emit = time.monotonic()

        for lcn, cluster_cnt in runs:
            if total_bytes_read >= mft_valid_data_len:
                break
            if cancel_check is not None and cancel_check():
                break

            run_offset = lcn * bytes_per_cluster
            run_bytes = min(cluster_cnt * bytes_per_cluster, mft_valid_data_len - total_bytes_read)
            # Keep reads aligned to record size
            run_bytes = (run_bytes // bytes_per_file_rec) * bytes_per_file_rec
            if run_bytes <= 0:
                continue

            if not _seek_handle(kernel32, handle, run_offset):
                raise MftUnavailableError("open_failed", f"Seek failed at LCN {lcn}.")

            remaining = run_bytes
            while remaining > 0:
                if cancel_check is not None and cancel_check():
                    break
                to_read = min(remaining, aligned_chunk)
                to_read = (to_read // bytes_per_sector) * bytes_per_sector
                if to_read <= 0:
                    break
                got = _read_exact(kernel32, handle, io_buf, to_read)
                if got <= 0:
                    break
                usable = (got // bytes_per_file_rec) * bytes_per_file_rec
                if usable <= 0:
                    break
                raw_slice = ctypes.string_at(io_buf, usable)
                _, _, _, rec_id = parse_mft_buffer(
                    raw_slice,
                    record_size=bytes_per_file_rec,
                    sector_size=bytes_per_sector,
                    start_rec_id=rec_id,
                    dirs=dirs,
                    files=files,
                    ext_sizes=ext_sizes,
                )
                remaining -= usable
                total_bytes_read += usable

                now = time.monotonic()
                if progress_cb is not None and now - last_emit >= 0.15:
                    last_emit = now
                    progress_cb(len(files), total_bytes_read)

        final_files = finalize_mft_records(dirs, files, ext_sizes)
        total_file_bytes = sum(f[3] for f in final_files)
        if progress_cb is not None:
            progress_cb(len(final_files), total_file_bytes)
        return dirs, final_files, total_file_bytes
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
