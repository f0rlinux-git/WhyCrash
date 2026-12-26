"""Zero-overhead, driverless live CPU, RAM, and NVIDIA GPU telemetry reader.

Uses only Win32 user-mode APIs (GetSystemTimes, GlobalMemoryStatusEx) and
optional NVIDIA NVML (nvml.dll). Never spawns PowerShell and never loads
kernel drivers such as WinRing0.
"""

from __future__ import annotations

import ctypes
import math
import os
import sys
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any

_NVML_SUCCESS = 0
_NVML_TEMPERATURE_GPU = 0


@dataclass(slots=True)
class LiveTelemetrySample:
    """Single point-in-time snapshot of live hardware metrics."""

    cpu_pct: float = 0.0
    ram_pct: float = 0.0
    ram_used_bytes: int = 0
    ram_total_bytes: int = 0
    gpu_name: str = ""
    gpu_temp_c: int | None = None
    gpu_util_pct: int | None = None
    gpu_vram_used_mb: int | None = None
    gpu_vram_total_mb: int | None = None
    cpu_temp_c: int | None = None


class _FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    ]

    def to_int(self) -> int:
        return (int(self.dwHighDateTime) << 32) | int(self.dwLowDateTime)


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class _NvmlUtilization(ctypes.Structure):
    _fields_ = [
        ("gpu", ctypes.c_uint),
        ("memory", ctypes.c_uint),
    ]


class _NvmlMemory(ctypes.Structure):
    _fields_ = [
        ("total", ctypes.c_uint64),
        ("free", ctypes.c_uint64),
        ("used", ctypes.c_uint64),
    ]


def _load_nvml_dll() -> Any | None:
    """Try loading nvml.dll from standard Windows locations without raising."""
    if sys.platform != "win32":
        return None
    candidates = [
        "nvml.dll",
        os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "nvml.dll"),
        os.path.join(
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            "NVIDIA Corporation",
            "NVSMI",
            "nvml.dll",
        ),
    ]
    for path in candidates:
        try:
            return ctypes.WinDLL(path)
        except OSError:
            continue
    return None


def _configure_fn(fn: Any, argtypes: list[Any] | None, restype: Any) -> None:
    """Apply ctypes prototypes to real foreign functions; ignore on Python mocks."""
    if not hasattr(fn, "restype") and not isinstance(fn, ctypes._CFuncPtr):
        return
    try:
        if argtypes is not None:
            fn.argtypes = argtypes
        fn.restype = restype
    except (AttributeError, TypeError):
        pass


class LiveTelemetryReader:
    """Driverless live telemetry reader using Win32 ctypes and optional NVML."""

    def __init__(self, load_nvml: bool = True) -> None:
        self._kernel32: Any | None = None
        if sys.platform == "win32":
            try:
                self._kernel32 = ctypes.windll.kernel32
            except Exception:
                self._kernel32 = None

        self._prev_times: tuple[int, int, int] | None = None
        self._nvml: Any | None = None
        self._nvml_initialized = False
        self._nvml_handle: ctypes.c_void_p | None = None
        self._gpu_name = ""
        self._demo_step = 0
        self._closed = False

        # Prime initial GetSystemTimes baseline so the next sample has a real delta.
        self._prime_cpu_times()

        if load_nvml:
            self._init_nvml()

    @property
    def has_gpu_telemetry(self) -> bool:
        """True when an NVIDIA GPU handle was successfully acquired via NVML."""
        return self._nvml is not None and self._nvml_handle is not None

    def _prime_cpu_times(self) -> None:
        times = self._get_system_times()
        if times is not None:
            self._prev_times = times

    def _get_system_times(self) -> tuple[int, int, int] | None:
        if self._kernel32 is None:
            return None
        idle = _FILETIME()
        kernel = _FILETIME()
        user = _FILETIME()
        try:
            ok = self._kernel32.GetSystemTimes(
                ctypes.byref(idle),
                ctypes.byref(kernel),
                ctypes.byref(user),
            )
            if not ok:
                return None
            return idle.to_int(), kernel.to_int(), user.to_int()
        except Exception:
            return None

    def _read_cpu_pct(self) -> float:
        curr = self._get_system_times()
        if curr is None:
            return 0.0
        prev = self._prev_times
        self._prev_times = curr
        if prev is None:
            return 0.0
        d_idle = curr[0] - prev[0]
        d_kernel = curr[1] - prev[1]
        d_user = curr[2] - prev[2]
        total = d_kernel + d_user
        if total <= 0:
            return 0.0
        busy = total - d_idle
        pct = (busy * 100.0) / total
        return round(max(0.0, min(100.0, pct)), 1)

    def _read_ram(self) -> tuple[float, int, int]:
        if self._kernel32 is None:
            return 0.0, 0, 0
        stat = _MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        try:
            ok = self._kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
            if not ok:
                return 0.0, 0, 0
            total = int(stat.ullTotalPhys)
            avail = int(stat.ullAvailPhys)
            used = max(0, total - avail)
            pct = (used * 100.0 / total) if total > 0 else float(stat.dwMemoryLoad)
            return round(max(0.0, min(100.0, pct)), 1), used, total
        except Exception:
            return 0.0, 0, 0

    def _init_nvml(self) -> None:
        dll = _load_nvml_dll()
        if dll is None:
            return
        try:
            init_fn = getattr(dll, "nvmlInit_v2", None) or getattr(dll, "nvmlInit", None)
            if init_fn is None:
                return
            _configure_fn(init_fn, None, ctypes.c_int)
            if init_fn() != _NVML_SUCCESS:
                return

            self._nvml = dll
            self._nvml_initialized = True

            get_handle = getattr(dll, "nvmlDeviceGetHandleByIndex_v2", None) or getattr(
                dll, "nvmlDeviceGetHandleByIndex", None
            )
            if get_handle is None:
                self._shutdown_nvml()
                return
            _configure_fn(get_handle, [ctypes.c_uint, ctypes.POINTER(ctypes.c_void_p)], ctypes.c_int)
            handle = ctypes.c_void_p()
            if get_handle(0, ctypes.byref(handle)) != _NVML_SUCCESS:
                self._shutdown_nvml()
                return
            self._nvml_handle = handle

            # Query device name once and cache it.
            get_name = getattr(dll, "nvmlDeviceGetName", None)
            if get_name is not None:
                _configure_fn(get_name, [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint], ctypes.c_int)
                buf = ctypes.create_string_buffer(128)
                if get_name(handle, buf, len(buf)) == _NVML_SUCCESS:
                    self._gpu_name = buf.value.decode("utf-8", errors="replace").strip()

            # Configure remaining query prototypes when present.
            get_temp = getattr(dll, "nvmlDeviceGetTemperature", None)
            if get_temp is not None:
                _configure_fn(get_temp, [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_uint)], ctypes.c_int)

            get_util = getattr(dll, "nvmlDeviceGetUtilizationRates", None)
            if get_util is not None:
                _configure_fn(get_util, [ctypes.c_void_p, ctypes.POINTER(_NvmlUtilization)], ctypes.c_int)

            get_mem = getattr(dll, "nvmlDeviceGetMemoryInfo", None)
            if get_mem is not None:
                _configure_fn(get_mem, [ctypes.c_void_p, ctypes.POINTER(_NvmlMemory)], ctypes.c_int)
        except Exception:
            self._shutdown_nvml()

    def _read_gpu(self) -> tuple[str, int | None, int | None, int | None, int | None]:
        if not self.has_gpu_telemetry:
            return "", None, None, None, None
        dll = self._nvml
        handle = self._nvml_handle
        temp_c: int | None = None
        util_pct: int | None = None
        vram_used_mb: int | None = None
        vram_total_mb: int | None = None

        try:
            get_temp = getattr(dll, "nvmlDeviceGetTemperature", None)
            if get_temp is not None:
                val = ctypes.c_uint()
                if get_temp(handle, _NVML_TEMPERATURE_GPU, ctypes.byref(val)) == _NVML_SUCCESS:
                    temp_c = int(val.value)
        except Exception:
            pass

        try:
            get_util = getattr(dll, "nvmlDeviceGetUtilizationRates", None)
            if get_util is not None:
                util = _NvmlUtilization()
                if get_util(handle, ctypes.byref(util)) == _NVML_SUCCESS:
                    util_pct = max(0, min(100, int(util.gpu)))
        except Exception:
            pass

        try:
            get_mem = getattr(dll, "nvmlDeviceGetMemoryInfo", None)
            if get_mem is not None:
                mem = _NvmlMemory()
                if get_mem(handle, ctypes.byref(mem)) == _NVML_SUCCESS:
                    mib = 1024 * 1024
                    vram_used_mb = int(mem.used // mib)
                    vram_total_mb = int(mem.total // mib)
        except Exception:
            pass

        return self._gpu_name, temp_c, util_pct, vram_used_mb, vram_total_mb

    def sample(self) -> LiveTelemetrySample:
        """Read current live metrics. Never fabricates CPU temperature."""
        cpu_pct = self._read_cpu_pct()
        ram_pct, ram_used, ram_total = self._read_ram()
        gpu_name, gpu_temp, gpu_util, vram_used, vram_total = self._read_gpu()
        return LiveTelemetrySample(
            cpu_pct=cpu_pct,
            ram_pct=ram_pct,
            ram_used_bytes=ram_used,
            ram_total_bytes=ram_total,
            gpu_name=gpu_name,
            gpu_temp_c=gpu_temp,
            gpu_util_pct=gpu_util,
            gpu_vram_used_mb=vram_used,
            gpu_vram_total_mb=vram_total,
            cpu_temp_c=None,
        )

    def demo_sample(self, step: int | None = None) -> LiveTelemetrySample:
        """Generate smooth synthetic wave telemetry for Demo Mode."""
        if step is None:
            t = self._demo_step
            self._demo_step += 1
        else:
            t = int(step)

        cpu_pct = round(34.0 + 18.0 * math.sin(t * 0.35) + 7.5 * math.cos(t * 0.85), 1)
        cpu_pct = max(4.0, min(96.0, cpu_pct))

        ram_total = 32 * 1024 * 1024 * 1024
        ram_pct = round(56.0 + 4.5 * math.sin(t * 0.14) + 1.8 * math.cos(t * 0.42), 1)
        ram_pct = max(25.0, min(92.0, ram_pct))
        ram_used = int(ram_total * ram_pct / 100.0)

        gpu_util = int(round(52.0 + 26.0 * math.sin(t * 0.28 + 0.8) + 8.0 * math.sin(t * 0.72)))
        gpu_util = max(5, min(99, gpu_util))
        gpu_temp = int(round(57.0 + (gpu_util - 50) * 0.22 + 2.0 * math.sin(t * 0.12)))
        gpu_temp = max(38, min(84, gpu_temp))
        vram_total = 12288
        vram_used = int(round(4650 + 1250 * math.sin(t * 0.18 + 0.4)))

        return LiveTelemetrySample(
            cpu_pct=cpu_pct,
            ram_pct=ram_pct,
            ram_used_bytes=ram_used,
            ram_total_bytes=ram_total,
            gpu_name="NVIDIA GeForce RTX 4070",
            gpu_temp_c=gpu_temp,
            gpu_util_pct=gpu_util,
            gpu_vram_used_mb=vram_used,
            gpu_vram_total_mb=vram_total,
            cpu_temp_c=None,
        )

    def _shutdown_nvml(self) -> None:
        if self._nvml is not None and self._nvml_initialized:
            try:
                shutdown_fn = getattr(self._nvml, "nvmlShutdown", None)
                if shutdown_fn is not None:
                    _configure_fn(shutdown_fn, None, ctypes.c_int)
                    shutdown_fn()
            except Exception:
                pass
        self._nvml_initialized = False
        self._nvml_handle = None
        self._nvml = None

    def close(self) -> None:
        """Gracefully release NVML resources."""
        if self._closed:
            return
        self._closed = True
        self._shutdown_nvml()

    def __enter__(self) -> LiveTelemetryReader:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
