"""Hardware, BIOS/UEFI, RAM, and Disk/SMART health scanner via native PowerShell/WMI."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .event_reader import run_powershell_json
from .utils import format_bytes, parse_iso_datetime

_CHASSIS_MAP = {
    3: "Desktop",
    4: "Desktop",
    5: "Desktop",
    6: "Desktop",
    7: "Desktop",
    8: "Laptop",
    9: "Laptop",
    10: "Laptop",
    11: "Handheld",
    14: "Laptop",
    15: "Desktop",
    30: "Tablet",
    31: "Convertible",
    32: "Detachable",
}


@dataclass(slots=True)
class DiskHealthInfo:
    device_id: str
    friendly_name: str
    media_type: str  # "NVMe" | "SSD" | "HDD" | "Unspecified"
    bus_type: str
    size_bytes: int
    health_status: str  # "healthy" | "warning" | "unhealthy" | "unknown"
    operational_status: str = ""
    temperature_c: int | None = None
    wear_pct: int | None = None
    read_errors: int | None = None
    write_errors: int | None = None
    power_on_hours: int | None = None
    serial_number: str = ""


@dataclass(slots=True)
class SystemHardwareInfo:
    cpu_name: str = "Unknown"
    cpu_cores: int = 0
    cpu_logical: int = 0
    ram_total_bytes: int = 0
    ram_sticks: int = 0
    ram_speed_mhz: int | None = None
    board_manufacturer: str = ""
    board_product: str = ""
    bios_vendor: str = ""
    bios_version: str = ""
    bios_date: datetime | None = None
    bios_age_days: int = -1
    chassis_type: str = "Unknown"
    has_battery: bool = False


@dataclass(slots=True)
class HardwareScanResult:
    system: SystemHardwareInfo = field(default_factory=SystemHardwareInfo)
    disks: list[DiskHealthInfo] = field(default_factory=list)
    error: str = ""

    @property
    def warning_disk_count(self) -> int:
        return sum(1 for d in self.disks if d.health_status == "warning")

    @property
    def unhealthy_disk_count(self) -> int:
        return sum(1 for d in self.disks if d.health_status == "unhealthy")

    @property
    def overall_disk_status(self) -> str:
        if not self.disks:
            return "unknown"
        if self.unhealthy_disk_count > 0:
            return "unhealthy"
        if self.warning_disk_count > 0:
            return "warning"
        if any(d.health_status == "healthy" for d in self.disks):
            return "healthy"
        return "unknown"


def _to_int(val: Any) -> int | None:
    if val is None or val == "":
        return None
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return None


def _normalize_media_type(media_type: str, bus_type: str) -> str:
    mt = (media_type or "").strip().upper()
    bt = (bus_type or "").strip().upper()
    if "NVME" in bt or "NVME" in mt:
        return "NVMe"
    if mt == "SSD":
        return "SSD"
    if mt == "HDD":
        return "HDD"
    return "Unspecified"


def _normalize_disk_health(
    raw_health: str,
    temperature_c: int | None,
    wear_pct: int | None,
    read_errors: int | None,
    write_errors: int | None,
) -> str:
    rh = (raw_health or "").strip().lower()
    if rh == "unhealthy":
        status = "unhealthy"
    elif rh == "warning":
        status = "warning"
    elif rh == "healthy":
        status = "healthy"
    else:
        status = "unknown"

    if status == "healthy":
        if (
            (wear_pct is not None and wear_pct >= 85)
            or (temperature_c is not None and temperature_c >= 70)
            or (read_errors is not None and read_errors > 0)
            or (write_errors is not None and write_errors > 0)
        ):
            status = "warning"
    return status


def _parse_bios_date(raw: Any) -> datetime | None:
    if not raw:
        return None
    text = str(raw).strip()
    dt = parse_iso_datetime(text)
    if dt is not None:
        return dt
    for fmt in ("%Y%m%d", "%Y-%m-%d", "%m/%d/%Y", "%d.%m.%Y"):
        try:
            return datetime.strptime(text[:10], fmt)
        except ValueError:
            continue
    return None


def _build_hardware_ps_script() -> str:
    return (
        "$result = @{ Cpu = $null; Ram = @(); Board = $null; Bios = $null; "
        "Chassis = @(); Battery = $false; Disks = @() }; "
        "try { "
        "  $cpu = @(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue) | Select-Object -First 1; "
        "  if ($cpu) { $result.Cpu = @{ Name = [string]$cpu.Name; Cores = [int]$cpu.NumberOfCores; Logical = [int]$cpu.NumberOfLogicalProcessors } } "
        "} catch {}; "
        "try { "
        "  $ram = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue | ForEach-Object { "
        "    @{ Capacity = [int64]$_.Capacity; Speed = [int]($_.ConfiguredClockSpeed, $_.Speed | Where-Object { $_ -gt 0 } | Select-Object -First 1) } "
        "  }); "
        "  $result.Ram = @($ram) "
        "} catch {}; "
        "try { "
        "  $mb = @(Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue) | Select-Object -First 1; "
        "  if ($mb) { $result.Board = @{ Manufacturer = [string]$mb.Manufacturer; Product = [string]$mb.Product } } "
        "} catch {}; "
        "try { "
        "  $bios = @(Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue) | Select-Object -First 1; "
        "  if ($bios) { "
        "    $bDate = ''; "
        "    if ($bios.ReleaseDate) { $bDate = ([datetime]$bios.ReleaseDate).ToString('o') }; "
        "    $result.Bios = @{ Vendor = [string]$bios.Manufacturer; Version = [string]$bios.SMBIOSBIOSVersion; ReleaseDate = $bDate } "
        "  } "
        "} catch {}; "
        "try { "
        "  $enc = @(Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue) | Select-Object -First 1; "
        "  if ($enc -and $enc.ChassisTypes) { $result.Chassis = @($enc.ChassisTypes | ForEach-Object { [int]$_ }) } "
        "} catch {}; "
        "try { "
        "  $bat = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue); "
        "  $result.Battery = ($bat.Count -gt 0) "
        "} catch {}; "
        "try { "
        "  $disks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue); "
        "  $diskOut = @(); "
        "  foreach ($d in $disks) { "
        "    $temp = $null; $wear = $null; $rErr = $null; $wErr = $null; $poh = $null; "
        "    try { "
        "      $rc = $d | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue; "
        "      if ($rc) { "
        "        $temp = $rc.Temperature; $wear = $rc.Wear; "
        "        $rErr = $rc.ReadErrorsUncorrected; $wErr = $rc.WriteErrorsUncorrected; "
        "        $poh = $rc.PowerOnHours; "
        "      } "
        "    } catch {}; "
        "    $diskOut += @{ "
        "      DeviceId = [string]$d.DeviceId; "
        "      FriendlyName = [string]$d.FriendlyName; "
        "      MediaType = [string]$d.MediaType; "
        "      BusType = [string]$d.BusType; "
        "      Size = [int64]$d.Size; "
        "      HealthStatus = [string]$d.HealthStatus; "
        "      OperationalStatus = [string]($d.OperationalStatus -join ', '); "
        "      Temperature = $temp; "
        "      Wear = $wear; "
        "      ReadErrors = $rErr; "
        "      WriteErrors = $wErr; "
        "      PowerOnHours = $poh; "
        "      SerialNumber = [string]$d.SerialNumber; "
        "    }; "
        "  }; "
        "  $result.Disks = @($diskOut) "
        "} catch {}; "
        "$result | ConvertTo-Json -Depth 4 -Compress"
    )


def scan_hardware(timeout: int = 25) -> HardwareScanResult:
    """Collect CPU, RAM, motherboard, BIOS, battery, and physical disk/SMART metrics."""
    res = HardwareScanResult()
    try:
        rows = run_powershell_json(_build_hardware_ps_script(), timeout=timeout)
    except Exception as exc:
        res.error = str(exc)
        return res

    if not rows:
        res.error = "No hardware data returned"
        return res

    payload = rows[0]
    sys_info = res.system

    cpu = payload.get("Cpu")
    if isinstance(cpu, dict):
        sys_info.cpu_name = str(cpu.get("Name") or "Unknown").strip()
        sys_info.cpu_cores = _to_int(cpu.get("Cores")) or 0
        sys_info.cpu_logical = _to_int(cpu.get("Logical")) or 0

    ram_list = payload.get("Ram")
    if isinstance(ram_list, dict):
        ram_list = [ram_list]
    if isinstance(ram_list, list) and ram_list:
        total = 0
        speeds: list[int] = []
        for stick in ram_list:
            if not isinstance(stick, dict):
                continue
            cap = _to_int(stick.get("Capacity")) or 0
            total += cap
            spd = _to_int(stick.get("Speed"))
            if spd and spd > 0:
                speeds.append(spd)
        sys_info.ram_total_bytes = total
        sys_info.ram_sticks = len([s for s in ram_list if isinstance(s, dict)])
        sys_info.ram_speed_mhz = max(speeds) if speeds else None

    board = payload.get("Board")
    if isinstance(board, dict):
        sys_info.board_manufacturer = str(board.get("Manufacturer") or "").strip()
        sys_info.board_product = str(board.get("Product") or "").strip()

    bios = payload.get("Bios")
    if isinstance(bios, dict):
        sys_info.bios_vendor = str(bios.get("Vendor") or "").strip()
        sys_info.bios_version = str(bios.get("Version") or "").strip()
        b_dt = _parse_bios_date(bios.get("ReleaseDate"))
        sys_info.bios_date = b_dt
        if b_dt is not None:
            sys_info.bios_age_days = max(0, (datetime.now() - b_dt).days)

    chassis_list = payload.get("Chassis")
    if isinstance(chassis_list, int):
        chassis_list = [chassis_list]
    if isinstance(chassis_list, list):
        for code in chassis_list:
            ci = _to_int(code)
            if ci in _CHASSIS_MAP:
                sys_info.chassis_type = _CHASSIS_MAP[ci]
                break

    sys_info.has_battery = bool(payload.get("Battery", False))

    disks_raw = payload.get("Disks")
    if isinstance(disks_raw, dict):
        disks_raw = [disks_raw]
    if isinstance(disks_raw, list):
        for item in disks_raw:
            if not isinstance(item, dict):
                continue
            temp = _to_int(item.get("Temperature"))
            wear = _to_int(item.get("Wear"))
            r_err = _to_int(item.get("ReadErrors"))
            w_err = _to_int(item.get("WriteErrors"))
            poh = _to_int(item.get("PowerOnHours"))
            media_raw = str(item.get("MediaType") or "")
            bus_raw = str(item.get("BusType") or "")
            raw_health = str(item.get("HealthStatus") or "")
            res.disks.append(
                DiskHealthInfo(
                    device_id=str(item.get("DeviceId") or ""),
                    friendly_name=str(item.get("FriendlyName") or "Unknown Disk").strip(),
                    media_type=_normalize_media_type(media_raw, bus_raw),
                    bus_type=bus_raw.strip(),
                    size_bytes=_to_int(item.get("Size")) or 0,
                    health_status=_normalize_disk_health(raw_health, temp, wear, r_err, w_err),
                    operational_status=str(item.get("OperationalStatus") or "").strip(),
                    temperature_c=temp if temp is not None and temp > 0 else None,
                    wear_pct=wear if wear is not None and wear >= 0 else None,
                    read_errors=r_err,
                    write_errors=w_err,
                    power_on_hours=poh,
                    serial_number=str(item.get("SerialNumber") or "").strip(),
                )
            )

    return res


def format_hardware_summary(hw: HardwareScanResult | None, anonymize: bool = True) -> str:
    """Format a concise hardware & disk health summary for AI prompts and reports."""
    if hw is None:
        return ""
    s = hw.system
    lines: list[str] = []
    cpu_part = s.cpu_name
    if s.cpu_cores > 0:
        cpu_part += f" ({s.cpu_cores}C/{s.cpu_logical or s.cpu_cores}T)"
    lines.append(f"CPU: {cpu_part}")

    if s.ram_total_bytes > 0:
        ram_part = format_bytes(s.ram_total_bytes)
        if s.ram_sticks > 0:
            ram_part += f" ({s.ram_sticks} stick(s)"
            if s.ram_speed_mhz:
                ram_part += f", {s.ram_speed_mhz} MHz"
            ram_part += ")"
        lines.append(f"RAM: {ram_part}")

    if s.board_manufacturer or s.board_product:
        lines.append(f"Motherboard: {s.board_manufacturer} {s.board_product}".strip())

    if s.bios_version or s.bios_date:
        b_date = s.bios_date.strftime("%Y-%m-%d") if s.bios_date else "unknown"
        age_note = f", {s.bios_age_days} days old" if s.bios_age_days >= 0 else ""
        lines.append(f"BIOS: {s.bios_version or 'unknown'} ({b_date}{age_note})")

    if hw.disks:
        lines.append("Disks:")
        for d in hw.disks:
            extras: list[str] = [d.media_type, format_bytes(d.size_bytes), f"health={d.health_status}"]
            if d.temperature_c is not None:
                extras.append(f"temp={d.temperature_c}C")
            if d.wear_pct is not None:
                extras.append(f"wear={d.wear_pct}%")
            if d.read_errors is not None or d.write_errors is not None:
                extras.append(f"errors={d.read_errors or 0}R/{d.write_errors or 0}W")
            if not anonymize and d.serial_number:
                extras.append(f"SN={d.serial_number}")
            lines.append(f"- {d.friendly_name} [{', '.join(extras)}]")

    return "\n".join(lines)
