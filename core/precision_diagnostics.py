"""Deep XML & message precision diagnostics for Kernel-Power 41 and WHEA-Logger events."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .analyzer import DiagnosticFinding
    from .event_reader import EventRecord

_BUGCHECK_RE = re.compile(r"BugcheckCode\s*[:=]?\s*(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)
_PBTN_RE = re.compile(r"PowerButtonTimestamp\s*[:=]?\s*(\d+)", re.IGNORECASE)
_SLEEP_RE = re.compile(r"SleepInProgress\s*[:=]?\s*(\d+)", re.IGNORECASE)
_APIC_RE = re.compile(r"(?:APIC\s*ID|Processor\s*APIC\s*ID)\s*[:=]\s*(\d+)", re.IGNORECASE)
_MCA_BANK_RE = re.compile(r"(?:MCA\s*Bank|MCi_STATUS|Bank)\s*[:=]\s*(\d+)", re.IGNORECASE)
_ERR_TYPE_RE = re.compile(r"Error\s*Type\s*:\s*([^\r\n|]+)", re.IGNORECASE)
_COMPONENT_RE = re.compile(r"Component\s*:\s*([^\r\n|]+)", re.IGNORECASE)
_BDF_RE = re.compile(r"Bus\s*:\s*Device\s*:\s*Function\s*:\s*([0-9a-fA-Fx:]+)", re.IGNORECASE)


@dataclass(slots=True)
class PrecisionInsight:
    kind: str
    severity: str
    title_key: str
    body_key: str
    params: dict[str, str] = field(default_factory=dict)
    chips: list[str] = field(default_factory=list)


def _to_int(raw: object) -> int | None:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    except ValueError:
        return None


def analyze_kernel_power_41(event: EventRecord) -> PrecisionInsight | None:
    """Classify Kernel-Power 41 using XML EventData (with message regex fallback)."""
    if int(event.event_id) != 41 or "kernel-power" not in (event.provider or "").lower():
        return None

    ed = event.event_data or {}
    msg = event.message or ""

    has_xml_bc = "BugcheckCode" in ed
    has_xml_pbtn = "PowerButtonTimestamp" in ed
    bc_raw = ed.get("BugcheckCode")
    pbtn_raw = ed.get("PowerButtonTimestamp")
    sleep_raw = ed.get("SleepInProgress")

    if bc_raw is None:
        m = _BUGCHECK_RE.search(msg)
        if m:
            bc_raw = m.group(1)
    if pbtn_raw is None:
        m = _PBTN_RE.search(msg)
        if m:
            pbtn_raw = m.group(1)
    if sleep_raw is None:
        m = _SLEEP_RE.search(msg)
        if m:
            sleep_raw = m.group(1)

    bc_int = _to_int(bc_raw)
    pbtn_int = _to_int(pbtn_raw)
    sleep_int = _to_int(sleep_raw)

    chips: list[str] = []
    if bc_int is not None:
        chips.append(f"BugCheck: 0x{bc_int:08X}")
    if pbtn_int is not None:
        chips.append(f"PowerButton: {'Pressed' if pbtn_int != 0 else '0'}")
    if sleep_int is not None:
        chips.append(f"SleepInProgress: {sleep_int}")

    boot_app = (ed.get("BootAppStatus") or "").strip()
    if boot_app and boot_app != "0":
        chips.append(f"BootAppStatus: {boot_app}")

    if bc_int is not None and bc_int != 0:
        return PrecisionInsight(
            kind="kp41_hidden_bsod",
            severity="critical",
            title_key="prec.kp41_bsod_title",
            body_key="prec.kp41_bsod_body",
            params={"bugcheck": f"0x{bc_int:08X}"},
            chips=chips,
        )

    if pbtn_int is not None and pbtn_int != 0:
        return PrecisionInsight(
            kind="kp41_forced_power_button",
            severity="high",
            title_key="prec.kp41_pbtn_title",
            body_key="prec.kp41_pbtn_body",
            chips=chips,
        )

    if sleep_int is not None and sleep_int != 0:
        return PrecisionInsight(
            kind="kp41_sleep_crash",
            severity="high",
            title_key="prec.kp41_sleep_title",
            body_key="prec.kp41_sleep_body",
            chips=chips,
        )

    if (has_xml_bc or has_xml_pbtn) or (bc_int == 0 and pbtn_int == 0):
        return PrecisionInsight(
            kind="kp41_sudden_power_loss",
            severity="critical",
            title_key="prec.kp41_power_title",
            body_key="prec.kp41_power_body",
            chips=chips,
        )

    return None


def analyze_whea_event(event: EventRecord) -> PrecisionInsight | None:
    """Extract APIC ID, MCA bank, error type, and PCIe BDF details from WHEA-Logger events."""
    if "whea-logger" not in (event.provider or "").lower():
        return None

    ed = event.event_data or {}
    msg = event.message or ""

    apic_id = (ed.get("ApicId") or "").strip()
    mca_bank = (ed.get("McaBank") or ed.get("Bank") or "").strip()
    error_type = (ed.get("ErrorType") or "").strip()
    component = (ed.get("Component") or "").strip()
    err_src = (ed.get("ErrorSource") or "").strip()

    bus = (ed.get("Bus") or "").strip()
    dev = (ed.get("Device") or "").strip()
    fn = (ed.get("Function") or "").strip()
    pcie_bdf = f"{bus}:{dev}:{fn}" if (bus and dev and fn) else ""

    if not apic_id:
        m = _APIC_RE.search(msg)
        if m:
            apic_id = m.group(1).strip()
    if not mca_bank:
        m = _MCA_BANK_RE.search(msg)
        if m:
            mca_bank = m.group(1).strip()
    if not error_type:
        m = _ERR_TYPE_RE.search(msg)
        if m:
            error_type = m.group(1).strip()
    if not component:
        m = _COMPONENT_RE.search(msg)
        if m:
            component = m.group(1).strip()
    if not pcie_bdf:
        m = _BDF_RE.search(msg)
        if m:
            pcie_bdf = m.group(1).strip()

    chips: list[str] = []
    if apic_id:
        chips.append(f"APIC ID: {apic_id}")
    if mca_bank:
        chips.append(f"MCA Bank: {mca_bank}")
    if error_type:
        chips.append(f"Error Type: {error_type}")
    if component:
        chips.append(f"Component: {component}")
    if pcie_bdf:
        chips.append(f"PCIe: {pcie_bdf}")
    if err_src:
        chips.append(f"Source: {err_src}")

    low_comp = f"{component} {msg}".lower()
    low_type = error_type.lower()

    if int(event.event_id) == 17 or "pci express" in low_comp:
        return PrecisionInsight(
            kind="whea_pcie",
            severity="medium",
            title_key="prec.whea_pcie_title",
            body_key="prec.whea_pcie_body",
            params={"pcie": pcie_bdf or component or "PCI Express"},
            chips=chips,
        )

    if int(event.event_id) in (46, 47) or "memory" in low_type:
        return PrecisionInsight(
            kind="whea_memory",
            severity="high",
            title_key="prec.whea_mem_title",
            body_key="prec.whea_mem_body",
            params={"error_type": error_type or "Memory Error"},
            chips=chips,
        )

    if apic_id or int(event.event_id) in (18, 19, 20):
        return PrecisionInsight(
            kind="whea_cpu_core",
            severity="critical" if int(event.event_id) == 18 else "high",
            title_key="prec.whea_cpu_title",
            body_key="prec.whea_cpu_body",
            params={"apic_id": apic_id or "—", "error_type": error_type or "MCE"},
            chips=chips,
        )

    return PrecisionInsight(
        kind="whea_generic",
        severity="medium",
        title_key="prec.whea_generic_title",
        body_key="prec.whea_generic_body",
        params={"event_id": str(event.event_id)},
        chips=chips,
    )


def analyze_finding_precision(finding: DiagnosticFinding) -> PrecisionInsight | None:
    """Inspect the newest record(s) of a finding and return the first PrecisionInsight."""
    records = sorted(
        list(finding.group.records or []),
        key=lambda r: r.time_created,
        reverse=True,
    )
    for rec in records:
        ins = analyze_kernel_power_41(rec) or analyze_whea_event(rec)
        if ins is not None:
            return ins
    return None
