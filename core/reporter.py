"""Anonymized HTML, Markdown, PDF, and Support Bundle diagnostic report exporter."""

from __future__ import annotations

import base64
import html
import json
import re
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Mapping

from PyQt6.QtCore import QBuffer, QIODevice, QMarginsF, QRectF, Qt, QUrl
from PyQt6.QtGui import QColor, QFont, QImage, QPageLayout, QPageSize, QPainter, QPen, QTextDocument
from PyQt6.QtPrintSupport import QPrinter

from .analyzer import AnalysisReport, DiagnosticFinding
from .event_translator import translate_event_message
from .hardware_scanner import DiskHealthInfo, SystemHardwareInfo, format_disk_tbw
from .i18n import Translator
from .snapshot_manager import build_snapshot
from .update_analyzer import translate_update_title
from .utils import (
    APP_AUTHOR,
    APP_AUTHOR_URL,
    APP_NAME,
    APP_VERSION,
    anonymize_text,
    format_bytes,
    get_system_info,
    resource_path,
)

_LOGO_DATA_URI_CACHE: dict[int, str] = {}
_LOGO_QIMAGE_CACHE: dict[int, QImage] = {}


def _get_logo_qimage(px: int = 96) -> QImage | None:
    cached = _LOGO_QIMAGE_CACHE.get(px)
    if cached is not None and not cached.isNull():
        return cached
    logo_path = resource_path("assets/logo.png")
    if not logo_path.exists():
        return None
    src = QImage(str(logo_path))
    if src.isNull():
        return None
    scaled = src.scaled(
        px,
        px,
        Qt.AspectRatioMode.KeepAspectRatio,
        Qt.TransformationMode.SmoothTransformation,
    )
    _LOGO_QIMAGE_CACHE[px] = scaled
    return scaled


def _get_logo_data_uri(px: int = 96) -> str:
    """Return a cached base64 PNG data URI for assets/logo.png (empty if absent)."""
    if px in _LOGO_DATA_URI_CACHE:
        return _LOGO_DATA_URI_CACHE[px]
    logo_path = resource_path("assets/logo.png")
    if not logo_path.exists():
        return ""
    raw = b""
    scaled = _get_logo_qimage(px)
    if scaled is not None and not scaled.isNull():
        buf = QBuffer()
        if buf.open(QIODevice.OpenModeFlag.WriteOnly):
            scaled.save(buf, "PNG")
            raw = bytes(buf.data())
            buf.close()
    if not raw:
        try:
            raw = logo_path.read_bytes()
        except OSError:
            return ""
    uri = f"data:image/png;base64,{base64.b64encode(raw).decode('ascii')}"
    _LOGO_DATA_URI_CACHE[px] = uri
    return uri


def _collect_sensitive_serials(report: AnalysisReport) -> tuple[str, ...]:
    """Collect physical disk serial numbers (len >= 5) for strict redaction."""
    hw = report.hardware_scan
    if not hw or not hw.disks:
        return ()
    serials: list[str] = []
    seen: set[str] = set()
    for dk in hw.disks:
        s = (dk.serial_number or "").strip()
        if len(s) >= 5 and s.lower() not in seen:
            seen.add(s.lower())
            serials.append(s)
    return tuple(serials)


def _maybe_anon(text: str, anonymize: bool, serials: tuple[str, ...] = ()) -> str:
    if not anonymize or not text:
        return text
    out = anonymize_text(text)
    for serial in serials:
        if serial and len(serial) >= 5:
            out = re.sub(re.escape(serial), "[REDACTED_SERIAL]", out, flags=re.IGNORECASE)
    return out


def _sanitize_json_obj(obj: Any, anonymize: bool, serials: tuple[str, ...] = ()) -> Any:
    if not anonymize:
        return obj
    if isinstance(obj, str):
        return _maybe_anon(obj, True, serials)
    if isinstance(obj, dict):
        return {k: _sanitize_json_obj(v, True, serials) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_json_obj(item, True, serials) for item in obj]
    if isinstance(obj, tuple):
        return [_sanitize_json_obj(item, True, serials) for item in obj]
    return obj


def _finding_title(finding: DiagnosticFinding, translator: Translator) -> str:
    if finding.kb_entry:
        return str(translator.pick(finding.kb_entry.get("title", "")))
    return translator.t(
        "report.finding_event_fallback",
        provider=finding.group.provider,
        event_id=finding.group.event_id,
    )


def _external_tag(translator: Translator) -> str:
    if translator.language == "tr":
        return "[HARİCİ]"
    if translator.language == "es":
        return "[EXTERNO]"
    return "[EXTERNAL]"


def _lkr_tag(translator: Translator) -> str:
    return translator.t("dumps.lkr_tag")


def _format_ram_summary(s: SystemHardwareInfo, translator: Translator) -> str:
    if s.ram_total_bytes <= 0:
        return "—"
    parts = [format_bytes(s.ram_total_bytes)]
    if s.ram_type:
        parts.append(s.ram_type)
    speed = s.ram_configured_speed_mhz or s.ram_speed_mhz
    detail_bits: list[str] = []
    if s.ram_sticks:
        detail_bits.append(f"{s.ram_sticks}x")
    if speed:
        detail_bits.append(f"{speed} MHz")
    if s.ram_voltage_mv:
        detail_bits.append(f"{s.ram_voltage_mv / 1000.0:.2f}V")
    text = " ".join(parts)
    if detail_bits:
        text += f" ({', '.join(detail_bits)})"
    if s.ram_xmp_expo_status == "active":
        text += f" · {translator.t('hw.xmp_active')}"
    elif s.ram_xmp_expo_status == "jedec":
        text += f" · {translator.t('hw.xmp_jedec')}"
    return text


def _format_security_flags(s: SystemHardwareInfo, translator: Translator) -> list[tuple[str, str, str]]:
    """Return list of (label, value, tone) where tone is 'good' | 'warn' | 'bad' | 'neutral'."""
    flags: list[tuple[str, str, str]] = []

    if s.tpm_status == "enabled":
        val = f"{translator.t('hw.sec_enabled')} {s.tpm_version}".strip()
        flags.append((translator.t("hw.sec_tpm"), val, "good"))
    elif s.tpm_status == "disabled":
        flags.append((translator.t("hw.sec_tpm"), translator.t("hw.sec_disabled"), "warn"))

    if s.secure_boot == "enabled":
        flags.append((translator.t("hw.sec_secure_boot"), translator.t("hw.sec_enabled"), "good"))
    elif s.secure_boot == "disabled":
        flags.append((translator.t("hw.sec_secure_boot"), translator.t("hw.sec_disabled"), "warn"))
    elif s.secure_boot == "legacy":
        flags.append((translator.t("hw.sec_secure_boot"), translator.t("hw.sec_legacy"), "neutral"))

    if s.vbs_enabled is True:
        flags.append((translator.t("hw.sec_vbs"), translator.t("hw.sec_enabled"), "good"))
    elif s.vbs_enabled is False:
        flags.append((translator.t("hw.sec_vbs"), translator.t("hw.sec_disabled"), "neutral"))

    if s.hvci_enabled is True:
        flags.append((translator.t("hw.sec_hvci"), translator.t("hw.sec_enabled"), "good"))
    elif s.hvci_enabled is False:
        flags.append((translator.t("hw.sec_hvci"), translator.t("hw.sec_disabled"), "warn"))

    if s.iommu_enabled is True:
        iommu_val = translator.t("hw.sec_enabled")
        if s.iommu_source:
            iommu_val = f"{iommu_val} ({s.iommu_source})"
        flags.append((translator.t("hw.sec_iommu"), iommu_val, "good"))
    elif s.iommu_enabled is False:
        flags.append((translator.t("hw.sec_iommu"), translator.t("hw.sec_disabled"), "warn"))

    if s.test_signing_enabled is True:
        flags.append((translator.t("hw.sec_test_signing"), translator.t("hw.sec_enabled"), "bad"))

    if s.hags_enabled is True:
        flags.append((translator.t("hw.sec_hags"), translator.t("hw.sec_enabled"), "neutral"))
    elif s.hags_enabled is False:
        flags.append((translator.t("hw.sec_hags"), translator.t("hw.sec_disabled"), "neutral"))

    if s.fast_startup is True:
        flags.append((translator.t("hw.sec_fast_startup"), translator.t("hw.sec_enabled"), "warn"))
    elif s.fast_startup is False:
        flags.append((translator.t("hw.sec_fast_startup"), translator.t("hw.sec_disabled"), "good"))

    pf_map = {
        "system_managed": ("hw.pf_system", "good"),
        "custom": ("hw.pf_custom", "neutral"),
        "disabled": ("hw.pf_disabled", "bad"),
    }
    if s.pagefile_mode in pf_map:
        key, tone = pf_map[s.pagefile_mode]
        flags.append((translator.t("hw.sec_pagefile"), translator.t(key), tone))

    cd_map = {
        "automatic": ("hw.cd_automatic", "good"),
        "minidump": ("hw.cd_minidump", "good"),
        "kernel": ("hw.cd_kernel", "good"),
        "complete": ("hw.cd_complete", "neutral"),
        "disabled": ("hw.cd_disabled", "bad"),
    }
    if s.crash_dump_mode in cd_map:
        key, tone = cd_map[s.crash_dump_mode]
        flags.append((translator.t("hw.sec_crash_dump"), translator.t(key), tone))

    return flags


def _format_disk_smart_extras(dk: DiskHealthInfo, translator: Translator) -> list[str]:
    extras: list[str] = []
    if dk.power_cycles is not None:
        extras.append(translator.t("hw.disk_pill_cycles", val=f"{dk.power_cycles:,}"))
    if dk.unsafe_shutdowns is not None:
        extras.append(translator.t("hw.disk_pill_unsafe", val=f"{dk.unsafe_shutdowns:,}"))
    if dk.available_spare_pct is not None:
        spare_txt = translator.t("hw.disk_pill_spare", val=dk.available_spare_pct)
        if dk.available_spare_threshold_pct is not None:
            spare_txt += f" (≥{dk.available_spare_threshold_pct}%)"
        extras.append(spare_txt)
    return extras


def _has_hdd_without_io_counters(disks: list[DiskHealthInfo]) -> bool:
    return any(
        dk.media_type.upper() == "HDD" and dk.data_read_bytes is None and dk.data_written_bytes is None
        for dk in disks
    )


def _format_disk_hours(poh: int | None) -> str:
    return f"{poh:,}" if poh is not None else "—"


def _format_disk_errors(dk: DiskHealthInfo) -> str:
    if dk.read_errors is not None or dk.write_errors is not None:
        return f"{dk.read_errors or 0}R/{dk.write_errors or 0}W"
    return "—"


def _format_bios_text(s: SystemHardwareInfo, translator: Translator) -> tuple[str, bool]:
    ver = s.bios_version or "—"
    dt_str = s.bios_date.strftime("%Y-%m-%d") if s.bios_date else "—"
    is_old = s.bios_age_days > 1095
    txt = f"{ver} ({dt_str})"
    if is_old:
        years = max(3, s.bios_age_days // 365)
        txt += f" · {translator.t('report.bios_age_years', years=years)}"
    return txt, is_old


def _localized_sys_info(anonymize: bool, translator: Translator, serials: tuple[str, ...] = ()) -> dict[str, str]:
    info = get_system_info(anonymize=anonymize)
    if anonymize:
        info["hostname"] = "[PC-NAME]"
        info["username"] = "[USER]"
    else:
        info["hostname"] = _maybe_anon(info["hostname"], False, serials)
        info["username"] = _maybe_anon(info["username"], False, serials)
    info["admin_label"] = translator.t("report.yes") if info.get("admin") == "Yes" else translator.t("report.no")
    return info


def _build_hardware_json_payload(report: AnalysisReport, anonymize: bool, serials: tuple[str, ...]) -> dict[str, Any] | None:
    hw = report.hardware_scan
    if not hw:
        return None
    s = hw.system
    disks_payload: list[dict[str, Any]] = []
    for dk in hw.disks:
        entry: dict[str, Any] = {
            "friendly_name": _maybe_anon(dk.friendly_name, anonymize, serials),
            "media_type": dk.media_type,
            "bus_type": dk.bus_type,
            "size_bytes": int(dk.size_bytes),
            "health_status": dk.health_status,
            "temperature_c": dk.temperature_c,
            "wear_pct": dk.wear_pct,
            "read_bytes": dk.data_read_bytes,
            "written_bytes": dk.data_written_bytes,
            "read_formatted": format_disk_tbw(dk.data_read_bytes),
            "written_formatted": format_disk_tbw(dk.data_written_bytes),
            "power_on_hours": dk.power_on_hours,
            "power_cycles": dk.power_cycles,
            "unsafe_shutdowns": dk.unsafe_shutdowns,
            "available_spare_pct": dk.available_spare_pct,
            "available_spare_threshold_pct": dk.available_spare_threshold_pct,
            "read_errors": dk.read_errors,
            "write_errors": dk.write_errors,
        }
        if not anonymize and dk.serial_number:
            entry["serial_number"] = dk.serial_number
        disks_payload.append(entry)

    return {
        "cpu": s.cpu_name,
        "cpu_cores": s.cpu_cores,
        "cpu_logical": s.cpu_logical,
        "ram_total_bytes": s.ram_total_bytes,
        "ram_type": s.ram_type,
        "ram_sticks": s.ram_sticks,
        "ram_speed_mhz": s.ram_configured_speed_mhz or s.ram_speed_mhz,
        "ram_voltage_mv": s.ram_voltage_mv,
        "ram_xmp_expo_status": s.ram_xmp_expo_status,
        "board": f"{s.board_manufacturer} {s.board_product}".strip(),
        "bios_version": s.bios_version,
        "bios_date": s.bios_date.strftime("%Y-%m-%d") if s.bios_date else "",
        "bios_age_days": s.bios_age_days,
        "security": {
            "tpm_status": s.tpm_status,
            "tpm_version": s.tpm_version,
            "secure_boot": s.secure_boot,
            "vbs_enabled": s.vbs_enabled,
            "hvci_enabled": s.hvci_enabled,
            "iommu_enabled": s.iommu_enabled,
            "iommu_source": s.iommu_source,
            "dma_protection_enabled": s.dma_protection_enabled,
            "test_signing_enabled": s.test_signing_enabled,
            "hags_enabled": s.hags_enabled,
            "fast_startup": s.fast_startup,
            "pagefile_mode": s.pagefile_mode,
            "crash_dump_mode": s.crash_dump_mode,
        },
        "disks": disks_payload,
    }


def _gpu_state_label(gpu, translator: Translator) -> str:
    if getattr(gpu, "is_disabled", False):
        return translator.t("drv.gpu_state_disabled")
    if (not getattr(gpu, "is_active_display", True)) and gpu.health_state == "healthy":
        return translator.t("drv.gpu_state_inactive")
    return translator.t("drv.gpu_state_" + gpu.health_state)


def generate_forum_summary(
    report: AnalysisReport,
    translator: Translator,
    anonymize: bool = True,
) -> str:
    """Build a concise, anonymized Markdown summary card ready for forums or Discord."""
    anon = anonymize_text if anonymize else (lambda s: s)
    lang = translator.language
    lines: list[str] = [
        f"### {translator.t('export.forum_summary_title', version=APP_VERSION)}",
    ]

    cat_parts = [f"{c.key}: {c.score}/100" for c in (report.category_scores or [])]
    score_line = f"- **{translator.t('report.health_score')}:** {report.health_score}/100"
    if cat_parts:
        score_line += f" ({', '.join(cat_parts)})"
    lines.append(score_line)

    if report.hardware_scan:
        hw = report.hardware_scan
        s = hw.system
        if s.cpu_name:
            cpu_txt = f"{s.cpu_name} ({s.cpu_cores}C/{s.cpu_logical or s.cpu_cores}T)" if s.cpu_cores else s.cpu_name
            lines.append(f"- **{translator.t('hw.cpu')}:** {anon(cpu_txt)}")
        if s.ram_total_bytes > 0:
            lines.append(f"- **{translator.t('hw.ram')}:** {anon(_format_ram_summary(s, translator))}")
        board = f"{s.board_manufacturer} {s.board_product}".strip()
        bios_txt, _bios_old = _format_bios_text(s, translator)
        if board or bios_txt:
            parts = [anon(board)] if board else []
            if bios_txt:
                parts.append(f"BIOS: {anon(bios_txt)}")
            lines.append(f"- **{translator.t('hw.board')}:** {' | '.join(parts)}")
        disks = hw.disks or []
        if disks:
            bad_disks = [
                f"{anon(d.friendly_name)} ({d.health_status})"
                for d in disks
                if d.health_status.lower() not in {"healthy", "ok", "good", ""}
            ]
            if bad_disks:
                lines.append(f"- **Disk SMART ({len(disks)}):** {', '.join(bad_disks[:3])}")
            else:
                lines.append(f"- **Disk SMART ({len(disks)}):** OK")

    if report.driver_scan and report.driver_scan.gpus:
        for g in report.driver_scan.gpus[:4]:
            dt = g.driver_date.strftime("%Y-%m-%d") if g.driver_date else "—"
            st_lbl = _gpu_state_label(g, translator)
            lines.append(
                f"- **GPU:** {anon(g.name)} — `{g.friendly_version}` ({dt}, {st_lbl}, "
                f"{translator.t('drv.crashes')}: {g.crash_count})"
            )

    if report.incidents:
        lines.append("")
        lines.append(f"**{translator.t('report.incidents_section')}:**")
        for inc in report.incidents[:3]:
            t = str(inc.title.get(lang) or inc.title.get("en") or inc.incident_id)
            lines.append(
                f"- [{inc.severity.upper()}] {anon(t)} — {anon(inc.affected_hardware)} ({inc.related_event_count} events)"
            )

    if report.dump_findings:
        lines.append("")
        lines.append(f"**{translator.t('report.dumps_section')}:**")
        for df in report.dump_findings[:3]:
            d = df.dump
            tag = "LKR" if df.is_live_kernel else ("EXT" if df.is_external else ("APP" if df.is_user_mode else "BSOD"))
            drv_txt = d.suspected_driver or "unknown"
            lines.append(
                f"- [{tag}] `{anon(d.filename)}` — {d.bugcheck_code} {d.bugcheck_name} | {anon(drv_txt)}"
            )

    app_crashes = getattr(report, "app_crashes", None) or []
    if app_crashes:
        lines.append("")
        lines.append(f"**{translator.t('report.wer_section')}:**")
        for c in app_crashes[:3]:
            mod_txt = c.faulting_module or "—"
            lines.append(f"- {anon(c.app_name)} (`{anon(mod_txt)}`, x{c.crash_count})")

    return "\n".join(lines).strip() + "\n"


def generate_markdown_report(
    report: AnalysisReport,
    translator: Translator,
    anonymize: bool = True,
    hide_noise: bool = True,
    ai_notes: Mapping[str, str] | None = None,
) -> str:
    notes = ai_notes or {}
    serials = _collect_sensitive_serials(report)
    anon = lambda text: _maybe_anon(str(text), anonymize, serials)  # noqa: E731
    sys_info = _localized_sys_info(anonymize, translator, serials)
    findings = report.actionable_findings if hide_noise else report.findings
    yes_no = translator.t("report.yes") if anonymize else translator.t("report.no")
    ext_tag = _external_tag(translator)
    unknown_lbl = translator.t("report.unknown")

    lines = [
        f"# {translator.t('report.title')}",
        "",
        f"- **{translator.t('report.generated')}:** {report.generated_at.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **{translator.t('report.version')}:** {APP_NAME} v{APP_VERSION} ([{APP_AUTHOR}]({APP_AUTHOR_URL}))",
        f"- **{translator.t('report.developer')}:** [{APP_AUTHOR}]({APP_AUTHOR_URL})",
        f"- **{translator.t('report.anonymized')}:** {yes_no}",
        f"- **{translator.t('report.window')}:** {report.days} {translator.t('toolbar.days_suffix')}",
        f"- **{translator.t('kpi.health_score')}:** {report.health_score}/100 ({translator.t('health.' + report.health_status)})",
        "",
        f"## {translator.t('report.system_info')}",
        "",
        f"| {translator.t('report.key')} | {translator.t('report.value')} |",
        "| --- | --- |",
        f"| {translator.t('report.os')} | {sys_info['os']} ({sys_info['version']}) |",
        f"| {translator.t('report.arch')} | {sys_info['architecture']} |",
        f"| {translator.t('report.hostname')} | {sys_info['hostname']} |",
        f"| {translator.t('report.user')} | {sys_info['username']} |",
        f"| {translator.t('report.admin')} | {sys_info['admin_label']} |",
        "",
        f"## {translator.t('report.summary')}",
        "",
        f"- **{translator.t('kpi.critical_bsod')}:** {translator.t('report.summary_bsod_val', dumps=len(report.dump_findings), critical=report.critical_event_count)}",
        f"- **{translator.t('kpi.actionable')}:** {translator.t('report.summary_actionable_val', count=len(report.actionable_findings), noise=report.noise_event_count)}",
        f"- **{translator.t('kpi.updates')}:** {translator.t('report.summary_updates_val', updates=len(report.hotfixes), correlated=report.correlated_count)}",
        "",
    ]
    if report.category_scores:
        lines.append(f"### {translator.t('report.health_breakdown')}")
        lines.append("")
        lines.append(
            f"| {translator.t('report.category')} | {translator.t('report.score')} | "
            f"{translator.t('report.status')} | {translator.t('report.issues')} |"
        )
        lines.append("| --- | --- | --- | --- |")
        for cat in report.category_scores:
            lines.append(
                f"| {translator.t('health.cat_' + cat.key)} | {cat.score}/100 | "
                f"{translator.t('health.' + cat.status)} | {cat.issue_count} |"
            )
        lines.append("")
    if report.incidents:
        lines.append(f"## {translator.t('inc.section_title')}")
        lines.append("")
        for inc in report.incidents:
            lines.append(
                f"- **[{translator.t('sev.' + inc.severity).upper()}] {translator.pick(inc.title)}** — "
                f"{translator.t('inc.hardware')}: `{anon(inc.affected_hardware)}` | "
                f"{translator.t('inc.related_events')}: {inc.related_event_count} | "
                f"{translator.t('inc.confidence')}: {translator.t('inc.conf_' + inc.confidence)} | "
                f"{translator.t('inc.status_' + inc.status)}"
            )
            inc_note_key = f"inc:{inc.incident_id}"
            if inc_note_key in notes and notes[inc_note_key].strip():
                lines.append(f"  - **{translator.t('report.ai_note')}:** {anon(notes[inc_note_key].strip())}")
        lines.append("")
    if "sys:advisor" in notes and notes["sys:advisor"].strip():
        lines.append(f"## {translator.t('report.ai_advisor')}")
        lines.append("")
        lines.append(anon(notes["sys:advisor"].strip()))
        lines.append("")
    lines.extend([
        f"## {translator.t('report.findings')}",
        "",
    ])

    if not findings:
        lines.append(f"_{translator.t('overview.no_issues')}_")
        lines.append("")
    else:
        for f in findings:
            title = _finding_title(f, translator)
            sev = translator.t(f"sev.{f.severity}")
            lines.append(f"### [{sev.upper()}] {title}")
            lines.append(
                f"- **{translator.t('report.provider')}:** `{anon(f.group.provider)}` | "
                f"**{translator.t('report.event_id')}:** `{f.group.event_id}` | "
                f"**{translator.t('report.log')}:** `{f.group.log_name}` | "
                f"**{translator.t('report.count')}:** {f.group.count} | "
                f"**{translator.t('report.last_seen')}:** {f.group.last_seen.strftime('%Y-%m-%d %H:%M')}"
            )
            if f.detected_drivers:
                drivers_safe = ", ".join(anon(d) for d in f.detected_drivers)
                lines.append(f"- **{translator.t('inspector.drivers')}:** `{drivers_safe}`")
            if f.correlations:
                for c in f.correlations:
                    desc_tx = translate_update_title(c.hotfix.description, translator.language)
                    lines.append(
                        f"- **{translator.t('inspector.correlation_title')}:** "
                        + translator.t(
                            "inspector.correlation_body",
                            hours=c.hours_after,
                            kb=c.hotfix.hotfix_id,
                            desc=anon(desc_tx),
                        )
                    )
            if f.kb_entry:
                summary = translator.pick(f.kb_entry.get("summary", ""))
                causes = translator.pick(f.kb_entry.get("causes", []))
                fixes = translator.pick(f.kb_entry.get("fixes", []))
                lines.append("")
                lines.append(str(summary))
                if causes:
                    lines.append("")
                    lines.append(f"**{translator.t('inspector.causes')}:**")
                    for item in causes:
                        lines.append(f"- {item}")
                if fixes:
                    lines.append("")
                    lines.append(f"**{translator.t('inspector.fixes')}:**")
                    for idx, item in enumerate(fixes, 1):
                        lines.append(f"{idx}. {item}")
            raw_msg = f.group.sample_message.strip()
            msg_tx = translate_event_message(raw_msg, translator.language)[0] if raw_msg else ""
            msg = anon(msg_tx)
            if msg:
                lines.append("")
                lines.append("```text")
                lines.append(msg[:1200])
                lines.append("```")
            if f.finding_id in notes and notes[f.finding_id].strip():
                lines.append("")
                lines.append(f"**{translator.t('report.ai_note')}:**")
                lines.append(anon(notes[f.finding_id].strip()))
            lines.append("")

    lines.append(f"## {translator.t('report.bsod_section')}")
    lines.append("")
    if not report.dump_findings:
        lines.append(f"_{translator.t('dumps.empty')}_")
        lines.append("")
    else:
        for df in report.dump_findings:
            d = df.dump
            lkr_tag = _lkr_tag(translator)
            tag_parts = []
            if df.is_external:
                tag_parts.append(ext_tag)
            if df.is_live_kernel:
                tag_parts.append(lkr_tag)
            tag = (" ".join(tag_parts) + " ") if tag_parts else ""
            fname = anon(d.filename)
            drv_name = anon(d.suspected_driver) if d.suspected_driver else unknown_lbl
            lines.append(f"### {tag}`{fname}` — {d.bugcheck_code} ({d.bugcheck_name})")
            lines.append(
                f"- **{translator.t('col.date')}:** {d.timestamp.strftime('%Y-%m-%d %H:%M')} | "
                f"**{translator.t('report.format')}:** {d.dump_format} | "
                f"**{translator.t('report.arch')}:** {d.architecture} | "
                f"**{translator.t('col.size')}:** {format_bytes(d.size_bytes)}"
            )
            lines.append(f"- **{translator.t('col.driver')}:** `{drv_name}`")
            if df.kb_entry:
                lines.append("")
                lines.append(str(translator.pick(df.kb_entry.get("summary", ""))))
            if d.windbg_output.strip():
                lines.append("")
                lines.append("**WinDbg (`!analyze -v`):**")
                lines.append("```text")
                lines.append(anon(d.windbg_output.strip()[:2000]))
                lines.append("```")
            if df.finding_id in notes and notes[df.finding_id].strip():
                lines.append("")
                lines.append(f"**{translator.t('report.ai_note')}:**")
                lines.append(anon(notes[df.finding_id].strip()))
            lines.append("")

    lines.append(f"## {translator.t('report.updates_section')}")
    lines.append("")
    if not report.hotfixes:
        lines.append(f"_{translator.t('overview.no_updates')}_")
    else:
        lines.append(
            f"| {translator.t('col.kb')} | {translator.t('col.description')} | {translator.t('col.installed_on')} |"
        )
        lines.append("| --- | --- | --- |")
        for hf in report.hotfixes:
            dt = hf.installed_on.strftime("%Y-%m-%d") if hf.installed_on else "—"
            lines.append(f"| {hf.hotfix_id} | {anon(translate_update_title(hf.description, translator.language))} | {dt} |")

    if report.driver_scan and (report.driver_scan.gpus or report.driver_scan.drivers):
        lines.append("")
        lines.append(f"## {translator.t('drv.gpu_section')}")
        lines.append("")
        for g in report.driver_scan.gpus:
            dt = g.driver_date.strftime("%Y-%m-%d") if g.driver_date else "—"
            lines.append(
                f"- **{anon(g.name)}** ({anon(g.vendor)}) — `{g.friendly_version}` | {dt} | "
                f"{translator.t('drv.crashes')}: {g.crash_count} | {_gpu_state_label(g, translator)}"
            )

    if report.hardware_scan:
        hw = report.hardware_scan
        s = hw.system
        lines.append("")
        lines.append(f"## {translator.t('report.hardware_section')}")
        lines.append("")
        cpu_txt = f"{s.cpu_name} ({s.cpu_cores}C/{s.cpu_logical or s.cpu_cores}T)" if s.cpu_cores else s.cpu_name
        lines.append(f"- **{translator.t('hw.cpu')}:** {anon(cpu_txt)}")
        if s.ram_total_bytes > 0:
            lines.append(f"- **{translator.t('hw.ram')}:** {_format_ram_summary(s, translator)}")
        if s.board_manufacturer or s.board_product:
            lines.append(f"- **{translator.t('hw.board')}:** {anon(f'{s.board_manufacturer} {s.board_product}'.strip())}")
        if s.bios_version or s.bios_date:
            bios_txt, _bios_old = _format_bios_text(s, translator)
            lines.append(f"- **{translator.t('hw.bios')}:** {bios_txt}")
        sec_flags = _format_security_flags(s, translator)
        if sec_flags:
            sec_str = " | ".join(f"{lbl}: {val}" for lbl, val, _tone in sec_flags)
            lines.append(f"- **{translator.t('hw.sec_row_title')}** {sec_str}")
        if hw.disks:
            lines.append("")
            lines.append(f"### {translator.t('report.disks_section')}")
            lines.append("")
            lines.append(
                f"| {translator.t('hw.col_disk')} | {translator.t('hw.col_type')} | "
                f"{translator.t('hw.col_size')} | {translator.t('hw.col_health')} | "
                f"{translator.t('hw.col_temp')} | {translator.t('hw.col_wear')} | "
                f"{translator.t('hw.col_read')} | {translator.t('hw.col_written')} | "
                f"{translator.t('hw.col_hours')} | {translator.t('hw.col_errors')} |"
            )
            lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
            for dk in hw.disks:
                temp_s = f"{dk.temperature_c}°C" if dk.temperature_c is not None else "—"
                wear_s = f"{dk.wear_pct}%" if dk.wear_pct is not None else "—"
                read_s = format_disk_tbw(dk.data_read_bytes)
                written_s = format_disk_tbw(dk.data_written_bytes)
                hrs_s = _format_disk_hours(dk.power_on_hours)
                err_s = _format_disk_errors(dk)
                lines.append(
                    f"| {anon(dk.friendly_name)} | {dk.media_type} | {format_bytes(dk.size_bytes)} | "
                    f"{translator.t('hw.status_' + dk.health_status)} | {temp_s} | {wear_s} | "
                    f"{read_s} | {written_s} | {hrs_s} | {err_s} |"
                )
            for dk in hw.disks:
                extras = _format_disk_smart_extras(dk, translator)
                if extras:
                    lines.append(
                        f"- **{anon(dk.friendly_name)} ({translator.t('report.smart_details')}):** {' · '.join(extras)}"
                    )
            if _has_hdd_without_io_counters(hw.disks):
                lines.append(f"- _{translator.t('hw.disk_hdd_detail_note')}_")

    if getattr(report, "app_crashes", None):
        lines.append("")
        lines.append(f"## {translator.t('report.wer_section')}")
        lines.append("")
        lines.append(
            f"| {translator.t('wer.col_app')} | {translator.t('wer.col_module')} | "
            f"{translator.t('wer.col_code')} | {translator.t('wer.col_count')} | {translator.t('wer.col_last_seen')} |"
        )
        lines.append("| --- | --- | --- | --- | --- |")
        for c in report.app_crashes:
            app_lbl = f"{anon(c.app_name)} {translator.t('wer.shell_tag')}" if c.is_system_shell else anon(c.app_name)
            lines.append(
                f"| `{app_lbl}` | `{anon(c.faulting_module)}` | `{c.exception_code or '—'}` | "
                f"{c.crash_count} | {c.last_seen.strftime('%Y-%m-%d %H:%M')} |"
            )

    lines.append("")
    lines.append(
        f"---\n_{translator.t('report.footer')} — {APP_NAME} v{APP_VERSION} ({translator.t('app.developer', author=APP_AUTHOR)}: {APP_AUTHOR_URL})_"
    )
    return "\n".join(lines)


def generate_html_report(
    report: AnalysisReport,
    translator: Translator,
    anonymize: bool = True,
    hide_noise: bool = True,
    ai_notes: Mapping[str, str] | None = None,
) -> str:
    notes = ai_notes or {}
    serials = _collect_sensitive_serials(report)
    anon = lambda text: _maybe_anon(str(text), anonymize, serials)  # noqa: E731
    sys_info = _localized_sys_info(anonymize, translator, serials)
    findings = report.actionable_findings if hide_noise else report.findings
    yes_no = translator.t("report.yes") if anonymize else translator.t("report.no")
    ext_tag = _external_tag(translator)
    unknown_lbl = translator.t("report.unknown")
    esc = html.escape

    badge_colors = {
        "critical": "#ef4444",
        "high": "#f97316",
        "medium": "#eab308",
        "low": "#38bdf8",
    }

    finding_cards: list[str] = []
    for f in findings:
        color = badge_colors.get(f.severity, "#64748b")
        title = _finding_title(f, translator)
        sev_label = translator.t(f"sev.{f.severity}").upper()

        corr_html = ""
        if f.correlations:
            items = "".join(
                f"<div>&#9888; {esc(translator.t('inspector.correlation_body', hours=c.hours_after, kb=c.hotfix.hotfix_id, desc=anon(translate_update_title(c.hotfix.description, translator.language))))}</div>"
                for c in f.correlations
            )
            corr_html = f'<div class="alert">{items}</div>'

        drivers_html = ""
        if f.detected_drivers:
            pills = "".join(f'<span class="pill">{esc(anon(d))}</span>' for d in f.detected_drivers)
            drivers_html = f'<div class="meta"><strong>{esc(translator.t("inspector.drivers"))}:</strong> {pills}</div>'

        kb_html = ""
        if f.kb_entry:
            summary = esc(str(translator.pick(f.kb_entry.get("summary", ""))))
            causes = translator.pick(f.kb_entry.get("causes", []))
            fixes = translator.pick(f.kb_entry.get("fixes", []))
            causes_li = "".join(f"<li>{esc(str(c))}</li>" for c in causes)
            fixes_li = "".join(f"<li>{esc(str(x))}</li>" for x in fixes)
            kb_html = (
                f"<p>{summary}</p>"
                f'<div class="grid2">'
                f"<div><h4>{esc(translator.t('inspector.causes'))}</h4><ul>{causes_li}</ul></div>"
                f"<div><h4>{esc(translator.t('inspector.fixes'))}</h4><ol>{fixes_li}</ol></div>"
                f"</div>"
            )

        raw_msg = f.group.sample_message.strip()
        msg_tx = translate_event_message(raw_msg, translator.language)[0] if raw_msg else ""
        msg = anon(msg_tx)
        raw_html = f"<pre>{esc(msg[:1200])}</pre>" if msg else ""
        ai_html = ""
        if f.finding_id in notes and notes[f.finding_id].strip():
            ai_html = (
                f'<div class="ai-box"><strong>{esc(translator.t("report.ai_note"))}:</strong>'
                f'<p>{esc(anon(notes[f.finding_id].strip()))}</p></div>'
            )

        finding_cards.append(
            f'<div class="card">'
            f'<div class="card-head"><span class="badge" style="background:{color}">{esc(sev_label)}</span>'
            f'<h3>{esc(title)}</h3></div>'
            f'<div class="meta">{esc(translator.t("report.provider"))}: <code>{esc(anon(f.group.provider))}</code> &bull; '
            f'{esc(translator.t("report.event_id"))}: <code>{f.group.event_id}</code> &bull; '
            f'{esc(translator.t("report.log"))}: <code>{esc(f.group.log_name)}</code> &bull; '
            f'{esc(translator.t("report.count"))}: <strong>{f.group.count}</strong> &bull; '
            f'{esc(translator.t("report.last_seen"))}: {f.group.last_seen.strftime("%Y-%m-%d %H:%M")}</div>'
            f"{corr_html}{drivers_html}{kb_html}{ai_html}{raw_html}</div>"
        )

    dump_rows: list[str] = []
    dump_notes_html: list[str] = []
    for df in report.dump_findings:
        d = df.dump
        fname = anon(d.filename)
        drv_name = anon(d.suspected_driver) if d.suspected_driver else unknown_lbl
        ext_badge = f' <span class="ext-pill">{esc(ext_tag)}</span>' if df.is_external else ""
        lkr_badge = f' <span class="ext-pill">{esc(_lkr_tag(translator))}</span>' if df.is_live_kernel else ""
        dump_rows.append(
            f"<tr><td><code>{esc(fname)}</code>{ext_badge}{lkr_badge}</td>"
            f"<td>{d.timestamp.strftime('%Y-%m-%d %H:%M')}</td>"
            f"<td><code>{esc(d.bugcheck_code)}</code> {esc(d.bugcheck_name)}</td>"
            f"<td><code>{esc(drv_name)}</code></td>"
            f"<td>{esc(d.dump_format)}</td>"
            f"<td>{esc(format_bytes(d.size_bytes))}</td></tr>"
        )
        if d.windbg_output.strip():
            dump_notes_html.append(
                f'<div class="ai-box"><strong>WinDbg (!analyze -v) — {esc(fname)}:</strong>'
                f'<pre>{esc(anon(d.windbg_output.strip()[:1800]))}</pre></div>'
            )
        if df.finding_id in notes and notes[df.finding_id].strip():
            dump_notes_html.append(
                f'<div class="ai-box"><strong>{esc(translator.t("report.ai_note"))} — {esc(fname)}:</strong>'
                f'<p>{esc(anon(notes[df.finding_id].strip()))}</p></div>'
            )

    hf_rows = "".join(
        f"<tr><td><code>{esc(h.hotfix_id)}</code></td>"
        f"<td>{esc(anon(translate_update_title(h.description, translator.language)))}</td>"
        f"<td>{h.installed_on.strftime('%Y-%m-%d') if h.installed_on else '—'}</td></tr>"
        for h in report.hotfixes
    )

    health_color = "#22c55e" if report.health_score >= 80 else ("#f59e0b" if report.health_score >= 55 else "#ef4444")
    cat_status_colors = {"healthy": "#22c55e", "attention": "#f59e0b", "critical": "#ef4444"}
    cat_breakdown_html = ""
    if report.category_scores:
        cat_rows = "".join(
            f"<tr><td>{esc(translator.t('health.cat_' + cat.key))}</td>"
            f'<td style="color:{cat_status_colors.get(cat.status, "#94a3b8")};font-weight:700">{cat.score}/100</td>'
            f"<td>{esc(translator.t('health.' + cat.status))}</td>"
            f"<td>{cat.issue_count}</td></tr>"
            for cat in report.category_scores
        )
        cat_breakdown_html = (
            f"<h2>{esc(translator.t('report.health_breakdown'))}</h2>"
            f"<table><tr><th>{esc(translator.t('report.category'))}</th>"
            f"<th>{esc(translator.t('report.score'))}</th>"
            f"<th>{esc(translator.t('report.status'))}</th>"
            f"<th>{esc(translator.t('report.issues'))}</th></tr>{cat_rows}</table>"
        )
    inc_html = ""
    if report.incidents:
        inc_rows = "".join(
            f"<tr><td><strong>{esc(str(translator.pick(i.title)))}</strong></td>"
            f"<td>{esc(anon(i.affected_hardware))}</td>"
            f"<td>{i.related_event_count}</td>"
            f"<td>{esc(translator.t('inc.conf_' + i.confidence))}</td>"
            f"<td>{esc(translator.t('inc.status_' + i.status))}</td></tr>"
            for i in report.incidents
        )
        inc_ai_blocks = "".join(
            f'<div class="ai-box"><strong>{esc(translator.t("report.ai_note"))} — {esc(str(translator.pick(i.title)))}:</strong>'
            f'<p>{esc(anon(notes[f"inc:{i.incident_id}"].strip()))}</p></div>'
            for i in report.incidents
            if f"inc:{i.incident_id}" in notes and notes[f"inc:{i.incident_id}"].strip()
        )
        inc_html = (
            f"<h2>{esc(translator.t('inc.section_title'))}</h2>"
            f"<table><tr><th>{esc(translator.t('col.title'))}</th>"
            f"<th>{esc(translator.t('inc.hardware'))}</th>"
            f"<th>{esc(translator.t('inc.related_events'))}</th>"
            f"<th>{esc(translator.t('inc.confidence'))}</th>"
            f"<th>{esc(translator.t('report.status'))}</th></tr>{inc_rows}</table>{inc_ai_blocks}"
        )
    advisor_html = ""
    if "sys:advisor" in notes and notes["sys:advisor"].strip():
        advisor_html = (
            f"<h2>{esc(translator.t('report.ai_advisor'))}</h2>"
            f'<div class="ai-box">{esc(anon(notes["sys:advisor"].strip()))}</div>'
        )
    hw_html = ""
    if report.hardware_scan:
        hw = report.hardware_scan
        s = hw.system
        cpu_txt = f"{s.cpu_name} ({s.cpu_cores}C/{s.cpu_logical or s.cpu_cores}T)" if s.cpu_cores else s.cpu_name
        ram_txt = _format_ram_summary(s, translator)
        board_txt = f"{s.board_manufacturer} {s.board_product}".strip() or "—"
        bios_txt, bios_old = _format_bios_text(s, translator)
        bios_style = ' style="color:#fbbf24;font-weight:600;"' if bios_old else ""
        sec_flags = _format_security_flags(s, translator)
        sec_html = ""
        if sec_flags:
            tone_cls = {"good": "sec-good", "warn": "sec-warn", "bad": "sec-bad", "neutral": "sec-neutral"}
            pills = "".join(
                f'<span class="sec-pill {tone_cls.get(tone, "sec-neutral")}">{esc(lbl)}: <strong>{esc(val)}</strong></span>'
                for lbl, val, tone in sec_flags
            )
            sec_html = f'<div class="sec-row"><span class="sec-lbl">{esc(translator.t("hw.sec_row_title"))}</span> {pills}</div>'
        disk_tbl = ""
        if hw.disks:
            d_rows = []
            for dk in hw.disks:
                extras = _format_disk_smart_extras(dk, translator)
                extra_html = (
                    f'<div class="smart-sub">{esc(" · ".join(extras))}</div>'
                    if extras
                    else ""
                )
                d_rows.append(
                    f"<tr><td><strong>{esc(anon(dk.friendly_name))}</strong>{extra_html}</td>"
                    f"<td>{esc(dk.media_type)}</td>"
                    f"<td>{esc(format_bytes(dk.size_bytes))}</td>"
                    f"<td>{esc(translator.t('hw.status_' + dk.health_status))}</td>"
                    f"<td>{f'{dk.temperature_c}°C' if dk.temperature_c is not None else '—'}</td>"
                    f"<td>{f'{dk.wear_pct}%' if dk.wear_pct is not None else '—'}</td>"
                    f"<td>{esc(format_disk_tbw(dk.data_read_bytes))}</td>"
                    f"<td>{esc(format_disk_tbw(dk.data_written_bytes))}</td>"
                    f"<td>{esc(_format_disk_hours(dk.power_on_hours))}</td>"
                    f"<td>{esc(_format_disk_errors(dk))}</td></tr>"
                )
            hdd_note = (
                f'<div class="meta" style="margin-top:6px;"><em>{esc(translator.t("hw.disk_hdd_detail_note"))}</em></div>'
                if _has_hdd_without_io_counters(hw.disks)
                else ""
            )
            disk_tbl = (
                f"<h3>{esc(translator.t('report.disks_section'))}</h3>"
                f"<table><tr><th>{esc(translator.t('hw.col_disk'))}</th><th>{esc(translator.t('hw.col_type'))}</th>"
                f"<th>{esc(translator.t('hw.col_size'))}</th><th>{esc(translator.t('hw.col_health'))}</th>"
                f"<th>{esc(translator.t('hw.col_temp'))}</th><th>{esc(translator.t('hw.col_wear'))}</th>"
                f"<th>{esc(translator.t('hw.col_read'))}</th><th>{esc(translator.t('hw.col_written'))}</th>"
                f"<th>{esc(translator.t('hw.col_hours'))}</th>"
                f"<th>{esc(translator.t('hw.col_errors'))}</th></tr>{''.join(d_rows)}</table>{hdd_note}"
            )
        hw_html = (
            f"<h2>{esc(translator.t('report.hardware_section'))}</h2>"
            f"<table><tr><th>{esc(translator.t('hw.cpu'))}</th><td>{esc(anon(cpu_txt))}</td>"
            f"<th>{esc(translator.t('hw.ram'))}</th><td>{esc(ram_txt)}</td></tr>"
            f"<tr><th>{esc(translator.t('hw.board'))}</th><td>{esc(anon(board_txt))}</td>"
            f"<th>{esc(translator.t('hw.bios'))}</th><td{bios_style}>{esc(bios_txt)}</td></tr></table>"
            f"{sec_html}{disk_tbl}"
        )
    gpu_html = ""
    if report.driver_scan and report.driver_scan.gpus:
        g_rows = "".join(
            f"<tr><td><strong>{esc(anon(g.name))}</strong></td>"
            f"<td>{esc(anon(g.vendor))}</td>"
            f"<td><code>{esc(g.friendly_version)}</code></td>"
            f"<td>{g.driver_date.strftime('%Y-%m-%d') if g.driver_date else '—'}</td>"
            f"<td>{g.crash_count}</td>"
            f"<td>{esc(_gpu_state_label(g, translator))}</td></tr>"
            for g in report.driver_scan.gpus
        )
        gpu_html = (
            f"<h2>{esc(translator.t('drv.gpu_section'))}</h2>"
            f"<table><tr><th>{esc(translator.t('drv.col_device'))}</th><th>{esc(translator.t('report.vendor'))}</th>"
            f"<th>{esc(translator.t('drv.version'))}</th><th>{esc(translator.t('col.date'))}</th>"
            f"<th>{esc(translator.t('drv.crashes'))}</th><th>{esc(translator.t('report.status'))}</th></tr>{g_rows}</table>"
        )

    return f"""<!DOCTYPE html>
<html lang="{esc(translator.language)}">
<head>
<meta charset="utf-8">
<title>{esc(translator.t('report.title'))}</title>
{f'<link rel="icon" type="image/png" href="{_get_logo_data_uri(96)}">' if _get_logo_data_uri(96) else ''}
<style>
  body {{ font-family: "Segoe UI", system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.5; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; }}
  .brand-header {{ display: flex; align-items: center; gap: 14px; margin-bottom: 20px; }}
  .brand-logo {{ width: 48px; height: 48px; border-radius: 12px; display: block; flex-shrink: 0; }}
  h1 {{ margin: 0 0 4px 0; font-size: 26px; color: #f8fafc; }}
  h2 {{ margin: 28px 0 12px 0; font-size: 18px; color: #38bdf8; border-bottom: 1px solid #334155; padding-bottom: 6px; }}
  h3 {{ margin: 14px 0 8px 0; font-size: 15px; color: #f8fafc; }}
  h4 {{ margin: 8px 0 4px 0; font-size: 13px; color: #94a3b8; text-transform: uppercase; }}
  .sub {{ color: #94a3b8; font-size: 13px; margin-bottom: 20px; }}
  .kpi-row {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 24px; }}
  .kpi {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px 16px; }}
  .kpi-label {{ font-size: 12px; color: #94a3b8; }}
  .kpi-val {{ font-size: 24px; font-weight: 700; margin-top: 4px; color: #f8fafc; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px 18px; margin-bottom: 14px; }}
  .card-head {{ display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }}
  .card-head h3 {{ margin: 0; font-size: 16px; }}
  .badge {{ font-size: 11px; font-weight: 700; color: #fff; padding: 3px 8px; border-radius: 6px; }}
  .ext-pill {{ font-size: 10px; font-weight: 700; color: #c4b5fd; background: rgba(139, 92, 246, 0.22); border: 1px solid #8b5cf6; border-radius: 4px; padding: 1px 5px; margin-left: 4px; }}
  .meta {{ font-size: 12px; color: #94a3b8; margin-bottom: 8px; }}
  .pill {{ display: inline-block; background: #0f172a; border: 1px solid #475569; border-radius: 5px; padding: 1px 6px; margin-right: 4px; font-family: Consolas, monospace; font-size: 11px; color: #7dd3fc; }}
  .sec-row {{ margin: 10px 0 12px 0; display: flex; flex-wrap: wrap; align-items: center; gap: 6px; font-size: 12px; }}
  .sec-lbl {{ color: #94a3b8; font-weight: 600; margin-right: 4px; }}
  .sec-pill {{ padding: 3px 8px; border-radius: 6px; border: 1px solid #475569; background: #1e293b; color: #cbd5e1; }}
  .sec-good {{ border-color: #16a34a; color: #86efac; background: rgba(22, 163, 74, 0.14); }}
  .sec-warn {{ border-color: #d97706; color: #fde68a; background: rgba(217, 119, 6, 0.14); }}
  .sec-bad {{ border-color: #dc2626; color: #fca5a5; background: rgba(220, 38, 38, 0.16); }}
  .smart-sub {{ font-size: 11px; color: #94a3b8; font-weight: 400; margin-top: 2px; }}
  .alert {{ background: rgba(245, 158, 11, 0.14); border-left: 3px solid #f59e0b; padding: 8px 12px; border-radius: 4px; margin: 8px 0; font-size: 13px; color: #fde68a; }}
  .ai-box {{ background: rgba(56, 189, 248, 0.12); border-left: 3px solid #38bdf8; padding: 8px 12px; border-radius: 4px; margin: 8px 0; font-size: 13px; white-space: pre-wrap; }}
  .grid2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }}
  ul, ol {{ margin: 4px 0 8px 18px; padding: 0; font-size: 13px; }}
  pre {{ background: #0b1120; border: 1px solid #334155; border-radius: 6px; padding: 10px; font-family: Consolas, monospace; font-size: 11px; overflow-x: auto; white-space: pre-wrap; color: #cbd5e1; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border: 1px solid #334155; border-radius: 8px; overflow: hidden; font-size: 12.5px; }}
  th, td {{ padding: 8px 10px; border-bottom: 1px solid #334155; text-align: left; vertical-align: top; }}
  th {{ background: #0f172a; color: #94a3b8; font-weight: 600; }}
  code {{ font-family: Consolas, monospace; font-size: 11.5px; color: #7dd3fc; }}
  .footer {{ margin-top: 28px; font-size: 12px; color: #64748b; text-align: center; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="brand-header">
    {f'<img src="{_get_logo_data_uri(96)}" width="48" height="48" alt="{esc(APP_NAME)}" class="brand-logo">' if _get_logo_data_uri(96) else ''}
    <div>
      <h1>{esc(translator.t('report.title'))}</h1>
      <div class="sub" style="margin-bottom:0;">
        {esc(translator.t('report.generated'))}: {report.generated_at.strftime('%Y-%m-%d %H:%M:%S')} &bull;
        {esc(translator.t('report.window'))}: {report.days} {esc(translator.t('toolbar.days_suffix'))} &bull;
        {esc(translator.t('report.anonymized'))}: {esc(yes_no)} &bull;
        {esc(APP_NAME)} v{APP_VERSION} — <a href="{APP_AUTHOR_URL}" style="color:#38bdf8;text-decoration:none">{esc(APP_AUTHOR)}</a>
      </div>
    </div>
  </div>
  <div class="kpi-row">
    <div class="kpi"><div class="kpi-label">{esc(translator.t('kpi.health_score'))}</div><div class="kpi-val" style="color:{health_color}">{report.health_score}/100</div></div>
    <div class="kpi"><div class="kpi-label">{esc(translator.t('kpi.critical_bsod'))}</div><div class="kpi-val">{len(report.dump_findings)} / {report.critical_event_count}</div></div>
    <div class="kpi"><div class="kpi-label">{esc(translator.t('kpi.actionable'))}</div><div class="kpi-val">{len(report.actionable_findings)}</div></div>
    <div class="kpi"><div class="kpi-label">{esc(translator.t('kpi.updates'))}</div><div class="kpi-val">{len(report.hotfixes)} ({report.correlated_count})</div></div>
  </div>
  {cat_breakdown_html}
  {advisor_html}
  {inc_html}
  {gpu_html}
  {hw_html}
  <h2>{esc(translator.t('report.system_info'))}</h2>
  <table>
    <tr><th>{esc(translator.t('report.os'))}</th><td>{esc(sys_info['os'])} ({esc(sys_info['version'])})</td><th>{esc(translator.t('report.arch'))}</th><td>{esc(sys_info['architecture'])}</td></tr>
    <tr><th>{esc(translator.t('report.hostname'))}</th><td>{esc(sys_info['hostname'])}</td><th>{esc(translator.t('report.user'))}</th><td>{esc(sys_info['username'])}</td></tr>
    <tr><th>{esc(translator.t('report.admin'))}</th><td colspan="3">{esc(sys_info['admin_label'])}</td></tr>
  </table>
  <h2>{esc(translator.t('report.findings'))}</h2>
  {"".join(finding_cards) if finding_cards else f'<div class="card">{esc(translator.t("overview.no_issues"))}</div>'}
  <h2>{esc(translator.t('report.bsod_section'))}</h2>
  {"<table><tr><th>" + esc(translator.t('col.file')) + "</th><th>" + esc(translator.t('col.date')) + "</th><th>" + esc(translator.t('col.bugcheck')) + "</th><th>" + esc(translator.t('col.driver')) + "</th><th>" + esc(translator.t('report.format')) + "</th><th>" + esc(translator.t('col.size')) + "</th></tr>" + "".join(dump_rows) + "</table>" + "".join(dump_notes_html) if dump_rows else f'<div class="card">{esc(translator.t("dumps.empty"))}</div>'}
  <h2>{esc(translator.t('report.updates_section'))}</h2>
  {"<table><tr><th>" + esc(translator.t('col.kb')) + "</th><th>" + esc(translator.t('col.description')) + "</th><th>" + esc(translator.t('col.installed_on')) + "</th></tr>" + hf_rows + "</table>" if hf_rows else f'<div class="card">{esc(translator.t("overview.no_updates"))}</div>'}
  {"" if not getattr(report, "app_crashes", None) else f"<h2>{esc(translator.t('report.wer_section'))}</h2><table><tr><th>{esc(translator.t('wer.col_app'))}</th><th>{esc(translator.t('wer.col_module'))}</th><th>{esc(translator.t('wer.col_code'))}</th><th>{esc(translator.t('wer.col_count'))}</th><th>{esc(translator.t('wer.col_last_seen'))}</th></tr>" + "".join(f"<tr><td><code>{esc(anon(c.app_name))}</code>{' ' + esc(translator.t('wer.shell_tag')) if c.is_system_shell else ''}</td><td><code>{esc(anon(c.faulting_module))}</code></td><td><code>{esc(c.exception_code or '—')}</code></td><td>{c.crash_count}</td><td>{c.last_seen.strftime('%Y-%m-%d %H:%M')}</td></tr>" for c in report.app_crashes) + "</table>"}
  <div class="footer">{esc(translator.t('report.footer'))} &bull; {esc(APP_NAME)} v{APP_VERSION} &bull; <a href="{APP_AUTHOR_URL}" style="color:#38bdf8;text-decoration:none">{esc(translator.t('app.developer', author=APP_AUTHOR))}</a></div>
</div>
</body>
</html>"""


# ----------------------------------------------------------------------
# Modern HTML4/CSS2.1 PDF Block Composer & 2-Pass QPainter Engine
# ----------------------------------------------------------------------
def _pdf_section_heading(text: str) -> str:
    return (
        f'<table width="100%" cellspacing="0" cellpadding="0" '
        f'style="border-collapse:collapse;margin-top:8px;margin-bottom:4px;">'
        f'<tr>'
        f'<td width="3" style="background-color:#4f46e5;"></td>'
        f'<td style="padding:2px 0 3px 7px;border-bottom:1px solid #cbd5e1;'
        f'font-size:10.5pt;font-weight:bold;color:#0f172a;">{html.escape(text)}</td>'
        f'</tr></table>'
    )


def _pdf_progress_bar(score: int, color: str) -> str:
    pct = max(2, min(100, int(score)))
    rem = max(0, 100 - pct)
    if rem == 0:
        return (
            f'<table width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse;">'
            f'<tr><td height="7" width="100%" bgcolor="{color}" style="background-color:{color};font-size:1pt;">&nbsp;</td></tr></table>'
        )
    return (
        f'<table width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse;">'
        f'<tr>'
        f'<td height="7" width="{pct}%" bgcolor="{color}" style="background-color:{color};font-size:1pt;">&nbsp;</td>'
        f'<td height="7" width="{rem}%" bgcolor="#e2e8f0" style="background-color:#e2e8f0;font-size:1pt;">&nbsp;</td>'
        f'</tr></table>'
    )


def _pdf_chunk(items: list[str], size: int) -> list[list[str]]:
    if not items:
        return []
    return [items[i : i + size] for i in range(0, len(items), size)]


def _build_pdf_blocks(
    report: AnalysisReport,
    translator: Translator,
    anonymize: bool = True,
    hide_noise: bool = True,
    ai_notes: Mapping[str, str] | None = None,
    logo_src: str = "",
) -> list[str]:
    """Compose print-ready HTML4/CSS2.1 atomic blocks (zero Grid/Flexbox)."""
    notes = ai_notes or {}
    serials = _collect_sensitive_serials(report)
    anon = lambda text: _maybe_anon(str(text), anonymize, serials)  # noqa: E731
    sys_info = _localized_sys_info(anonymize, translator, serials)
    findings = report.actionable_findings if hide_noise else report.findings
    ext_tag = _external_tag(translator)
    lkr_tag = _lkr_tag(translator)
    unknown_lbl = translator.t("report.unknown")
    anon_badge = translator.t("report.anon_badge_on" if anonymize else "report.anon_badge_off")
    esc = html.escape

    health_color = "#16a34a" if report.health_score >= 80 else ("#d97706" if report.health_score >= 55 else "#dc2626")
    health_bg = "#f0fdf4" if report.health_score >= 80 else ("#fffbeb" if report.health_score >= 55 else "#fef2f2")
    badge_colors = {
        "critical": "#dc2626",
        "high": "#ea580c",
        "medium": "#b45309",
        "low": "#0284c7",
    }
    badge_bgs = {
        "critical": "#fee2e2",
        "high": "#ffedd5",
        "medium": "#fef3c7",
        "low": "#e0f2fe",
    }
    cat_colors = {"healthy": "#16a34a", "attention": "#d97706", "critical": "#dc2626"}

    blocks: list[str] = []

    # 1. Executive Dark Banner + 4-Column KPI Strip
    logo_td = (
        f'<td width="46" valign="middle" style="padding:10px 8px 10px 12px;">'
        f'<img src="{logo_src}" width="36" height="36" /></td>'
        if logo_src
        else ""
    )
    meta_line = (
        f'{esc(translator.t("report.generated"))}: {report.generated_at.strftime("%Y-%m-%d %H:%M:%S")} &nbsp;&bull;&nbsp; '
        f'{esc(translator.t("report.window"))}: {report.days} {esc(translator.t("toolbar.days_suffix"))} &nbsp;&bull;&nbsp; '
        f'{esc(APP_NAME)} v{APP_VERSION} ({esc(APP_AUTHOR)})'
    )
    banner_html = (
        f'<table width="100%" cellspacing="0" cellpadding="0" bgcolor="#0f172a" '
        f'style="border-collapse:collapse;background-color:#0f172a;border-bottom:3px solid #4f46e5;">'
        f'<tr bgcolor="#0f172a">'
        f'{logo_td.replace("<td ", "<td bgcolor=\"#0f172a\" ") if logo_td else ""}'
        f'<td bgcolor="#0f172a" valign="middle" style="background-color:#0f172a;padding:11px 8px 11px {"2px" if logo_src else "12px"};">'
        f'<span style="font-size:15pt;font-weight:bold;color:#f8fafc;">{esc(translator.t("report.title"))}</span><br/>'
        f'<span style="font-size:7.5pt;color:#cbd5e1;">{meta_line}</span><br/>'
        f'<span style="font-size:7pt;color:{"#86efac" if anonymize else "#fde68a"};font-weight:bold;">{esc(anon_badge)}</span>'
        f'</td>'
        f'<td bgcolor="#0f172a" width="112" align="center" valign="middle" style="background-color:#0f172a;padding:8px 10px;">'
        f'<table width="100%" cellspacing="0" cellpadding="5" bgcolor="{health_bg}" '
        f'style="border-collapse:collapse;background-color:{health_bg};border:1px solid {health_color};">'
        f'<tr bgcolor="{health_bg}"><td bgcolor="{health_bg}" align="center" style="background-color:{health_bg};font-size:6.3pt;color:#334155;font-weight:bold;">{esc(translator.t("kpi.health_score").upper())}</td></tr>'
        f'<tr bgcolor="{health_bg}"><td bgcolor="{health_bg}" align="center" style="background-color:{health_bg};font-size:12pt;color:{health_color};font-weight:bold;">{report.health_score}/100</td></tr>'
        f'</table>'
        f'</td>'
        f'</tr></table>'
    )

    kpi_html = (
        f'<table width="100%" cellspacing="4" cellpadding="0" style="margin-top:6px;margin-bottom:6px;">'
        f'<tr>'
        f'<td width="25%" valign="top">'
        f'<table width="100%" cellspacing="0" cellpadding="6" style="border-collapse:collapse;background-color:#f8fafc;border:1px solid #cbd5e1;border-top:3px solid {health_color};">'
        f'<tr><td><span style="font-size:7pt;color:#475569;font-weight:bold;">{esc(translator.t("kpi.health_score"))}</span><br/>'
        f'<span style="font-size:12.5pt;font-weight:bold;color:{health_color};">{report.health_score}/100</span><br/>'
        f'<span style="font-size:6.8pt;color:#64748b;">{esc(translator.t("health." + report.health_status))}</span></td></tr></table>'
        f'</td>'
        f'<td width="25%" valign="top">'
        f'<table width="100%" cellspacing="0" cellpadding="6" style="border-collapse:collapse;background-color:#f8fafc;border:1px solid #cbd5e1;border-top:3px solid {"#dc2626" if (len(report.dump_findings) or report.critical_event_count) else "#16a34a"};">'
        f'<tr><td><span style="font-size:7pt;color:#475569;font-weight:bold;">{esc(translator.t("kpi.critical_bsod"))}</span><br/>'
        f'<span style="font-size:12.5pt;font-weight:bold;color:#0f172a;">{len(report.dump_findings)} / {report.critical_event_count}</span><br/>'
        f'<span style="font-size:6.8pt;color:#64748b;">{esc(translator.t("report.summary_bsod_val", dumps=len(report.dump_findings), critical=report.critical_event_count))}</span></td></tr></table>'
        f'</td>'
        f'<td width="25%" valign="top">'
        f'<table width="100%" cellspacing="0" cellpadding="6" style="border-collapse:collapse;background-color:#f8fafc;border:1px solid #cbd5e1;border-top:3px solid #4f46e5;">'
        f'<tr><td><span style="font-size:7pt;color:#475569;font-weight:bold;">{esc(translator.t("kpi.actionable"))}</span><br/>'
        f'<span style="font-size:12.5pt;font-weight:bold;color:#0f172a;">{len(report.actionable_findings)}</span><br/>'
        f'<span style="font-size:6.8pt;color:#64748b;">{esc(translator.t("report.summary_actionable_val", count=len(report.actionable_findings), noise=report.noise_event_count))}</span></td></tr></table>'
        f'</td>'
        f'<td width="25%" valign="top">'
        f'<table width="100%" cellspacing="0" cellpadding="6" style="border-collapse:collapse;background-color:#f8fafc;border:1px solid #cbd5e1;border-top:3px solid #0284c7;">'
        f'<tr><td><span style="font-size:7pt;color:#475569;font-weight:bold;">{esc(translator.t("kpi.updates"))}</span><br/>'
        f'<span style="font-size:12.5pt;font-weight:bold;color:#0f172a;">{len(report.hotfixes)} ({report.correlated_count})</span><br/>'
        f'<span style="font-size:6.8pt;color:#64748b;">{esc(translator.t("report.summary_updates_val", updates=len(report.hotfixes), correlated=report.correlated_count))}</span></td></tr></table>'
        f'</td>'
        f'</tr></table>'
    )
    blocks.append(banner_html + kpi_html)

    # 2. System Information
    sys_block = (
        _pdf_section_heading(translator.t("report.system_info"))
        + f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;border:1px solid #cbd5e1;font-size:7.6pt;">'
        f'<tr style="background-color:#f8fafc;">'
        f'<th align="left" width="18%" style="border-bottom:1px solid #e2e8f0;color:#475569;">{esc(translator.t("report.os"))}</th>'
        f'<td width="32%" style="border-bottom:1px solid #e2e8f0;color:#0f172a;">{esc(sys_info["os"])} ({esc(sys_info["version"])})</td>'
        f'<th align="left" width="18%" style="border-bottom:1px solid #e2e8f0;color:#475569;">{esc(translator.t("report.arch"))}</th>'
        f'<td width="32%" style="border-bottom:1px solid #e2e8f0;color:#0f172a;">{esc(sys_info["architecture"])}</td>'
        f'</tr>'
        f'<tr>'
        f'<th align="left" style="color:#475569;border-bottom:1px solid #e2e8f0;">{esc(translator.t("report.hostname"))}</th>'
        f'<td style="color:#0f172a;border-bottom:1px solid #e2e8f0;"><code>{esc(sys_info["hostname"])}</code></td>'
        f'<th align="left" style="color:#475569;border-bottom:1px solid #e2e8f0;">{esc(translator.t("report.user"))}</th>'
        f'<td style="color:#0f172a;border-bottom:1px solid #e2e8f0;"><code>{esc(sys_info["username"])}</code></td>'
        f'</tr>'
        f'<tr style="background-color:#f8fafc;">'
        f'<th align="left" style="color:#475569;">{esc(translator.t("report.admin"))}</th>'
        f'<td colspan="3" style="color:#0f172a;">{esc(sys_info["admin_label"])}</td>'
        f'</tr>'
        f'</table>'
    )
    blocks.append(sys_block)

    # 3. Category Health Scores with Visual Progress Bars
    if report.category_scores:
        c_rows = []
        for idx, cat in enumerate(report.category_scores):
            c_col = cat_colors.get(cat.status, "#475569")
            bg = "#f8fafc" if idx % 2 == 1 else "#ffffff"
            c_rows.append(
                f'<tr style="background-color:{bg};">'
                f'<td width="30%" style="border-bottom:1px solid #e2e8f0;font-size:7.6pt;color:#0f172a;font-weight:bold;">{esc(translator.t("health.cat_" + cat.key))}</td>'
                f'<td width="28%" valign="middle" style="border-bottom:1px solid #e2e8f0;">{_pdf_progress_bar(cat.score, c_col)}</td>'
                f'<td width="13%" align="center" style="border-bottom:1px solid #e2e8f0;font-size:7.6pt;font-weight:bold;color:{c_col};">{cat.score}/100</td>'
                f'<td width="17%" style="border-bottom:1px solid #e2e8f0;font-size:7.4pt;color:#334155;">{esc(translator.t("health." + cat.status))}</td>'
                f'<td width="12%" align="center" style="border-bottom:1px solid #e2e8f0;font-size:7.4pt;color:#334155;">{cat.issue_count}</td>'
                f'</tr>'
            )
        cat_block = (
            _pdf_section_heading(translator.t("report.health_breakdown"))
            + f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;border:1px solid #cbd5e1;">'
            f'<tr style="background-color:#f1f5f9;font-size:7.3pt;color:#334155;">'
            f'<th align="left" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("report.category"))}</th>'
            f'<th align="left" style="border-bottom:1px solid #cbd5e1;">&nbsp;</th>'
            f'<th align="center" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("report.score"))}</th>'
            f'<th align="left" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("report.status"))}</th>'
            f'<th align="center" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("report.issues"))}</th>'
            f'</tr>{"".join(c_rows)}</table>'
        )
        blocks.append(cat_block)

    # 4. System AI Advisor
    if "sys:advisor" in notes and notes["sys:advisor"].strip():
        adv_txt = esc(anon(notes["sys:advisor"].strip())).replace("\n", "<br/>")
        blocks.append(
            _pdf_section_heading(translator.t("report.ai_advisor"))
            + f'<table width="100%" cellspacing="0" cellpadding="7" style="border-collapse:collapse;background-color:#eef2ff;border:1px solid #c7d2fe;border-left:3px solid #4f46e5;">'
            f'<tr><td style="font-size:7.8pt;color:#1e1b4b;line-height:135%;">{adv_txt}</td></tr></table>'
        )

    # 5. Correlated Incidents
    if report.incidents:
        inc_rows = []
        for idx, inc in enumerate(report.incidents):
            bg = "#f8fafc" if idx % 2 == 1 else "#ffffff"
            inc_rows.append(
                f'<tr style="background-color:{bg};">'
                f'<td width="31%" style="border-bottom:1px solid #e2e8f0;font-size:7.4pt;color:#0f172a;"><b>{esc(str(translator.pick(inc.title)))}</b></td>'
                f'<td width="29%" style="border-bottom:1px solid #e2e8f0;font-size:7.3pt;color:#334155;">{esc(anon(inc.affected_hardware))}</td>'
                f'<td width="11%" align="center" style="border-bottom:1px solid #e2e8f0;font-size:7.4pt;color:#0f172a;">{inc.related_event_count}</td>'
                f'<td width="14%" style="border-bottom:1px solid #e2e8f0;font-size:7.3pt;color:#334155;">{esc(translator.t("inc.conf_" + inc.confidence))}</td>'
                f'<td width="15%" style="border-bottom:1px solid #e2e8f0;font-size:7.3pt;color:#334155;">{esc(translator.t("inc.status_" + inc.status))}</td>'
                f'</tr>'
            )
        inc_ai = "".join(
            f'<table width="100%" cellspacing="0" cellpadding="5" style="border-collapse:collapse;background-color:#eef2ff;border-left:3px solid #4f46e5;margin-top:4px;">'
            f'<tr><td style="font-size:7.4pt;color:#1e1b4b;"><b>{esc(translator.t("report.ai_note"))} — {esc(str(translator.pick(inc.title)))}:</b><br/>'
            f'{esc(anon(notes[f"inc:{inc.incident_id}"].strip())).replace(chr(10), "<br/>")}</td></tr></table>'
            for inc in report.incidents
            if f"inc:{inc.incident_id}" in notes and notes[f"inc:{inc.incident_id}"].strip()
        )
        blocks.append(
            _pdf_section_heading(translator.t("inc.section_title"))
            + f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;border:1px solid #cbd5e1;">'
            f'<tr style="background-color:#f1f5f9;font-size:7.2pt;color:#334155;">'
            f'<th align="left" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("col.title"))}</th>'
            f'<th align="left" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("inc.hardware"))}</th>'
            f'<th align="center" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("inc.related_events"))}</th>'
            f'<th align="left" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("inc.confidence"))}</th>'
            f'<th align="left" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("report.status"))}</th>'
            f'</tr>{"".join(inc_rows)}</table>{inc_ai}'
        )

    # 6. GPU Drivers
    if report.driver_scan and report.driver_scan.gpus:
        g_rows = []
        for idx, g in enumerate(report.driver_scan.gpus):
            bg = "#f8fafc" if idx % 2 == 1 else "#ffffff"
            g_rows.append(
                f'<tr style="background-color:{bg};">'
                f'<td width="38%" style="border-bottom:1px solid #e2e8f0;font-size:7.5pt;color:#0f172a;"><b>{esc(anon(g.name))}</b></td>'
                f'<td width="15%" style="border-bottom:1px solid #e2e8f0;font-size:7.4pt;font-family:Consolas,monospace;color:#334155;">{esc(g.friendly_version)}</td>'
                f'<td width="14%" style="border-bottom:1px solid #e2e8f0;font-size:7.4pt;color:#334155;">{g.driver_date.strftime("%Y-%m-%d") if g.driver_date else "—"}</td>'
                f'<td width="14%" align="center" style="border-bottom:1px solid #e2e8f0;font-size:7.4pt;color:#0f172a;">{g.crash_count}</td>'
                f'<td width="19%" style="border-bottom:1px solid #e2e8f0;font-size:7.4pt;color:#334155;">{esc(_gpu_state_label(g, translator))}</td>'
                f'</tr>'
            )
        blocks.append(
            _pdf_section_heading(translator.t("drv.gpu_section"))
            + f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;border:1px solid #cbd5e1;">'
            f'<tr style="background-color:#f1f5f9;font-size:7.2pt;color:#334155;">'
            f'<th align="left" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("drv.col_device"))}</th>'
            f'<th align="left" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("drv.version"))}</th>'
            f'<th align="left" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("col.date"))}</th>'
            f'<th align="center" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("drv.crashes"))}</th>'
            f'<th align="left" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("report.status"))}</th>'
            f'</tr>{"".join(g_rows)}</table>'
        )

    # 7. Hardware & BIOS Profile + Security Flags + Disk SMART Table
    if report.hardware_scan:
        hw = report.hardware_scan
        s = hw.system
        cpu_txt = f"{s.cpu_name} ({s.cpu_cores}C/{s.cpu_logical or s.cpu_cores}T)" if s.cpu_cores else s.cpu_name
        ram_txt = _format_ram_summary(s, translator)
        board_txt = f"{s.board_manufacturer} {s.board_product}".strip() or "—"
        bios_txt, bios_old = _format_bios_text(s, translator)
        bios_color = "#b45309" if bios_old else "#0f172a"

        sec_flags = _format_security_flags(s, translator)
        sec_bar = ""
        if sec_flags:
            tone_styles = {
                "good": ("#15803d", "#f0fdf4"),
                "warn": ("#b45309", "#fffbeb"),
                "bad": ("#dc2626", "#fef2f2"),
                "neutral": ("#334155", "#f1f5f9"),
            }
            cells = []
            for lbl, val, tone in sec_flags:
                fg, bg_c = tone_styles.get(tone, ("#334155", "#f1f5f9"))
                cells.append(
                    f'<span style="color:{fg};background-color:{bg_c};font-size:6.8pt;">&nbsp;{esc(lbl)}: <b>{esc(val)}</b>&nbsp;</span>'
                )
            sec_bar = (
                f'<table width="100%" cellspacing="0" cellpadding="4" '
                f'style="border-collapse:collapse;border:1px solid #cbd5e1;border-top:none;background-color:#f8fafc;">'
                f'<tr><td style="font-size:7pt;color:#475569;"><b>{esc(translator.t("hw.sec_row_title"))}</b> '
                + " &nbsp; ".join(cells)
                + f'</td></tr></table>'
            )

        hw_profile_block = (
            _pdf_section_heading(translator.t("report.hardware_section"))
            + f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;border:1px solid #cbd5e1;font-size:7.4pt;">'
            f'<tr style="background-color:#f8fafc;">'
            f'<th align="left" width="15%" style="border-bottom:1px solid #e2e8f0;color:#475569;">{esc(translator.t("hw.cpu"))}</th>'
            f'<td width="35%" style="border-bottom:1px solid #e2e8f0;color:#0f172a;">{esc(anon(cpu_txt))}</td>'
            f'<th align="left" width="15%" style="border-bottom:1px solid #e2e8f0;color:#475569;">{esc(translator.t("hw.ram"))}</th>'
            f'<td width="35%" style="border-bottom:1px solid #e2e8f0;color:#0f172a;">{esc(ram_txt)}</td>'
            f'</tr>'
            f'<tr>'
            f'<th align="left" style="color:#475569;">{esc(translator.t("hw.board"))}</th>'
            f'<td style="color:#0f172a;">{esc(anon(board_txt))}</td>'
            f'<th align="left" style="color:#475569;">{esc(translator.t("hw.bios"))}</th>'
            f'<td style="color:{bios_color};{"font-weight:bold;" if bios_old else ""}">{esc(bios_txt)}</td>'
            f'</tr></table>{sec_bar}'
        )
        blocks.append(hw_profile_block)

        if hw.disks:
            disk_header = (
                f'<tr bgcolor="#f1f5f9" style="background-color:#f1f5f9;font-size:6.5pt;color:#334155;">'
                f'<th align="left" width="23.5%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("hw.col_disk"))}</th>'
                f'<th align="center" width="6%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("hw.col_type"))}</th>'
                f'<th align="right" width="8.5%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("hw.col_size"))}</th>'
                f'<th align="center" width="8.5%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("hw.col_health"))}</th>'
                f'<th align="right" width="7.5%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("hw.col_temp"))}</th>'
                f'<th align="right" width="8.5%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("hw.col_wear"))}</th>'
                f'<th align="right" width="8.5%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("hw.col_read"))}</th>'
                f'<th align="right" width="8.5%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("hw.col_written"))}</th>'
                f'<th align="right" width="10%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("hw.col_hours"))}</th>'
                f'<th align="right" width="10.5%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("hw.col_errors"))}</th>'
                f'</tr>'
            )
            disk_rows: list[str] = []
            for idx, dk in enumerate(hw.disks):
                bg = "#f8fafc" if idx % 2 == 1 else "#ffffff"
                health_c = "#16a34a" if dk.health_status == "healthy" else ("#b45309" if dk.health_status == "warning" else ("#dc2626" if dk.health_status == "unhealthy" else "#475569"))
                temp_c = "#dc2626" if (dk.temperature_c is not None and dk.temperature_c >= 65) else ("#b45309" if (dk.temperature_c is not None and dk.temperature_c >= 55) else "#0f172a")
                wear_c = "#dc2626" if (dk.wear_pct is not None and dk.wear_pct >= 90) else ("#b45309" if (dk.wear_pct is not None and dk.wear_pct >= 75) else "#0f172a")
                extras = _format_disk_smart_extras(dk, translator)
                extra_line = (
                    f'<br/><span style="font-size:6.3pt;color:#64748b;">{esc(" · ".join(extras))}</span>'
                    if extras
                    else ""
                )
                disk_rows.append(
                    f'<tr style="background-color:{bg};font-size:7pt;">'
                    f'<td valign="top" style="border-bottom:1px solid #e2e8f0;color:#0f172a;"><b>{esc(anon(dk.friendly_name))}</b>{extra_line}</td>'
                    f'<td align="center" valign="top" style="border-bottom:1px solid #e2e8f0;color:#334155;">{esc(dk.media_type)}</td>'
                    f'<td align="right" valign="top" style="border-bottom:1px solid #e2e8f0;color:#0f172a;">{esc(format_bytes(dk.size_bytes))}</td>'
                    f'<td align="center" valign="top" style="border-bottom:1px solid #e2e8f0;color:{health_c};font-weight:bold;">{esc(translator.t("hw.status_" + dk.health_status))}</td>'
                    f'<td align="right" valign="top" style="border-bottom:1px solid #e2e8f0;color:{temp_c};">{f"{dk.temperature_c}°C" if dk.temperature_c is not None else "—"}</td>'
                    f'<td align="right" valign="top" style="border-bottom:1px solid #e2e8f0;color:{wear_c};">{f"{dk.wear_pct}%" if dk.wear_pct is not None else "—"}</td>'
                    f'<td align="right" valign="top" style="border-bottom:1px solid #e2e8f0;color:#0f172a;font-weight:bold;">{esc(format_disk_tbw(dk.data_read_bytes))}</td>'
                    f'<td align="right" valign="top" style="border-bottom:1px solid #e2e8f0;color:#0f172a;font-weight:bold;">{esc(format_disk_tbw(dk.data_written_bytes))}</td>'
                    f'<td align="right" valign="top" style="border-bottom:1px solid #e2e8f0;color:#334155;">{esc(_format_disk_hours(dk.power_on_hours))}</td>'
                    f'<td align="right" valign="top" style="border-bottom:1px solid #e2e8f0;color:#334155;">{esc(_format_disk_errors(dk))}</td>'
                    f'</tr>'
                )
            hdd_note_html = (
                f'<p style="margin:3px 0 0 0;font-size:6.6pt;color:#64748b;"><i>{esc(translator.t("hw.disk_hdd_detail_note"))}</i></p>'
                if _has_hdd_without_io_counters(hw.disks)
                else ""
            )
            disk_chunks = _pdf_chunk(disk_rows, 8)
            for c_idx, chunk in enumerate(disk_chunks):
                prefix = _pdf_section_heading(translator.t("report.disks_section")) if c_idx == 0 else ""
                suffix = hdd_note_html if c_idx == len(disk_chunks) - 1 else ""
                blocks.append(
                    prefix
                    + f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;border:1px solid #cbd5e1;">'
                    f'{disk_header}{"".join(chunk)}</table>{suffix}'
                )

    # 8. Actionable Findings (heading glued to first card; repeated same-KB guidance compacted)
    findings_heading = _pdf_section_heading(translator.t("report.findings"))
    if not findings:
        blocks.append(
            findings_heading
            + f'<table width="100%" cellspacing="0" cellpadding="6" style="border-collapse:collapse;border:1px solid #cbd5e1;background-color:#f8fafc;">'
            f'<tr><td style="font-size:8pt;color:#475569;">{esc(translator.t("overview.no_issues"))}</td></tr></table>'
        )
    else:
        seen_kb_titles: set[str] = set()
        for f_idx, f in enumerate(findings):
            color = badge_colors.get(f.severity, "#475569")
            bg_badge = badge_bgs.get(f.severity, "#f1f5f9")
            title = _finding_title(f, translator)
            sev_label = translator.t(f"sev.{f.severity}").upper()

            parts: list[str] = [
                f'<table width="100%" cellspacing="0" cellpadding="5" style="border-collapse:collapse;border:1px solid #cbd5e1;border-left:3px solid {color};background-color:#ffffff;">',
                f'<tr><td style="background-color:#f8fafc;border-bottom:1px solid #e2e8f0;">'
                f'<span style="color:{color};background-color:{bg_badge};font-weight:bold;font-size:7pt;">&nbsp;{esc(sev_label)}&nbsp;</span> &nbsp;'
                f'<span style="color:#0f172a;font-weight:bold;font-size:8.8pt;">{esc(title)}</span><br/>'
                f'<span style="color:#475569;font-size:6.9pt;">'
                f'{esc(translator.t("report.provider"))}: <code>{esc(anon(f.group.provider))}</code> &bull; '
                f'{esc(translator.t("report.event_id"))}: <code>{f.group.event_id}</code> &bull; '
                f'{esc(translator.t("report.log"))}: <code>{esc(f.group.log_name)}</code> &bull; '
                f'{esc(translator.t("report.count"))}: <b>{f.group.count}</b> &bull; '
                f'{esc(translator.t("report.last_seen"))}: {f.group.last_seen.strftime("%Y-%m-%d %H:%M")}'
                f'</span></td></tr>',
                '<tr><td style="padding:5px 8px;font-size:7.6pt;color:#1e293b;">',
            ]

            if f.correlations:
                corr_lines = "<br/>".join(
                    f"&#9888; {esc(translator.t('inspector.correlation_body', hours=c.hours_after, kb=c.hotfix.hotfix_id, desc=anon(translate_update_title(c.hotfix.description, translator.language))))}"
                    for c in f.correlations
                )
                parts.append(
                    f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;background-color:#fef3c7;border-left:3px solid #d97706;margin-bottom:4px;">'
                    f'<tr><td style="color:#92400e;font-size:7.2pt;">{corr_lines}</td></tr></table>'
                )

            if f.detected_drivers:
                drv = ", ".join(esc(anon(d)) for d in f.detected_drivers)
                parts.append(
                    f'<p style="margin:1px 0 3px 0;font-size:7.2pt;color:#334155;">'
                    f'<b>{esc(translator.t("inspector.drivers"))}:</b> <code>{drv}</code></p>'
                )

            if f.kb_entry:
                kb_key = title.strip().lower()
                if kb_key in seen_kb_titles:
                    parts.append(
                        f'<p style="margin:2px 0 4px 0;font-size:7.2pt;color:#64748b;">'
                        f'<i>{esc(translator.t("report.same_kb_note", title=title))}</i></p>'
                    )
                else:
                    seen_kb_titles.add(kb_key)
                    summary = esc(str(translator.pick(f.kb_entry.get("summary", ""))))
                    causes = translator.pick(f.kb_entry.get("causes", []))
                    fixes = translator.pick(f.kb_entry.get("fixes", []))
                    parts.append(f'<p style="margin:2px 0 4px 0;font-size:7.5pt;color:#1e293b;">{summary}</p>')
                    if causes or fixes:
                        c_html = "".join(f"<li>{esc(str(c))}</li>" for c in causes) if causes else "<li>&mdash;</li>"
                        x_html = "".join(f"<li>{esc(str(x))}</li>" for x in fixes) if fixes else "<li>&mdash;</li>"
                        parts.append(
                            f'<table width="100%" cellspacing="0" cellpadding="2" style="border-collapse:collapse;margin-bottom:3px;">'
                            f'<tr>'
                            f'<td width="50%" valign="top" style="font-size:7.1pt;color:#334155;"><b>{esc(translator.t("inspector.causes"))}</b><ul style="margin:2px 0 0 12px;">{c_html}</ul></td>'
                            f'<td width="50%" valign="top" style="font-size:7.1pt;color:#334155;"><b>{esc(translator.t("inspector.fixes"))}</b><ol style="margin:2px 0 0 12px;">{x_html}</ol></td>'
                            f'</tr></table>'
                        )

            if f.finding_id in notes and notes[f.finding_id].strip():
                ai_txt = esc(anon(notes[f.finding_id].strip())).replace("\n", "<br/>")
                parts.append(
                    f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;background-color:#eef2ff;border-left:3px solid #4f46e5;margin:3px 0;">'
                    f'<tr><td style="font-size:7.2pt;color:#1e1b4b;"><b>{esc(translator.t("report.ai_note"))}:</b><br/>{ai_txt}</td></tr></table>'
                )

            raw_msg = f.group.sample_message.strip()
            msg_tx = translate_event_message(raw_msg, translator.language)[0] if raw_msg else ""
            msg = anon(msg_tx)
            if msg:
                safe_msg = esc(msg[:800]).replace("\n", "<br/>")
                parts.append(
                    f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;background-color:#f1f5f9;border:1px solid #e2e8f0;margin-top:3px;">'
                    f'<tr><td style="font-family:Consolas,monospace;font-size:6.5pt;color:#334155;">{safe_msg}</td></tr></table>'
                )

            parts.append("</td></tr></table>")
            card_html = "".join(parts)
            blocks.append((findings_heading + card_html) if f_idx == 0 else card_html)

    # 9. BSOD & Minidump Analysis
    bsod_heading = _pdf_section_heading(translator.t("report.bsod_section"))
    if not report.dump_findings:
        blocks.append(
            bsod_heading
            + f'<table width="100%" cellspacing="0" cellpadding="6" style="border-collapse:collapse;border:1px solid #cbd5e1;background-color:#f8fafc;">'
            f'<tr><td style="font-size:8pt;color:#475569;">{esc(translator.t("dumps.empty"))}</td></tr></table>'
        )
    else:
        dump_header = (
            f'<tr style="background-color:#f1f5f9;font-size:7pt;color:#334155;">'
            f'<th align="left" width="31%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("col.file"))}</th>'
            f'<th align="left" width="15%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("col.date"))}</th>'
            f'<th align="left" width="25%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("col.bugcheck"))}</th>'
            f'<th align="left" width="19%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("col.driver"))}</th>'
            f'<th align="right" width="10%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("col.size"))}</th>'
            f'</tr>'
        )
        dump_rows_html: list[str] = []
        dump_notes_blocks: list[str] = []
        for idx, df in enumerate(report.dump_findings):
            d = df.dump
            bg = "#f8fafc" if idx % 2 == 1 else "#ffffff"
            fname = anon(d.filename)
            drv_name = anon(d.suspected_driver) if d.suspected_driver else unknown_lbl
            ext_txt = f' <span style="color:#6d28d9;font-weight:bold;font-size:6.3pt;">{esc(ext_tag)}</span>' if df.is_external else ""
            lkr_txt = f' <span style="color:#0369a1;font-weight:bold;font-size:6.3pt;">{esc(lkr_tag)}</span>' if df.is_live_kernel else ""
            dump_rows_html.append(
                f'<tr style="background-color:{bg};font-size:6.9pt;">'
                f'<td valign="top" style="border-bottom:1px solid #e2e8f0;font-family:Consolas,monospace;color:#0f172a;">{esc(fname)}{ext_txt}{lkr_txt}</td>'
                f'<td valign="top" style="border-bottom:1px solid #e2e8f0;color:#334155;">{d.timestamp.strftime("%Y-%m-%d %H:%M")}</td>'
                f'<td valign="top" style="border-bottom:1px solid #e2e8f0;color:#0f172a;"><code>{esc(d.bugcheck_code)}</code><br/><span style="font-size:6.3pt;color:#64748b;">{esc(d.bugcheck_name)}</span></td>'
                f'<td valign="top" style="border-bottom:1px solid #e2e8f0;font-family:Consolas,monospace;color:#334155;">{esc(drv_name)}</td>'
                f'<td align="right" valign="top" style="border-bottom:1px solid #e2e8f0;color:#334155;">{esc(format_bytes(d.size_bytes))}</td>'
                f'</tr>'
            )
            if d.windbg_output.strip():
                wtxt = esc(anon(d.windbg_output.strip()[:1400])).replace("\n", "<br/>")
                dump_notes_blocks.append(
                    f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;background-color:#f1f5f9;border:1px solid #cbd5e1;">'
                    f'<tr><td style="font-family:Consolas,monospace;font-size:6.5pt;color:#0f172a;"><b>WinDbg (!analyze -v) — {esc(fname)}:</b><br/>{wtxt}</td></tr></table>'
                )
            if df.finding_id in notes and notes[df.finding_id].strip():
                ai_txt = esc(anon(notes[df.finding_id].strip())).replace("\n", "<br/>")
                dump_notes_blocks.append(
                    f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;background-color:#eef2ff;border-left:3px solid #4f46e5;">'
                    f'<tr><td style="font-size:7.2pt;color:#1e1b4b;"><b>{esc(translator.t("report.ai_note"))} — {esc(fname)}:</b><br/>{ai_txt}</td></tr></table>'
                )
        for c_idx, chunk in enumerate(_pdf_chunk(dump_rows_html, 12)):
            prefix = bsod_heading if c_idx == 0 else ""
            blocks.append(
                prefix
                + f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;border:1px solid #cbd5e1;">'
                f'{dump_header}{"".join(chunk)}</table>'
            )
        blocks.extend(dump_notes_blocks)

    # 10. Recent Windows Updates
    upd_heading = _pdf_section_heading(translator.t("report.updates_section"))
    if not report.hotfixes:
        blocks.append(
            upd_heading
            + f'<table width="100%" cellspacing="0" cellpadding="6" style="border-collapse:collapse;border:1px solid #cbd5e1;background-color:#f8fafc;">'
            f'<tr><td style="font-size:8pt;color:#475569;">{esc(translator.t("overview.no_updates"))}</td></tr></table>'
        )
    else:
        hf_header = (
            f'<tr style="background-color:#f1f5f9;font-size:7.2pt;color:#334155;">'
            f'<th align="left" width="18%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("col.kb"))}</th>'
            f'<th align="left" width="64%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("col.description"))}</th>'
            f'<th align="left" width="18%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("col.installed_on"))}</th>'
            f'</tr>'
        )
        hf_rows = [
            f'<tr style="background-color:{"#f8fafc" if idx % 2 == 1 else "#ffffff"};font-size:7.4pt;">'
            f'<td style="border-bottom:1px solid #e2e8f0;font-family:Consolas,monospace;color:#0f172a;">{esc(h.hotfix_id)}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;color:#1e293b;">{esc(anon(translate_update_title(h.description, translator.language)))}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;color:#334155;">{h.installed_on.strftime("%Y-%m-%d") if h.installed_on else "—"}</td>'
            f'</tr>'
            for idx, h in enumerate(report.hotfixes)
        ]
        for c_idx, chunk in enumerate(_pdf_chunk(hf_rows, 16)):
            prefix = upd_heading if c_idx == 0 else ""
            blocks.append(
                prefix
                + f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;border:1px solid #cbd5e1;">'
                f'{hf_header}{"".join(chunk)}</table>'
            )

    # 11. WER App Crash History
    app_crashes = getattr(report, "app_crashes", None) or []
    if app_crashes:
        wer_heading = _pdf_section_heading(translator.t("report.wer_section"))
        wer_header = (
            f'<tr style="background-color:#f1f5f9;font-size:7.2pt;color:#334155;">'
            f'<th align="left" width="25%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("wer.col_app"))}</th>'
            f'<th align="left" width="26%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("wer.col_module"))}</th>'
            f'<th align="left" width="18%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("wer.col_code"))}</th>'
            f'<th align="center" width="10%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("wer.col_count"))}</th>'
            f'<th align="left" width="21%" style="border-bottom:1px solid #cbd5e1;">{esc(translator.t("wer.col_last_seen"))}</th>'
            f'</tr>'
        )
        wer_rows = [
            f'<tr style="background-color:{"#f8fafc" if idx % 2 == 1 else "#ffffff"};font-size:7.3pt;">'
            f'<td style="border-bottom:1px solid #e2e8f0;font-family:Consolas,monospace;color:#0f172a;">{esc(anon(c.app_name))}{" " + esc(translator.t("wer.shell_tag")) if c.is_system_shell else ""}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-family:Consolas,monospace;color:#334155;">{esc(anon(c.faulting_module))}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-family:Consolas,monospace;color:#334155;">{esc(c.exception_code or "—")}</td>'
            f'<td align="center" style="border-bottom:1px solid #e2e8f0;color:#0f172a;font-weight:bold;">{c.crash_count}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;color:#334155;">{c.last_seen.strftime("%Y-%m-%d %H:%M")}</td>'
            f'</tr>'
            for idx, c in enumerate(app_crashes)
        ]
        for c_idx, chunk in enumerate(_pdf_chunk(wer_rows, 14)):
            prefix = wer_heading if c_idx == 0 else ""
            blocks.append(
                prefix
                + f'<table width="100%" cellspacing="0" cellpadding="4" style="border-collapse:collapse;border:1px solid #cbd5e1;">'
                f'{wer_header}{"".join(chunk)}</table>'
            )

    return blocks


def generate_pdf_html_report(
    report: AnalysisReport,
    translator: Translator,
    anonymize: bool = True,
    hide_noise: bool = True,
    ai_notes: Mapping[str, str] | None = None,
) -> str:
    """Build print-friendly HTML4/CSS2.1 markup compatible with Qt QTextDocument (no Grid/Flexbox)."""
    logo_uri = _get_logo_data_uri(96)
    blocks = _build_pdf_blocks(
        report=report,
        translator=translator,
        anonymize=anonymize,
        hide_noise=hide_noise,
        ai_notes=ai_notes,
        logo_src=logo_uri,
    )
    esc = html.escape
    body_html = "\n<div style=\"height:6px;\"></div>\n".join(blocks)
    return f"""<!DOCTYPE html>
<html lang="{esc(translator.language)}">
<head>
<meta charset="utf-8">
<title>{esc(translator.t('report.title'))}</title>
</head>
<body style="font-family:'Segoe UI',sans-serif;color:#0f172a;background:#ffffff;margin:0;padding:0;">
{body_html}
<p style="font-size:7pt;color:#64748b;text-align:center;margin-top:14px;border-top:1px solid #e2e8f0;padding-top:5px;">
  {esc(translator.t('report.footer'))} &bull; {esc(APP_NAME)} v{APP_VERSION} &bull; {esc(translator.t('app.developer', author=APP_AUTHOR))}
</p>
</body>
</html>"""


def _make_block_doc(html_fragment: str, width: float, logo_img: QImage | None) -> QTextDocument:
    doc = QTextDocument()
    doc.setDefaultFont(QFont("Segoe UI", 8))
    doc.setDocumentMargin(0.0)
    if logo_img is not None and not logo_img.isNull() and 'src="whycrash-logo.png"' in html_fragment:
        doc.addResource(QTextDocument.ResourceType.ImageResource, QUrl("whycrash-logo.png"), logo_img)
    doc.setHtml(
        f"<html><body style=\"font-family:'Segoe UI',sans-serif;color:#0f172a;margin:0;padding:0;\">"
        f"{html_fragment}</body></html>"
    )
    doc.setTextWidth(width)
    return doc


def export_pdf_report(
    report: AnalysisReport,
    translator: Translator,
    out_path: str | Path,
    anonymize: bool = True,
    hide_noise: bool = True,
    ai_notes: Mapping[str, str] | None = None,
) -> Path:
    """Render a modern, paginated vector PDF with running headers/footers via QPrinter + QPainter."""
    target = Path(out_path)
    logo_img = _get_logo_qimage(152)
    logo_src = "whycrash-logo.png" if (logo_img is not None and not logo_img.isNull()) else ""
    blocks = _build_pdf_blocks(
        report=report,
        translator=translator,
        anonymize=anonymize,
        hide_noise=hide_noise,
        ai_notes=ai_notes,
        logo_src=logo_src,
    )

    printer = QPrinter(QPrinter.PrinterMode.HighResolution)
    printer.setOutputFormat(QPrinter.OutputFormat.PdfFormat)
    printer.setOutputFileName(str(target))
    printer.setDocName(translator.t("report.title"))
    printer.setCreator(f"{APP_NAME} v{APP_VERSION}")
    layout = QPageLayout(
        QPageSize(QPageSize.PageSizeId.A4),
        QPageLayout.Orientation.Portrait,
        QMarginsF(12.0, 12.0, 12.0, 12.0),
        QPageLayout.Unit.Millimeter,
    )
    printer.setPageLayout(layout)

    dpi = float(printer.resolution() or 1200)
    scale = dpi / 96.0
    page_rect_dev = printer.pageRect(QPrinter.Unit.DevicePixel)
    page_w = page_rect_dev.width() / scale
    page_h = page_rect_dev.height() / scale

    header_h_other = 24.0
    footer_h = 24.0
    block_gap = 7.0

    # Pass 1: Measure each atomic block & paginate cleanly
    # Entry tuple: (doc, y_on_page, slice_top, slice_height)
    pages: list[list[tuple[QTextDocument, float, float, float]]] = [[]]
    cursor_y = 0.0

    def _page_avail_h(page_idx: int) -> float:
        top_pad = 0.0 if page_idx == 0 else header_h_other
        return max(100.0, page_h - top_pad - footer_h)

    for block_html in blocks:
        doc = _make_block_doc(block_html, page_w, logo_img)
        bh = float(doc.size().height())
        if bh <= 0.5:
            continue

        cur_idx = len(pages) - 1
        avail_h = _page_avail_h(cur_idx)
        gap = block_gap if pages[cur_idx] else 0.0

        # Fits cleanly on current page
        if cursor_y + gap + bh <= avail_h:
            pages[cur_idx].append((doc, cursor_y + gap, 0.0, bh))
            cursor_y += gap + bh
            continue

        # Doesn't fit on current page, fits cleanly on a fresh page -> push intact
        fresh_h = _page_avail_h(cur_idx + 1)
        if pages[cur_idx] and bh <= fresh_h:
            pages.append([])
            pages[-1].append((doc, 0.0, 0.0, bh))
            cursor_y = bh
            continue

        # Oversized single block (e.g., very long AI advisor output) -> slice across pages
        remaining = bh
        offset = 0.0
        while remaining > 0.5:
            cur_idx = len(pages) - 1
            avail_h = _page_avail_h(cur_idx)
            gap = block_gap if pages[cur_idx] else 0.0
            space_left = avail_h - (cursor_y + gap)
            if space_left < 28.0 and pages[cur_idx]:
                pages.append([])
                cursor_y = 0.0
                continue
            take = min(remaining, max(28.0, space_left))
            pages[cur_idx].append((doc, cursor_y + gap, offset, take))
            cursor_y += gap + take
            offset += take
            remaining -= take
            if remaining > 0.5:
                pages.append([])
                cursor_y = 0.0

    total_pages = len(pages)
    title_str = translator.t("report.title")
    ts_str = report.generated_at.strftime("%Y-%m-%d %H:%M")
    anon_short = translator.t("report.anon_badge_on" if anonymize else "report.anon_badge_off")
    footer_left = f"{translator.t('report.footer')}  •  {APP_NAME} v{APP_VERSION} ({APP_AUTHOR})"

    # Pass 2: Paint every page with vector headers/footers
    painter = QPainter(printer)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
    painter.scale(scale, scale)

    hdr_font = QFont("Segoe UI")
    hdr_font.setPixelSize(10)
    hdr_font.setBold(True)
    meta_font = QFont("Segoe UI")
    meta_font.setPixelSize(9)
    rule_pen = QPen(QColor("#cbd5e1"), 0.7)

    try:
        for p_idx, items in enumerate(pages):
            if p_idx > 0:
                printer.newPage()

            top_offset = 0.0 if p_idx == 0 else header_h_other
            if p_idx > 0:
                painter.setFont(hdr_font)
                painter.setPen(QColor("#334155"))
                painter.drawText(
                    QRectF(0.0, 0.0, page_w * 0.55, 16.0),
                    int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                    title_str,
                )
                painter.setFont(meta_font)
                painter.setPen(QColor("#64748b"))
                painter.drawText(
                    QRectF(page_w * 0.55, 0.0, page_w * 0.45, 16.0),
                    int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter),
                    f"{ts_str}  •  {anon_short}",
                )
                painter.setPen(rule_pen)
                painter.drawLine(0, 18, int(page_w), 18)

            for doc, y_on_page, slice_top, slice_h in items:
                painter.save()
                painter.translate(0.0, top_offset + y_on_page - slice_top)
                clip = QRectF(0.0, slice_top, page_w, slice_h + 1.5)
                doc.drawContents(painter, clip)
                painter.restore()

            # Running footer on ALL pages
            fy = page_h - footer_h + 7.0
            painter.setPen(rule_pen)
            painter.drawLine(0, int(fy - 4.0), int(page_w), int(fy - 4.0))
            painter.setFont(meta_font)
            painter.setPen(QColor("#64748b"))
            painter.drawText(
                QRectF(0.0, fy, page_w * 0.74, 15.0),
                int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                footer_left,
            )
            page_label = translator.t("report.page_of", page=p_idx + 1, total=total_pages)
            painter.setFont(hdr_font)
            painter.setPen(QColor("#334155"))
            painter.drawText(
                QRectF(page_w * 0.75, fy, page_w * 0.25, 15.0),
                int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter),
                page_label,
            )
    finally:
        painter.end()
    return target


def export_support_bundle(
    report: AnalysisReport,
    translator: Translator,
    out_zip_path: str | Path,
    anonymize: bool = True,
    hide_noise: bool = True,
    ai_notes: Mapping[str, str] | None = None,
    include_pdf: bool = True,
) -> Path:
    """Package HTML, Markdown, optional PDF, and summary.json into a single .zip."""
    target = Path(out_zip_path)
    serials = _collect_sensitive_serials(report)
    html_text = generate_html_report(report, translator, anonymize=anonymize, hide_noise=hide_noise, ai_notes=ai_notes)
    md_text = generate_markdown_report(report, translator, anonymize=anonymize, hide_noise=hide_noise, ai_notes=ai_notes)

    sys_info = get_system_info(anonymize=anonymize)
    snap = build_snapshot(report, label="support-bundle", is_baseline=False)
    hw_payload = _build_hardware_json_payload(report, anonymize=anonymize, serials=serials)
    summary_payload: dict[str, Any] = {
        "app": APP_NAME,
        "version": APP_VERSION,
        "language": translator.language,
        "anonymized": bool(anonymize),
        "system": sys_info,
        "snapshot": snap,
        "hardware": hw_payload,
        "app_crashes": [
            {
                "app": _maybe_anon(c.app_name, anonymize, serials),
                "faulting_module": _maybe_anon(c.faulting_module, anonymize, serials),
                "exception_code": c.exception_code,
                "count": c.crash_count,
                "is_system_shell": c.is_system_shell,
                "last_seen": c.last_seen.isoformat(timespec="seconds"),
            }
            for c in (getattr(report, "app_crashes", None) or [])
        ],
    }
    if anonymize:
        summary_payload = _sanitize_json_obj(summary_payload, True, serials)

    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("report.html", html_text.encode("utf-8"))
        zf.writestr("report.md", md_text.encode("utf-8"))
        zf.writestr("summary.json", json.dumps(summary_payload, ensure_ascii=False, indent=2).encode("utf-8"))
        if include_pdf:
            try:
                with tempfile.TemporaryDirectory() as td:
                    pdf_tmp = Path(td) / "report.pdf"
                    export_pdf_report(
                        report,
                        translator,
                        pdf_tmp,
                        anonymize=anonymize,
                        hide_noise=hide_noise,
                        ai_notes=ai_notes,
                    )
                    if pdf_tmp.exists() and pdf_tmp.stat().st_size > 0:
                        zf.write(pdf_tmp, arcname="report.pdf")
            except Exception:
                pass
    return target
