"""Anonymized HTML, Markdown, and PDF diagnostic report exporter."""

from __future__ import annotations

import base64
import html
import json
import tempfile
import zipfile
from pathlib import Path
from typing import Mapping

from PyQt6.QtCore import QBuffer, QIODevice, QMarginsF, Qt, QUrl
from PyQt6.QtGui import QFont, QImage, QPageLayout, QPageSize, QTextDocument
from PyQt6.QtPrintSupport import QPrinter

from .analyzer import AnalysisReport, DiagnosticFinding
from .event_translator import translate_event_message
from .hardware_scanner import format_disk_tbw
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


def _maybe_anon(text: str, anonymize: bool) -> str:
    return anonymize_text(text) if anonymize else text


def _finding_title(finding: DiagnosticFinding, translator: Translator) -> str:
    if finding.kb_entry:
        return str(translator.pick(finding.kb_entry.get("title", "")))
    return f"{finding.group.provider} (Event {finding.group.event_id})"


def _external_tag(translator: Translator) -> str:
    if translator.language == "tr":
        return "[HARİCİ]"
    if translator.language == "es":
        return "[EXTERNO]"
    return "[EXTERNAL]"


def _lkr_tag(translator: Translator) -> str:
    return translator.t("dumps.lkr_tag")


def generate_markdown_report(
    report: AnalysisReport,
    translator: Translator,
    anonymize: bool = True,
    hide_noise: bool = True,
    ai_notes: Mapping[str, str] | None = None,
) -> str:
    notes = ai_notes or {}
    sys_info = get_system_info(anonymize=anonymize)
    findings = report.actionable_findings if hide_noise else report.findings
    yes_no = translator.t("report.yes") if anonymize else translator.t("report.no")
    ext_tag = _external_tag(translator)

    lines = [
        f"# {translator.t('report.title')}",
        "",
        f"- **{translator.t('report.generated')}:** {report.generated_at.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Version:** {APP_NAME} v{APP_VERSION} by [{APP_AUTHOR}]({APP_AUTHOR_URL})",
        f"- **{translator.t('report.developer')}:** [{APP_AUTHOR}]({APP_AUTHOR_URL})",
        f"- **{translator.t('report.anonymized')}:** {yes_no}",
        f"- **Window:** {report.days} {translator.t('toolbar.days_suffix')}",
        f"- **{translator.t('kpi.health_score')}:** {report.health_score}/100 ({translator.t('health.' + report.health_status)})",
        "",
        f"## {translator.t('report.system_info')}",
        "",
        "| Key | Value |",
        "| --- | --- |",
        f"| OS | {sys_info['os']} ({sys_info['version']}) |",
        f"| Architecture | {sys_info['architecture']} |",
        f"| Hostname | {sys_info['hostname']} |",
        f"| User | {sys_info['username']} |",
        f"| Admin | {sys_info['admin']} |",
        "",
        f"## {translator.t('report.summary')}",
        "",
        f"- **{translator.t('kpi.critical_bsod')}:** {len(report.dump_findings)} minidump(s), {report.critical_event_count} critical event(s)",
        f"- **{translator.t('kpi.actionable')}:** {len(report.actionable_findings)} group(s) ({report.noise_event_count} noise filtered)",
        f"- **{translator.t('kpi.updates')}:** {len(report.hotfixes)} update(s), {report.correlated_count} correlated issue(s)",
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
                f"{translator.t('inc.hardware')}: `{inc.affected_hardware}` | "
                f"{translator.t('inc.related_events')}: {inc.related_event_count} | "
                f"{translator.t('inc.confidence')}: {translator.t('inc.conf_' + inc.confidence)} | "
                f"{translator.t('inc.status_' + inc.status)}"
            )
            inc_note_key = f"inc:{inc.incident_id}"
            if inc_note_key in notes and notes[inc_note_key].strip():
                lines.append(f"  - **{translator.t('report.ai_note')}:** {_maybe_anon(notes[inc_note_key].strip(), anonymize)}")
        lines.append("")
    if "sys:advisor" in notes and notes["sys:advisor"].strip():
        lines.append(f"## {translator.t('report.ai_advisor')}")
        lines.append("")
        lines.append(_maybe_anon(notes["sys:advisor"].strip(), anonymize))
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
                f"- **Source:** `{f.group.provider}` | **Event ID:** `{f.group.event_id}` | "
                f"**Log:** `{f.group.log_name}` | **Count:** {f.group.count} | "
                f"**Last Seen:** {f.group.last_seen.strftime('%Y-%m-%d %H:%M')}"
            )
            if f.detected_drivers:
                lines.append(f"- **{translator.t('inspector.drivers')}:** `{', '.join(f.detected_drivers)}`")
            if f.correlations:
                for c in f.correlations:
                    lines.append(
                        f"- **{translator.t('inspector.correlation_title')}:** "
                        + translator.t(
                            "inspector.correlation_body",
                            hours=c.hours_after,
                            kb=c.hotfix.hotfix_id,
                            desc=c.hotfix.description,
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
            msg = _maybe_anon(msg_tx, anonymize)
            if msg:
                lines.append("")
                lines.append("```text")
                lines.append(msg[:1200])
                lines.append("```")
            if f.finding_id in notes and notes[f.finding_id].strip():
                lines.append("")
                lines.append(f"**{translator.t('report.ai_note')}:**")
                lines.append(_maybe_anon(notes[f.finding_id].strip(), anonymize))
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
            lines.append(f"### {tag}`{d.filename}` — {d.bugcheck_code} ({d.bugcheck_name})")
            lines.append(
                f"- **Date:** {d.timestamp.strftime('%Y-%m-%d %H:%M')} | "
                f"**Format:** {d.dump_format} | **Arch:** {d.architecture} | "
                f"**Size:** {format_bytes(d.size_bytes)}"
            )
            lines.append(f"- **{translator.t('col.driver')}:** `{d.suspected_driver or 'Unknown'}`")
            if df.kb_entry:
                lines.append("")
                lines.append(str(translator.pick(df.kb_entry.get("summary", ""))))
            if d.windbg_output.strip():
                lines.append("")
                lines.append("**WinDbg (`!analyze -v`):**")
                lines.append("```text")
                lines.append(_maybe_anon(d.windbg_output.strip()[:2000], anonymize))
                lines.append("```")
            if df.finding_id in notes and notes[df.finding_id].strip():
                lines.append("")
                lines.append(f"**{translator.t('report.ai_note')}:**")
                lines.append(_maybe_anon(notes[df.finding_id].strip(), anonymize))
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
            dt = hf.installed_on.strftime("%Y-%m-%d") if hf.installed_on else "N/A"
            lines.append(f"| {hf.hotfix_id} | {translate_update_title(hf.description, translator.language)} | {dt} |")

    if report.driver_scan and (report.driver_scan.gpus or report.driver_scan.drivers):
        lines.append("")
        lines.append(f"## {translator.t('drv.gpu_section')}")
        lines.append("")
        for g in report.driver_scan.gpus:
            dt = g.driver_date.strftime("%Y-%m-%d") if g.driver_date else "N/A"
            lines.append(
                f"- **{g.name}** ({g.vendor}) — `{g.friendly_version}` | {dt} | "
                f"{translator.t('drv.crashes')}: {g.crash_count} | {translator.t('drv.gpu_state_' + g.health_state)}"
            )

    if report.hardware_scan:
        hw = report.hardware_scan
        s = hw.system
        lines.append("")
        lines.append(f"## {translator.t('report.hardware_section')}")
        lines.append("")
        cpu_txt = f"{s.cpu_name} ({s.cpu_cores}C/{s.cpu_logical or s.cpu_cores}T)" if s.cpu_cores else s.cpu_name
        lines.append(f"- **{translator.t('hw.cpu')}:** {cpu_txt}")
        if s.ram_total_bytes > 0:
            ram_txt = format_bytes(s.ram_total_bytes)
            if s.ram_speed_mhz:
                ram_txt += f" ({s.ram_sticks}x, {s.ram_speed_mhz} MHz)"
            lines.append(f"- **{translator.t('hw.ram')}:** {ram_txt}")
        if s.board_manufacturer or s.board_product:
            lines.append(f"- **{translator.t('hw.board')}:** {s.board_manufacturer} {s.board_product}".strip())
        if s.bios_version or s.bios_date:
            bdt = s.bios_date.strftime("%Y-%m-%d") if s.bios_date else "N/A"
            lines.append(f"- **{translator.t('hw.bios')}:** {s.bios_version or 'N/A'} ({bdt})")
        if hw.disks:
            lines.append("")
            lines.append(f"### {translator.t('report.disks_section')}")
            lines.append("")
            lines.append(
                f"| {translator.t('hw.col_disk')} | {translator.t('hw.col_type')} | "
                f"{translator.t('hw.col_size')} | {translator.t('hw.col_health')} | "
                f"{translator.t('hw.col_temp')} | {translator.t('hw.col_wear')} | "
                f"{translator.t('hw.col_written')} | {translator.t('hw.col_errors')} |"
            )
            lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
            for dk in hw.disks:
                temp_s = f"{dk.temperature_c}°C" if dk.temperature_c is not None else "—"
                wear_s = f"{dk.wear_pct}%" if dk.wear_pct is not None else "—"
                written_s = format_disk_tbw(dk.data_written_bytes)
                err_s = f"{dk.read_errors or 0}R/{dk.write_errors or 0}W" if (dk.read_errors is not None or dk.write_errors is not None) else "—"
                lines.append(
                    f"| {dk.friendly_name} | {dk.media_type} | {format_bytes(dk.size_bytes)} | "
                    f"{translator.t('hw.status_' + dk.health_status)} | {temp_s} | {wear_s} | {written_s} | {err_s} |"
                )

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
            app_lbl = f"{c.app_name} {translator.t('wer.shell_tag')}" if c.is_system_shell else c.app_name
            lines.append(
                f"| `{app_lbl}` | `{c.faulting_module}` | `{c.exception_code or '—'}` | "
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
    sys_info = get_system_info(anonymize=anonymize)
    findings = report.actionable_findings if hide_noise else report.findings
    yes_no = translator.t("report.yes") if anonymize else translator.t("report.no")
    ext_tag = _external_tag(translator)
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
                f"<div>&#9888; {esc(translator.t('inspector.correlation_body', hours=c.hours_after, kb=c.hotfix.hotfix_id, desc=c.hotfix.description))}</div>"
                for c in f.correlations
            )
            corr_html = f'<div class="alert">{items}</div>'

        drivers_html = ""
        if f.detected_drivers:
            pills = "".join(f'<span class="pill">{esc(d)}</span>' for d in f.detected_drivers)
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
        msg = _maybe_anon(msg_tx, anonymize)
        raw_html = f"<pre>{esc(msg[:1200])}</pre>" if msg else ""
        ai_html = ""
        if f.finding_id in notes and notes[f.finding_id].strip():
            ai_html = (
                f'<div class="ai-box"><strong>{esc(translator.t("report.ai_note"))}:</strong>'
                f'<p>{esc(_maybe_anon(notes[f.finding_id].strip(), anonymize))}</p></div>'
            )

        finding_cards.append(
            f'<div class="card">'
            f'<div class="card-head"><span class="badge" style="background:{color}">{esc(sev_label)}</span>'
            f'<h3>{esc(title)}</h3></div>'
            f'<div class="meta">Provider: <code>{esc(f.group.provider)}</code> &bull; '
            f'Event ID: <code>{f.group.event_id}</code> &bull; '
            f'Log: <code>{esc(f.group.log_name)}</code> &bull; '
            f'Count: <strong>{f.group.count}</strong> &bull; '
            f'Last Seen: {f.group.last_seen.strftime("%Y-%m-%d %H:%M")}</div>'
            f"{corr_html}{drivers_html}{kb_html}{ai_html}{raw_html}</div>"
        )

    dump_rows: list[str] = []
    dump_notes_html: list[str] = []
    for df in report.dump_findings:
        d = df.dump
        ext_badge = f' <span class="ext-pill">{esc(ext_tag)}</span>' if df.is_external else ""
        lkr_badge = f' <span class="ext-pill">{esc(_lkr_tag(translator))}</span>' if df.is_live_kernel else ""
        dump_rows.append(
            f"<tr><td><code>{esc(d.filename)}</code>{ext_badge}{lkr_badge}</td>"
            f"<td>{d.timestamp.strftime('%Y-%m-%d %H:%M')}</td>"
            f"<td><code>{esc(d.bugcheck_code)}</code> {esc(d.bugcheck_name)}</td>"
            f"<td><code>{esc(d.suspected_driver or 'Unknown')}</code></td>"
            f"<td>{esc(d.dump_format)}</td>"
            f"<td>{esc(format_bytes(d.size_bytes))}</td></tr>"
        )
        if df.finding_id in notes and notes[df.finding_id].strip():
            dump_notes_html.append(
                f'<div class="ai-box"><strong>{esc(translator.t("report.ai_note"))} — {esc(d.filename)}:</strong>'
                f'<p>{esc(_maybe_anon(notes[df.finding_id].strip(), anonymize))}</p></div>'
            )

    hf_rows = "".join(
        f"<tr><td><code>{esc(h.hotfix_id)}</code></td>"
        f"<td>{esc(translate_update_title(h.description, translator.language))}</td>"
        f"<td>{h.installed_on.strftime('%Y-%m-%d') if h.installed_on else 'N/A'}</td></tr>"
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
            f"<td>{esc(i.affected_hardware)}</td>"
            f"<td>{i.related_event_count}</td>"
            f"<td>{esc(translator.t('inc.conf_' + i.confidence))}</td>"
            f"<td>{esc(translator.t('inc.status_' + i.status))}</td></tr>"
            for i in report.incidents
        )
        inc_ai_blocks = "".join(
            f'<div class="ai-box"><strong>{esc(translator.t("report.ai_note"))} — {esc(str(translator.pick(i.title)))}:</strong>'
            f'<p>{esc(_maybe_anon(notes[f"inc:{i.incident_id}"].strip(), anonymize))}</p></div>'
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
            f'<div class="ai-box">{esc(_maybe_anon(notes["sys:advisor"].strip(), anonymize))}</div>'
        )
    hw_html = ""
    if report.hardware_scan:
        hw = report.hardware_scan
        s = hw.system
        cpu_txt = f"{s.cpu_name} ({s.cpu_cores}C/{s.cpu_logical or s.cpu_cores}T)" if s.cpu_cores else s.cpu_name
        ram_txt = format_bytes(s.ram_total_bytes) if s.ram_total_bytes > 0 else "—"
        if s.ram_total_bytes > 0 and s.ram_speed_mhz:
            ram_txt += f" ({s.ram_sticks}x, {s.ram_speed_mhz} MHz)"
        board_txt = f"{s.board_manufacturer} {s.board_product}".strip() or "—"
        bios_txt = f"{s.bios_version or 'N/A'} ({s.bios_date.strftime('%Y-%m-%d') if s.bios_date else 'N/A'})"
        disk_tbl = ""
        if hw.disks:
            d_rows = "".join(
                f"<tr><td>{esc(dk.friendly_name)}</td><td>{esc(dk.media_type)}</td>"
                f"<td>{esc(format_bytes(dk.size_bytes))}</td>"
                f"<td>{esc(translator.t('hw.status_' + dk.health_status))}</td>"
                f"<td>{f'{dk.temperature_c}°C' if dk.temperature_c is not None else '—'}</td>"
                f"<td>{f'{dk.wear_pct}%' if dk.wear_pct is not None else '—'}</td>"
                f"<td>{esc(format_disk_tbw(dk.data_written_bytes))}</td>"
                f"<td>{f'{dk.read_errors or 0}R/{dk.write_errors or 0}W' if (dk.read_errors is not None or dk.write_errors is not None) else '—'}</td></tr>"
                for dk in hw.disks
            )
            disk_tbl = (
                f"<h3>{esc(translator.t('report.disks_section'))}</h3>"
                f"<table><tr><th>{esc(translator.t('hw.col_disk'))}</th><th>{esc(translator.t('hw.col_type'))}</th>"
                f"<th>{esc(translator.t('hw.col_size'))}</th><th>{esc(translator.t('hw.col_health'))}</th>"
                f"<th>{esc(translator.t('hw.col_temp'))}</th><th>{esc(translator.t('hw.col_wear'))}</th>"
                f"<th>{esc(translator.t('hw.col_written'))}</th>"
                f"<th>{esc(translator.t('hw.col_errors'))}</th></tr>{d_rows}</table>"
            )
        hw_html = (
            f"<h2>{esc(translator.t('report.hardware_section'))}</h2>"
            f"<table><tr><th>{esc(translator.t('hw.cpu'))}</th><td>{esc(cpu_txt)}</td>"
            f"<th>{esc(translator.t('hw.ram'))}</th><td>{esc(ram_txt)}</td></tr>"
            f"<tr><th>{esc(translator.t('hw.board'))}</th><td>{esc(board_txt)}</td>"
            f"<th>{esc(translator.t('hw.bios'))}</th><td>{esc(bios_txt)}</td></tr></table>{disk_tbl}"
        )
    gpu_html = ""
    if report.driver_scan and report.driver_scan.gpus:
        g_rows = "".join(
            f"<tr><td><strong>{esc(g.name)}</strong></td>"
            f"<td>{esc(g.vendor)}</td>"
            f"<td><code>{esc(g.friendly_version)}</code></td>"
            f"<td>{g.driver_date.strftime('%Y-%m-%d') if g.driver_date else 'N/A'}</td>"
            f"<td>{g.crash_count}</td>"
            f"<td>{esc(translator.t('drv.gpu_state_' + g.health_state))}</td></tr>"
            for g in report.driver_scan.gpus
        )
        gpu_html = (
            f"<h2>{esc(translator.t('drv.gpu_section'))}</h2>"
            f"<table><tr><th>{esc(translator.t('drv.col_device'))}</th><th>Vendor</th>"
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
  .wrap {{ max-width: 1080px; margin: 0 auto; }}
  .brand-header {{ display: flex; align-items: center; gap: 14px; margin-bottom: 20px; }}
  .brand-logo {{ width: 48px; height: 48px; border-radius: 12px; display: block; flex-shrink: 0; }}
  h1 {{ margin: 0 0 4px 0; font-size: 26px; color: #f8fafc; }}
  h2 {{ margin: 28px 0 12px 0; font-size: 18px; color: #38bdf8; border-bottom: 1px solid #334155; padding-bottom: 6px; }}
  h3 {{ margin: 0; font-size: 16px; color: #f8fafc; }}
  h4 {{ margin: 8px 0 4px 0; font-size: 13px; color: #94a3b8; text-transform: uppercase; }}
  .sub {{ color: #94a3b8; font-size: 13px; margin-bottom: 20px; }}
  .kpi-row {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 24px; }}
  .kpi {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px 16px; }}
  .kpi-label {{ font-size: 12px; color: #94a3b8; }}
  .kpi-val {{ font-size: 24px; font-weight: 700; margin-top: 4px; color: #f8fafc; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px 18px; margin-bottom: 14px; }}
  .card-head {{ display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }}
  .badge {{ font-size: 11px; font-weight: 700; color: #fff; padding: 3px 8px; border-radius: 6px; }}
  .ext-pill {{ font-size: 10px; font-weight: 700; color: #c4b5fd; background: rgba(139, 92, 246, 0.22); border: 1px solid #8b5cf6; border-radius: 4px; padding: 1px 5px; margin-left: 4px; }}
  .meta {{ font-size: 12px; color: #94a3b8; margin-bottom: 8px; }}
  .pill {{ display: inline-block; background: #0f172a; border: 1px solid #475569; border-radius: 5px; padding: 1px 6px; margin-right: 4px; font-family: Consolas, monospace; font-size: 11px; color: #7dd3fc; }}
  .alert {{ background: rgba(245, 158, 11, 0.14); border-left: 3px solid #f59e0b; padding: 8px 12px; border-radius: 4px; margin: 8px 0; font-size: 13px; color: #fde68a; }}
  .ai-box {{ background: rgba(56, 189, 248, 0.12); border-left: 3px solid #38bdf8; padding: 8px 12px; border-radius: 4px; margin: 8px 0; font-size: 13px; white-space: pre-wrap; }}
  .grid2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }}
  ul, ol {{ margin: 4px 0 8px 18px; padding: 0; font-size: 13px; }}
  pre {{ background: #0b1120; border: 1px solid #334155; border-radius: 6px; padding: 10px; font-family: Consolas, monospace; font-size: 11px; overflow-x: auto; white-space: pre-wrap; color: #cbd5e1; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border: 1px solid #334155; border-radius: 8px; overflow: hidden; font-size: 13px; }}
  th, td {{ padding: 9px 12px; border-bottom: 1px solid #334155; text-align: left; }}
  th {{ background: #0f172a; color: #94a3b8; font-weight: 600; }}
  code {{ font-family: Consolas, monospace; font-size: 12px; color: #7dd3fc; }}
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
        {esc(translator.t('report.anonymized'))}: {esc(yes_no)} &bull;
        {esc(APP_NAME)} v{APP_VERSION} by <a href="{APP_AUTHOR_URL}" style="color:#38bdf8;text-decoration:none">{esc(APP_AUTHOR)}</a>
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
    <tr><th>OS</th><td>{esc(sys_info['os'])} ({esc(sys_info['version'])})</td><th>Architecture</th><td>{esc(sys_info['architecture'])}</td></tr>
    <tr><th>Hostname</th><td>{esc(sys_info['hostname'])}</td><th>User</th><td>{esc(sys_info['username'])}</td></tr>
  </table>
  <h2>{esc(translator.t('report.findings'))}</h2>
  {"".join(finding_cards) if finding_cards else f'<div class="card">{esc(translator.t("overview.no_issues"))}</div>'}
  <h2>{esc(translator.t('report.bsod_section'))}</h2>
  {"<table><tr><th>File</th><th>Date</th><th>Stop Code</th><th>Driver</th><th>Format</th><th>Size</th></tr>" + "".join(dump_rows) + "</table>" + "".join(dump_notes_html) if dump_rows else f'<div class="card">{esc(translator.t("dumps.empty"))}</div>'}
  <h2>{esc(translator.t('report.updates_section'))}</h2>
  {"<table><tr><th>KB ID</th><th>Description</th><th>Installed On</th></tr>" + hf_rows + "</table>" if hf_rows else f'<div class="card">{esc(translator.t("overview.no_updates"))}</div>'}
  {"" if not getattr(report, "app_crashes", None) else f"<h2>{esc(translator.t('report.wer_section'))}</h2><table><tr><th>{esc(translator.t('wer.col_app'))}</th><th>{esc(translator.t('wer.col_module'))}</th><th>{esc(translator.t('wer.col_code'))}</th><th>{esc(translator.t('wer.col_count'))}</th><th>{esc(translator.t('wer.col_last_seen'))}</th></tr>" + "".join(f"<tr><td><code>{esc(c.app_name)}</code>{' ' + esc(translator.t('wer.shell_tag')) if c.is_system_shell else ''}</td><td><code>{esc(c.faulting_module)}</code></td><td><code>{esc(c.exception_code or '—')}</code></td><td>{c.crash_count}</td><td>{c.last_seen.strftime('%Y-%m-%d %H:%M')}</td></tr>" for c in report.app_crashes) + "</table>"}
  <div class="footer">{esc(translator.t('report.footer'))} &bull; {esc(APP_NAME)} v{APP_VERSION} &bull; <a href="{APP_AUTHOR_URL}" style="color:#38bdf8;text-decoration:none">{esc(translator.t('app.developer', author=APP_AUTHOR))}</a></div>
</div>
</body>
</html>"""


def generate_pdf_html_report(
    report: AnalysisReport,
    translator: Translator,
    anonymize: bool = True,
    hide_noise: bool = True,
    ai_notes: Mapping[str, str] | None = None,
) -> str:
    """Build print-friendly HTML4/CSS2.1 markup compatible with Qt QTextDocument (no Grid/Flexbox)."""
    notes = ai_notes or {}
    sys_info = get_system_info(anonymize=anonymize)
    findings = report.actionable_findings if hide_noise else report.findings
    yes_no = translator.t("report.yes") if anonymize else translator.t("report.no")
    ext_tag = _external_tag(translator)
    esc = html.escape

    badge_colors = {
        "critical": "#dc2626",
        "high": "#ea580c",
        "medium": "#ca8a04",
        "low": "#0284c7",
    }
    health_color = "#15803d" if report.health_score >= 80 else ("#b45309" if report.health_score >= 55 else "#dc2626")
    pdf_cat_colors = {"healthy": "#15803d", "attention": "#b45309", "critical": "#dc2626"}
    pdf_cat_html = ""
    if report.category_scores:
        p_rows = "".join(
            f'<tr>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{esc(translator.t("health.cat_" + cat.key))}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;font-weight:bold;color:{pdf_cat_colors.get(cat.status, "#475569")};">{cat.score}/100</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{esc(translator.t("health." + cat.status))}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{cat.issue_count}</td>'
            f'</tr>'
            for cat in report.category_scores
        )
        pdf_cat_html = (
            f'<h2 style="font-size:11pt;color:#4f46e5;border-bottom:1px solid #cbd5e1;padding-bottom:3px;margin:10px 0 6px 0;">{esc(translator.t("report.health_breakdown"))}</h2>'
            f'<table width="100%" cellspacing="0" cellpadding="5" style="border:1px solid #cbd5e1;margin-bottom:10px;">'
            f'<tr style="background:#f1f5f9;font-size:8pt;color:#334155;">'
            f'<th align="left">{esc(translator.t("report.category"))}</th>'
            f'<th align="left">{esc(translator.t("report.score"))}</th>'
            f'<th align="left">{esc(translator.t("report.status"))}</th>'
            f'<th align="left">{esc(translator.t("report.issues"))}</th>'
            f'</tr>{p_rows}</table>'
        )
    pdf_inc_html = ""
    if report.incidents:
        ir = "".join(
            f'<tr>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;"><b>{esc(str(translator.pick(i.title)))}</b></td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{esc(i.affected_hardware)}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{i.related_event_count}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{esc(translator.t("inc.conf_" + i.confidence))}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{esc(translator.t("inc.status_" + i.status))}</td>'
            f'</tr>'
            for i in report.incidents
        )
        pdf_inc_ai = "".join(
            f'<table width="100%" cellspacing="0" cellpadding="5" style="background:#eef2ff;border-left:3px solid #4f46e5;margin:4px 0;">'
            f'<tr><td style="font-size:8pt;color:#1e1b4b;"><b>{esc(translator.t("report.ai_note"))} — {esc(str(translator.pick(i.title)))}:</b><br/>'
            f'{esc(_maybe_anon(notes[f"inc:{i.incident_id}"].strip(), anonymize)).replace(chr(10), "<br/>")}</td></tr></table>'
            for i in report.incidents
            if f"inc:{i.incident_id}" in notes and notes[f"inc:{i.incident_id}"].strip()
        )
        pdf_inc_html = (
            f'<h2 style="font-size:11pt;color:#4f46e5;border-bottom:1px solid #cbd5e1;padding-bottom:3px;margin:10px 0 6px 0;">{esc(translator.t("inc.section_title"))}</h2>'
            f'<table width="100%" cellspacing="0" cellpadding="5" style="border:1px solid #cbd5e1;margin-bottom:10px;">'
            f'<tr style="background:#f1f5f9;font-size:8pt;color:#334155;">'
            f'<th align="left">{esc(translator.t("col.title"))}</th>'
            f'<th align="left">{esc(translator.t("inc.hardware"))}</th>'
            f'<th align="left">{esc(translator.t("inc.related_events"))}</th>'
            f'<th align="left">{esc(translator.t("inc.confidence"))}</th>'
            f'<th align="left">{esc(translator.t("report.status"))}</th>'
            f'</tr>{ir}</table>{pdf_inc_ai}'
        )
    pdf_advisor_html = ""
    if "sys:advisor" in notes and notes["sys:advisor"].strip():
        adv_txt = esc(_maybe_anon(notes["sys:advisor"].strip(), anonymize)).replace("\n", "<br/>")
        pdf_advisor_html = (
            f'<h2 style="font-size:11pt;color:#4f46e5;border-bottom:1px solid #cbd5e1;padding-bottom:3px;margin:10px 0 6px 0;">{esc(translator.t("report.ai_advisor"))}</h2>'
            f'<table width="100%" cellspacing="0" cellpadding="6" style="background:#eef2ff;border-left:3px solid #4f46e5;margin-bottom:10px;">'
            f'<tr><td style="font-size:8.5pt;color:#1e1b4b;">{adv_txt}</td></tr></table>'
        )
    pdf_hw_html = ""
    if report.hardware_scan:
        hw = report.hardware_scan
        s = hw.system
        cpu_txt = f"{s.cpu_name} ({s.cpu_cores}C/{s.cpu_logical or s.cpu_cores}T)" if s.cpu_cores else s.cpu_name
        ram_txt = format_bytes(s.ram_total_bytes) if s.ram_total_bytes > 0 else "—"
        if s.ram_total_bytes > 0 and s.ram_speed_mhz:
            ram_txt += f" ({s.ram_sticks}x, {s.ram_speed_mhz} MHz)"
        board_txt = f"{s.board_manufacturer} {s.board_product}".strip() or "—"
        bios_txt = f"{s.bios_version or 'N/A'} ({s.bios_date.strftime('%Y-%m-%d') if s.bios_date else 'N/A'})"
        pdf_disk_tbl = ""
        if hw.disks:
            dr_html = "".join(
                f'<tr>'
                f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{esc(dk.friendly_name)}</td>'
                f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{esc(dk.media_type)}</td>'
                f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{esc(format_bytes(dk.size_bytes))}</td>'
                f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{esc(translator.t("hw.status_" + dk.health_status))}</td>'
                f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{f"{dk.temperature_c}°C" if dk.temperature_c is not None else "—"}</td>'
                f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{f"{dk.wear_pct}%" if dk.wear_pct is not None else "—"}</td>'
                f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{esc(format_disk_tbw(dk.data_written_bytes))}</td>'
                f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{f"{dk.read_errors or 0}R/{dk.write_errors or 0}W" if (dk.read_errors is not None or dk.write_errors is not None) else "—"}</td>'
                f'</tr>'
                for dk in hw.disks
            )
            pdf_disk_tbl = (
                f'<table width="100%" cellspacing="0" cellpadding="5" style="border:1px solid #cbd5e1;margin-bottom:10px;">'
                f'<tr style="background:#f1f5f9;font-size:8pt;color:#334155;">'
                f'<th align="left">{esc(translator.t("hw.col_disk"))}</th>'
                f'<th align="left">{esc(translator.t("hw.col_type"))}</th>'
                f'<th align="left">{esc(translator.t("hw.col_size"))}</th>'
                f'<th align="left">{esc(translator.t("hw.col_health"))}</th>'
                f'<th align="left">{esc(translator.t("hw.col_temp"))}</th>'
                f'<th align="left">{esc(translator.t("hw.col_wear"))}</th>'
                f'<th align="left">{esc(translator.t("hw.col_written"))}</th>'
                f'<th align="left">{esc(translator.t("hw.col_errors"))}</th>'
                f'</tr>{dr_html}</table>'
            )
        pdf_hw_html = (
            f'<h2 style="font-size:11pt;color:#4f46e5;border-bottom:1px solid #cbd5e1;padding-bottom:3px;margin:10px 0 6px 0;">{esc(translator.t("report.hardware_section"))}</h2>'
            f'<table width="100%" cellspacing="0" cellpadding="5" style="border:1px solid #cbd5e1;margin-bottom:8px;font-size:8pt;">'
            f'<tr style="background:#f8fafc;"><th align="left" width="16%">{esc(translator.t("hw.cpu"))}</th><td width="34%">{esc(cpu_txt)}</td>'
            f'<th align="left" width="16%">{esc(translator.t("hw.ram"))}</th><td width="34%">{esc(ram_txt)}</td></tr>'
            f'<tr><th align="left">{esc(translator.t("hw.board"))}</th><td>{esc(board_txt)}</td>'
            f'<th align="left">{esc(translator.t("hw.bios"))}</th><td>{esc(bios_txt)}</td></tr></table>{pdf_disk_tbl}'
        )
    pdf_gpu_html = ""
    if report.driver_scan and report.driver_scan.gpus:
        gr = "".join(
            f'<tr>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;"><b>{esc(g.name)}</b></td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;"><code>{esc(g.friendly_version)}</code></td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{g.driver_date.strftime("%Y-%m-%d") if g.driver_date else "N/A"}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{g.crash_count}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{esc(translator.t("drv.gpu_state_" + g.health_state))}</td>'
            f'</tr>'
            for g in report.driver_scan.gpus
        )
        pdf_gpu_html = (
            f'<h2 style="font-size:11pt;color:#4f46e5;border-bottom:1px solid #cbd5e1;padding-bottom:3px;margin:10px 0 6px 0;">{esc(translator.t("drv.gpu_section"))}</h2>'
            f'<table width="100%" cellspacing="0" cellpadding="5" style="border:1px solid #cbd5e1;margin-bottom:10px;">'
            f'<tr style="background:#f1f5f9;font-size:8pt;color:#334155;">'
            f'<th align="left">{esc(translator.t("drv.col_device"))}</th>'
            f'<th align="left">{esc(translator.t("drv.version"))}</th>'
            f'<th align="left">{esc(translator.t("col.date"))}</th>'
            f'<th align="left">{esc(translator.t("drv.crashes"))}</th>'
            f'<th align="left">{esc(translator.t("report.status"))}</th>'
            f'</tr>{gr}</table>'
        )

    finding_blocks: list[str] = []
    for f in findings:
        color = badge_colors.get(f.severity, "#475569")
        title = _finding_title(f, translator)
        sev_label = translator.t(f"sev.{f.severity}").upper()

        parts: list[str] = [
            f'<table width="100%" cellspacing="0" cellpadding="6" style="border:1px solid #cbd5e1;background:#ffffff;margin-bottom:10px;">',
            f'<tr><td style="background:#f8fafc;border-bottom:1px solid #e2e8f0;">'
            f'<span style="color:{color};font-weight:bold;font-size:8.5pt;">[{esc(sev_label)}]</span> '
            f'<span style="color:#0f172a;font-weight:bold;font-size:10pt;">{esc(title)}</span><br/>'
            f'<span style="color:#475569;font-size:8pt;">'
            f'Provider: <code>{esc(f.group.provider)}</code> &bull; '
            f'Event ID: <code>{f.group.event_id}</code> &bull; '
            f'Log: <code>{esc(f.group.log_name)}</code> &bull; '
            f'Count: <b>{f.group.count}</b> &bull; '
            f'Last Seen: {f.group.last_seen.strftime("%Y-%m-%d %H:%M")}'
            f"</span></td></tr>",
            '<tr><td style="padding:7px 9px;font-size:8.5pt;color:#1e293b;">',
        ]

        if f.correlations:
            corr_lines = "<br/>".join(
                f"&#9888; {esc(translator.t('inspector.correlation_body', hours=c.hours_after, kb=c.hotfix.hotfix_id, desc=c.hotfix.description))}"
                for c in f.correlations
            )
            parts.append(
                f'<table width="100%" cellspacing="0" cellpadding="5" style="background:#fef3c7;border-left:3px solid #d97706;margin-bottom:6px;">'
                f'<tr><td style="color:#92400e;font-size:8pt;">{corr_lines}</td></tr></table>'
            )

        if f.detected_drivers:
            drv = ", ".join(esc(d) for d in f.detected_drivers)
            parts.append(
                f'<p style="margin:2px 0 5px 0;font-size:8pt;color:#334155;">'
                f'<b>{esc(translator.t("inspector.drivers"))}:</b> <code>{drv}</code></p>'
            )

        if f.kb_entry:
            summary = esc(str(translator.pick(f.kb_entry.get("summary", ""))))
            causes = translator.pick(f.kb_entry.get("causes", []))
            fixes = translator.pick(f.kb_entry.get("fixes", []))
            parts.append(f'<p style="margin:3px 0 6px 0;">{summary}</p>')
            if causes or fixes:
                c_html = "".join(f"<li>{esc(str(c))}</li>" for c in causes) if causes else "<li>&mdash;</li>"
                x_html = "".join(f"<li>{esc(str(x))}</li>" for x in fixes) if fixes else "<li>&mdash;</li>"
                parts.append(
                    f'<table width="100%" cellspacing="0" cellpadding="4" style="margin-bottom:5px;">'
                    f'<tr>'
                    f'<td width="50%" valign="top" style="font-size:8pt;"><b>{esc(translator.t("inspector.causes"))}</b><ul style="margin:3px 0 0 14px;">{c_html}</ul></td>'
                    f'<td width="50%" valign="top" style="font-size:8pt;"><b>{esc(translator.t("inspector.fixes"))}</b><ol style="margin:3px 0 0 14px;">{x_html}</ol></td>'
                    f'</tr></table>'
                )

        if f.finding_id in notes and notes[f.finding_id].strip():
            ai_txt = esc(_maybe_anon(notes[f.finding_id].strip(), anonymize)).replace("\n", "<br/>")
            parts.append(
                f'<table width="100%" cellspacing="0" cellpadding="5" style="background:#eef2ff;border-left:3px solid #4f46e5;margin:5px 0;">'
                f'<tr><td style="font-size:8pt;color:#1e1b4b;"><b>{esc(translator.t("report.ai_note"))}:</b><br/>{ai_txt}</td></tr></table>'
            )

        raw_msg = f.group.sample_message.strip()
        msg_tx = translate_event_message(raw_msg, translator.language)[0] if raw_msg else ""
        msg = _maybe_anon(msg_tx, anonymize)
        if msg:
            safe_msg = esc(msg[:900]).replace("\n", "<br/>")
            parts.append(
                f'<table width="100%" cellspacing="0" cellpadding="5" style="background:#f1f5f9;border:1px solid #e2e8f0;margin-top:4px;">'
                f'<tr><td style="font-family:Consolas,monospace;font-size:7pt;color:#334155;">{safe_msg}</td></tr></table>'
            )

        parts.append("</td></tr></table>")
        finding_blocks.append("".join(parts))

    dump_rows_html: list[str] = []
    dump_notes_html: list[str] = []
    for df in report.dump_findings:
        d = df.dump
        ext_txt = f' <span style="color:#6d28d9;font-weight:bold;">{esc(ext_tag)}</span>' if df.is_external else ""
        lkr_txt = f' <span style="color:#0369a1;font-weight:bold;">{esc(_lkr_tag(translator))}</span>' if df.is_live_kernel else ""
        dump_rows_html.append(
            f'<tr>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;"><code>{esc(d.filename)}</code>{ext_txt}{lkr_txt}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{d.timestamp.strftime("%Y-%m-%d %H:%M")}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;"><code>{esc(d.bugcheck_code)}</code> {esc(d.bugcheck_name)}</td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;"><code>{esc(d.suspected_driver or "Unknown")}</code></td>'
            f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{esc(format_bytes(d.size_bytes))}</td>'
            f'</tr>'
        )
        if d.windbg_output.strip():
            wtxt = esc(_maybe_anon(d.windbg_output.strip()[:1400], anonymize)).replace("\n", "<br/>")
            dump_notes_html.append(
                f'<table width="100%" cellspacing="0" cellpadding="5" style="background:#f1f5f9;border:1px solid #cbd5e1;margin:6px 0;">'
                f'<tr><td style="font-family:Consolas,monospace;font-size:7pt;color:#0f172a;"><b>WinDbg (!analyze -v) — {esc(d.filename)}:</b><br/>{wtxt}</td></tr></table>'
            )
        if df.finding_id in notes and notes[df.finding_id].strip():
            ai_txt = esc(_maybe_anon(notes[df.finding_id].strip(), anonymize)).replace("\n", "<br/>")
            dump_notes_html.append(
                f'<table width="100%" cellspacing="0" cellpadding="5" style="background:#eef2ff;border-left:3px solid #4f46e5;margin:6px 0;">'
                f'<tr><td style="font-size:8pt;color:#1e1b4b;"><b>{esc(translator.t("report.ai_note"))} — {esc(d.filename)}:</b><br/>{ai_txt}</td></tr></table>'
            )

    hf_rows_html = "".join(
        f'<tr>'
        f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;"><code>{esc(h.hotfix_id)}</code></td>'
        f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{esc(translate_update_title(h.description, translator.language))}</td>'
        f'<td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{h.installed_on.strftime("%Y-%m-%d") if h.installed_on else "N/A"}</td>'
        f'</tr>'
        for h in report.hotfixes
    )

    logo_uri = _get_logo_data_uri(96)
    logo_td = (
        f'<td width="48" valign="middle" style="padding-bottom:8px;padding-right:10px;">'
        f'<img src="{logo_uri}" width="38" height="38" /></td>'
        if logo_uri
        else ""
    )

    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>{esc(translator.t('report.title'))}</title>
</head>
<body style="font-family:'Segoe UI',sans-serif;color:#0f172a;background:#ffffff;">
<table width="100%" cellspacing="0" cellpadding="0" style="border-bottom:2px solid #4f46e5;margin-bottom:12px;">
  <tr>
    {logo_td}
    <td valign="middle" style="padding-bottom:8px;">
      <span style="font-size:16pt;font-weight:bold;color:#0f172a;">{esc(translator.t('report.title'))}</span><br/>
      <span style="font-size:8pt;color:#475569;">
        {esc(translator.t('report.generated'))}: {report.generated_at.strftime('%Y-%m-%d %H:%M:%S')} &bull;
        {esc(translator.t('report.anonymized'))}: {esc(yes_no)} &bull;
        Window: {report.days} {esc(translator.t('toolbar.days_suffix'))} &bull;
        {esc(APP_NAME)} v{APP_VERSION} ({esc(APP_AUTHOR)})
      </span>
    </td>
  </tr>
</table>

<table width="100%" cellspacing="6" cellpadding="8" style="margin-bottom:12px;">
  <tr>
    <td width="25%" style="border:1px solid #cbd5e1;background:#f8fafc;">
      <span style="font-size:7.5pt;color:#475569;">{esc(translator.t('kpi.health_score'))}</span><br/>
      <span style="font-size:15pt;font-weight:bold;color:{health_color};">{report.health_score}/100</span>
    </td>
    <td width="25%" style="border:1px solid #cbd5e1;background:#f8fafc;">
      <span style="font-size:7.5pt;color:#475569;">{esc(translator.t('kpi.critical_bsod'))}</span><br/>
      <span style="font-size:15pt;font-weight:bold;color:#0f172a;">{len(report.dump_findings)} / {report.critical_event_count}</span>
    </td>
    <td width="25%" style="border:1px solid #cbd5e1;background:#f8fafc;">
      <span style="font-size:7.5pt;color:#475569;">{esc(translator.t('kpi.actionable'))}</span><br/>
      <span style="font-size:15pt;font-weight:bold;color:#0f172a;">{len(report.actionable_findings)}</span>
    </td>
    <td width="25%" style="border:1px solid #cbd5e1;background:#f8fafc;">
      <span style="font-size:7.5pt;color:#475569;">{esc(translator.t('kpi.updates'))}</span><br/>
      <span style="font-size:15pt;font-weight:bold;color:#0f172a;">{len(report.hotfixes)} ({report.correlated_count})</span>
    </td>
  </tr>
</table>

<h2 style="font-size:11pt;color:#4f46e5;border-bottom:1px solid #cbd5e1;padding-bottom:3px;margin:12px 0 6px 0;">{esc(translator.t('report.system_info'))}</h2>
<table width="100%" cellspacing="0" cellpadding="5" style="border:1px solid #cbd5e1;margin-bottom:12px;font-size:8.5pt;">
  <tr style="background:#f8fafc;">
    <th align="left" width="18%" style="border-bottom:1px solid #e2e8f0;color:#475569;">OS</th>
    <td width="32%" style="border-bottom:1px solid #e2e8f0;">{esc(sys_info['os'])} ({esc(sys_info['version'])})</td>
    <th align="left" width="18%" style="border-bottom:1px solid #e2e8f0;color:#475569;">Architecture</th>
    <td width="32%" style="border-bottom:1px solid #e2e8f0;">{esc(sys_info['architecture'])}</td>
  </tr>
  <tr>
    <th align="left" style="color:#475569;">Hostname</th>
    <td>{esc(sys_info['hostname'])}</td>
    <th align="left" style="color:#475569;">User</th>
    <td>{esc(sys_info['username'])}</td>
  </tr>
</table>
{pdf_cat_html}
{pdf_advisor_html}
{pdf_inc_html}
{pdf_gpu_html}
{pdf_hw_html}

<h2 style="font-size:11pt;color:#4f46e5;border-bottom:1px solid #cbd5e1;padding-bottom:3px;margin:12px 0 6px 0;">{esc(translator.t('report.findings'))}</h2>
{"".join(finding_blocks) if finding_blocks else f'<p style="font-size:8.5pt;color:#475569;">{esc(translator.t("overview.no_issues"))}</p>'}

<h2 style="font-size:11pt;color:#4f46e5;border-bottom:1px solid #cbd5e1;padding-bottom:3px;margin:12px 0 6px 0;">{esc(translator.t('report.bsod_section'))}</h2>
{f'<table width="100%" cellspacing="0" cellpadding="5" style="border:1px solid #cbd5e1;margin-bottom:8px;"><tr style="background:#f1f5f9;font-size:8pt;color:#334155;"><th align="left">File</th><th align="left">Date</th><th align="left">Stop Code</th><th align="left">Driver</th><th align="left">Size</th></tr>{"".join(dump_rows_html)}</table>' + "".join(dump_notes_html) if dump_rows_html else f'<p style="font-size:8.5pt;color:#475569;">{esc(translator.t("dumps.empty"))}</p>'}

<h2 style="font-size:11pt;color:#4f46e5;border-bottom:1px solid #cbd5e1;padding-bottom:3px;margin:12px 0 6px 0;">{esc(translator.t('report.updates_section'))}</h2>
{f'<table width="100%" cellspacing="0" cellpadding="5" style="border:1px solid #cbd5e1;margin-bottom:10px;"><tr style="background:#f1f5f9;font-size:8pt;color:#334155;"><th align="left">KB ID</th><th align="left">Description</th><th align="left">Installed On</th></tr>{hf_rows_html}</table>' if hf_rows_html else f'<p style="font-size:8.5pt;color:#475569;">{esc(translator.t("overview.no_updates"))}</p>'}

{"" if not getattr(report, "app_crashes", None) else f'<h2 style="font-size:11pt;color:#4f46e5;border-bottom:1px solid #cbd5e1;padding-bottom:3px;margin:12px 0 6px 0;">{esc(translator.t("report.wer_section"))}</h2><table width="100%" cellspacing="0" cellpadding="5" style="border:1px solid #cbd5e1;margin-bottom:10px;"><tr style="background:#f1f5f9;font-size:8pt;color:#334155;"><th align="left">{esc(translator.t("wer.col_app"))}</th><th align="left">{esc(translator.t("wer.col_module"))}</th><th align="left">{esc(translator.t("wer.col_code"))}</th><th align="left">{esc(translator.t("wer.col_count"))}</th><th align="left">{esc(translator.t("wer.col_last_seen"))}</th></tr>' + "".join(f'<tr><td style="border-bottom:1px solid #e2e8f0;font-size:8pt;"><code>{esc(c.app_name)}</code>{" " + esc(translator.t("wer.shell_tag")) if c.is_system_shell else ""}</td><td style="border-bottom:1px solid #e2e8f0;font-size:8pt;"><code>{esc(c.faulting_module)}</code></td><td style="border-bottom:1px solid #e2e8f0;font-size:8pt;"><code>{esc(c.exception_code or "—")}</code></td><td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{c.crash_count}</td><td style="border-bottom:1px solid #e2e8f0;font-size:8pt;">{c.last_seen.strftime("%Y-%m-%d %H:%M")}</td></tr>' for c in report.app_crashes) + '</table>'}

<p style="font-size:7.5pt;color:#64748b;text-align:center;margin-top:16px;border-top:1px solid #e2e8f0;padding-top:6px;">
  {esc(translator.t('report.footer'))} &bull; {esc(APP_NAME)} v{APP_VERSION} &bull; {esc(translator.t('app.developer', author=APP_AUTHOR))}
</p>
</body>
</html>"""


def export_pdf_report(
    report: AnalysisReport,
    translator: Translator,
    out_path: str | Path,
    anonymize: bool = True,
    hide_noise: bool = True,
    ai_notes: Mapping[str, str] | None = None,
) -> Path:
    """Render the diagnostic report directly to a vector PDF via PyQt6 QPrinter + QTextDocument."""
    target = Path(out_path)
    pdf_html = generate_pdf_html_report(
        report=report,
        translator=translator,
        anonymize=anonymize,
        hide_noise=hide_noise,
        ai_notes=ai_notes,
    )

    printer = QPrinter(QPrinter.PrinterMode.HighResolution)
    printer.setOutputFormat(QPrinter.OutputFormat.PdfFormat)
    printer.setOutputFileName(str(target))
    printer.setDocName(translator.t("report.title"))
    printer.setCreator(f"{APP_NAME} v{APP_VERSION}")
    layout = QPageLayout(
        QPageSize(QPageSize.PageSizeId.A4),
        QPageLayout.Orientation.Portrait,
        QMarginsF(14.0, 14.0, 14.0, 14.0),
        QPageLayout.Unit.Millimeter,
    )
    printer.setPageLayout(layout)

    doc = QTextDocument()
    doc.setDefaultFont(QFont("Segoe UI", 9))
    logo_img = _get_logo_qimage(152)
    logo_uri = _get_logo_data_uri(96)
    if logo_img is not None and not logo_img.isNull() and logo_uri:
        # Register QImage directly so QPrinter PDF output always renders the logo crisply
        doc.addResource(QTextDocument.ResourceType.ImageResource, QUrl("whycrash-logo.png"), logo_img)
        pdf_html = pdf_html.replace(f'src="{logo_uri}"', 'src="whycrash-logo.png"')
    doc.setHtml(pdf_html)
    doc.print(printer)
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
    """Package anonymized HTML, Markdown, optional PDF, and summary.json into a single .zip."""
    target = Path(out_zip_path)
    html_text = generate_html_report(report, translator, anonymize=anonymize, hide_noise=hide_noise, ai_notes=ai_notes)
    md_text = generate_markdown_report(report, translator, anonymize=anonymize, hide_noise=hide_noise, ai_notes=ai_notes)

    sys_info = get_system_info(anonymize=anonymize)
    snap = build_snapshot(report, label="support-bundle", is_baseline=False)
    summary_payload = {
        "app": APP_NAME,
        "version": APP_VERSION,
        "anonymized": bool(anonymize),
        "system": sys_info,
        "snapshot": snap,
        "app_crashes": [
            {
                "app": c.app_name,
                "faulting_module": c.faulting_module,
                "exception_code": c.exception_code,
                "count": c.crash_count,
                "is_system_shell": c.is_system_shell,
                "last_seen": c.last_seen.isoformat(timespec="seconds"),
            }
            for c in (getattr(report, "app_crashes", None) or [])
        ],
    }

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
