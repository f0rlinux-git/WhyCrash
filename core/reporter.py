"""Anonymized HTML and Markdown diagnostic report exporter (100% self-contained)."""

from __future__ import annotations

import html
from typing import Mapping

from .analyzer import AnalysisReport, DiagnosticFinding
from .i18n import Translator
from .utils import APP_AUTHOR, APP_AUTHOR_URL, APP_NAME, APP_VERSION, anonymize_text, format_bytes, get_system_info


def _maybe_anon(text: str, anonymize: bool) -> str:
    return anonymize_text(text) if anonymize else text


def _finding_title(finding: DiagnosticFinding, translator: Translator) -> str:
    if finding.kb_entry:
        return str(translator.pick(finding.kb_entry.get("title", "")))
    return f"{finding.group.provider} (Event {finding.group.event_id})"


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
        f"## {translator.t('report.findings')}",
        "",
    ]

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
            msg = _maybe_anon(f.group.sample_message.strip(), anonymize)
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
            lines.append(f"### `{d.filename}` — {d.bugcheck_code} ({d.bugcheck_name})")
            lines.append(
                f"- **Date:** {d.timestamp.strftime('%Y-%m-%d %H:%M')} | "
                f"**Format:** {d.dump_format} | **Arch:** {d.architecture} | "
                f"**Size:** {format_bytes(d.size_bytes)}"
            )
            lines.append(f"- **{translator.t('col.driver')}:** `{d.suspected_driver or 'Unknown'}`")
            if df.kb_entry:
                lines.append("")
                lines.append(str(translator.pick(df.kb_entry.get("summary", ""))))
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
            lines.append(f"| {hf.hotfix_id} | {hf.description} | {dt} |")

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

        msg = _maybe_anon(f.group.sample_message.strip(), anonymize)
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
    for df in report.dump_findings:
        d = df.dump
        dump_rows.append(
            f"<tr><td><code>{esc(d.filename)}</code></td>"
            f"<td>{d.timestamp.strftime('%Y-%m-%d %H:%M')}</td>"
            f"<td><code>{esc(d.bugcheck_code)}</code> {esc(d.bugcheck_name)}</td>"
            f"<td><code>{esc(d.suspected_driver or 'Unknown')}</code></td>"
            f"<td>{esc(d.dump_format)}</td>"
            f"<td>{esc(format_bytes(d.size_bytes))}</td></tr>"
        )

    hf_rows = "".join(
        f"<tr><td><code>{esc(h.hotfix_id)}</code></td>"
        f"<td>{esc(h.description)}</td>"
        f"<td>{h.installed_on.strftime('%Y-%m-%d') if h.installed_on else 'N/A'}</td></tr>"
        for h in report.hotfixes
    )

    health_color = "#22c55e" if report.health_score >= 80 else ("#f59e0b" if report.health_score >= 55 else "#ef4444")

    return f"""<!DOCTYPE html>
<html lang="{esc(translator.language)}">
<head>
<meta charset="utf-8">
<title>{esc(translator.t('report.title'))}</title>
<style>
  body {{ font-family: "Segoe UI", system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.5; }}
  .wrap {{ max-width: 1080px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px 0; font-size: 26px; color: #f8fafc; }}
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
  <h1>{esc(translator.t('report.title'))}</h1>
  <div class="sub">
    {esc(translator.t('report.generated'))}: {report.generated_at.strftime('%Y-%m-%d %H:%M:%S')} &bull;
    {esc(translator.t('report.anonymized'))}: {esc(yes_no)} &bull;
    {esc(APP_NAME)} v{APP_VERSION} by <a href="{APP_AUTHOR_URL}" style="color:#38bdf8;text-decoration:none">{esc(APP_AUTHOR)}</a>
  </div>
  <div class="kpi-row">
    <div class="kpi"><div class="kpi-label">{esc(translator.t('kpi.health_score'))}</div><div class="kpi-val" style="color:{health_color}">{report.health_score}/100</div></div>
    <div class="kpi"><div class="kpi-label">{esc(translator.t('kpi.critical_bsod'))}</div><div class="kpi-val">{len(report.dump_findings)} / {report.critical_event_count}</div></div>
    <div class="kpi"><div class="kpi-label">{esc(translator.t('kpi.actionable'))}</div><div class="kpi-val">{len(report.actionable_findings)}</div></div>
    <div class="kpi"><div class="kpi-label">{esc(translator.t('kpi.updates'))}</div><div class="kpi-val">{len(report.hotfixes)} ({report.correlated_count})</div></div>
  </div>
  <h2>{esc(translator.t('report.system_info'))}</h2>
  <table>
    <tr><th>OS</th><td>{esc(sys_info['os'])} ({esc(sys_info['version'])})</td><th>Architecture</th><td>{esc(sys_info['architecture'])}</td></tr>
    <tr><th>Hostname</th><td>{esc(sys_info['hostname'])}</td><th>User</th><td>{esc(sys_info['username'])}</td></tr>
  </table>
  <h2>{esc(translator.t('report.findings'))}</h2>
  {"".join(finding_cards) if finding_cards else f'<div class="card">{esc(translator.t("overview.no_issues"))}</div>'}
  <h2>{esc(translator.t('report.bsod_section'))}</h2>
  {"<table><tr><th>File</th><th>Date</th><th>Stop Code</th><th>Driver</th><th>Format</th><th>Size</th></tr>" + "".join(dump_rows) + "</table>" if dump_rows else f'<div class="card">{esc(translator.t("dumps.empty"))}</div>'}
  <h2>{esc(translator.t('report.updates_section'))}</h2>
  {"<table><tr><th>KB ID</th><th>Description</th><th>Installed On</th></tr>" + hf_rows + "</table>" if hf_rows else f'<div class="card">{esc(translator.t("overview.no_updates"))}</div>'}
  <div class="footer">{esc(translator.t('report.footer'))} &bull; {esc(APP_NAME)} v{APP_VERSION} &bull; <a href="{APP_AUTHOR_URL}" style="color:#38bdf8;text-decoration:none">{esc(translator.t('app.developer', author=APP_AUTHOR))}</a></div>
</div>
</body>
</html>"""
