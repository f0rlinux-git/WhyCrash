"""Single-page shareable PC Health Certificate exporter (PNG + HTML4/CSS2.1 PDF)."""

from __future__ import annotations

import html
from datetime import datetime
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QMarginsF, QPointF, QRectF, Qt
from PyQt6.QtGui import (
    QColor,
    QFont,
    QImage,
    QLinearGradient,
    QPageLayout,
    QPageSize,
    QPainter,
    QPainterPath,
    QPen,
    QTextDocument,
)
from PyQt6.QtPrintSupport import QPrinter

from .hardware_scanner import evaluate_anticheat_readiness, format_disk_tbw
from .utils import APP_VERSION, anonymize_text, format_bytes, get_system_info

_CERT_LABELS: dict[str, dict[str, str]] = {
    "en": {
        "title": "PC Health Certificate",
        "subtitle": "System Stability, Hardware & Security Assessment",
        "health_score": "HEALTH SCORE",
        "status_healthy": "Healthy",
        "status_attention": "Attention",
        "status_critical": "Critical",
        "privacy_on": "ANONYMIZED • NO SERIALS / HOSTNAME",
        "privacy_off": "LOCAL REPORT",
        "generated": "Generated",
        "window": "Window",
        "days": "days",
        "section_hw": "System & Hardware",
        "section_storage": "Storage Health (SMART)",
        "section_security": "System Security",
        "section_stability": "Stability Counters",
        "section_battery": "Battery Health",
        "section_extra": "Network & Latency Telemetry",
        "cpu": "Processor",
        "ram": "Memory",
        "gpu": "Graphics",
        "board": "Motherboard",
        "bios": "BIOS / UEFI",
        "os": "Operating System",
        "host": "Computer",
        "dual_ch": "Dual-Channel",
        "single_ch": "Single-Channel",
        "xmp_on": "XMP/EXPO Active",
        "xmp_jedec": "JEDEC Default",
        "bios_days": "{n}d old",
        "no_disks": "No disk SMART telemetry available.",
        "health_pct": "Health",
        "tbw": "TBW",
        "poh": "Power-On",
        "temp": "Temp",
        "cycles": "Cycles",
        "test_signing_warn": "Test Signing Enabled",
        "bsod": "BSOD",
        "gpu_tdr": "GPU TDR / LKR",
        "whea": "WHEA Errors",
        "app_crashes": "App Crashes",
        "sec_tpm": "TPM 2.0",
        "sec_sb": "Secure Boot",
        "sec_vbs": "VBS",
        "sec_hvci": "HVCI",
        "sec_iommu": "IOMMU",
        "sec_pass": "Enabled",
        "sec_fail": "Disabled",
        "sec_unknown": "Unknown",
        "footer_note": "Generated locally by WhyCrash • Read-only diagnostics • No telemetry uploaded.",
        "disk_healthy": "Healthy",
        "disk_warning": "Warning",
        "disk_unhealthy": "Unhealthy",
        "disk_unknown": "Unknown",
        "no_hw": "Hardware scan not available.",
        "col_drive": "Drive",
        "sleep_mode": "Sleep",
        "power_plan": "Power Plan",
        "ping_gw": "Gateway",
        "ping_isp": "ISP",
        "net_resets": "Net Resets",
        "dpc": "DPC Latency",
        "timer_res": "Timer Res",
        "mpo": "MPO",
    },
    "tr": {
        "title": "PC Sağlık Sertifikası",
        "subtitle": "Sistem Kararlılığı, Donanım ve Güvenlik Ekspertiz Kartı",
        "health_score": "SAĞLIK SKORU",
        "status_healthy": "Sağlıklı",
        "status_attention": "Dikkat",
        "status_critical": "Kritik",
        "privacy_on": "ANONİMLEŞTİRİLDİ • SERİ NO / PC ADI YOK",
        "privacy_off": "YEREL RAPOR",
        "generated": "Tarih",
        "window": "Aralık",
        "days": "gün",
        "section_hw": "Sistem ve Donanım",
        "section_storage": "Depolama Sağlığı (SMART)",
        "section_security": "Sistem Güvenliği",
        "section_stability": "Kararlılık Sayaçları",
        "section_battery": "Pil Sağlığı",
        "section_extra": "Ağ ve Gecikme Telemetrisi",
        "cpu": "İşlemci",
        "ram": "Bellek (RAM)",
        "gpu": "Ekran Kartı",
        "board": "Anakart",
        "bios": "BIOS / UEFI",
        "os": "İşletim Sistemi",
        "host": "Bilgisayar",
        "dual_ch": "Çift Kanal",
        "single_ch": "Tek Kanal",
        "xmp_on": "XMP/EXPO Açık",
        "xmp_jedec": "JEDEC Varsayılan",
        "bios_days": "{n} günlük",
        "no_disks": "Disk SMART verisi mevcut değil.",
        "health_pct": "Sağlık",
        "tbw": "TBW",
        "poh": "Çalışma",
        "temp": "Sıcaklık",
        "cycles": "Döngü",
        "test_signing_warn": "Test İmzalama Açık",
        "bsod": "Mavi Ekran",
        "gpu_tdr": "GPU TDR / LKR",
        "whea": "WHEA Hatası",
        "app_crashes": "Uygulama Çökmesi",
        "sec_tpm": "TPM 2.0",
        "sec_sb": "Secure Boot",
        "sec_vbs": "VBS",
        "sec_hvci": "HVCI",
        "sec_iommu": "IOMMU",
        "sec_pass": "Açık",
        "sec_fail": "Kapalı",
        "sec_unknown": "Bilinmiyor",
        "footer_note": "WhyCrash tarafından yerel olarak üretildi • Salt okunur analiz • Veri gönderilmez.",
        "disk_healthy": "Sağlıklı",
        "disk_warning": "Uyarı",
        "disk_unhealthy": "Arızalı",
        "disk_unknown": "Bilinmiyor",
        "no_hw": "Donanım taraması mevcut değil.",
        "col_drive": "Disk",
        "sleep_mode": "Uyku",
        "power_plan": "Güç Planı",
        "ping_gw": "Modem",
        "ping_isp": "ISS",
        "net_resets": "Ağ Kopması",
        "dpc": "DPC Gecikmesi",
        "timer_res": "Zamanlayıcı",
        "mpo": "MPO",
    },
    "es": {
        "title": "Certificado de Salud del PC",
        "subtitle": "Evaluación de Estabilidad, Hardware y Seguridad del Sistema",
        "health_score": "SALUD",
        "status_healthy": "Saludable",
        "status_attention": "Atención",
        "status_critical": "Crítico",
        "privacy_on": "ANONIMIZADO • SIN SERIES / NOMBRE",
        "privacy_off": "INFORME LOCAL",
        "generated": "Fecha",
        "window": "Rango",
        "days": "días",
        "section_hw": "Sistema y Hardware",
        "section_storage": "Salud del Almacenamiento (SMART)",
        "section_security": "Seguridad del Sistema",
        "section_stability": "Contadores de Estabilidad",
        "section_battery": "Salud de la Batería",
        "section_extra": "Telemetría de Red y Latencia",
        "cpu": "Procesador",
        "ram": "Memoria (RAM)",
        "gpu": "Gráficos",
        "board": "Placa Base",
        "bios": "BIOS / UEFI",
        "os": "Sistema Operativo",
        "host": "Equipo",
        "dual_ch": "Doble Canal",
        "single_ch": "Canal Simple",
        "xmp_on": "XMP/EXPO Activo",
        "xmp_jedec": "JEDEC Estándar",
        "bios_days": "{n}d antig.",
        "no_disks": "No hay datos SMART de disco disponibles.",
        "health_pct": "Salud",
        "tbw": "TBW",
        "poh": "Uso",
        "temp": "Temp",
        "cycles": "Ciclos",
        "test_signing_warn": "Firma de Prueba Activa",
        "bsod": "BSOD",
        "gpu_tdr": "GPU TDR / LKR",
        "whea": "Errores WHEA",
        "app_crashes": "Fallos de Apps",
        "sec_tpm": "TPM 2.0",
        "sec_sb": "Secure Boot",
        "sec_vbs": "VBS",
        "sec_hvci": "HVCI",
        "sec_iommu": "IOMMU",
        "sec_pass": "Activo",
        "sec_fail": "Inactivo",
        "sec_unknown": "Desconocido",
        "footer_note": "Generado localmente por WhyCrash • Diagnóstico de solo lectura • Sin subida de datos.",
        "disk_healthy": "Saludable",
        "disk_warning": "Aviso",
        "disk_unhealthy": "Dañado",
        "disk_unknown": "Desconocido",
        "no_hw": "Escaneo de hardware no disponible.",
        "col_drive": "Unidad",
        "sleep_mode": "Suspensión",
        "power_plan": "Plan Energía",
        "ping_gw": "Puerta",
        "ping_isp": "ISP",
        "net_resets": "Cortes Red",
        "dpc": "Latencia DPC",
        "timer_res": "Temporizador",
        "mpo": "MPO",
    },
}


def _display_version() -> str:
    try:
        parts = [int(p) for p in APP_VERSION.split(".")[:2]]
        if parts and parts[0] >= 2:
            return APP_VERSION
    except Exception:
        pass
    return "2.0.0"


def _lang(translator: Any) -> str:
    code = str(getattr(translator, "language", "en") or "en").lower()
    return code if code in _CERT_LABELS else "en"


def _lbl(lang: str, key: str, **kwargs: Any) -> str:
    raw = _CERT_LABELS.get(lang, _CERT_LABELS["en"]).get(key, key)
    if kwargs:
        try:
            return raw.format(**kwargs)
        except Exception:
            return raw
    return raw


def _clean(text: str, anonymize: bool, serials: list[str] | None = None) -> str:
    out = str(text or "").strip()
    if not anonymize:
        return out
    out = anonymize_text(out)
    if serials:
        for ser in serials:
            s = (ser or "").strip()
            if len(s) >= 4:
                out = out.replace(s, "[REDACTED]")
    return out


def _score_color(score: int) -> str:
    if score >= 80:
        return "#34d399"
    if score >= 55:
        return "#f59e0b"
    return "#f87171"


def _status_label(lang: str, score: int) -> str:
    if score >= 80:
        return _lbl(lang, "status_healthy")
    if score >= 55:
        return _lbl(lang, "status_attention")
    return _lbl(lang, "status_critical")


def _short(text: str, limit: int = 58) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= limit else s[: max(0, limit - 1)].rstrip() + "…"


def _extract_battery_info(report: Any, net_power: Any) -> dict[str, Any] | None:
    """Safely look up battery telemetry via duck-typing across optional sources."""
    sources = [
        getattr(net_power, "battery", None) if net_power is not None else None,
        getattr(getattr(report, "extras", None), "battery", None) if report is not None else None,
        getattr(report, "battery", None) if report is not None else None,
    ]
    for bat in sources:
        if bat is None:
            continue
        if isinstance(bat, dict):
            if not bat.get("present", False) and bat.get("health_pct") is None:
                continue
            return {
                "health_pct": bat.get("health_pct"),
                "cycle_count": bat.get("cycle_count"),
            }
        present = bool(getattr(bat, "present", False))
        hp = getattr(bat, "health_pct", None)
        cc = getattr(bat, "cycle_count", None)
        if present or hp is not None:
            return {"health_pct": hp, "cycle_count": cc}
    return None


def _extract_optional_metrics(lang: str, net_power: Any, gaming_stab: Any) -> list[tuple[str, str]]:
    """Duck-type optional net_power and gaming_stab objects with zero import coupling."""
    pairs: list[tuple[str, str]] = []
    if net_power is not None:
        sleep = getattr(net_power, "sleep_mode", None) or (
            net_power.get("sleep_mode") if isinstance(net_power, dict) else None
        )
        if sleep:
            pairs.append((_lbl(lang, "sleep_mode"), _short(str(sleep), 26)))
        plan = getattr(net_power, "power_plan", None) or (
            net_power.get("power_plan") if isinstance(net_power, dict) else None
        )
        if plan:
            pairs.append((_lbl(lang, "power_plan"), _short(str(plan), 28)))
        gw = getattr(net_power, "gateway_ms", None)
        if gw is None and isinstance(net_power, dict):
            gw = net_power.get("gateway_ms")
        if gw is not None:
            pairs.append((_lbl(lang, "ping_gw"), f"{gw} ms"))
        isp = getattr(net_power, "isp_ms", None)
        if isp is None and isinstance(net_power, dict):
            isp = net_power.get("isp_ms")
        if isp is not None:
            pairs.append((_lbl(lang, "ping_isp"), f"{isp} ms"))
        resets = getattr(net_power, "reset_count", None)
        if resets is None and isinstance(net_power, dict):
            resets = net_power.get("reset_count")
        if resets is None and hasattr(net_power, "network_resets"):
            nr = getattr(net_power, "network_resets")
            if isinstance(nr, (list, tuple)):
                resets = len(nr)
        if resets is not None:
            pairs.append((_lbl(lang, "net_resets"), str(resets)))

    if gaming_stab is not None:
        dpc = getattr(gaming_stab, "dpc_us", None) or getattr(gaming_stab, "dpc_latency_us", None)
        if dpc is None and isinstance(gaming_stab, dict):
            dpc = gaming_stab.get("dpc_us") or gaming_stab.get("dpc_latency_us")
        if dpc is not None:
            pairs.append((_lbl(lang, "dpc"), f"{dpc} µs"))
        tr_ms = getattr(gaming_stab, "timer_res_ms", None) or getattr(gaming_stab, "timer_resolution_ms", None)
        if tr_ms is None and isinstance(gaming_stab, dict):
            tr_ms = gaming_stab.get("timer_res_ms") or gaming_stab.get("timer_resolution_ms")
        if tr_ms is not None:
            pairs.append((_lbl(lang, "timer_res"), f"{tr_ms} ms"))
        mpo = getattr(gaming_stab, "mpo_enabled", None)
        if mpo is None and isinstance(gaming_stab, dict):
            mpo = gaming_stab.get("mpo_enabled")
        if mpo is not None:
            pairs.append((_lbl(lang, "mpo"), _lbl(lang, "sec_pass") if mpo else _lbl(lang, "sec_fail")))

    return pairs[:6]


def _collect_certificate_data(
    report: Any,
    translator: Any,
    anonymize: bool,
    net_power: Any = None,
    gaming_stab: Any = None,
) -> dict[str, Any]:
    lang = _lang(translator)
    sys_info = get_system_info(anonymize=anonymize)
    gen_at = getattr(report, "generated_at", None) or datetime.now()
    if not isinstance(gen_at, datetime):
        gen_at = datetime.now()
    days = int(getattr(report, "days", 30) or 30)
    score = max(0, min(100, int(getattr(report, "health_score", 0) or 0)))

    hw_scan = getattr(report, "hardware_scan", None)
    sys_hw = getattr(hw_scan, "system", None) if hw_scan is not None else None
    disks_raw = list(getattr(hw_scan, "disks", None) or []) if hw_scan is not None else []
    serials = [str(getattr(d, "serial_number", "") or "") for d in disks_raw]

    # CPU / RAM / GPU / Board / BIOS
    cpu = _clean(getattr(sys_hw, "cpu_name", "") or "—", anonymize, serials)
    if sys_hw is not None and getattr(sys_hw, "cpu_cores", 0):
        cpu += f" ({sys_hw.cpu_cores}C/{getattr(sys_hw, 'cpu_logical', sys_hw.cpu_cores)}T)"

    ram_badges: list[str] = []
    if sys_hw is not None and getattr(sys_hw, "ram_total_bytes", 0):
        ram_parts = [format_bytes(int(sys_hw.ram_total_bytes))]
        ram_type = str(getattr(sys_hw, "ram_type", "") or "").strip()
        if ram_type:
            ram_parts.append(ram_type)
        spd = getattr(sys_hw, "ram_configured_speed_mhz", None) or getattr(sys_hw, "ram_speed_mhz", None)
        if spd:
            ram_parts.append(f"{spd} MHz")
        ram_str = " • ".join(ram_parts)
        sticks = int(getattr(sys_hw, "ram_sticks", 0) or 0)
        if sticks >= 2:
            ram_badges.append(_lbl(lang, "dual_ch"))
        elif sticks == 1:
            ram_badges.append(_lbl(lang, "single_ch"))
        xmp = str(getattr(sys_hw, "ram_xmp_expo_status", "unknown") or "unknown").lower()
        if xmp == "active":
            ram_badges.append(_lbl(lang, "xmp_on"))
        elif xmp == "jedec":
            ram_badges.append(_lbl(lang, "xmp_jedec"))
    else:
        ram_str = "—"

    driver_scan = getattr(report, "driver_scan", None)
    gpus = list(getattr(driver_scan, "gpus", None) or []) if driver_scan is not None else []
    if gpus:
        active_gpus = [g for g in gpus if getattr(g, "is_active_display", True)] or gpus
        gpu_obj = active_gpus[0]
        gpu_name = _clean(getattr(gpu_obj, "name", "") or "—", anonymize, serials)
        gver = str(getattr(gpu_obj, "friendly_version", "") or getattr(gpu_obj, "driver_version", "") or "").strip()
        gpu_str = f"{gpu_name} ({gver})" if gver else gpu_name
    else:
        gpu_str = "—"

    board_parts = []
    if sys_hw is not None:
        bm = str(getattr(sys_hw, "board_manufacturer", "") or "").strip()
        bp = str(getattr(sys_hw, "board_product", "") or "").strip()
        if bm or bp:
            board_parts.append(f"{bm} {bp}".strip())
    board_str = _clean(" ".join(board_parts) or "—", anonymize, serials)

    bios_parts = []
    if sys_hw is not None:
        bv = str(getattr(sys_hw, "bios_version", "") or "").strip()
        if bv:
            bios_parts.append(bv)
        age = int(getattr(sys_hw, "bios_age_days", -1) if getattr(sys_hw, "bios_age_days", None) is not None else -1)
        if age >= 0:
            bios_parts.append(_lbl(lang, "bios_days", n=age))
    bios_str = _clean(" • ".join(bios_parts) or "—", anonymize, serials)

    os_str = f"{sys_info.get('os', 'Windows')} ({sys_info.get('version', '')})"
    host_str = "[PC-NAME]" if anonymize else str(sys_info.get("hostname", "Unknown"))

    # Storage SMART rows (serial number NEVER printed when anonymize=True)
    disks: list[dict[str, Any]] = []
    for d in disks_raw[:4]:
        dname = _clean(getattr(d, "friendly_name", "") or getattr(d, "device_id", "Disk"), anonymize, serials)
        media = str(getattr(d, "media_type", "") or "Disk")
        wear = getattr(d, "wear_pct", None)
        health_pct = max(0, min(100, 100 - int(wear))) if isinstance(wear, (int, float)) else None
        tbw_bytes = getattr(d, "data_written_bytes", None)
        tbw = format_disk_tbw(tbw_bytes) if tbw_bytes is not None else "—"
        poh = getattr(d, "power_on_hours", None)
        temp = getattr(d, "temperature_c", None)
        status = str(getattr(d, "health_status", "unknown") or "unknown").lower()
        disks.append(
            {
                "name": _short(dname, 34),
                "media": media,
                "status": status,
                "status_label": _lbl(lang, f"disk_{status}" if status in ("healthy", "warning", "unhealthy") else "disk_unknown"),
                "health_pct": health_pct,
                "tbw": tbw,
                "poh": f"{int(poh):,} h" if isinstance(poh, (int, float)) else "—",
                "temp": f"{int(temp)} °C" if isinstance(temp, (int, float)) else "—",
            }
        )

    # Neutral System Security X/5 (NEVER labeled Anti-Cheat!)
    sec_items: list[tuple[str, bool | None]] = []
    sec_passed = 0
    sec_total = 5
    test_signing = False
    if sys_hw is not None:
        ev = evaluate_anticheat_readiness(sys_hw)
        checks = ev.get("checks", {})
        sec_items = [
            (_lbl(lang, "sec_tpm"), checks.get("tpm")),
            (_lbl(lang, "sec_sb"), checks.get("secure_boot")),
            (_lbl(lang, "sec_vbs"), checks.get("vbs")),
            (_lbl(lang, "sec_hvci"), checks.get("hvci")),
            (_lbl(lang, "sec_iommu"), checks.get("iommu")),
        ]
        sec_passed = int(ev.get("passed", 0))
        sec_total = int(ev.get("total", 5))
        test_signing = bool(ev.get("test_signing_blocker", False))
    else:
        sec_items = [
            (_lbl(lang, "sec_tpm"), None),
            (_lbl(lang, "sec_sb"), None),
            (_lbl(lang, "sec_vbs"), None),
            (_lbl(lang, "sec_hvci"), None),
            (_lbl(lang, "sec_iommu"), None),
        ]

    # Stability counters
    bsod_count = int(getattr(report, "bsod_dump_count", 0) or 0)
    dump_findings = list(getattr(report, "dump_findings", None) or [])
    lkr_count = int(getattr(report, "live_kernel_dump_count", 0) or 0)
    if lkr_count == 0 and dump_findings:
        lkr_count = sum(
            1 for df in dump_findings
            if not getattr(df, "is_external", False) and getattr(df, "is_live_kernel", False)
        )
    # Also include explicit TDR codes among local dumps if not counted as LKR
    tdr_extra = sum(
        1 for df in dump_findings
        if not getattr(df, "is_external", False)
        and not getattr(df, "is_live_kernel", False)
        and str(getattr(getattr(df, "dump", None), "bugcheck_code", "") or "").upper() in ("0X00000116", "0X00000117", "0X00000141")
    )
    gpu_tdr_count = lkr_count + tdr_extra

    raw_events = list(getattr(report, "raw_events", None) or [])
    whea_count = sum(1 for e in raw_events if "whea" in str(getattr(e, "provider", "") or "").lower())
    if whea_count == 0:
        for f in getattr(report, "findings", None) or []:
            grp = getattr(f, "group", None)
            if grp is not None and "whea" in str(getattr(grp, "provider", "") or "").lower():
                whea_count += int(getattr(grp, "count", 1) or 1)

    app_crashes_list = list(getattr(report, "app_crashes", None) or [])
    app_crash_count = sum(int(getattr(c, "crash_count", 1) or 1) for c in app_crashes_list)
    app_crash_count += int(getattr(report, "app_dump_count", 0) or 0)

    battery = _extract_battery_info(report, net_power)
    extras = _extract_optional_metrics(lang, net_power, gaming_stab)

    return {
        "lang": lang,
        "version": _display_version(),
        "date_str": gen_at.strftime("%Y-%m-%d %H:%M"),
        "days": days,
        "anonymize": bool(anonymize),
        "score": score,
        "score_color": _score_color(score),
        "status_label": _status_label(lang, score),
        "cpu": _short(cpu, 62),
        "ram": _short(ram_str, 54),
        "ram_badges": ram_badges,
        "gpu": _short(gpu_str, 62),
        "board": _short(board_str, 58),
        "bios": _short(bios_str, 52),
        "os": _short(os_str, 48),
        "host": _short(host_str, 34),
        "disks": disks,
        "sec_items": sec_items,
        "sec_passed": sec_passed,
        "sec_total": sec_total,
        "test_signing": test_signing,
        "bsod": bsod_count,
        "gpu_tdr": gpu_tdr_count,
        "whea": whea_count,
        "app_crashes": app_crash_count,
        "battery": battery,
        "extras": extras,
    }


def _draw_card(p: QPainter, rect: QRectF, radius: float = 14.0, bg: str = "#111827", border: str = "#24324d") -> None:
    p.save()
    p.setPen(QPen(QColor(border), 1.2))
    p.setBrush(QColor(bg))
    p.drawRoundedRect(rect, radius, radius)
    p.restore()


def _draw_pill(
    p: QPainter,
    x: float,
    y: float,
    text: str,
    fg: str,
    bg: str,
    border: str | None = None,
    font_px: int = 12,
    h: float = 24.0,
) -> float:
    p.save()
    f = QFont("Segoe UI", -1, QFont.Weight.DemiBold)
    f.setPixelSize(font_px)
    p.setFont(f)
    fm = p.fontMetrics()
    w = fm.horizontalAdvance(text) + 20.0
    rect = QRectF(x, y, w, h)
    p.setBrush(QColor(bg))
    p.setPen(QPen(QColor(border or fg), 1.0))
    p.drawRoundedRect(rect, h / 2.0, h / 2.0)
    p.setPen(QColor(fg))
    p.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)
    p.restore()
    return w


def export_health_certificate_png(
    report: Any,
    translator: Any,
    output_path: str | Path,
    anonymize: bool = True,
    net_power: Any = None,
    gaming_stab: Any = None,
) -> Path:
    """Render a sleek 1400×920 single-page PC Health Certificate PNG (headless-safe)."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    d = _collect_certificate_data(report, translator, anonymize, net_power, gaming_stab)
    lang = d["lang"]

    W, H = 1400, 920
    img = QImage(W, H, QImage.Format.Format_ARGB32)
    img.fill(QColor("#090d16"))

    p = QPainter(img)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)

    # Outer subtle gradient canvas
    bg_grad = QLinearGradient(0, 0, W, H)
    bg_grad.setColorAt(0.0, QColor("#090d16"))
    bg_grad.setColorAt(0.55, QColor("#0d1526"))
    bg_grad.setColorAt(1.0, QColor("#09101f"))
    p.fillRect(0, 0, W, H, bg_grad)

    # Top accent line
    accent_grad = QLinearGradient(0, 0, W, 0)
    accent_grad.setColorAt(0.0, QColor("#6366f1"))
    accent_grad.setColorAt(0.5, QColor("#38bdf8"))
    accent_grad.setColorAt(1.0, QColor(d["score_color"]))
    p.fillRect(QRectF(0, 0, W, 6), accent_grad)

    # Main border frame
    p.setPen(QPen(QColor("#1e293b"), 1.6))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(QRectF(24, 24, W - 48, H - 48), 20, 20)

    # Header Emblem
    emblem = QRectF(56, 48, 56, 56)
    emb_grad = QLinearGradient(emblem.topLeft(), emblem.bottomRight())
    emb_grad.setColorAt(0.0, QColor("#6366f1"))
    emb_grad.setColorAt(1.0, QColor("#38bdf8"))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(emb_grad)
    p.drawRoundedRect(emblem, 14, 14)

    p.setPen(QPen(QColor("#ffffff"), 3.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    bolt = QPainterPath()
    bolt.moveTo(QPointF(88, 60))
    bolt.lineTo(QPointF(72, 78))
    bolt.lineTo(QPointF(83, 78))
    bolt.lineTo(QPointF(78, 92))
    bolt.lineTo(QPointF(96, 73))
    bolt.lineTo(QPointF(85, 73))
    bolt.closeSubpath()
    p.setBrush(QColor("#ffffff"))
    p.drawPath(bolt)

    # Header Title & Subtitle
    f_title = QFont("Segoe UI", -1, QFont.Weight.Bold)
    f_title.setPixelSize(30)
    p.setFont(f_title)
    p.setPen(QColor("#f8fafc"))
    p.drawText(QRectF(128, 46, 720, 38), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, _lbl(lang, "title"))

    f_sub = QFont("Segoe UI", -1, QFont.Weight.Normal)
    f_sub.setPixelSize(15)
    p.setFont(f_sub)
    p.setPen(QColor("#94a3b8"))
    p.drawText(
        QRectF(128, 82, 680, 24),
        Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
        f"WhyCrash v{d['version']}  •  {_lbl(lang, 'subtitle')}",
    )

    # Right header pills: Date + Anonymized badge
    meta_text = f"{_lbl(lang, 'generated')}: {d['date_str']}  •  {_lbl(lang, 'window')}: {d['days']} {_lbl(lang, 'days')}"
    f_meta = QFont("Segoe UI", -1, QFont.Weight.Medium)
    f_meta.setPixelSize(13)
    p.setFont(f_meta)
    p.setPen(QColor("#cbd5e1"))
    p.drawText(QRectF(860, 48, 484, 24), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, meta_text)

    badge_txt = _lbl(lang, "privacy_on") if d["anonymize"] else _lbl(lang, "privacy_off")
    badge_fg = "#34d399" if d["anonymize"] else "#94a3b8"
    badge_bg = "#0f2922" if d["anonymize"] else "#131b2c"
    f_pill = QFont("Segoe UI", -1, QFont.Weight.DemiBold)
    f_pill.setPixelSize(11)
    p.setFont(f_pill)
    bw = p.fontMetrics().horizontalAdvance(badge_txt) + 22.0
    _draw_pill(p, 1344 - bw, 80, badge_txt, badge_fg, badge_bg, border=badge_fg, font_px=11, h=24.0)

    # Subtle header divider
    p.setPen(QPen(QColor("#1e293b"), 1.2))
    p.drawLine(QPointF(56, 126), QPointF(W - 56, 126))

    # ── Top Hero Row: Health Gauge Card + Stability Counters Card ──────────
    _draw_card(p, QRectF(56, 148, 384, 224), 16, "#111a2e", "#24324d")
    cx, cy, radius = 152.0, 260.0, 68.0
    ring_rect = QRectF(cx - radius, cy - radius, radius * 2, radius * 2)

    p.setPen(QPen(QColor("#1e293b"), 15.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawArc(ring_rect, 0, 360 * 16)

    span = int(-360 * 16 * (d["score"] / 100.0))
    p.setPen(QPen(QColor(d["score_color"]), 15.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.drawArc(ring_rect, 90 * 16, span)

    f_score = QFont("Segoe UI", -1, QFont.Weight.Bold)
    f_score.setPixelSize(44)
    p.setFont(f_score)
    p.setPen(QColor("#f8fafc"))
    p.drawText(QRectF(cx - 56, cy - 28, 112, 46), Qt.AlignmentFlag.AlignCenter, str(d["score"]))

    f_sunit = QFont("Segoe UI", -1, QFont.Weight.Medium)
    f_sunit.setPixelSize(13)
    p.setFont(f_sunit)
    p.setPen(QColor("#94a3b8"))
    p.drawText(QRectF(cx - 40, cy + 19, 80, 20), Qt.AlignmentFlag.AlignCenter, "/ 100")

    f_lbl_s = QFont("Segoe UI", -1, QFont.Weight.Bold)
    f_lbl_s.setPixelSize(11)
    p.setFont(f_lbl_s)
    p.setPen(QColor("#94a3b8"))
    p.drawText(QRectF(244, 202, 180, 18), Qt.AlignmentFlag.AlignLeft, _lbl(lang, "health_score"))

    f_stat = QFont("Segoe UI", -1, QFont.Weight.Bold)
    f_stat.setPixelSize(23)
    p.setFont(f_stat)
    p.setPen(QColor(d["score_color"]))
    p.drawText(QRectF(244, 224, 180, 34), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, d["status_label"])

    f_host = QFont("Segoe UI", -1, QFont.Weight.Normal)
    f_host.setPixelSize(13)
    p.setFont(f_host)
    p.setPen(QColor("#cbd5e1"))
    p.drawText(QRectF(244, 270, 180, 48), Qt.AlignmentFlag.AlignLeft | Qt.TextFlag.TextWordWrap, f"{_lbl(lang, 'host')}:\n{d['host']}")

    # Stability Counters Card (right of gauge)
    _draw_card(p, QRectF(460, 148, 884, 114), 16, "#111a2e", "#24324d")
    f_sec = QFont("Segoe UI", -1, QFont.Weight.Bold)
    f_sec.setPixelSize(13)
    p.setFont(f_sec)
    p.setPen(QColor("#94a3b8"))
    p.drawText(QRectF(484, 160, 420, 20), Qt.AlignmentFlag.AlignLeft, f"{_lbl(lang, 'section_stability').upper()}  ({d['days']} {_lbl(lang, 'days').upper()})")

    counters = [
        (_lbl(lang, "bsod"), d["bsod"], "#f87171" if d["bsod"] > 0 else "#34d399"),
        (_lbl(lang, "gpu_tdr"), d["gpu_tdr"], "#fb923c" if d["gpu_tdr"] > 0 else "#34d399"),
        (_lbl(lang, "whea"), d["whea"], "#f87171" if d["whea"] > 0 else "#34d399"),
        (_lbl(lang, "app_crashes"), d["app_crashes"], "#facc15" if d["app_crashes"] > 0 else "#34d399"),
    ]
    cw = 198.0
    for idx, (clbl, cval, ccol) in enumerate(counters):
        x0 = 484.0 + idx * (cw + 14.0)
        _draw_card(p, QRectF(x0, 186, cw, 62), 10, "#0b1220", "#1f2b42")
        f_num = QFont("Segoe UI", -1, QFont.Weight.Bold)
        f_num.setPixelSize(28)
        p.setFont(f_num)
        p.setPen(QColor(ccol))
        p.drawText(QRectF(x0 + 16, 192, 72, 48), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, str(cval))

        f_cl = QFont("Segoe UI", -1, QFont.Weight.Medium)
        f_cl.setPixelSize(12)
        p.setFont(f_cl)
        p.setPen(QColor("#cbd5e1"))
        p.drawText(QRectF(x0 + 72, 192, cw - 84, 48), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter | Qt.TextFlag.TextWordWrap, clbl)

    # Neutral System Security X/5 Card (below stability counters)
    _draw_card(p, QRectF(460, 276, 884, 96), 16, "#111a2e", "#24324d")
    sec_title = f"{_lbl(lang, 'section_security').upper()}  —  {d['sec_passed']}/{d['sec_total']}"
    f_sec.setPixelSize(13)
    p.setFont(f_sec)
    p.setPen(QColor("#f1f5f9"))
    p.drawText(QRectF(484, 288, 460, 22), Qt.AlignmentFlag.AlignLeft, sec_title)

    if d["test_signing"]:
        tw_txt = _lbl(lang, "test_signing_warn")
        f_pill.setPixelSize(11)
        p.setFont(f_pill)
        tw_w = p.fontMetrics().horizontalAdvance(tw_txt) + 22.0
        _draw_pill(p, 1320 - tw_w, 286, tw_txt, "#fde68a", "#3d2809", border="#f59e0b", font_px=11, h=22.0)

    sx = 484.0
    for s_name, s_state in d["sec_items"]:
        if s_state is True:
            mark, fg, bg, brd = "✓", "#34d399", "#0c2720", "#10b981"
        elif s_state is False:
            mark, fg, bg, brd = "✕", "#f87171", "#2e1217", "#ef4444"
        else:
            mark, fg, bg, brd = "?", "#94a3b8", "#161f33", "#334155"
        sx += _draw_pill(p, sx, 320, f"{mark}  {s_name}", fg, bg, border=brd, font_px=13, h=34.0) + 12.0

    # ── Middle Row: System & Hardware Card (left) + Storage & Battery (right) ──
    _draw_card(p, QRectF(56, 394, 636, 344), 16, "#111a2e", "#24324d")
    f_sec.setPixelSize(13)
    p.setFont(f_sec)
    p.setPen(QColor("#38bdf8"))
    p.drawText(QRectF(82, 412, 580, 22), Qt.AlignmentFlag.AlignLeft, _lbl(lang, "section_hw").upper())

    hw_rows = [
        (_lbl(lang, "cpu"), d["cpu"]),
        (_lbl(lang, "ram"), d["ram"]),
        (_lbl(lang, "gpu"), d["gpu"]),
        (_lbl(lang, "board"), d["board"]),
        (_lbl(lang, "bios"), d["bios"]),
        (_lbl(lang, "os"), d["os"]),
    ]
    ry = 446.0
    for idx, (hlbl, hval) in enumerate(hw_rows):
        if idx > 0:
            p.setPen(QPen(QColor("#1e293b"), 1.0))
            p.drawLine(QPointF(82, ry - 4), QPointF(666, ry - 4))
        f_hl = QFont("Segoe UI", -1, QFont.Weight.Medium)
        f_hl.setPixelSize(13)
        p.setFont(f_hl)
        p.setPen(QColor("#94a3b8"))
        p.drawText(QRectF(82, ry, 152, 36), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, hlbl)

        f_hv = QFont("Segoe UI", -1, QFont.Weight.DemiBold)
        f_hv.setPixelSize(13)
        p.setFont(f_hv)
        p.setPen(QColor("#f1f5f9"))
        p.drawText(QRectF(238, ry, 428, 36), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, hval)
        ry += 44.0

    # RAM Badges (Dual-Channel / XMP)
    if d["ram_badges"]:
        bx = 238.0
        for btxt in d["ram_badges"]:
            bx += _draw_pill(p, bx, 704, btxt, "#c7d2fe", "#1e1b4b", border="#6366f1", font_px=11, h=22.0) + 8.0

    # Storage Health Card (right)
    _draw_card(p, QRectF(714, 394, 630, 344), 16, "#111a2e", "#24324d")
    f_sec.setPixelSize(13)
    p.setFont(f_sec)
    p.setPen(QColor("#38bdf8"))
    p.drawText(QRectF(740, 412, 580, 22), Qt.AlignmentFlag.AlignLeft, _lbl(lang, "section_storage").upper())

    if d["disks"]:
        dy = 446.0
        for dinfo in d["disks"][:4]:
            st_col = {"healthy": "#34d399", "warning": "#f59e0b", "unhealthy": "#f87171"}.get(dinfo["status"], "#94a3b8")
            _draw_card(p, QRectF(738, dy, 582, 56), 10, "#0b1220", "#1f2b42")
            f_dn = QFont("Segoe UI", -1, QFont.Weight.DemiBold)
            f_dn.setPixelSize(13)
            p.setFont(f_dn)
            p.setPen(QColor("#f1f5f9"))
            p.drawText(QRectF(754, dy + 6, 340, 22), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, f"{dinfo['name']}  ({dinfo['media']})")

            hp_txt = f"{dinfo['health_pct']}%" if dinfo["health_pct"] is not None else dinfo["status_label"]
            _draw_pill(p, 1218, dy + 16, hp_txt, st_col, "#111a2e", border=st_col, font_px=11, h=24.0)

            meta = f"{_lbl(lang, 'tbw')}: {dinfo['tbw']}   •   {_lbl(lang, 'poh')}: {dinfo['poh']}   •   {_lbl(lang, 'temp')}: {dinfo['temp']}"
            f_dm = QFont("Segoe UI", -1, QFont.Weight.Normal)
            f_dm.setPixelSize(12)
            p.setFont(f_dm)
            p.setPen(QColor("#94a3b8"))
            p.drawText(QRectF(754, dy + 29, 440, 20), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, meta)
            dy += 66.0
    else:
        f_empty = QFont("Segoe UI", -1, QFont.Weight.Normal)
        f_empty.setPixelSize(13)
        p.setFont(f_empty)
        p.setPen(QColor("#64748b"))
        p.drawText(QRectF(740, 456, 560, 40), Qt.AlignmentFlag.AlignLeft, _lbl(lang, "no_disks"))

    # Battery inline strip at bottom of storage card if present
    if d["battery"]:
        bat = d["battery"]
        b_hp = f"{bat['health_pct']}%" if bat.get("health_pct") is not None else "—"
        b_cy = str(bat["cycle_count"]) if bat.get("cycle_count") is not None else "—"
        b_txt = f"{_lbl(lang, 'section_battery')}: {b_hp}   •   {_lbl(lang, 'cycles')}: {b_cy}"
        _draw_pill(p, 738, 704, b_txt, "#fde68a", "#2b210e", border="#d97706", font_px=11, h=24.0)

    # ── Optional Network & Latency Strip ──────────────────────────────────
    if d["extras"]:
        _draw_card(p, QRectF(56, 756, 1288, 76), 14, "#111a2e", "#24324d")
        f_sec.setPixelSize(12)
        p.setFont(f_sec)
        p.setPen(QColor("#38bdf8"))
        p.drawText(QRectF(82, 768, 420, 18), Qt.AlignmentFlag.AlignLeft, _lbl(lang, "section_extra").upper())
        ex = 82.0
        for elbl, eval_s in d["extras"]:
            ex += _draw_pill(p, ex, 793, f"{elbl}: {eval_s}", "#e2e8f0", "#0b1220", border="#334155", font_px=12, h=28.0) + 12.0
    else:
        _draw_card(p, QRectF(56, 756, 1288, 76), 14, "#0f172a", "#1e293b")
        f_note = QFont("Segoe UI", -1, QFont.Weight.Medium)
        f_note.setPixelSize(13)
        p.setFont(f_note)
        p.setPen(QColor("#94a3b8"))
        summary_line = (
            f"WhyCrash v{d['version']}  •  {_lbl(lang, 'section_security')}: {d['sec_passed']}/{d['sec_total']}  •  "
            f"{_lbl(lang, 'bsod')}: {d['bsod']}  •  {_lbl(lang, 'whea')}: {d['whea']}  •  "
            f"{_lbl(lang, 'app_crashes')}: {d['app_crashes']}"
        )
        p.drawText(QRectF(82, 756, 1236, 76), Qt.AlignmentFlag.AlignCenter, summary_line)

    # Footer
    f_foot = QFont("Segoe UI", -1, QFont.Weight.Normal)
    f_foot.setPixelSize(12)
    p.setFont(f_foot)
    p.setPen(QColor("#64748b"))
    p.drawText(QRectF(56, 848, 1000, 26), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, _lbl(lang, "footer_note"))
    p.drawText(QRectF(1080, 848, 264, 26), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"whycrash • v{d['version']}")

    p.end()
    img.save(str(out), "PNG")
    return out


def build_health_certificate_html(
    report: Any,
    translator: Any,
    anonymize: bool = True,
    net_power: Any = None,
    gaming_stab: Any = None,
) -> str:
    """Build strict HTML4/CSS2.1 table-based markup (zero grid/flex) for Qt QTextDocument PDF export."""
    d = _collect_certificate_data(report, translator, anonymize, net_power, gaming_stab)
    lang = d["lang"]
    esc = html.escape

    badge_txt = _lbl(lang, "privacy_on") if d["anonymize"] else _lbl(lang, "privacy_off")
    badge_color = "#15803d" if d["anonymize"] else "#475569"
    badge_bg = "#dcfce7" if d["anonymize"] else "#f1f5f9"

    ram_badge_html = ""
    if d["ram_badges"]:
        ram_badge_html = " " + " ".join(
            f'<span style="background-color:#eef2ff;color:#4338ca;font-size:8pt;font-weight:bold;">&nbsp;{esc(b)}&nbsp;</span>'
            for b in d["ram_badges"]
        )

    sec_cells = []
    for name, state in d["sec_items"]:
        if state is True:
            st_lbl = _lbl(lang, "sec_pass")
            bg, fg = "#dcfce7", "#15803d"
            mark = "&#10003;"
        elif state is False:
            st_lbl = _lbl(lang, "sec_fail")
            bg, fg = "#fee2e2", "#dc2626"
            mark = "&#10007;"
        else:
            st_lbl = _lbl(lang, "sec_unknown")
            bg, fg = "#f1f5f9", "#475569"
            mark = "?"
        sec_cells.append(
            f'<td width="20%" align="center" style="background-color:{bg};border:1px solid #cbd5e1;padding:6px;">'
            f'<b style="color:{fg};font-size:9pt;">{mark} {esc(name)}</b><br/>'
            f'<span style="color:{fg};font-size:7.5pt;">{esc(st_lbl)}</span></td>'
        )

    ts_warn = ""
    if d["test_signing"]:
        ts_warn = (
            f' <span style="background-color:#fef3c7;color:#b45309;font-size:8pt;font-weight:bold;">'
            f'&nbsp;! {esc(_lbl(lang, "test_signing_warn"))}&nbsp;</span>'
        )

    disk_rows_html = ""
    if d["disks"]:
        for di in d["disks"][:4]:
            sc = {"healthy": "#15803d", "warning": "#b45309", "unhealthy": "#dc2626"}.get(di["status"], "#475569")
            hp = f"{di['health_pct']}%" if di["health_pct"] is not None else esc(di["status_label"])
            disk_rows_html += (
                f'<tr>'
                f'<td style="border-bottom:1px solid #e2e8f0;padding:5px 6px;"><b>{esc(di["name"])}</b><br/>'
                f'<span style="color:#64748b;font-size:7.5pt;">{esc(di["media"])}</span></td>'
                f'<td align="center" style="border-bottom:1px solid #e2e8f0;padding:5px 4px;color:{sc};font-weight:bold;">{hp}</td>'
                f'<td align="center" style="border-bottom:1px solid #e2e8f0;padding:5px 4px;">{esc(di["tbw"])}</td>'
                f'<td align="center" style="border-bottom:1px solid #e2e8f0;padding:5px 4px;">{esc(di["poh"])}</td>'
                f'<td align="center" style="border-bottom:1px solid #e2e8f0;padding:5px 4px;">{esc(di["temp"])}</td>'
                f'</tr>'
            )
    else:
        disk_rows_html = f'<tr><td colspan="5" style="padding:8px;color:#64748b;">{esc(_lbl(lang, "no_disks"))}</td></tr>'

    bat_html = ""
    if d["battery"]:
        bat = d["battery"]
        b_hp = f"{bat['health_pct']}%" if bat.get("health_pct") is not None else "—"
        b_cy = str(bat["cycle_count"]) if bat.get("cycle_count") is not None else "—"
        bat_html = (
            f'<p style="margin:6px 0 0 0;font-size:8.5pt;color:#92400e;background-color:#fef3c7;padding:4px 8px;">'
            f'<b>{esc(_lbl(lang, "section_battery"))}:</b> {esc(b_hp)} &nbsp;|&nbsp; '
            f'<b>{esc(_lbl(lang, "cycles"))}:</b> {esc(b_cy)}</p>'
        )

    extras_html = ""
    if d["extras"]:
        ecells = "".join(
            f'<td style="background-color:#f8fafc;border:1px solid #cbd5e1;padding:5px 8px;font-size:8.5pt;">'
            f'<span style="color:#64748b;">{esc(k)}:</span> <b>{esc(v)}</b></td>'
            for k, v in d["extras"]
        )
        extras_html = (
            f'<table width="100%" cellspacing="4" cellpadding="0" style="margin-top:8px;">'
            f'<tr><td colspan="{len(d["extras"])}" style="font-size:8.5pt;font-weight:bold;color:#0284c7;padding-bottom:2px;">'
            f'{esc(_lbl(lang, "section_extra").upper())}</td></tr><tr>{ecells}</tr></table>'
        )

    score_col = "#15803d" if d["score"] >= 80 else ("#b45309" if d["score"] >= 55 else "#dc2626")

    return f"""<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
<html>
<head><meta charset="utf-8"/></head>
<body style="font-family:Segoe UI, Arial, sans-serif;font-size:9pt;color:#0f172a;margin:0;padding:0;">
<table width="100%" cellspacing="0" cellpadding="0" style="border:2px solid #1e293b;background-color:#ffffff;">
  <tr>
    <td style="background-color:#0f172a;color:#f8fafc;padding:12px 16px;">
      <table width="100%" cellspacing="0" cellpadding="0">
        <tr>
          <td width="65%">
            <span style="font-size:17pt;font-weight:bold;color:#f8fafc;">{esc(_lbl(lang, "title"))}</span><br/>
            <span style="font-size:8.5pt;color:#94a3b8;">WhyCrash v{esc(d["version"])} &bull; {esc(_lbl(lang, "subtitle"))}</span>
          </td>
          <td width="35%" align="right" valign="middle">
            <span style="font-size:8pt;color:#cbd5e1;">{esc(_lbl(lang, "generated"))}: {esc(d["date_str"])} &bull; {d["days"]} {esc(_lbl(lang, "days"))}</span><br/>
            <span style="font-size:7.5pt;font-weight:bold;background-color:{badge_bg};color:{badge_color};">&nbsp;{esc(badge_txt)}&nbsp;</span>
          </td>
        </tr>
      </table>
    </td>
  </tr>
  <tr>
    <td style="padding:12px 16px;">
      <table width="100%" cellspacing="6" cellpadding="0">
        <tr>
          <td width="24%" align="center" valign="middle" style="background-color:#f8fafc;border:1px solid #cbd5e1;padding:10px;">
            <span style="font-size:7.5pt;font-weight:bold;color:#64748b;">{esc(_lbl(lang, "health_score"))}</span><br/>
            <span style="font-size:28pt;font-weight:bold;color:{score_col};">{d["score"]}</span>
            <span style="font-size:10pt;color:#64748b;">/100</span><br/>
            <span style="font-size:9.5pt;font-weight:bold;color:{score_col};">{esc(d["status_label"])}</span><br/>
            <span style="font-size:7.5pt;color:#475569;">{esc(_lbl(lang, "host"))}: {esc(d["host"])}</span>
          </td>
          <td width="76%" valign="top">
            <table width="100%" cellspacing="4" cellpadding="0">
              <tr>
                <td colspan="4" style="font-size:8pt;font-weight:bold;color:#475569;padding-bottom:2px;">
                  {esc(_lbl(lang, "section_stability").upper())} ({d["days"]} {esc(_lbl(lang, "days").upper())})
                </td>
              </tr>
              <tr>
                <td width="25%" align="center" style="background-color:#f8fafc;border:1px solid #cbd5e1;padding:6px;">
                  <span style="font-size:15pt;font-weight:bold;color:{'#dc2626' if d['bsod'] else '#15803d'};">{d["bsod"]}</span><br/>
                  <span style="font-size:7.5pt;color:#475569;">{esc(_lbl(lang, "bsod"))}</span>
                </td>
                <td width="25%" align="center" style="background-color:#f8fafc;border:1px solid #cbd5e1;padding:6px;">
                  <span style="font-size:15pt;font-weight:bold;color:{'#ea580c' if d['gpu_tdr'] else '#15803d'};">{d["gpu_tdr"]}</span><br/>
                  <span style="font-size:7.5pt;color:#475569;">{esc(_lbl(lang, "gpu_tdr"))}</span>
                </td>
                <td width="25%" align="center" style="background-color:#f8fafc;border:1px solid #cbd5e1;padding:6px;">
                  <span style="font-size:15pt;font-weight:bold;color:{'#dc2626' if d['whea'] else '#15803d'};">{d["whea"]}</span><br/>
                  <span style="font-size:7.5pt;color:#475569;">{esc(_lbl(lang, "whea"))}</span>
                </td>
                <td width="25%" align="center" style="background-color:#f8fafc;border:1px solid #cbd5e1;padding:6px;">
                  <span style="font-size:15pt;font-weight:bold;color:{'#b45309' if d['app_crashes'] else '#15803d'};">{d["app_crashes"]}</span><br/>
                  <span style="font-size:7.5pt;color:#475569;">{esc(_lbl(lang, "app_crashes"))}</span>
                </td>
              </tr>
            </table>
            <table width="100%" cellspacing="4" cellpadding="0" style="margin-top:6px;">
              <tr>
                <td colspan="5" style="font-size:8pt;font-weight:bold;color:#0f172a;padding-bottom:2px;">
                  {esc(_lbl(lang, "section_security").upper())} &mdash; {d["sec_passed"]}/{d["sec_total"]}{ts_warn}
                </td>
              </tr>
              <tr>{"".join(sec_cells)}</tr>
            </table>
          </td>
        </tr>
      </table>

      <table width="100%" cellspacing="6" cellpadding="0" style="margin-top:8px;">
        <tr>
          <td width="50%" valign="top" style="border:1px solid #cbd5e1;padding:8px 10px;">
            <p style="margin:0 0 6px 0;font-size:8.5pt;font-weight:bold;color:#0284c7;">{esc(_lbl(lang, "section_hw").upper())}</p>
            <table width="100%" cellspacing="0" cellpadding="3" style="font-size:8.5pt;">
              <tr><td width="30%" style="color:#64748b;border-bottom:1px solid #e2e8f0;">{esc(_lbl(lang, "cpu"))}</td><td style="border-bottom:1px solid #e2e8f0;"><b>{esc(d["cpu"])}</b></td></tr>
              <tr><td style="color:#64748b;border-bottom:1px solid #e2e8f0;">{esc(_lbl(lang, "ram"))}</td><td style="border-bottom:1px solid #e2e8f0;"><b>{esc(d["ram"])}</b>{ram_badge_html}</td></tr>
              <tr><td style="color:#64748b;border-bottom:1px solid #e2e8f0;">{esc(_lbl(lang, "gpu"))}</td><td style="border-bottom:1px solid #e2e8f0;"><b>{esc(d["gpu"])}</b></td></tr>
              <tr><td style="color:#64748b;border-bottom:1px solid #e2e8f0;">{esc(_lbl(lang, "board"))}</td><td style="border-bottom:1px solid #e2e8f0;"><b>{esc(d["board"])}</b></td></tr>
              <tr><td style="color:#64748b;border-bottom:1px solid #e2e8f0;">{esc(_lbl(lang, "bios"))}</td><td style="border-bottom:1px solid #e2e8f0;"><b>{esc(d["bios"])}</b></td></tr>
              <tr><td style="color:#64748b;">{esc(_lbl(lang, "os"))}</td><td><b>{esc(d["os"])}</b></td></tr>
            </table>
          </td>
          <td width="50%" valign="top" style="border:1px solid #cbd5e1;padding:8px 10px;">
            <p style="margin:0 0 6px 0;font-size:8.5pt;font-weight:bold;color:#0284c7;">{esc(_lbl(lang, "section_storage").upper())}</p>
            <table width="100%" cellspacing="0" cellpadding="2" style="font-size:8pt;">
              <tr style="background-color:#f1f5f9;">
                <th align="left" style="padding:4px 6px;border-bottom:1px solid #cbd5e1;">{esc(_lbl(lang, "col_drive"))}</th>
                <th align="center" style="padding:4px 4px;border-bottom:1px solid #cbd5e1;">{esc(_lbl(lang, "health_pct"))}</th>
                <th align="center" style="padding:4px 4px;border-bottom:1px solid #cbd5e1;">{esc(_lbl(lang, "tbw"))}</th>
                <th align="center" style="padding:4px 4px;border-bottom:1px solid #cbd5e1;">{esc(_lbl(lang, "poh"))}</th>
                <th align="center" style="padding:4px 4px;border-bottom:1px solid #cbd5e1;">{esc(_lbl(lang, "temp"))}</th>
              </tr>
              {disk_rows_html}
            </table>
            {bat_html}
          </td>
        </tr>
      </table>

      {extras_html}

      <table width="100%" cellspacing="0" cellpadding="0" style="margin-top:10px;border-top:1px solid #e2e8f0;padding-top:6px;">
        <tr>
          <td style="font-size:7.5pt;color:#64748b;">{esc(_lbl(lang, "footer_note"))}</td>
          <td align="right" style="font-size:7.5pt;color:#64748b;">WhyCrash v{esc(d["version"])}</td>
        </tr>
      </table>
    </td>
  </tr>
</table>
</body>
</html>"""


def export_health_certificate_pdf(
    report: Any,
    translator: Any,
    output_path: str | Path,
    anonymize: bool = True,
    net_power: Any = None,
    gaming_stab: Any = None,
) -> Path:
    """Export a single-page Landscape A4 vector PDF PC Health Certificate (HTML4/CSS2.1 only)."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    markup = build_health_certificate_html(report, translator, anonymize, net_power, gaming_stab)

    printer = QPrinter(QPrinter.PrinterMode.HighResolution)
    printer.setOutputFormat(QPrinter.OutputFormat.PdfFormat)
    printer.setOutputFileName(str(out))
    layout = QPageLayout(
        QPageSize(QPageSize.PageSizeId.A4),
        QPageLayout.Orientation.Landscape,
        QMarginsF(8, 8, 8, 8),
        QPageLayout.Unit.Millimeter,
    )
    printer.setPageLayout(layout)

    doc = QTextDocument()
    doc.setHtml(markup)
    doc.print(printer)
    return out
