"""Local (Ollama / LM Studio) and optional BYOK cloud (OpenRouter / Gemini) LLM client."""

from __future__ import annotations

import base64
import json
import mimetypes
from dataclasses import dataclass
from pathlib import Path

import requests
from PyQt6.QtCore import QBuffer, QIODevice, QSettings, QThread, pyqtSignal
from PyQt6.QtGui import QImage

from .analyzer import AnalysisReport, DiagnosticFinding, DumpFinding
from .hardware_scanner import format_hardware_summary
from .incident_engine import CorrelatedIncident
from .utils import APP_NAME, APP_REPO_URL, anonymize_text

DEFAULT_OLLAMA_URL = "http://localhost:11434"
DEFAULT_LMSTUDIO_URL = "http://localhost:1234/v1"
DEFAULT_OPENROUTER_URL = "https://openrouter.ai/api/v1"
DEFAULT_GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta"

CLOUD_PROVIDERS = frozenset({"openrouter", "gemini"})

_PROVIDER_DEFAULT_URLS: dict[str, str] = {
    "ollama": DEFAULT_OLLAMA_URL,
    "lmstudio": DEFAULT_LMSTUDIO_URL,
    "openrouter": DEFAULT_OPENROUTER_URL,
    "gemini": DEFAULT_GEMINI_URL,
}


def default_url_for_provider(provider: str) -> str:
    return _PROVIDER_DEFAULT_URLS.get(provider, DEFAULT_OLLAMA_URL)


@dataclass
class AIConfig:
    provider: str = "ollama"  # "ollama" | "lmstudio" | "openrouter" | "gemini"
    base_url: str = DEFAULT_OLLAMA_URL
    model: str = ""
    api_key: str = ""
    anonymize: bool = True
    timeout: int = 120

    @property
    def is_cloud(self) -> bool:
        return self.provider in CLOUD_PROVIDERS

    @staticmethod
    def load_api_key(provider: str) -> str:
        s = QSettings(APP_NAME, APP_NAME)
        return s.value(f"ai/api_key_{provider}", "", type=str) or ""

    @staticmethod
    def load_model(provider: str) -> str:
        s = QSettings(APP_NAME, APP_NAME)
        return s.value(f"ai/model_{provider}", "", type=str) or ""

    @staticmethod
    def load_base_url(provider: str) -> str:
        s = QSettings(APP_NAME, APP_NAME)
        fallback = default_url_for_provider(provider)
        val = s.value(f"ai/base_url_{provider}", "", type=str) or ""
        return (val or fallback).rstrip("/")

    @staticmethod
    def save_provider_settings(provider: str, base_url: str, model: str, api_key: str = "") -> None:
        s = QSettings(APP_NAME, APP_NAME)
        clean_url = (base_url or "").strip().rstrip("/") or default_url_for_provider(provider)
        s.setValue(f"ai/base_url_{provider}", clean_url)
        s.setValue(f"ai/model_{provider}", (model or "").strip())
        if provider in CLOUD_PROVIDERS:
            s.setValue(f"ai/api_key_{provider}", (api_key or "").strip())

    @classmethod
    def load(cls) -> "AIConfig":
        s = QSettings(APP_NAME, APP_NAME)
        provider = s.value("ai/provider", "ollama", type=str) or "ollama"
        if provider not in _PROVIDER_DEFAULT_URLS:
            provider = "ollama"
        default_url = default_url_for_provider(provider)
        saved_provider_url = s.value(f"ai/base_url_{provider}", "", type=str) or ""
        legacy_url = s.value("ai/base_url", "", type=str) or ""
        base_url = saved_provider_url or (legacy_url if provider in ("ollama", "lmstudio") else "") or default_url
        saved_model = cls.load_model(provider)
        legacy_model = s.value("ai/model", "", type=str) or ""
        model = saved_model or legacy_model
        api_key = cls.load_api_key(provider) if provider in CLOUD_PROVIDERS else ""
        anonymize = s.value("ai/anonymize", True, type=bool)
        return cls(
            provider=provider,
            base_url=base_url.rstrip("/"),
            model=model,
            api_key=api_key,
            anonymize=anonymize,
        )

    def save(self) -> None:
        s = QSettings(APP_NAME, APP_NAME)
        clean_url = self.base_url.rstrip("/") or default_url_for_provider(self.provider)
        s.setValue("ai/provider", self.provider)
        s.setValue("ai/base_url", clean_url)
        s.setValue("ai/model", self.model)
        s.setValue("ai/anonymize", self.anonymize)
        self.save_provider_settings(self.provider, clean_url, self.model, self.api_key)

    @property
    def is_configured(self) -> bool:
        if not (self.base_url.strip() and self.model.strip()):
            return False
        if self.is_cloud and not self.api_key.strip():
            return False
        return True


def normalize_base_url(provider: str, base_url: str) -> str:
    url = (base_url or "").strip().rstrip("/")
    if not url:
        return default_url_for_provider(provider)
    if not url.startswith(("http://", "https://")):
        scheme = "https://" if provider in CLOUD_PROVIDERS else "http://"
        url = scheme + url
    return url


def _openrouter_headers(api_key: str) -> dict[str, str]:
    headers = {
        "HTTP-Referer": APP_REPO_URL,
        "X-Title": APP_NAME,
    }
    if api_key.strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"
    return headers


def _format_http_error(resp: requests.Response) -> str:
    resp.encoding = "utf-8"
    status = resp.status_code
    detail = ""
    try:
        data = resp.json()
        if isinstance(data, dict):
            err = data.get("error")
            if isinstance(err, dict):
                detail = str(err.get("message") or err.get("status") or "")
            elif isinstance(err, str):
                detail = err
            elif data.get("message"):
                detail = str(data["message"])
    except Exception:
        detail = (resp.text or "").strip()[:240]

    prefix_map = {
        401: "Unauthorized (check API key)",
        403: "Forbidden (check API key permissions)",
        404: "Model or endpoint not found",
        429: "Rate limit or quota exceeded",
    }
    base = f"HTTP {status}"
    if status in prefix_map:
        base = f"{base} — {prefix_map[status]}"
    if detail:
        return f"{base}: {detail[:260]}"
    return base


def count_free_models(models: list[str]) -> int:
    return sum(1 for m in models if m == "openrouter/free" or m.lower().endswith(":free"))


def _sort_openrouter_models(models: list[dict]) -> list[str]:
    priority_tokens = (
        "openrouter/free",
        "gemma-4-31b",
        "nemotron-3-ultra",
        "nemotron-3.5-super-vl",
        "glm-5.3",
        "intellect-4",
        "gemma-4-26b",
        "nemotron-3.5-lightning",
        "gemini",
        "qwen",
        "claude",
        "gpt-4o",
    )
    free_ids: list[str] = []
    paid_ids: list[str] = []
    seen: set[str] = set()
    for m in models:
        mid = str(m.get("id", "")).strip()
        if not mid or mid in seen:
            continue
        low = mid.lower()
        # Exclude non-chat audio/music preview models
        if "lyria" in low:
            continue
        seen.add(mid)
        pricing = m.get("pricing") or {}
        is_free = (
            mid == "openrouter/free"
            or low.endswith(":free")
            or (str(pricing.get("prompt", "1")) == "0" and str(pricing.get("completion", "1")) == "0")
        )
        if is_free:
            free_ids.append(mid)
        else:
            paid_ids.append(mid)

    def _rank(mid: str) -> tuple[int, str]:
        low = mid.lower()
        for idx, tok in enumerate(priority_tokens):
            if tok in low:
                return (idx, low)
        return (len(priority_tokens), low)

    free_ids.sort(key=_rank)
    paid_ids.sort(key=_rank)
    return (free_ids + paid_ids)[:200]


def _sort_gemini_models(models: list[str]) -> list[str]:
    def _key(mid: str) -> tuple[int, int, str]:
        low = mid.lower()
        if "gemini-3" in low:
            gen_rank = 0
        elif "gemini-2.5" in low:
            gen_rank = 1
        elif "gemini-2" in low:
            gen_rank = 2
        else:
            gen_rank = 3
        if "flash" in low and "lite" not in low:
            tier_rank = 0
        elif "flash-lite" in low:
            tier_rank = 1
        elif "pro" in low:
            tier_rank = 2
        else:
            tier_rank = 3
        return (gen_rank, tier_rank, low)

    return sorted(set(models), key=_key)


def discover_models(
    provider: str,
    base_url: str,
    api_key: str = "",
    timeout: int = 8,
) -> tuple[bool, list[str], str]:
    """Discover available models from Ollama, LM Studio, OpenRouter, or Gemini API."""
    url = normalize_base_url(provider, base_url)
    try:
        if provider == "ollama":
            resp = requests.get(f"{url}/api/tags", timeout=min(timeout, 5))
            resp.encoding = "utf-8"
            if not resp.ok:
                return False, [], _format_http_error(resp)
            data = resp.json()
            models = [m.get("name", "") for m in data.get("models", []) if m.get("name")]
            return True, models, ""

        if provider == "gemini":
            key = api_key.strip()
            if not key:
                return False, [], "API key is required for Gemini API."
            resp = requests.get(
                f"{url}/models",
                headers={"x-goog-api-key": key},
                timeout=timeout,
            )
            resp.encoding = "utf-8"
            if not resp.ok:
                return False, [], _format_http_error(resp)
            data = resp.json()
            raw_models: list[str] = []
            for m in data.get("models", []):
                methods = m.get("supportedGenerationMethods") or []
                if "generateContent" not in methods:
                    continue
                name = str(m.get("name", ""))
                if name.startswith("models/"):
                    name = name[7:]
                if name:
                    raw_models.append(name)
            return True, _sort_gemini_models(raw_models), ""

        if provider == "openrouter":
            key = api_key.strip()
            if not key:
                return False, [], "API key is required for OpenRouter."
            headers = _openrouter_headers(key)
            base_v1 = url if url.endswith("/v1") else f"{url}/v1"
            # Verify credentials explicitly because /models is public on OpenRouter
            auth_resp = requests.get(f"{base_v1}/auth/key", headers=headers, timeout=timeout)
            auth_resp.encoding = "utf-8"
            if not auth_resp.ok:
                return False, [], _format_http_error(auth_resp)
            resp = requests.get(f"{base_v1}/models", headers=headers, timeout=timeout)
            resp.encoding = "utf-8"
            if not resp.ok:
                return False, [], _format_http_error(resp)
            data = resp.json()
            raw_entries = [m for m in data.get("data", []) if isinstance(m, dict) and m.get("id")]
            return True, _sort_openrouter_models(raw_entries), ""

        # lmstudio (OpenAI-compatible local)
        endpoint = f"{url}/models" if url.endswith("/v1") else f"{url}/v1/models"
        resp = requests.get(endpoint, timeout=min(timeout, 5))
        resp.encoding = "utf-8"
        if not resp.ok:
            return False, [], _format_http_error(resp)
        data = resp.json()
        models = [m.get("id", "") for m in data.get("data", []) if m.get("id")]
        return True, models, ""
    except requests.RequestException as exc:
        return False, [], str(exc)
    except ValueError as exc:
        return False, [], f"Invalid JSON response: {exc}"


class ModelDiscoveryWorker(QThread):
    """Async wrapper for discovering models without blocking the settings dialog."""

    finished_discovery = pyqtSignal(bool, list, str)

    def __init__(self, provider: str, base_url: str, api_key: str = "", parent=None) -> None:
        super().__init__(parent)
        self.provider = provider
        self.base_url = base_url
        self.api_key = api_key

    def run(self) -> None:
        ok, models, err = discover_models(self.provider, self.base_url, api_key=self.api_key)
        self.finished_discovery.emit(ok, models, err)


def _norm_lang(language: str) -> str:
    if language == "tr":
        return "tr"
    if language == "es":
        return "es"
    return "en"


def _language_rule(language: str) -> str:
    lang = _norm_lang(language)
    if lang == "tr":
        return (
            "KRİTİK DİL KURALI: Yanıtının TAMAMINI kesinlikle yalnızca Türkçe yaz. "
            "Olay mesajı İngilizce olsa bile tüm açıklamaları ve çözüm adımlarını Türkçe ver; "
            "yalnızca dosya/sürücü adları (.sys/.dll), Olay ID, Durdurma Kodu ve komutlar orijinal kalabilir."
        )
    if lang == "es":
        return (
            "REGLA CRÍTICA DE IDIOMA: Escribe TODA tu respuesta estrictamente en español. "
            "Incluso si el mensaje de evento de Windows está en inglés o turco, redacta todas las explicaciones y pasos en español; "
            "solo conserva los nombres de controladores/archivos (.sys/.dll), IDs de evento, códigos de detención y comandos."
        )
    return (
        "CRITICAL LANGUAGE RULE: Write your ENTIRE response strictly in English, "
        "even if the raw Windows Event message is in Turkish, Spanish, or another language. "
        "Keep driver/module filenames, Event IDs, commands, and Stop Codes intact."
    )


def _language_reminder(language: str) -> str:
    lang = _norm_lang(language)
    if lang == "tr":
        return "Yanıtını yalnızca Türkçe ve kısa madde işaretleriyle yaz."
    if lang == "es":
        return "Escribe toda tu respuesta estrictamente en español usando viñetas breves."
    return "Write your entire response strictly in English using concise bullet points."


def build_event_prompt(
    finding: DiagnosticFinding,
    system_info: dict[str, str],
    language: str,
    anonymize: bool = True,
    hardware_summary: str = "",
) -> tuple[str, str]:
    """Build strictly localized (system_prompt, user_prompt) for a grouped Windows Event finding."""
    lang = _norm_lang(language)
    msg = finding.group.sample_message[:1800]
    if anonymize:
        msg = anonymize_text(msg)

    if lang == "tr":
        system_prompt = (
            "Sen Kıdemli bir Windows Sistem ve Güvenilirlik Mühendisisin. "
            "Verilen Windows Olay Günlüğü bulgusunu analiz et ve şunları sun: "
            "(1) en olası kök neden, (2) güvenli ve sıralı çözüm adımları, "
            "(3) sorun tekrarlarsa kontrol edilmesi gereken sonraki noktalar. "
            "Sahte veya riskli kayıt defteri müdahaleleri uydurma. "
            + _language_rule(lang)
        )
        corr_lines = [
            f"- {c.hotfix.hotfix_id} ({c.hotfix.description}) bu olaydan {c.hours_after} saat önce kuruldu"
            for c in finding.correlations
        ]
        lines = [
            f"İşletim Sistemi: {system_info.get('os', 'Windows')} (derleme {system_info.get('version', 'bilinmiyor')}, {system_info.get('architecture', '')})",
            f"Günlük: {finding.group.log_name}",
            f"Sağlayıcı: {finding.group.provider}",
            f"Olay ID: {finding.group.event_id}",
            f"Önem Derecesi: {finding.severity}",
            f"Tekrar Sayısı: {finding.group.count}",
            f"Tespit Edilen Modüller/Sürücüler: {', '.join(finding.detected_drivers) or 'Yok'}",
            f"Tespit Edilen Durdurma Kodu: {finding.bugcheck_code or 'Yok'}",
        ]
        if corr_lines:
            lines.append("Son Windows Güncellemeleri:\n" + "\n".join(corr_lines))
        if hardware_summary.strip():
            lines.append(f"Donanım Özeti:\n{hardware_summary.strip()}")
        lines.append(f"Örnek Olay Mesajı:\n{msg}")
        lines.append("")
        lines.append(_language_reminder(lang))
        return system_prompt, "\n".join(lines)

    if lang == "es":
        system_prompt = (
            "Eres un Ingeniero Senior de Sistemas y Confiabilidad de Windows. "
            "Analiza el evento de Windows proporcionado e indica: "
            "(1) causa raíz más probable, (2) pasos de solución seguros y ordenados, "
            "(3) qué revisar si el problema se repite. "
            "No inventes trucos peligrosos del Registro. "
            + _language_rule(lang)
        )
        corr_lines = [
            f"- {c.hotfix.hotfix_id} ({c.hotfix.description}) instalada {c.hours_after} h antes de este evento"
            for c in finding.correlations
        ]
        lines = [
            f"Sistema Operativo: {system_info.get('os', 'Windows')} (compilación {system_info.get('version', 'desconocida')}, {system_info.get('architecture', '')})",
            f"Registro: {finding.group.log_name}",
            f"Proveedor: {finding.group.provider}",
            f"ID de Evento: {finding.group.event_id}",
            f"Gravedad: {finding.severity}",
            f"Repeticiones: {finding.group.count}",
            f"Módulos/Controladores detectados: {', '.join(finding.detected_drivers) or 'Ninguno'}",
            f"Código BugCheck detectado: {finding.bugcheck_code or 'Ninguno'}",
        ]
        if corr_lines:
            lines.append("Actualizaciones recientes de Windows:\n" + "\n".join(corr_lines))
        if hardware_summary.strip():
            lines.append(f"Resumen de hardware:\n{hardware_summary.strip()}")
        lines.append(f"Mensaje de evento de muestra:\n{msg}")
        lines.append("")
        lines.append(_language_reminder(lang))
        return system_prompt, "\n".join(lines)

    system_prompt = (
        "You are a Senior Windows Systems & Reliability Engineer. "
        "Analyze the Windows Event Log finding and give: (1) likely root cause, "
        "(2) safe ordered troubleshooting steps, and (3) what to check next if it recurs. "
        "Do not invent fake registry hacks. "
        + _language_rule(lang)
    )
    corr_lines = [
        f"- {c.hotfix.hotfix_id} ({c.hotfix.description}) installed {c.hours_after}h before this event"
        for c in finding.correlations
    ]
    lines = [
        f"OS: {system_info.get('os', 'Windows')} (build {system_info.get('version', 'unknown')}, {system_info.get('architecture', '')})",
        f"Log: {finding.group.log_name}",
        f"Provider: {finding.group.provider}",
        f"Event ID: {finding.group.event_id}",
        f"Severity: {finding.severity}",
        f"Occurrences: {finding.group.count}",
        f"Detected modules/drivers: {', '.join(finding.detected_drivers) or 'None'}",
        f"Detected BugCheck code: {finding.bugcheck_code or 'None'}",
    ]
    if corr_lines:
        lines.append("Recent Windows Updates:\n" + "\n".join(corr_lines))
    if hardware_summary.strip():
        lines.append(f"Hardware Summary:\n{hardware_summary.strip()}")
    lines.append(f"Sample Event Message:\n{msg}")
    lines.append("")
    lines.append(_language_reminder(lang))
    return system_prompt, "\n".join(lines)


def build_dump_prompt(
    dump_finding: DumpFinding,
    system_info: dict[str, str],
    language: str,
    anonymize: bool = True,
    hardware_summary: str = "",
) -> tuple[str, str]:
    """Build strictly localized (system_prompt, user_prompt) for a BSOD/Minidump finding."""
    lang = _norm_lang(language)
    dmp = dump_finding.dump
    path_str = anonymize_text(dmp.path) if anonymize else dmp.path
    windbg_txt = (dmp.windbg_output or "").strip()[:2500]
    if windbg_txt and anonymize:
        windbg_txt = anonymize_text(windbg_txt)

    if lang == "tr":
        system_prompt = (
            "Sen Kıdemli bir Windows Çekirdek ve BSOD Çökme Analistisin. "
            "Durdurma kodunu ve şüpheli sürücüyü açıkla, en olası nedenleri sırala "
            "ve güvenli, adım adım çözüm önerileri sun. "
            + _language_rule(lang)
        )
        lines: list[str] = []
        if dump_finding.is_external:
            lines.append("Kaynak: Harici bilgisayar (.dmp dosyası başka bir sistemden içe aktarıldı; yerel sistem bilgileri kullanılmamalıdır).")
            lines.append(f"Döküm OS Yapısı: {dmp.os_version} ({dmp.architecture})")
        else:
            lines.append(f"İşletim Sistemi: {system_info.get('os', 'Windows')} ({dmp.os_version}, {dmp.architecture})")
        lines.extend([
            f"Döküm Biçimi: {dmp.dump_format}",
            f"Dosya: {path_str}",
            f"Durdurma / İstisna Kodu: {dmp.bugcheck_code} ({dmp.bugcheck_name})",
            f"Parametreler: {', '.join(dmp.parameters) or 'Yok'}",
            f"Şüpheli Sürücü / Modül: {dmp.suspected_driver or 'Bilinmiyor'}",
            f"Yüklü / Gömülü Modüller (özet): {', '.join(dmp.modules[:20]) or 'Yok'}",
        ])
        if not dump_finding.is_external and dump_finding.correlations:
            corr_lines = [
                f"- {c.hotfix.hotfix_id} ({c.hotfix.description}) çökmeden {c.hours_after} saat önce kuruldu"
                for c in dump_finding.correlations
            ]
            lines.append("Son Windows Güncellemeleri:\n" + "\n".join(corr_lines))
        if not dump_finding.is_external and hardware_summary.strip():
            lines.append(f"Donanım Özeti:\n{hardware_summary.strip()}")
        if windbg_txt:
            lines.append(f"WinDbg (!analyze -v) Özeti:\n{windbg_txt}")
        lines.append("")
        lines.append(_language_reminder(lang))
        return system_prompt, "\n".join(lines)

    if lang == "es":
        system_prompt = (
            "Eres un Analista Senior de Núcleo de Windows y Fallos BSOD. "
            "Explica el código de detención y el controlador sospechoso, enumera las causas más probables "
            "y ofrece soluciones seguras paso a paso. "
            + _language_rule(lang)
        )
        lines = []
        if dump_finding.is_external:
            lines.append("Fuente: Equipo externo (archivo .dmp importado de otro PC; no asumas el sistema ni actualizaciones locales).")
            lines.append(f"Compilación OS del volcado: {dmp.os_version} ({dmp.architecture})")
        else:
            lines.append(f"Sistema Operativo: {system_info.get('os', 'Windows')} ({dmp.os_version}, {dmp.architecture})")
        lines.extend([
            f"Formato del volcado: {dmp.dump_format}",
            f"Archivo: {path_str}",
            f"Código de detención / excepción: {dmp.bugcheck_code} ({dmp.bugcheck_name})",
            f"Parámetros: {', '.join(dmp.parameters) or 'N/A'}",
            f"Controlador / Módulo sospechoso: {dmp.suspected_driver or 'Desconocido'}",
            f"Módulos cargados (resumen): {', '.join(dmp.modules[:20]) or 'Ninguno'}",
        ])
        if not dump_finding.is_external and dump_finding.correlations:
            corr_lines = [
                f"- {c.hotfix.hotfix_id} ({c.hotfix.description}) instalada {c.hours_after} h antes del fallo"
                for c in dump_finding.correlations
            ]
            lines.append("Actualizaciones recientes de Windows:\n" + "\n".join(corr_lines))
        if not dump_finding.is_external and hardware_summary.strip():
            lines.append(f"Resumen de hardware:\n{hardware_summary.strip()}")
        if windbg_txt:
            lines.append(f"Resumen de WinDbg (!analyze -v):\n{windbg_txt}")
        lines.append("")
        lines.append(_language_reminder(lang))
        return system_prompt, "\n".join(lines)

    system_prompt = (
        "You are a Senior Windows Kernel & BSOD Crash Analyst. "
        "Explain the stop code and suspected driver, list the most likely causes, "
        "and provide safe step-by-step fixes. "
        + _language_rule(lang)
    )
    lines = []
    if dump_finding.is_external:
        lines.append("Source: External machine (.dmp imported from another PC; do not assume local host OS/updates).")
        lines.append(f"Dump OS Build: {dmp.os_version} ({dmp.architecture})")
    else:
        lines.append(f"OS: {system_info.get('os', 'Windows')} ({dmp.os_version}, {dmp.architecture})")
    lines.extend([
        f"Dump Format: {dmp.dump_format}",
        f"File: {path_str}",
        f"Stop / Exception Code: {dmp.bugcheck_code} ({dmp.bugcheck_name})",
        f"Parameters: {', '.join(dmp.parameters) or 'N/A'}",
        f"Suspected Driver / Module: {dmp.suspected_driver or 'Unknown'}",
        f"Embedded/Loaded Modules (subset): {', '.join(dmp.modules[:20]) or 'None'}",
    ])
    if not dump_finding.is_external and dump_finding.correlations:
        corr_lines = [
            f"- {c.hotfix.hotfix_id} ({c.hotfix.description}) installed {c.hours_after}h before crash"
            for c in dump_finding.correlations
        ]
        lines.append("Recent Windows Updates:\n" + "\n".join(corr_lines))
    if not dump_finding.is_external and hardware_summary.strip():
        lines.append(f"Hardware Summary:\n{hardware_summary.strip()}")
    if windbg_txt:
        lines.append(f"WinDbg (!analyze -v) Summary:\n{windbg_txt}")
    lines.append("")
    lines.append(_language_reminder(lang))
    return system_prompt, "\n".join(lines)


def build_bsod_photo_prompt(
    ocr_text: str,
    stop_code_hex: str,
    stop_code_name: str,
    failed_driver: str,
    language: str,
    anonymize: bool = True,
    has_image: bool = True,
) -> tuple[str, str]:
    """Build strictly localized (system_prompt, user_prompt) for BSOD photo analysis."""
    lang = _norm_lang(language)
    clean_ocr = (ocr_text or "").strip()[:2000]
    if clean_ocr and anonymize:
        clean_ocr = anonymize_text(clean_ocr)

    if lang == "tr":
        system_prompt = (
            "Sen Kıdemli bir Windows Çekirdek ve Mavi Ekran (BSOD) Destek Uzmanısın. "
            "Paylaşılan mavi ekran fotoğrafını ve/veya OCR metnini incele. "
            "(1) Durdurma kodunu ve başarısız olan sürücüyü doğrula, "
            "(2) en olası nedenleri açıkla, "
            "(3) güvenli ve sıralı çözüm adımlarını ver. "
            + _language_rule(lang)
        )
        lines = [
            "Görsel Eklendi: Evet (fotoğraftaki hata kodunu ve dosya adını da doğrula)" if has_image else "Görsel Eklendi: Hayır (yalnızca OCR metni gönderildi)",
            f"Yerel OCR'dan Tespit Edilen Kod: {stop_code_hex or 'Bulunamadı'} {f'({stop_code_name})' if stop_code_name else ''}".strip(),
            f"Yerel OCR'dan Tespit Edilen Sürücü: {failed_driver or 'Bulunamadı'}",
            f"Yerel OCR Metni:\n{clean_ocr or '(boş)'}",
            "",
            _language_reminder(lang),
        ]
        return system_prompt, "\n".join(lines)

    if lang == "es":
        system_prompt = (
            "Eres un Especialista Senior en Núcleo de Windows y Pantallas Azules (BSOD). "
            "Analiza la foto de la pantalla azul y/o el texto OCR proporcionado. "
            "(1) Verifica el código de detención y el controlador afectado, "
            "(2) explica las causas más probables, "
            "(3) ofrece pasos seguros y ordenados para solucionarlo. "
            + _language_rule(lang)
        )
        lines = [
            "Imagen adjunta: Sí (verifica visualmente el código de detención y el archivo)" if has_image else "Imagen adjunta: No (solo texto OCR)",
            f"Código detectado por OCR local: {stop_code_hex or 'No encontrado'} {f'({stop_code_name})' if stop_code_name else ''}".strip(),
            f"Controlador detectado por OCR local: {failed_driver or 'No encontrado'}",
            f"Texto OCR local:\n{clean_ocr or '(vacío)'}",
            "",
            _language_reminder(lang),
        ]
        return system_prompt, "\n".join(lines)

    system_prompt = (
        "You are a Senior Windows Kernel & BSOD Support Specialist. "
        "Inspect the provided Blue Screen photo and/or OCR text. "
        "(1) Verify the Stop Code and failed driver, "
        "(2) explain the most likely root causes, "
        "(3) provide safe ordered troubleshooting steps. "
        + _language_rule(lang)
    )
    lines = [
        "Image Attached: Yes (also verify the stop code and filename visually)" if has_image else "Image Attached: No (OCR text only)",
        f"Detected Code from Local OCR: {stop_code_hex or 'Not found'} {f'({stop_code_name})' if stop_code_name else ''}".strip(),
        f"Detected Driver from Local OCR: {failed_driver or 'Not found'}",
        f"Local OCR Text:\n{clean_ocr or '(empty)'}",
        "",
        _language_reminder(lang),
    ]
    return system_prompt, "\n".join(lines)


def build_incident_prompt(
    incident: CorrelatedIncident,
    system_info: dict[str, str],
    language: str,
    anonymize: bool = True,
    hardware_summary: str = "",
    related_updates: list | None = None,
    related_drivers: list | None = None,
) -> tuple[str, str]:
    """Build strictly localized (system_prompt, user_prompt) for a correlated root-cause incident."""
    lang = _norm_lang(language)
    title_str = str(incident.title.get(lang) or incident.title.get("en") or incident.incident_id)
    cause_str = str(incident.probable_cause.get(lang) or incident.probable_cause.get("en") or "")

    timeline_lines: list[str] = []
    for ref in incident.timeline[:12]:
        ref_title = anonymize_text(ref.title) if anonymize else ref.title
        src = ref.provider if ref.is_dump else f"{ref.provider} ({ref.event_id})"
        timeline_lines.append(
            f"- [{ref.timestamp.strftime('%Y-%m-%d %H:%M')}] ({ref.severity.upper()}) {src} x{ref.count}: {ref_title}"
        )

    upd_lines: list[str] = []
    for u in (related_updates or [])[:5]:
        u_title = str(getattr(u, "title", u))
        if anonymize:
            u_title = anonymize_text(u_title)
        upd_lines.append(f"- {u_title}")

    drv_lines: list[str] = []
    for dr in (related_drivers or [])[:6]:
        drv_lines.append(f"- {dr}")

    hw_clean = anonymize_text(hardware_summary.strip()) if (anonymize and hardware_summary.strip()) else hardware_summary.strip()

    if lang == "tr":
        system_prompt = (
            "Sen Kıdemli bir Windows Kök Neden ve Güvenilirlik Mühendisisin. "
            "Birbiriyle ilişkilendirilmiş bu olay zincirini analiz et: "
            "(1) tek bir ortak kök neden hipotezi kur, "
            "(2) olayların zaman çizelgesiyle sürücü/donanım/güncelleme ilişkisini açıkla, "
            "(3) öncelik sırasına göre güvenli ve uygulanabilir 3 çözüm adımı ver. "
            + _language_rule(lang)
        )
        lines = [
            f"İşletim Sistemi: {system_info.get('os', 'Windows')} ({system_info.get('version', '')}, {system_info.get('architecture', '')})",
            f"Olay Kümesi: {title_str}",
            f"Etkilenen Donanım / Bileşen: {incident.affected_hardware}",
            f"Önem: {incident.severity} | Güven: {incident.confidence} | Durum: {incident.status}",
            f"İlişkili Olay Sayısı: {incident.related_event_count} ({incident.distinct_sources} farklı kaynak)",
            f"Sürücüler: {', '.join(incident.drivers) or 'Yok'}",
            f"Olası Neden Özeti: {cause_str}",
        ]
        if hw_clean:
            lines.append(f"Donanım & Disk Sağlığı:\n{hw_clean}")
        if timeline_lines:
            lines.append("Zaman Çizelgesi:\n" + "\n".join(timeline_lines))
        if upd_lines:
            lines.append("İlişkili Güncellemeler:\n" + "\n".join(upd_lines))
        if drv_lines:
            lines.append("İlgili Sürücü Sürümleri:\n" + "\n".join(drv_lines))
        lines.append("")
        lines.append(_language_reminder(lang))
        return system_prompt, "\n".join(lines)

    if lang == "es":
        system_prompt = (
            "Eres un Ingeniero Senior de Causa Raíz y Confiabilidad de Windows. "
            "Analiza esta cadena correlacionada de incidentes: "
            "(1) plantea una hipótesis única de causa raíz, "
            "(2) conecta la línea de tiempo con controladores, hardware y actualizaciones, "
            "(3) propone 3 pasos de solución seguros y priorizados. "
            + _language_rule(lang)
        )
        lines = [
            f"Sistema Operativo: {system_info.get('os', 'Windows')} ({system_info.get('version', '')}, {system_info.get('architecture', '')})",
            f"Incidente: {title_str}",
            f"Hardware / Componente afectado: {incident.affected_hardware}",
            f"Gravedad: {incident.severity} | Confianza: {incident.confidence} | Estado: {incident.status}",
            f"Eventos relacionados: {incident.related_event_count} ({incident.distinct_sources} fuentes)",
            f"Controladores: {', '.join(incident.drivers) or 'Ninguno'}",
            f"Resumen probable: {cause_str}",
        ]
        if hw_clean:
            lines.append(f"Hardware y salud de discos:\n{hw_clean}")
        if timeline_lines:
            lines.append("Línea de tiempo:\n" + "\n".join(timeline_lines))
        if upd_lines:
            lines.append("Actualizaciones relacionadas:\n" + "\n".join(upd_lines))
        if drv_lines:
            lines.append("Versiones de controladores:\n" + "\n".join(drv_lines))
        lines.append("")
        lines.append(_language_reminder(lang))
        return system_prompt, "\n".join(lines)

    system_prompt = (
        "You are a Senior Windows Root-Cause & Reliability Engineer. "
        "Analyze this correlated incident cluster: "
        "(1) identify the single most likely unifying root cause, "
        "(2) connect the timeline with drivers, hardware, and updates, "
        "(3) give 3 prioritized, safe, concrete remediation steps. "
        + _language_rule(lang)
    )
    lines = [
        f"OS: {system_info.get('os', 'Windows')} ({system_info.get('version', '')}, {system_info.get('architecture', '')})",
        f"Incident: {title_str}",
        f"Affected Hardware / Component: {incident.affected_hardware}",
        f"Severity: {incident.severity} | Confidence: {incident.confidence} | Status: {incident.status}",
        f"Related Events: {incident.related_event_count} ({incident.distinct_sources} distinct sources)",
        f"Drivers: {', '.join(incident.drivers) or 'None'}",
        f"Probable Cause Summary: {cause_str}",
    ]
    if hw_clean:
        lines.append(f"Hardware & Disk Health:\n{hw_clean}")
    if timeline_lines:
        lines.append("Timeline:\n" + "\n".join(timeline_lines))
    if upd_lines:
        lines.append("Related Updates:\n" + "\n".join(upd_lines))
    if drv_lines:
        lines.append("Related Driver Versions:\n" + "\n".join(drv_lines))
    lines.append("")
    lines.append(_language_reminder(lang))
    return system_prompt, "\n".join(lines)


def build_system_advisor_prompt(
    report: AnalysisReport,
    system_info: dict[str, str],
    language: str,
    anonymize: bool = True,
) -> tuple[str, str]:
    """Build strictly localized system-wide executive summary & Top 3 action plan prompt."""
    lang = _norm_lang(language)
    cat_summary = ", ".join(f"{c.key}={c.score}/100 ({c.issue_count})" for c in report.category_scores)

    inc_lines: list[str] = []
    for inc in report.incidents[:5]:
        t = str(inc.title.get(lang) or inc.title.get("en") or inc.incident_id)
        inc_lines.append(f"- [{inc.severity.upper()}] {t} ({inc.affected_hardware}, {inc.related_event_count} events)")

    dmp_lines: list[str] = []
    for df in report.dump_findings[:5]:
        d = df.dump
        tag = "LKR" if df.is_live_kernel else ("EXT" if df.is_external else ("APP" if df.is_user_mode else "BSOD"))
        dmp_lines.append(f"- [{tag}] {d.filename}: {d.bugcheck_code} {d.bugcheck_name} | driver={d.suspected_driver or 'unknown'}")

    upd_lines: list[str] = []
    for u in report.update_entries[:5]:
        u_title = anonymize_text(u.title) if anonymize else u.title
        dt = u.installed_on.strftime("%Y-%m-%d") if u.installed_on else "N/A"
        upd_lines.append(f"- [{u.category}] {u_title} ({dt}, impact={getattr(u, 'impact_level', 'none')})")

    drv_lines: list[str] = []
    if report.driver_scan:
        for g in report.driver_scan.gpus[:4]:
            if getattr(g, "is_disabled", False):
                state_note = "disabled"
            elif (not getattr(g, "is_active_display", True)) and g.health_state == "healthy":
                state_note = "inactive_no_display"
            else:
                state_note = g.health_state
            drv_lines.append(
                f"- GPU: {g.name} v{g.friendly_version} ({g.age_days}d old, crashes={g.crash_count}, state={state_note})"
            )
        for dr in report.driver_scan.drivers:
            has_real_err = dr.error_code not in (0, 22, 24, 45)
            is_inactive = (
                getattr(dr, "is_disabled", False)
                or not getattr(dr, "is_present", True)
                or getattr(dr, "is_unused_aux", False)
            )
            if is_inactive and not has_real_err and dr.related_events < 2:
                continue
            if has_real_err or dr.related_events > 0 or (not dr.is_signed and not is_inactive):
                drv_lines.append(
                    f"- PnP: {dr.device_name} v{dr.driver_version} (err={dr.error_code}, events={dr.related_events}, signed={dr.is_signed})"
                )
            if len(drv_lines) >= 8:
                break

    hw_summary = format_hardware_summary(report.hardware_scan, anonymize=anonymize)
    wer_lines: list[str] = []
    for c in (getattr(report, "app_crashes", None) or [])[:4]:
        shell_tag = " [SHELL]" if c.is_system_shell else ""
        code_txt = f" ({c.exception_code})" if c.exception_code else ""
        wer_lines.append(f"- {c.app_name}{shell_tag}: module={c.faulting_module}{code_txt}, x{c.crash_count}")

    if lang == "tr":
        system_prompt = (
            "Sen Kıdemli bir Windows Sistem Danışmanısın. "
            "Tüm sistem tarama özetini değerlendirip: "
            "(1) 2-3 cümlelik net bir genel durum özeti, "
            "(2) etki sırasına göre en kritik 3 somut ve güvenli aksiyon adımı (1., 2., 3.) sun. "
            "Gereksiz teknik dolgu yapma. "
            + _language_rule(lang)
        )
        lines = [
            f"OS: {system_info.get('os', 'Windows')} ({system_info.get('version', '')}, {system_info.get('architecture', '')})",
            f"Tarama Penceresi: {report.days} gün",
            f"Sağlık Skoru: {report.health_score}/100 ({report.health_status}) | Alt Skorlar: {cat_summary}",
            f"BSOD: {report.bsod_dump_count} | LiveKernel: {report.live_kernel_dump_count} | Uygulama Çökmesi: {report.app_dump_count} | Kritik Olay: {report.critical_event_count}",
        ]
        if inc_lines:
            lines.append("Öne Çıkan Olay Kümeleri:\n" + "\n".join(inc_lines))
        if dmp_lines:
            lines.append("Son Dökümler:\n" + "\n".join(dmp_lines))
        if wer_lines:
            lines.append("Uygulama Çökme Geçmişi (WER):\n" + "\n".join(wer_lines))
        if hw_summary:
            lines.append("Donanım & Disk Sağlığı:\n" + hw_summary)
        if upd_lines:
            lines.append("Son Güncellemeler:\n" + "\n".join(upd_lines))
        if drv_lines:
            lines.append("Dikkat Çeken Sürücüler:\n" + "\n".join(drv_lines))
        lines.append("")
        lines.append(_language_reminder(lang))
        return system_prompt, "\n".join(lines)

    if lang == "es":
        system_prompt = (
            "Eres un Asesor Senior de Sistemas Windows. "
            "Evalúa el resumen completo del análisis y entrega: "
            "(1) un diagnóstico ejecutivo de 2-3 frases, "
            "(2) los 3 pasos de acción prioritarios, concretos y seguros (1., 2., 3.). "
            "Sé directo y práctico. "
            + _language_rule(lang)
        )
        lines = [
            f"OS: {system_info.get('os', 'Windows')} ({system_info.get('version', '')}, {system_info.get('architecture', '')})",
            f"Ventana: {report.days} días",
            f"Salud: {report.health_score}/100 ({report.health_status}) | Categorías: {cat_summary}",
            f"BSOD: {report.bsod_dump_count} | LiveKernel: {report.live_kernel_dump_count} | Apps: {report.app_dump_count} | Críticos: {report.critical_event_count}",
        ]
        if inc_lines:
            lines.append("Incidentes principales:\n" + "\n".join(inc_lines))
        if dmp_lines:
            lines.append("Volcados recientes:\n" + "\n".join(dmp_lines))
        if wer_lines:
            lines.append("Historial de fallos de apps (WER):\n" + "\n".join(wer_lines))
        if hw_summary:
            lines.append("Hardware y discos:\n" + hw_summary)
        if upd_lines:
            lines.append("Actualizaciones recientes:\n" + "\n".join(upd_lines))
        if drv_lines:
            lines.append("Controladores destacados:\n" + "\n".join(drv_lines))
        lines.append("")
        lines.append(_language_reminder(lang))
        return system_prompt, "\n".join(lines)

    system_prompt = (
        "You are a Senior Windows Systems Advisor. "
        "Review this complete diagnostic snapshot and deliver: "
        "(1) a concise 2-3 sentence executive summary of system health, "
        "(2) the Top 3 prioritized, concrete, safe next actions (1., 2., 3.). "
        "Stay concise and actionable. "
        + _language_rule(lang)
    )
    lines = [
        f"OS: {system_info.get('os', 'Windows')} ({system_info.get('version', '')}, {system_info.get('architecture', '')})",
        f"Scan Window: {report.days} days",
        f"Health Score: {report.health_score}/100 ({report.health_status}) | Breakdown: {cat_summary}",
        f"BSOD: {report.bsod_dump_count} | LiveKernel: {report.live_kernel_dump_count} | App Dumps: {report.app_dump_count} | Critical Events: {report.critical_event_count}",
    ]
    if inc_lines:
        lines.append("Top Correlated Incidents:\n" + "\n".join(inc_lines))
    if dmp_lines:
        lines.append("Recent Dumps:\n" + "\n".join(dmp_lines))
    if wer_lines:
        lines.append("Recent App Crashes (WER):\n" + "\n".join(wer_lines))
    if hw_summary:
        lines.append("Hardware & Disk Health:\n" + hw_summary)
    if upd_lines:
        lines.append("Recent Updates:\n" + "\n".join(upd_lines))
    if drv_lines:
        lines.append("Notable Drivers:\n" + "\n".join(drv_lines))
    lines.append("")
    lines.append(_language_reminder(lang))
    return system_prompt, "\n".join(lines)


def _encode_image_for_vision(image_path: str) -> tuple[str, str]:
    """Read an image and return (mime_type, base64_data), converting BMP/WEBP to PNG for compatibility."""
    path = Path(image_path)
    ext = path.suffix.lower()
    if ext in {".bmp", ".webp"}:
        img = QImage(str(path))
        if img.isNull():
            raise ValueError(f"Could not decode image: {path.name}")
        buf = QBuffer()
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        if not img.save(buf, "PNG"):
            raise ValueError(f"Could not convert image to PNG: {path.name}")
        raw_bytes = bytes(buf.data())
        return "image/png", base64.b64encode(raw_bytes).decode("ascii")

    raw_bytes = path.read_bytes()
    guessed, _ = mimetypes.guess_type(path.name)
    mime = guessed if guessed in {"image/png", "image/jpeg", "image/gif"} else "image/png"
    return mime, base64.b64encode(raw_bytes).decode("ascii")


class LocalAIWorker(QThread):
    """Streaming worker thread supporting Ollama, LM Studio, OpenRouter, and Gemini API."""

    chunk_received = pyqtSignal(str)
    finished_text = pyqtSignal(str)
    failed = pyqtSignal(str)

    def __init__(
        self,
        config: AIConfig,
        system_prompt: str,
        user_prompt: str,
        image_path: str | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.config = config
        self.system_prompt = system_prompt
        self.user_prompt = user_prompt
        self.image_path = image_path
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        if not self.config.is_configured:
            self.failed.emit("AI provider, model, or API key is not configured.")
            return

        url = normalize_base_url(self.config.provider, self.config.base_url)
        accumulated: list[str] = []

        image_mime = ""
        image_b64 = ""
        if self.image_path:
            try:
                image_mime, image_b64 = _encode_image_for_vision(self.image_path)
            except Exception as exc:
                self.failed.emit(str(exc))
                return

        try:
            if self.config.provider == "ollama":
                user_msg: dict = {"role": "user", "content": self.user_prompt}
                if image_b64:
                    user_msg["images"] = [image_b64]
                messages = [
                    {"role": "system", "content": self.system_prompt},
                    user_msg,
                ]
                endpoint = f"{url}/api/chat"
                payload = {
                    "model": self.config.model,
                    "messages": messages,
                    "stream": True,
                }
                with requests.post(
                    endpoint,
                    json=payload,
                    stream=True,
                    timeout=(6, self.config.timeout),
                ) as resp:
                    resp.encoding = "utf-8"
                    if not resp.ok:
                        self.failed.emit(_format_http_error(resp))
                        return
                    for raw_bytes in resp.iter_lines(decode_unicode=False):
                        if self._cancelled:
                            break
                        if not raw_bytes:
                            continue
                        raw_line = raw_bytes.decode("utf-8", errors="replace")
                        try:
                            chunk = json.loads(raw_line)
                        except json.JSONDecodeError:
                            continue
                        token = chunk.get("message", {}).get("content", "")
                        if token:
                            accumulated.append(token)
                            self.chunk_received.emit(token)
                        if chunk.get("done"):
                            break

            elif self.config.provider == "gemini":
                model_id = self.config.model.strip()
                if model_id.startswith("models/"):
                    model_id = model_id[7:]
                endpoint = f"{url}/models/{model_id}:streamGenerateContent?alt=sse"
                user_parts: list[dict] = [{"text": self.user_prompt}]
                if image_b64:
                    user_parts.append({"inlineData": {"mimeType": image_mime, "data": image_b64}})
                payload = {
                    "systemInstruction": {"parts": [{"text": self.system_prompt}]},
                    "contents": [{"role": "user", "parts": user_parts}],
                }
                headers = {"x-goog-api-key": self.config.api_key.strip()}
                with requests.post(
                    endpoint,
                    json=payload,
                    headers=headers,
                    stream=True,
                    timeout=(10, self.config.timeout),
                ) as resp:
                    resp.encoding = "utf-8"
                    if not resp.ok:
                        self.failed.emit(_format_http_error(resp))
                        return
                    for raw_bytes in resp.iter_lines(decode_unicode=False):
                        if self._cancelled:
                            break
                        if not raw_bytes:
                            continue
                        raw_line = raw_bytes.decode("utf-8", errors="replace")
                        if not raw_line.startswith("data:"):
                            continue
                        data_part = raw_line[5:].strip()
                        if not data_part or data_part == "[DONE]":
                            continue
                        try:
                            chunk = json.loads(data_part)
                        except json.JSONDecodeError:
                            continue
                        candidates = chunk.get("candidates") or []
                        if not candidates:
                            continue
                        parts = candidates[0].get("content", {}).get("parts") or []
                        for part in parts:
                            token = part.get("text", "")
                            if token:
                                accumulated.append(token)
                                self.chunk_received.emit(token)

            else:
                # lmstudio or openrouter (OpenAI-compatible SSE)
                if image_b64:
                    user_content: str | list[dict] = [
                        {"type": "text", "text": self.user_prompt},
                        {"type": "image_url", "image_url": {"url": f"data:{image_mime};base64,{image_b64}"}},
                    ]
                else:
                    user_content = self.user_prompt
                messages = [
                    {"role": "system", "content": self.system_prompt},
                    {"role": "user", "content": user_content},
                ]
                endpoint = f"{url}/chat/completions" if url.endswith("/v1") else f"{url}/v1/chat/completions"
                headers = _openrouter_headers(self.config.api_key) if self.config.provider == "openrouter" else {}
                payload = {
                    "model": self.config.model,
                    "messages": messages,
                    "stream": True,
                    "temperature": 0.25,
                }
                with requests.post(
                    endpoint,
                    json=payload,
                    headers=headers,
                    stream=True,
                    timeout=(10, self.config.timeout),
                ) as resp:
                    resp.encoding = "utf-8"
                    if not resp.ok:
                        self.failed.emit(_format_http_error(resp))
                        return
                    for raw_bytes in resp.iter_lines(decode_unicode=False):
                        if self._cancelled:
                            break
                        if not raw_bytes:
                            continue
                        raw_line = raw_bytes.decode("utf-8", errors="replace")
                        if not raw_line.startswith("data:"):
                            continue
                        data_part = raw_line[5:].strip()
                        if data_part == "[DONE]":
                            break
                        try:
                            chunk = json.loads(data_part)
                        except json.JSONDecodeError:
                            continue
                        choices = chunk.get("choices", [])
                        if not choices:
                            continue
                        token = choices[0].get("delta", {}).get("content", "")
                        if token:
                            accumulated.append(token)
                            self.chunk_received.emit(token)

            if not self._cancelled:
                self.finished_text.emit("".join(accumulated))
        except Exception as exc:
            if not self._cancelled:
                self.failed.emit(str(exc))
