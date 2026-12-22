"""100% local LLM client for Ollama and LM Studio (zero cloud calls)."""

from __future__ import annotations

import json
from dataclasses import dataclass

import requests
from PyQt6.QtCore import QSettings, QThread, pyqtSignal

from .analyzer import DiagnosticFinding, DumpFinding
from .utils import APP_NAME, anonymize_text

DEFAULT_OLLAMA_URL = "http://localhost:11434"
DEFAULT_LMSTUDIO_URL = "http://localhost:1234/v1"


@dataclass
class AIConfig:
    provider: str = "ollama"  # "ollama" | "lmstudio"
    base_url: str = DEFAULT_OLLAMA_URL
    model: str = ""
    anonymize: bool = True
    timeout: int = 120

    @classmethod
    def load(cls) -> "AIConfig":
        s = QSettings(APP_NAME, APP_NAME)
        provider = s.value("ai/provider", "ollama", type=str) or "ollama"
        default_url = DEFAULT_OLLAMA_URL if provider == "ollama" else DEFAULT_LMSTUDIO_URL
        base_url = s.value("ai/base_url", default_url, type=str) or default_url
        model = s.value("ai/model", "", type=str) or ""
        anonymize = s.value("ai/anonymize", True, type=bool)
        return cls(provider=provider, base_url=base_url.rstrip("/"), model=model, anonymize=anonymize)

    def save(self) -> None:
        s = QSettings(APP_NAME, APP_NAME)
        s.setValue("ai/provider", self.provider)
        s.setValue("ai/base_url", self.base_url.rstrip("/"))
        s.setValue("ai/model", self.model)
        s.setValue("ai/anonymize", self.anonymize)

    @property
    def is_configured(self) -> bool:
        return bool(self.base_url.strip() and self.model.strip())


def normalize_base_url(provider: str, base_url: str) -> str:
    url = (base_url or "").strip().rstrip("/")
    if not url:
        return DEFAULT_OLLAMA_URL if provider == "ollama" else DEFAULT_LMSTUDIO_URL
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return url


def discover_models(provider: str, base_url: str, timeout: int = 4) -> tuple[bool, list[str], str]:
    """Discover available local models from Ollama (/api/tags) or LM Studio (/v1/models)."""
    url = normalize_base_url(provider, base_url)
    try:
        if provider == "ollama":
            endpoint = f"{url}/api/tags"
            resp = requests.get(endpoint, timeout=timeout)
            resp.raise_for_status()
            data = resp.json()
            models = [m.get("name", "") for m in data.get("models", []) if m.get("name")]
            return True, models, ""
        else:
            endpoint = f"{url}/models" if url.endswith("/v1") else f"{url}/v1/models"
            resp = requests.get(endpoint, timeout=timeout)
            resp.raise_for_status()
            data = resp.json()
            models = [m.get("id", "") for m in data.get("data", []) if m.get("id")]
            return True, models, ""
    except requests.RequestException as exc:
        return False, [], str(exc)
    except ValueError as exc:
        return False, [], f"Invalid JSON response: {exc}"


class ModelDiscoveryWorker(QThread):
    """Async wrapper for discovering Ollama / LM Studio models without blocking the dialog."""

    finished_discovery = pyqtSignal(bool, list, str)

    def __init__(self, provider: str, base_url: str, parent=None) -> None:
        super().__init__(parent)
        self.provider = provider
        self.base_url = base_url

    def run(self) -> None:
        ok, models, err = discover_models(self.provider, self.base_url)
        self.finished_discovery.emit(ok, models, err)


def _language_instruction(language: str) -> str:
    if language == "tr":
        return "Yanıtını açık, teknik ama anlaşılır Türkçe ile ve kısa madde işaretleriyle ver."
    return "Respond in clear, practical English using concise bullet points."


def build_event_prompt(
    finding: DiagnosticFinding,
    system_info: dict[str, str],
    language: str,
    anonymize: bool = True,
) -> tuple[str, str]:
    """Build (system_prompt, user_prompt) for a grouped Windows Event finding."""
    system_prompt = (
        "You are a Senior Windows Systems & Reliability Engineer. "
        "Analyze the Windows Event Log finding and give: (1) likely root cause, "
        "(2) safe ordered troubleshooting steps, and (3) what to check next if it recurs. "
        "Do not invent fake registry hacks. "
        + _language_instruction(language)
    )

    msg = finding.group.sample_message[:1800]
    if anonymize:
        msg = anonymize_text(msg)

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
    lines.append(f"Sample Event Message:\n{msg}")

    return system_prompt, "\n".join(lines)


def build_dump_prompt(
    dump_finding: DumpFinding,
    system_info: dict[str, str],
    language: str,
    anonymize: bool = True,
) -> tuple[str, str]:
    """Build (system_prompt, user_prompt) for a BSOD/Minidump finding."""
    system_prompt = (
        "You are a Senior Windows Kernel & BSOD Crash Analyst. "
        "Explain the stop code and suspected driver, list the most likely causes, "
        "and provide safe step-by-step fixes. "
        + _language_instruction(language)
    )
    dmp = dump_finding.dump
    path_str = anonymize_text(dmp.path) if anonymize else dmp.path
    corr_lines = [
        f"- {c.hotfix.hotfix_id} ({c.hotfix.description}) installed {c.hours_after}h before crash"
        for c in dump_finding.correlations
    ]
    lines = [
        f"OS: {system_info.get('os', 'Windows')} ({dmp.os_version}, {dmp.architecture})",
        f"Dump Format: {dmp.dump_format}",
        f"File: {path_str}",
        f"Stop / Exception Code: {dmp.bugcheck_code} ({dmp.bugcheck_name})",
        f"Parameters: {', '.join(dmp.parameters) or 'N/A'}",
        f"Suspected Driver / Module: {dmp.suspected_driver or 'Unknown'}",
        f"Embedded/Loaded Modules (subset): {', '.join(dmp.modules[:20]) or 'None'}",
    ]
    if corr_lines:
        lines.append("Recent Windows Updates:\n" + "\n".join(corr_lines))

    return system_prompt, "\n".join(lines)


class LocalAIWorker(QThread):
    """Streaming worker thread supporting Ollama (/api/chat) and LM Studio (/v1/chat/completions)."""

    chunk_received = pyqtSignal(str)
    finished_text = pyqtSignal(str)
    failed = pyqtSignal(str)

    def __init__(
        self,
        config: AIConfig,
        system_prompt: str,
        user_prompt: str,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.config = config
        self.system_prompt = system_prompt
        self.user_prompt = user_prompt
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        if not self.config.is_configured:
            self.failed.emit("Local AI provider or model is not configured.")
            return

        url = normalize_base_url(self.config.provider, self.config.base_url)
        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": self.user_prompt},
        ]
        accumulated: list[str] = []

        try:
            if self.config.provider == "ollama":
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
                    timeout=(5, self.config.timeout),
                ) as resp:
                    resp.raise_for_status()
                    for raw_line in resp.iter_lines(decode_unicode=True):
                        if self._cancelled:
                            break
                        if not raw_line:
                            continue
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
            else:
                endpoint = f"{url}/chat/completions" if url.endswith("/v1") else f"{url}/v1/chat/completions"
                payload = {
                    "model": self.config.model,
                    "messages": messages,
                    "stream": True,
                    "temperature": 0.25,
                }
                with requests.post(
                    endpoint,
                    json=payload,
                    stream=True,
                    timeout=(5, self.config.timeout),
                ) as resp:
                    resp.raise_for_status()
                    for raw_line in resp.iter_lines(decode_unicode=True):
                        if self._cancelled:
                            break
                        if not raw_line or not raw_line.startswith("data:"):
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
