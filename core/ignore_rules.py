"""Custom Ignore / Mute rules persistence backed by QSettings."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Iterable

from PyQt6.QtCore import QSettings

from .utils import APP_NAME

_SETTINGS_KEY = "rules/custom_ignores"


@dataclass(slots=True)
class IgnoreRule:
    provider: str
    event_id: int
    note: str = ""


def make_ignore_key(provider: str, event_id: int) -> tuple[str, int]:
    return (provider.strip().lower(), int(event_id))


def rules_to_key_set(rules: Iterable[IgnoreRule]) -> set[tuple[str, int]]:
    return {make_ignore_key(r.provider, r.event_id) for r in rules if r.provider.strip()}


def load_ignore_rules(settings: QSettings | None = None) -> list[IgnoreRule]:
    store = settings if settings is not None else QSettings(APP_NAME, APP_NAME)
    raw = store.value(_SETTINGS_KEY, "[]", type=str) or "[]"
    try:
        items = json.loads(raw)
    except (ValueError, TypeError):
        return []
    if not isinstance(items, list):
        return []

    out: list[IgnoreRule] = []
    seen: set[tuple[str, int]] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        provider = str(item.get("provider") or "").strip()
        if not provider:
            continue
        try:
            event_id = int(item.get("event_id", 0))
        except (TypeError, ValueError):
            continue
        key = make_ignore_key(provider, event_id)
        if key in seen:
            continue
        seen.add(key)
        out.append(IgnoreRule(provider=provider, event_id=event_id, note=str(item.get("note") or "")))
    out.sort(key=lambda r: (r.provider.lower(), r.event_id))
    return out


def save_ignore_rules(rules: list[IgnoreRule], settings: QSettings | None = None) -> None:
    store = settings if settings is not None else QSettings(APP_NAME, APP_NAME)
    payload = [
        {"provider": r.provider.strip(), "event_id": int(r.event_id), "note": r.note}
        for r in rules
        if r.provider.strip()
    ]
    store.setValue(_SETTINGS_KEY, json.dumps(payload, ensure_ascii=False))
