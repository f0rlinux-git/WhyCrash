"""Live bilingual (EN/TR) translator with Qt signal emission."""

from __future__ import annotations

import json
import locale
from typing import Any

from PyQt6.QtCore import QLocale, QObject, QSettings, pyqtSignal

from .utils import APP_NAME, resource_path

SUPPORTED_LANGUAGES = ("en", "tr", "es")


def _detect_default_language() -> str:
    try:
        qt_name = QLocale.system().name().lower()
        if qt_name.startswith("tr"):
            return "tr"
        if qt_name.startswith("es"):
            return "es"
    except Exception:
        pass
    try:
        sys_loc = (locale.getdefaultlocale()[0] or "").lower()
        if sys_loc.startswith("tr"):
            return "tr"
        if sys_loc.startswith("es"):
            return "es"
    except Exception:
        pass
    return "en"


class Translator(QObject):
    """Loads locales/*.json and emits language_changed for instant UI retranslation."""

    language_changed = pyqtSignal(str)

    def __init__(self, initial_lang: str | None = None, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._catalogs: dict[str, dict[str, str]] = {}
        self._load_catalogs()

        settings = QSettings(APP_NAME, APP_NAME)
        saved = settings.value("ui/language", "", type=str)
        chosen = initial_lang or saved or _detect_default_language()
        self._language = chosen if chosen in SUPPORTED_LANGUAGES else "en"

    def _load_catalogs(self) -> None:
        for lang in SUPPORTED_LANGUAGES:
            path = resource_path(f"locales/{lang}.json")
            try:
                with path.open("r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    self._catalogs[lang] = {str(k): str(v) for k, v in data.items()}
                else:
                    self._catalogs[lang] = {}
            except Exception:
                self._catalogs[lang] = {}

    @property
    def language(self) -> str:
        return self._language

    def set_language(self, lang: str) -> None:
        lang = lang.lower().strip()
        if lang not in SUPPORTED_LANGUAGES or lang == self._language:
            return
        self._language = lang
        QSettings(APP_NAME, APP_NAME).setValue("ui/language", lang)
        self.language_changed.emit(lang)

    def toggle_language(self) -> str:
        idx = SUPPORTED_LANGUAGES.index(self._language) if self._language in SUPPORTED_LANGUAGES else 0
        new_lang = SUPPORTED_LANGUAGES[(idx + 1) % len(SUPPORTED_LANGUAGES)]
        self.set_language(new_lang)
        return new_lang

    def t(self, key: str, **kwargs: Any) -> str:
        catalog = self._catalogs.get(self._language, {})
        text = catalog.get(key)
        if text is None:
            text = self._catalogs.get("en", {}).get(key, key)
        if kwargs:
            try:
                return text.format(**kwargs)
            except Exception:
                return text
        return text

    def pick(self, localized: Any) -> Any:
        """Pick current language value from a {'en': ..., 'tr': ...} dictionary."""
        if isinstance(localized, dict):
            if self._language in localized:
                return localized[self._language]
            if "en" in localized:
                return localized["en"]
            if localized:
                return next(iter(localized.values()))
        return localized


_TRANSLATOR: Translator | None = None


def get_translator() -> Translator:
    global _TRANSLATOR
    if _TRANSLATOR is None:
        _TRANSLATOR = Translator()
    return _TRANSLATOR
