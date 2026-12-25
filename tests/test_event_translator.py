"""Smoke tests for offline trilingual event message translation."""

from __future__ import annotations

import unittest

from core.event_translator import translate_event_message


class TestEventTranslator(unittest.TestCase):
    def test_translate_6008_across_languages(self) -> None:
        sample = "The previous system shutdown at 14:22:10 on ‎12/‎24/‎2026 was unexpected."
        for lang in ("tr", "es", "en"):
            text, _changed = translate_event_message(sample, lang)
            self.assertTrue(text.strip())
            self.assertIsInstance(_changed, bool)

    def test_empty_message_is_safe(self) -> None:
        text, changed = translate_event_message("", "tr")
        self.assertEqual(text, "")
        self.assertFalse(changed)


if __name__ == "__main__":
    unittest.main()
