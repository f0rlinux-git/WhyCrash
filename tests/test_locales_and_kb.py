"""Validate EN/TR/ES locale key parity and error_kb.json schema."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class TestLocalesAndKB(unittest.TestCase):
    def test_locales_have_identical_keys_and_nonempty_values(self) -> None:
        langs = ("en", "tr", "es")
        data: dict[str, dict] = {}
        for lang in langs:
            path = ROOT / "locales" / f"{lang}.json"
            self.assertTrue(path.exists(), f"Missing locale file: {path}")
            loaded = json.loads(path.read_text(encoding="utf-8"))
            self.assertIsInstance(loaded, dict)
            data[lang] = loaded

        en_keys = set(data["en"].keys())
        for lang in ("tr", "es"):
            cur_keys = set(data[lang].keys())
            self.assertEqual(
                en_keys - cur_keys,
                set(),
                f"Keys missing in {lang}.json: {sorted(en_keys - cur_keys)}",
            )
            self.assertEqual(
                cur_keys - en_keys,
                set(),
                f"Extra keys in {lang}.json: {sorted(cur_keys - en_keys)}",
            )

        for lang in langs:
            for k, v in data[lang].items():
                self.assertIsInstance(v, str, f"{lang}.json[{k}] is not a string")
                self.assertTrue(v.strip(), f"{lang}.json[{k}] is empty")

    def test_error_kb_trilingual_schema(self) -> None:
        kb_path = ROOT / "data" / "error_kb.json"
        self.assertTrue(kb_path.exists())
        payload = json.loads(kb_path.read_text(encoding="utf-8"))
        entries = payload["entries"] if isinstance(payload, dict) else payload
        self.assertIsInstance(entries, list)
        self.assertGreaterEqual(len(entries), 60)

        for i, entry in enumerate(entries):
            self.assertIsInstance(entry, dict, f"KB[{i}] not a dict")
            for field in ("title", "summary", "causes", "fixes"):
                self.assertIn(field, entry, f"KB[{i}] missing {field}")
                val = entry[field]
                self.assertIsInstance(val, dict, f"KB[{i}].{field} should be trilingual dict")
                for lang in ("en", "tr", "es"):
                    self.assertIn(lang, val, f"KB[{i}].{field} missing lang '{lang}'")
                    if field in ("causes", "fixes"):
                        self.assertIsInstance(val[lang], list, f"KB[{i}].{field}.{lang} should be list")
                        self.assertGreater(len(val[lang]), 0, f"KB[{i}].{field}.{lang} is empty")
                    else:
                        self.assertTrue(str(val[lang]).strip(), f"KB[{i}].{field}.{lang} is empty")


if __name__ == "__main__":
    unittest.main()
