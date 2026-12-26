"""Unit and headless UI tests for GitHub updater, SHA-256 verification, and trilingual changelog."""

from __future__ import annotations

import hashlib
import io
import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from core.i18n import Translator
from core.updater import (
    ReleaseUpdateInfo,
    UpdateCheckWorker,
    UpdateDownloadWorker,
    is_newer_version,
    load_local_changelog,
    parse_semver,
    parse_sha256sums,
    verify_file_sha256,
)
from ui.updates_changelog_dialog import AppUpdatesDialog


class _FakeHTTPResponse:
    def __init__(self, data: bytes, headers: dict[str, str] | None = None) -> None:
        self._buf = io.BytesIO(data)
        self.headers = headers or {"Content-Length": str(len(data))}

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


_QAPP: QApplication | None = None


def _ensure_qapp() -> QApplication:
    global _QAPP
    app = QApplication.instance()
    if app is None:
        _QAPP = QApplication([])
        app = _QAPP
    return app  # type: ignore[return-value]


class TestUpdaterHelpers(unittest.TestCase):
    def test_parse_semver_variants(self) -> None:
        self.assertEqual(parse_semver("1.4.0"), (1, 4, 0))
        self.assertEqual(parse_semver("v1.4.0"), (1, 4, 0))
        self.assertEqual(parse_semver("V2.10.3-beta.1"), (2, 10, 3))
        self.assertEqual(parse_semver("1.2"), (1, 2, 0))
        self.assertEqual(parse_semver("1.2.3+build.9"), (1, 2, 3))
        self.assertEqual(parse_semver(""), (0, 0, 0))
        self.assertEqual(parse_semver("invalid"), (0, 0, 0))

    def test_is_newer_version(self) -> None:
        self.assertTrue(is_newer_version("v1.4.0", "1.3.0"))
        self.assertTrue(is_newer_version("2.0.0", "v1.9.9"))
        self.assertFalse(is_newer_version("1.3.0", "1.3.0"))
        self.assertFalse(is_newer_version("v1.2.9", "1.3.0"))
        self.assertFalse(is_newer_version("1.4.0-rc1", "1.4.0"))

    def test_parse_sha256sums(self) -> None:
        h1 = "a" * 64
        h2 = "B" * 64
        text = (
            f"{h1}  OtherFile.zip\n"
            f"{h2} *WhyCrash.exe\n"
        )
        self.assertEqual(parse_sha256sums(text, "WhyCrash.exe"), h2.lower())
        self.assertEqual(parse_sha256sums(f"{h1}  ./WhyCrash-v1.4.0.exe\n", "WhyCrash-v1.4.0.exe"), h1)
        self.assertIsNone(parse_sha256sums(text, "Missing.exe"))
        self.assertIsNone(parse_sha256sums("not a valid checksum line", "WhyCrash.exe"))

    def test_verify_file_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "sample.bin"
            payload = b"WhyCrash SHA-256 verification test payload"
            fp.write_bytes(payload)
            expected = hashlib.sha256(payload).hexdigest()
            self.assertTrue(verify_file_sha256(fp, expected))
            self.assertTrue(verify_file_sha256(fp, expected.upper()))
            self.assertFalse(verify_file_sha256(fp, "0" * 64))
            self.assertFalse(verify_file_sha256(fp, "short"))
            self.assertFalse(verify_file_sha256(Path(td) / "nonexistent.bin", expected))

    def test_changelog_schema_and_trilingual_parity(self) -> None:
        entries = load_local_changelog()
        versions = [e.get("version") for e in entries]
        self.assertEqual(versions, ["1.4.0", "1.3.0", "1.2.0", "1.1.0", "1.0.0"])

        for entry in entries:
            ver = entry["version"]
            self.assertTrue(str(entry.get("date", "")).strip(), f"{ver} missing date")
            for field in ("title", "highlights"):
                self.assertIn(field, entry, f"{ver} missing {field}")
                for lang in ("en", "tr", "es"):
                    self.assertIn(lang, entry[field], f"{ver}.{field} missing {lang}")
                    val = entry[field][lang]
                    if field == "highlights":
                        self.assertIsInstance(val, list)
                        self.assertGreater(len(val), 0, f"{ver}.highlights.{lang} empty")
                        for item in val:
                            self.assertTrue(str(item).strip())
                    else:
                        self.assertTrue(str(val).strip(), f"{ver}.title.{lang} empty")


class TestUpdaterWorkers(unittest.TestCase):
    def setUp(self) -> None:
        _ensure_qapp()

    def _sample_payload(self, tag: str = "v1.4.0") -> bytes:
        return json.dumps(
            {
                "tag_name": tag,
                "name": f"WhyCrash {tag}",
                "published_at": "2026-12-26T00:00:00Z",
                "html_url": f"https://github.com/f0rlinux-git/WhyCrash/releases/tag/{tag}",
                "body": "Major update with Storage & Apps tab.",
                "assets": [
                    {
                        "name": "WhyCrash.exe",
                        "size": 1024,
                        "browser_download_url": f"https://github.com/f0rlinux-git/WhyCrash/releases/download/{tag}/WhyCrash.exe",
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "size": 128,
                        "browser_download_url": f"https://github.com/f0rlinux-git/WhyCrash/releases/download/{tag}/SHA256SUMS.txt",
                    },
                ],
            }
        ).encode("utf-8")

    def test_check_worker_newer_release(self) -> None:
        results: list[tuple[ReleaseUpdateInfo | None, str]] = []
        worker = UpdateCheckWorker(current_version="1.3.0")
        worker.check_finished.connect(lambda info, err: results.append((info, err)))
        with patch("core.updater.urllib.request.urlopen", return_value=_FakeHTTPResponse(self._sample_payload("v1.4.0"))):
            worker.run()
        self.assertEqual(len(results), 1)
        info, err = results[0]
        self.assertEqual(err, "")
        self.assertIsNotNone(info)
        assert info is not None
        self.assertTrue(info.is_newer)
        self.assertEqual(info.version, "1.4.0")
        self.assertTrue(info.exe_url.endswith("WhyCrash.exe"))
        self.assertTrue(info.checksums_url.endswith("SHA256SUMS.txt"))

    def test_check_worker_up_to_date(self) -> None:
        results: list[tuple[ReleaseUpdateInfo | None, str]] = []
        worker = UpdateCheckWorker(current_version="1.4.0")
        worker.check_finished.connect(lambda info, err: results.append((info, err)))
        with patch("core.updater.urllib.request.urlopen", return_value=_FakeHTTPResponse(self._sample_payload("v1.4.0"))):
            worker.run()
        info, err = results[0]
        self.assertEqual(err, "")
        assert info is not None
        self.assertFalse(info.is_newer)

    def test_check_worker_network_error(self) -> None:
        results: list[tuple[ReleaseUpdateInfo | None, str]] = []
        worker = UpdateCheckWorker(current_version="1.3.0")
        worker.check_finished.connect(lambda info, err: results.append((info, err)))
        with patch("core.updater.urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
            worker.run()
        info, err = results[0]
        self.assertIsNone(info)
        self.assertIn("offline", err)

    def test_download_worker_valid_sha256_success(self) -> None:
        exe_bytes = b"MZ" + b"WhyCrashBinary" * 200
        expected_sha = hashlib.sha256(exe_bytes).hexdigest()
        sums_bytes = f"{expected_sha}  WhyCrash.exe\n".encode("utf-8")

        release = ReleaseUpdateInfo(
            tag="v1.4.0",
            version="1.4.0",
            name="WhyCrash v1.4.0",
            published_at="2026-12-26T00:00:00Z",
            html_url="https://github.com/f0rlinux-git/WhyCrash/releases/tag/v1.4.0",
            body="Release notes",
            exe_url="https://github.com/f0rlinux-git/WhyCrash/releases/download/v1.4.0/WhyCrash.exe",
            exe_size=len(exe_bytes),
            checksums_url="https://github.com/f0rlinux-git/WhyCrash/releases/download/v1.4.0/SHA256SUMS.txt",
            is_newer=True,
        )

        def _fake_open(req, timeout=30):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.endswith("SHA256SUMS.txt"):
                return _FakeHTTPResponse(sums_bytes)
            return _FakeHTTPResponse(exe_bytes)

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td)
            finished: list[tuple[bool, str, str]] = []
            progress: list[int] = []
            worker = UpdateDownloadWorker(release, dest_dir=dest)
            worker.progress.connect(lambda pct, _d, _t: progress.append(pct))
            worker.download_finished.connect(lambda ok, path, msg: finished.append((ok, path, msg)))
            with patch("core.updater.urllib.request.urlopen", side_effect=_fake_open):
                worker.run()

            self.assertEqual(len(finished), 1)
            ok, path_str, digest = finished[0]
            self.assertTrue(ok)
            self.assertEqual(digest, expected_sha)
            self.assertTrue(Path(path_str).is_file())
            self.assertEqual(Path(path_str).read_bytes(), exe_bytes)
            self.assertEqual(progress[-1], 100)

    def test_download_worker_sha256_mismatch_deletes_file(self) -> None:
        exe_bytes = b"MZ" + b"TamperedData" * 50
        wrong_sha = "f" * 64
        sums_bytes = f"{wrong_sha}  WhyCrash.exe\n".encode("utf-8")

        release = ReleaseUpdateInfo(
            tag="v1.4.0",
            version="1.4.0",
            name="WhyCrash v1.4.0",
            published_at="2026-12-26T00:00:00Z",
            html_url="https://github.com/f0rlinux-git/WhyCrash/releases/tag/v1.4.0",
            body="Release notes",
            exe_url="https://github.com/f0rlinux-git/WhyCrash/releases/download/v1.4.0/WhyCrash.exe",
            exe_size=len(exe_bytes),
            checksums_url="https://github.com/f0rlinux-git/WhyCrash/releases/download/v1.4.0/SHA256SUMS.txt",
            is_newer=True,
        )

        def _fake_open(req, timeout=30):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.endswith("SHA256SUMS.txt"):
                return _FakeHTTPResponse(sums_bytes)
            return _FakeHTTPResponse(exe_bytes)

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td)
            finished: list[tuple[bool, str, str]] = []
            worker = UpdateDownloadWorker(release, dest_dir=dest)
            worker.download_finished.connect(lambda ok, path, msg: finished.append((ok, path, msg)))
            with patch("core.updater.urllib.request.urlopen", side_effect=_fake_open):
                worker.run()

            self.assertEqual(len(finished), 1)
            ok, path_str, msg = finished[0]
            self.assertFalse(ok)
            self.assertEqual(path_str, "")
            self.assertEqual(msg, "SHA-256 mismatch")
            self.assertFalse((dest / "WhyCrash-v1.4.0.exe").exists())


class TestAppUpdatesDialogUI(unittest.TestCase):
    def setUp(self) -> None:
        _ensure_qapp()

    def test_dialog_renders_in_all_languages_and_themes(self) -> None:
        tr = Translator(initial_lang="en")
        dlg = AppUpdatesDialog(translator=tr, theme="dark", current_version="1.3.0")
        try:
            for lang in ("en", "tr", "es"):
                tr._language = lang
                dlg.retranslate_ui()
                self.assertGreaterEqual(dlg.changelog_layout.count(), 5)
                self.assertTrue(dlg.current_badge.text().strip())
                self.assertTrue(dlg.check_btn.text().strip())
                if lang == "en":
                    self.assertIn("&&", dlg.download_btn.text())

            from PyQt6.QtWidgets import QSizePolicy
            self.assertEqual(dlg.current_badge.sizePolicy().verticalPolicy(), QSizePolicy.Policy.Fixed)
            self.assertEqual(dlg.release_tag_badge.sizePolicy().verticalPolicy(), QSizePolicy.Policy.Fixed)

            dlg.apply_theme("light")
            dlg.apply_theme("dark")

            # Simulate receiving a newer remote release
            info = ReleaseUpdateInfo(
                tag="v1.4.0",
                version="1.4.0",
                name="WhyCrash v1.4.0",
                published_at="2026-12-26T00:00:00Z",
                html_url="https://github.com/f0rlinux-git/WhyCrash/releases/tag/v1.4.0",
                body="New Storage & Apps tab and Live System Monitor.",
                exe_url="https://github.com/f0rlinux-git/WhyCrash/releases/download/v1.4.0/WhyCrash.exe",
                exe_size=45_000_000,
                checksums_url="https://github.com/f0rlinux-git/WhyCrash/releases/download/v1.4.0/SHA256SUMS.txt",
                is_newer=True,
            )
            dlg._on_check_finished(info, "")
            self.assertFalse(dlg.release_panel.isHidden())
            self.assertTrue(dlg.download_btn.isEnabled())
            self.assertFalse(dlg.remote_notes_lbl.isHidden())
            self.assertTrue(dlg.open_folder_btn.isHidden())

            # Simulate verified download completion
            dlg._on_download_finished(True, str(Path("C:/tmp/WhyCrash-v1.4.0.exe")), "a" * 64)
            self.assertFalse(dlg.open_folder_btn.isHidden())
            self.assertEqual(dlg.progress_bar.value(), 100)
        finally:
            dlg.close()


if __name__ == "__main__":
    unittest.main()
