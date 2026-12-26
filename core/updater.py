"""GitHub Release update checker, safe SHA-256 verified downloader, and local changelog loader."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from PyQt6.QtCore import QObject, QThread, pyqtSignal

from .utils import APP_VERSION, resource_path

GITHUB_RELEASES_API = "https://api.github.com/repos/f0rlinux-git/WhyCrash/releases/latest"

_CHUNK_SIZE = 65536
_SEMVER_RE = re.compile(r"^\s*[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+._].*)?\s*$")
_SHA256_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")
_SAFE_VER_RE = re.compile(r"[^0-9A-Za-z.\-_]")


@dataclass
class ReleaseUpdateInfo:
    """Metadata for the latest GitHub release and its downloadable assets."""

    tag: str
    version: str
    name: str
    published_at: str
    html_url: str
    body: str
    exe_url: str
    exe_size: int
    checksums_url: str
    is_newer: bool
    exe_name: str = "WhyCrash.exe"


def parse_semver(version_str: str) -> tuple[int, int, int]:
    """Parse a version string (with optional leading 'v' and pre-release suffix) into (major, minor, patch)."""
    raw = str(version_str or "").strip()
    if not raw:
        return (0, 0, 0)
    match = _SEMVER_RE.match(raw)
    if not match:
        nums = re.findall(r"\d+", raw)
        if not nums:
            return (0, 0, 0)
        parts = [int(n) for n in nums[:3]]
        while len(parts) < 3:
            parts.append(0)
        return (parts[0], parts[1], parts[2])
    major = int(match.group(1) or 0)
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    return (major, minor, patch)


def is_newer_version(latest: str, current: str) -> bool:
    """Return True if semantic version `latest` is strictly greater than `current`."""
    return parse_semver(latest) > parse_semver(current)


def _is_safe_download_url(url: str) -> bool:
    if not url:
        return False
    parsed = urlparse(url.strip())
    return parsed.scheme.lower() == "https" and bool(parsed.netloc)


def load_local_changelog() -> list[dict[str, Any]]:
    """Load the bundled trilingual changelog entries from data/changelog.json."""
    path = resource_path("data/changelog.json")
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
        if isinstance(data, list):
            return [entry for entry in data if isinstance(entry, dict)]
    except Exception:
        pass
    return []


def parse_sha256sums(text: str, filename: str = "WhyCrash.exe") -> str | None:
    """Extract the lowercase 64-char SHA-256 hex digest matching `filename` from SHA256SUMS.txt."""
    if not text or not filename:
        return None
    target = Path(filename).name.lower()
    for line in text.splitlines():
        match = _SHA256_LINE_RE.match(line)
        if not match:
            continue
        digest, entry_name = match.group(1).lower(), match.group(2).strip()
        # Support Unix './WhyCrash.exe', Windows paths, and quoted names
        entry_base = entry_name.strip('"').replace("\\", "/").rsplit("/", 1)[-1].lower()
        if entry_base == target:
            return digest
    return None


def compute_file_sha256(path: Path) -> str:
    """Compute the lowercase hex SHA-256 digest of a file using streaming 64 KB reads."""
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def verify_file_sha256(path: Path, expected_hex: str) -> bool:
    """Verify that `path` exists and its SHA-256 digest matches `expected_hex` (case-insensitive)."""
    expected = str(expected_hex or "").strip().lower()
    if len(expected) != 64 or not re.fullmatch(r"[0-9a-f]{64}", expected):
        return False
    try:
        if not path.is_file():
            return False
        actual = compute_file_sha256(path)
        return actual == expected
    except Exception:
        return False


def get_default_download_dir() -> Path:
    """Return the user's Downloads directory if available, otherwise the system temp directory."""
    try:
        downloads = Path.home() / "Downloads"
        if downloads.is_dir():
            return downloads
    except Exception:
        pass
    return Path(tempfile.gettempdir())


def _extract_release_info(payload: dict[str, Any], current_version: str) -> ReleaseUpdateInfo:
    tag = str(payload.get("tag_name") or "").strip()
    version = tag.lstrip("vV").strip() or "0.0.0"
    name = str(payload.get("name") or tag or f"v{version}").strip()
    published_at = str(payload.get("published_at") or "").strip()
    html_url = str(payload.get("html_url") or "").strip()
    body = str(payload.get("body") or "").strip()

    exe_url = ""
    exe_size = 0
    exe_name = "WhyCrash.exe"
    checksums_url = ""
    fallback_exe: tuple[str, int, str] | None = None

    assets = payload.get("assets") or []
    if isinstance(assets, list):
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            a_name = str(asset.get("name") or "").strip()
            a_url = str(asset.get("browser_download_url") or "").strip()
            try:
                a_size = int(asset.get("size") or 0)
            except (TypeError, ValueError):
                a_size = 0
            low = a_name.lower()

            if low == "sha256sums.txt" and _is_safe_download_url(a_url):
                checksums_url = a_url
            elif low == "whycrash.exe" and _is_safe_download_url(a_url):
                exe_url = a_url
                exe_size = max(0, a_size)
                exe_name = a_name
            elif (
                fallback_exe is None
                and low.endswith(".exe")
                and "whycrash" in low
                and _is_safe_download_url(a_url)
            ):
                fallback_exe = (a_url, max(0, a_size), a_name)

    if not exe_url and fallback_exe is not None:
        exe_url, exe_size, exe_name = fallback_exe

    return ReleaseUpdateInfo(
        tag=tag,
        version=version,
        name=name,
        published_at=published_at,
        html_url=html_url,
        body=body,
        exe_url=exe_url,
        exe_size=exe_size,
        checksums_url=checksums_url,
        is_newer=is_newer_version(version, current_version),
        exe_name=exe_name,
    )


class UpdateCheckWorker(QThread):
    """Background worker that queries GitHub Releases API for the latest WhyCrash version."""

    check_finished = pyqtSignal(object, str)  # (ReleaseUpdateInfo | None, error)

    def __init__(
        self,
        current_version: str = APP_VERSION,
        api_url: str = GITHUB_RELEASES_API,
        timeout: int = 10,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._current_version = str(current_version or APP_VERSION)
        self._api_url = str(api_url or GITHUB_RELEASES_API)
        self._timeout = max(2, int(timeout))

    def run(self) -> None:
        req = urllib.request.Request(
            self._api_url,
            headers={
                "User-Agent": f"WhyCrash/{self._current_version}",
                "Accept": "application/vnd.github+json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                raw_bytes = resp.read()
            payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
            if not isinstance(payload, dict):
                self.check_finished.emit(None, "Unexpected GitHub API response format.")
                return
            info = _extract_release_info(payload, self._current_version)
            self.check_finished.emit(info, "")
        except urllib.error.HTTPError as exc:
            self.check_finished.emit(None, f"HTTP {exc.code}: {exc.reason}")
        except urllib.error.URLError as exc:
            self.check_finished.emit(None, str(exc.reason or exc))
        except Exception as exc:
            self.check_finished.emit(None, str(exc))


class UpdateDownloadWorker(QThread):
    """Safely downloads WhyCrash.exe to Downloads (or temp) and verifies its SHA-256 digest."""

    progress = pyqtSignal(int, int, int)  # (pct, downloaded_bytes, total_bytes)
    download_finished = pyqtSignal(bool, str, str)  # (ok, file_path, sha256_hex_or_error)

    def __init__(
        self,
        release: ReleaseUpdateInfo,
        dest_dir: Path | None = None,
        timeout: int = 30,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._release = release
        self._dest_dir = Path(dest_dir) if dest_dir is not None else get_default_download_dir()
        self._timeout = max(5, int(timeout))
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def _safe_target_path(self) -> Path:
        base_dir = self._dest_dir
        if not base_dir.is_dir():
            base_dir = Path(tempfile.gettempdir())
        clean_ver = _SAFE_VER_RE.sub("", self._release.version or "latest") or "latest"
        return base_dir / f"WhyCrash-v{clean_ver}.exe"

    def _fetch_expected_sha256(self, dest_name: str) -> str | None:
        if not self._release.checksums_url:
            return None
        req = urllib.request.Request(
            self._release.checksums_url,
            headers={"User-Agent": f"WhyCrash/{APP_VERSION}"},
        )
        with urllib.request.urlopen(req, timeout=self._timeout) as resp:
            text = resp.read().decode("utf-8", errors="replace")

        candidates: list[str] = []
        for name in (self._release.exe_name, "WhyCrash.exe", dest_name):
            if name and name not in candidates:
                candidates.append(name)
        for name in candidates:
            digest = parse_sha256sums(text, name)
            if digest:
                return digest
        return None

    @staticmethod
    def _remove_quietly(path: Path | None) -> None:
        if path is None:
            return
        try:
            if path.exists():
                path.unlink()
        except Exception:
            pass

    def run(self) -> None:
        url = self._release.exe_url.strip()
        if not _is_safe_download_url(url):
            self.download_finished.emit(False, "", "Invalid or insecure download URL.")
            return

        target_path = self._safe_target_path()
        part_path = target_path.with_suffix(target_path.suffix + ".part")
        req = urllib.request.Request(
            url,
            headers={"User-Agent": f"WhyCrash/{APP_VERSION}"},
        )

        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                header_len = 0
                try:
                    headers = getattr(resp, "headers", None)
                    if headers is not None:
                        cl = headers.get("Content-Length")
                        if cl:
                            header_len = int(cl)
                except (TypeError, ValueError):
                    header_len = 0
                total_bytes = header_len or max(0, int(self._release.exe_size or 0))
                downloaded = 0

                part_path.parent.mkdir(parents=True, exist_ok=True)
                with part_path.open("wb") as fh:
                    while True:
                        if self._cancelled:
                            self._remove_quietly(part_path)
                            self.download_finished.emit(False, "", "Download cancelled")
                            return
                        chunk = resp.read(_CHUNK_SIZE)
                        if not chunk:
                            break
                        fh.write(chunk)
                        downloaded += len(chunk)
                        pct = int(min(100, round((downloaded * 100) / total_bytes))) if total_bytes > 0 else 0
                        self.progress.emit(pct, downloaded, total_bytes)

            if self._cancelled:
                self._remove_quietly(part_path)
                self.download_finished.emit(False, "", "Download cancelled")
                return

            # Move completed download to target path before verification/cleanup
            os.replace(str(part_path), str(target_path))
            part_path = None  # type: ignore[assignment]

            if self._release.checksums_url:
                try:
                    expected_hex = self._fetch_expected_sha256(target_path.name)
                except Exception as exc:
                    self._remove_quietly(target_path)
                    self.download_finished.emit(False, "", f"SHA-256 checksum fetch failed: {exc}")
                    return

                if not expected_hex or not verify_file_sha256(target_path, expected_hex):
                    self._remove_quietly(target_path)
                    self.download_finished.emit(False, "", "SHA-256 mismatch")
                    return
                actual_hex = expected_hex
            else:
                actual_hex = compute_file_sha256(target_path)

            self.progress.emit(100, downloaded, max(total_bytes, downloaded))
            self.download_finished.emit(True, str(target_path), actual_hex)

        except urllib.error.HTTPError as exc:
            self._remove_quietly(part_path)
            self.download_finished.emit(False, "", f"HTTP {exc.code}: {exc.reason}")
        except urllib.error.URLError as exc:
            self._remove_quietly(part_path)
            self.download_finished.emit(False, "", str(exc.reason or exc))
        except Exception as exc:
            self._remove_quietly(part_path)
            self.download_finished.emit(False, "", str(exc))
