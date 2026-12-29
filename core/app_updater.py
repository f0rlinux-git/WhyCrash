"""Privacy-first manual GitHub Releases update checker for WhyCrash.

NEVER runs automatically in the background — only executes when explicitly triggered
by the user. Never downloads or executes binaries automatically.
"""

from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass, field

from PyQt6.QtCore import QThread, pyqtSignal

from .utils import APP_REPO_URL, APP_VERSION

_API_LATEST_URL = "https://api.github.com/repos/f0rlinux-git/WhyCrash/releases/latest"
_SAFE_URL_PREFIX = "https://github.com/f0rlinux-git/WhyCrash/"
_SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


@dataclass(slots=True)
class AppUpdateInfo:
    current_version: str
    latest_version: str
    is_update_available: bool
    release_name: str = ""
    release_url: str = ""
    published_at: str = ""
    notes_markdown: str = ""
    assets: list[dict] = field(default_factory=list)


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse 'v1.8.0' or '1.8.0' into a (major, minor, patch) integer tuple."""
    m = _SEMVER_RE.search(version or "")
    if not m:
        return (0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def is_newer_version(latest: str, current: str) -> bool:
    """Return True if latest semver is strictly newer than current."""
    return parse_semver(latest) > parse_semver(current)


def extract_localized_release_notes(body: str, lang: str = "en") -> str:
    """Extract the matching ## Türkçe / ## English / ## Español section from release notes."""
    text = (body or "").strip()
    if not text:
        return ""
    heading_map = {
        "tr": "## Türkçe",
        "en": "## English",
        "es": "## Español",
    }
    target = heading_map.get((lang or "en").lower(), "## English")
    idx = text.find(target)
    if idx < 0:
        return text
    sub = text[idx:]
    # Stop at the next horizontal rule divider (`\n---\n`) or next top-level `## ` heading.
    after_header = sub.find("\n")
    if after_header < 0:
        return sub.strip()
    rest = sub[after_header + 1 :]
    end_candidates = []
    for marker in ("\n---\n", "\n## "):
        pos = rest.find(marker)
        if pos >= 0:
            end_candidates.append(pos)
    if end_candidates:
        rest = rest[: min(end_candidates)]
    return f"{target}\n{rest.strip()}"


def fetch_latest_release(
    current_version: str = APP_VERSION,
    timeout: int = 10,
    demo_mode: bool = False,
) -> AppUpdateInfo:
    """Query GitHub Releases latest endpoint once (user-initiated only)."""
    if demo_mode:
        return AppUpdateInfo(
            current_version=current_version,
            latest_version=current_version,
            is_update_available=False,
            release_name=f"WhyCrash v{current_version} (Demo)",
            release_url=f"{APP_REPO_URL}/releases",
            published_at="2026-12-29",
            notes_markdown=(
                "## Türkçe\n"
                "Demo Modu etkin: GitHub'a bağlantı kurulmadı. Gerçek kullanımda bu pencere en son sürüm notlarını gösterir.\n"
                "\n---\n"
                "## English\n"
                "Demo Mode active: no network request was sent to GitHub. In normal mode this displays the latest release notes.\n"
                "\n---\n"
                "## Español\n"
                "Modo Demo activo: no se realizó ninguna conexión a GitHub. En modo normal aquí verás las notas de la última versión.\n"
            ),
            assets=[],
        )

    req = urllib.request.Request(
        _API_LATEST_URL,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"WhyCrash/{current_version}",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Unexpected GitHub API response format.")

    tag = str(data.get("tag_name") or "").strip()
    latest_ver = tag.lstrip("vV").strip()
    html_url = str(data.get("html_url") or "").strip()
    if not html_url.startswith(_SAFE_URL_PREFIX):
        html_url = f"{APP_REPO_URL}/releases"

    assets_out: list[dict] = []
    for a in data.get("assets") or []:
        if not isinstance(a, dict):
            continue
        name = str(a.get("name") or "").strip()
        if not name:
            continue
        try:
            size = max(0, int(a.get("size") or 0))
        except (TypeError, ValueError):
            size = 0
        assets_out.append({"name": name, "size": size})

    published = str(data.get("published_at") or "").strip()
    if len(published) >= 10:
        published = published[:10]

    return AppUpdateInfo(
        current_version=current_version,
        latest_version=latest_ver or current_version,
        is_update_available=bool(latest_ver and is_newer_version(latest_ver, current_version)),
        release_name=str(data.get("name") or tag or f"v{latest_ver}").strip(),
        release_url=html_url,
        published_at=published,
        notes_markdown=str(data.get("body") or "").strip(),
        assets=assets_out,
    )


class AppUpdateCheckWorker(QThread):
    """Background worker for explicit user-initiated GitHub release checks."""

    finished_ok = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, current_version: str = APP_VERSION, demo_mode: bool = False, parent=None) -> None:
        super().__init__(parent)
        self.current_version = current_version
        self.demo_mode = bool(demo_mode)

    def run(self) -> None:
        try:
            info = fetch_latest_release(current_version=self.current_version, demo_mode=self.demo_mode)
            self.finished_ok.emit(info)
        except Exception as exc:
            self.failed.emit(str(exc))
