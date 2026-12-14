"""Optional check for a newer release on GitHub (off unless the user turns it on).

When on, the desktop app asks GitHub at most once a day for the project's latest
release. The request carries no version number, no settings and nothing about the
user's files; like any web request it shows GitHub the computer's IP address and
the time (see SECURITY.md). The app never downloads or installs anything itself: it
shows a notice with a link to the release page.
"""

from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass

LATEST_URL = "https://api.github.com/repos/Dazedcoder1/SecureFileEncryptor/releases/latest"
RELEASE_PAGE = "https://github.com/Dazedcoder1/SecureFileEncryptor/releases/tag/"
USER_AGENT = "SecureFileEncryptor-update-check"  # GitHub requires one; no version in it
CHECK_EVERY_SECONDS = 24 * 60 * 60
MAX_RESPONSE = 1 << 20

# The same shape as scripts/version.py accepts, with a "v" in front.
TAG_RE = re.compile(r"v(0|[1-9]\d{0,2})\.(0|[1-9]\d?)\.(0|[1-9]\d?)")
VERSION_RE = re.compile(r"(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})")


@dataclass(frozen=True)
class Release:
    version: str
    page: str  # built here from the tag, never taken from the response


def _parts(text: str, pattern: re.Pattern[str]) -> tuple[int, int, int] | None:
    m = pattern.fullmatch(text) if isinstance(text, str) else None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def newer_release(tag: object, current: str) -> Release | None:
    """The release named by ``tag`` if it is newer than ``current``, else None."""
    latest = _parts(tag, TAG_RE) if isinstance(tag, str) else None
    mine = _parts(current, VERSION_RE)
    if latest is None or mine is None or latest <= mine:
        return None
    return Release(version="{}.{}.{}".format(*latest), page=RELEASE_PAGE + tag)


def parse(body: bytes, current: str) -> Release | None:
    """Read GitHub's "latest release" answer. Anything unexpected means no notice."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("draft") or data.get("prerelease"):
        return None
    return newer_release(data.get("tag_name"), current)


def due(last_check: float, now: float) -> bool:
    """Once a day; a clock that went backwards counts as due."""
    return not (0 <= now - last_check < CHECK_EVERY_SECONDS)


def check(current: str, timeout: float = 10.0) -> Release | None:
    """Ask GitHub once. Network errors raise OSError; callers stay quiet about them."""
    request = urllib.request.Request(
        LATEST_URL,
        headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 (fixed https URL)
        return parse(response.read(MAX_RESPONSE), current)
