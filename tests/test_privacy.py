"""The privacy policy page: present, self-contained, linked everywhere, and in step with the code."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from sfe import PRIVACY_POLICY

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "web" / "public" / "privacy.html"


@pytest.fixture(scope="module")
def page() -> str:
    return PAGE.read_text(encoding="utf-8")


def test_address_is_the_pages_site():
    assert PRIVACY_POLICY == "https://dazedcoder1.github.io/SecureFileEncryptor/privacy.html"
    assert PRIVACY_POLICY.endswith("/" + PAGE.name)


def test_page_loads_nothing_from_elsewhere(page):
    assert "<script" not in page.lower()
    assert "default-src 'none'" in page
    # Every stylesheet, image and icon comes from the site itself.
    for src in re.findall(r'(?:src|href)="([^"]+)"', page):
        if src.startswith(("https://github.com/Dazedcoder1/SecureFileEncryptor", "./")):
            continue
        pytest.fail(f"unexpected link or resource: {src}")
    assert (PAGE.parent / "privacy.css").is_file()


@pytest.mark.parametrize(
    "fact",
    [
        "no analytics",
        "never uploaded",
        "room server",
        "STUN",
        "stun.cloudflare.com",
        "IP address",
        "10 minutes",
        "24 hours",
        "Tell me about new versions",
        "off by default",
        "GitHub Pages",
        "cloud backup",
        "fingerprint permission",
        "camera",
        "browser's storage",
    ],
)
def test_page_covers(page, fact):
    assert fact.lower() in page.lower()


def test_page_matches_the_code(page):
    relay = (ROOT / "relay" / "wrangler.toml").read_text(encoding="utf-8")
    assert re.search(r'^ATTEMPT_MINUTES = "10"$', relay, re.M), "update the page's 10 minutes"
    rooms_ui = (ROOT / "web" / "src" / "rooms" / "ui.js").read_text(encoding="utf-8")
    assert "stun:stun.cloudflare.com" in rooms_ui
    manifest = (ROOT / "android" / "app" / "src" / "main" / "AndroidManifest.xml").read_text(encoding="utf-8")
    assert 'android:allowBackup="false"' in manifest
    assert re.findall(r'uses-permission android:name="([^"]+)"', manifest) == [
        "android.permission.INTERNET",
        "android.permission.USE_BIOMETRIC",
        "android.permission.CAMERA",
    ], "the page lists the Android permissions"


@pytest.mark.parametrize(
    "path, needle",
    [
        ("README.md", PRIVACY_POLICY),
        ("SECURITY.md", PRIVACY_POLICY),
        ("android/app/src/main/java/io/github/dazedcoder1/sfe/ui/Screens.kt", PRIVACY_POLICY),
        ("web/index.html", 'href="./privacy.html"'),
        ("web/app/index.html", 'href="../privacy.html"'),
    ],
)
def test_linked_from(path, needle):
    assert needle in (ROOT / path).read_text(encoding="utf-8")


def test_desktop_settings_link(qtbot, tmp_path, monkeypatch):
    from PySide6.QtGui import QDesktopServices

    from sfe.gui.app import build_window
    from sfe.storage.settings import SettingsStore

    opened = []
    monkeypatch.setattr(QDesktopServices, "openUrl", lambda url: opened.append(url.toString()) or True)
    win = build_window(SettingsStore(tmp_path / "cfg"), tmp_path / "cfg")
    qtbot.addWidget(win)
    win.settings_page.privacy_link.click()
    assert opened == [PRIVACY_POLICY]
