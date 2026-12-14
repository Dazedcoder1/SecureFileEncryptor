"""The optional update check: version rules, GitHub's answer, what is sent, and the switch."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from sfe import __version__, updates
from sfe.storage.settings import Settings, SettingsStore

CASES = json.loads((Path(__file__).parent / "data" / "update-check.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=[repr(c["tag"]) + ">" + c["current"] for c in CASES])
def test_shared_version_cases(case):
    release = updates.newer_release(case["tag"], case["current"])
    assert (release is not None) == case["newer"]
    if release:
        assert case["tag"] == "v" + release.version


def answer(**fields) -> bytes:
    data = {"tag_name": "v9.0.0", "draft": False, "prerelease": False, "html_url": "https://evil.example/"}
    data.update(fields)
    return json.dumps(data).encode()


def test_release_page_is_built_from_the_tag_not_taken_from_the_answer():
    release = updates.parse(answer(), "2.1.0")
    assert release == updates.Release("9.0.0", "https://github.com/Dazedcoder1/SecureFileEncryptor/releases/tag/v9.0.0")


@pytest.mark.parametrize(
    "body",
    [
        answer(draft=True),
        answer(prerelease=True),
        answer(tag_name="v9.0.0/../../evil"),
        answer(tag_name=["v9.0.0"]),
        b"[]",
        b"not json",
        b"\xff\xfe",
        b'{"message": "API rate limit exceeded"}',
    ],
)
def test_anything_unexpected_means_no_notice(body):
    assert updates.parse(body, "2.1.0") is None


def test_once_a_day():
    now = 1_800_000_000.0
    assert updates.due(0.0, now)
    assert not updates.due(now - 3600, now)
    assert updates.due(now - 24 * 3600, now)
    assert updates.due(now + 3600, now)  # clock went backwards


class FakeResponse:
    def __init__(self, body: bytes):
        self.body = body

    def read(self, n=-1):
        return self.body[:n] if n >= 0 else self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_request_says_nothing_about_the_user(monkeypatch):
    seen = {}

    def fake_urlopen(request, timeout):
        seen["url"] = request.full_url
        seen["method"] = request.get_method()
        seen["headers"] = dict(request.header_items())
        seen["data"] = request.data
        return FakeResponse(answer(tag_name="v99.0.0"))

    monkeypatch.setattr(updates.urllib.request, "urlopen", fake_urlopen)
    release = updates.check("2.1.0")
    assert release is not None and release.version == "99.0.0"
    assert seen["url"] == "https://api.github.com/repos/Dazedcoder1/SecureFileEncryptor/releases/latest"
    assert seen["method"] == "GET" and seen["data"] is None
    assert set(seen["headers"]) == {"User-agent", "Accept"}
    assert __version__ not in seen["headers"]["User-agent"]


def test_off_by_default():
    assert Settings().check_updates is False


# ---- the desktop app's background checker ------------------------------------------------

pytest.importorskip("PySide6")


@pytest.fixture
def store(tmp_path):
    return SettingsStore(tmp_path)


def make_checker(store, result=None, error=None, now=1_800_000_000.0):
    from sfe.gui.update_check import UpdateChecker

    calls = []

    def fake(current):
        calls.append(current)
        if error:
            raise error
        return result

    return UpdateChecker(store, check=fake, clock=lambda: now), calls


def test_checker_contacts_nobody_while_off(store, qtbot):
    checker, calls = make_checker(store)
    assert not checker.check_if_due()
    assert not checker.check_now()
    time.sleep(0.05)
    assert calls == []


def test_checker_checks_once_a_day_and_remembers_when(store, qtbot):
    store.update(check_updates=True)
    release = updates.Release("9.0.0", updates.RELEASE_PAGE + "v9.0.0")
    checker, calls = make_checker(store, result=release)
    with qtbot.waitSignal(checker.done, timeout=5000) as blocker:
        assert checker.check_if_due()
    assert blocker.args == [release]
    assert calls == [__version__]
    assert checker.latest == release
    assert store.settings.last_update_check == 1_800_000_000.0
    assert SettingsStore(store.path.parent).settings.last_update_check == 1_800_000_000.0  # saved
    assert not checker.check_if_due()  # not again the same day


def test_checker_failure_is_quiet_and_retries_tomorrow(store, qtbot):
    store.update(check_updates=True)
    checker, _ = make_checker(store, error=OSError("offline"))
    with qtbot.waitSignal(checker.failed, timeout=5000) as blocker:
        checker.check_now()
    assert "try again tomorrow" in blocker.args[0]
    assert store.settings.last_update_check == 1_800_000_000.0
    assert not checker.check_if_due()  # not again until tomorrow


def test_settings_switch_and_sidebar_notice(qtbot, tmp_path, monkeypatch):
    from sfe.gui.app import build_window

    settings = SettingsStore(tmp_path / "cfg")
    win = build_window(settings, tmp_path / "cfg")
    qtbot.addWidget(win)
    release = updates.Release("9.0.0", updates.RELEASE_PAGE + "v9.0.0")
    calls = []
    win.updates._check = lambda current: calls.append(current) or release
    page = win.settings_page
    assert not page.check_updates.isChecked()
    assert page.update_status.isHidden() and page.check_now.isHidden()
    assert win.update_btn.isHidden()

    with qtbot.waitSignal(win.updates.done, timeout=5000):
        page.check_updates.setChecked(True)  # turning it on checks straight away
    assert settings.settings.check_updates
    assert calls == [__version__]
    assert not win.update_btn.isHidden()
    assert "9.0.0" in win.update_btn.text()
    assert "Version 9.0.0 is out" in page.update_status.text()
    assert not page.open_release.isHidden()

    page.check_updates.setChecked(False)
    assert not settings.settings.check_updates
    assert page.update_status.isHidden() and page.open_release.isHidden()
    assert win.update_btn.isHidden()
