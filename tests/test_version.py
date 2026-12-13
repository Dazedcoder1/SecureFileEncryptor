"""One version everywhere: VERSION, the Python package, the website and the release tag."""

import importlib.util
import json
import shutil
from pathlib import Path

import pytest

import sfe

ROOT = Path(__file__).resolve().parent.parent


def _load_version_script():
    spec = importlib.util.spec_from_file_location("sfe_version_script", ROOT / "scripts" / "version.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


version = _load_version_script()


def test_every_copy_matches_the_version_file():
    v = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    assert sfe.__version__ == v
    assert json.loads((ROOT / "web" / "package.json").read_text(encoding="utf-8"))["version"] == v
    lock = json.loads((ROOT / "web" / "package-lock.json").read_text(encoding="utf-8"))
    assert lock["version"] == v
    assert lock["packages"][""]["version"] == v


def test_no_app_hard_codes_a_version():
    assert "Version 2." not in (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    gradle = (ROOT / "android" / "app" / "build.gradle.kts").read_text(encoding="utf-8")
    assert 'versionName = "' not in gradle


@pytest.mark.parametrize("tag, expected", [("v2.1.0", "2.1.0"), ("v10.0.99", "10.0.99"), (" v3.0.1\n", "3.0.1")])
def test_release_tags(tag, expected):
    assert version.from_tag(tag) == expected


@pytest.mark.parametrize(
    "tag", ["Security", "Securitytwo", "SFEP", "2.1.0", "v2.1", "v2.1.0-beta", "v02.1.0", "v2.100.0"]
)
def test_bad_release_tags_are_refused(tag):
    with pytest.raises(version.VersionError):
        version.from_tag(tag)


def test_stamp_writes_every_copy(tmp_path, monkeypatch):
    for rel in ("VERSION", "src/sfe/__init__.py", "web/package.json", "web/package-lock.json"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    monkeypatch.setattr(version, "VERSION_FILE", tmp_path / "VERSION")
    monkeypatch.setattr(version, "PY_INIT", tmp_path / "src/sfe/__init__.py")
    monkeypatch.setattr(version, "WEB_PACKAGE", tmp_path / "web/package.json")
    monkeypatch.setattr(version, "WEB_LOCK", tmp_path / "web/package-lock.json")

    assert version.main(["stamp", "--tag", "v7.8.9"]) == 0

    assert (tmp_path / "VERSION").read_text() == "7.8.9\n"
    assert '__version__ = "7.8.9"' in (tmp_path / "src/sfe/__init__.py").read_text()
    assert json.loads((tmp_path / "web/package.json").read_text())["version"] == "7.8.9"
    lock = json.loads((tmp_path / "web/package-lock.json").read_text())
    assert lock["version"] == lock["packages"][""]["version"] == "7.8.9"
    # Nothing else in the lock file changes.
    before = json.loads((ROOT / "web/package-lock.json").read_text())
    for key in before["packages"]:
        if key:
            assert lock["packages"][key] == before["packages"][key]


def test_stamp_refuses_a_bad_tag_and_changes_nothing(tmp_path, monkeypatch, capsys):
    (tmp_path / "VERSION").write_text("2.1.0\n")
    monkeypatch.setattr(version, "VERSION_FILE", tmp_path / "VERSION")
    assert version.main(["stamp", "--tag", "Securityfour"]) == 1
    assert "v2.1.0" in capsys.readouterr().err
    assert (tmp_path / "VERSION").read_text() == "2.1.0\n"
