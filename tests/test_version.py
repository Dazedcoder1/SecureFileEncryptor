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
    for page in ("index.html", "app/index.html"):
        assert "Version 2." not in (ROOT / "web" / page).read_text(encoding="utf-8")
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


def test_stamp_with_a_named_tag_uses_the_version_file(tmp_path, monkeypatch, capsys):
    (tmp_path / "VERSION").write_text("2.2.0\n")
    init = tmp_path / "__init__.py"
    init.write_text('__version__ = "2.2.0"\n')
    monkeypatch.setattr(version, "VERSION_FILE", tmp_path / "VERSION")
    monkeypatch.setattr(version, "PY_INIT", init)
    monkeypatch.setattr(version, "WEB_PACKAGE", tmp_path / "missing.json")
    monkeypatch.setattr(version, "WEB_LOCK", tmp_path / "missing-lock.json")
    assert version.main(["stamp", "--tag", "Securityfour"]) == 0
    out = capsys.readouterr()
    assert out.out.strip() == "2.2.0"
    assert "::warning::" in out.err and "Securityfour" in out.err
    assert (tmp_path / "VERSION").read_text() == "2.2.0\n"


def test_a_v_tag_with_a_bad_version_is_still_refused(tmp_path, monkeypatch, capsys):
    (tmp_path / "VERSION").write_text("2.1.0\n")
    monkeypatch.setattr(version, "VERSION_FILE", tmp_path / "VERSION")
    assert version.main(["stamp", "--tag", "v2.100.0"]) == 1
    assert (tmp_path / "VERSION").read_text() == "2.1.0\n"


@pytest.mark.parametrize(
    "v, code", [("1.0.0", 10000), ("2.1.0", 20100), ("2.1.1", 20101), ("2.10.0", 21000), ("10.99.99", 109999)]
)
def test_android_version_code(v, code):
    assert version.version_code(v) == code


def test_version_codes_only_go_up():
    order = ["1.0.0", "2.0.0", "2.0.1", "2.0.99", "2.1.0", "2.1.1", "2.99.99", "3.0.0", "10.0.0"]
    codes = [version.version_code(v) for v in order]
    assert codes == sorted(codes) and len(set(codes)) == len(codes)
    # Before 2.1.0 the code was the CI run number, 26 at most; every new code is far above it.
    assert min(codes) > 26


def test_version_code_below_the_floor_is_refused(tmp_path, monkeypatch):
    with pytest.raises(version.VersionError):
        version.version_code("0.9.9")
    (tmp_path / "VERSION").write_text("2.1.0\n")
    monkeypatch.setattr(version, "VERSION_FILE", tmp_path / "VERSION")
    assert version.main(["stamp", "--tag", "v0.9.9"]) == 1
    assert (tmp_path / "VERSION").read_text() == "2.1.0\n"


def test_gradle_uses_the_same_rule():
    gradle = (ROOT / "android" / "app" / "build.gradle.kts").read_text(encoding="utf-8")
    assert "major * 10000 + minor * 100 + patch" in gradle
    assert "versionCode = sfeVersionCode" in gradle
    assert "SFE_VERSION_CODE" not in gradle
    assert "run_number" not in (ROOT / ".github" / "workflows" / "android.yml").read_text(encoding="utf-8")


def test_code_command(capsys):
    assert version.main(["code", "--tag", "v2.1.0"]) == 0
    assert capsys.readouterr().out.strip() == "20100"
