"""Store files: F-Droid listing text, F-Droid draft, winget/Homebrew manifests, AppImage layout."""

from __future__ import annotations

import configparser
import importlib.util
import re
import struct
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LISTING = ROOT / "fastlane" / "metadata" / "android" / "en-US"


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


manifests = load("store_manifests")
appimage = load("appimage")


def png_size(path: Path) -> tuple[int, int]:
    head = path.read_bytes()[:24]
    assert head[:8] == b"\x89PNG\r\n\x1a\n"
    return struct.unpack(">II", head[16:24])


# ---- F-Droid listing -----------------------------------------------------


def test_listing_fits_the_store_limits():
    assert len((LISTING / "title.txt").read_text(encoding="utf-8").strip()) <= 30
    assert len((LISTING / "short_description.txt").read_text(encoding="utf-8").strip()) <= 80
    assert len((LISTING / "full_description.txt").read_text(encoding="utf-8").strip()) <= 4000
    for log in (LISTING / "changelogs").glob("*.txt"):
        assert len(log.read_text(encoding="utf-8").strip()) <= 500


def test_listing_changelog_exists_for_the_current_version_code():
    version = (ROOT / "VERSION").read_text().strip()
    major, minor, patch = map(int, version.split("."))
    assert (LISTING / "changelogs" / f"{major * 10000 + minor * 100 + patch}.txt").is_file()


def test_listing_pictures_have_the_right_sizes():
    assert png_size(LISTING / "images" / "icon.png") == (512, 512)
    assert png_size(LISTING / "images" / "featureGraphic.png") == (1024, 500)


def test_listing_explains_every_permission():
    manifest = (ROOT / "android" / "app" / "src" / "main" / "AndroidManifest.xml").read_text(encoding="utf-8")
    assert re.findall(r'uses-permission android:name="([^"]+)"', manifest) == [
        "android.permission.INTERNET",
        "android.permission.USE_BIOMETRIC",
        "android.permission.CAMERA",
    ]
    listing = (LISTING / "full_description.txt").read_text(encoding="utf-8")
    assert "Internet access is used only by rooms" in listing
    assert "fingerprint permission" in listing
    assert "camera is used only to scan QR codes" in listing
    store = (ROOT / "docs" / "STORE.md").read_text(encoding="utf-8")
    assert "USE_BIOMETRIC" in store and "CAMERA" in store


def test_every_store_file_names_the_same_licence():
    assert (ROOT / "LICENSE").read_text(encoding="utf-8").lstrip().startswith("GNU GENERAL PUBLIC LICENSE")
    assert 'license = "GPL-3.0-or-later"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    fdroid = (ROOT / "packaging" / "fdroid" / "io.github.dazedcoder1.sfe.yml").read_text(encoding="utf-8")
    assert "License: GPL-3.0-or-later" in fdroid
    meta = ET.parse(ROOT / "packaging" / "linux" / "io.github.dazedcoder1.sfe.metainfo.xml").getroot()
    assert meta.findtext("project_license") == "GPL-3.0-or-later"
    for pkg in ("web", "relay"):
        assert '"license": "GPL-3.0-or-later"' in (ROOT / pkg / "package.json").read_text(encoding="utf-8")


def test_fdroid_draft_matches_the_android_build():
    text = (ROOT / "packaging" / "fdroid" / "io.github.dazedcoder1.sfe.yml").read_text(encoding="utf-8")
    gradle = (ROOT / "android" / "app" / "build.gradle.kts").read_text(encoding="utf-8")
    assert 'applicationId = "io.github.dazedcoder1.sfe"' in gradle
    assert 'gradleProperty("sfeRelayUrl")' in gradle
    assert "subdir: android/app" in text
    assert "sfeRelayUrl=https://" in text
    assert "UpdateCheckMode: Tags ^v" in text


# ---- winget and Homebrew --------------------------------------------------------------

SUMS = (
    f"{'a' * 64}  SecureFileEncryptor-Setup-2.1.0.exe\n"
    f"{'b' * 64}  SecureFileEncryptor-macOS.zip\n"
    f"{'c' * 64}  SecureFileEncryptor-Android.apk\n"
)


@pytest.fixture
def made(tmp_path):
    sums = tmp_path / "SHA256SUMS"
    sums.write_text(SUMS)
    out = tmp_path / "out"
    args = ["--tag", "v2.1.0", "--license", "MIT", "--sums", str(sums), "--out", str(out), "--date", "2026-12-14"]
    assert manifests.main(args) == 0
    return out


def test_winget_manifest_points_at_the_release_installer_with_its_hash(made):
    folder = made / "winget" / "manifests" / "d" / "Dazedcoder1" / "SecureFileEncryptor" / "2.1.0"
    names = sorted(p.name for p in folder.iterdir())
    assert names == [
        "Dazedcoder1.SecureFileEncryptor.installer.yaml",
        "Dazedcoder1.SecureFileEncryptor.locale.en-US.yaml",
        "Dazedcoder1.SecureFileEncryptor.yaml",
    ]
    inst = (folder / names[0]).read_text()
    assert "InstallerType: inno" in inst
    assert (
        "InstallerUrl: https://github.com/Dazedcoder1/SecureFileEncryptor/releases/download/v2.1.0/"
        "SecureFileEncryptor-Setup-2.1.0.exe" in inst
    )
    assert f"InstallerSha256: {'A' * 64}" in inst
    assert "ReleaseDate: 2026-12-14" in inst
    iss = (ROOT / "packaging" / "windows" / "installer.iss").read_text(encoding="utf-8")
    assert f"AppId={{{manifests.INNO_APP_ID}" in iss  # the ProductCode follows the installer's AppId
    locale = (folder / names[1]).read_text()
    assert "License: MIT" in locale
    for text in [(folder / n).read_text() for n in names]:
        assert "PackageIdentifier: Dazedcoder1.SecureFileEncryptor\n" in text
        assert "PackageVersion: 2.1.0\n" in text
        assert "\r" not in text


def test_winget_manifests_are_valid_yaml(made):
    yaml = pytest.importorskip("yaml")
    for path in (made / "winget").rglob("*.yaml"):
        doc = yaml.safe_load(path.read_text())
        assert doc["ManifestVersion"] == manifests.MANIFEST_VERSION


def test_cask_uses_the_mac_zip_and_never_deletes_user_data(made):
    cask = (made / "homebrew" / "Casks" / "secure-file-encryptor.rb").read_text()
    assert 'version "2.1.0"' in cask
    assert f'sha256 "{"b" * 64}"' in cask
    assert "releases/download/v2.1.0/SecureFileEncryptor-macOS.zip" in cask
    assert 'app "Secure File Encryptor Pro.app"' in cask
    assert "zap trash" not in cask and "delete" not in cask  # private keys live in the data folder


def test_manifests_refuse_a_missing_file_bad_tag_or_licence(tmp_path):
    sums = tmp_path / "SHA256SUMS"
    sums.write_text(f"{'b' * 64}  SecureFileEncryptor-macOS.zip\n")
    base = ["--sums", str(sums), "--out", str(tmp_path / "o")]
    with pytest.raises(SystemExit, match="Setup-2.1.0.exe is not in SHA256SUMS"):
        manifests.main(["--tag", "v2.1.0", "--license", "MIT", *base])
    with pytest.raises(SystemExit):
        manifests.main(["--tag", "Securitythree", "--license", "MIT", *base])
    with pytest.raises(SystemExit):
        manifests.main(["--tag", "v2.1.0", "--license", "MIT; rm -rf", *base])


# ---- AppImage ---------------------------------------------------------------------------


def test_appimage_tools_are_pinned_by_version_and_sha256():
    for url, digest in appimage.TOOLS.values():
        assert url.startswith("https://github.com/AppImage/")
        assert "/releases/download/" in url and "/latest/" not in url and "continuous" not in url
        assert re.fullmatch(r"[0-9a-f]{64}", digest)


def test_appimage_refuses_a_download_with_the_wrong_hash(tmp_path, monkeypatch):
    url = appimage.TOOLS["runtime"][0]
    (tmp_path / url.rsplit("/", 1)[1]).write_bytes(b"not the runtime")
    with pytest.raises(SystemExit, match="Not running it"):
        appimage.fetch("runtime", tmp_path)
    assert not (tmp_path / url.rsplit("/", 1)[1]).exists()


@pytest.mark.skipif(sys.platform == "win32", reason="AppImages are made on Linux")
def test_appdir_layout(tmp_path):
    app = tmp_path / "SecureFileEncryptor"
    (app / "_internal").mkdir(parents=True)
    (app / "SecureFileEncryptor").write_bytes(b"#!/bin/sh\n")
    (app / "_internal" / "lib.so").write_bytes(b"x")
    icon = tmp_path / "icon.png"
    icon.write_bytes(b"\x89PNG\r\n\x1a\n")
    appdir = appimage.make_appdir(app, icon, tmp_path / "AppDir", "2.1.0", "2026-12-14")

    apprun = appdir / "AppRun"
    assert apprun.stat().st_mode & 0o111
    assert "usr/lib/secure-file-encryptor/SecureFileEncryptor" in apprun.read_text()
    assert (appdir / "usr" / "lib" / "secure-file-encryptor" / "_internal" / "lib.so").is_file()
    assert (appdir / "secure-file-encryptor.png").is_file()
    assert (appdir / ".DirIcon").is_symlink()
    assert (appdir / "usr" / "share" / "mime" / "packages" / "secure-file-encryptor.xml").is_file()

    desktop = configparser.ConfigParser(interpolation=None)
    desktop.optionxform = str
    desktop.read(appdir / f"{appimage.APP_ID}.desktop")
    entry = desktop["Desktop Entry"]
    assert entry["Icon"] == appimage.ICON_NAME
    assert entry["Exec"].split()[0] == "SecureFileEncryptor"
    assert entry["Categories"].startswith("Utility;")

    meta = ET.parse(appdir / "usr" / "share" / "metainfo" / f"{appimage.APP_ID}.appdata.xml").getroot()
    assert meta.findtext("id") == appimage.APP_ID
    assert meta.findtext("launchable") == f"{appimage.APP_ID}.desktop"
    assert meta.find("releases/release").attrib == {"version": "2.1.0", "date": "2026-12-14"}
    assert meta.findtext("icon") == appimage.ICON_NAME


def test_appdir_needs_a_build_first(tmp_path):
    with pytest.raises(SystemExit, match="Run scripts/build.py first"):
        appimage.make_appdir(tmp_path / "nope", tmp_path / "i.png", tmp_path / "AppDir", "2.1.0", "2026-12-14")


def test_build_workflow_makes_and_uploads_the_appimage():
    wf = (ROOT / ".github" / "workflows" / "build.yml").read_text(encoding="utf-8")
    assert "python scripts/appimage.py" in wf
    assert "dist/*.AppImage" in wf


def test_emulator_job_takes_store_screenshots_without_failing_on_them():
    script = (ROOT / "android" / "scripts" / "emulator-check.sh").read_text(encoding="utf-8")
    assert re.search(r"store_screenshots\.py[^\n]*\\\n\s*\|\| echo", script)
    wf = (ROOT / ".github" / "workflows" / "android.yml").read_text(encoding="utf-8")
    assert "name: store-screenshots" in wf
