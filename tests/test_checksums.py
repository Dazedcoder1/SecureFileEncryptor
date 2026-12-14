"""scripts/checksums.py and the release-integrity steps in the workflows."""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "checksums.py"
WORKFLOWS = ROOT / ".github" / "workflows"

spec = importlib.util.spec_from_file_location("checksums", SCRIPT)
checksums = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checksums)

# FIPS 180-2 test vectors for SHA-256.
ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


@pytest.fixture
def release(tmp_path):
    (tmp_path / "SecureFileEncryptor-macOS.zip").write_bytes(b"abc")
    (tmp_path / "SecureFileEncryptor-Android.apk").write_bytes(b"")
    (tmp_path / "SecureFileEncryptor-Setup-2.1.1.exe").write_bytes(bytes(range(256)) * 9000)
    return tmp_path


def test_write_lists_every_file_sorted_in_sha256sum_layout(release):
    text = checksums.write(release)
    lines = text.splitlines()
    assert [line.split("  ", 1)[1] for line in lines] == sorted(
        ["SecureFileEncryptor-macOS.zip", "SecureFileEncryptor-Android.apk", "SecureFileEncryptor-Setup-2.1.1.exe"]
    )
    assert f"{EMPTY}  SecureFileEncryptor-Android.apk" in lines
    assert f"{ABC}  SecureFileEncryptor-macOS.zip" in lines
    assert all(re.fullmatch(r"[0-9a-f]{64}  \S+", line) for line in lines)
    assert (release / "SHA256SUMS").read_bytes() == text.encode()  # LF line endings on every OS


def test_old_sums_file_is_not_listed(release):
    (release / "SHA256SUMS").write_text("stale\n")
    assert "SHA256SUMS" not in checksums.write(release)


def test_check_finds_changed_and_missing_files(release):
    checksums.write(release)
    assert checksums.check(release) == []
    (release / "SecureFileEncryptor-macOS.zip").write_bytes(b"abd")
    (release / "SecureFileEncryptor-Android.apk").unlink()
    assert sorted(checksums.check(release)) == [
        "different: SecureFileEncryptor-macOS.zip",
        "missing: SecureFileEncryptor-Android.apk",
    ]


@pytest.mark.skipif(not shutil.which("sha256sum"), reason="needs sha256sum")
def test_sha256sum_accepts_the_file(release):
    checksums.write(release)
    run = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=release, capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr


def test_command_line(release, tmp_path):
    def cli(*args):
        return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)

    assert cli().returncode == 2
    assert cli("write", str(release)).returncode == 0
    assert cli("check", str(release)).returncode == 0
    (release / "SecureFileEncryptor-macOS.zip").write_bytes(b"changed")
    assert cli("check", str(release)).returncode == 1
    empty = tmp_path / "empty"
    empty.mkdir()
    assert cli("write", str(empty)).returncode != 0


@pytest.mark.parametrize("name", ["build.yml", "android.yml"])
def test_release_workflows_attest_and_refresh_the_sums(name):
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    attach = text[text.index("\n  attach:") : text.index("\n  checksums:")]
    assert "uses: actions/attest-build-provenance@" in attach
    assert "id-token: write" in attach and "attestations: write" in attach
    # Attest before uploading, so a file never sits on a release without its attestation for long.
    assert attach.index("attest-build-provenance") < attach.index("gh release upload")
    sums = text[text.index("\n  checksums:") :]
    assert "needs: attach" in sums
    assert "uses: ./.github/workflows/checksums.yml" in sums


def test_checksums_workflow_runs_one_at_a_time_per_release():
    text = (WORKFLOWS / "checksums.yml").read_text(encoding="utf-8")
    assert "group: release-checksums-${{ inputs.tag }}" in text
    assert "cancel-in-progress: false" in text
    assert "scripts/checksums.py write" in text and "--clobber" in text


def test_readme_explains_how_to_verify():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    section = readme[readme.index("## Verify your download") :]
    section = section[: section.index("\n## ", 1)]
    assert "SHA256SUMS" in section
    assert "gh attestation verify" in section
    assert re.search(r"(?:[0-9A-F]{2}:){31}[0-9A-F]{2}", section), "APK certificate fingerprint"
