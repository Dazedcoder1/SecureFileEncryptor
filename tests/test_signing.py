"""scripts/signing.py and the signing steps in .github/workflows/build.yml."""

from __future__ import annotations

import importlib.util
import os
import plistlib
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "signing.py"
WORKFLOW = (ROOT / ".github" / "workflows" / "build.yml").read_text(encoding="utf-8")

spec = importlib.util.spec_from_file_location("signing", SCRIPT)
signing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(signing)

ALL = signing.AZURE + signing.SSLCOM + signing.MACOS_CERT + signing.APPLE_NOTARY


def env(*groups, **extra):
    out = {name: f"value-of-{name}" for group in groups for name in group}
    out.update(extra)
    return out


def test_no_secrets_builds_unsigned_everywhere():
    for runner in ("Windows", "macOS", "Linux"):
        out, notes = signing.decide({}, runner)
        assert out == {"windows": "none", "macos": "no", "notarize": "no"}
        assert not any("partly" in n for n in notes)
    assert signing.decide({}, "Linux")[1] == []


@pytest.mark.parametrize(
    ("groups", "expected"),
    [
        ((signing.AZURE,), "azure"),
        ((signing.SSLCOM,), "sslcom"),
        ((signing.AZURE, signing.SSLCOM), "azure"),
    ],
)
def test_windows_provider(groups, expected):
    out, _ = signing.decide(env(*groups), "Windows")
    assert out["windows"] == expected


def test_windows_secrets_do_nothing_on_other_runners():
    for runner in ("macOS", "Linux"):
        assert signing.decide(env(signing.AZURE, signing.SSLCOM), runner)[0]["windows"] == "none"


def test_partly_set_up_is_skipped_and_names_what_is_missing():
    partial = env(signing.SSLCOM)
    del partial["ES_TOTP_SECRET"]
    out, notes = signing.decide(partial, "Windows")
    assert out["windows"] == "none"
    assert any("SSL.com" in n and "ES_TOTP_SECRET" in n for n in notes)
    # A blank secret counts as missing.
    out, _ = signing.decide(env(signing.AZURE, AZURE_CERT_PROFILE="  "), "Windows")
    assert out["windows"] == "none"


def test_macos_signing_and_notarization():
    assert signing.decide(env(signing.MACOS_CERT), "macOS")[0] == {"windows": "none", "macos": "yes", "notarize": "no"}
    full = signing.decide(env(signing.MACOS_CERT, signing.APPLE_NOTARY), "macOS")[0]
    assert full == {"windows": "none", "macos": "yes", "notarize": "yes"}
    # Notarizing needs a signed app.
    out, notes = signing.decide(env(signing.APPLE_NOTARY), "macOS")
    assert out["notarize"] == "no"
    assert any("Notarization needs a signed app" in n for n in notes)


def test_never_prints_secret_values(tmp_path):
    secrets = env(*[g for g in (signing.AZURE, signing.MACOS_CERT, signing.APPLE_NOTARY)])
    secrets["ES_USERNAME"] = "value-of-ES_USERNAME"  # partly set up, so it is named in a notice
    base = {k: v for k, v in os.environ.items() if k not in ALL and k != "GITHUB_OUTPUT"}
    for runner in ("Windows", "macOS", "Linux"):
        output = tmp_path / f"out-{runner}"
        run = subprocess.run(
            [sys.executable, str(SCRIPT), "check"],
            env={**base, **secrets, "RUNNER_OS": runner, "GITHUB_OUTPUT": str(output)},
            capture_output=True,
            text=True,
            check=True,
        )
        printed = run.stdout + run.stderr + output.read_text()
        assert "value-of-" not in printed
        assert re.search(r"^windows=(azure|sslcom|none)$", output.read_text(), re.M)


def test_check_needs_the_command():
    run = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True)
    assert run.returncode == 2


def test_workflow_passes_every_secret_to_the_check():
    for name in ALL:
        assert f"{name}: ${{{{ secrets.{name} }}}}" in WORKFLOW, name
    # And names no signing secret the script does not know about.
    used = set(re.findall(r"secrets\.([A-Z0-9_]+)", WORKFLOW))
    assert used <= set(ALL)


def test_signing_actions_are_pinned_to_a_commit():
    for action in ("azure/artifact-signing-action", "sslcom/esigner-codesign"):
        refs = re.findall(rf"uses: {action}@(\S+)", WORKFLOW)
        assert refs, action
        assert all(re.fullmatch(r"[0-9a-f]{40}", r) for r in refs), refs


def test_every_signing_step_is_gated_on_the_check():
    steps = re.split(r"\n      - ", WORKFLOW)
    gated = [s for s in steps if re.search(r"(?i)sign|notari|keychain", s.split("\n", 1)[0]) and "id: signing" not in s]
    assert len(gated) >= 9
    for step in gated:
        assert "steps.signing.outputs." in step, step.split("\n", 1)[0]


def test_entitlements_stay_minimal():
    plist = (ROOT / "packaging" / "macos" / "entitlements.plist").read_text(encoding="utf-8")
    assert plistlib.loads(plist.encode()) == {"com.apple.security.cs.allow-unsigned-executable-memory": True}
