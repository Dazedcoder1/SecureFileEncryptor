"""Decide which code-signing steps the build workflow can run.

    python scripts/signing.py check

Reads the signing secrets from the environment (the workflow passes them in),
looks only at whether each one is set, and writes the result for later steps:

    windows=azure | sslcom | none
    macos=yes | no
    notarize=yes | no

It never prints a secret's value. When a provider is only partly set up, it
names the missing secrets and skips that provider, so a build without signing
secrets still finishes and its downloads are simply unsigned.
See docs/SIGNING.md.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping

# Secret names, in the order docs/SIGNING.md lists them.
AZURE = (
    "AZURE_TENANT_ID",
    "AZURE_CLIENT_ID",
    "AZURE_CLIENT_SECRET",
    "AZURE_SIGNING_ENDPOINT",
    "AZURE_SIGNING_ACCOUNT",
    "AZURE_CERT_PROFILE",
)
SSLCOM = ("ES_USERNAME", "ES_PASSWORD", "ES_CREDENTIAL_ID", "ES_TOTP_SECRET")
MACOS_CERT = ("MACOS_CERT_P12_BASE64", "MACOS_CERT_PASSWORD")
APPLE_NOTARY = ("APPLE_API_KEY_P8", "APPLE_API_KEY_ID", "APPLE_API_ISSUER_ID")


def _missing(env: Mapping[str, str], names: tuple[str, ...]) -> list[str]:
    return [n for n in names if not env.get(n, "").strip()]


def _partly(env: Mapping[str, str], names: tuple[str, ...]) -> list[str]:
    """The missing names when some but not all of a provider's secrets are set."""
    missing = _missing(env, names)
    return missing if 0 < len(missing) < len(names) else []


def decide(env: Mapping[str, str], runner_os: str) -> tuple[dict[str, str], list[str]]:
    """Return (outputs, notices) for one runner ("Windows", "macOS" or "Linux")."""
    out = {"windows": "none", "macos": "no", "notarize": "no"}
    notes: list[str] = []
    if runner_os == "Windows":
        if not _missing(env, AZURE):
            out["windows"] = "azure"
        elif not _missing(env, SSLCOM):
            out["windows"] = "sslcom"
        for label, names in (("Microsoft Artifact Signing", AZURE), ("SSL.com eSigner", SSLCOM)):
            if missing := _partly(env, names):
                notes.append(f"{label} is only partly set up; missing secrets: {', '.join(missing)}.")
        if out["windows"] == "none":
            notes.append("Windows files are not signed: no complete set of signing secrets (see docs/SIGNING.md).")
    elif runner_os == "macOS":
        if not _missing(env, MACOS_CERT):
            out["macos"] = "yes"
            if not _missing(env, APPLE_NOTARY):
                out["notarize"] = "yes"
        for label, names in (("macOS signing", MACOS_CERT), ("Apple notarization", APPLE_NOTARY)):
            if missing := _partly(env, names):
                notes.append(f"{label} is only partly set up; missing secrets: {', '.join(missing)}.")
        if out["macos"] == "no":
            notes.append("The macOS app is not signed: MACOS_CERT_P12_BASE64 and MACOS_CERT_PASSWORD are not set.")
            if not _missing(env, APPLE_NOTARY):
                notes.append("Notarization needs a signed app, so it is skipped too.")
        elif out["notarize"] == "no":
            notes.append("The macOS app is signed but not notarized: the APPLE_API_* secrets are not set.")
    return out, notes


def main(argv: list[str]) -> int:
    if argv[1:] != ["check"]:
        print(__doc__)
        return 2
    runner_os = os.environ.get("RUNNER_OS", sys.platform)
    out, notes = decide(os.environ, {"win32": "Windows", "darwin": "macOS"}.get(runner_os, runner_os))
    for note in notes:
        print(f"::notice title=Code signing::{note}")
    lines = "".join(f"{k}={v}\n" for k, v in out.items())
    print(lines, end="")
    if target := os.environ.get("GITHUB_OUTPUT"):
        with open(target, "a", encoding="utf-8") as f:
            f.write(lines)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
