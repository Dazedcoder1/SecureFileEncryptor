"""Write the winget manifest and the Homebrew cask for one release.

    python scripts/store_manifests.py --tag v2.1.0 --license MIT
    python scripts/store_manifests.py --tag v2.1.0 --license MIT --sums dist/SHA256SUMS

The download links point at the release's own files, and each SHA-256 comes from the
release's SHA256SUMS (downloaded from the release unless --sums names a local copy), so
the manifests always match what was published. Files go to build/store/:

- winget/manifests/d/Dazedcoder1/SecureFileEncryptor/<version>/*.yaml, for a pull request
  to github.com/microsoft/winget-pkgs
- homebrew/Casks/secure-file-encryptor.rb, for a tap (see docs/STORE.md)

--license must be the SPDX name of the licence the repository is published under.
"""

from __future__ import annotations

import argparse
import datetime as dt
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/Dazedcoder1/SecureFileEncryptor"
PACKAGE_ID = "Dazedcoder1.SecureFileEncryptor"
APP_NAME = "Secure File Encryptor Pro"
INNO_APP_ID = "{6E7B4D0A-7E52-4C1B-9E27-5F1C2B8A9D31}"  # packaging/windows/installer.iss
MANIFEST_VERSION = "1.10.0"
SUMMARY = "Encrypt files and folders with a password or a public key"
DESCRIPTION = (
    "Secure File Encryptor encrypts files and folders on your own computer with a password "
    "(Argon2id and AES-256-GCM) or for someone's public key (ML-KEM-768 and X25519), and sends "
    "files to another device with a short code, end-to-end encrypted. Nothing is uploaded, "
    "and there are no accounts or analytics."
)
TAGS = ["encryption", "privacy", "aes", "argon2", "post-quantum", "file-encryption"]
SPDX_RE = re.compile(r"^[A-Za-z0-9.+-]+( (AND|OR|WITH) [A-Za-z0-9.+-]+)*$")


def parse_sums(text: str) -> dict[str, str]:
    sums = {}
    for line in text.splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  (\S+)", line.strip())
        if m:
            sums[m.group(2)] = m.group(1)
    return sums


def need(sums: dict[str, str], name: str) -> str:
    if name not in sums:
        raise SystemExit(f"{name} is not in SHA256SUMS, so it can't go in the manifests.")
    return sums[name]


def winget(version: str, tag: str, license_id: str, sums: dict[str, str]) -> dict[str, str]:
    setup = f"SecureFileEncryptor-Setup-{version}.exe"
    head = f"# Made by scripts/store_manifests.py for release {tag}.\n"
    schema = "# yaml-language-server: $schema=https://aka.ms/winget-manifest.{kind}.{v}.schema.json\n"

    def doc(kind: str, body: str) -> str:
        return head + schema.format(kind=kind, v=MANIFEST_VERSION) + "\n" + body

    common = f"PackageIdentifier: {PACKAGE_ID}\nPackageVersion: {version}\n"
    files = {
        f"{PACKAGE_ID}.yaml": doc(
            "version",
            common + f"DefaultLocale: en-US\nManifestType: version\nManifestVersion: {MANIFEST_VERSION}\n",
        ),
        f"{PACKAGE_ID}.installer.yaml": doc(
            "installer",
            common
            + "InstallerType: inno\n"
            + "UpgradeBehavior: install\n"
            + "FileExtensions:\n  - sfep\n"
            + f"ProductCode: '{INNO_APP_ID}_is1'\n"
            + "ReleaseDate: {release_date}\n"
            + "Installers:\n"
            + "  - Architecture: x64\n"
            + f"    InstallerUrl: {REPO}/releases/download/{tag}/{setup}\n"
            + f"    InstallerSha256: {need(sums, setup).upper()}\n"
            + f"ManifestType: installer\nManifestVersion: {MANIFEST_VERSION}\n",
        ),
        f"{PACKAGE_ID}.locale.en-US.yaml": doc(
            "defaultLocale",
            common
            + "PackageLocale: en-US\n"
            + "Publisher: Dazedcoder\n"
            + f"PublisherUrl: {REPO}\n"
            + f"PublisherSupportUrl: {REPO}/issues\n"
            + f"PrivacyUrl: {REPO}/blob/main/SECURITY.md\n"
            + "Author: Dazedcoder\n"
            + f"PackageName: {APP_NAME}\n"
            + f"PackageUrl: {REPO}\n"
            + f"License: {license_id}\n"
            + f"LicenseUrl: {REPO}/blob/main/LICENSE\n"
            + f"ShortDescription: {SUMMARY}\n"
            + f"Description: {DESCRIPTION}\n"
            + "Moniker: sfe\n"
            + "Tags:\n"
            + "".join(f"  - {t}\n" for t in TAGS)
            + f"ReleaseNotesUrl: {REPO}/releases/tag/{tag}\n"
            + f"ManifestType: defaultLocale\nManifestVersion: {MANIFEST_VERSION}\n",
        ),
    }
    return files


def cask(version: str, tag: str, sums: dict[str, str]) -> str:
    sha = need(sums, "SecureFileEncryptor-macOS.zip")
    return f'''# Made by scripts/store_manifests.py for release {tag}.
cask "secure-file-encryptor" do
  version "{version}"
  sha256 "{sha}"

  url "{REPO}/releases/download/{tag}/SecureFileEncryptor-macOS.zip"
  name "{APP_NAME}"
  desc "{SUMMARY}"
  homepage "{REPO}"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on arch: :arm64
  depends_on macos: ">= :big_sur"

  app "{APP_NAME}.app"

  # No "zap": the app's data folder holds private keys, which must never be removed for you.

  caveats <<~EOS
    This app is not signed by Apple yet. The first time, open it with a right-click on
    the app and Open, or allow it in System Settings > Privacy & Security.
  EOS
end
'''


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--tag", required=True, help="the release tag, like v2.1.0")
    p.add_argument("--license", required=True, help="SPDX licence name, like MIT or GPL-3.0-or-later")
    p.add_argument("--sums", type=Path, help="a local SHA256SUMS instead of the release's")
    p.add_argument("--date", help="release date, YYYY-MM-DD (default: today)")
    p.add_argument("--out", type=Path, default=ROOT / "build" / "store")
    args = p.parse_args(argv)

    m = re.fullmatch(r"v(\d+\.\d+\.\d+)", args.tag)
    if not m:
        p.error("the tag must look like v2.1.0")
    version = m.group(1)
    if not SPDX_RE.match(args.license):
        p.error("--license must be an SPDX name like MIT or GPL-3.0-or-later")
    if args.date and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.date):
        p.error("--date must look like 2026-12-14")
    if args.sums:
        text = args.sums.read_text(encoding="utf-8")
    else:
        url = f"{REPO}/releases/download/{args.tag}/SHA256SUMS"
        with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310 (fixed https URL)
            text = r.read().decode("utf-8")
    sums = parse_sums(text)

    date = args.date or dt.date.today().isoformat()
    wdir = args.out / "winget" / "manifests" / "d" / "Dazedcoder1" / "SecureFileEncryptor" / version
    wdir.mkdir(parents=True, exist_ok=True)
    for name, body in winget(version, args.tag, args.license, sums).items():
        (wdir / name).write_text(body.replace("{release_date}", date), encoding="utf-8", newline="\n")
    cdir = args.out / "homebrew" / "Casks"
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "secure-file-encryptor.rb").write_text(cask(version, args.tag, sums), encoding="utf-8", newline="\n")
    print(f"winget manifest: {wdir}\nHomebrew cask:   {cdir / 'secure-file-encryptor.rb'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
