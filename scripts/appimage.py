"""Pack the Linux build into one AppImage file.

    python scripts/build.py          # makes dist/SecureFileEncryptor/
    python scripts/appimage.py       # makes dist/SecureFileEncryptor-x86_64.AppImage

The AppImage tools are downloaded from their GitHub releases at the versions below
and checked against the SHA-256 written here before they run, so a changed download
stops the build. The tools are cached in build/appimage-tools.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_ID = "io.github.dazedcoder1.sfe"
ICON_NAME = "secure-file-encryptor"
LINUX = ROOT / "packaging" / "linux"

# Pinned tools: (url, sha256). Update both together.
TOOLS = {
    "appimagetool": (
        "https://github.com/AppImage/appimagetool/releases/download/1.9.1/appimagetool-x86_64.AppImage",
        "ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0",
    ),
    "runtime": (
        "https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64",
        "2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d",
    ),
}

APPRUN = """#!/bin/sh
# Start the app that lives inside this AppImage.
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/lib/secure-file-encryptor/SecureFileEncryptor" "$@"
"""


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(name: str, cache: Path) -> Path:
    """Download a pinned tool once and check its SHA-256 every time."""
    url, expected = TOOLS[name]
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / url.rsplit("/", 1)[1]
    if not path.exists():
        tmp = path.with_suffix(".part")
        with urllib.request.urlopen(url, timeout=120) as r, tmp.open("wb") as f:  # noqa: S310 (fixed https URL)
            shutil.copyfileobj(r, f)
        tmp.replace(path)
    got = sha256(path)
    if got != expected:
        path.unlink()
        raise SystemExit(f"{path.name}: SHA-256 is {got}, expected {expected}. Not running it.")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def desktop_entry() -> str:
    text = (LINUX / "secure-file-encryptor.desktop").read_text(encoding="utf-8")
    # Inside the AppImage the launcher runs AppRun; the command name is only a label.
    return text.replace("Exec=secure-file-encryptor %F", "Exec=SecureFileEncryptor %F")


def metainfo(version: str, date: str) -> str:
    text = (LINUX / f"{APP_ID}.metainfo.xml").read_text(encoding="utf-8")
    releases = f'  <releases>\n    <release version="{version}" date="{date}"/>\n  </releases>\n'
    return text.replace("</component>", releases + "</component>")


def make_appdir(app: Path, icon: Path, appdir: Path, version: str, date: str) -> Path:
    """Lay out an AppDir from the PyInstaller folder build."""
    if not (app / "SecureFileEncryptor").is_file():
        raise SystemExit(f"No app in {app}. Run scripts/build.py first.")
    if appdir.exists():
        shutil.rmtree(appdir)
    shutil.copytree(app, appdir / "usr" / "lib" / "secure-file-encryptor", symlinks=True)

    apprun = appdir / "AppRun"
    apprun.write_text(APPRUN, encoding="utf-8", newline="\n")
    apprun.chmod(0o755)

    desktop = desktop_entry()
    (appdir / f"{APP_ID}.desktop").write_text(desktop, encoding="utf-8")
    apps = appdir / "usr" / "share" / "applications"
    apps.mkdir(parents=True)
    (apps / f"{APP_ID}.desktop").write_text(desktop, encoding="utf-8")

    shutil.copyfile(icon, appdir / f"{ICON_NAME}.png")
    icons = appdir / "usr" / "share" / "icons" / "hicolor" / "256x256" / "apps"
    icons.mkdir(parents=True)
    shutil.copyfile(icon, icons / f"{ICON_NAME}.png")
    (appdir / ".DirIcon").symlink_to(f"{ICON_NAME}.png")

    mime = appdir / "usr" / "share" / "mime" / "packages"
    mime.mkdir(parents=True)
    shutil.copyfile(LINUX / "secure-file-encryptor.xml", mime / "secure-file-encryptor.xml")

    meta = appdir / "usr" / "share" / "metainfo"
    meta.mkdir(parents=True)
    (meta / f"{APP_ID}.appdata.xml").write_text(metainfo(version, date), encoding="utf-8")
    return appdir


def main(argv: list[str] | None = None) -> int:
    sys.path.insert(0, str(ROOT / "src"))
    from sfe import __version__

    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--app", type=Path, default=ROOT / "dist" / "SecureFileEncryptor")
    p.add_argument("--icon", type=Path, default=ROOT / "build" / "icons" / "icon-256.png")
    p.add_argument("--out", type=Path, default=ROOT / "dist" / "SecureFileEncryptor-x86_64.AppImage")
    p.add_argument("--tools", type=Path, default=ROOT / "build" / "appimage-tools")
    args = p.parse_args(argv)

    date = dt.date.today().isoformat()
    appdir = make_appdir(args.app, args.icon, ROOT / "build" / "AppDir", __version__, date)
    tool = fetch("appimagetool", args.tools)
    runtime = fetch("runtime", args.tools)
    # Extract-and-run lets the tool work without FUSE (as on GitHub's runners).
    env = dict(os.environ, ARCH="x86_64", APPIMAGE_EXTRACT_AND_RUN="1", VERSION=__version__)
    subprocess.run(
        [str(tool), "--no-appstream", "--runtime-file", str(runtime), str(appdir), str(args.out)],
        check=True,
        env=env,
    )
    print(f"AppImage written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
