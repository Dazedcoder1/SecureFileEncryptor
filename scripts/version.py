"""One version for the desktop app, the website and the Android app.

The release tag is the source of truth. A release is tagged ``vMAJOR.MINOR.PATCH``
(for example ``v2.1.0``), and the release builds write that version into every app
before building. Builds from a branch use the ``VERSION`` file at the top of the repo.

    python scripts/version.py                    # the version from VERSION
    python scripts/version.py --tag v2.1.0       # check a tag, print 2.1.0
    python scripts/version.py stamp --tag v2.1.0 # write 2.1.0 into every app

The website and the Android build read ``VERSION`` themselves. ``src/sfe/__init__.py``
and ``web/package.json`` keep a copy, which ``stamp`` updates and the tests keep equal.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION_FILE = ROOT / "VERSION"
PY_INIT = ROOT / "src" / "sfe" / "__init__.py"
WEB_PACKAGE = ROOT / "web" / "package.json"
WEB_LOCK = ROOT / "web" / "package-lock.json"

VERSION_RE = re.compile(r"^(0|[1-9]\d{0,2})\.(0|[1-9]\d?)\.(0|[1-9]\d?)$")
TAG_RE = re.compile(r"^v(\d+\.\d+\.\d+)$")
PY_RE = re.compile(r'^__version__ = "[^"]*"$', re.MULTILINE)


class VersionError(ValueError):
    pass


def parse(version: str) -> tuple[int, int, int]:
    """Split MAJOR.MINOR.PATCH. MINOR and PATCH stay under 100 so the Android version code stays in order."""
    m = VERSION_RE.match(version)
    if not m:
        raise VersionError(f"'{version}' is not a version like 2.1.0 (MINOR and PATCH must be 0-99)")
    major, minor, patch = (int(g) for g in m.groups())
    return major, minor, patch


def from_tag(tag: str) -> str:
    m = TAG_RE.match(tag.strip())
    if not m:
        raise VersionError(f"release tags must look like v2.1.0, got '{tag}'")
    parse(m.group(1))
    return m.group(1)


def read_file() -> str:
    version = VERSION_FILE.read_text(encoding="utf-8").strip()
    parse(version)
    return version


def stamp(version: str) -> None:
    """Write the version into VERSION and the copies the apps build from."""
    parse(version)
    VERSION_FILE.write_text(version + "\n", encoding="utf-8")

    text = PY_INIT.read_text(encoding="utf-8")
    new, n = PY_RE.subn(f'__version__ = "{version}"', text)
    if n != 1:
        raise VersionError(f"found no __version__ line in {PY_INIT}")
    PY_INIT.write_text(new, encoding="utf-8")

    for path, places in ((WEB_PACKAGE, [()]), (WEB_LOCK, [(), ("packages", "")])):
        if not path.exists():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        for place in places:
            node = data
            for key in place:
                node = node[key]
            node["version"] = version
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", nargs="?", choices=["show", "stamp"], default="show")
    ap.add_argument("--tag", default="", help="release tag like v2.1.0 (default: use the VERSION file)")
    args = ap.parse_args(argv)
    try:
        version = from_tag(args.tag) if args.tag else read_file()
        if args.command == "stamp":
            before = VERSION_FILE.read_text(encoding="utf-8").strip() if VERSION_FILE.exists() else ""
            if before != version:
                # GitHub shows this line as a warning on the release build.
                print(
                    f"::warning::The tag says {version} but VERSION on this commit says {before}. "
                    "The apps get the tag's version; the website shows VERSION until it is updated on main.",
                    file=sys.stderr,
                )
            stamp(version)
    except VersionError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
