"""One version for the desktop app, the website and the Android app.

A release tagged ``vMAJOR.MINOR.PATCH`` (for example ``v2.1.0``) gets that version: the
release builds write it into every app before building. A release with any other tag name
(like ``Securityfour``) and builds from a branch use the ``VERSION`` file at the top of the repo.

    python scripts/version.py                    # the version from VERSION
    python scripts/version.py --tag v2.1.0       # check a tag, print 2.1.0
    python scripts/version.py stamp --tag v2.1.0 # write 2.1.0 into every app
    python scripts/version.py code               # the Android version code, 20100 for 2.1.0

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


# Android version codes before 2.1.0 were the CI run number (26 at most by then), so every
# code from here on must stay above that. 1.0.0 gives 10000.
MIN_VERSION_CODE = 10000


def version_code(version: str) -> int:
    """The Android version code: MAJOR*10000 + MINOR*100 + PATCH, so newer versions always count higher."""
    major, minor, patch = parse(version)
    code = major * 10000 + minor * 100 + patch
    if code < MIN_VERSION_CODE:
        raise VersionError(f"{version} gives Android version code {code}, below {MIN_VERSION_CODE}")
    return code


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
    version_code(version)  # also checks the version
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
    ap.add_argument("command", nargs="?", choices=["show", "stamp", "code"], default="show")
    ap.add_argument("--tag", default="", help="release tag like v2.1.0 (other names, or none, use the VERSION file)")
    args = ap.parse_args(argv)
    try:
        if args.tag and not TAG_RE.match(args.tag.strip()):
            # A release named some other way still builds, with the version on its commit.
            version = read_file()
            print(
                f"::warning::The tag '{args.tag.strip()}' doesn't look like v{version}, so the apps get "
                f"{version} from the VERSION file. App stores and the F-Droid update check need v-tags.",
                file=sys.stderr,
            )
        else:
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
        print(version_code(version) if args.command == "code" else version)
    except VersionError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
