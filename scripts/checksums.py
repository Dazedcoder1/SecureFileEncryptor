"""Write or check SHA256SUMS for a folder of release downloads.

    python scripts/checksums.py write DIR    # DIR/SHA256SUMS for every file in DIR
    python scripts/checksums.py check DIR    # exit 1 if any listed file is missing or differs

The file has one "<sha256>  <name>" line per download, sorted by name, the same
layout `sha256sum` writes, so people can check it with `sha256sum -c SHA256SUMS`
(or `shasum -a 256 -c` on macOS). The release workflows refresh it whenever they
attach a file (see .github/workflows/build.yml and android.yml).
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

NAME = "SHA256SUMS"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def write(folder: Path) -> str:
    # Sort by the plain name: Windows paths compare without case, which would change the order.
    files = sorted((p for p in folder.iterdir() if p.is_file() and p.name != NAME), key=lambda p: p.name)
    if not files:
        raise SystemExit(f"No files to list in {folder}")
    text = "".join(f"{sha256(p)}  {p.name}\n" for p in files)
    (folder / NAME).write_text(text, encoding="utf-8", newline="\n")
    return text


def check(folder: Path) -> list[str]:
    """Return the problems found (an empty list means every listed file matches)."""
    problems = []
    for line in (folder / NAME).read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        path = folder / name
        if not path.is_file():
            problems.append(f"missing: {name}")
        elif sha256(path) != digest:
            problems.append(f"different: {name}")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[1] not in ("write", "check"):
        print(__doc__)
        return 2
    folder = Path(argv[2])
    if argv[1] == "write":
        print(write(folder), end="")
        return 0
    problems = check(folder)
    for p in problems:
        print(p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
