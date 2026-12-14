"""docs/REVIEW.md points at real files, so it stays useful as the code moves."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = (ROOT / "docs" / "REVIEW.md").read_text(encoding="utf-8")
KOTLIN = "android/core/src/main/kotlin/io/github/dazedcoder1/sfe/core/"


def _paths() -> set[str]:
    found = set()
    for chunk in re.findall(r"`([^`\s]+)`", DOC):
        if "/" in chunk and not chunk.startswith(("http", "-", "/tmp", "@")) and "*" not in chunk:
            found.add(chunk.rstrip("/"))
    return found


def test_every_path_in_the_review_pack_exists():
    missing = []
    for path in sorted(_paths()):
        path = path.replace("android/core/.../core", KOTLIN.rstrip("/"))
        if not (ROOT / path).exists():
            missing.append(path)
    assert not missing, f"docs/REVIEW.md names files that don't exist: {missing}"


def test_bare_kotlin_names_in_the_table_exist():
    # Rows list a full path first and then sibling files by name only.
    for row in DOC.splitlines():
        if KOTLIN not in row:
            continue
        cell = next(c for c in row.split("|") if KOTLIN in c)
        folder = ROOT / re.search(r"`(" + re.escape(KOTLIN) + r"[^`]*)`", cell).group(1)
        for name in re.findall(r"`([A-Za-z0-9]+\.kt)`", cell):
            assert (folder.parent / name).exists(), name


def test_review_pack_names_the_vectors_and_is_linked():
    assert "tests/data/xwing-test-vectors.json" in DOC
    assert "RFC 9382" in DOC
    assert "docs/REVIEW.md" in (ROOT / "README.md").read_text(encoding="utf-8")
    assert "docs/REVIEW.md" in (ROOT / "SECURITY.md").read_text(encoding="utf-8")
