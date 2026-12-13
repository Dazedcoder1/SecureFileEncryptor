"""Output naming and crash-safe writing."""

from __future__ import annotations

import contextlib
import os
import secrets
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

from sfe.core.format import EXTENSION

_WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
_BAD_CHARS = set('<>:"/\\|?*') | {chr(c) for c in range(32)}


def safe_filename(name: str, fallback: str = "decrypted") -> str:
    """Reduce a name taken from inside an encrypted file to one plain filename.

    The name comes from authenticated metadata, so only someone who knows
    the password could have chosen it, but we still never let it carry a
    path, so it cannot write outside the chosen folder.
    """
    name = name.replace("\\", "/").split("/")[-1]
    name = "".join("_" if ch in _BAD_CHARS else ch for ch in name).strip().rstrip(".")
    if not name or name in {".", ".."}:
        return fallback
    if name.split(".")[0].upper() in _WINDOWS_RESERVED:
        name = "_" + name
    return name[:240]


MAX_FOLDER_PATH = 1000
MAX_FOLDER_DEPTH = 32


def _clean_part(part: str) -> str:
    part = "".join("_" if ch in _BAD_CHARS else ch for ch in part).strip().rstrip(".")
    if not part or part in {".", ".."}:
        return ""
    if part.split(".")[0].upper() in _WINDOWS_RESERVED:
        part = "_" + part
    return part[:240]


def safe_folders(path: str) -> list[str] | None:
    """The folders a received file goes into, from a ``/``-separated path the
    other device sent (docs/ROOMS.md, "Protocol 2"). Each part is cleaned like
    a file name, so the result can only point inside the receiving folder.
    None if the path is too long or too deep to accept.
    """
    if len(path) > MAX_FOLDER_PATH:
        return None
    parts = [c for c in (_clean_part(p) for p in path.replace("\\", "/").split("/")) if c]
    return parts if len(parts) <= MAX_FOLDER_DEPTH else None


def encrypted_name(source: Path, hide_name: bool) -> str:
    if hide_name:
        return secrets.token_hex(8) + EXTENSION
    return source.name + EXTENSION


def unique_path(path: Path) -> Path:
    """``path`` if it is free, else ``name (1).ext``, ``name (2).ext``, ..."""
    if not path.exists() and not path.is_symlink():
        return path
    name = path.name
    if name.endswith(EXTENSION):
        stem, suffix = name[: -len(EXTENSION)], EXTENSION
    else:
        stem, suffix = path.stem, path.suffix
    for i in range(1, 10_000):
        candidate = path.with_name(f"{stem} ({i}){suffix}")
        if not candidate.exists() and not candidate.is_symlink():
            return candidate
    raise FileExistsError(f"Could not find a free name for {path.name}")


def resolve_target(path: Path, overwrite: bool) -> Path:
    if overwrite and not path.is_dir():
        return path
    return unique_path(path)


@contextlib.contextmanager
def atomic_file(target: Path) -> Iterator[tuple[Path, object]]:
    """Write to a hidden temp file next to ``target`` and rename on success.

    A crash or error never leaves a half-written file under the real name.
    Yields ``(temp_path, file_handle)``.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".sfe-", suffix=".partial")
    tmp_path = Path(tmp)
    try:
        with os.fdopen(fd, "wb") as fh:
            yield tmp_path, fh
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


@contextlib.contextmanager
def temp_dir_beside(target_dir: Path) -> Iterator[Path]:
    """Hidden scratch folder inside ``target_dir``, removed afterwards."""
    target_dir.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(dir=target_dir, prefix=".sfe-", suffix=".partial"))
    try:
        yield tmp
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
