"""Files sent and received in a room, on this computer's disk."""

from __future__ import annotations

import contextlib
import mimetypes
import os
import secrets
from pathlib import Path

from sfe.core.paths import safe_filename, unique_path
from sfe.rooms.session import IncomingFile, Outgoing


def default_folder() -> Path:
    """Where received files go unless the person picks another folder."""
    downloads = Path.home() / "Downloads"
    return downloads if downloads.is_dir() else Path.home()


class FileSink:
    """Writes one received file to a hidden temp file, then gives it its name.

    A transfer that stops part way leaves nothing behind. An existing file
    is never replaced: the new one becomes ``name (1).ext``.
    """

    def __init__(self, folder: Path, meta: IncomingFile) -> None:
        self.folder = folder
        self.name = safe_filename(meta.name, "file")
        folder.mkdir(parents=True, exist_ok=True)
        # Like any new file (mkstemp would make it private to this user).
        self._tmp = folder / f".sfe-{secrets.token_hex(8)}.partial"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        self._fh = os.fdopen(os.open(self._tmp, flags, 0o666), "wb")

    def write(self, data: bytes) -> None:
        self._fh.write(data)

    def close(self) -> Path:
        self._fh.flush()
        os.fsync(self._fh.fileno())
        self._fh.close()
        target = unique_path(self.folder / self.name)
        os.replace(self._tmp, target)
        return target

    def abort(self) -> None:
        with contextlib.suppress(OSError):
            self._fh.close()
        with contextlib.suppress(OSError):
            self._tmp.unlink()


def save_to(folder: Path):
    """A sink factory for RoomSession that saves into ``folder``."""
    return lambda meta: FileSink(folder, meta)


def outgoing(path: Path) -> Outgoing:
    """A file to offer. Raises OSError if it can't be read, ValueError for a folder."""
    if path.is_dir():
        raise ValueError(f"{path.name} is a folder. Rooms send files; add the files inside it instead.")
    size = path.stat().st_size
    kind = mimetypes.guess_type(path.name)[0] or ""
    return Outgoing(path.name, size, lambda: path.open("rb"), kind)
