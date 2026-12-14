"""Files sent and received in a room, on this computer's disk.

Receiving (``Saver``) puts files into a folder, inside the folders the
sender picked (protocol 2), and keeps an unfinished transfer for 24 hours so
the same files can continue in a new room. See docs/ROOMS.md, "Protocol 2".
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import mimetypes
import os
import secrets
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from sfe.core.paths import safe_filename, unique_path
from sfe.rooms.session import FileChangedError, IncomingFile, Offer, Outgoing

UNFINISHED = ".sfe-unfinished"
KEEP_FOR = 24 * 3600
PIECE = 64 * 1024  # a kept part is continued from a whole number of these
_READ = 1024 * 1024


def default_folder() -> Path:
    """Where received files go unless the person picks another folder."""
    downloads = Path.home() / "Downloads"
    return downloads if downloads.is_dir() else Path.home()


def _hash_file(path: Path, length: int | None = None, h: Any = None) -> Any:
    """SHA-256 of the first ``length`` bytes of ``path`` (all of it if None)."""
    h = h or hashlib.sha256()
    left = length
    with path.open("rb") as f:
        while left is None or left > 0:
            chunk = f.read(_READ if left is None else min(_READ, left))
            if not chunk:
                break
            h.update(chunk)
            if left is not None:
                left -= len(chunk)
    return h


def _is_partial(p: Path) -> bool:
    return p.name.startswith(".sfe-") and p.name.endswith(".partial")


class FileSink:
    """Writes one received file to a hidden ``.partial`` file, then gives it its name.

    A transfer that stops part way leaves nothing behind, unless the room
    closed and ``keep()`` is called. An existing file is never replaced: the
    new one becomes ``name (1).ext``.

    ``partial`` continues a kept file from byte ``at``; ``existing`` is a
    file that arrived in full last time, which is only checked.
    """

    def __init__(
        self,
        folder: Path,
        meta: IncomingFile,
        at: int = 0,
        partial: Path | None = None,
        existing: Path | None = None,
    ) -> None:
        self.folder = folder
        self.name = safe_filename(meta.name, "file")
        self.existing = existing
        self._hash = hashlib.sha256()
        self._fh: BinaryIO | None = None
        self._tmp: Path | None = None
        if existing is not None:
            return
        folder.mkdir(parents=True, exist_ok=True)
        if partial is not None:
            if partial.stat().st_size < at:
                raise OSError("The unfinished file is shorter than expected")
            _hash_file(partial, at, self._hash)
            fh = partial.open("r+b")
            fh.truncate(at)
            fh.seek(at)
            self._tmp, self._fh = partial, fh
        else:
            if at:
                raise OSError("Nothing kept to continue from")
            # Like any new file (mkstemp would make it private to this user).
            self._tmp = folder / f".sfe-{secrets.token_hex(8)}.partial"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            self._fh = os.fdopen(os.open(self._tmp, flags, 0o666), "wb")

    @property
    def partial(self) -> Path | None:
        """The hidden file being written, if any."""
        return self._tmp

    def write(self, data: bytes) -> None:
        if self._fh is None:
            raise OSError("This file arrived in full last time.")
        self._fh.write(data)
        self._hash.update(data)

    def close(self, sha256: str | None = None) -> Path:
        if self.existing is not None:
            if sha256 is not None and _hash_file(self.existing).hexdigest() != sha256:
                raise FileChangedError(self.name)  # left as it is
            return self.existing
        assert self._fh is not None and self._tmp is not None
        self._fh.flush()
        os.fsync(self._fh.fileno())
        self._fh.close()
        self._fh = None
        if sha256 is not None and self._hash.hexdigest() != sha256:
            with contextlib.suppress(OSError):
                self._tmp.unlink()
            raise FileChangedError(self.name)
        target = unique_path(self.folder / self.name)
        os.replace(self._tmp, target)
        return target

    def abort(self) -> None:
        if self._fh is not None:
            with contextlib.suppress(OSError):
                self._fh.close()
            self._fh = None
        if self._tmp is not None:
            with contextlib.suppress(OSError):
                self._tmp.unlink()

    def keep(self) -> None:
        """The room closed: leave the partial file for a later room."""
        if self._fh is not None:
            with contextlib.suppress(OSError):
                self._fh.flush()
                self._fh.close()
            self._fh = None


# ------------------------------------------------------------------ unfinished transfers


def _rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _inside(root: Path, rel: object) -> Path | None:
    """``root/rel`` if ``rel`` is a plain relative path that stays inside ``root``."""
    if not isinstance(rel, str) or not rel or len(rel) > 4096:
        return None
    parts = rel.split("/")
    if any(p in ("", ".", "..") or "\\" in p or ":" in p for p in parts):
        return None
    return root.joinpath(*parts)


@dataclass
class _Entry:
    folders: list[str]
    name: str
    size: int
    mtime: int | None
    done: str | None = None  # where it was saved, relative to the receiving folder
    part: str | None = None  # the hidden partial file

    def key(self) -> tuple:
        return (tuple(self.folders), self.name, self.size, self.mtime)


@dataclass
class _Record:
    path: Path
    created: float
    tops: dict[str, str]  # top folder in the offer -> folder it went into
    files: list[_Entry]

    def save(self) -> None:
        files = []
        for e in self.files:
            f: dict[str, Any] = {"name": e.name, "size": e.size}
            if e.folders:
                f["folders"] = e.folders
            for k in ("mtime", "done", "part"):
                if getattr(e, k) is not None:
                    f[k] = getattr(e, k)
            files.append(f)
        data = {"v": 1, "created": self.created, "tops": self.tops, "files": files}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False))
        os.replace(tmp, self.path)


def _load(path: Path) -> _Record | None:
    try:
        data = json.loads(path.read_text())
        created = float(data["created"])
        tops = {str(k): str(v) for k, v in dict(data.get("tops") or {}).items()}
        files = []
        for f in data["files"]:
            mtime = f.get("mtime")
            files.append(
                _Entry(
                    [str(x) for x in f.get("folders") or []],
                    str(f["name"]),
                    int(f["size"]),
                    mtime if isinstance(mtime, int) and not isinstance(mtime, bool) else None,
                    f.get("done") if isinstance(f.get("done"), str) else None,
                    f.get("part") if isinstance(f.get("part"), str) else None,
                )
            )
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    return _Record(path, created, tops, files)


def _records(root: Path) -> Iterator[_Record]:
    folder = root / UNFINISHED
    if not folder.is_dir():
        return
    for p in sorted(folder.glob("*.json")):
        r = _load(p)
        if r is not None:
            yield r


def _drop(root: Path, record: _Record, keep_parts: set[str] | None = None) -> None:
    """Delete a record and the partial files it lists. Finished files stay."""
    for e in record.files:
        if e.part and e.part not in (keep_parts or set()):
            p = _inside(root, e.part)
            if p is not None and _is_partial(p):
                with contextlib.suppress(OSError):
                    p.unlink()
    with contextlib.suppress(OSError):
        record.path.unlink()
    with contextlib.suppress(OSError):
        (root / UNFINISHED).rmdir()  # only if empty


def clean_unfinished(root: Path, now: float | None = None) -> None:
    """Delete unfinished transfers older than 24 hours."""
    now = time.time() if now is None else now
    for r in list(_records(root)):
        if now - r.created > KEEP_FOR or r.created > now + 3600:
            _drop(root, r)


@dataclass
class Unfinished:
    """What is kept from transfers that stopped part way."""

    files: int = 0  # files in those transfers
    arrived: int = 0  # of them, how many arrived in full
    size: int = 0  # bytes in all of them
    saved: int = 0  # bytes here
    records: list[Path] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.records)


def unfinished(root: Path) -> Unfinished:
    """Transfers into ``root`` that stopped part way (old ones are cleaned first)."""
    clean_unfinished(root)
    out = Unfinished()
    for r in _records(root):
        out.records.append(r.path)
        for e in r.files:
            out.files += 1
            out.size += e.size
            if e.done:
                out.arrived += 1
                out.saved += e.size
            p = _inside(root, e.part) if e.part else None
            if p is not None and p.is_file():
                out.saved += min(e.size, p.stat().st_size)
    return out


def discard_unfinished(root: Path) -> None:
    """Delete every kept partial file and its record. Finished files stay."""
    for r in list(_records(root)):
        _drop(root, r)


# ------------------------------------------------------------------ the saver


class _Tracked:
    """A FileSink that tells the saver how its file ended."""

    def __init__(self, saver: Saver, index: int, sink: FileSink) -> None:
        self.saver, self.index, self.sink = saver, index, sink

    def write(self, data: bytes) -> None:
        self.sink.write(data)

    def close(self, sha256: str | None = None) -> Path:
        e = self.saver.entries[self.index]
        try:
            result = self.sink.close(sha256)
        except FileChangedError:
            e.done = e.part = None  # forgotten
            raise
        e.part = None
        e.done = _rel(self.saver.root, result)
        return result

    def abort(self) -> None:
        self.sink.abort()
        self.saver.entries[self.index].part = None

    def keep(self) -> None:
        self.sink.keep()


class Saver:
    """Saves received files into ``root``, inside their folders, and keeps unfinished ones.

    RoomSession calls it on its own thread: ``plan`` when an offer is
    accepted, ``open`` for each file, then ``done`` or ``stop``.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self.entries: list[_Entry] = []
        self._offer: int | None = None
        self._dirs: dict[str, Path] = {}
        self._resume: dict[int, tuple[str, Path]] = {}  # index -> ("done" | "part", path)
        self._from: dict[int, int] = {}
        self._record: _Record | None = None
        self._last_save = 0.0

    def _folder(self, folders: tuple[str, ...]) -> Path:
        """The folder a file goes into. A top folder is new, never one that was there already."""
        if not folders:
            return self.root
        base = self._dirs.get(folders[0])
        if base is None:
            base = unique_path(self.root / folders[0])
            base.mkdir(parents=True)
            self._dirs[folders[0]] = base
            if self._record is not None:
                self._record.tops[folders[0]] = base.name
        return base.joinpath(*folders[1:])

    def plan(self, offer: Offer) -> dict[int, int]:
        """Get ready for an accepted offer. Returns the bytes of each file already here."""
        self.root.mkdir(parents=True, exist_ok=True)
        clean_unfinished(self.root)
        self._offer = offer.id
        self._dirs, self._resume, self._from = {}, {}, {}
        self.entries = [_Entry(list(f.folders), f.name, f.size, f.mtime) for f in offer.files]
        wanted = {e.key(): i for i, e in enumerate(self.entries) if e.mtime is not None}
        best: tuple[int, _Record] | None = None
        for r in _records(self.root):
            n = sum(1 for e in r.files if e.mtime is not None and e.key() in wanted)
            if n and (best is None or n > best[0]):
                best = (n, r)
        reused: set[str] = set()
        if best is not None:
            old = best[1]
            for top, name in old.tops.items():
                d = _inside(self.root, name)
                if d is not None and "/" not in name and d.is_dir() and not d.is_symlink():
                    self._dirs[top] = d
            for e in old.files:
                i = wanted.get(e.key())
                if i is None or i in self._resume:
                    continue
                if e.done:
                    p = _inside(self.root, e.done)
                    if p is not None and p.is_file() and p.stat().st_size == e.size:
                        self._resume[i] = ("done", p)
                        self._from[i] = e.size
                        self.entries[i].done = e.done
                elif e.part:
                    p = _inside(self.root, e.part)
                    if p is not None and _is_partial(p) and p.is_file() and not p.is_symlink():
                        have = min(p.stat().st_size, e.size)
                        have -= have % PIECE
                        if have:
                            self._resume[i] = ("part", p)
                            self._from[i] = have
                            self.entries[i].part = e.part
                            reused.add(e.part)
            _drop(self.root, old, keep_parts=reused)
        self._record = _Record(
            self.root / UNFINISHED / f"{secrets.token_hex(8)}.json",
            time.time(),
            {top: d.name for top, d in self._dirs.items()},
            self.entries,
        )
        if reused:
            self._record.save()
        return {i: n for i, n in self._from.items() if n > 0}

    def open(self, offer_id: int, index: int, meta: IncomingFile, at: int) -> _Tracked:
        if offer_id != self._offer:
            raise OSError("No transfer to save")
        folder = self._folder(meta.folders)
        kind, path = self._resume.pop(index, ("", None))
        if at != self._from.get(index, 0):
            raise OSError("Nothing kept to continue from")
        if kind == "done" and at == meta.size:
            sink = FileSink(folder, meta, existing=path)
        elif kind == "part":
            sink = FileSink(folder, meta, at, partial=path)
        else:
            sink = FileSink(folder, meta)
        e = self.entries[index]
        if sink.partial is not None:
            e.done = None
            e.part = _rel(self.root, sink.partial)
        now = time.monotonic()
        if self._record is not None and now - self._last_save > 2:
            self._last_save = now
            with contextlib.suppress(OSError):
                self._record.save()
        return _Tracked(self, index, sink)

    def done(self, offer_id: int) -> None:
        """Everything arrived: nothing to keep."""
        if offer_id == self._offer and self._record is not None:
            _drop(self.root, self._record)
        self._reset()

    def stop(self, offer_id: int, keep: bool) -> None:
        """The transfer stopped part way. ``keep``: the room closed, so keep what arrived."""
        if offer_id != self._offer or self._record is None:
            return
        if keep and any(e.part or e.done for e in self.entries):
            with contextlib.suppress(OSError):
                self._record.save()
        else:
            _drop(self.root, self._record)  # also deletes continued partials not reached yet
        self._reset()

    def _reset(self) -> None:
        self._offer = None
        self._record = None
        self._resume, self._from = {}, {}


def save_to(folder: Path) -> Saver:
    """A Saver for RoomSession that saves into ``folder``."""
    return Saver(folder)


# ------------------------------------------------------------------ sending


def outgoing(path: Path, folders: tuple[str, ...] = ()) -> Outgoing:
    """A file to offer. Raises OSError if it can't be read, ValueError for a folder."""
    if path.is_dir():
        raise ValueError(f"{path.name} is a folder. Use collect() to send a folder.")
    st = path.stat()
    kind = mimetypes.guess_type(path.name)[0] or ""
    return Outgoing(path.name, st.st_size, lambda: path.open("rb"), kind, folders, int(st.st_mtime))


@dataclass
class Picked:
    files: list[Outgoing]
    skipped: list[Path]  # links and anything that isn't a plain file


def collect(paths: list[Path]) -> Picked:
    """Files to offer from the files and folders picked.

    A folder sends every plain file inside it, keeping its folders. Links
    are never followed: they are skipped and listed, like devices and pipes.
    """
    files: list[Outgoing] = []
    skipped: list[Path] = []
    for path in paths:
        if path.is_symlink():
            skipped.append(path)
        elif path.is_dir():
            top = path.resolve().name or "Folder"
            for dirpath, dirnames, filenames in os.walk(path):
                d = Path(dirpath)
                rel = d.relative_to(path).parts
                links = [n for n in dirnames if (d / n).is_symlink()]
                skipped += [d / n for n in sorted(links)]
                dirnames[:] = sorted(n for n in dirnames if n not in links)
                for name in sorted(filenames):
                    f = d / name
                    if f.is_symlink() or not f.is_file():
                        skipped.append(f)
                    else:
                        files.append(outgoing(f, (top, *rel)))
        elif path.is_file():
            files.append(outgoing(path))
        else:
            skipped.append(path)
    return Picked(files, skipped)
