"""Opt-in activity history (SQLite).

Stores only what the user sees in the Activity list: when, what was done,
the item's name, its size and whether it worked. It never stores paths,
hashes, passwords or keys, and it is off by default.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS activity (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         TEXT    NOT NULL,
    operation  TEXT    NOT NULL CHECK (operation IN ('encrypt', 'decrypt')),
    name       TEXT    NOT NULL,
    size_bytes INTEGER NOT NULL,
    ok         INTEGER NOT NULL,
    message    TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_activity_at ON activity (at DESC);
"""


class HistoryError(Exception):
    """The history database could not be read or written."""


@dataclass(frozen=True)
class Entry:
    id: int
    at: datetime
    operation: str
    name: str
    size_bytes: int
    ok: bool
    message: str


class History:
    FILENAME = "activity.db"

    def __init__(self, directory: Path) -> None:
        self.path = directory / self.FILENAME
        with self._conn() as c:
            c.executescript(_SCHEMA)

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        try:
            with closing(sqlite3.connect(self.path, timeout=5)) as conn:
                with conn:
                    yield conn
        except sqlite3.Error as exc:
            raise HistoryError(f"Activity history is unavailable: {exc}") from exc

    def add(self, operation: str, name: str, size_bytes: int, ok: bool, message: str = "") -> None:
        at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._conn() as c:
            c.execute(
                "INSERT INTO activity (at, operation, name, size_bytes, ok, message) VALUES (?, ?, ?, ?, ?, ?)",
                (at, operation, name, int(size_bytes), int(ok), message),
            )

    def entries(self, limit: int = 500, search: str = "") -> list[Entry]:
        sql = "SELECT id, at, operation, name, size_bytes, ok, message FROM activity"
        args: list = []
        if search:
            sql += " WHERE name LIKE ? ESCAPE '\\'"
            escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            args.append(f"%{escaped}%")
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(int(limit))
        with self._conn() as c:
            rows = c.execute(sql, args).fetchall()
        return [Entry(r[0], datetime.fromisoformat(r[1]), r[2], r[3], r[4], bool(r[5]), r[6]) for r in rows]

    def prune(self, keep: int) -> None:
        with self._conn() as c:
            c.execute(
                "DELETE FROM activity WHERE id NOT IN (SELECT id FROM activity ORDER BY id DESC LIMIT ?)",
                (int(keep),),
            )

    def clear(self) -> None:
        with self._conn() as c:
            c.execute("DELETE FROM activity")
        with closing(sqlite3.connect(self.path)) as conn:
            conn.execute("VACUUM")  # actually drop the old rows from the file
