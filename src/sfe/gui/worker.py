"""Runs a batch on a background thread so the window never freezes."""

from __future__ import annotations

import time
from pathlib import Path

from PySide6.QtCore import QObject, QThread, Signal

from sfe.core import jobs


class BatchWorker(QObject):
    progress = Signal(object)  # jobs.BatchProgress
    item_done = Signal(object)  # jobs.ItemOutcome
    finished = Signal(object)  # jobs.BatchSummary

    def __init__(self, mode: str, paths: list[Path], password: bytes, options: jobs.BatchOptions) -> None:
        super().__init__()
        self._mode = mode
        self._paths = list(paths)
        self._password = bytearray(password)
        self._options = options
        self._cancel = False
        self._last_emit = 0.0

    def cancel(self) -> None:
        self._cancel = True

    def _on_progress(self, p: jobs.BatchProgress) -> None:
        now = time.monotonic()
        if now - self._last_emit >= 0.05 or p.item_fraction >= 1.0:
            self._last_emit = now
            self.progress.emit(p)

    def run(self) -> None:
        try:
            summary = jobs.run_batch(
                self._mode,
                self._paths,
                bytes(self._password),
                self._options,
                on_progress=self._on_progress,
                on_item=self.item_done.emit,
                is_cancelled=lambda: self._cancel,
            )
        except Exception as exc:  # noqa: BLE001 - never let a worker die silently
            summary = jobs.BatchSummary(
                outcomes=[jobs.ItemOutcome(p, False, message=jobs.friendly_error(exc)) for p in self._paths]
            )
        finally:
            # Best effort: zero our copy of the password (Python may hold others).
            for i in range(len(self._password)):
                self._password[i] = 0
        self.finished.emit(summary)


def start(worker: BatchWorker, parent: QObject) -> QThread:
    thread = QThread(parent)
    worker.moveToThread(thread)
    thread.started.connect(worker.run)
    worker.finished.connect(thread.quit)
    thread.finished.connect(worker.deleteLater)
    thread.finished.connect(thread.deleteLater)
    thread.start()
    return thread
