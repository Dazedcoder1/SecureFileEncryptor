"""Talks to a security key off the GUI thread, asking for its PIN on the GUI thread."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, Qt, QThread, Signal, Slot
from PySide6.QtWidgets import QInputDialog, QLineEdit, QWidget

from sfe import APP_NAME, security_key
from sfe.i18n import tr


class _PinAsker(QObject):
    """Lives on the GUI thread. ``ask`` blocks the calling worker thread until the dialog closes.

    It also hands the result back, so the callbacks always run on the GUI thread.
    """

    asked = Signal()

    def __init__(self, parent: QWidget, on_done=None, on_failed=None) -> None:
        super().__init__()
        self._parent = parent
        self._on_done = on_done
        self._on_failed = on_failed
        self._answer: str | None = None
        self.asked.connect(self._show, Qt.BlockingQueuedConnection)

    @Slot(object)
    def deliver_done(self, result) -> None:
        self._on_done(result)

    @Slot(object)
    def deliver_failed(self, exc) -> None:
        self._on_failed(exc)

    @Slot()
    def _show(self) -> None:
        text, ok = QInputDialog.getText(
            self._parent, APP_NAME, tr("Enter your security key's PIN."), QLineEdit.Password
        )
        self._answer = text if ok and text else None

    def ask(self) -> str | None:
        self._answer = None
        self.asked.emit()
        return self._answer


class _Call(QObject):
    done = Signal(object)
    failed = Signal(object)

    def __init__(self, work: Callable[[Any], Any], asker: _PinAsker) -> None:
        super().__init__()
        self._work = work
        self._asker = asker

    def run(self) -> None:
        try:
            client = security_key.open_client(ask_pin=self._asker.ask)
            result = self._work(client)
        except Exception as exc:  # noqa: BLE001 - shown to the user as a plain message
            self.failed.emit(exc)
        else:
            self.done.emit(result)


def pin_asker(parent: QWidget) -> Callable[[], str | None]:
    """A PIN prompt that any thread may call; it shows the dialog on the GUI thread.

    Make it on the GUI thread and keep the returned function while it may be called.
    """
    asker = _PinAsker(parent)
    asker.setParent(parent)
    return asker.ask


def run(
    parent: QWidget,
    work: Callable[[Any], Any],
    on_done: Callable[[Any], None],
    on_failed: Callable[[Exception], None],
) -> QThread:
    """Run ``work(client)`` on a background thread; the callbacks run on the GUI thread."""
    asker = _PinAsker(parent, on_done, on_failed)
    call = _Call(work, asker)
    thread = QThread(parent)
    call.moveToThread(thread)
    thread.started.connect(call.run)
    call.done.connect(asker.deliver_done)
    call.failed.connect(asker.deliver_failed)
    call.done.connect(thread.quit)
    call.failed.connect(thread.quit)
    thread.finished.connect(call.deleteLater)
    thread.finished.connect(asker.deleteLater)
    thread.finished.connect(thread.deleteLater)
    thread._sfe_keep = (call, asker)  # keep Python wrappers alive while the thread runs
    thread.start()
    return thread
