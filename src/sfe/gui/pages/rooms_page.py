"""The Rooms page: send files to another device with a short code.

The room engine (sfe.rooms.session) runs on its own threads; everything it
reports reaches this page through Qt signals, so widgets are only touched on
the UI thread.
"""

from __future__ import annotations

import threading
from pathlib import Path

from PySide6.QtCore import QObject, Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from sfe import i18n, qr
from sfe.gui import widgets as w
from sfe.i18n import N_, tr, trn
from sfe.rooms import relay_url
from sfe.rooms.code import CodeError, parse_code
from sfe.rooms.files import collect, default_folder, discard_unfinished, save_to, unfinished
from sfe.rooms.relay import Connector, websocket_connector
from sfe.rooms.session import Away, Listener, Offer, Progress, ReceivedFile, RoomSession, SendResult, State
from sfe.storage.settings import SettingsStore

INTRO = N_(
    "Send files to another device with a short code. They're encrypted between the two devices, "
    "so the room server in the middle can't read them. Works with the website and the Android app."
)

# Tests swap this for an in-memory relay.
connector: Connector = websocket_connector


class _Bridge(QObject, Listener):
    """Turns the session's callbacks (on its own thread) into Qt signals."""

    state = Signal(object, object, object)
    code = Signal(str)
    offer = Signal(object)
    progress = Signal(object)
    file = Signal(object)
    received = Signal(int)
    cancelled = Signal(bool, int)
    save_failed = Signal(int, str)
    away = Signal(object)
    changed = Signal(bool, int, list)
    sent = Signal(object, str)  # SendResult or None, error message

    def on_state(self, state, error, message):
        self.state.emit(state, error, message)

    def on_code(self, code):
        self.code.emit(code)

    def on_offer(self, offer):
        self.offer.emit(offer)

    def on_progress(self, progress):
        self.progress.emit(progress)

    def on_file(self, file):
        self.file.emit(file)

    def on_received(self, offer_id):
        self.received.emit(offer_id)

    def on_cancelled(self, incoming, offer_id):
        self.cancelled.emit(incoming, offer_id)

    def on_save_failed(self, offer_id, message):
        self.save_failed.emit(offer_id, message)

    def on_away(self, away):
        self.away.emit(away)

    def on_changed(self, incoming, offer_id, names):
        self.changed.emit(incoming, offer_id, list(names))


class RoomsPage(QWidget):
    busy_changed = Signal(bool)

    def __init__(self, settings: SettingsStore) -> None:
        super().__init__()
        self.settings = settings
        self.session: RoomSession | None = None
        self.bridge: _Bridge | None = None
        self._offer: Offer | None = None
        self._job_id: int | None = None
        self._saved: list[Path] = []
        self._changed: list[str] = []
        self._skipped = 0

        root = QVBoxLayout(self)
        root.setContentsMargins(36, 30, 36, 28)
        root.setSpacing(18)
        titles = QVBoxLayout()
        titles.setSpacing(4)
        titles.addWidget(w.label(tr("Rooms"), "PageTitle"))
        titles.addWidget(w.label(tr(INTRO), "PageSubtitle", wrap=True))
        root.addLayout(titles)

        self.banner = w.Banner()
        self.banner.action.connect(self._open_folder)
        root.addWidget(self.banner)

        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)
        self.stack.addWidget(self._build_start())
        self.stack.addWidget(self._build_room())
        self._show_start()

    # ---------------------------------------------------------------- views
    def _build_start(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)

        start = w.Card()
        start.body.addWidget(w.label(tr("Start a room"), "DropTitle"))
        start.body.addWidget(w.label(tr("You get a code to give the other person."), "Muted", wrap=True))
        self.start_btn = QPushButton(tr("Start a room"))
        self.start_btn.setObjectName("Primary")
        self.start_btn.setCursor(Qt.PointingHandCursor)
        self.start_btn.clicked.connect(self.start_room)
        start.body.addWidget(self.start_btn, 0, Qt.AlignLeft)
        lay.addWidget(start)

        join = w.Card()
        join.body.addWidget(w.label(tr("Join a room"), "DropTitle"))
        join.body.addWidget(w.label(tr("Type the code from the other device."), "Muted", wrap=True))
        row = QHBoxLayout()
        self.code_input = QLineEdit()
        self.code_input.setPlaceholderText(tr("Code, like 7-guitar-orbit"))
        self.code_input.returnPressed.connect(self.join_room)
        self.code_input.textChanged.connect(lambda: self.code_issue.hide())
        row.addWidget(self.code_input, 1)
        self.join_btn = QPushButton(tr("Join"))
        self.join_btn.setCursor(Qt.PointingHandCursor)
        self.join_btn.clicked.connect(self.join_room)
        row.addWidget(self.join_btn)
        join.body.addLayout(row)
        self.code_issue = w.label("", "Danger", wrap=True)
        self.code_issue.hide()
        join.body.addWidget(self.code_issue)
        lay.addWidget(join)

        self.unfinished_card = w.Card()
        self.unfinished_card.body.addWidget(w.label(tr("A transfer stopped part way"), "DropTitle"))
        self.unfinished_text = w.label("", "Muted", wrap=True)
        self.unfinished_card.body.addWidget(self.unfinished_text)
        self.discard_btn = QPushButton(tr("Discard"))
        self.discard_btn.setCursor(Qt.PointingHandCursor)
        self.discard_btn.clicked.connect(self._discard_unfinished)
        self.unfinished_card.body.addWidget(self.discard_btn, 0, Qt.AlignLeft)
        self.unfinished_card.hide()
        lay.addWidget(self.unfinished_card)

        lay.addLayout(self._folder_row())
        lay.addStretch(1)
        return page

    def _folder_row(self) -> QHBoxLayout:
        row = QHBoxLayout()
        self.folder_label = w.label("", "Small")
        self.folder_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        row.addWidget(self.folder_label, 1)
        change = QPushButton(tr("Change folder"))
        change.setObjectName("Ghost")
        change.setCursor(Qt.PointingHandCursor)
        change.clicked.connect(self._choose_folder)
        row.addWidget(change)
        self._show_folder()
        return row

    def _build_room(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)

        card = w.Card()
        self.status = w.label("", "DropTitle", wrap=True)
        card.body.addWidget(self.status)
        code_row = QHBoxLayout()
        self.code_label = w.label("", "PageTitle")
        self.code_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.code_label.setAccessibleName(tr("Room code"))
        code_row.addWidget(self.code_label)
        self.copy_btn = w.icon_button(tr("Copy"), "copy")
        self.copy_btn.clicked.connect(self._copy_code)
        code_row.addWidget(self.copy_btn)
        code_row.addStretch(1)
        card.body.addLayout(code_row)
        self.qr = w.QrCode()
        self.qr.setAccessibleName(tr("Room code as a QR code"))
        self.qr.setToolTip(tr("Scan with the other device: in the app, or with its camera to open the website."))
        card.body.addWidget(self.qr)
        self.detail = w.label("", "Muted", wrap=True)
        card.body.addWidget(self.detail)
        actions = QHBoxLayout()
        self.send_btn = w.icon_button(tr("Send files"), "upload", "Primary", role="on-accent")
        self.send_btn.clicked.connect(self.choose_files)
        actions.addWidget(self.send_btn)
        self.send_folder_btn = w.icon_button(tr("Send folder"), "folder")
        self.send_folder_btn.clicked.connect(self.choose_folder)
        actions.addWidget(self.send_folder_btn)
        actions.addStretch(1)
        self.leave_btn = QPushButton(tr("Leave room"))
        self.leave_btn.setCursor(Qt.PointingHandCursor)
        self.leave_btn.clicked.connect(self.leave_room)
        actions.addWidget(self.leave_btn)
        card.body.addLayout(actions)
        lay.addWidget(card)

        self.offer_card = w.Card()
        self.offer_text = w.label("", None, wrap=True)
        self.offer_text.setStyleSheet("font-weight: 600;")
        self.offer_card.body.addWidget(self.offer_text)
        self.offer_list = w.label("", "Small", wrap=True)
        self.offer_card.body.addWidget(self.offer_list)
        buttons = QHBoxLayout()
        self.accept_btn = QPushButton(tr("Accept"))
        self.accept_btn.setObjectName("Primary")
        self.accept_btn.clicked.connect(self._accept)
        buttons.addWidget(self.accept_btn)
        self.decline_btn = QPushButton(tr("Decline"))
        self.decline_btn.clicked.connect(self._decline)
        buttons.addWidget(self.decline_btn)
        buttons.addStretch(1)
        self.offer_card.body.addLayout(buttons)
        self.offer_card.hide()
        lay.addWidget(self.offer_card)

        self.progress = w.ProgressCard()
        self.progress.cancel_requested.connect(self._cancel_transfer)
        self.progress.hide()
        lay.addWidget(self.progress)

        lay.addLayout(self._folder_row_room())
        lay.addStretch(1)
        return page

    def _folder_row_room(self) -> QHBoxLayout:
        row = QHBoxLayout()
        self.room_folder_label = w.label("", "Small")
        row.addWidget(self.room_folder_label, 1)
        self._show_folder()
        return row

    # ---------------------------------------------------------------- folder
    def folder(self) -> Path:
        chosen = self.settings.settings.rooms_folder
        return Path(chosen) if chosen else default_folder()

    def _show_folder(self) -> None:
        text = tr("Received files go to {folder}", folder=self.folder())
        if hasattr(self, "folder_label"):
            self.folder_label.setText(text)
        if hasattr(self, "room_folder_label"):
            self.room_folder_label.setText(text)
        self._show_unfinished()

    def _show_unfinished(self) -> None:
        if not hasattr(self, "unfinished_card"):
            return
        try:
            left = unfinished(self.folder())
        except OSError:
            left = None
        if not left:
            self.unfinished_card.hide()
            return
        self.unfinished_text.setText(
            tr(
                "{arrived} of {files} arrived ({saved} of {size}). If the same files are sent again, "
                "they continue where they stopped. What arrived is kept for 24 hours.",
                arrived=left.arrived,
                files=self._count(left.files),
                saved=w.human_size(left.saved),
                size=w.human_size(left.size),
            )
        )
        self.unfinished_card.show()

    def _discard_unfinished(self) -> None:
        answer = QMessageBox.question(
            self, tr("Discard"), tr("Delete the parts of files that arrived? Files that arrived in full stay.")
        )
        if answer == QMessageBox.Yes:
            try:
                discard_unfinished(self.folder())
            except OSError as e:
                self.banner.show_message("error", tr("Couldn't discard"), str(e))
            self._show_unfinished()

    def _choose_folder(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, tr("Save received files to"), str(self.folder()))
        if chosen:
            self.settings.update(rooms_folder=chosen)
            self._show_folder()

    def _open_folder(self) -> None:
        target = self._saved[-1].parent if self._saved else self.folder()
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(target)))

    # ---------------------------------------------------------------- opening
    def _new_session(self) -> RoomSession:
        bridge = _Bridge()
        bridge.state.connect(self._on_state)
        bridge.code.connect(self._on_code)
        bridge.offer.connect(self._on_offer)
        bridge.progress.connect(self._on_progress)
        bridge.file.connect(self._on_file)
        bridge.received.connect(self._on_received)
        bridge.cancelled.connect(self._on_cancelled)
        bridge.save_failed.connect(self._on_save_failed)
        bridge.away.connect(self._on_away)
        bridge.changed.connect(self._on_changed)
        bridge.sent.connect(self._on_sent)
        self.bridge = bridge
        self._saved = []
        self.session = RoomSession(relay_url(), bridge, save_to(self.folder()), connector=connector, app="desktop")
        return self.session

    def start_room(self) -> None:
        self.banner.hide()
        session = self._new_session()
        self._show_room(tr("Opening a room…"), "", "")
        threading.Thread(target=session.host, name="sfe-room-open", daemon=True).start()
        self.busy_changed.emit(True)

    def join_room(self) -> None:
        text = self.code_input.text()
        try:
            code, _ = parse_code(text)
        except CodeError as e:
            self.code_issue.setText(i18n.message(str(e)))
            self.code_issue.show()
            return
        self.banner.hide()
        session = self._new_session()
        self._show_room(tr("Joining…"), "", "")

        def run() -> None:
            try:
                session.join(code)
            except CodeError:
                pass

        threading.Thread(target=run, name="sfe-room-open", daemon=True).start()
        self.busy_changed.emit(True)

    def leave_room(self) -> None:
        if self.session and self._job_id is not None:
            answer = QMessageBox.question(
                self, tr("Leave room"), tr("Files are still being sent. Stop and leave the room?")
            )
            if answer != QMessageBox.Yes:
                return
        if self.session:
            self.session.close()
        self._show_start()

    # ---------------------------------------------------------------- show
    def _show_start(self) -> None:
        self.stack.setCurrentIndex(0)
        self.code_input.clear()
        self.code_issue.hide()
        self._show_unfinished()

    def _show_room(self, status: str, code: str, detail: str) -> None:
        self.stack.setCurrentIndex(1)
        self.status.setText(status)
        self.code_label.setText(code)
        self.code_label.setVisible(bool(code))
        self.copy_btn.setVisible(bool(code))
        self.qr.set_text(qr.room_link(code) if code else "")
        self.qr.setVisible(bool(code))
        self.detail.setText(detail)
        self.detail.setVisible(bool(detail))
        self.send_btn.setVisible(False)
        self.send_folder_btn.setVisible(False)
        self.offer_card.hide()
        self.progress.hide()
        self._show_folder()

    def _copy_code(self) -> None:
        QGuiApplication.clipboard().setText(self.code_label.text())
        self.copy_btn.setText(tr("Copied"))

    # ---------------------------------------------------------------- events
    def _mine(self) -> bool:
        return self.sender() is self.bridge

    def _on_code(self, code: str) -> None:
        if not self._mine():
            return
        self._show_room(
            tr("Your room code"),
            code,
            tr(
                "On the other device, open Rooms (in the app or on the website) and type this code, "
                "or scan the QR code. Keep this window open until they join."
            ),
        )
        self.copy_btn.setText(tr("Copy"))

    def _on_state(self, state: State, error: str | None, message: str | None) -> None:
        if not self._mine():
            return
        if state == State.VERIFYING:
            self.status.setText(tr("Checking the code…"))
        elif state == State.CONNECTED:
            self.status.setText(tr("Connected"))
            self.code_label.hide()
            self.copy_btn.hide()
            self.qr.hide()
            peer = {"web": tr("the website"), "android": tr("an Android phone"), "desktop": tr("a computer")}.get(
                self.session.peer_app or "", tr("the other device")
            )
            self.detail.setText(
                tr("The code matched. You're connected to {peer}. Either side can send files.", peer=peer)
            )
            self.detail.show()
            self.send_btn.setVisible(True)
            self.send_folder_btn.setVisible(True)
        elif state == State.CLOSED:
            self._job_id = None
            self.busy_changed.emit(False)
            self._show_start()
            if error:
                kept = ""
                if self.session and self.session.protocol >= 2 and unfinished(self.folder()):
                    kept = " " + tr("What arrived is kept: send the same files again in a new room to continue.")
                self.banner.show_message("error", tr("The room closed"), i18n.message(message or "") + kept)

    def _on_away(self, away: Away | None) -> None:
        if not self._mine():
            return
        if away == Away.SELF:
            self.detail.setText(tr("This computer lost its connection to the room. Getting back in…"))
        elif away == Away.PEER:
            self.detail.setText(tr("The other device stepped away. The room waits up to 3 minutes for it."))
        else:
            self.detail.setText(tr("Connected again."))

    def choose_files(self) -> None:
        names, _ = QFileDialog.getOpenFileNames(self, tr("Send files"))
        if names:
            self.send_paths([Path(n) for n in names])

    def choose_folder(self) -> None:
        name = QFileDialog.getExistingDirectory(self, tr("Send a folder"))
        if name:
            self.send_paths([Path(name)])

    def send_paths(self, paths: list[Path]) -> None:
        session, bridge = self.session, self.bridge
        if not session or session.state != State.CONNECTED or self._job_id is not None:
            return
        try:
            picked = collect(paths)
        except (OSError, ValueError) as e:
            self.banner.show_message("error", tr("Couldn't send"), str(e))
            return
        files = picked.files
        if not files:
            self.banner.show_message("info", tr("Nothing to send"), tr("That folder has no files in it."))
            return
        self._skipped = len(picked.skipped)
        self._changed = []
        total = sum(f.size for f in files)
        self._job_id = -1
        self.send_btn.setEnabled(False)
        self.send_folder_btn.setEnabled(False)
        self.progress.show()
        self.progress.title.setText(
            tr("Waiting for the other device to accept {files}…", files=self._count(len(files)))
        )
        self.progress.bar.setValue(0)
        self.progress.percent.setText("")
        self.progress.detail.setText(w.human_size(total))
        self.progress.cancel.setEnabled(True)
        self.progress.cancel.setText(tr("Cancel"))

        def run() -> None:
            try:
                result = session.send(files)
                bridge.sent.emit(result, "")
            except (OSError, RuntimeError, ValueError) as e:
                bridge.sent.emit(None, str(e))

        threading.Thread(target=run, name="sfe-room-send", daemon=True).start()

    @staticmethod
    def _count(n: int) -> str:
        return trn("{n} file", "{n} files", n)

    def _on_sent(self, result: SendResult | None, error: str) -> None:
        if not self._mine():
            return
        self._job_id = None
        self.send_btn.setEnabled(True)
        self.send_folder_btn.setEnabled(True)
        self.progress.hide()
        skipped = (
            " "
            + trn("{n} link or special file was skipped.", "{n} links or special files were skipped.", self._skipped)
            if self._skipped
            else ""
        )
        if result == SendResult.SENT and self._changed:
            self.banner.show_message("info", tr("Sent, apart from changed files"), self._changed_text() + skipped)
        elif result == SendResult.SENT:
            self.banner.show_message("success", tr("Sent"), tr("The other device has everything.") + skipped)
        elif result == SendResult.DECLINED:
            self.banner.show_message("info", tr("Not sent"), tr("The other device declined the files."))
        elif error:
            self.banner.show_message("error", tr("Couldn't send"), i18n.message(error))
        elif self.session and self.session.state == State.CONNECTED:
            self.banner.show_message("info", tr("Stopped"), tr("The transfer was cancelled."))

    def _on_offer(self, offer: Offer) -> None:
        if not self._mine():
            return
        self._offer = offer
        self.offer_text.setText(
            tr(
                "The other device wants to send {files} ({size}).",
                files=self._count(len(offer.files)),
                size=w.human_size(offer.total),
            )
        )
        names = [f"{'/'.join((*f.folders, f.name))}  ·  {w.human_size(f.size)}" for f in offer.files[:8]]
        if len(offer.files) > 8:
            names.append(tr("and {n} more", n=len(offer.files) - 8))
        self.offer_list.setText("\n".join(names))
        self.offer_card.show()

    def _accept(self) -> None:
        if self._offer and self.session:
            self._changed = []
            self.session.accept(self._offer.id)
            self._job_id = self._offer.id
            self.offer_card.hide()
            self.progress.show()
            self.progress.title.setText(tr("Receiving {files}…", files=self._count(len(self._offer.files))))
            self.progress.cancel.setEnabled(True)
            self.progress.cancel.setText(tr("Cancel"))

    def _decline(self) -> None:
        if self._offer and self.session:
            self.session.decline(self._offer.id)
        self._offer = None
        self.offer_card.hide()

    def _cancel_transfer(self) -> None:
        if self.session and self._job_id is not None:
            if self._job_id >= 0:
                self.session.cancel(self._job_id)
            elif self.session._outgoing:  # noqa: SLF001 - the offer we're sending
                self.session.cancel(self.session._outgoing.id)  # noqa: SLF001
            self.progress.cancelling()

    def _on_progress(self, p: Progress) -> None:
        if not self._mine() or not p.total:
            return
        if not p.incoming and self._job_id == -1:
            self.progress.title.setText(tr("Sending…"))
        frac = min(1.0, p.done / p.total)
        self.progress.bar.setValue(int(frac * 1000))
        self.progress.percent.setText(f"{int(frac * 100)}%")
        self.progress.detail.setText(tr("{done} of {total}", done=w.human_size(p.done), total=w.human_size(p.total)))

    def _on_file(self, file: ReceivedFile) -> None:
        if self._mine() and isinstance(file.result, Path):
            self._saved.append(file.result)

    def _on_received(self, _offer_id: int) -> None:
        if not self._mine():
            return
        self._job_id = None
        self._offer = None
        self.progress.hide()
        n = len(self._saved)
        if self._changed:
            text = self._changed_text()
            self.banner.show_message("info", tr("Received {files}", files=self._count(n)), text, tr("Show in folder"))
        else:
            self.banner.show_message(
                "success",
                tr("Received {files}", files=self._count(n)),
                tr("Saved in {folder}", folder=self.folder()),
                tr("Show in folder"),
            )

    def _on_changed(self, _incoming: bool, _offer_id: int, names: list) -> None:
        if self._mine():
            self._changed = list(names)

    def _changed_text(self) -> str:
        names = self._changed
        shown = ", ".join(names[:3])
        if len(names) > 3:
            shown = tr("{names} and {n} more", names=shown, n=len(names) - 3)
        return trn(
            "{names} changed since last time. Send it again.",
            "{names} changed since last time. Send them again.",
            len(names),
            names=shown,
        )

    def _on_cancelled(self, incoming: bool, _offer_id: int) -> None:
        if not self._mine():
            return
        if incoming:
            self._job_id = None
            self._offer = None
            self.offer_card.hide()
            self.progress.hide()
            self.banner.show_message(
                "info", tr("Stopped"), tr("The other device stopped sending. Unfinished files were removed.")
            )

    def _on_save_failed(self, _offer_id: int, message: str) -> None:
        if not self._mine():
            return
        self._job_id = None
        self.progress.hide()
        self.banner.show_message("error", tr("Couldn't save a file"), message)

    # ---------------------------------------------------------------- quitting
    def is_busy(self) -> bool:
        return self.session is not None and self.session.state not in (State.IDLE, State.CLOSED)

    def shutdown(self) -> None:
        if self.session:
            self.session.close()
