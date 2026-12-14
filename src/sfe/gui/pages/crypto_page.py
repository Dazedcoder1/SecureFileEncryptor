"""The Encrypt and Decrypt pages (one class, two modes)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSize, Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from sfe import i18n, security_key
from sfe.core import engine, jobs, keys, passwords, pq, sig
from sfe.core.kdf import SecurityLevel, default_params
from sfe.gui import security_key_ui
from sfe.gui import widgets as w
from sfe.gui import worker as bg
from sfe.i18n import N_, tr, trn
from sfe.storage.keyring import Keyring
from sfe.storage.settings import LOCK_PASSWORD, LOCK_PUBLIC_KEY, SettingsStore

_TEXT = {
    jobs.ENCRYPT: dict(
        title=N_("Encrypt"),
        subtitle=N_(
            "Lock files and folders with a password, or for someone's public key. "
            "Only the password, or the matching private key, opens them."
        ),
        drop_title=N_("Drop files or folders to encrypt"),
        drop_sub=N_("Each file becomes a .sfep file. A folder is packed into a single .sfep file, names included."),
        drop_icon="lock",
        verb=N_("Encrypt"),
        verb_one=N_("Encrypt {n} item"),
        verb_many=N_("Encrypt {n} items"),
        doing_one=N_("Encrypting {n} item…"),
        doing_many=N_("Encrypting {n} items…"),
        failed_one=N_("Couldn't encrypt {n} item"),
        failed_many=N_("Couldn't encrypt {n} items"),
        mixed=N_("{ok} encrypted, {failed} failed"),
        done_one=N_("{n} item encrypted"),
        done_many=N_("{n} items encrypted"),
    ),
    jobs.DECRYPT: dict(
        title=N_("Decrypt"),
        subtitle=N_("Open .sfep files with their password, or with your key if they were encrypted for you."),
        drop_title=N_("Drop .sfep files to decrypt"),
        drop_sub=N_("Original names and folders are restored. Files made by version 1 open too."),
        drop_icon="unlock",
        verb=N_("Decrypt"),
        verb_one=N_("Decrypt {n} item"),
        verb_many=N_("Decrypt {n} items"),
        doing_one=N_("Decrypting {n} item…"),
        doing_many=N_("Decrypting {n} items…"),
        failed_one=N_("Couldn't decrypt {n} item"),
        failed_many=N_("Couldn't decrypt {n} items"),
        mixed=N_("{ok} decrypted, {failed} failed"),
        done_one=N_("{n} item decrypted"),
        done_many=N_("{n} items decrypted"),
    ),
}


class CryptoPage(QWidget):
    busy_changed = Signal(bool)
    batch_finished = Signal(str, object)  # mode, BatchSummary
    manage_keys = Signal()
    save_signer = Signal(str)  # public key text of a signer to add as a contact

    def __init__(self, mode: str, settings: SettingsStore, keyring: Keyring | None = None) -> None:
        super().__init__()
        self.mode = mode
        self.settings = settings
        self.keyring = keyring or Keyring()
        self._recipient_boxes: list[tuple[QCheckBox, object]] = []
        self.text = {k: v if k == "drop_icon" else tr(v) for k, v in _TEXT[mode].items()}
        self._rows: dict[Path, w.QueueRow] = {}
        self._worker: bg.BatchWorker | None = None
        self._output_override: Path | None = None
        self._last_output: Path | None = None
        self._unknown_signer: str | None = None  # key text, offered as "Save signer's key"

        root = QVBoxLayout(self)
        root.setContentsMargins(36, 30, 36, 28)
        root.setSpacing(18)
        head = QVBoxLayout()
        head.setSpacing(4)
        head.addWidget(w.label(self.text["title"], "PageTitle"))
        head.addWidget(w.label(self.text["subtitle"], "PageSubtitle", wrap=True))
        root.addLayout(head)

        self.banner = w.Banner()
        self.banner.action.connect(self._banner_action)
        root.addWidget(self.banner)

        body = QHBoxLayout()
        body.setSpacing(20)
        root.addLayout(body, 1)

        # Left: drop zone + queue
        left = QVBoxLayout()
        left.setSpacing(12)
        self.drop = w.DropZone(
            self.text["drop_title"], self.text["drop_sub"], self.text["drop_icon"], allow_folders=mode == jobs.ENCRYPT
        )
        self.drop.add_files.connect(self._pick_files)
        self.drop.add_folder.connect(self._pick_folder)
        left.addWidget(self.drop)
        queue_head = QHBoxLayout()
        self.queue_title = w.label("", "SectionTitle")
        queue_head.addWidget(self.queue_title)
        queue_head.addStretch(1)
        self.clear_btn = QPushButton(tr("Clear list"))
        self.clear_btn.setObjectName("Ghost")
        self.clear_btn.setCursor(Qt.PointingHandCursor)
        self.clear_btn.clicked.connect(self.clear)
        queue_head.addWidget(self.clear_btn)
        left.addLayout(queue_head)
        self.queue = QListWidget()
        self.queue.setSelectionMode(QListWidget.NoSelection)
        self.queue.setVerticalScrollMode(QListWidget.ScrollPerPixel)
        left.addWidget(self.queue, 1)
        self.progress = w.ProgressCard()
        self.progress.cancel_requested.connect(self._cancel)
        self.progress.hide()
        left.addWidget(self.progress)
        body.addLayout(left, 3)

        # Right: lock choice, password or keys, options
        side = QVBoxLayout()
        side.setSpacing(14)
        self.lock_group: QButtonGroup | None = None
        if mode == jobs.ENCRYPT:
            lock_card = w.Card(spacing=10)
            lock_card.body.addWidget(w.label(tr("LOCK WITH"), "SectionTitle"))
            seg = QHBoxLayout()
            seg.setSpacing(8)
            self.lock_group = QButtonGroup(self)
            for key, text, tip in (
                (LOCK_PASSWORD, tr("Password"), tr("Anyone with the password can open the files.")),
                (
                    LOCK_PUBLIC_KEY,
                    tr("Public key"),
                    tr(
                        "Encrypt for people's public keys (ML-KEM-768 + X25519, quantum-safe). "
                        "No password to share: only their private keys open the files."
                    ),
                ),
            ):
                b = QPushButton(text)
                b.setObjectName("Segment")
                b.setCheckable(True)
                b.setCursor(Qt.PointingHandCursor)
                b.setToolTip(tip)
                b.setProperty("lock", key)
                b.clicked.connect(lambda _=False, k=key: self._set_lock(k, save=True))
                self.lock_group.addButton(b)
                seg.addWidget(b, 1)
            lock_card.body.addLayout(seg)
            self.lock_card = lock_card
            lock_card.setVisible(pq.available())
            side.addWidget(lock_card)

        pw_card = w.Card()
        self.pw_card = pw_card
        pw_card.body.addWidget(w.label("PASSWORD", "SectionTitle"))
        self.password = w.PasswordField(tr("Password"))
        self.password.textChanged.connect(self._validate)
        self.password.returnPressed.connect(self._submit)
        pw_card.body.addWidget(self.password)
        self.confirm = None
        self.meter = None
        if mode == jobs.ENCRYPT:
            self.confirm = w.PasswordField(tr("Repeat password"))
            self.confirm.textChanged.connect(self._validate)
            self.confirm.returnPressed.connect(self._submit)
            pw_card.body.addWidget(self.confirm)
            self.meter = w.StrengthMeter()
            pw_card.body.addWidget(self.meter)
            gen = w.icon_button(tr("Suggest a strong password"), "sparkle", "Ghost", role="accent")
            gen.clicked.connect(self._generate)
            pw_card.body.addWidget(gen, 0, Qt.AlignLeft)
            warn = w.label(
                tr("There is no way to recover a forgotten password. Keep it somewhere safe."), "Small", wrap=True
            )
            pw_card.body.addWidget(warn)
        side.addWidget(pw_card)

        # Public keys: who to encrypt for (Encrypt) or which key to open with (Decrypt)
        self.key_card = w.Card()
        self.key_combo: QComboBox | None = None
        self.key_passphrase: w.PasswordField | None = None
        self.use_security_key: QCheckBox | None = None
        if mode == jobs.ENCRYPT:
            self.key_card.body.addWidget(w.label(tr("ENCRYPT FOR"), "SectionTitle"))
            self.recipient_box = QVBoxLayout()
            self.recipient_box.setSpacing(8)
            self.key_card.body.addLayout(self.recipient_box)
            self.key_card.body.addWidget(
                w.label(
                    tr(
                        "Only the people you tick can open the files, with their private keys. "
                        "Tick your own key to open them yourself later."
                    ),
                    "Small",
                    wrap=True,
                )
            )
        else:
            self.key_card.body.addWidget(w.label(tr("YOUR KEY"), "SectionTitle"))
            self.key_combo = QComboBox()
            self.key_combo.currentIndexChanged.connect(self._validate)
            self.key_card.body.addWidget(self.key_combo)
            self.use_security_key = QCheckBox(tr("Use my security key instead"))
            self.use_security_key.setToolTip(tr("Touch your security key instead of typing the passphrase."))
            self.use_security_key.setCursor(Qt.PointingHandCursor)
            self.use_security_key.toggled.connect(self._validate)
            self.key_card.body.addWidget(self.use_security_key)
            self.key_passphrase = w.PasswordField(tr("Key passphrase"))
            self.key_passphrase.textChanged.connect(self._validate)
            self.key_passphrase.returnPressed.connect(self._submit)
            self.key_card.body.addWidget(self.key_passphrase)
            self.no_key_note = w.label(
                tr(
                    "Some files here were encrypted for a public key, and you have no key yet. "
                    "Import your key backup on the Keys page."
                ),
                "Small",
                wrap=True,
            )
            self.key_card.body.addWidget(self.no_key_note)
        manage = w.icon_button(tr("Manage keys"), "key", "Ghost", role="accent")
        manage.clicked.connect(self.manage_keys)
        self.key_card.body.addWidget(manage, 0, Qt.AlignLeft)
        side.addWidget(self.key_card)

        # Sign as (Encrypt): optionally sign with one of your keys
        self.sign_card: w.Card | None = None
        self.sign_combo: QComboBox | None = None
        self.sign_passphrase: w.PasswordField | None = None
        if mode == jobs.ENCRYPT:
            self.sign_card = w.Card(spacing=10)
            self.sign_card.body.addWidget(w.label(tr("SIGN AS"), "SectionTitle"))
            self.sign_combo = QComboBox()
            self.sign_combo.setToolTip(tr("Signing shows the people who open the files that they came from your key."))
            self.sign_combo.activated.connect(self._sign_chosen)
            self.sign_card.body.addWidget(self.sign_combo)
            self.sign_passphrase = w.PasswordField(tr("Passphrase of the key to sign with"))
            self.sign_passphrase.textChanged.connect(self._validate)
            self.sign_passphrase.returnPressed.connect(self._submit)
            self.sign_card.body.addWidget(self.sign_passphrase)
            side.addWidget(self.sign_card)

        opt_card = w.Card()
        opt_card.body.addWidget(w.label("OPTIONS", "SectionTitle"))
        opt_card.body.addWidget(w.label(tr("Save to")))
        self.output_combo = QComboBox()
        self.output_combo.addItem(tr("Next to the original"), None)
        self.output_combo.addItem(tr("Choose a folder…"), "choose")
        self.output_combo.activated.connect(self._output_chosen)
        opt_card.body.addWidget(self.output_combo)
        self.hide_names = None
        if mode == jobs.ENCRYPT:
            self.hide_names = w.ToggleRow(
                tr("Hide file names"), tr("Saved files get random names. The real name is restored on decrypt.")
            )
            opt_card.body.addWidget(self.hide_names)
        side.addWidget(opt_card)

        self.issue = w.label("", "Danger", wrap=True)
        self.issue.hide()
        side.addWidget(self.issue)
        self.submit_btn = w.icon_button(self.text["verb"], self.text["drop_icon"], "Primary")
        self.submit_btn.setIconSize(QSize(18, 18))
        self.submit_btn.clicked.connect(self._submit)
        side.addWidget(self.submit_btn)
        side.addStretch(1)
        side_wrap = QWidget()
        side_wrap.setLayout(side)
        side_wrap.setFixedWidth(340)
        body.addWidget(side_wrap)

        self.reload_keys()
        self.apply_settings()
        self._refresh()

    # ---------------------------------------------------------------------- keys
    def reload_keys(self) -> None:
        """Refill the recipient list (Encrypt) or the key picker (Decrypt)."""
        if self.mode == jobs.ENCRYPT:
            before = {item.id for box, item in self._recipient_boxes if box.isChecked()}
            first_time = not self._recipient_boxes
            while self.recipient_box.count():
                child = self.recipient_box.takeAt(0)
                if child.widget() is not None:
                    child.widget().deleteLater()
            self._recipient_boxes = []
            mine, contacts = self.keyring.my_keys(), self.keyring.contacts()
            if not mine and not contacts:
                self.recipient_box.addWidget(
                    w.label(
                        tr("No keys yet. Create your own key, or add someone's public key, on the Keys page."),
                        "Muted",
                        wrap=True,
                    )
                )
            for item in [*mine, *contacts]:
                yours = item in mine
                box = QCheckBox(f"{item.name}{tr('  (you)') if yours else ''}")
                box.setToolTip(tr("Fingerprint: {fingerprint}", fingerprint=item.fingerprint))
                box.setCursor(Qt.PointingHandCursor)
                box.setChecked(item.id in before or (first_time and yours and len(mine) == 1))
                box.toggled.connect(self._validate)
                self.recipient_box.addWidget(box)
                self._recipient_boxes.append((box, item))
        else:
            assert self.key_combo is not None
            current = self.key_combo.currentData()
            self.key_combo.clear()
            for key in self.keyring.my_keys():
                self.key_combo.addItem(key.name, key.id)
                self.key_combo.setItemData(
                    self.key_combo.count() - 1,
                    tr("Fingerprint: {fingerprint}", fingerprint=key.fingerprint),
                    Qt.ToolTipRole,
                )
            index = self.key_combo.findData(current)
            if index >= 0:
                self.key_combo.setCurrentIndex(index)
        if self.mode == jobs.ENCRYPT:
            self._fill_sign_combo()
        if hasattr(self, "submit_btn"):
            self._refresh()

    def _fill_sign_combo(self) -> None:
        if self.sign_combo is None or self.sign_card is None:
            return
        wanted = self.sign_combo.currentData() if self.sign_combo.count() else self.settings.settings.sign_with
        self.sign_combo.clear()
        self.sign_combo.addItem(tr("Don't sign"), "")
        mine = self.keyring.my_keys() if sig.available() else []
        for key in mine:
            self.sign_combo.addItem(key.name, key.id)
            self.sign_combo.setItemData(
                self.sign_combo.count() - 1,
                tr("Fingerprint: {fingerprint}", fingerprint=key.fingerprint),
                Qt.ToolTipRole,
            )
        index = self.sign_combo.findData(wanted or "")
        self.sign_combo.setCurrentIndex(max(index, 0))
        self.sign_card.setVisible(bool(mine))

    def _sign_chosen(self, _index: int = 0) -> None:
        key_id = self.signing_key_id()
        if key_id != self.settings.settings.sign_with:
            self.settings.update(sign_with=key_id)
        self._refresh()

    def signing_key_id(self) -> str:
        if self.sign_combo is None or self.sign_card is None or self.sign_card.isHidden():
            return ""
        return self.sign_combo.currentData() or ""

    def _set_lock(self, lock: str, save: bool = False) -> None:
        if self.lock_group is None:
            return
        if lock == LOCK_PUBLIC_KEY and not pq.available():
            lock = LOCK_PASSWORD
        for b in self.lock_group.buttons():
            b.setChecked(b.property("lock") == lock)
        if save and lock != self.settings.settings.lock_with:
            self.settings.update(lock_with=lock)
        self._refresh()

    def lock_mode(self) -> str:
        if self.lock_group is None:
            return LOCK_PASSWORD
        checked = self.lock_group.checkedButton()
        return checked.property("lock") if checked is not None else LOCK_PASSWORD

    def selected_recipients(self) -> list:
        return [item for box, item in self._recipient_boxes if box.isChecked()]

    def _pending_modes(self) -> set[str]:
        return {engine.file_mode(p) or engine.MODE_PASSWORD for p in self._pending_paths()}

    def _needs(self) -> tuple[bool, bool]:
        """(needs a password, needs a key) for what is in the list now."""
        if self.mode == jobs.ENCRYPT:
            pub = self.lock_mode() == LOCK_PUBLIC_KEY
            return not pub, pub
        modes = self._pending_modes()
        if not modes:
            return True, False
        return bool(modes - {engine.MODE_PUBLIC_KEY}), engine.MODE_PUBLIC_KEY in modes

    # ------------------------------------------------------------------ settings
    def apply_settings(self) -> None:
        s = self.settings.settings
        if self.lock_group is not None:
            self._set_lock(s.lock_with)
        if s.output_dir and Path(s.output_dir).is_dir() and self._output_override is None:
            self._set_output(Path(s.output_dir))
        if self.hide_names is not None:
            self.hide_names.setChecked(s.hide_names)

    def _set_output(self, folder: Path | None) -> None:
        self._output_override = folder
        # Keep two fixed entries plus, when chosen, the folder itself at index 1.
        while self.output_combo.count() > 2:
            self.output_combo.removeItem(1)
        if folder is not None:
            self.output_combo.insertItem(1, folder.name or str(folder), str(folder))
            self.output_combo.setItemData(1, str(folder), Qt.ToolTipRole)
            self.output_combo.setCurrentIndex(1)
        else:
            self.output_combo.setCurrentIndex(0)

    def _output_chosen(self, index: int) -> None:
        data = self.output_combo.itemData(index)
        if data == "choose":
            folder = QFileDialog.getExistingDirectory(self, tr("Choose where to save"))
            self._set_output(Path(folder) if folder else self._output_override)
        elif data is None:
            self._set_output(None)

    # --------------------------------------------------------------------- queue
    def add_paths(self, paths: list[Path]) -> None:
        if self.is_busy():
            return
        self.banner.hide()
        for path in paths:
            key = path.resolve()
            if key in self._rows or not path.exists():
                continue
            row = w.QueueRow(path, encrypted=self.mode == jobs.DECRYPT)
            row.remove_requested.connect(self._remove_row)
            item = QListWidgetItem()
            item.setSizeHint(QSize(0, 64))
            self.queue.addItem(item)
            self.queue.setItemWidget(item, row)
            self._rows[key] = row
        self._refresh()
        self.password.setFocus()

    def _remove_row(self, row: w.QueueRow) -> None:
        for i in range(self.queue.count()):
            if self.queue.itemWidget(self.queue.item(i)) is row:
                self.queue.takeItem(i)
                break
        self._rows.pop(row.path.resolve(), None)
        self._refresh()

    def clear(self) -> None:
        if self.is_busy():
            return
        self.queue.clear()
        self._rows.clear()
        self._refresh()

    def _pick_files(self) -> None:
        if self.mode == jobs.DECRYPT:
            files, _ = QFileDialog.getOpenFileNames(
                self, tr("Choose files to decrypt"), "", tr("Encrypted files (*.sfep);;All files (*)")
            )
        else:
            files, _ = QFileDialog.getOpenFileNames(self, tr("Choose files to encrypt"))
        self.add_paths([Path(f) for f in files])

    def _pick_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, tr("Choose a folder to encrypt"))
        if folder:
            self.add_paths([Path(folder)])

    def _pending_paths(self) -> list[Path]:
        return [r.path for r in self._rows.values() if r.property("state") != "done"]

    def _refresh(self) -> None:
        count = len(self._pending_paths())
        total = len(self._rows)
        self.queue_title.setText(trn("{n} ITEM", "{n} ITEMS", total) if total else "")
        self.clear_btn.setVisible(total > 0 and not self.is_busy())
        self.queue.setVisible(total > 0)
        self.drop.setMinimumHeight(150 if total else 300)
        self.submit_btn.setText(self._count_text("verb", count) if count else self.text["verb"])
        self._validate()

    # ----------------------------------------------------------------- password
    def _generate(self) -> None:
        pw = passwords.generate(20)
        self.password.setText(pw)
        if self.confirm is not None:
            self.confirm.setText(pw)
        if self.password.echoMode() == self.password.EchoMode.Password:
            self.password.toggle_visible()

    def _issues(self) -> list[str]:
        pw = self.password.text()
        need_pw, _need_key = self._needs()
        if self.mode == jobs.ENCRYPT and need_pw:
            if self.meter is not None:
                self.meter.update_for(pw)
            if not pw:
                return []
            confirm = self.confirm.text() if self.confirm is not None else None
            issues = [i18n.message(i) for i in passwords.policy_issues(pw)]
            if confirm and confirm != pw:
                issues.append(tr("The passwords don't match."))
            return issues
        return []

    def _validate(self) -> bool:
        need_pw, need_key = self._needs()
        self.pw_card.setVisible(need_pw)
        self.key_card.setVisible(need_key)
        issues = self._issues()
        visible = [i for i in issues if self.password.text()]
        self.issue.setText(" ".join(visible))
        self.issue.setVisible(bool(visible))
        if self.confirm is not None:
            self.confirm.set_error(bool(self.confirm.text()) and self.confirm.text() != self.password.text())
        ready = bool(self._pending_paths()) and not issues and not self.is_busy()
        if self.sign_passphrase is not None:
            signing = bool(self.signing_key_id())
            self.sign_passphrase.setVisible(signing)
            ready = ready and (not signing or bool(self.sign_passphrase.text()))
        if need_pw:
            ready = ready and bool(self.password.text())
            if self.mode == jobs.ENCRYPT and self.confirm is not None:
                ready = ready and self.confirm.text() == self.password.text()
        if need_key:
            if self.mode == jobs.ENCRYPT:
                ready = ready and bool(self.selected_recipients())
            else:
                has_key = self.key_combo is not None and self.key_combo.count() > 0
                self.no_key_note.setVisible(not has_key)
                self.key_combo.setVisible(has_key)
                can_touch = has_key and self._security_key_copy() is not None
                self.use_security_key.setVisible(can_touch)
                touch = can_touch and self.use_security_key.isChecked()
                self.key_passphrase.setVisible(has_key and not touch)
                ready = ready and has_key and (touch or bool(self.key_passphrase.text()))
        self.submit_btn.setEnabled(ready)
        return ready

    def _security_key_copy(self):
        """The chosen key's security key unlock, when it has one and security keys work here."""
        if self.key_combo is None or not security_key.available():
            return None
        key = self.keyring.find_mine(self.key_combo.currentData() or "")
        return self.keyring.unlock_copy(key) if key is not None else None

    def _security_key_loader(self, key, copy):
        ask_pin = security_key_ui.pin_asker(self)  # made here, on the GUI thread

        def load():
            client = security_key.open_client(ask_pin=ask_pin)
            return [key.unlock_with(copy, security_key.output_for(client, copy))]

        return load

    # -------------------------------------------------------------------- run
    def is_busy(self) -> bool:
        return self._worker is not None

    def _submit(self) -> None:
        if not self._validate():
            return
        s = self.settings.settings
        need_pw, need_key = self._needs()
        recipients: tuple = ()
        identities = None
        touch = False
        if need_key and self.mode == jobs.ENCRYPT:
            recipients = tuple(item.public for item in self.selected_recipients())
        elif need_key:
            key = self.keyring.find_mine(self.key_combo.currentData() or "")
            copy = self._security_key_copy()
            touch = key is not None and copy is not None and self.use_security_key.isChecked()
            if touch:
                identities = jobs.unlock_once(self._security_key_loader(key, copy))
            elif key is not None:
                phrase = passwords.to_bytes(self.key_passphrase.text())
                identities = jobs.unlock_once(lambda k=key, p=phrase: [k.unlock(p)])
        signer = None
        sign_with = self.signing_key_id()
        if sign_with and self.sign_passphrase is not None:
            sign_key = self.keyring.find_mine(sign_with)
            sign_phrase = passwords.to_bytes(self.sign_passphrase.text())
            if sign_key is not None:
                once = jobs.unlock_once(lambda k=sign_key, p=sign_phrase: [k.unlock(p)])
                signer = lambda: once()[0]  # noqa: E731 - unlocked on the worker thread, once
        options = jobs.BatchOptions(
            output_dir=self._output_override,
            overwrite=s.overwrite,
            hide_names=bool(self.hide_names and self.hide_names.isChecked()),
            params=default_params(SecurityLevel(s.security_level)) if self.mode == jobs.ENCRYPT else None,
            recipients=recipients,
            identities=identities,
            signer=signer,
        )
        secret = passwords.to_bytes(self.password.text()) if need_pw else b""
        paths = self._pending_paths()
        for path in paths:
            self._rows[path.resolve()].set_state("pending")
            self._rows[path.resolve()].set_busy(True)
        self._last_output = None
        self._unknown_signer = None
        self._worker = bg.BatchWorker(self.mode, paths, secret, options)
        self._worker.progress.connect(self.progress.update_progress)
        self._worker.item_done.connect(self._item_done)
        self._worker.finished.connect(self._finished)
        self.progress.start(
            self._count_text("doing", len(paths)),
            tr("Deriving key from your password…")
            if need_pw
            else tr("Touch your security key…")
            if touch
            else tr("Preparing keys…"),
        )
        self.progress.show()
        self.banner.hide()
        self._set_inputs_enabled(False)
        self.busy_changed.emit(True)
        bg.start(self._worker, self)
        self._refresh()

    def _set_inputs_enabled(self, enabled: bool) -> None:
        for widget in (
            self.drop,
            self.password,
            self.confirm,
            self.sign_card,
            self.output_combo,
            self.hide_names,
            self.key_card,
            getattr(self, "lock_card", None),
        ):
            if widget is not None:
                widget.setEnabled(enabled)

    def _cancel(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            self.progress.cancelling()

    def _count_text(self, kind: str, n: int) -> str:
        return i18n.fill(self.text[f"{kind}_one" if n == 1 else f"{kind}_many"], n=n)

    def _item_done(self, outcome: jobs.ItemOutcome) -> None:
        row = self._rows.get(outcome.source.resolve())
        if row is None:
            return
        if outcome.ok:
            self._last_output = outcome.destination
            note = tr("Saved as {name}", name=outcome.destination.name) if outcome.destination else tr("Done")
            if outcome.legacy_format:
                note += " · " + tr("old format: re-encrypt to upgrade")
            if outcome.signer is not None:
                note += " · " + self.describe_signer(outcome.signer)
            row.set_state("done", note)
        else:
            row.set_state("failed", i18n.message(outcome.message))

    def describe_signer(self, signer: keys.PublicKey) -> str:
        known = self.keyring.who_signed(signer)
        if known is not None:
            return tr("Signed by {name}", name=known.name)
        self._unknown_signer = signer.to_text()
        return tr("Signed by a key you haven't saved ({fingerprint})", fingerprint=signer.fingerprint)

    def _finished(self, summary: jobs.BatchSummary) -> None:
        self._worker = None
        self.progress.hide()
        self._set_inputs_enabled(True)
        for row in self._rows.values():
            row.set_busy(False)
        ok, failed = len(summary.succeeded), len(summary.failed)
        if summary.cancelled:
            self.banner.show_message(
                "info",
                tr("Cancelled"),
                trn(
                    "{n} item finished before you cancelled. Nothing half-written was kept.",
                    "{n} items finished before you cancelled. Nothing half-written was kept.",
                    ok,
                ),
            )
        elif failed and not ok:
            reasons = sorted({i18n.message(o.message) for o in summary.failed})
            self.banner.show_message(
                "error",
                self._count_text("failed", failed),
                " ".join(reasons[:2]),
            )
        elif failed:
            self.banner.show_message(
                "error",
                i18n.fill(self.text["mixed"], ok=ok, failed=failed),
                tr("The failed items are marked in the list."),
                tr("Show in folder") if self._last_output else None,
            )
        elif self._unknown_signer is not None:
            self.banner.show_message(
                "success",
                self._count_text("done", ok),
                tr("Signed by a key you haven't saved. Compare its fingerprint with the sender before you save it."),
                tr("Save signer's key…"),
            )
        else:
            self.banner.show_message(
                "success",
                self._count_text("done", ok),
                tr("Your originals are untouched.") if self.mode == jobs.ENCRYPT else "",
                tr("Show in folder") if self._last_output else None,
            )
        if ok and not failed and not summary.cancelled:
            self.password.clear()
            if self.confirm is not None:
                self.confirm.clear()
            if self.key_passphrase is not None:
                self.key_passphrase.clear()
            if self.sign_passphrase is not None:
                self.sign_passphrase.clear()
        self.busy_changed.emit(False)
        self.batch_finished.emit(self.mode, summary)
        self._refresh()

    def _banner_action(self) -> None:
        if self._unknown_signer is not None and self.banner.button.text() == tr("Save signer's key…"):
            self.save_signer.emit(self._unknown_signer)
        else:
            self._open_output()

    def _open_output(self) -> None:
        if self._last_output is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._last_output.parent)))


def is_encrypted(path: Path) -> bool:
    return path.is_file() and engine.is_encrypted_file(path)
