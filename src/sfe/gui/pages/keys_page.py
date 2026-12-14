"""The Keys page: your post-quantum key pairs and the public keys of your contacts."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from sfe import APP_NAME, i18n, qr, security_key
from sfe.core import jobs, keys, passwords, pq, unlock
from sfe.core.errors import CryptoError
from sfe.core.kdf import SecurityLevel, default_params
from sfe.gui import security_key_ui
from sfe.gui import widgets as w
from sfe.i18n import N_, tr
from sfe.storage.keyring import Contact, Keyring, MyKey
from sfe.storage.settings import SettingsStore

INTRO = N_(
    "Share files without sharing a password. Give people your public key: files they encrypt for it "
    "open only with your private key. Keys use ML-KEM-768 (CRYSTALS-Kyber) together with X25519, "
    "so they stay safe even against future quantum computers."
)


def _safe_file_stem(name: str) -> str:
    stem = "".join(ch if ch.isalnum() or ch in " -_" else "_" for ch in name).strip() or "key"
    return stem[:40]


# ---------------------------------------------------------------------- rows
class KeyRow(QFrame):
    """Name and fingerprint on the left, action buttons on the right."""

    def __init__(self, title: str, fingerprint: str, detail: str, icon: str) -> None:
        super().__init__()
        self.setObjectName("KeyRow")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 10, 10, 10)
        lay.setSpacing(12)
        badge = QFrame()
        badge.setObjectName("IconBadge")
        badge.setFixedSize(38, 38)
        bl = QVBoxLayout(badge)
        bl.setContentsMargins(0, 0, 0, 0)
        bl.addWidget(w.IconLabel(icon, 20, "accent"), 0, Qt.AlignCenter)
        lay.addWidget(badge)
        text = QVBoxLayout()
        text.setSpacing(2)
        self.title = w.label(title)
        self.title.setStyleSheet("font-weight: 600;")
        self.title.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        text.addWidget(self.title)
        fp = w.label(fingerprint, "Fingerprint")
        fp.setTextInteractionFlags(Qt.TextSelectableByMouse)
        fp.setToolTip(
            tr("Fingerprint. Compare it with the other person (for example on a call) to be sure the key is theirs.")
        )
        text.addWidget(fp)
        if detail:
            text.addWidget(w.label(detail, "Small"))
        lay.addLayout(text, 1)
        self.buttons = QHBoxLayout()
        self.buttons.setSpacing(4)
        lay.addLayout(self.buttons)

    def add_button(self, tooltip: str, icon: str, slot, danger: bool = False) -> QPushButton:
        btn = w.icon_button("", icon, "Ghost", role="danger" if danger else "muted")
        btn.setToolTip(tooltip)
        btn.setAccessibleName(tooltip)
        btn.setFixedSize(34, 34)
        btn.clicked.connect(slot)
        self.buttons.addWidget(btn)
        return btn


# ------------------------------------------------------------------- dialogs
class CreateKeyDialog(QDialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Create your key"))
        self.setMinimumWidth(460)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 20)
        lay.setSpacing(12)
        lay.addWidget(w.label(tr("Create your key"), "DropTitle"))
        lay.addWidget(
            w.label(
                tr(
                    "Name it so people recognise it, for example your name and this device. "
                    "The passphrase protects the private key on this computer."
                ),
                "Muted",
                wrap=True,
            )
        )
        self.name = QLineEdit()
        self.name.setPlaceholderText(tr("Key name, e.g. Alice laptop"))
        self.name.setMaxLength(keys.MAX_NAME_LENGTH)
        lay.addWidget(self.name)
        self.passphrase = w.PasswordField(tr("Passphrase"))
        self.confirm = w.PasswordField(tr("Repeat passphrase"))
        self.meter = w.StrengthMeter()
        lay.addWidget(self.passphrase)
        lay.addWidget(self.confirm)
        lay.addWidget(self.meter)
        lay.addWidget(
            w.label(
                tr("There is no way to recover a forgotten passphrase. Back up the key after creating it."),
                "Small",
                wrap=True,
            )
        )
        self.issue = w.label("", "Danger", wrap=True)
        self.issue.hide()
        lay.addWidget(self.issue)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = QPushButton(tr("Cancel"))
        cancel.clicked.connect(self.reject)
        row.addWidget(cancel)
        self.create_btn = QPushButton(tr("Create key"))
        self.create_btn.setObjectName("Primary")
        self.create_btn.clicked.connect(self.accept)
        row.addWidget(self.create_btn)
        lay.addLayout(row)
        for field in (self.name, self.passphrase, self.confirm):
            field.textChanged.connect(self._validate)
        self._validate()

    def _validate(self) -> None:
        phrase = self.passphrase.text()
        self.meter.update_for(phrase)
        issues = [i18n.message(i) for i in passwords.policy_issues(phrase)] if phrase else []
        if self.confirm.text() and self.confirm.text() != phrase:
            issues.append(tr("The passphrases don't match."))
        self.confirm.set_error(bool(self.confirm.text()) and self.confirm.text() != phrase)
        self.issue.setText(" ".join(issues))
        self.issue.setVisible(bool(issues))
        ok = bool(keys.clean_name(self.name.text())) and bool(phrase) and not issues and self.confirm.text() == phrase
        self.create_btn.setEnabled(ok)


class FingerprintQrDialog(QDialog):
    """Your key's fingerprint as a QR code, for someone to scan and compare."""

    def __init__(self, name: str, fingerprint: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Fingerprint QR code"))
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 20)
        lay.setSpacing(12)
        lay.addWidget(w.label(name, "DropTitle", wrap=True))
        self.qr = w.QrCode(220)
        self.qr.set_text(qr.fingerprint_text(fingerprint))
        self.qr.setAccessibleName(tr("Fingerprint {fingerprint} as a QR code", fingerprint=fingerprint))
        lay.addWidget(self.qr, 0, Qt.AlignCenter)
        fp = w.label(fingerprint, "Fingerprint")
        fp.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lay.addWidget(fp, 0, Qt.AlignCenter)
        lay.addWidget(
            w.label(
                tr(
                    "On their phone or the website, they open Keys and choose Scan fingerprint. "
                    "It tells them whether the key they saved for you matches."
                ),
                "Muted",
                wrap=True,
            )
        )
        row = QHBoxLayout()
        row.addStretch(1)
        done = QPushButton(tr("Done"))
        done.setObjectName("Primary")
        done.clicked.connect(self.accept)
        row.addWidget(done)
        lay.addLayout(row)


class AddContactDialog(QDialog):
    """Paste or open someone's public key, check its fingerprint, and save it."""

    def __init__(self, parent: QWidget | None = None, text: str = "") -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Add a contact"))
        self.setMinimumWidth(520)
        self.public: keys.PublicKey | None = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 20)
        lay.setSpacing(12)
        lay.addWidget(w.label(tr("Add someone's public key"), "DropTitle"))
        lay.addWidget(
            w.label(tr("Paste the public key they sent you, or open their .sfepub file."), "Muted", wrap=True)
        )
        self.text = QPlainTextEdit()
        self.text.setPlaceholderText("# Secure File Encryptor public key\n# Name: …\nsfepub1…")
        self.text.setMinimumHeight(130)
        lay.addWidget(self.text)
        open_btn = w.icon_button(tr("Open file…"), "file", "Ghost", role="accent")
        open_btn.clicked.connect(self._open_file)
        lay.addWidget(open_btn, 0, Qt.AlignLeft)
        self.name = QLineEdit()
        self.name.setPlaceholderText(tr("Name"))
        self.name.setMaxLength(keys.MAX_NAME_LENGTH)
        lay.addWidget(self.name)
        self.status = w.label("", "Small", wrap=True)
        self.status.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lay.addWidget(self.status)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = QPushButton(tr("Cancel"))
        cancel.clicked.connect(self.reject)
        row.addWidget(cancel)
        self.add_btn = QPushButton(tr("Add contact"))
        self.add_btn.setObjectName("Primary")
        self.add_btn.clicked.connect(self.accept)
        row.addWidget(self.add_btn)
        lay.addLayout(row)
        self._name_edited = False
        self.name.textEdited.connect(lambda _t: setattr(self, "_name_edited", True))
        self.text.textChanged.connect(self._parse)
        self.name.textChanged.connect(self._update_button)
        self.text.setPlainText(text)
        self._parse()

    def _open_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, tr("Open a public key"), "", tr("Public keys (*.sfepub *.txt);;All files (*)")
        )
        if path:
            try:
                self.text.setPlainText(Path(path).read_text(encoding="utf-8", errors="replace")[:20000])
            except OSError as exc:
                self.status.setText(i18n.message(jobs.friendly_error(exc)))

    def _parse(self) -> None:
        raw = self.text.toPlainText()
        self.public = None
        if not raw.strip():
            self.status.setObjectName("Small")
            self.status.setText(
                tr("The fingerprint will show here. Check it with the person before you rely on the key.")
            )
        else:
            try:
                self.public = keys.PublicKey.from_text(raw)
            except CryptoError as exc:
                self.status.setObjectName("Danger")
                self.status.setText(i18n.message(str(exc)))
            else:
                self.status.setObjectName("Success")
                note = (
                    ""
                    if self.public.can_sign
                    else " "
                    + tr("This older key can't show who signed a file; ask them for their key from the latest app.")
                )
                self.status.setText(
                    tr(
                        "Valid key. Fingerprint: {fingerprint}. "
                        "Ask the person to read theirs to you to be sure it really is their key.",
                        fingerprint=self.public.fingerprint,
                    )
                    + note
                )
                if not self._name_edited and self.public.name:
                    self.name.setText(self.public.name)
        w.repolish(self.status)
        self._update_button()

    def _update_button(self) -> None:
        self.add_btn.setEnabled(self.public is not None and bool(keys.clean_name(self.name.text())))


# ---------------------------------------------------------------------- page
class KeysPage(QScrollArea):
    keys_changed = Signal()

    def __init__(self, settings: SettingsStore, keyring: Keyring) -> None:
        super().__init__()
        self.settings = settings
        self.keyring = keyring
        self.setWidgetResizable(True)
        inner = QWidget()
        inner.setObjectName("Content")
        self.setWidget(inner)
        root = QVBoxLayout(inner)
        root.setContentsMargins(36, 30, 36, 28)
        root.setSpacing(16)
        head = QVBoxLayout()
        head.setSpacing(4)
        head.addWidget(w.label(tr("Keys"), "PageTitle"))
        head.addWidget(w.label(tr(INTRO), "PageSubtitle", wrap=True))
        root.addLayout(head)

        self.banner = w.Banner()
        root.addWidget(self.banner)
        self.unavailable = w.label(
            tr(
                "Public-key encryption is not available in this installation: it needs the 'cryptography' "
                "package version 48 or newer. The official downloads include it."
            ),
            "Danger",
            wrap=True,
        )
        self.unavailable.setVisible(not pq.available())
        root.addWidget(self.unavailable)

        # Your keys
        card = w.Card()
        top = QHBoxLayout()
        top.addWidget(w.label(tr("YOUR KEYS"), "SectionTitle"), 1)
        self.import_btn = w.icon_button(tr("Import backup…"), "download", "Ghost", role="accent")
        self.import_btn.clicked.connect(self._import_backup)
        top.addWidget(self.import_btn)
        self.create_btn = w.icon_button(tr("Create key"), "plus")
        self.create_btn.clicked.connect(self._create)
        top.addWidget(self.create_btn)
        card.body.addLayout(top)
        self.mine_box = QVBoxLayout()
        self.mine_box.setSpacing(8)
        card.body.addLayout(self.mine_box)
        root.addWidget(card)

        # Contacts
        card = w.Card()
        top = QHBoxLayout()
        top.addWidget(w.label("CONTACTS", "SectionTitle"), 1)
        self.add_btn = w.icon_button(tr("Add contact"), "plus")
        self.add_btn.clicked.connect(lambda: self._add_contact())
        top.addWidget(self.add_btn)
        card.body.addLayout(top)
        self.contacts_box = QVBoxLayout()
        self.contacts_box.setSpacing(8)
        card.body.addLayout(self.contacts_box)
        root.addWidget(card)

        for btn in (self.import_btn, self.create_btn, self.add_btn):
            btn.setEnabled(pq.available())
        root.addStretch(1)
        self.reload()

    # ---------------------------------------------------------------- listing
    @staticmethod
    def _clear(box: QVBoxLayout) -> None:
        while box.count():
            item = box.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()

    def reload(self) -> None:
        self._clear(self.mine_box)
        self._clear(self.contacts_box)
        mine = self.keyring.my_keys()
        if not mine:
            self.mine_box.addWidget(
                w.label(
                    tr(
                        "You have no key yet. Create one, then send your public key to the people who will send you files."
                    ),
                    "Muted",
                    wrap=True,
                )
            )
        for key in mine:
            created = dt.datetime.fromtimestamp(key.info.created).strftime("%d %b %Y") if key.info.created else ""
            detail = [tr("Created {date}", date=created)] if created else []
            has_security_key = self.keyring.unlock_copy(key) is not None
            if has_security_key:
                detail.append(tr("Opens with a security key"))
            row = KeyRow(key.name, key.fingerprint, " · ".join(detail), "key")
            if has_security_key:
                row.add_button(
                    tr("Turn off security key unlock"), "shield", lambda _=False, k=key: self._security_key_off(k)
                )
            elif security_key.available():
                row.add_button(
                    tr("Unlock with a security key…"), "shield", lambda _=False, k=key: self._security_key_on(k)
                )
            row.add_button(tr("Show fingerprint as a QR code"), "qr", lambda _=False, k=key: self._show_qr(k))
            row.add_button(tr("Copy public key"), "copy", lambda _=False, k=key: self._copy(self._full_public(k)))
            row.add_button(
                tr("Save public key to share…"),
                "upload",
                lambda _=False, k=key: self._save_public(self._full_public(k)),
            )
            row.add_button(tr("Back up private key…"), "download", lambda _=False, k=key: self._backup(k))
            row.add_button(tr("Delete key"), "trash", lambda _=False, k=key: self._delete_mine(k), danger=True)
            self.mine_box.addWidget(row)
        contacts = self.keyring.contacts()
        if not contacts:
            self.contacts_box.addWidget(
                w.label(tr("Add the public keys of people you want to send files to."), "Muted", wrap=True)
            )
        for contact in contacts:
            row = KeyRow(contact.name, contact.fingerprint, "", "users")
            row.add_button(tr("Copy public key"), "copy", lambda _=False, c=contact: self._copy(c.public))
            row.add_button(tr("Remove contact"), "trash", lambda _=False, c=contact: self._remove(c), danger=True)
            self.contacts_box.addWidget(row)

    def _show_qr(self, key: MyKey) -> None:
        FingerprintQrDialog(key.name, key.fingerprint, self).exec()

    def _changed(self) -> None:
        self.reload()
        self.keys_changed.emit()

    # ---------------------------------------------------------------- actions
    def _create(self) -> None:
        dialog = CreateKeyDialog(self)
        if dialog.exec() != QDialog.Accepted:
            return
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            params = default_params(SecurityLevel(self.settings.settings.security_level))
            key = self.keyring.create(dialog.name.text(), passwords.to_bytes(dialog.passphrase.text()), params)
        except (CryptoError, OSError) as exc:
            self.banner.show_message("error", tr("Couldn't create the key"), jobs.friendly_error(exc))
            return
        finally:
            QApplication.restoreOverrideCursor()
        self._changed()
        self.banner.show_message(
            "success",
            tr("Created “{name}”", name=key.name),
            tr("Share your public key with the copy or save button. Back up the private key somewhere safe."),
        )

    def _full_public(self, key: MyKey) -> keys.PublicKey | None:
        """Your public key with its signing key. A key imported from a backup needs its passphrase once for that."""
        if key.public.can_sign:
            return key.public
        phrase, ok = QInputDialog.getText(
            self,
            APP_NAME,
            tr("Enter the passphrase of “{name}” once, so your shared key includes its signing key.", name=key.name),
            QLineEdit.Password,
        )
        if not ok or not phrase:
            return None
        try:
            key.unlock(passwords.to_bytes(phrase))
        except (CryptoError, OSError) as exc:
            self.banner.show_message("error", tr("Couldn't unlock the key"), jobs.friendly_error(exc))
            return None
        self._changed()
        found = self.keyring.find_mine(key.id)
        return found.public if found is not None else None

    def add_contact_from(self, text: str) -> None:
        """Open the add-contact dialog with a key's text filled in (for example a file's signer)."""
        self._add_contact(text)

    def _copy(self, public: keys.PublicKey | None) -> None:
        if public is None:
            return
        QGuiApplication.clipboard().setText(public.to_text())
        self.banner.show_message(
            "success",
            tr("Public key copied"),
            tr("Paste it into an email or chat. Fingerprint: {fingerprint}", fingerprint=public.fingerprint),
        )

    def _save_public(self, public: keys.PublicKey | None) -> None:
        if public is None:
            return
        default = f"{_safe_file_stem(public.name)}{keys.PUBLIC_EXTENSION}"
        path, _ = QFileDialog.getSaveFileName(self, tr("Save public key"), default, tr("Public keys (*.sfepub)"))
        if not path:
            return
        try:
            Path(path).write_text(public.to_text(), encoding="utf-8")
        except OSError as exc:
            self.banner.show_message("error", tr("Couldn't save the public key"), jobs.friendly_error(exc))
            return
        self.banner.show_message(
            "success", tr("Public key saved"), tr("Send this file to the people who will send you files.")
        )

    def _backup(self, key: MyKey) -> None:
        default = f"{_safe_file_stem(key.name)}{keys.PRIVATE_EXTENSION}"
        path, _ = QFileDialog.getSaveFileName(self, tr("Back up private key"), default, tr("Private keys (*.sfekey)"))
        if not path:
            return
        try:
            Path(path).write_bytes(key.path.read_bytes())
        except OSError as exc:
            self.banner.show_message("error", tr("Couldn't save the backup"), jobs.friendly_error(exc))
            return
        self.banner.show_message(
            "success",
            tr("Private key backed up"),
            tr("The backup is encrypted with your passphrase. Keep it somewhere safe, like a USB drive."),
        )

    def _import_backup(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, tr("Import a key"), "", tr("Keys (*.sfekey *.sfepub);;All files (*)")
        )
        if not path:
            return
        data = Path(path).read_bytes() if Path(path).is_file() else b""
        if not keys.is_private_key_file(data):
            self._add_contact(data.decode("utf-8", errors="replace")[:20000])
            return
        try:
            key = self.keyring.import_private(data)
        except (CryptoError, OSError) as exc:
            self.banner.show_message("error", tr("Couldn't import the key"), jobs.friendly_error(exc))
            return
        self._changed()
        self.banner.show_message(
            "success",
            tr("Imported “{name}”", name=key.name),
            tr("Fingerprint: {fingerprint}", fingerprint=key.fingerprint),
        )

    def _add_contact(self, text: str = "") -> None:
        dialog = AddContactDialog(self, text)
        if dialog.exec() != QDialog.Accepted or dialog.public is None:
            return
        try:
            contact = self.keyring.add_contact(dialog.public.to_text(), dialog.name.text())
        except (CryptoError, OSError) as exc:
            self.banner.show_message("error", tr("Couldn't add the contact"), jobs.friendly_error(exc))
            return
        self._changed()
        if contact.upgraded:
            self.banner.show_message(
                "success",
                tr("Updated “{name}”", name=contact.name),
                tr(
                    "Their key now shows who signed a file. Its fingerprint changed to {fingerprint}: "
                    "compare it with them once more.",
                    fingerprint=contact.fingerprint,
                ),
            )
            return
        self.banner.show_message(
            "success",
            tr("Added “{name}”", name=contact.name),
            tr("You can now encrypt files for them on the Encrypt page."),
        )

    # ------------------------------------------------------------ security key
    def _security_key_on(self, key: MyKey) -> None:
        if getattr(self, "_security_key_busy", False):
            return
        phrase, ok = QInputDialog.getText(
            self,
            APP_NAME,
            tr(
                "Enter the passphrase of “{name}”. Then touch your security key when it blinks "
                "(twice for most keys) and enter its PIN if asked.\n\n"
                "Your passphrase keeps working. The security key only adds a faster way in on this computer.",
                name=key.name,
            ),
            QLineEdit.Password,
        )
        if not ok or not phrase:
            return
        secret = passwords.to_bytes(phrase)
        keyring = self.keyring

        def work(client):
            private = key.unlock(secret)
            credential, output = security_key.create(client, key.info.public.id, key.name)
            copy = unlock.seal(output, private.seed, key.info.public.id, credential, unlock.SECURITY_KEY)
            keyring.set_unlock_copy(key, copy)
            return key.name

        self._security_key_busy = True
        self.banner.show_message("info", tr("Touch your security key"), tr("Enter its PIN if asked."))
        security_key_ui.run(self, work, self._security_key_set, self._security_key_failed)

    def _security_key_set(self, name: str) -> None:
        self._security_key_busy = False
        self._changed()
        self.banner.show_message(
            "success",
            tr("“{name}” opens with your security key", name=name),
            tr("When you decrypt, choose Use security key. Your passphrase still works too."),
        )

    def _security_key_failed(self, exc: Exception) -> None:
        self._security_key_busy = False
        if isinstance(exc, security_key.CancelledError):
            self.banner.hide()
            return
        self.banner.show_message("error", tr("Security key not set up"), jobs.friendly_error(exc))

    def _security_key_off(self, key: MyKey) -> None:
        if not self._confirm(
            tr("Stop opening “{name}” with a security key?", name=key.name),
            tr("Your passphrase still opens it. The security key itself is not changed."),
        ):
            return
        try:
            self.keyring.remove_unlock_copy(key)
        except OSError as exc:
            self.banner.show_message("error", tr("Couldn't turn it off"), jobs.friendly_error(exc))
            return
        self._changed()

    def _confirm(self, title: str, text: str) -> bool:
        return QMessageBox.question(self, APP_NAME, f"{title}\n\n{text}") == QMessageBox.Yes

    def _delete_mine(self, key: MyKey) -> None:
        if not self._confirm(
            tr("Delete your key “{name}”?", name=key.name),
            tr("Files encrypted for this key can never be opened again unless you have a backup."),
        ):
            return
        try:
            self.keyring.delete_mine(key.id)
        except (CryptoError, OSError) as exc:
            self.banner.show_message("error", tr("Couldn't delete the key"), jobs.friendly_error(exc))
            return
        self._changed()

    def _remove(self, contact: Contact) -> None:
        if not self._confirm(
            tr("Remove “{name}” from your contacts?", name=contact.name), tr("You can add their key again later.")
        ):
            return
        try:
            self.keyring.remove_contact(contact.id)
        except (CryptoError, OSError) as exc:
            self.banner.show_message("error", tr("Couldn't remove the contact"), jobs.friendly_error(exc))
            return
        self._changed()
