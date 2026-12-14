"""Where the app keeps key pairs and other people's public keys.

Layout, inside the per-user data folder::

    keys/
        mine/<id>.sfekey        your key pairs (private part passphrase-encrypted)
        mine/<id>.sfepub        their full public keys (with the signing key),
                                saved when a key is made or unlocked
        contacts/<id>.sfepub    public keys of people you send files to
        unlock/<id>.json        a second copy of a key, sealed by a security key
                                (optional; see sfe.core.unlock and docs/FORMAT.md)

``<id>`` is the key's version 1 fingerprint (of the encryption key) without
spaces, so the same key is never
stored twice. Everything is plain files: back up the folder, or use
*Back up private key* to copy one key elsewhere.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from sfe.core import keys, unlock
from sfe.core.errors import CryptoError, InvalidKeyError
from sfe.core.kdf import KdfParams
from sfe.storage.settings import app_data_dir


@dataclass(frozen=True)
class MyKey:
    """One of your key pairs, as listed without its passphrase."""

    path: Path
    info: keys.KeyFileInfo
    signing_key: bytes = b""  # from the saved full public key, if there is one yet

    @property
    def public(self) -> keys.PublicKey:
        """The full public key when known; else the encryption key alone (unlock the key once to fill it in)."""
        public = self.info.public
        if self.signing_key:
            return keys.PublicKey(public.key, public.name, public.kem_id, self.signing_key)
        return public

    @property
    def name(self) -> str:
        return self.info.name or "Unnamed key"

    @property
    def id(self) -> str:
        return self.public.id

    @property
    def fingerprint(self) -> str:
        return self.public.fingerprint

    def unlock(self, passphrase: bytes) -> keys.PrivateKey:
        private = keys.unlock(self.path.read_bytes(), passphrase)
        if not self.signing_key:
            _remember_public(self.path, private)
        return private

    def unlock_with(self, copy: unlock.UnlockCopy, output: bytes) -> keys.PrivateKey:
        """Open the key with a security key's answer instead of the passphrase."""
        private = unlock.open_key(copy, output, self.info)
        if not self.signing_key:
            _remember_public(self.path, private)
        return private


def _public_path(private_path: Path) -> Path:
    return private_path.with_suffix(keys.PUBLIC_EXTENSION)


def _remember_public(private_path: Path, private: keys.PrivateKey) -> None:
    """Save the full public key beside the key file, so it can be shared without the passphrase."""
    public = private.public
    if not public.can_sign:
        return
    try:
        _public_path(private_path).write_text(public.encode() + "\n", encoding="utf-8")
    except OSError:
        pass  # only a convenience: the key is asked for again next time


def _saved_signing_key(private_path: Path, info: keys.KeyFileInfo) -> bytes:
    try:
        saved = keys.PublicKey.from_text(_public_path(private_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, CryptoError):
        return b""
    return saved.signing_key if saved.key == info.public.key else b""


@dataclass(frozen=True)
class Contact:
    path: Path
    public: keys.PublicKey
    upgraded: bool = False  # an sfepub1 contact just got its signing key

    @property
    def name(self) -> str:
        return self.public.name or "Unnamed key"

    @property
    def id(self) -> str:
        return self.public.id

    @property
    def fingerprint(self) -> str:
        return self.public.fingerprint


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".key-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class Keyring:
    def __init__(self, directory: Path | None = None) -> None:
        self.root = (directory or app_data_dir()) / "keys"
        self.mine_dir = self.root / "mine"
        self.contacts_dir = self.root / "contacts"
        self.unlock_dir = self.root / "unlock"

    # ------------------------------------------------------------------ yours
    def my_keys(self) -> list[MyKey]:
        out = []
        for path in sorted(self.mine_dir.glob(f"*{keys.PRIVATE_EXTENSION}")):
            try:
                info = keys.read_key_file_info(path.read_bytes())
                out.append(MyKey(path, info, _saved_signing_key(path, info)))
            except (OSError, CryptoError):
                continue  # unreadable or damaged files are skipped, never deleted
        return sorted(out, key=lambda k: (k.info.created, k.name.lower()))

    def create(self, name: str, passphrase: bytes, params: KdfParams | None = None) -> MyKey:
        if not passphrase:
            raise ValueError("passphrase must not be empty")
        private = keys.PrivateKey.generate(name)
        data = private.seal(passphrase, params)
        path = self.mine_dir / f"{private.public.id}{keys.PRIVATE_EXTENSION}"
        _write_private(path, data)
        _remember_public(path, private)
        info = keys.read_key_file_info(data)
        return MyKey(path, info, _saved_signing_key(path, info))

    def import_private(self, data: bytes) -> MyKey:
        """Add a ``.sfekey`` backup. It stays encrypted; no passphrase is needed."""
        info = keys.read_key_file_info(data)
        path = self.mine_dir / f"{info.public.id}{keys.PRIVATE_EXTENSION}"
        if path.exists():
            raise InvalidKeyError(f"You already have the key “{info.name or 'unnamed'}”.")
        _write_private(path, data)
        return MyKey(path, info)

    def delete_mine(self, key_id: str) -> None:
        key = self.find_mine(key_id)
        if key is None:
            raise InvalidKeyError("That key was not found.")
        key.path.unlink()
        _public_path(key.path).unlink(missing_ok=True)
        self._unlock_path(key.info.public.id).unlink(missing_ok=True)

    def find_mine(self, query: str) -> MyKey | None:
        return _find(self.my_keys(), query)

    # ------------------------------------------------------- security key unlock
    def _unlock_path(self, key_id: str) -> Path:
        return self.unlock_dir / f"{key_id}.json"

    def unlock_copy(self, key: MyKey) -> unlock.UnlockCopy | None:
        """The security key unlock saved for ``key``, if there is one (a damaged one counts as none)."""
        try:
            copy = unlock.UnlockCopy.from_json(
                json.loads(self._unlock_path(key.info.public.id).read_text(encoding="utf-8"))
            )
        except (OSError, UnicodeDecodeError, CryptoError, ValueError):
            return None
        return copy if copy.key_id == key.info.public.id else None

    def set_unlock_copy(self, key: MyKey, copy: unlock.UnlockCopy) -> None:
        if copy.key_id != key.info.public.id:
            raise InvalidKeyError("This unlock belongs to another key.")
        _write_private(self._unlock_path(copy.key_id), (json.dumps(copy.to_json()) + "\n").encode("utf-8"))

    def remove_unlock_copy(self, key: MyKey) -> None:
        self._unlock_path(key.info.public.id).unlink(missing_ok=True)

    # --------------------------------------------------------------- contacts
    def contacts(self) -> list[Contact]:
        out = []
        for path in sorted(self.contacts_dir.glob(f"*{keys.PUBLIC_EXTENSION}")):
            try:
                out.append(Contact(path, keys.PublicKey.from_text(path.read_text(encoding="utf-8"))))
            except (OSError, UnicodeDecodeError, CryptoError):
                continue
        return sorted(out, key=lambda c: c.name.lower())

    def add_contact(self, text: str, name: str | None = None) -> Contact:
        """Add someone's public key from its text. ``name`` overrides the one in the text.

        An ``sfepub2`` key for a contact saved as ``sfepub1`` replaces the old
        one (same encryption key; now with the signing key). Its fingerprint
        changes, so the caller should ask the user to compare it again.
        """
        public = keys.PublicKey.from_text(text)
        if name is not None and keys.clean_name(name):
            public = public.with_name(name)
        if any(k.public.key == public.key for k in self.my_keys()):
            raise InvalidKeyError("This is one of your own keys. It is already listed under Your keys.")
        path = self.contacts_dir / f"{public.id}{keys.PUBLIC_EXTENSION}"
        if path.exists():
            existing = keys.PublicKey.from_text(path.read_text(encoding="utf-8"))
            if public.can_sign and not existing.can_sign and existing.key == public.key:
                if not (name is not None and keys.clean_name(name)):
                    public = public.with_name(existing.name or public.name)
                path.write_text(public.to_text(), encoding="utf-8")
                return Contact(path, public, upgraded=True)
            raise InvalidKeyError(f"This key is already saved as “{existing.name or 'unnamed'}”.")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(public.to_text(), encoding="utf-8")
        return Contact(path, public)

    def remove_contact(self, key_id: str) -> None:
        contact = self.find_contact(key_id)
        if contact is None:
            raise InvalidKeyError("That contact was not found.")
        contact.path.unlink()

    def find_contact(self, query: str) -> Contact | None:
        return _find(self.contacts(), query)

    # ------------------------------------------------------------------- both
    def import_file(self, path: Path) -> MyKey | Contact:
        """Import a ``.sfekey`` (your key) or a public key file (a contact)."""
        data = Path(path).read_bytes()
        if keys.is_private_key_file(data):
            return self.import_private(data)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidKeyError("This file is not a key.") from exc
        return self.add_contact(text)

    def all_public(self) -> list[MyKey | Contact]:
        return [*self.my_keys(), *self.contacts()]

    def who_signed(self, signer: keys.PublicKey) -> MyKey | Contact | None:
        """Your key or the contact whose full public key (signing key included) is ``signer``."""
        for item in self.all_public():
            if item.public.same_signer(signer):
                return item
        return None


def _find(items, query: str):
    """Match by id, fingerprint (with or without spaces) or unique name (case-insensitive)."""
    q = query.strip()
    compact = q.replace(" ", "").lower()
    exact = [
        item for item in items if compact and compact in (item.id, item.public.fingerprint.replace(" ", "").lower())
    ]
    if exact:
        return exact[0]
    prefixed = [item for item in items if len(compact) >= 8 and item.id.startswith(compact)]
    if len(prefixed) == 1:
        return prefixed[0]
    named = [item for item in items if item.name.lower() == q.lower()]
    if len(named) == 1:
        return named[0]
    if len(named) > 1:
        raise InvalidKeyError(f"More than one key is called “{q}”. Use its fingerprint instead.")
    return None
