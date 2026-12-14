"""Unlock copies: open one of your keys with a passkey or a security key.

A passkey (WebAuthn PRF) or a FIDO2 security key (hmac-secret) can turn a fixed
32-byte input into a 32-byte secret that only it can produce. An *unlock copy*
is a second copy of a key's 32-byte seed, sealed with that secret. It is stored
only on the device where it was set up; the ``.sfekey`` file and its passphrase
are unchanged and always work. See ``docs/FORMAT.md`` ("Unlock copies")::

    input  = SHA-256("SFE unlock v1" || key id)                 sent to the authenticator
    output = PRF / hmac-secret result                             32 bytes
    wrap   = HKDF-SHA256(output, salt = 32 random bytes,
                         info = "SFE unlock wrap v1" || key id)    32 bytes
    copy   = AES-256-GCM(wrap, 12-byte random nonce, seed,
                         aad = "SFE unlock v1" || key id || credential id)

``key id`` is the key's id (its version 1 fingerprint, 20 lower-case hex
digits) as ASCII. Nothing here is new cryptography: SHA-256, HKDF-SHA256 and
AES-256-GCM come from the ``cryptography`` package, as everywhere else.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import secrets
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from sfe.core import keys, pq
from sfe.core.errors import InvalidKeyError, WrongPasswordError

VERSION = 1
PASSKEY = "passkey"
SECURITY_KEY = "security-key"
KINDS = (PASSKEY, SECURITY_KEY)

_DOMAIN = b"SFE unlock v1"
_WRAP_INFO = b"SFE unlock wrap v1"
OUTPUT_SIZE = 32


def _key_id_bytes(key_id: str) -> bytes:
    if len(key_id) != 20 or any(c not in "0123456789abcdef" for c in key_id):
        raise InvalidKeyError("That key id is not valid.")
    return key_id.encode("ascii")


def prf_input(key_id: str) -> bytes:
    """The 32 bytes given to the passkey or security key for this key."""
    return hashlib.sha256(_DOMAIN + _key_id_bytes(key_id)).digest()


def _wrap_key(output: bytes, salt: bytes, key_id: str) -> bytes:
    if len(output) != OUTPUT_SIZE:
        raise InvalidKeyError("The passkey or security key gave an answer of the wrong length.")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=_WRAP_INFO + _key_id_bytes(key_id)).derive(output)


def _aad(key_id: str, credential: bytes) -> bytes:
    return _DOMAIN + _key_id_bytes(key_id) + credential


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: object) -> bytes:
    if not isinstance(text, str):
        raise binascii.Error("not text")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass(frozen=True)
class UnlockCopy:
    """A key's seed, sealed for one passkey or security key. Safe to store; useless without it."""

    kind: str
    key_id: str
    credential: bytes  # the credential id the authenticator gave when it was set up
    salt: bytes  # 32-byte HKDF salt
    nonce: bytes  # 12-byte AES-GCM nonce
    sealed: bytes  # 32-byte seed + 16-byte tag
    added: int = 0  # Unix time

    def to_json(self) -> dict:
        return {
            "v": VERSION,
            "kind": self.kind,
            "key": self.key_id,
            "credential": _b64(self.credential),
            "salt": _b64(self.salt),
            "nonce": _b64(self.nonce),
            "copy": _b64(self.sealed),
            "added": self.added,
        }

    @classmethod
    def from_json(cls, data: object) -> UnlockCopy:
        damaged = InvalidKeyError("The saved passkey or security key unlock is damaged. Turn it off and on again.")
        if not isinstance(data, dict):
            raise damaged
        if data.get("v") != VERSION:
            raise InvalidKeyError("This unlock was set up by a newer version of the app.")
        try:
            copy = cls(
                kind=data["kind"],
                key_id=data["key"],
                credential=_unb64(data["credential"]),
                salt=_unb64(data["salt"]),
                nonce=_unb64(data["nonce"]),
                sealed=_unb64(data["copy"]),
                added=int(data.get("added", 0)),
            )
        except (KeyError, TypeError, ValueError, binascii.Error) as exc:
            raise damaged from exc
        if (
            copy.kind not in KINDS
            or not isinstance(copy.key_id, str)
            or not 1 <= len(copy.credential) <= 1023
            or len(copy.salt) != 32
            or len(copy.nonce) != 12
            or len(copy.sealed) != pq.SEED_SIZE + 16
        ):
            raise damaged
        _key_id_bytes(copy.key_id)
        return copy


def seal(
    output: bytes,
    seed: bytes,
    key_id: str,
    credential: bytes,
    kind: str,
    *,
    salt: bytes | None = None,
    nonce: bytes | None = None,
) -> UnlockCopy:
    """Seal ``seed`` with the authenticator's ``output``. ``salt``/``nonce`` are for test vectors only."""
    if kind not in KINDS:
        raise ValueError(kind)
    if len(seed) != pq.SEED_SIZE or not credential:
        raise ValueError("bad seed or credential")
    salt = salt if salt is not None else secrets.token_bytes(32)
    nonce = nonce if nonce is not None else secrets.token_bytes(12)
    sealed = AESGCM(_wrap_key(output, salt, key_id)).encrypt(nonce, seed, _aad(key_id, credential))
    return UnlockCopy(kind, key_id, bytes(credential), salt, nonce, sealed, int(time.time()))


def open_seed(copy: UnlockCopy, output: bytes) -> bytes:
    """The seed back. Raises WrongPasswordError if this passkey or security key isn't the one."""
    try:
        return AESGCM(_wrap_key(output, copy.salt, copy.key_id)).decrypt(
            copy.nonce, copy.sealed, _aad(copy.key_id, copy.credential)
        )
    except InvalidTag as exc:
        raise WrongPasswordError("This passkey or security key doesn't unlock this key.") from exc


def open_key(copy: UnlockCopy, output: bytes, info: keys.KeyFileInfo) -> keys.PrivateKey:
    """Unlock the key described by ``info`` (read from its ``.sfekey`` file)."""
    if copy.key_id != info.public.id:
        raise InvalidKeyError("This unlock belongs to another key.")
    seed = open_seed(copy, output)
    if pq.public_key(seed) != info.public.key:
        raise InvalidKeyError("This unlock belongs to another key.")
    return keys.PrivateKey(seed, info.name, info.created, info.public.kem_id)
