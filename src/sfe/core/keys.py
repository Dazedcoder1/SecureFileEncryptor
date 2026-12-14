"""Key pairs for public-key (post-quantum) encryption.

A key pair is an X-Wing key (ML-KEM-768 + X25519, see :mod:`sfe.core.pq`).

* The **public key** is shared freely. It travels as a short text block::

      # Secure File Encryptor public key
      # Name: Alice
      # Fingerprint: 3F2A 9C01 77DE 4B10 A5C2
      sfepub2<base64url(kem_id || key || signing key || checksum)>

  Only the ``sfepub`` line matters; the comment lines are for people.
  The checksum (4 bytes of SHA-256) catches copy-and-paste damage.
  ``sfepub2`` also carries the signing key (see :mod:`sfe.core.sig`),
  so files signed by this key can be shown as coming from it. Older
  ``sfepub1`` keys (encryption key only) still import and still work
  for encrypting.

* The **private key** never leaves the device unencrypted. On disk it is a
  ``.sfekey`` file: the 32-byte seed sealed with AES-256-GCM under a key
  derived from a passphrase with the same memory-hard KDF as password
  files (Argon2id, or scrypt where Argon2id is missing). The name, the
  creation time and the public key are stored in the clear so the app can
  list keys without asking for the passphrase; they are covered by the
  AES-GCM tag, so they cannot be changed without the passphrase either.

See ``docs/FORMAT.md`` for the byte layouts.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import secrets
import struct
import time
import unicodedata
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from sfe.core import pq, sig
from sfe.core.errors import InvalidKeyError, WrongPasswordError
from sfe.core.kdf import KdfParams, SecurityLevel, default_params, derive_master_key

KEM_XWING = 1  # X-Wing: ML-KEM-768 + X25519
KEM_NAMES = {KEM_XWING: "ML-KEM-768 + X25519 (X-Wing)"}

PUBLIC_PREFIX = "sfepub1"  # encryption key only
PUBLIC_PREFIX_V2 = "sfepub2"  # encryption key and signing key
PUBLIC_EXTENSION = ".sfepub"
PRIVATE_EXTENSION = ".sfekey"
MAX_NAME_LENGTH = 64

_PRIV_MAGIC = b"SFEK"
_PRIV_VERSION = 1
_PRIV_HEAD = struct.Struct(">4sBBBIIB16s12sQH")  # magic ver kem kdf t m p salt nonce created name_len
_PRIV_INFO = b"SFE private key file v1"
_FINGERPRINT_DOMAIN = b"SFE public key fingerprint v1"
_FINGERPRINT_DOMAIN_V2 = b"SFE public key fingerprint v2"


def clean_name(name: str) -> str:
    """Trim and normalise a key's display name (it is never trusted for anything)."""
    name = unicodedata.normalize("NFC", str(name))
    name = "".join(ch for ch in name if ch.isprintable() and ch not in "\r\n\t")
    name = " ".join(name.split())
    return name[:MAX_NAME_LENGTH]


# --------------------------------------------------------------------- public
def _group(hex_digits: str) -> str:
    return " ".join(hex_digits[i : i + 4] for i in range(0, 20, 4))


@dataclass(frozen=True)
class PublicKey:
    key: bytes  # 1216 bytes, the X-Wing encryption key
    name: str = field(default="", compare=False)
    kem_id: int = KEM_XWING
    signing_key: bytes = field(default=b"", compare=False)  # 1984 bytes, or empty for an sfepub1 key

    def __post_init__(self) -> None:
        if self.kem_id != KEM_XWING:
            raise InvalidKeyError("This key uses a kind of encryption this version of the app does not know.")
        if len(self.key) != pq.PUBLIC_KEY_SIZE:
            raise InvalidKeyError("This public key has the wrong length.")
        if self.signing_key and len(self.signing_key) != sig.PUBLIC_KEY_SIZE:
            raise InvalidKeyError("This public key has the wrong length.")

    @property
    def can_sign(self) -> bool:
        """True if this key includes its signing key (an ``sfepub2`` key)."""
        return bool(self.signing_key)

    @property
    def fingerprint(self) -> str:
        """20 hex digits in groups of four, for checking a key over the phone.

        Covers the signing key too when the key has one (fingerprint v2).
        """
        if not self.signing_key:
            return self.fingerprint_v1
        data = _FINGERPRINT_DOMAIN_V2 + bytes([self.kem_id]) + self.key + self.signing_key
        return _group(hashlib.sha256(data).hexdigest()[:20].upper())

    @property
    def fingerprint_v1(self) -> str:
        """The fingerprint of the encryption key alone (what sfepub1 keys show)."""
        data = _FINGERPRINT_DOMAIN + bytes([self.kem_id]) + self.key
        return _group(hashlib.sha256(data).hexdigest()[:20].upper())

    @property
    def id(self) -> str:
        """Version 1 fingerprint without spaces, used for file names and lookups.

        It stays the same when a contact is upgraded from sfepub1 to sfepub2.
        """
        return self.fingerprint_v1.replace(" ", "").lower()

    def same_signer(self, other: PublicKey) -> bool:
        """True if both are the same complete key, signing key included."""
        return self.can_sign and self.key == other.key and self.signing_key == other.signing_key

    def encode(self) -> str:
        body = bytes([self.kem_id]) + self.key + self.signing_key
        checksum = hashlib.sha256(body).digest()[:4]
        prefix = PUBLIC_PREFIX_V2 if self.signing_key else PUBLIC_PREFIX
        return prefix + base64.urlsafe_b64encode(body + checksum).decode().rstrip("=")

    def to_text(self) -> str:
        lines = ["# Secure File Encryptor public key"]
        if self.name:
            lines.append(f"# Name: {self.name}")
        lines += [f"# Fingerprint: {self.fingerprint}", self.encode(), ""]
        return "\n".join(lines)

    def with_name(self, name: str) -> PublicKey:
        return PublicKey(self.key, clean_name(name), self.kem_id, self.signing_key)

    def without_signing_key(self) -> PublicKey:
        return PublicKey(self.key, self.name, self.kem_id)

    @classmethod
    def decode(cls, line: str, name: str = "") -> PublicKey:
        line = "".join(line.split())
        if line.startswith(PUBLIC_PREFIX_V2):
            signed = True
        elif line.startswith(PUBLIC_PREFIX):
            signed = False
        else:
            raise InvalidKeyError("This is not a Secure File Encryptor public key.")
        data = line[len(PUBLIC_PREFIX) :]
        try:
            raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
        except (binascii.Error, ValueError) as exc:
            raise InvalidKeyError("This public key is damaged (it may have been copied incompletely).") from exc
        if len(raw) < 6:
            raise InvalidKeyError("This public key is damaged (it may have been copied incompletely).")
        body, checksum = raw[:-4], raw[-4:]
        if hashlib.sha256(body).digest()[:4] != checksum:
            raise InvalidKeyError("This public key is damaged (it may have been copied incompletely).")
        size = 1 + pq.PUBLIC_KEY_SIZE + (sig.PUBLIC_KEY_SIZE if signed else 0)
        if len(body) != size:
            raise InvalidKeyError("This public key has the wrong length.")
        end = 1 + pq.PUBLIC_KEY_SIZE
        key = cls(body[1:end], clean_name(name), body[0], body[end:])
        pq.check_public_key(key.key)
        if signed:
            sig.check_public_key(key.signing_key)
        return key

    @classmethod
    def from_text(cls, text: str) -> PublicKey:
        """Parse a public key file or pasted text. The ``# Name:`` line is optional."""
        name = ""
        key_line = None
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("#"):
                comment = line[1:].strip()
                if comment.lower().startswith("name:") and not name:
                    name = comment[5:].strip()
                continue
            if key_line is not None:
                if line.startswith((PUBLIC_PREFIX, PUBLIC_PREFIX_V2)):
                    raise InvalidKeyError("This text holds more than one public key. Add them one at a time.")
                key_line += line  # a key wrapped over several lines
            else:
                key_line = line
        if key_line is None:
            raise InvalidKeyError("No public key was found in this text.")
        return cls.decode(key_line, name)


# -------------------------------------------------------------------- private
@dataclass(frozen=True)
class PrivateKey:
    """An unlocked private key. Keep it in memory only as long as needed."""

    seed: bytes = field(repr=False)
    name: str = ""
    created: int = 0  # Unix time
    kem_id: int = KEM_XWING

    @classmethod
    def generate(cls, name: str) -> PrivateKey:
        return cls(pq.generate_seed(), clean_name(name), int(time.time()))

    @property
    def public(self) -> PublicKey:
        """The full public key (``sfepub2``): encryption key and signing key."""
        signing = sig.public_key(self.seed) if sig.available() else b""
        return PublicKey(pq.public_key(self.seed), self.name, self.kem_id, signing)

    def sign(self, message: bytes) -> bytes:
        return sig.sign(self.seed, message)

    def decapsulate(self, ciphertext: bytes) -> bytes:
        return pq.decapsulate(self.seed, ciphertext)

    def seal(self, passphrase: bytes, params: KdfParams | None = None) -> bytes:
        """Encrypt this key with a passphrase. Returns the ``.sfekey`` file bytes."""
        params = params or default_params(SecurityLevel.STANDARD)
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        name = self.name.encode("utf-8")
        head = _PRIV_HEAD.pack(
            _PRIV_MAGIC,
            _PRIV_VERSION,
            self.kem_id,
            params.kdf_id,
            params.time_cost,
            params.memory,
            params.parallelism,
            salt,
            nonce,
            self.created,
            len(name),
        )
        clear = head + name + pq.public_key(self.seed)
        sealed = AESGCM(_file_key(passphrase, salt, params)).encrypt(nonce, self.seed, clear)
        return clear + sealed


@dataclass(frozen=True)
class KeyFileInfo:
    """What a ``.sfekey`` file shows without its passphrase."""

    public: PublicKey
    created: int
    kdf: KdfParams

    @property
    def name(self) -> str:
        return self.public.name


def _file_key(passphrase: bytes, salt: bytes, params: KdfParams) -> bytes:
    master = derive_master_key(passphrase, salt, params)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_PRIV_INFO).derive(master)


def _parse_private(data: bytes):
    damaged = InvalidKeyError("This private key file is damaged.")
    if len(data) < _PRIV_HEAD.size or data[:4] != _PRIV_MAGIC:
        raise InvalidKeyError("This is not a Secure File Encryptor private key file.")
    magic, version, kem, kdf_id, t, m, p, salt, nonce, created, name_len = _PRIV_HEAD.unpack_from(data)
    if version != _PRIV_VERSION:
        raise InvalidKeyError("This private key was made by a newer version of the app.")
    if kem != KEM_XWING:
        raise InvalidKeyError("This key uses a kind of encryption this version of the app does not know.")
    if name_len > 4 * MAX_NAME_LENGTH:
        raise damaged
    pk_start = _PRIV_HEAD.size + name_len
    pk_end = pk_start + pq.PUBLIC_KEY_SIZE
    if len(data) != pk_end + pq.SEED_SIZE + 16:
        raise damaged
    try:
        name = clean_name(data[_PRIV_HEAD.size : pk_start].decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise damaged from exc
    params = KdfParams(kdf_id, t, m, p)
    try:
        params.validate()
    except Exception as exc:  # noqa: BLE001
        raise damaged from exc
    public = PublicKey(data[pk_start:pk_end], name, kem)
    return KeyFileInfo(public, created, params), salt, nonce, data[:pk_end], data[pk_end:]


def read_key_file_info(data: bytes) -> KeyFileInfo:
    """Name, public key and creation time of a ``.sfekey`` file (no passphrase needed)."""
    return _parse_private(data)[0]


def unlock(data: bytes, passphrase: bytes) -> PrivateKey:
    """Open a ``.sfekey`` file. Raises WrongPasswordError for a wrong passphrase."""
    info, salt, nonce, clear, sealed = _parse_private(data)
    try:
        seed = AESGCM(_file_key(passphrase, salt, info.kdf)).decrypt(nonce, sealed, clear)
    except InvalidTag as exc:
        raise WrongPasswordError(f"The passphrase for the key “{info.name or 'unnamed'}” is incorrect.") from exc
    key = PrivateKey(seed, info.name, info.created, info.public.kem_id)
    if pq.public_key(seed) != info.public.key:  # cannot happen unless the file was forged with the passphrase
        raise InvalidKeyError("This private key file is damaged.")
    return key


def is_private_key_file(data: bytes) -> bool:
    return data[:4] == _PRIV_MAGIC
