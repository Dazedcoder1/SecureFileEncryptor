"""The ``.sfep`` container, format version 2.

See ``docs/FORMAT.md`` for the full specification. In short::

    HEADER (74 bytes, used as AAD for every segment)
        magic           4   b"SFEP"
        version         1   2
        kdf_id          1   1 = Argon2id, 2 = scrypt
        time_cost       4   uint32 BE
        memory          4   uint32 BE
        parallelism     1   uint8
        salt           16   random per file
        nonce_prefix    7   random per file
        chunk_size      4   uint32 BE, plaintext bytes per data segment
        commitment     32   HKDF(master, "SFEP v2 key commitment")

    BODY: segments, each ``uint32 BE length || AES-256-GCM ciphertext``
        segment 0       encrypted JSON metadata (kind, original name, ...)
        segments 1..n   payload, the last one flagged as final

    Segment nonce (96 bit) = nonce_prefix (7) || counter (4, BE) || final flag (1)

This is the STREAM construction (Hoang, Reyhanitabar, Rogaway, Vizár):
reordering, dropping, duplicating or truncating segments all fail
authentication, and nothing about the plaintext (not even its name or a
hash of it) is visible without the password.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from sfe.core.errors import CorruptedFileError, InvalidFileFormatError, UnsupportedVersionError
from sfe.core.kdf import COMMITMENT_SIZE, KdfParams

MAGIC = b"SFEP"
VERSION = 2  # password files
PUBKEY_VERSION = 3  # public-key (post-quantum) files
SIGNED_VERSION = 4  # password files with a signature
SIGNED_PUBKEY_VERSION = 5  # public-key files with a signature
LEGACY_VERSION = 1
KNOWN_VERSIONS = (LEGACY_VERSION, VERSION, PUBKEY_VERSION, SIGNED_VERSION, SIGNED_PUBKEY_VERSION)
PASSWORD_VERSIONS = (VERSION, SIGNED_VERSION)
PUBKEY_VERSIONS = (PUBKEY_VERSION, SIGNED_PUBKEY_VERSION)
SIGNED_VERSIONS = (SIGNED_VERSION, SIGNED_PUBKEY_VERSION)
EXTENSION = ".sfep"

SALT_SIZE = 16
NONCE_PREFIX_SIZE = 7
TAG_SIZE = 16
DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB
MIN_CHUNK_SIZE = 4 * 1024
MAX_CHUNK_SIZE = 16 * 1024 * 1024
MAX_METADATA_SIZE = 64 * 1024

_HEADER_STRUCT = struct.Struct(f">4sBBIIB{SALT_SIZE}s{NONCE_PREFIX_SIZE}sI{COMMITMENT_SIZE}s")
HEADER_SIZE = _HEADER_STRUCT.size  # 74


@dataclass(frozen=True)
class Header:
    params: KdfParams
    salt: bytes
    nonce_prefix: bytes
    chunk_size: int
    commitment: bytes
    signed: bool = False  # version 4: ends with a signature segment

    def pack(self) -> bytes:
        return _HEADER_STRUCT.pack(
            MAGIC,
            SIGNED_VERSION if self.signed else VERSION,
            self.params.kdf_id,
            self.params.time_cost,
            self.params.memory,
            self.params.parallelism,
            self.salt,
            self.nonce_prefix,
            self.chunk_size,
            self.commitment,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> Header:
        if len(raw) != HEADER_SIZE:
            raise InvalidFileFormatError("The file is too short to be an encrypted file.")
        (magic, version, kdf_id, t, m, p, salt, prefix, chunk, commitment) = _HEADER_STRUCT.unpack(raw)
        if magic != MAGIC:
            raise InvalidFileFormatError("This is not a file encrypted by Secure File Encryptor.")
        if version not in PASSWORD_VERSIONS:
            raise UnsupportedVersionError(
                f"This file uses format version {version}, which this version of the app cannot open."
            )
        params = KdfParams(kdf_id, t, m, p)
        params.validate()
        if not MIN_CHUNK_SIZE <= chunk <= MAX_CHUNK_SIZE:
            raise InvalidFileFormatError("The file header is damaged (bad chunk size).")
        return cls(params, salt, prefix, chunk, commitment, version == SIGNED_VERSION)


def peek_version(raw_prefix: bytes) -> int:
    """Return the format version from the first 5 bytes of a file.

    Raises InvalidFileFormatError if the magic is wrong or data is short.
    """
    if len(raw_prefix) < 5 or raw_prefix[:4] != MAGIC:
        raise InvalidFileFormatError("This is not a file encrypted by Secure File Encryptor.")
    version = raw_prefix[4]
    if version not in KNOWN_VERSIONS:
        raise UnsupportedVersionError(
            f"This file uses format version {version}, which this version of the app cannot open."
        )
    return version


# --------------------------------------------------------------------------- v3
# Public-key files. Same segments as v2; only the header differs:
#
#     magic           4   b"SFEP"
#     version         1   3
#     kem_id          1   1 = X-Wing (ML-KEM-768 + X25519)
#     nonce_prefix    7
#     chunk_size      4   uint32 BE
#     count           2   uint16 BE, number of recipients (1 to 64)
#     recipients      count x (capsule 1120 || wrapped file key 48)
#     commitment     32   HKDF(file_key, "SFEP v3 key commitment")

KEM_XWING = 1
CAPSULE_SIZE = 1120
WRAPPED_KEY_SIZE = 32 + TAG_SIZE
RECIPIENT_SIZE = CAPSULE_SIZE + WRAPPED_KEY_SIZE
MAX_RECIPIENTS = 64

_V3_PRELUDE = struct.Struct(f">4sBB{NONCE_PREFIX_SIZE}sIH")
V3_PRELUDE_SIZE = _V3_PRELUDE.size  # 19


def v3_prelude(kem_id: int, nonce_prefix: bytes, chunk_size: int, count: int, signed: bool = False) -> bytes:
    version = SIGNED_PUBKEY_VERSION if signed else PUBKEY_VERSION
    return _V3_PRELUDE.pack(MAGIC, version, kem_id, nonce_prefix, chunk_size, count)


@dataclass(frozen=True)
class Recipient:
    capsule: bytes
    wrapped_key: bytes


@dataclass(frozen=True)
class HeaderV3:
    kem_id: int
    nonce_prefix: bytes
    chunk_size: int
    recipients: tuple[Recipient, ...]
    commitment: bytes
    signed: bool = False  # version 5: ends with a signature segment

    def prelude(self) -> bytes:
        """The fixed first 19 bytes, bound into every wrapped file key."""
        return v3_prelude(self.kem_id, self.nonce_prefix, self.chunk_size, len(self.recipients), self.signed)

    def pack(self) -> bytes:
        body = b"".join(r.capsule + r.wrapped_key for r in self.recipients)
        return self.prelude() + body + self.commitment

    @classmethod
    def read(cls, fh) -> tuple[HeaderV3, bytes]:
        """Read a v3 header from ``fh``; return it and its raw bytes (the segments' AAD)."""
        prelude = fh.read(V3_PRELUDE_SIZE)
        if len(prelude) != V3_PRELUDE_SIZE:
            raise InvalidFileFormatError("The file is too short to be an encrypted file.")
        magic, version, kem_id, prefix, chunk, count = _V3_PRELUDE.unpack(prelude)
        if magic != MAGIC:
            raise InvalidFileFormatError("This is not a file encrypted by Secure File Encryptor.")
        if version not in PUBKEY_VERSIONS:
            raise UnsupportedVersionError(
                f"This file uses format version {version}, which this version of the app cannot open."
            )
        if kem_id != KEM_XWING:
            raise UnsupportedVersionError("This file uses a kind of public-key encryption this app does not know.")
        if not MIN_CHUNK_SIZE <= chunk <= MAX_CHUNK_SIZE:
            raise InvalidFileFormatError("The file header is damaged (bad chunk size).")
        if not 1 <= count <= MAX_RECIPIENTS:
            raise InvalidFileFormatError("The file header is damaged (bad number of recipients).")
        rest_size = count * RECIPIENT_SIZE + COMMITMENT_SIZE
        rest = fh.read(rest_size)
        if len(rest) != rest_size:
            raise CorruptedFileError("The file is incomplete (it may have been cut off).")
        recipients = tuple(
            Recipient(
                rest[i * RECIPIENT_SIZE : i * RECIPIENT_SIZE + CAPSULE_SIZE],
                rest[i * RECIPIENT_SIZE + CAPSULE_SIZE : (i + 1) * RECIPIENT_SIZE],
            )
            for i in range(count)
        )
        header = cls(kem_id, prefix, chunk, recipients, rest[-COMMITMENT_SIZE:], version == SIGNED_PUBKEY_VERSION)
        return header, prelude + rest


# ---------------------------------------------------------------- v4 and v5
# Signed files: versions 2 and 3 with one more segment at the end, the
# STREAM final segment, holding who signed and the signature:
#
#     kem_id          1   1 = X-Wing + MLDSA65-Ed25519-SHA512
#     signer key   1216   X-Wing public key
#     signing key  1984   ML-DSA-65 public key || Ed25519 public key
#     signature    3373   Composite ML-DSA (RFC 10073) over
#                         "SFEP signed file v1" || header || SHA-512(len(metadata) (4, BE) || metadata || content)

SIGNED_FILE_DOMAIN = b"SFEP signed file v1"
SIGNATURE_SEGMENT_SIZE = 1 + 1216 + 1984 + 3373  # 6574


def signed_message(raw_header: bytes, content_hash: bytes) -> bytes:
    """What a signed file's signature covers (``content_hash`` is the SHA-512 above)."""
    return SIGNED_FILE_DOMAIN + raw_header + content_hash
