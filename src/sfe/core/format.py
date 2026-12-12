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

from sfe.core.errors import InvalidFileFormatError, UnsupportedVersionError
from sfe.core.kdf import COMMITMENT_SIZE, KdfParams

MAGIC = b"SFEP"
VERSION = 2
LEGACY_VERSION = 1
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

    def pack(self) -> bytes:
        return _HEADER_STRUCT.pack(
            MAGIC,
            VERSION,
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
        if version != VERSION:
            raise UnsupportedVersionError(
                f"This file uses format version {version}, which this version of the app cannot open."
            )
        params = KdfParams(kdf_id, t, m, p)
        params.validate()
        if not MIN_CHUNK_SIZE <= chunk <= MAX_CHUNK_SIZE:
            raise InvalidFileFormatError("The file header is damaged (bad chunk size).")
        return cls(params, salt, prefix, chunk, commitment)


def peek_version(raw_prefix: bytes) -> int:
    """Return the format version from the first 5 bytes of a file.

    Raises InvalidFileFormatError if the magic is wrong or data is short.
    """
    if len(raw_prefix) < 5 or raw_prefix[:4] != MAGIC:
        raise InvalidFileFormatError("This is not a file encrypted by Secure File Encryptor.")
    version = raw_prefix[4]
    if version not in (LEGACY_VERSION, VERSION):
        raise UnsupportedVersionError(
            f"This file uses format version {version}, which this version of the app cannot open."
        )
    return version
