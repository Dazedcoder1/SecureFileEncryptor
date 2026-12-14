"""Password-based key derivation.

Format v2 derives a 256-bit master key from the password with a
memory-hard KDF, then splits it with HKDF-SHA256 into:

* the AES-256-GCM encryption key, and
* a 256-bit key commitment stored in the file header.

The commitment lets decryption report "wrong password" before touching
any ciphertext, and it makes the file key-committing (AES-GCM on its own
is not), which closes partitioning-oracle style attacks.

Argon2id (RFC 9106) is the default. Some Linux builds of ``cryptography``
link an OpenSSL older than 3.2 without Argon2; on those, new files fall
back to scrypt. The KDF and its parameters are written into each file's
header, so a file always decrypts with exactly what made it.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from functools import lru_cache

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from sfe.core.errors import InvalidFileFormatError, KdfUnavailableError
from sfe.i18n import N_

KDF_ARGON2ID = 1
KDF_SCRYPT = 2

MASTER_KEY_SIZE = 32
ENC_KEY_SIZE = 32
COMMITMENT_SIZE = 32

_INFO_ENC = b"SFEP v2 encryption key"
_INFO_COMMIT = b"SFEP v2 key commitment"

# Upper bounds applied to parameters read from a file, so a crafted file
# cannot make the app allocate gigabytes or spin for minutes.
_MAX_MEMORY_BYTES = 1024 * 1024 * 1024  # 1 GiB


class SecurityLevel(enum.StrEnum):
    """How expensive key derivation is for new files."""

    STANDARD = "standard"  # Argon2id 64 MiB, t=3 (RFC 9106 recommendation)
    HIGH = "high"  # Argon2id 256 MiB, t=4


@dataclass(frozen=True)
class KdfParams:
    """KDF choice and cost, stored in every file header.

    For Argon2id: ``time_cost`` = iterations, ``memory`` = KiB,
    ``parallelism`` = lanes. For scrypt: ``time_cost`` = log2(N),
    ``memory`` = r (block size), ``parallelism`` = p.
    """

    kdf_id: int
    time_cost: int
    memory: int
    parallelism: int

    @property
    def name(self) -> str:
        return {KDF_ARGON2ID: "Argon2id", KDF_SCRYPT: "scrypt"}.get(self.kdf_id, f"unknown ({self.kdf_id})")

    @property
    def memory_bytes(self) -> int:
        if self.kdf_id == KDF_ARGON2ID:
            return self.memory * 1024
        if self.kdf_id == KDF_SCRYPT:
            return 128 * self.memory * (1 << self.time_cost) * self.parallelism
        return 0

    def describe(self) -> str:
        mib = self.memory_bytes // (1024 * 1024)
        if self.kdf_id == KDF_ARGON2ID:
            return N_("Argon2id, {mib} MiB, {passes} passes, {lanes} lanes").format(
                mib=mib, passes=self.time_cost, lanes=self.parallelism
            )
        if self.kdf_id == KDF_SCRYPT:
            return f"scrypt, N=2^{self.time_cost}, r={self.memory}, p={self.parallelism} ({mib} MiB)"
        return self.name

    def validate(self) -> None:
        """Reject parameters a legitimate file would never carry."""
        if self.kdf_id == KDF_ARGON2ID:
            ok = (
                1 <= self.time_cost <= 10
                and 8 * 1024 <= self.memory <= _MAX_MEMORY_BYTES // 1024
                and 1 <= self.parallelism <= 16
                and self.memory >= 8 * self.parallelism
            )
        elif self.kdf_id == KDF_SCRYPT:
            ok = (
                14 <= self.time_cost <= 22
                and 1 <= self.memory <= 32
                and 1 <= self.parallelism <= 4
                and self.memory_bytes <= _MAX_MEMORY_BYTES
            )
        else:
            raise InvalidFileFormatError("The file uses an unknown key-derivation method.")
        if not ok:
            raise InvalidFileFormatError("The file's key-derivation settings are out of range.")


_ARGON2 = {
    SecurityLevel.STANDARD: KdfParams(KDF_ARGON2ID, 3, 64 * 1024, 4),
    SecurityLevel.HIGH: KdfParams(KDF_ARGON2ID, 4, 256 * 1024, 4),
}
_SCRYPT = {
    SecurityLevel.STANDARD: KdfParams(KDF_SCRYPT, 17, 8, 1),  # 128 MiB
    SecurityLevel.HIGH: KdfParams(KDF_SCRYPT, 18, 8, 1),  # 256 MiB
}


@lru_cache(maxsize=1)
def argon2_available() -> bool:
    """True if this build of ``cryptography``/OpenSSL supports Argon2id."""
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

        Argon2id(salt=b"\0" * 16, length=32, iterations=1, lanes=1, memory_cost=8).derive(b"x")
        return True
    except Exception:  # noqa: BLE001 - ImportError or UnsupportedAlgorithm
        return False


def default_params(level: SecurityLevel | str = SecurityLevel.STANDARD) -> KdfParams:
    """Parameters for new files at the given security level."""
    level = SecurityLevel(level)
    return (_ARGON2 if argon2_available() else _SCRYPT)[level]


def derive_master_key(password: bytes, salt: bytes, params: KdfParams) -> bytes:
    """Run the memory-hard KDF. Slow on purpose (~0.1 to 1 s)."""
    if not password:
        raise ValueError("password must not be empty")
    params.validate()
    if params.kdf_id == KDF_ARGON2ID:
        if not argon2_available():
            raise KdfUnavailableError(
                "This file uses Argon2id, which this installation does not support. "
                "Install the official build of the app or update the 'cryptography' package."
            )
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

        kdf = Argon2id(
            salt=salt,
            length=MASTER_KEY_SIZE,
            iterations=params.time_cost,
            lanes=params.parallelism,
            memory_cost=params.memory,
        )
        return kdf.derive(password)
    kdf = Scrypt(
        salt=salt,
        length=MASTER_KEY_SIZE,
        n=1 << params.time_cost,
        r=params.memory,
        p=params.parallelism,
    )
    return kdf.derive(password)


def split_master_key(master: bytes) -> tuple[bytes, bytes]:
    """Return ``(encryption_key, key_commitment)`` derived with HKDF-SHA256."""

    def hkdf(info: bytes, length: int) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(master)

    return hkdf(_INFO_ENC, ENC_KEY_SIZE), hkdf(_INFO_COMMIT, COMMITMENT_SIZE)
