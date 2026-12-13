"""Hybrid post-quantum key encapsulation: X-Wing (ML-KEM-768 + X25519).

X-Wing is specified in draft-connolly-cfrg-xwing-kem. It joins

* ML-KEM-768, the NIST standard form of CRYSTALS-Kyber (FIPS 203), and
* X25519, the classic elliptic-curve Diffie-Hellman,

so a shared secret stays safe as long as *either* of them is unbroken.
Both primitives come from the ``cryptography`` package (OpenSSL); this
module only wires them together exactly as the X-Wing draft says and is
checked against the draft's published test vectors.

A private key is a 32-byte seed. It expands with SHAKE256 into the
ML-KEM seed (d, z) and the X25519 private key.

Sizes: public key 1216 bytes, ciphertext 1120 bytes, shared secret 32 bytes.
"""

from __future__ import annotations

import hashlib
import secrets
from functools import lru_cache

from sfe.core.errors import CorruptedFileError, CryptoError, InvalidKeyError

SEED_SIZE = 32
PUBLIC_KEY_SIZE = 1216
CIPHERTEXT_SIZE = 1120
SHARED_SECRET_SIZE = 32

_MLKEM_PK = 1184
_MLKEM_CT = 1088
_LABEL = bytes.fromhex("5c2e2f2f5e5c")  # "\.//^\"


class PostQuantumUnavailableError(CryptoError):
    """This installation's cryptography/OpenSSL has no ML-KEM."""


@lru_cache(maxsize=1)
def available() -> bool:
    """True if ML-KEM-768 works here (cryptography 48 or newer with its own OpenSSL)."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem

        mlkem.MLKEM768PrivateKey.from_seed_bytes(b"\0" * 64)
        return True
    except Exception:  # noqa: BLE001 - ImportError or UnsupportedAlgorithm
        return False


def _require() -> None:
    if not available():
        raise PostQuantumUnavailableError(
            "Public-key encryption needs ML-KEM, which this installation does not support. "
            "Install the official build of the app, or update the 'cryptography' package to version 48 or newer."
        )


def _expand(seed: bytes):
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

    if len(seed) != SEED_SIZE:
        raise ValueError("seed must be 32 bytes")
    expanded = hashlib.shake_256(seed).digest(96)
    sk_m = mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[0:64])
    sk_x = x25519.X25519PrivateKey.from_private_bytes(expanded[64:96])
    return sk_m, sk_x, sk_x.public_key().public_bytes_raw()


def _combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _LABEL).digest()


def generate_seed() -> bytes:
    """A new random private key."""
    _require()
    return secrets.token_bytes(SEED_SIZE)


def public_key(seed: bytes) -> bytes:
    """The 1216-byte public key (ML-KEM-768 key, then X25519 key) for a seed."""
    _require()
    sk_m, _sk_x, pk_x = _expand(seed)
    return sk_m.public_key().public_bytes_raw() + pk_x


def check_public_key(pk: bytes) -> None:
    """Raise InvalidKeyError unless ``pk`` is a well-formed X-Wing public key."""
    _require()
    from cryptography.hazmat.primitives.asymmetric import mlkem

    if len(pk) != PUBLIC_KEY_SIZE:
        raise InvalidKeyError("This public key has the wrong length.")
    try:
        mlkem.MLKEM768PublicKey.from_public_bytes(pk[:_MLKEM_PK])
    except ValueError as exc:
        raise InvalidKeyError("This public key is not valid.") from exc


def encapsulate(pk: bytes) -> tuple[bytes, bytes]:
    """Return ``(shared_secret, ciphertext)`` for the holder of ``pk``."""
    _require()
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

    check_public_key(pk)
    pk_m, pk_x = pk[:_MLKEM_PK], pk[_MLKEM_PK:]
    ss_m, ct_m = mlkem.MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()
    ek_x = x25519.X25519PrivateKey.generate()
    ct_x = ek_x.public_key().public_bytes_raw()
    try:
        ss_x = ek_x.exchange(x25519.X25519PublicKey.from_public_bytes(pk_x))
    except ValueError as exc:  # low-order point: all-zero shared secret
        raise InvalidKeyError("This public key is not valid.") from exc
    return _combine(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def decapsulate(seed: bytes, ct: bytes) -> bytes:
    """Recover the shared secret from ``ct`` with the private key ``seed``.

    ML-KEM never reports failure (it returns a pseudo-random secret for a
    ciphertext made for another key), so callers must check the result,
    for example by authenticating something with it.
    """
    _require()
    from cryptography.hazmat.primitives.asymmetric import x25519

    if len(ct) != CIPHERTEXT_SIZE:
        raise CorruptedFileError("The file header is damaged (bad key capsule).")
    sk_m, sk_x, pk_x = _expand(seed)
    ct_m, ct_x = ct[:_MLKEM_CT], ct[_MLKEM_CT:]
    ss_m = sk_m.decapsulate(ct_m)
    try:
        ss_x = sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
    except ValueError as exc:
        raise CorruptedFileError("The file header is damaged (bad key capsule).") from exc
    return _combine(ss_m, ss_x, ct_x, pk_x)
