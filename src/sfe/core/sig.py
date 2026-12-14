"""Hybrid post-quantum signatures: Composite ML-DSA, MLDSA65-Ed25519-SHA512.

The two signatures are combined exactly as RFC 10073 (Composite ML-DSA)
says for MLDSA65-Ed25519-SHA512, and checked against its test vectors:

* ML-DSA-65 (FIPS 204, post-quantum) and
* Ed25519 (RFC 8032, classic)

both sign the same message representative::

    M' = "CompositeAlgorithmSignatures2025" || label || len(ctx) || ctx || SHA-512(M)

with ML-DSA's own context set to the label. A signature counts only if
**both** halves verify. Both primitives come from ``cryptography``.

The signing key is not a separate key: it is derived from the same
32-byte seed as the X-Wing encryption key (see ``docs/FORMAT.md``)::

    s       = SHAKE256("SFE signing key v1" || seed, 64)
    ML-DSA  = KeyGen_internal(xi = s[0:32])
    Ed25519 = private key s[32:64]

Sizes: public key 1984 bytes (1952 + 32), signature 3373 bytes (3309 + 64).
"""

from __future__ import annotations

import hashlib
from functools import lru_cache

from sfe.core.errors import CryptoError, InvalidKeyError

PUBLIC_KEY_SIZE = 1984
SIGNATURE_SIZE = 3373

_MLDSA_PK = 1952
_MLDSA_SIG = 3309
_PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"
_DERIVE = b"SFE signing key v1"


class SigningUnavailableError(CryptoError):
    """This installation's cryptography/OpenSSL has no ML-DSA."""


@lru_cache(maxsize=1)
def available() -> bool:
    """True if ML-DSA-65 works here (cryptography 47 or newer with its own OpenSSL)."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa

        mldsa.MLDSA65PrivateKey.from_seed_bytes(b"\0" * 32)
        return True
    except Exception:  # noqa: BLE001 - ImportError or UnsupportedAlgorithm
        return False


def _require() -> None:
    if not available():
        raise SigningUnavailableError(
            "Signing needs ML-DSA, which this installation does not support. "
            "Install the official build of the app, or update the 'cryptography' package to version 48 or newer."
        )


def message_representative(message: bytes, ctx: bytes = b"") -> bytes:
    """M' from RFC 10073: what both component algorithms sign."""
    if len(ctx) > 255:
        raise ValueError("context too long")
    return _PREFIX + LABEL + bytes([len(ctx)]) + ctx + hashlib.sha512(message).digest()


def composite_private_keys(mldsa_seed: bytes, ed25519_private: bytes):
    """The two component private keys from their raw forms (RFC 10073's 64-byte sk)."""
    _require()
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

    return mldsa.MLDSA65PrivateKey.from_seed_bytes(mldsa_seed), ed25519.Ed25519PrivateKey.from_private_bytes(
        ed25519_private
    )


def composite_sign(mldsa_seed: bytes, ed25519_private: bytes, message: bytes, ctx: bytes = b"") -> bytes:
    ml, ed = composite_private_keys(mldsa_seed, ed25519_private)
    rep = message_representative(message, ctx)
    return ml.sign(rep, context=LABEL) + ed.sign(rep)


def composite_public_key(mldsa_seed: bytes, ed25519_private: bytes) -> bytes:
    from cryptography.hazmat.primitives import serialization

    raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ml, ed = composite_private_keys(mldsa_seed, ed25519_private)
    return ml.public_key().public_bytes(*raw) + ed.public_key().public_bytes(*raw)


def _components(public_key: bytes):
    _require()
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

    if len(public_key) != PUBLIC_KEY_SIZE:
        raise InvalidKeyError("This signing key has the wrong length.")
    try:
        return (
            mldsa.MLDSA65PublicKey.from_public_bytes(public_key[:_MLDSA_PK]),
            ed25519.Ed25519PublicKey.from_public_bytes(public_key[_MLDSA_PK:]),
        )
    except ValueError as exc:
        raise InvalidKeyError("This signing key is damaged.") from exc


def check_public_key(public_key: bytes) -> None:
    """Raise InvalidKeyError unless both halves of the signing key are well formed."""
    _components(public_key)


def verify(public_key: bytes, message: bytes, signature: bytes, ctx: bytes = b"") -> bool:
    """True only if both the ML-DSA-65 and the Ed25519 signature are valid."""
    from cryptography.exceptions import InvalidSignature

    ml, ed = _components(public_key)
    if len(signature) != SIGNATURE_SIZE:
        return False
    rep = message_representative(message, ctx)
    try:
        ml.verify(signature[:_MLDSA_SIG], rep, context=LABEL)
        ed.verify(signature[_MLDSA_SIG:], rep)
    except InvalidSignature:
        return False
    return True


# ------------------------------------------------------------- from a key seed
def _derive(seed: bytes) -> tuple[bytes, bytes]:
    if len(seed) != 32:
        raise InvalidKeyError("A private key seed must be 32 bytes.")
    s = hashlib.shake_256(_DERIVE + seed).digest(64)
    return s[:32], s[32:]


def public_key(seed: bytes) -> bytes:
    """The 1984-byte signing public key that belongs to a private key seed."""
    return composite_public_key(*_derive(seed))


def sign(seed: bytes, message: bytes) -> bytes:
    """Sign ``message`` (empty context) with the signing key derived from ``seed``."""
    return composite_sign(*_derive(seed), message)
