"""SPAKE2 as in RFC 9382, suite SPAKE2-P256-SHA256-HKDF-HMAC.

The same exchange as web/src/rooms/spake2.js (@noble/curves) and the Android
app (Bouncy Castle). Point arithmetic is PyCryptodome's, whose scalar
multiplication takes the same time for any scalar of the curve's size and is
blinded; hashing, HKDF and HMAC are the cryptography package and the standard
library. The RFC's test vector is in tests/test_rooms.py.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from dataclasses import dataclass

from Cryptodome.PublicKey import ECC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ID_HOST = b"sfe-room host"
ID_GUEST = b"sfe-room guest"
AAD = b"sfe-room v1"
POINT_BYTES = 65

_CURVE = "p256"
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _point(sec1: bytes) -> ECC.EccPoint:
    """A P-256 point from its SEC1 encoding. PyCryptodome checks it is on the curve."""
    return ECC.import_key(sec1, curve_name=_CURVE).pointQ


_G = ECC.EccPoint(
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    _CURVE,
)
# RFC 9382 section 6.
_M = _point(bytes.fromhex("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"))
_N = _point(bytes.fromhex("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"))


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    # An empty salt is the same as no salt (RFC 5869: a string of zeros).
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt or None, info=info).derive(ikm)


def _encode(p: ECC.EccPoint) -> bytes:
    x, y = p.xy
    return b"\x04" + int(x).to_bytes(32, "big") + int(y).to_bytes(32, "big")


def password_scalar(code: str) -> int:
    """The scalar w for a room code. 48 bytes of HKDF output keep the reduction unbiased."""
    w = int.from_bytes(hkdf(code.encode(), b"", AAD + b" password", 48), "big") % ORDER
    return w or 1


def _random_scalar() -> int:
    return 1 + secrets.randbelow(ORDER - 1)


@dataclass(frozen=True)
class State:
    side: str  # "A" (the room's host) or "B" (the guest)
    w: int
    x: int
    message: bytes


@dataclass(frozen=True)
class Result:
    Ke: bytes  # noqa: N815 (the RFC's names)
    TT: bytes  # noqa: N815
    K: bytes  # noqa: N815
    Ka: bytes  # noqa: N815
    KcA: bytes  # noqa: N815
    KcB: bytes  # noqa: N815
    confirm: bytes  # our confirmation MAC, to send
    expect: bytes  # the MAC the other side must send


def start(side: str, w: int, x: int | None = None) -> State:
    """Begin the exchange. Send ``State.message`` (65 bytes)."""
    if side not in ("A", "B"):
        raise ValueError("side must be A or B")
    x = _random_scalar() if x is None else x
    t = _M if side == "A" else _N
    return State(side, w, x, _encode(t * w + _G * x))


def finish(state: State, peer_msg: bytes, id_a: bytes = ID_HOST, id_b: bytes = ID_GUEST, aad: bytes = AAD) -> Result:
    """Finish with the other side's message. Raises ValueError if it is not a valid point."""
    if len(peer_msg) != POINT_BYTES or peer_msg[0] != 4:
        raise ValueError("bad key exchange message")
    try:
        peer = _point(bytes(peer_msg))
    except (ValueError, TypeError) as e:
        raise ValueError("bad key exchange message") from e
    if peer.is_point_at_infinity():
        raise ValueError("bad key exchange message")
    u = _N if state.side == "A" else _M
    k = (peer + (-(u * state.w))) * state.x
    if k.is_point_at_infinity():
        raise ValueError("bad key exchange message")
    k_bytes = _encode(k)
    p_a, p_b = (state.message, bytes(peer_msg)) if state.side == "A" else (bytes(peer_msg), state.message)
    tt = b"".join(
        struct.pack("<Q", len(part)) + part for part in (id_a, id_b, p_a, p_b, k_bytes, state.w.to_bytes(32, "big"))
    )
    digest = hashlib.sha256(tt).digest()
    ke, ka = digest[:16], digest[16:]
    kc = hkdf(ka, b"", b"ConfirmationKeys" + aad, 32)
    kc_a, kc_b = kc[:16], kc[16:]
    c_a = hmac.new(kc_a, tt, hashlib.sha256).digest()
    c_b = hmac.new(kc_b, tt, hashlib.sha256).digest()
    mine, theirs = (c_a, c_b) if state.side == "A" else (c_b, c_a)
    return Result(Ke=ke, TT=tt, K=k_bytes, Ka=ka, KcA=kc_a, KcB=kc_b, confirm=mine, expect=theirs)


def traffic_keys(ke: bytes, tt: bytes) -> tuple[bytes, bytes]:
    """The two AES-256-GCM keys used after the exchange: host→guest, guest→host."""
    salt = hashlib.sha256(tt).digest()
    return hkdf(ke, salt, AAD + b" host->guest", 32), hkdf(ke, salt, AAD + b" guest->host", 32)


def same(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)
