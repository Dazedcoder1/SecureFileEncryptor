"""X-Wing (ML-KEM-768 + X25519) against the draft's published test vectors."""

import json
from pathlib import Path

import pytest

from sfe.core import pq
from sfe.core.errors import CorruptedFileError, InvalidKeyError

pytestmark = pytest.mark.skipif(not pq.available(), reason="ML-KEM needs cryptography >= 48")

# From draft-connolly-cfrg-xwing-kem (spec/test-vectors.json in the draft's repository).
VECTORS = json.loads((Path(__file__).parent / "data" / "xwing-test-vectors.json").read_text())


@pytest.mark.parametrize("vector", VECTORS, ids=[f"vector{i}" for i in range(len(VECTORS))])
def test_known_answers(vector):
    seed = bytes.fromhex(vector["sk"])
    assert pq.public_key(seed) == bytes.fromhex(vector["pk"])
    assert pq.decapsulate(seed, bytes.fromhex(vector["ct"])) == bytes.fromhex(vector["ss"])


def test_sizes_and_round_trip():
    seed = pq.generate_seed()
    pk = pq.public_key(seed)
    assert len(seed) == pq.SEED_SIZE and len(pk) == pq.PUBLIC_KEY_SIZE
    shared, ct = pq.encapsulate(pk)
    assert len(ct) == pq.CIPHERTEXT_SIZE and len(shared) == pq.SHARED_SECRET_SIZE
    assert pq.decapsulate(seed, ct) == shared


def test_encapsulation_is_randomised():
    pk = pq.public_key(pq.generate_seed())
    (s1, c1), (s2, c2) = pq.encapsulate(pk), pq.encapsulate(pk)
    assert s1 != s2 and c1 != c2


def test_other_key_gets_unrelated_secret():
    shared, ct = pq.encapsulate(pq.public_key(pq.generate_seed()))
    assert pq.decapsulate(pq.generate_seed(), ct) != shared


@pytest.mark.parametrize("part", ["mlkem", "x25519"])
def test_each_half_matters(part):
    """Changing either half of the capsule changes the secret: both algorithms protect it."""
    seed = pq.generate_seed()
    shared, ct = pq.encapsulate(pq.public_key(seed))
    i = 10 if part == "mlkem" else 1100
    bad = ct[:i] + bytes([ct[i] ^ 1]) + ct[i + 1 :]
    assert pq.decapsulate(seed, bad) != shared


def test_bad_inputs():
    with pytest.raises(InvalidKeyError):
        pq.encapsulate(b"\0" * 100)
    with pytest.raises(InvalidKeyError):
        pq.check_public_key(b"\xff" * pq.PUBLIC_KEY_SIZE)  # ML-KEM coefficients out of range
    with pytest.raises(CorruptedFileError):
        pq.decapsulate(pq.generate_seed(), b"\0" * 10)
    pk = pq.public_key(pq.generate_seed())
    with pytest.raises(InvalidKeyError):
        pq.encapsulate(pk[:1184] + b"\0" * 32)  # low-order X25519 point
