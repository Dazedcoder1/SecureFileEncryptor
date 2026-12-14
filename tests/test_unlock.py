"""Unlock copies (passkey / security key). Checked against RFC 5869 and the shared vectors."""

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from sfe.core import keys, pq, unlock
from sfe.core.errors import InvalidKeyError, WrongPasswordError

DATA = json.loads((Path(__file__).parent / "data" / "unlock.json").read_text())
KEY_ID = "0123456789abcdef0123"


@pytest.mark.parametrize("case", DATA["hkdf_rfc5869"], ids=lambda c: c["case"])
def test_hkdf_rfc5869(case):
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=case["length"],
        salt=bytes.fromhex(case["salt"]) or None,
        info=bytes.fromhex(case["info"]),
    ).derive(bytes.fromhex(case["ikm"]))
    assert okm.hex() == case["okm"]


@pytest.mark.parametrize("vec", DATA["vectors"], ids=lambda v: v["kind"])
def test_shared_vectors(vec):
    assert unlock.prf_input(vec["key_id"]).hex() == vec["prf_input"]
    copy = unlock.seal(
        bytes.fromhex(vec["output"]),
        bytes.fromhex(vec["seed"]),
        vec["key_id"],
        bytes.fromhex(vec["credential"]),
        vec["kind"],
        salt=bytes.fromhex(vec["salt"]),
        nonce=bytes.fromhex(vec["nonce"]),
    )
    assert copy.sealed.hex() == vec["copy"]
    assert unlock.open_seed(copy, bytes.fromhex(vec["output"])).hex() == vec["seed"]


def _copy(output=b"\x11" * 32, seed=b"\x22" * 32, credential=b"cred-1"):
    return unlock.seal(output, seed, KEY_ID, credential, unlock.PASSKEY)


def test_round_trip_and_random_salt_nonce():
    a, b = _copy(), _copy()
    assert a.salt != b.salt and a.nonce != b.nonce and a.sealed != b.sealed
    assert unlock.open_seed(a, b"\x11" * 32) == b"\x22" * 32


def test_wrong_authenticator_is_refused():
    with pytest.raises(WrongPasswordError, match="doesn't unlock"):
        unlock.open_seed(_copy(), b"\x12" * 32)


@pytest.mark.parametrize("field", ["credential", "key_id", "salt", "nonce"])
def test_tampering_is_refused(field):
    data = _copy().to_json()
    if field == "credential":
        data["credential"] = "Y3JlZC0y"  # "cred-2"
    elif field == "key_id":
        data["key"] = "f" * 20
    else:
        raw = bytearray(unlock._unb64(data[field]))
        raw[0] ^= 1
        data[field] = unlock._b64(bytes(raw))
    with pytest.raises(WrongPasswordError):
        unlock.open_seed(unlock.UnlockCopy.from_json(data), b"\x11" * 32)


def test_json_round_trip():
    copy = _copy()
    data = json.loads(json.dumps(copy.to_json()))
    assert data["v"] == 1 and data["kind"] == "passkey" and data["key"] == KEY_ID
    assert "=" not in data["copy"]
    assert unlock.UnlockCopy.from_json(data) == copy


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "password"},
        {"key": "ABC"},
        {"salt": "AAAA"},
        {"nonce": "AAAA"},
        {"copy": "AAAA"},
        {"credential": ""},
        {"credential": 5},
        {"salt": "!!!"},
    ],
)
def test_damaged_json_is_refused(change):
    data = {**_copy().to_json(), **change}
    with pytest.raises(InvalidKeyError):
        unlock.UnlockCopy.from_json(data)


def test_newer_version_and_garbage():
    with pytest.raises(InvalidKeyError, match="newer version"):
        unlock.UnlockCopy.from_json({**_copy().to_json(), "v": 2})
    with pytest.raises(InvalidKeyError, match="damaged"):
        unlock.UnlockCopy.from_json([1, 2])
    with pytest.raises(InvalidKeyError, match="damaged"):
        unlock.UnlockCopy.from_json({"v": 1})


def test_bad_inputs():
    with pytest.raises(InvalidKeyError):
        unlock.prf_input("ABCDEF")
    with pytest.raises(InvalidKeyError, match="wrong length"):
        unlock.seal(b"\x11" * 16, b"\x22" * 32, KEY_ID, b"c", unlock.PASSKEY)
    with pytest.raises(ValueError):
        unlock.seal(b"\x11" * 32, b"\x22" * 32, KEY_ID, b"c", "password")
    with pytest.raises(ValueError):
        unlock.seal(b"\x11" * 32, b"\x22" * 31, KEY_ID, b"c", unlock.PASSKEY)
    with pytest.raises(ValueError):
        unlock.seal(b"\x11" * 32, b"\x22" * 32, KEY_ID, b"", unlock.PASSKEY)


@pytest.mark.skipif(not pq.available(), reason="ML-KEM needs cryptography >= 48")
def test_open_key_matches_key_file():
    key = keys.PrivateKey.generate("Laptop")
    info = keys.read_key_file_info(key.seal(b"a passphrase here"))
    output = b"\x33" * 32
    copy = unlock.seal(output, key.seed, info.public.id, b"cred", unlock.SECURITY_KEY)
    opened = unlock.open_key(copy, output, info)
    assert opened.seed == key.seed and opened.name == "Laptop" and opened.public == key.public

    other = keys.read_key_file_info(keys.PrivateKey.generate("Other").seal(b"a passphrase here"))
    with pytest.raises(InvalidKeyError, match="another key"):
        unlock.open_key(copy, output, other)
    # Right id but a seed that isn't this key's.
    wrong = unlock.seal(output, b"\x44" * 32, info.public.id, b"cred", unlock.SECURITY_KEY)
    with pytest.raises(InvalidKeyError, match="another key"):
        unlock.open_key(wrong, output, info)
