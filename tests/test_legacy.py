"""Files made by version 1.x must keep opening."""

import hashlib
import os
import struct

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from sfe.core import engine
from sfe.core.errors import CorruptedFileError, WrongPasswordError


def write_v1(path, data: bytes, password: bytes, iterations=1000, chunk=4 * 1024 * 1024):
    """Re-implementation of the 1.0 writer (crypto/aes_engine.py at v1.0.0)."""
    salt, prefix = os.urandom(16), os.urandom(4)
    material = PBKDF2HMAC(algorithm=hashes.SHA256(), length=48, salt=salt, iterations=iterations).derive(password)
    key, kcv = material[:32], material[32:]
    header = struct.pack(
        ">4sBI16s4sQ16s32s", b"SFEP", 1, iterations, salt, prefix, len(data), kcv, hashlib.sha256(data).digest()
    )
    aead = AESGCM(key)
    with open(path, "wb") as fh:
        fh.write(header)
        for i, start in enumerate(range(0, len(data), chunk)):
            ct = aead.encrypt(prefix + i.to_bytes(8, "big"), data[start : start + chunk], header)
            fh.write(struct.pack(">I", len(ct)) + ct)


@pytest.mark.parametrize("size", [0, 10, 5 * 1024 * 1024])
def test_v1_decrypts(tmp_path, password, size):
    data = os.urandom(size)
    enc = tmp_path / "report.pdf.sfep"
    write_v1(enc, data, password)
    res = engine.decrypt(enc, tmp_path / "out", password)
    assert res.format_version == 1
    assert res.destination.name == "report.pdf"
    assert res.destination.read_bytes() == data


def test_v1_wrong_password(tmp_path, password):
    enc = tmp_path / "a.sfep"
    write_v1(enc, b"abc", password)
    with pytest.raises(WrongPasswordError):
        engine.decrypt(enc, tmp_path / "out", b"nope nope")


def test_v1_tamper(tmp_path, password):
    enc = tmp_path / "a.sfep"
    write_v1(enc, b"abc" * 100, password)
    blob = bytearray(enc.read_bytes())
    blob[-3] ^= 1
    enc.write_bytes(bytes(blob))
    with pytest.raises(CorruptedFileError):
        engine.decrypt(enc, tmp_path / "out", password)
    assert not any((tmp_path / "out").iterdir())


def test_v1_inspect(tmp_path, password):
    enc = tmp_path / "a.sfep"
    write_v1(enc, b"abc", password, iterations=1234)
    info = engine.inspect(enc)
    assert info.format_version == 1 and "1,234" in info.kdf
