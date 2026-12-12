import pytest

from sfe.core import engine, kdf
from sfe.core.errors import InvalidFileFormatError
from sfe.core.kdf import KDF_ARGON2ID, KDF_SCRYPT, KdfParams, SecurityLevel


def test_defaults_are_strong():
    for level in SecurityLevel:
        p = kdf.default_params(level)
        p.validate()
        assert p.memory_bytes >= 64 * 1024 * 1024


def test_high_is_harder_than_standard():
    assert kdf.default_params("high").memory_bytes > kdf.default_params("standard").memory_bytes


@pytest.mark.parametrize(
    "params",
    [
        KdfParams(KDF_ARGON2ID, 0, 65536, 4),
        KdfParams(KDF_ARGON2ID, 3, 4 * 1024 * 1024, 4),  # 4 GiB: denial of service
        KdfParams(KDF_ARGON2ID, 3, 65536, 0),
        KdfParams(KDF_SCRYPT, 30, 8, 1),
        KdfParams(99, 1, 1, 1),
    ],
)
def test_crafted_params_rejected(params):
    with pytest.raises(InvalidFileFormatError):
        params.validate()


def test_scrypt_fallback_roundtrip(tmp_path, password):
    params = KdfParams(KDF_SCRYPT, 14, 8, 1)
    src = tmp_path / "a.txt"
    src.write_text("scrypt")
    engine.encrypt_file(src, tmp_path / "a.sfep", password, params=params)
    assert "scrypt" in engine.inspect(tmp_path / "a.sfep").kdf
    assert engine.decrypt(tmp_path / "a.sfep", tmp_path / "o", password).destination.read_text() == "scrypt"


def test_default_falls_back_to_scrypt(monkeypatch):
    monkeypatch.setattr(kdf, "argon2_available", lambda: False)
    assert kdf.default_params().kdf_id == KDF_SCRYPT


def test_subkeys_differ():
    enc, commit = kdf.split_master_key(b"\x01" * 32)
    assert enc != commit and len(enc) == len(commit) == 32
