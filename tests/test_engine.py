import json
import os
from pathlib import Path

import pytest

from sfe.core import engine
from sfe.core.errors import (
    CorruptedFileError,
    CryptoError,
    InvalidFileFormatError,
    OperationCancelledError,
    UnsupportedVersionError,
    WrongPasswordError,
)
from sfe.core.format import HEADER_SIZE, MIN_CHUNK_SIZE

CHUNK = MIN_CHUNK_SIZE  # small chunks so tests cover many segments quickly


def roundtrip(tmp_path: Path, data: bytes, params, password, name="data.bin") -> Path:
    src = tmp_path / name
    src.write_bytes(data)
    enc = tmp_path / (name + ".sfep")
    engine.encrypt_file(src, enc, password, params=params, chunk_size=CHUNK)
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    result = engine.decrypt(enc, out, password)
    assert result.destination.read_bytes() == data
    assert result.destination.name == name
    return enc


@pytest.mark.parametrize("size", [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 17])
def test_file_roundtrip_sizes(tmp_path, fast_params, password, size):
    roundtrip(tmp_path, os.urandom(size), fast_params, password)


def test_unicode_name_roundtrip(tmp_path, fast_params, password):
    roundtrip(tmp_path, b"hello", fast_params, password, name="résumé 2026 ✓.txt")


def test_ciphertext_reveals_no_name_or_content(tmp_path, fast_params, password):
    data = b"TOP-SECRET-CONTENT " * 100
    enc = roundtrip(tmp_path, data, fast_params, password, name="very-secret-name.txt")
    blob = enc.read_bytes()
    assert b"very-secret-name" not in blob
    assert b"TOP-SECRET" not in blob
    import hashlib

    assert hashlib.sha256(data).digest() not in blob  # v1 leaked this


def test_same_input_encrypts_differently(tmp_path, fast_params, password):
    src = tmp_path / "a.txt"
    src.write_bytes(b"same")
    engine.encrypt_file(src, tmp_path / "1.sfep", password, params=fast_params)
    engine.encrypt_file(src, tmp_path / "2.sfep", password, params=fast_params)
    assert (tmp_path / "1.sfep").read_bytes() != (tmp_path / "2.sfep").read_bytes()


def test_mtime_preserved(tmp_path, fast_params, password):
    src = tmp_path / "a.txt"
    src.write_bytes(b"x")
    os.utime(src, (1_600_000_000, 1_600_000_000))
    engine.encrypt_file(src, tmp_path / "a.sfep", password, params=fast_params)
    out = tmp_path / "out"
    res = engine.decrypt(tmp_path / "a.sfep", out, password)
    assert int(res.destination.stat().st_mtime) == 1_600_000_000


def test_wrong_password(tmp_path, fast_params, password):
    enc = roundtrip(tmp_path, b"abc", fast_params, password)
    out = tmp_path / "wrong"
    with pytest.raises(WrongPasswordError):
        engine.decrypt(enc, out, b"not the password")
    assert not out.exists() or not any(out.iterdir())


@pytest.mark.parametrize("offset", [5, 10, 30, 45, HEADER_SIZE - 1])
def test_header_tamper_detected(tmp_path, fast_params, password, offset):
    enc = roundtrip(tmp_path, os.urandom(10_000), fast_params, password)
    blob = bytearray(enc.read_bytes())
    blob[offset] ^= 0x01
    enc.write_bytes(bytes(blob))
    with pytest.raises((WrongPasswordError, CorruptedFileError, InvalidFileFormatError, UnsupportedVersionError)):
        engine.decrypt(enc, tmp_path / "o2", password)


def test_body_tamper_detected_and_nothing_written(tmp_path, fast_params, password):
    enc = roundtrip(tmp_path, os.urandom(3 * CHUNK), fast_params, password)
    blob = bytearray(enc.read_bytes())
    blob[-50] ^= 0xFF
    enc.write_bytes(bytes(blob))
    out = tmp_path / "o3"
    with pytest.raises(CorruptedFileError):
        engine.decrypt(enc, out, password)
    assert list(out.iterdir()) == []  # no partial file, no temp file


@pytest.mark.parametrize("cut", [1, 16, 20, CHUNK + 20])
def test_truncation_detected(tmp_path, fast_params, password, cut):
    enc = roundtrip(tmp_path, os.urandom(3 * CHUNK + 5), fast_params, password)
    blob = enc.read_bytes()
    enc.write_bytes(blob[:-cut])
    with pytest.raises(CorruptedFileError):
        engine.decrypt(enc, tmp_path / "o4", password)


def test_truncation_at_segment_boundary_detected(tmp_path, fast_params, password):
    """Dropping whole trailing segments must fail (the final flag is missing)."""
    enc = roundtrip(tmp_path, os.urandom(3 * CHUNK), fast_params, password)
    blob = enc.read_bytes()
    # Walk the segments to find the start of the last one.
    pos, starts = HEADER_SIZE, []
    while pos < len(blob):
        starts.append(pos)
        pos += 4 + int.from_bytes(blob[pos : pos + 4], "big")
    assert pos == len(blob) and len(starts) >= 3
    enc.write_bytes(blob[: starts[-1]])
    with pytest.raises(CorruptedFileError):
        engine.decrypt(enc, tmp_path / "o5", password)


def test_appended_data_detected(tmp_path, fast_params, password):
    enc = roundtrip(tmp_path, os.urandom(CHUNK * 2), fast_params, password)
    with enc.open("ab") as fh:
        fh.write(b"\x00\x00\x00\x20" + os.urandom(32))
    with pytest.raises(CorruptedFileError):
        engine.decrypt(enc, tmp_path / "o6", password)


def test_segment_swap_detected(tmp_path, fast_params, password):
    enc = roundtrip(tmp_path, os.urandom(4 * CHUNK), fast_params, password)
    blob = enc.read_bytes()
    pos, segs = HEADER_SIZE, []
    while pos < len(blob):
        n = 4 + int.from_bytes(blob[pos : pos + 4], "big")
        segs.append(blob[pos : pos + n])
        pos += n
    segs[1], segs[2] = segs[2], segs[1]
    enc.write_bytes(blob[:HEADER_SIZE] + b"".join(segs))
    with pytest.raises(CorruptedFileError):
        engine.decrypt(enc, tmp_path / "o7", password)


def test_not_an_encrypted_file(tmp_path, password):
    p = tmp_path / "plain.txt"
    p.write_text("hello world, not encrypted")
    assert not engine.is_encrypted_file(p)
    with pytest.raises(InvalidFileFormatError):
        engine.decrypt(p, tmp_path, password)


def test_future_version_rejected(tmp_path, fast_params, password):
    enc = roundtrip(tmp_path, b"x", fast_params, password)
    blob = bytearray(enc.read_bytes())
    blob[4] = 9
    enc.write_bytes(bytes(blob))
    with pytest.raises(UnsupportedVersionError):
        engine.decrypt(enc, tmp_path / "o8", password)


def test_existing_output_kept_unless_overwrite(tmp_path, fast_params, password):
    enc = roundtrip(tmp_path, b"new", fast_params, password)
    out = tmp_path / "out"
    (out / "data (1).bin").unlink(missing_ok=True)
    res = engine.decrypt(enc, out, password)  # out/data.bin already exists from roundtrip
    assert res.destination.name == "data (1).bin"
    res2 = engine.decrypt(enc, out, password, overwrite=True)
    assert res2.destination.name == "data.bin"


def test_cancel_removes_partial_output(tmp_path, fast_params, password):
    src = tmp_path / "big.bin"
    src.write_bytes(os.urandom(20 * CHUNK))
    calls = {"n": 0}

    def cancel():
        calls["n"] += 1
        return calls["n"] > 3

    with pytest.raises(OperationCancelledError):
        engine.encrypt_file(src, tmp_path / "big.sfep", password, params=fast_params, chunk_size=CHUNK, cancel=cancel)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["big.bin"]


def test_refuses_to_overwrite_source(tmp_path, fast_params, password):
    src = tmp_path / "a.txt"
    src.write_bytes(b"x")
    with pytest.raises(CryptoError):
        engine.encrypt_file(src, src, password, params=fast_params)
    assert src.read_bytes() == b"x"


def test_progress_reaches_total(tmp_path, fast_params, password):
    src = tmp_path / "a.bin"
    src.write_bytes(os.urandom(5 * CHUNK))
    seen = []
    engine.encrypt_file(
        src,
        tmp_path / "a.sfep",
        password,
        params=fast_params,
        chunk_size=CHUNK,
        progress=lambda d, t: seen.append((d, t)),
    )
    assert seen[-1][0] == seen[-1][1] == 5 * CHUNK
    assert [d for d, _ in seen] == sorted(d for d, _ in seen)


# ------------------------------------------------------------------ folders
def make_tree(root: Path) -> None:
    (root / "sub" / "deeper").mkdir(parents=True)
    (root / "empty-dir").mkdir()
    (root / "a.txt").write_text("alpha")
    (root / "sub" / "b.bin").write_bytes(os.urandom(3 * CHUNK + 1))
    (root / "sub" / "deeper" / "ünïcødé.md").write_text("ok")
    (root / "zero").write_bytes(b"")


def tree(root: Path) -> dict:
    return {str(p.relative_to(root)): (p.read_bytes() if p.is_file() else None) for p in sorted(root.rglob("*"))}


def test_folder_roundtrip(tmp_path, fast_params, password):
    src = tmp_path / "My Folder"
    make_tree(src)
    enc = tmp_path / "My Folder.sfep"
    res = engine.encrypt_folder(src, enc, password, params=fast_params, chunk_size=CHUNK)
    assert res.kind == engine.KIND_FOLDER
    assert b"deeper" not in enc.read_bytes()
    out = tmp_path / "out"
    dec = engine.decrypt(enc, out, password)
    assert dec.destination == out / "My Folder"
    assert tree(dec.destination) == tree(src)
    assert [p.name for p in out.iterdir()] == ["My Folder"]  # no temp folder left behind


def test_folder_symlinks_skipped(tmp_path, fast_params, password):
    src = tmp_path / "f"
    src.mkdir()
    (src / "real.txt").write_text("r")
    secret = tmp_path / "outside.txt"
    secret.write_text("must not be pulled in")
    try:
        (src / "link.txt").symlink_to(secret)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    engine.encrypt_folder(src, tmp_path / "f.sfep", password, params=fast_params)
    dec = engine.decrypt(tmp_path / "f.sfep", tmp_path / "out", password)
    assert sorted(p.name for p in dec.destination.iterdir()) == ["real.txt"]


def test_folder_output_inside_source_rejected(tmp_path, fast_params, password):
    src = tmp_path / "f"
    src.mkdir()
    with pytest.raises(CryptoError):
        engine.encrypt_folder(src, src / "f.sfep", password, params=fast_params)


def test_folder_tamper_leaves_nothing(tmp_path, fast_params, password):
    src = tmp_path / "f"
    make_tree(src)
    enc = tmp_path / "f.sfep"
    engine.encrypt_folder(src, enc, password, params=fast_params, chunk_size=CHUNK)
    blob = bytearray(enc.read_bytes())
    blob[-30] ^= 1
    enc.write_bytes(bytes(blob))
    out = tmp_path / "out"
    with pytest.raises(CorruptedFileError):
        engine.decrypt(enc, out, password)
    assert list(out.iterdir()) == []


def test_folder_twice_does_not_merge(tmp_path, fast_params, password):
    src = tmp_path / "f"
    make_tree(src)
    enc = tmp_path / "f.sfep"
    engine.encrypt_folder(src, enc, password, params=fast_params)
    out = tmp_path / "out"
    a = engine.decrypt(enc, out, password)
    b = engine.decrypt(enc, out, password)
    assert a.destination.name == "f" and b.destination.name == "f (1)"


# --------------------------------------------------------- crafted metadata
def craft(tmp_path, fast_params, password, meta: dict, payload: bytes = b"data") -> Path:
    enc = tmp_path / "crafted.sfep"

    def body(writer):
        writer.write(payload)

    engine._encrypt(enc, password, None, fast_params, CHUNK, meta, body, len(payload), None, None)
    return enc


@pytest.mark.parametrize("name", ["../../escape.txt", "/etc/passwd", "..\\..\\win.txt", "..", "", "CON"])
def test_metadata_name_cannot_escape(tmp_path, fast_params, password, name):
    enc = craft(tmp_path, fast_params, password, {"kind": "file", "name": name})
    out = tmp_path / "out"
    res = engine.decrypt(enc, out, password)
    assert res.destination.parent == out
    assert res.destination.read_bytes() == b"data"


def test_bad_metadata_rejected(tmp_path, fast_params, password):
    enc = craft(tmp_path, fast_params, password, {"kind": "something-else"})
    with pytest.raises(CorruptedFileError):
        engine.decrypt(enc, tmp_path / "out", password)


def test_inspect(tmp_path, fast_params, password):
    enc = roundtrip(tmp_path, b"x", fast_params, password)
    info = engine.inspect(enc)
    assert info.format_version == 2
    assert info.kdf.startswith(fast_params.name)
    assert json.dumps(str(info))  # printable
