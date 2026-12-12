"""Public-key (format v3) encryption, and that older password files still open."""

import shutil
from pathlib import Path

import pytest

from sfe.core import engine, jobs, keys, pq
from sfe.core.errors import (
    CorruptedFileError,
    CryptoError,
    InvalidFileFormatError,
    NotARecipientError,
    WrongModeError,
    WrongPasswordError,
)
from sfe.core.format import CAPSULE_SIZE, MAX_RECIPIENTS, RECIPIENT_SIZE, V3_PRELUDE_SIZE

DATA = Path(__file__).parent / "data"
FIXTURE_PASSWORD = b"correct horse battery staple"
needs_pq = pytest.mark.skipif(not pq.available(), reason="ML-KEM needs cryptography >= 48")
CHUNK = 4096


@pytest.fixture(scope="module")
def people():
    return {name: keys.PrivateKey.generate(name) for name in ("alice", "bob", "carol", "eve")}


def _encrypt(tmp_path, recipients, data=b"post-quantum hello " * 700, name="msg.bin"):
    src = tmp_path / name
    src.write_bytes(data)
    dst = tmp_path / f"{name}.sfep"
    engine.encrypt_file(src, dst, recipients=[k.public for k in recipients], chunk_size=CHUNK)
    return src, dst


# ------------------------------------------------------------------- old files
@pytest.mark.parametrize("name", ["v2-file-scrypt.sfep", "v2-file-argon2id.sfep"])
def test_v2_password_files_still_open(tmp_path, name):
    if "argon2" in name:
        from sfe.core.kdf import argon2_available

        if not argon2_available():
            pytest.skip("Argon2id unavailable")
    result = engine.decrypt(DATA / name, tmp_path, FIXTURE_PASSWORD)
    assert result.format_version == 2
    assert result.destination.read_text() == "A version 2 file made by Secure File Encryptor Pro 2.0.0.\n"
    with pytest.raises(WrongPasswordError):
        engine.decrypt(DATA / name, tmp_path / "x", b"wrong password")


def test_v2_folder_still_opens(tmp_path):
    result = engine.decrypt(DATA / "v2-folder-scrypt.sfep", tmp_path, FIXTURE_PASSWORD)
    assert (result.destination / "2026" / "note.txt").read_text() == "Version 2 folder fixture.\n"
    assert (result.destination / "empty").is_dir()


def test_password_files_are_still_written_as_v2(tmp_path, password, fast_params):
    src = tmp_path / "a.txt"
    src.write_text("x")
    engine.encrypt_file(src, tmp_path / "a.sfep", password, params=fast_params)
    assert (tmp_path / "a.sfep").read_bytes()[4] == 2
    assert engine.file_mode(tmp_path / "a.sfep") == engine.MODE_PASSWORD


# --------------------------------------------------------------- known answer
@needs_pq
def test_v3_fixture_opens_for_each_recipient(tmp_path):
    for i, seed in enumerate((bytes(range(32)), bytes(range(32, 64)))):
        out = tmp_path / str(i)
        out.mkdir()
        result = engine.decrypt(DATA / "v3-file-two-recipients.sfep", out, identities=[keys.PrivateKey(seed)])
        assert result.format_version == 3
        assert result.destination.read_text() == "A version 3 file, encrypted for two public keys.\n"
    result = engine.decrypt(DATA / "v3-folder.sfep", tmp_path, identities=[keys.PrivateKey(bytes(range(32)))])
    assert (result.destination / "inner" / "n.txt").read_text() == "folder fixture v3\n"
    with pytest.raises(NotARecipientError):
        engine.decrypt(DATA / "v3-folder.sfep", tmp_path, identities=[keys.PrivateKey(bytes(range(32, 64)))])


@needs_pq
def test_v3_fixture_with_sealed_key(tmp_path):
    key = keys.unlock((DATA / "alice-fixture.sfekey").read_bytes(), b"fixture passphrase 1")
    assert engine.decrypt(DATA / "v3-file-two-recipients.sfep", tmp_path, identities=[key]).destination.exists()


# ------------------------------------------------------------------ round trip
@needs_pq
@pytest.mark.parametrize("size", [0, 1, CHUNK - 1, CHUNK, 3 * CHUNK + 7])
def test_round_trip_sizes(tmp_path, people, size):
    data = bytes(range(256)) * (size // 256 + 1)
    src, dst = _encrypt(tmp_path, [people["alice"]], data[:size])
    out = tmp_path / "out"
    out.mkdir()
    result = engine.decrypt(dst, out, identities=[people["alice"]])
    assert result.destination.read_bytes() == data[:size] and result.destination.name == src.name


@needs_pq
def test_every_recipient_can_open_and_others_cannot(tmp_path, people):
    group = [people["alice"], people["bob"], people["carol"]]
    _src, dst = _encrypt(tmp_path, group)
    info = engine.inspect(dst)
    assert info.mode == engine.MODE_PUBLIC_KEY and info.recipients == 3 and info.format_version == 3
    assert "ML-KEM-768" in info.kdf
    for person in group:
        out = tmp_path / person.name
        out.mkdir()
        assert engine.decrypt(dst, out, identities=[person]).destination.read_bytes().startswith(b"post-quantum")
    with pytest.raises(NotARecipientError, match="not encrypted for your key"):
        engine.decrypt(dst, tmp_path, identities=[people["eve"]])
    with pytest.raises(NotARecipientError, match="any of your keys"):
        engine.decrypt(dst, tmp_path, identities=[people["eve"], keys.PrivateKey.generate("x")])
    # A list with the right key anywhere in it works.
    out = tmp_path / "multi"
    out.mkdir()
    assert engine.decrypt(dst, out, identities=[people["eve"], people["carol"]]).destination.exists()


@needs_pq
def test_folder_round_trip(tmp_path, people):
    folder = tmp_path / "project"
    (folder / "a" / "b").mkdir(parents=True)
    (folder / "a" / "b" / "deep.txt").write_text("deep")
    (folder / "top.txt").write_text("top")
    (folder / "empty").mkdir()
    dst = tmp_path / "project.sfep"
    engine.encrypt_folder(folder, dst, recipients=[people["bob"].public])
    shutil.rmtree(folder)
    result = engine.decrypt(dst, tmp_path, identities=[people["bob"]])
    assert (result.destination / "a" / "b" / "deep.txt").read_text() == "deep"
    assert (result.destination / "empty").is_dir()


@needs_pq
def test_duplicate_recipients_are_stored_once(tmp_path, people):
    _src, dst = _encrypt(tmp_path, [people["alice"], people["alice"], people["bob"]])
    assert engine.inspect(dst).recipients == 2


@needs_pq
def test_header_reveals_nothing_about_recipients(tmp_path, people):
    _src, dst = _encrypt(tmp_path, [people["alice"]])
    raw = dst.read_bytes()
    assert people["alice"].public.key[:64] not in raw
    assert people["alice"].name.encode() not in raw and b"msg.bin" not in raw


# --------------------------------------------------------------- wrong inputs
@needs_pq
def test_password_and_key_mixups(tmp_path, people, password, fast_params):
    _src, dst = _encrypt(tmp_path, [people["alice"]])
    with pytest.raises(WrongModeError, match="private key"):
        engine.decrypt(dst, tmp_path, password)
    plain = tmp_path / "p.txt"
    plain.write_text("x")
    pw_file = tmp_path / "p.sfep"
    engine.encrypt_file(plain, pw_file, password, params=fast_params)
    with pytest.raises(WrongModeError, match="password"):
        engine.decrypt(pw_file, tmp_path, identities=[people["alice"]])
    with pytest.raises(ValueError):
        engine.encrypt_file(plain, tmp_path / "both.sfep", password, recipients=[people["alice"].public])
    with pytest.raises(CryptoError, match="at least one"):
        engine._new_header_v3([], CHUNK)


@needs_pq
def test_recipient_limit(people):
    many = [keys.PrivateKey.generate(str(i)).public for i in range(MAX_RECIPIENTS + 1)]
    with pytest.raises(CryptoError, match="at most"):
        engine._new_header_v3(many, CHUNK)


@needs_pq
def test_identities_loaded_lazily(tmp_path, people):
    _src, dst = _encrypt(tmp_path, [people["alice"]])
    calls = []
    engine.decrypt(dst, tmp_path, identities=lambda: calls.append(1) or [people["alice"]])
    assert calls == [1]


# ------------------------------------------------------------------- tampering
def _flip(path: Path, offset: int) -> None:
    data = bytearray(path.read_bytes())
    data[offset] ^= 0x01
    path.write_bytes(bytes(data))


@needs_pq
@pytest.mark.parametrize(
    "offset,errors",
    [
        (5, (CryptoError,)),  # kem id
        (6, (CorruptedFileError, NotARecipientError)),  # nonce prefix (bound into the wrapped key)
        (14, (CryptoError,)),  # chunk size
        (V3_PRELUDE_SIZE + 5, (NotARecipientError,)),  # ML-KEM capsule
        (V3_PRELUDE_SIZE + CAPSULE_SIZE - 3, (NotARecipientError,)),  # X25519 capsule
        (V3_PRELUDE_SIZE + CAPSULE_SIZE + 4, (NotARecipientError,)),  # wrapped key
        (V3_PRELUDE_SIZE + RECIPIENT_SIZE + 3, (CorruptedFileError,)),  # commitment
        (V3_PRELUDE_SIZE + RECIPIENT_SIZE + 40, (CorruptedFileError,)),  # metadata segment
        (-5, (CorruptedFileError,)),  # last content segment
    ],
)
def test_any_change_is_detected(tmp_path, people, offset, errors):
    _src, dst = _encrypt(tmp_path, [people["alice"]])
    _flip(dst, offset)
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(errors):
        engine.decrypt(dst, out, identities=[people["alice"]])
    assert list(out.iterdir()) == []  # nothing half-written


@needs_pq
def test_recipient_count_tampering(tmp_path, people):
    _src, dst = _encrypt(tmp_path, [people["alice"], people["bob"]])
    data = bytearray(dst.read_bytes())
    data[V3_PRELUDE_SIZE - 1] = 1  # claim one recipient instead of two
    dst.write_bytes(bytes(data))
    with pytest.raises((NotARecipientError, CorruptedFileError)):
        engine.decrypt(dst, tmp_path, identities=[people["alice"]])
    data[V3_PRELUDE_SIZE - 2 : V3_PRELUDE_SIZE] = (MAX_RECIPIENTS + 1).to_bytes(2, "big")
    dst.write_bytes(bytes(data))
    with pytest.raises(InvalidFileFormatError):
        engine.inspect(dst)


@needs_pq
def test_swapped_entries_from_another_file_fail(tmp_path, people):
    """Moving Alice's entry from one file into another does not open the second file."""
    _s1, one = _encrypt(tmp_path, [people["alice"]], b"one" * 100, "one.bin")
    _s2, two = _encrypt(tmp_path, [people["bob"]], b"two" * 100, "two.bin")
    a, b = bytearray(one.read_bytes()), bytearray(two.read_bytes())
    span = slice(V3_PRELUDE_SIZE, V3_PRELUDE_SIZE + RECIPIENT_SIZE)
    b[span] = a[span]
    two.write_bytes(bytes(b))
    with pytest.raises((NotARecipientError, CorruptedFileError)):
        engine.decrypt(two, tmp_path, identities=[people["alice"]])


@needs_pq
def test_truncated_and_extended(tmp_path, people):
    _src, dst = _encrypt(tmp_path, [people["alice"]])
    raw = dst.read_bytes()
    for bad in (raw[:-1], raw[: V3_PRELUDE_SIZE + 100], raw + b"\0"):
        dst.write_bytes(bad)
        with pytest.raises(CryptoError):
            engine.decrypt(dst, tmp_path, identities=[people["alice"]])


# ------------------------------------------------------------------------- jobs
@needs_pq
def test_batch_mixes_password_and_key_files(tmp_path, people, password, fast_params):
    a = tmp_path / "a.txt"
    a.write_text("for a key")
    b = tmp_path / "b.txt"
    b.write_text("for a password")
    jobs.run_batch(jobs.ENCRYPT, [a], b"", jobs.BatchOptions(recipients=(people["alice"].public,)))
    jobs.run_batch(jobs.ENCRYPT, [b], password, jobs.BatchOptions(params=fast_params))
    out = tmp_path / "out"
    out.mkdir()
    unlocks = []
    loader = jobs.unlock_once(lambda: unlocks.append(1) or [people["alice"]])
    summary = jobs.run_batch(
        jobs.DECRYPT,
        [tmp_path / "a.txt.sfep", tmp_path / "b.txt.sfep"],
        password,
        jobs.BatchOptions(output_dir=out, identities=loader),
    )
    assert len(summary.succeeded) == 2 and unlocks == [1]
    assert (out / "a.txt").read_text() == "for a key" and (out / "b.txt").read_text() == "for a password"


@needs_pq
def test_wrong_passphrase_reported_per_file_but_asked_once(tmp_path, people):
    files = []
    for i in range(3):
        f = tmp_path / f"{i}.txt"
        f.write_text(str(i))
        files.append(f)
    jobs.run_batch(jobs.ENCRYPT, files, b"", jobs.BatchOptions(recipients=(people["alice"].public,)))
    calls = []

    def bad_unlock():
        calls.append(1)
        raise WrongPasswordError("The passphrase for the key “alice” is incorrect.")

    summary = jobs.run_batch(
        jobs.DECRYPT,
        [tmp_path / f"{i}.txt.sfep" for i in range(3)],
        b"",
        jobs.BatchOptions(output_dir=tmp_path / "o", identities=jobs.unlock_once(bad_unlock)),
    )
    assert len(summary.failed) == 3 and calls == [1]
    assert all("passphrase" in o.message for o in summary.failed)
