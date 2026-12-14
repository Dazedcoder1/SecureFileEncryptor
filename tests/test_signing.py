"""Signed files (formats v4 and v5), the signing key and sfepub2 public keys."""

import base64
import json
from pathlib import Path

import pytest

from sfe.core import engine, keys, pq, sig
from sfe.core.engine import _V3_INFO_ENC, _hkdf, unwrap_file_key
from sfe.core.errors import CorruptedFileError, InvalidKeyError
from sfe.core.format import HeaderV3
from sfe.core.stream import DecryptingReader, SegmentReader, SegmentWriter
from sfe.storage.keyring import Keyring

DATA = Path(__file__).parent / "data"
CHUNK = 4096
FIXTURE_PASSWORD = b"correct horse battery staple"
needs_sig = pytest.mark.skipif(not (pq.available() and sig.available()), reason="needs cryptography >= 48")
pytestmark = needs_sig


def b64(text: str) -> bytes:
    return base64.b64decode(text)


@pytest.fixture(scope="module")
def people():
    return {name: keys.PrivateKey.generate(name) for name in ("alice", "bob", "mallory")}


# ------------------------------------------------------------ known answers
def test_rfc_10073_test_vectors():
    v = json.loads((DATA / "composite-mldsa65-ed25519.json").read_text())
    pk, sk, m, ctx = b64(v["pk"]), b64(v["sk"]), b64(v["m"]), b64(v["ctx"])
    assert sig.composite_public_key(sk[:32], sk[32:]) == pk
    assert sig.verify(pk, m, b64(v["s"]))
    assert sig.verify(pk, m, b64(v["sWithContext"]), ctx)
    assert not sig.verify(pk, m, b64(v["s"]), ctx)
    assert not sig.verify(pk, m + b".", b64(v["s"]))
    # Ed25519 is deterministic, so our half of a fresh signature matches the vector's.
    fresh = sig.composite_sign(sk[:32], sk[32:], m)
    assert sig.verify(pk, m, fresh) and fresh[-64:] == b64(v["s"])[-64:]


def test_both_halves_must_verify():
    v = json.loads((DATA / "composite-mldsa65-ed25519.json").read_text())
    pk, m, s = b64(v["pk"]), b64(v["m"]), bytearray(b64(v["s"]))
    for i in (0, 3308, 3309, len(s) - 1):  # first and last byte of each half
        bad = bytearray(s)
        bad[i] ^= 1
        assert not sig.verify(pk, m, bytes(bad))
    assert not sig.verify(pk, m, bytes(s[:-1]))


def test_shared_signing_key_vectors():
    v = json.loads((DATA / "signing-keys.json").read_text())
    message = b64(v["message"])
    for case in v["keys"]:
        private = keys.PrivateKey(bytes.fromhex(case["seed"]))
        public = private.public
        assert public.encode() == case["public"]
        assert public.fingerprint == case["fingerprint"]
        assert public.fingerprint_v1 == case["fingerprint_v1"]
        assert public.id == case["id"] == case["fingerprint_v1"].replace(" ", "").lower()
        parsed = keys.PublicKey.decode(case["public"])
        assert parsed.can_sign and parsed.signing_key == public.signing_key
        assert sig.verify(parsed.signing_key, message, b64(case["signature"]))
        assert sig.verify(parsed.signing_key, message, private.sign(message))


# ---------------------------------------------------------------- public keys
def test_sfepub2_round_trip_and_sfepub1_still_works(people):
    alice = people["alice"].public
    assert alice.can_sign and alice.encode().startswith("sfepub2")
    assert keys.PublicKey.from_text(alice.with_name("Alice").to_text()).signing_key == alice.signing_key
    old = alice.without_signing_key()
    assert old.encode().startswith("sfepub1") and not old.can_sign
    again = keys.PublicKey.decode(old.encode())
    assert again == alice  # same encryption key
    assert again.fingerprint == alice.fingerprint_v1 != alice.fingerprint
    assert again.id == alice.id
    assert not alice.same_signer(again)


def test_damaged_sfepub2_is_refused(people):
    line = people["alice"].public.encode()
    mid = len(line) // 2
    with pytest.raises(InvalidKeyError, match="damaged"):
        keys.PublicKey.decode(line[:mid] + ("A" if line[mid] != "A" else "B") + line[mid + 1 :])
    # A valid checksum over a body of the wrong length.
    body = bytes([1]) + people["alice"].public.key + b"\0" * 10
    import hashlib

    raw = body + hashlib.sha256(body).digest()[:4]
    with pytest.raises(InvalidKeyError, match="length"):
        keys.PublicKey.decode("sfepub2" + base64.urlsafe_b64encode(raw).decode().rstrip("="))


# ------------------------------------------------------------- fixture files
def test_signed_fixtures_still_open(tmp_path):
    signer = keys.PrivateKey(bytes(range(64, 96))).public
    result = engine.decrypt(DATA / "v4-file-signed.sfep", tmp_path, FIXTURE_PASSWORD)
    assert result.format_version == 4 and result.signer.same_signer(signer)
    assert result.destination.read_text() == "A version 4 file: locked with a password and signed.\n"
    out = tmp_path / "5"
    out.mkdir()
    result = engine.decrypt(DATA / "v5-file-signed.sfep", out, identities=[keys.PrivateKey(bytes(range(32)))])
    assert result.format_version == 5 and result.signer.fingerprint == signer.fingerprint
    assert result.destination.read_text() == "A version 5 file: encrypted for a public key and signed.\n"
    info = engine.inspect(DATA / "v5-file-signed.sfep")
    assert info.signed and info.mode == engine.MODE_PUBLIC_KEY
    assert engine.inspect(DATA / "v4-file-signed.sfep").signed
    assert not engine.inspect(DATA / "v3-folder.sfep").signed


# ----------------------------------------------------------------- round trip
@pytest.mark.parametrize("size", [0, 1, CHUNK, 3 * CHUNK + 7])
def test_signed_round_trip(tmp_path, people, size, fast_params):
    data = bytes(i % 251 for i in range(size))
    src = tmp_path / "msg.bin"
    src.write_bytes(data)
    for label, kwargs, opener in (
        ("pk", {"recipients": [people["bob"].public]}, {"identities": [people["bob"]]}),
        ("pw", {"password": b"pw", "params": fast_params}, {"password": b"pw"}),
    ):
        dst = tmp_path / f"{label}.sfep"
        engine.encrypt_file(src, dst, chunk_size=CHUNK, signer=people["alice"], **kwargs)
        assert dst.read_bytes()[4] == (5 if label == "pk" else 4)
        out = tmp_path / label
        out.mkdir()
        result = engine.decrypt(dst, out, **opener)
        assert result.destination.read_bytes() == data
        assert result.signer.same_signer(people["alice"].public)


def test_signed_folder(tmp_path, people):
    folder = tmp_path / "Photos"
    (folder / "sub").mkdir(parents=True)
    (folder / "sub" / "a.txt").write_text("hello")
    dst = tmp_path / "f.sfep"
    engine.encrypt_folder(folder, dst, recipients=[people["bob"].public], chunk_size=CHUNK, signer=people["alice"])
    out = tmp_path / "out"
    out.mkdir()
    result = engine.decrypt(dst, out, identities=[people["bob"]])
    assert (result.destination / "sub" / "a.txt").read_text() == "hello"
    assert result.signer.same_signer(people["alice"].public)


def test_unsigned_files_have_no_signer(tmp_path, people):
    src = tmp_path / "a.txt"
    src.write_text("x")
    engine.encrypt_file(src, tmp_path / "a.sfep", recipients=[people["bob"].public])
    assert (tmp_path / "a.sfep").read_bytes()[4] == 3
    assert engine.decrypt(tmp_path / "a.sfep", tmp_path / "o", identities=[people["bob"]]).signer is None


def test_signature_is_inside_the_encryption(tmp_path, people):
    src = tmp_path / "a.txt"
    src.write_text("x")
    engine.encrypt_file(src, tmp_path / "a.sfep", recipients=[people["bob"].public], signer=people["alice"])
    raw = (tmp_path / "a.sfep").read_bytes()
    alice = people["alice"].public
    assert alice.key[:64] not in raw and alice.signing_key[:64] not in raw


# ------------------------------------------------------------------ forgeries
def _open_v5(path: Path, opener: keys.PrivateKey):
    """What any recipient can do: read the file key, the metadata and the signature segment."""
    with path.open("rb") as fh:
        header, raw = HeaderV3.read(fh)
        key = _hkdf(unwrap_file_key(header, [opener]), _V3_INFO_ENC)
        segments = SegmentReader(fh, key, header.nonce_prefix, raw, 8192)
        meta = segments.read_metadata()
        reader = DecryptingReader(segments, hasher=_Null(), chunk_size=header.chunk_size)
        content = reader.read()
        return header, raw, key, meta, content, reader.signature


class _Null:
    def update(self, _data):
        pass


def _write(path: Path, raw: bytes, key: bytes, prefix: bytes, segments: list[tuple[bytes, bool]]) -> None:
    with path.open("wb") as fh:
        fh.write(raw)
        writer = SegmentWriter(fh, key, prefix, raw)
        for data, final in segments:
            writer.write_segment(data, final)


def _expect_rejected(path: Path, out: Path, opener, match: str) -> None:
    out.mkdir()
    with pytest.raises(CorruptedFileError, match=match):
        engine.decrypt(path, out, identities=[opener])
    assert list(out.iterdir()) == []  # nothing written


def test_a_recipient_cannot_change_a_signed_file(tmp_path, people):
    """Bob and Mallory both get Alice's signed file; Mallory changes it for Bob."""
    src = tmp_path / "pay.txt"
    src.write_text("Pay Bob 10 rupees.")
    dst = tmp_path / "pay.sfep"
    group = [people["bob"].public, people["mallory"].public]
    engine.encrypt_file(src, dst, recipients=group, chunk_size=CHUNK, signer=people["alice"])
    header, raw, key, meta, _content, block = _open_v5(dst, people["mallory"])

    forged = tmp_path / "forged.sfep"
    _write(forged, raw, key, header.nonce_prefix, [(meta, False), (b"Pay Mallory 10000.", False), (block, True)])
    _expect_rejected(forged, tmp_path / "o1", people["bob"], "signature does not match")

    # Mallory's own signature over the changed file verifies, but shows Mallory, not Alice.
    from sfe.core.engine import _content_hasher
    from sfe.core.format import signed_message

    hasher = _content_hasher(meta)
    hasher.update(b"Pay Mallory 10000.")
    m = people["mallory"].public
    own = bytes([1]) + m.key + m.signing_key + people["mallory"].sign(signed_message(raw, hasher.digest()))
    _write(forged, raw, key, header.nonce_prefix, [(meta, False), (b"Pay Mallory 10000.", False), (own, True)])
    out = tmp_path / "o2"
    out.mkdir()
    assert engine.decrypt(forged, out, identities=[people["bob"]]).signer.same_signer(m)

    # Alice's signing key with Mallory's signature: refused.
    swapped = bytes([1]) + people["alice"].public.key + people["alice"].public.signing_key + own[-sig.SIGNATURE_SIZE :]
    _write(forged, raw, key, header.nonce_prefix, [(meta, False), (b"Pay Mallory 10000.", False), (swapped, True)])
    _expect_rejected(forged, tmp_path / "o3", people["bob"], "signature does not match")


def test_signature_segment_layout_is_checked(tmp_path, people):
    src = tmp_path / "a.txt"
    src.write_text("hello")
    dst = tmp_path / "a.sfep"
    engine.encrypt_file(src, dst, recipients=[people["bob"].public], chunk_size=CHUNK, signer=people["alice"])
    header, raw, key, meta, content, block = _open_v5(dst, people["bob"])
    bad = tmp_path / "bad.sfep"
    _write(bad, raw, key, header.nonce_prefix, [(meta, False), (block, True)])
    _expect_rejected(bad, tmp_path / "o1", people["bob"], "no content before the signature")
    _write(bad, raw, key, header.nonce_prefix, [(meta, False), (content, False), (block[:-1], True)])
    _expect_rejected(bad, tmp_path / "o2", people["bob"], "signature is damaged")
    _write(bad, raw, key, header.nonce_prefix, [(meta, False), (content, False), (b"\2" + block[1:], True)])
    _expect_rejected(bad, tmp_path / "o3", people["bob"], "kind of key")
    _write(bad, raw, key, header.nonce_prefix, [(meta, False), (content, True)])  # signature left off
    _expect_rejected(bad, tmp_path / "o4", people["bob"], "no content before the signature|signature is damaged")


def test_signature_cannot_be_moved_to_another_file(tmp_path, people):
    """Same content, same signer, but a new header (re-encrypted for Mallory): refused."""
    src = tmp_path / "a.txt"
    src.write_text("hello")
    one, two = tmp_path / "1.sfep", tmp_path / "2.sfep"
    engine.encrypt_file(src, one, recipients=[people["bob"].public], chunk_size=CHUNK, signer=people["alice"])
    engine.encrypt_file(src, two, recipients=[people["mallory"].public], chunk_size=CHUNK, signer=people["bob"])
    *_, block = _open_v5(one, people["bob"])
    header, raw, key, meta, content, _ = _open_v5(two, people["mallory"])
    moved = tmp_path / "moved.sfep"
    _write(moved, raw, key, header.nonce_prefix, [(meta, False), (content, False), (block, True)])
    _expect_rejected(moved, tmp_path / "o", people["mallory"], "signature does not match")


# -------------------------------------------------------------------- keyring
def test_keyring_keeps_the_full_public_key(tmp_path, fast_params):
    ring = Keyring(tmp_path)
    mine = ring.create("Me", b"passphrase", fast_params)
    assert mine.public.can_sign
    assert ring.my_keys()[0].public.fingerprint == mine.fingerprint
    assert (ring.mine_dir / f"{mine.id}.sfepub").exists()
    # A backup imported elsewhere learns its signing key on first unlock.
    other = Keyring(tmp_path / "other")
    imported = other.import_private(mine.path.read_bytes())
    assert not imported.public.can_sign and imported.fingerprint == mine.public.fingerprint_v1
    imported.unlock(b"passphrase")
    assert other.my_keys()[0].public.same_signer(mine.public)
    assert other.find_mine(mine.fingerprint) is not None  # v2 fingerprint finds it
    other.delete_mine(mine.id)
    assert not list(other.mine_dir.iterdir())


def test_contacts_upgrade_to_sfepub2_and_name_the_signer(tmp_path, people):
    ring = Keyring(tmp_path)
    alice = people["alice"].public
    old = ring.add_contact(alice.without_signing_key().with_name("Alice").to_text())
    assert ring.who_signed(alice) is None  # the old key can't vouch for a signing key
    new = ring.add_contact(alice.to_text())
    assert new.upgraded and new.name == "Alice" and new.id == old.id
    assert ring.who_signed(alice).name == "Alice"
    assert ring.find_contact(alice.fingerprint).name == "Alice"
    with pytest.raises(InvalidKeyError, match="already saved"):
        ring.add_contact(alice.to_text())
