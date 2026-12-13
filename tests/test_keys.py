from pathlib import Path

import pytest

from sfe.core import keys, pq
from sfe.core.errors import InvalidKeyError, WrongPasswordError
from sfe.storage.keyring import Keyring

pytestmark = pytest.mark.skipif(not pq.available(), reason="ML-KEM needs cryptography >= 48")
DATA = Path(__file__).parent / "data"
PHRASE = b"fixture passphrase 1"


def test_public_text_round_trip():
    key = keys.PrivateKey.generate("Alice laptop").public
    text = key.to_text()
    assert "# Name: Alice laptop" in text and key.fingerprint in text
    back = keys.PublicKey.from_text(text)
    assert back == key and back.name == "Alice laptop"
    # Only the key line is needed, and it may be wrapped or indented.
    line = key.encode()
    assert keys.PublicKey.from_text("  " + line[:700] + "\n  " + line[700:] + "\n") == key


def test_public_key_typo_is_caught():
    line = keys.PrivateKey.generate("x").public.encode()
    i = len(line) // 2
    typo = line[:i] + ("A" if line[i] != "A" else "B") + line[i + 1 :]
    with pytest.raises(InvalidKeyError, match="damaged"):
        keys.PublicKey.decode(typo)
    with pytest.raises(InvalidKeyError, match="damaged"):
        keys.PublicKey.decode(line[:-10])
    with pytest.raises(InvalidKeyError, match="not a Secure File Encryptor"):
        keys.PublicKey.decode("ssh-ed25519 AAAA")
    with pytest.raises(InvalidKeyError, match="No public key"):
        keys.PublicKey.from_text("# just a comment\n")


def test_fingerprint_is_stable():
    fixture = keys.PublicKey.from_text((DATA / "alice-fixture.sfepub").read_text())
    assert fixture.fingerprint == "BD78 4BF9 FC6C BD3D 5E72"
    assert keys.PrivateKey(bytes(range(32))).public == fixture


def test_names_are_cleaned():
    assert keys.clean_name("  Alice \n\t laptop​ ") == "Alice laptop"
    assert len(keys.clean_name("x" * 500)) == keys.MAX_NAME_LENGTH


def test_seal_and_unlock(fast_params):
    private = keys.PrivateKey.generate("Work")
    data = private.seal(b"a long passphrase", fast_params)
    info = keys.read_key_file_info(data)
    assert info.name == "Work" and info.public == private.public
    assert keys.unlock(data, b"a long passphrase").seed == private.seed
    with pytest.raises(WrongPasswordError, match="Work"):
        keys.unlock(data, b"wrong")


def test_key_file_fixture_still_opens():
    data = (DATA / "alice-fixture.sfekey").read_bytes()
    assert keys.read_key_file_info(data).name == "Alice fixture"
    assert keys.unlock(data, PHRASE).seed == bytes(range(32))


@pytest.mark.parametrize("where", [6, 40, 60, 100, -1])
def test_tampered_key_file_rejected(where, fast_params):
    data = bytearray(keys.PrivateKey.generate("T").seal(b"pp", fast_params))
    data[where] ^= 1
    with pytest.raises((WrongPasswordError, InvalidKeyError)):
        keys.unlock(bytes(data), b"pp")


def test_garbage_key_files():
    for blob in (b"", b"SFEK", b"SFEK" + b"\1" * 80, b"not a key at all" * 10):
        with pytest.raises(InvalidKeyError):
            keys.read_key_file_info(blob)


def test_keyring(tmp_path, fast_params):
    ring = Keyring(tmp_path)
    assert ring.my_keys() == [] and ring.contacts() == []
    mine = ring.create("Alice", b"passphrase here", fast_params)
    assert [k.id for k in ring.my_keys()] == [mine.id]
    assert ring.find_mine("alice") == ring.find_mine(mine.fingerprint) == ring.find_mine(mine.id[:8])

    bob = keys.PrivateKey.generate("Bob")
    contact = ring.add_contact(bob.public.to_text(), "Bob (work)")
    assert contact.name == "Bob (work)" and ring.find_contact("bob (WORK)") is not None
    with pytest.raises(InvalidKeyError, match="already saved"):
        ring.add_contact(bob.public.to_text())
    with pytest.raises(InvalidKeyError, match="your own keys"):
        ring.add_contact(mine.public.to_text())

    backup = tmp_path / "backup.sfekey"
    backup.write_bytes(mine.path.read_bytes())
    ring.delete_mine(mine.id)
    assert ring.my_keys() == []
    assert ring.import_file(backup).id == mine.id
    with pytest.raises(InvalidKeyError, match="already have"):
        ring.import_file(backup)
    assert ring.my_keys()[0].unlock(b"passphrase here").public == mine.public

    pub = tmp_path / "carol.sfepub"
    pub.write_text(keys.PrivateKey.generate("Carol").public.to_text())
    assert ring.import_file(pub).name == "Carol"
    ring.remove_contact(contact.id)
    assert [c.name for c in ring.contacts()] == ["Carol"]


def test_keyring_skips_damaged_files(tmp_path, fast_params):
    ring = Keyring(tmp_path)
    ring.create("Good", b"pp", fast_params)
    (ring.mine_dir / "junk.sfekey").write_bytes(b"junk")
    ring.contacts_dir.mkdir(parents=True)
    (ring.contacts_dir / "junk.sfepub").write_text("nope")
    assert [k.name for k in ring.my_keys()] == ["Good"] and ring.contacts() == []
    assert (ring.mine_dir / "junk.sfekey").exists()  # never deleted


def test_ambiguous_names(tmp_path, fast_params):
    ring = Keyring(tmp_path)
    ring.add_contact(keys.PrivateKey.generate("Sam").public.to_text())
    ring.add_contact(keys.PrivateKey.generate("Sam").public.to_text())
    with pytest.raises(InvalidKeyError, match="More than one"):
        ring.find_contact("Sam")
