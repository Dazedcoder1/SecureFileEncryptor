import io

import pytest

from sfe import cli
from sfe.core import kdf


@pytest.fixture(autouse=True)
def cheap_kdf(monkeypatch, fast_params):
    monkeypatch.setattr(cli, "default_params", lambda level: fast_params)


def run(monkeypatch, args, stdin="correct horse battery staple\n"):
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    return cli.main(args)


def test_encrypt_decrypt(tmp_path, monkeypatch, capsys):
    src = tmp_path / "notes.txt"
    src.write_text("hello")
    assert run(monkeypatch, ["encrypt", "--password-stdin", str(src)]) == 0
    enc = tmp_path / "notes.txt.sfep"
    assert enc.exists()
    out = tmp_path / "out"
    assert run(monkeypatch, ["decrypt", "--password-stdin", "-o", str(out), str(enc)]) == 0
    assert (out / "notes.txt").read_text() == "hello"
    assert run(monkeypatch, ["decrypt", "--password-stdin", "-o", str(out), str(enc)], stdin="wrong password!\n") == 1
    assert "incorrect" in capsys.readouterr().err


def test_weak_password_rejected(tmp_path, monkeypatch):
    src = tmp_path / "a.txt"
    src.write_text("x")
    assert run(monkeypatch, ["encrypt", "--password-stdin", str(src)], stdin="password\n") == 2
    assert run(monkeypatch, ["encrypt", "--password-stdin", "--allow-weak", str(src)], stdin="password\n") == 0


def test_info(tmp_path, monkeypatch, capsys):
    src = tmp_path / "a.txt"
    src.write_text("x")
    run(monkeypatch, ["encrypt", "--password-stdin", "-q", str(src)])
    assert cli.main(["info", str(tmp_path / "a.txt.sfep")]) == 0
    out = capsys.readouterr().out
    assert "v2" in out and "AES-256-GCM" in out
    assert cli.main(["info", str(src)]) == 1


def test_missing_input(tmp_path, monkeypatch):
    assert run(monkeypatch, ["encrypt", "--password-stdin", str(tmp_path / "nope")]) == 2


def test_strong_flag(monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "default_params", lambda level: seen.append(level) or kdf.KdfParams(1, 1, 8192, 1))
    parser = cli.build_parser()
    assert parser.parse_args(["encrypt", "--strong", "x"]).strong


# ----------------------------------------------------------- public-key sharing
def _keys_pytest_skip():
    from sfe.core import pq

    if not pq.available():
        pytest.skip("ML-KEM needs cryptography >= 48")


KEY_PHRASE = "Orchard-lantern-quiet-77"


def test_keys_share_and_decrypt(tmp_path, monkeypatch, capsys):
    _keys_pytest_skip()
    alice_dir, bob_dir = tmp_path / "alice", tmp_path / "bob"
    monkeypatch.setenv("SFE_DATA_DIR", str(bob_dir))
    assert run(monkeypatch, ["keys", "new", "Bob laptop", "--password-stdin"], KEY_PHRASE + "\n") == 0
    bob_pub = tmp_path / "bob.sfepub"
    assert cli.main(["keys", "export", "bob LAPTOP", "-o", str(bob_pub)]) == 0
    assert bob_pub.read_text().startswith("# ")

    monkeypatch.setenv("SFE_DATA_DIR", str(alice_dir))
    assert run(monkeypatch, ["keys", "new", "Alice", "--password-stdin"], KEY_PHRASE + "\n") == 0
    assert cli.main(["keys", "import", str(bob_pub)]) == 0
    assert cli.main(["keys", "import", str(bob_pub)]) == 1  # already saved
    capsys.readouterr()
    assert cli.main(["keys", "list"]) == 0
    listed = capsys.readouterr().out
    assert "Alice" in listed and "Bob laptop" in listed

    src = tmp_path / "plan.txt"
    src.write_text("secret plan")
    folder = tmp_path / "photos"
    folder.mkdir()
    (folder / "a.jpg").write_bytes(b"jpeg")
    assert cli.main(["encrypt", "-q", "--to", "Bob laptop", "--to", "me", str(src), str(folder)]) == 0
    enc = tmp_path / "plan.txt.sfep"
    assert cli.main(["info", str(enc)]) == 0
    info = capsys.readouterr().out
    assert "public key" in info and "2 recipients" in info and "ML-KEM-768" in info

    # Alice opens her own copy; a password is not asked for.
    out = tmp_path / "out-a"
    assert run(monkeypatch, ["decrypt", "--password-stdin", "-o", str(out), str(enc)], KEY_PHRASE + "\n") == 0
    assert (out / "plan.txt").read_text() == "secret plan"
    assert run(monkeypatch, ["decrypt", "--password-stdin", "-o", str(tmp_path / "x"), str(enc)], "nope\n") == 1
    assert "passphrase" in capsys.readouterr().err

    # Bob opens both files with his own key, in his own data folder.
    monkeypatch.setenv("SFE_DATA_DIR", str(bob_dir))
    out = tmp_path / "out-b"
    files = [str(enc), str(tmp_path / "photos.sfep")]
    assert run(monkeypatch, ["decrypt", "--password-stdin", "-o", str(out), *files], KEY_PHRASE + "\n") == 0
    assert (out / "plan.txt").read_text() == "secret plan"
    assert (out / "photos" / "a.jpg").read_bytes() == b"jpeg"


def test_keys_errors(tmp_path, monkeypatch, capsys):
    _keys_pytest_skip()
    src = tmp_path / "a.txt"
    src.write_text("x")
    assert cli.main(["encrypt", "--to", "nobody", str(src)]) == 2
    assert "nobody" in capsys.readouterr().err
    assert run(monkeypatch, ["keys", "new", "Weak", "--password-stdin"], "password\n") == 2
    assert run(monkeypatch, ["keys", "new", "Me", "--password-stdin"], KEY_PHRASE + "\n") == 0
    assert cli.main(["encrypt", "-q", "--to", "me", str(src)]) == 0
    # A file for a key you don't have.
    monkeypatch.setenv("SFE_DATA_DIR", str(tmp_path / "other"))
    assert (
        run(monkeypatch, ["decrypt", "--password-stdin", "-o", str(tmp_path / "o"), str(tmp_path / "a.txt.sfep")]) == 1
    )
    assert "key" in capsys.readouterr().err


def test_keys_backup_import_delete(tmp_path, monkeypatch, capsys):
    _keys_pytest_skip()
    assert run(monkeypatch, ["keys", "new", "Laptop", "--password-stdin"], KEY_PHRASE + "\n") == 0
    backup = tmp_path / "laptop.sfekey"
    assert cli.main(["keys", "backup", "laptop", "-o", str(backup)]) == 0
    assert cli.main(["keys", "backup", "laptop", "-o", str(backup)]) == 2  # exists, no --force
    assert cli.main(["keys", "delete", "laptop"]) == 2  # needs --yes
    assert cli.main(["keys", "delete", "laptop", "--yes"]) == 0
    capsys.readouterr()
    cli.main(["keys", "list"])
    assert "none yet" in capsys.readouterr().out
    assert cli.main(["keys", "import", str(backup)]) == 0
    assert "Added your key" in capsys.readouterr().out
    junk = tmp_path / "junk.txt"
    junk.write_text("not a key")
    assert cli.main(["keys", "import", str(junk)]) == 1


def test_sign_and_see_who_signed(tmp_path, monkeypatch, capsys):
    _keys_pytest_skip()
    alice_dir, bob_dir = tmp_path / "alice", tmp_path / "bob"
    monkeypatch.setenv("SFE_DATA_DIR", str(bob_dir))
    assert run(monkeypatch, ["keys", "new", "Bob", "--password-stdin"], KEY_PHRASE + "\n") == 0
    bob_pub = tmp_path / "bob.sfepub"
    assert cli.main(["keys", "export", "Bob", "-o", str(bob_pub)]) == 0
    assert "sfepub2" in bob_pub.read_text()

    monkeypatch.setenv("SFE_DATA_DIR", str(alice_dir))
    assert run(monkeypatch, ["keys", "new", "Alice", "--password-stdin"], KEY_PHRASE + "\n") == 0
    alice_pub = tmp_path / "alice.sfepub"
    assert cli.main(["keys", "export", "Alice", "-o", str(alice_pub)]) == 0
    assert cli.main(["keys", "import", str(bob_pub)]) == 0
    src = tmp_path / "plan.txt"
    src.write_text("signed plan")
    args = ["encrypt", "-q", "--password-stdin", "--to", "Bob", "--sign", "Alice", str(src)]
    assert run(monkeypatch, args, KEY_PHRASE + "\n") == 0
    enc = tmp_path / "plan.txt.sfep"
    assert enc.read_bytes()[4] == 5
    capsys.readouterr()
    assert cli.main(["info", str(enc)]) == 0
    assert "signed   yes" in capsys.readouterr().out
    # A password file signed too: the password comes first on stdin, then the passphrase.
    pw_file = tmp_path / "pw.txt"
    pw_file.write_text("x")
    phrases = "correct horse battery staple\n" + KEY_PHRASE + "\n"
    assert run(monkeypatch, ["encrypt", "-q", "--password-stdin", "--sign", "Alice", str(pw_file)], phrases) == 0
    assert (tmp_path / "pw.txt.sfep").read_bytes()[4] == 4

    # Bob hasn't saved Alice's key yet, then has.
    monkeypatch.setenv("SFE_DATA_DIR", str(bob_dir))
    assert (
        run(monkeypatch, ["decrypt", "--password-stdin", "-o", str(tmp_path / "o1"), str(enc)], KEY_PHRASE + "\n") == 0
    )
    assert "a key you haven't saved" in capsys.readouterr().out
    assert cli.main(["keys", "import", str(alice_pub)]) == 0
    assert (
        run(monkeypatch, ["decrypt", "--password-stdin", "-o", str(tmp_path / "o2"), str(enc)], KEY_PHRASE + "\n") == 0
    )
    assert "signed by “Alice”" in capsys.readouterr().out
    assert cli.main(["encrypt", "--to", "Alice", "--sign", "Alice", str(src)]) == 2  # Bob has no key called Alice


def test_keys_security_key(tmp_path, monkeypatch, capsys):
    from sfe import security_key
    from test_security_key import FakeClient

    _keys_pytest_skip()
    client = FakeClient()
    monkeypatch.setattr(security_key, "open_client", lambda **kw: client)
    monkeypatch.setenv("SFE_DATA_DIR", str(tmp_path / "me"))
    assert run(monkeypatch, ["keys", "new", "Laptop", "--password-stdin"], KEY_PHRASE + "\n") == 0
    src = tmp_path / "a.txt"
    src.write_text("touch me")
    assert cli.main(["encrypt", "-q", "--to", "me", str(src)]) == 0
    enc = tmp_path / "a.txt.sfep"

    # Not set up yet.
    assert cli.main(["decrypt", "--security-key", "-o", str(tmp_path / "x"), str(enc)]) == 1
    assert "security-key NAME on" in capsys.readouterr().err

    assert run(monkeypatch, ["keys", "security-key", "Laptop", "on", "--password-stdin"], "wrong\n") == 1
    assert run(monkeypatch, ["keys", "security-key", "Laptop", "on", "--password-stdin"], KEY_PHRASE + "\n") == 0
    capsys.readouterr()
    assert cli.main(["keys", "list"]) == 0
    assert "opens with a security key" in capsys.readouterr().out

    out = tmp_path / "out"
    assert cli.main(["decrypt", "--security-key", "--key", "Laptop", "-o", str(out), str(enc)]) == 0
    assert (out / "a.txt").read_text() == "touch me"

    assert cli.main(["keys", "security-key", "Laptop", "off"]) == 0
    assert cli.main(["decrypt", "--security-key", "-o", str(tmp_path / "y"), str(enc)]) == 1
