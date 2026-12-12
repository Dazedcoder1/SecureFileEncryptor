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
