import os

from sfe.core import jobs


def test_batch_mixed_results(tmp_path, fast_params, password):
    good = tmp_path / "good.txt"
    good.write_text("ok")
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "x.txt").write_text("x")
    missing = tmp_path / "missing.txt"
    progress, items = [], []
    out = tmp_path / "out"
    out.mkdir()
    summary = jobs.run_batch(
        jobs.ENCRYPT,
        [good, folder, missing, good],
        password,
        jobs.BatchOptions(output_dir=out, params=fast_params),
        on_progress=progress.append,
        on_item=items.append,
    )
    assert len(summary.outcomes) == 3  # duplicate removed
    assert [o.ok for o in summary.outcomes] == [True, True, False]
    assert "not found" in summary.failed[0].message.lower()
    assert sorted(p.name for p in out.iterdir()) == ["folder.sfep", "good.txt.sfep"]
    assert progress and progress[-1].overall_fraction <= 1.0
    assert len(items) == 3

    dec = tmp_path / "dec"
    dec.mkdir()
    summary = jobs.run_batch(jobs.DECRYPT, sorted(out.iterdir()), password, jobs.BatchOptions(output_dir=dec))
    assert all(o.ok for o in summary.outcomes)
    assert (dec / "good.txt").read_text() == "ok"
    assert (dec / "folder" / "x.txt").read_text() == "x"


def test_hide_names(tmp_path, fast_params, password):
    src = tmp_path / "secret plan.txt"
    src.write_text("plan")
    summary = jobs.run_batch(jobs.ENCRYPT, [src], password, jobs.BatchOptions(hide_names=True, params=fast_params))
    dest = summary.outcomes[0].destination
    assert "secret" not in dest.name and dest.suffix == ".sfep"
    src.unlink()
    summary = jobs.run_batch(jobs.DECRYPT, [dest], password)
    assert summary.outcomes[0].destination.name == "secret plan.txt"


def test_decrypt_rejects_plain_files(tmp_path, password):
    p = tmp_path / "plain.txt"
    p.write_text("x")
    summary = jobs.run_batch(jobs.DECRYPT, [p], password)
    assert not summary.outcomes[0].ok and "not a file encrypted" in summary.outcomes[0].message


def test_wrong_password_message(tmp_path, fast_params, password):
    p = tmp_path / "a.txt"
    p.write_text("x")
    jobs.run_batch(jobs.ENCRYPT, [p], password, jobs.BatchOptions(params=fast_params))
    summary = jobs.run_batch(
        jobs.DECRYPT, [tmp_path / "a.txt.sfep"], b"bad password here", jobs.BatchOptions(output_dir=tmp_path / "o")
    )
    assert summary.outcomes[0].message == "The password is incorrect for this file."


def test_cancel_stops_batch(tmp_path, fast_params, password):
    files = []
    for i in range(3):
        f = tmp_path / f"{i}.bin"
        f.write_bytes(os.urandom(1000))
        files.append(f)
    summary = jobs.run_batch(
        jobs.ENCRYPT, files, password, jobs.BatchOptions(params=fast_params), is_cancelled=lambda: True
    )
    assert summary.cancelled and summary.outcomes == []
    assert not list(tmp_path.glob("*.sfep"))
