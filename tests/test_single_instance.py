"""A second launch hands its files to the window that is already open."""

import subprocess
import sys
import uuid

import pytest

pytest.importorskip("PySide6")

from sfe.gui import single  # noqa: E402


def test_request_round_trip(tmp_path):
    data = single.encode("decrypt", [tmp_path / "a.sfep", tmp_path / "b c.sfep"])
    assert data.endswith(b"\n")
    assert single.decode(data.strip()) == ("decrypt", [tmp_path / "a.sfep", tmp_path / "b c.sfep"])


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not json",
        b"[]",
        b'{"v": 2, "mode": null, "paths": []}',
        b'{"v": 1, "mode": "delete", "paths": []}',
        b'{"v": 1, "mode": null, "paths": [1]}',
    ],
)
def test_rejects_other_requests(data):
    assert single.decode(data) is None


def test_relative_paths_are_dropped():
    assert single.decode(b'{"v": 1, "mode": "encrypt", "paths": ["rel.txt"]}') == ("encrypt", [])


def test_names_differ_per_tag():
    assert single.server_name("a") != single.server_name("b")
    assert single.server_name("a") == single.server_name("a")


CLIENT = """
import sys
from pathlib import Path
from PySide6.QtCore import QCoreApplication
from sfe.gui import single
app = QCoreApplication([])
listener = single.claim_or_forward(sys.argv[1], "encrypt", [Path(p) for p in sys.argv[2:]])
print("forwarded" if listener is None else "opened")
"""


def test_second_launch_forwards(qtbot, tmp_path):
    name = single.server_name(uuid.uuid4().hex)
    files = [tmp_path / "one.txt", tmp_path / "two words.txt"]
    first = single.claim_or_forward(name, None, [])
    assert first is not None
    try:
        got = []
        first.received.connect(lambda mode, paths: got.append((mode, paths)))
        # A real second launch: another process.
        second = subprocess.Popen(
            [sys.executable, "-c", CLIENT, name, *map(str, files)], stdout=subprocess.PIPE, text=True
        )
        qtbot.waitUntil(lambda: bool(got) and second.poll() is not None, timeout=10000)
        assert second.stdout.read().strip() == "forwarded"
        assert got == [("encrypt", files)]
    finally:
        first.close()


def test_no_app_running_means_no_forward():
    assert single.forward(single.server_name(uuid.uuid4().hex), None, [], timeout_ms=200) is False
