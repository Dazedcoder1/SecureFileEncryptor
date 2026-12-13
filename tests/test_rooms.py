"""Rooms on the desktop: codes, SPAKE2, the session engine and ``sfe room``.

Most tests run two sessions through tests/room_relay.py, an in-memory relay.
The interop tests at the end run the website's room engine
(web/scripts/room-peer.mjs) against this one through a real relay; they run
when SFE_ROOM_RELAY names one (``npx wrangler dev`` in relay/).
"""

from __future__ import annotations

import hashlib
import io
import os
import queue
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest

from room_relay import FakeRelay
from sfe import cli
from sfe.rooms import cli as room_cli
from sfe.rooms import spake2
from sfe.rooms.code import WORDS, CodeError, completions, make_code, normalize_code, parse_code
from sfe.rooms.files import FileSink, outgoing, save_to
from sfe.rooms.session import (
    CHUNK,
    MESSAGES,
    Away,
    IncomingFile,
    Listener,
    Outgoing,
    RoomSession,
    SendResult,
    State,
)

REPO = Path(__file__).resolve().parents[1]
RELAY = "https://relay.test"


def content(size: int, seed: int) -> bytes:
    """The same test data as web/scripts/room-peer.mjs and the Android tests."""
    out = bytearray()
    block = hashlib.sha256(str(seed).encode()).digest()
    while len(out) < size:
        block = hashlib.sha256(block).digest()
        out += block
    return bytes(out[:size])


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------ codes


def test_word_list_is_shared():
    shared = (REPO / "docs/room-words.txt").read_text().split()
    assert list(WORDS) == shared
    assert len(set(WORDS)) == 256
    web = re.findall(r"'([a-z]+)'", (REPO / "web/src/rooms/words.js").read_text())
    assert web == shared


def test_codes():
    code = make_code("7")
    assert re.fullmatch(r"7-[a-z]+-[a-z]+", code)
    assert parse_code(code) == (code, "7")
    assert normalize_code("  7 Guitar  ORBIT ") == "7-guitar-orbit"
    assert parse_code("12_guitar.orbit") == ("12-guitar-orbit", "12")
    for bad in ("guitar-orbit", "0-guitar-orbit", "10000-guitar-orbit", "7-guitar"):
        with pytest.raises(CodeError, match="number and two words"):
            parse_code(bad)
    with pytest.raises(CodeError, match='"orbt"'):
        parse_code("7-guitar-orbt")
    assert completions("gu") == ["guitar"]
    assert completions("") == []


# ------------------------------------------------------------------ SPAKE2


def test_spake2_rfc9382_vector():
    """RFC 9382, appendix B: SPAKE2-P256-SHA256-HKDF-HMAC."""
    w = 0x2EE57912099D31560B3A44B1184B9B4866E904C49D12AC5042C97DCA461B1A5F
    x = 0x43DD0FD7215BDCB482879FCA3220C6A968E66D70B1356CAC18BB26C84A78D729
    y = 0xDCB60106F276B02606D8EF0A328C02E4B629F84F89786AF5BEFB0BC75B6E66BE
    a = spake2.start("A", w, x)
    b = spake2.start("B", w, y)
    assert a.message.hex() == (
        "04a56fa807caaa53a4d28dbb9853b9815c61a411118a6fe516a8798434751470f9"
        "010153ac33d0d5f2047ffdb1a3e42c9b4e6be662766e1eeb4116988ede5f912c"
    )
    assert b.message.hex() == (
        "0406557e482bd03097ad0cbaa5df82115460d951e3451962f1eaf4367a420676d0"
        "9857ccbc522686c83d1852abfa8ed6e4a1155cf8f1543ceca528afb591a1e0b7"
    )
    ra = spake2.finish(a, b.message, b"server", b"client", b"")
    rb = spake2.finish(b, a.message, b"server", b"client", b"")
    assert ra.K.hex() == (
        "0412af7e89717850671913e6b469ace67bd90a4df8ce45c2af19010175e37eed69"
        "f75897996d539356e2fa6a406d528501f907e04d97515fbe83db277b715d3325"
    )
    assert rb.K == ra.K
    assert ra.Ke.hex() == "0e0672dc86f8e45565d338b0540abe69"
    assert ra.Ka.hex() == "15bdf72e2b35b5c9e5663168e960a91b"
    assert ra.KcA.hex() == "00c12546835755c86d8c0db7851ae86f"
    assert ra.KcB.hex() == "a9fa3406c3b781b93d804485430ca27a"
    assert ra.confirm.hex() == "58ad4aa88e0b60d5061eb6b5dd93e80d9c4f00d127c65b3b35b1b5281fee38f0"
    assert rb.confirm.hex() == "d3e2e547f1ae04f2dbdbf0fc4b79f8ecff2dff314b5d32fe9fcef2fb26dc459b"
    assert ra.expect == rb.confirm and rb.expect == ra.confirm


def test_spake2_codes_and_bad_points():
    a = spake2.start("A", spake2.password_scalar("7-guitar-orbit"))
    b = spake2.start("B", spake2.password_scalar("7-guitar-orbiT".lower()))
    ra, rb = spake2.finish(a, b.message), spake2.finish(b, a.message)
    assert ra.Ke == rb.Ke and ra.expect == rb.confirm
    c = spake2.start("B", spake2.password_scalar("7-guitar-otter"))
    rc = spake2.finish(c, a.message)
    assert rc.Ke != spake2.finish(a, c.message).Ke
    for bad in (b"\x04" + b"\0" * 64, b"\x02" + a.message[1:33], a.message[:-1], b"\x04" + b"\xff" * 64):
        with pytest.raises(ValueError):
            spake2.finish(a, bad)
    hg, gh = spake2.traffic_keys(ra.Ke, ra.TT)
    assert len(hg) == len(gh) == 32 and hg != gh


# ------------------------------------------------------------------ sessions


class Peer(Listener):
    """One side of a room, recording what happens."""

    def __init__(self, relay: FakeRelay | None, url: str = RELAY, accept: bool = True, app: str = "test") -> None:
        self.states: list[tuple[State, str | None]] = []
        self.connected = threading.Event()
        self.closed = threading.Event()
        self.received = threading.Event()
        self.offers: queue.Queue = queue.Queue()
        self.files: list[tuple[str, bytes]] = []
        self.away: list = []
        self.cancelled: list = []
        self.accept = accept
        connector = relay.connect if relay else room_cli.connector
        self.session = RoomSession(url, self, self._sink, connector=connector, app=app, connect_timeout=5)

    def _sink(self, meta: IncomingFile):
        peer = self

        class Sink:
            buf = io.BytesIO()

            def write(self, data: bytes) -> None:
                self.buf.write(data)

            def close(self):
                peer.files.append((meta.name, self.buf.getvalue()))
                return meta.name

            def abort(self) -> None:
                pass

        return Sink()

    def on_state(self, state, error, message):
        self.states.append((state, error))
        if state == State.CONNECTED:
            self.connected.set()
        if state == State.CLOSED:
            self.closed.set()

    def on_offer(self, offer):
        self.offers.put(offer)
        if self.accept:
            self.session.accept(offer.id)
        else:
            self.session.decline(offer.id)

    def on_received(self, offer_id):
        self.received.set()

    def on_away(self, away):
        self.away.append(away)

    def on_cancelled(self, incoming, offer_id):
        self.cancelled.append(incoming)

    @property
    def error(self) -> str | None:
        return self.states[-1][1] if self.states and self.states[-1][0] == State.CLOSED else None


def bytes_out(name: str, data: bytes) -> Outgoing:
    return Outgoing(name, len(data), lambda: io.BytesIO(data))


def pair(relay: FakeRelay, **kw) -> tuple[Peer, Peer]:
    host, guest = Peer(relay, **kw), Peer(relay, **kw)
    code = host.session.host()
    assert code
    guest.session.join(code.upper().replace("-", " "))
    assert host.connected.wait(10) and guest.connected.wait(10)
    return host, guest


def leave(*peers: Peer) -> None:
    for p in peers:
        p.session.close()
    for p in peers:
        assert p.closed.wait(10)


def test_files_both_ways():
    relay = FakeRelay()
    host, guest = pair(relay)
    assert host.session.peer_app == guest.session.peer_app == "test"
    big = content(2 * 1024 * 1024 + 5, 8)  # several acknowledgements, not a whole number of chunks
    files = [bytes_out("big.bin", big), bytes_out("empty.txt", b""), bytes_out("chunk.bin", content(CHUNK, 3))]
    assert guest.session.send(files) == SendResult.SENT
    assert host.received.wait(10)
    assert [n for n, _ in host.files] == ["big.bin", "empty.txt", "chunk.bin"]
    assert sha(host.files[0][1]) == sha(big) and host.files[1][1] == b""
    back = content(1_000_003, 11)
    assert host.session.send([bytes_out("../../back.bin", back)]) == SendResult.SENT
    assert guest.received.wait(10)
    assert guest.files == [("back.bin", back)]  # a name never carries a folder
    host.session.close()
    assert guest.closed.wait(10) and guest.error == "peer-left"
    assert host.closed.wait(10) and host.error is None


def test_wrong_code_closes_both():
    relay = FakeRelay()
    host, guest = Peer(relay), Peer(relay)
    code = host.session.host()
    number, w1, _w2 = code.split("-")
    other = next(w for w in WORDS if w != _w2)
    guest.session.join(f"{number}-{w1}-{other}")
    assert host.closed.wait(10) and guest.closed.wait(10)
    assert "wrong-code" in (host.error, guest.error)
    assert not host.connected.is_set() and not guest.connected.is_set()


def test_relay_errors():
    relay = FakeRelay()
    nobody = Peer(relay)
    nobody.session.join("42-guitar-orbit")
    assert nobody.closed.wait(10) and nobody.error == "no-room"
    assert "no room with that code" in MESSAGES["no-room"]
    host, guest = pair(relay)
    late = Peer(relay)
    late.session.join(host.session.code)
    assert late.closed.wait(10) and late.error == "full"
    leave(host, guest)


def test_busy_numbers_are_skipped():
    relay = FakeRelay()
    relay.taken = {str(n) for n in range(1, 100)}  # every short number is in use
    host = Peer(relay)
    code = host.session.host()
    assert code and int(code.split("-")[0]) >= 100
    leave(host)


def test_decline_and_cancel():
    relay = FakeRelay()
    host, guest = pair(relay)
    host.accept = False
    assert guest.session.send([bytes_out("a.txt", b"hi")]) == SendResult.DECLINED
    host.accept = True
    # The receiver stops a transfer part way: the sender hears it.
    first = threading.Event()
    real = host._sink

    def slow_sink(meta):
        first.set()
        return real(meta)

    host.session._sinks = slow_sink  # noqa: SLF001
    result: list = []
    data = content(8 * 1024 * 1024, 1)
    t = threading.Thread(target=lambda: result.append(guest.session.send([bytes_out("big", data)])))
    t.start()
    host.offers.get(timeout=10)  # the one declined above
    offer = host.offers.get(timeout=10)
    assert first.wait(10)
    host.session.cancel(offer.id)
    t.join(10)
    assert result == [SendResult.CANCELLED]
    assert guest.cancelled == [False]
    # The room is still open.
    assert guest.session.send([bytes_out("after.txt", b"still here")]) == SendResult.SENT
    leave(host, guest)


def test_resume_after_a_dropped_connection():
    relay = FakeRelay()
    host, guest = pair(relay)
    dropped = threading.Event()
    gone: set = set()
    count = [0]

    def drop_once(sock, frame):
        # Part way through, the guest's connection drops (a laptop changing networks).
        if sock.role == "guest" and frame[0] == 0x45:
            if sock in gone:
                return False  # like a real connection: nothing after the lost frame gets through
            count[0] += 1
            if count[0] == 40 and not dropped.is_set():
                dropped.set()
                gone.add(sock)
                threading.Thread(target=sock.drop).start()
                return False
        return True

    relay.binary_filter = drop_once
    data = content(5 * 1024 * 1024 + 1, 5)
    assert guest.session.send([bytes_out("trip.bin", data)]) == SendResult.SENT
    assert dropped.is_set()
    assert host.received.wait(10)
    assert sha(host.files[0][1]) == sha(data)
    assert guest.away[:2] == [Away.SELF, None]
    leave(host, guest)


# ------------------------------------------------------------------ files on disk


def test_file_sink(tmp_path):
    (tmp_path / "a.txt").write_text("old")
    sink = FileSink(tmp_path, IncomingFile("../a.txt", 3))
    sink.write(b"new")
    assert sink.close() == tmp_path / "a (1).txt"
    assert (tmp_path / "a.txt").read_text() == "old" and (tmp_path / "a (1).txt").read_text() == "new"
    broken = save_to(tmp_path)(IncomingFile("half.bin", 10))
    broken.write(b"12345")
    broken.abort()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a (1).txt", "a.txt"]
    with pytest.raises(ValueError, match="folder"):
        outgoing(tmp_path)
    o = outgoing(tmp_path / "a.txt")
    assert (o.name, o.size, o.type) == ("a.txt", 3, "text/plain")
    with o.open() as f:
        assert f.read() == b"old"


# ------------------------------------------------------------------ sfe room


def test_cli_send_and_receive(tmp_path, monkeypatch, capsys):
    relay = FakeRelay()
    monkeypatch.setattr(room_cli, "connector", relay.connect)
    one, two = tmp_path / "one.bin", tmp_path / "two.txt"
    one.write_bytes(content(300_000, 1))
    two.write_text("hello")
    codes: queue.Queue = queue.Queue()
    real_host = RoomSession.host

    def host(self):
        code = real_host(self)
        codes.put(code)
        return code

    monkeypatch.setattr(RoomSession, "host", host)
    result: list = []
    t = threading.Thread(target=lambda: result.append(cli.main(["room", "send", str(one), str(two), "--relay", RELAY])))
    t.start()
    code = codes.get(timeout=10)
    out = tmp_path / "got"
    assert cli.main(["room", "receive", "--code", code, "-o", str(out), "--yes", "--relay", RELAY]) == 0
    t.join(10)
    assert result == [0]
    assert (out / "one.bin").read_bytes() == one.read_bytes()
    assert (out / "two.txt").read_text() == "hello"
    printed = capsys.readouterr()
    assert f"Room code: {code}" in printed.out and "Sent." in printed.out
    assert not [p for p in out.iterdir() if p.name.startswith(".sfe-")]


def test_cli_receive_asks_first(tmp_path, monkeypatch, capsys):
    relay = FakeRelay()
    monkeypatch.setattr(room_cli, "connector", relay.connect)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))  # not a terminal: nothing is accepted without --yes
    sender = Peer(relay)
    code = sender.session.host()
    result: list = []
    t = threading.Thread(
        target=lambda: result.append(cli.main(["room", "receive", "--code", code, "-o", str(tmp_path)]))
    )
    t.start()
    assert sender.connected.wait(10)
    assert sender.session.send([bytes_out("x.txt", b"x")]) == SendResult.DECLINED
    t.join(10)
    assert result == [1]
    assert "--yes" in capsys.readouterr().err
    assert not (tmp_path / "x.txt").exists()


def test_cli_usage_errors(tmp_path, capsys):
    assert cli.main(["room", "send", str(tmp_path / "missing.txt")]) == 2
    assert cli.main(["room", "send", str(tmp_path)]) == 2
    assert "folder" in capsys.readouterr().err
    assert cli.main(["room", "receive", "--code", "seven-guitar-orbit", "-o", str(tmp_path)]) == 2
    assert "number and two words" in capsys.readouterr().err


# ------------------------------------------------------------------ with the website, through a real relay

REAL_RELAY = os.environ.get("SFE_ROOM_RELAY")
needs_relay = pytest.mark.skipif(
    not REAL_RELAY, reason="set SFE_ROOM_RELAY to a running relay to test with the website"
)


@pytest.fixture(autouse=True)
def _website_engine(request):
    # With a relay set (as in CI), a missing node or web/node_modules is a failure, not a quiet skip.
    if REAL_RELAY and request.node.get_closest_marker("skipif") is not None:
        assert shutil.which("node"), "the website tests need node"
        assert (REPO / "web/node_modules").is_dir(), "run npm ci in web/ first"


class WebPeer:
    """web/scripts/room-peer.mjs in a node process; its lines go to a queue."""

    def __init__(self, mode: str, files: str, expect: str = "") -> None:
        self.lines: queue.Queue[str] = queue.Queue()
        args = ["node", "scripts/room-peer.mjs", REAL_RELAY, mode, files] + ([expect] if expect else [])
        self.process = subprocess.Popen(
            args, cwd=REPO / "web", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        for line in self.process.stdout:
            self.lines.put(line.rstrip("\n"))

    def next(self, prefix: str) -> str:
        deadline = time.monotonic() + 60
        while True:
            line = self.lines.get(timeout=max(0.1, deadline - time.monotonic()))
            if line.startswith(prefix):
                return line
            if line.startswith("CLOSED"):
                raise AssertionError(f"web peer closed early: {line}")


@needs_relay
def test_desktop_joins_a_web_room():
    web = WebPeer("host", "from-web.bin:700000:7")
    try:
        code = web.next("CODE").split(" ")[1]
        me = Peer(None, url=REAL_RELAY, app="desktop")
        me.session.join(code)
        assert me.connected.wait(30)
        assert me.session.peer_app == "interop"
        big = content(2 * 1024 * 1024 + 5, 8)
        sent = me.session.send([bytes_out("from-desktop.bin", big), bytes_out("nothing.txt", b"")])
        assert sent == SendResult.SENT
        assert web.next("FILE") == f"FILE from-desktop.bin {len(big)} {sha(big)}"
        assert web.next("FILE") == f"FILE nothing.txt 0 {sha(b'')}"
        assert me.received.wait(30)
        assert me.files == [("from-web.bin", content(700000, 7))]
        me.session.close()
        assert web.next("CLOSED") == "CLOSED peer-left"
    finally:
        web.process.kill()


@needs_relay
def test_web_joins_a_desktop_room():
    me = Peer(None, url=REAL_RELAY, app="desktop")
    code = me.session.host()
    assert code
    web = WebPeer(code, "one.bin:65536:9,two.bin:131073:10")
    try:
        assert me.connected.wait(30)
        assert me.received.wait(30)
        assert [n for n, _ in me.files] == ["one.bin", "two.bin"]
        assert sha(me.files[1][1]) == sha(content(131073, 10))
        back = content(1_000_003, 11)
        assert me.session.send([bytes_out("back.bin", back)]) == SendResult.SENT
        assert web.next("FILE") == f"FILE back.bin {len(back)} {sha(back)}"
        web.next("CLOSED")
        assert me.closed.wait(30) and me.error == "peer-left"
    finally:
        web.process.kill()


@needs_relay
def test_cli_with_the_website(tmp_path, monkeypatch):
    """``sfe room receive`` starts a room, and the website's engine joins it and sends a file."""
    codes: queue.Queue = queue.Queue()
    real_host = RoomSession.host

    def host(self):
        code = real_host(self)
        codes.put(code)
        return code

    monkeypatch.setattr(RoomSession, "host", host)
    out = tmp_path / "in"
    result: list = []
    args = ["room", "receive", "-o", str(out), "--yes", "--relay", REAL_RELAY]
    t = threading.Thread(target=lambda: result.append(cli.main(args)))
    t.start()
    web = WebPeer(codes.get(timeout=30), "web.bin:250000:4")
    try:
        t.join(60)
        assert result == [0]
        assert (out / "web.bin").read_bytes() == content(250000, 4)
        web.next("CLOSED")
    finally:
        web.process.kill()
