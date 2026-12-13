"""An in-memory stand-in for the room relay (relay/src/index.js), for tests
that run without network. It follows the rules in docs/ROOMS.md: one host and
one guest per room, error codes, `peer`, `away`/`back` with resume tokens,
`ping`/`pong`, and the room ending when a side leaves with "bye".
"""

from __future__ import annotations

import json
import queue
import secrets
import threading
from urllib.parse import parse_qs, urlparse


class _Room:
    def __init__(self) -> None:
        self.sockets: dict[str, FakeSocket | None] = {"host": None, "guest": None}
        self.tokens: dict[str, str] = {}
        self.guest_joined = False
        self.closed = False


class FakeSocket:
    def __init__(self, relay: FakeRelay, events) -> None:
        self.relay = relay
        self.events = events
        self.room: _Room | None = None
        self.role = ""
        self.closed = False
        self.sent_frames = 0
        self._q: queue.Queue = queue.Queue()
        threading.Thread(target=self._deliver, daemon=True).start()

    def _deliver(self) -> None:
        while True:
            kind, value = self._q.get()
            try:
                if kind == "text":
                    self.events.on_text(value)
                elif kind == "binary":
                    self.events.on_binary(value)
                else:
                    self.events.on_closed()
                    return
            except Exception:
                pass

    # Called by the relay.
    def _text(self, m) -> None:
        self._q.put(("text", m if isinstance(m, str) else json.dumps(m)))

    def _end(self) -> None:
        if not self.closed:
            self.closed = True
            self._q.put(("closed", None))

    # The RelaySocket interface.
    def send(self, data: bytes) -> bool:
        if self.closed:
            return False
        self.sent_frames += 1
        self.relay._forward(self, bytes(data))
        return True

    def send_text(self, text: str) -> bool:
        if self.closed:
            return False
        if text == "ping":
            self._text("pong")
        return True

    def close(self) -> None:
        self.relay._left(self, bye=True)

    def drop(self) -> None:
        self.relay._left(self, bye=False)


class FakeRelay:
    def __init__(self) -> None:
        self.rooms: dict[str, _Room] = {}
        self.lock = threading.RLock()
        self.taken: set[str] = set()  # numbers that report "taken"
        self.binary_filter = None  # (socket, frame) -> bool, False drops the frame

    def connect(self, url: str, events, timeout: float) -> FakeSocket:
        u = urlparse(url)
        nameplate = u.path.rsplit("/", 1)[-1]
        q = parse_qs(u.query)
        role = q.get("role", [""])[0]
        resume = q.get("resume", [None])[0]
        sock = FakeSocket(self, events)
        with self.lock:
            room = self.rooms.get(nameplate)
            if resume:
                if not room or room.closed or room.tokens.get(role) != resume:
                    return self._refuse(sock, "no-room")
                old = room.sockets[role]
                if old:
                    old._end()
                self._attach(sock, room, role)
                sock._text({"t": "ready", "resume": resume, "resumed": True})
                other = room.sockets["guest" if role == "host" else "host"]
                if other:
                    other._text({"t": "back"})
                return sock
            if role == "host":
                if nameplate in self.taken or (room and not room.closed):
                    return self._refuse(sock, "taken")
                room = _Room()
                self.rooms[nameplate] = room
            elif role == "guest":
                if not room or room.closed or room.sockets["host"] is None:
                    return self._refuse(sock, "no-room")
                if room.guest_joined:
                    return self._refuse(sock, "full")
                room.guest_joined = True
            else:
                return self._refuse(sock, "bad-request")
            room.tokens[role] = secrets.token_hex(8)
            self._attach(sock, room, role)
            sock._text({"t": "ready", "resume": room.tokens[role]})
            if role == "guest":
                room.sockets["host"]._text({"t": "peer"})
        return sock

    def _refuse(self, sock: FakeSocket, code: str) -> FakeSocket:
        sock._text({"t": "error", "code": code})
        sock._end()
        return sock

    @staticmethod
    def _attach(sock: FakeSocket, room: _Room, role: str) -> None:
        sock.room = room
        sock.role = role
        room.sockets[role] = sock

    def _forward(self, sock: FakeSocket, frame: bytes) -> None:
        with self.lock:
            room = sock.room
            if not room or room.sockets.get(sock.role) is not sock:
                return
            if self.binary_filter and not self.binary_filter(sock, frame):
                return
            other = room.sockets["guest" if sock.role == "host" else "host"]
            if other:
                other._q.put(("binary", frame))

    def _left(self, sock: FakeSocket, bye: bool) -> None:
        with self.lock:
            room = sock.room
            if sock.closed or not room or room.sockets.get(sock.role) is not sock:
                sock._end()
                return
            other_role = "guest" if sock.role == "host" else "host"
            other = room.sockets[other_role]
            room.sockets[sock.role] = None
            sock._end()
            if not bye and room.guest_joined and other:
                other._text({"t": "away"})
                return
            room.closed = True
            if other:
                other._text({"t": "closed", "code": "peer-left"})
                other._end()
