"""A room session: two devices joined by a room code, sending files to each
other end-to-end encrypted.

The protocol is in docs/ROOMS.md; this is the same engine as
web/src/rooms/session.js and the Android app's RoomSession.kt. The desktop app
always goes through the relay (no direct link), which only ever sees
encrypted frames.

``host()`` and ``join()`` block until the room is open and ``send()`` blocks
until the transfer ends, so call them off a UI thread. Listener methods run on
the session's own thread, one at a time.
"""

from __future__ import annotations

import contextlib
import enum
import hashlib
import json
import queue
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, BinaryIO, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sfe.core.paths import safe_filename, safe_folders
from sfe.i18n import N_
from sfe.rooms import spake2
from sfe.rooms.code import make_code, nameplate_for, parse_code
from sfe.rooms.relay import Connector, RelaySocket, websocket_connector

PROTOCOL = 1  # "v" in hello; never changes
PROTOCOL_MAX = 2  # "max" in hello: protocol 2 adds folders and continuing (docs/ROOMS.md)
CHUNK = 64 * 1024
WINDOW = 4 * 1024 * 1024  # unacknowledged bytes in flight
ACK_EVERY = 1024 * 1024
MAX_FILES = 1000
MAX_FILES_2 = 10_000
FRAME_PAKE = 0x50  # P
FRAME_CONFIRM = 0x43  # C
FRAME_SEALED = 0x45  # E
FRAME_RESUME = 0x52  # R: after a dropped connection, how many sealed frames arrived
FRAME_RESENT = 0x46  # F: a sealed frame sent again, with its number
MSG_JSON = 0x01
MSG_DATA = 0x02

CONNECT_TIMEOUT = 15.0  # one try at reaching the relay
CONNECT_TRIES = 3
EXCHANGE_TIMEOUT = 30.0
PING_EVERY = 25.0
PONG_LATE = 20.0  # a ping unanswered this long: the connection is gone
RESUME_FOR = 180.0  # how long a device that dropped out keeps trying to come back
RESUME_RETRY = 2.0
RING_BYTES = 12 * 1024 * 1024  # sent frames kept to send again after a drop

# What to tell the person for each way a room can end. Same wording as the website, "app" for "page".
MESSAGES = {
    "no-room": N_("There's no room with that code. Check the number, or ask for a new code."),
    "full": N_("Someone has already joined that room. Ask the sender for a new code."),
    "wrong-code": N_(
        "The code didn't match, so the room closed. If you typed it, check it with the other person. "
        "A new room is needed either way."
    ),
    "peer-left": N_("The other device left the room."),
    "expired": N_("The room closed because it was open too long."),
    "too-large": N_("The room closed: a message was too large."),
    "taken": N_("Could not open a room right now. Try again."),
    "network": N_("Couldn't reach the room server. Check your internet connection and try again."),
    "timeout": N_("The other device stopped responding."),
    "protocol": N_("The other device sent something this version does not understand."),
    "bad-request": N_("The room server refused the request."),
    "away-too-long": N_("The other device didn't come back in time, so the room closed."),
    "lost-connection": N_(
        "This device lost its connection to the room and couldn't get back in time, so the room closed."
    ),
    "host-away": N_(
        "The device that made this room isn't answering anymore. Its page may have gone to sleep. "
        "Ask them for a new code, and to keep the room open on screen until you join."
    ),
    "asleep": N_(
        "The room closed because this app was asleep when the other device tried to join. "
        "Start a new room, and keep the app open until they join."
    ),
}


def _reason(m: dict) -> str | None:
    """The reason for a relay notice: newer relays explain more in "why"."""
    why = m.get("why")
    return why if isinstance(why, str) and why in MESSAGES else m.get("code")


class State(enum.Enum):
    IDLE = "idle"
    WAITING = "waiting"
    CONNECTING = "connecting"
    VERIFYING = "verifying"
    CONNECTED = "connected"
    CLOSED = "closed"


class Away(enum.Enum):
    SELF = "self"  # this device is getting back into the room
    PEER = "peer"  # the other device stepped away


class SendResult(enum.Enum):
    SENT = "sent"
    DECLINED = "declined"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class IncomingFile:
    name: str
    size: int
    type: str = ""
    folders: tuple[str, ...] = ()  # cleaned, from the sender's "path" (protocol 2)
    mtime: int | None = None


@dataclass(frozen=True)
class Offer:
    id: int
    files: list[IncomingFile]
    total: int


@dataclass(frozen=True)
class Progress:
    incoming: bool
    id: int
    done: int
    total: int
    finished: bool = False


@dataclass(frozen=True)
class ReceivedFile:
    id: int
    index: int
    file: IncomingFile
    result: Any


@dataclass
class Outgoing:
    name: str
    size: int
    open: Callable[[], BinaryIO]
    type: str = ""
    folders: tuple[str, ...] = ()  # the folders it sits in, top first (protocol 2)
    mtime: int | None = None  # when it last changed, whole seconds; lets the receiver continue


class FileChangedError(Exception):
    """A continued file doesn't match what arrived last time."""

    def __init__(self, name: str) -> None:
        super().__init__(f"{name} changed since last time. Send it again.")
        self.name = name


class Sink(Protocol):
    """Where a received file goes. Called on the session thread."""

    def write(self, data: bytes) -> None: ...

    def close(self, sha256: str | None) -> Any:
        """The last byte arrived. ``sha256`` (protocol 2) is the whole file's; raise FileChangedError if
        it doesn't match."""

    def abort(self) -> None: ...


class Saver(Protocol):
    """Where received files go. Called on the session thread."""

    def plan(self, offer: Offer) -> dict[int, int]:
        """An offer was accepted. Bytes already here for each file, to continue from (protocol 2)."""

    def open(self, offer_id: int, index: int, meta: IncomingFile, at: int) -> Sink:
        """File ``index`` starts, its data from byte ``at``."""

    def done(self, offer_id: int) -> None:
        """Every file arrived."""

    def stop(self, offer_id: int, keep: bool) -> None:
        """The transfer stopped part way; the open sink, if any, was already aborted or kept.
        ``keep``: the room closed during a protocol 2 transfer, so keep what arrived to continue later."""


class _Hashed:
    """Wraps a sink from a plain factory: checks the whole-file hash itself."""

    def __init__(self, sink: Any) -> None:
        self.sink = sink
        self.h = hashlib.sha256()

    def write(self, data: bytes) -> None:
        self.sink.write(data)
        self.h.update(data)

    def close(self, sha256: str | None) -> Any:
        if sha256 is not None and self.h.hexdigest() != sha256:
            self.sink.abort()
            raise FileChangedError(getattr(self.sink, "name", "A file"))
        return self.sink.close()

    def abort(self) -> None:
        self.sink.abort()


class _FactorySaver:
    """A Saver from a function that makes a sink for each file. It never continues."""

    def __init__(self, factory: Callable[[IncomingFile], Any]) -> None:
        self.factory = factory

    def plan(self, offer: Offer) -> dict[int, int]:
        return {}

    def open(self, offer_id: int, index: int, meta: IncomingFile, at: int) -> Sink:
        if at:
            raise OSError("Nothing kept to continue from")
        return _Hashed(self.factory(meta))

    def done(self, offer_id: int) -> None:
        pass

    def stop(self, offer_id: int, keep: bool) -> None:
        pass


class Listener:
    """Override what you need. Runs on the session thread."""

    def on_state(self, state: State, error: str | None, message: str | None) -> None: ...
    def on_code(self, code: str) -> None: ...
    def on_offer(self, offer: Offer) -> None: ...
    def on_progress(self, progress: Progress) -> None: ...
    def on_file(self, file: ReceivedFile) -> None: ...
    def on_received(self, offer_id: int) -> None: ...
    def on_cancelled(self, incoming: bool, offer_id: int) -> None: ...
    def on_save_failed(self, offer_id: int, message: str) -> None: ...
    def on_away(self, away: Away | None) -> None: ...
    def on_changed(self, incoming: bool, offer_id: int, names: list[str]) -> None:
        """Continued files that changed since last time, so didn't arrive (protocol 2)."""


class _SaveFailedError(Exception):
    def __init__(self, offer_id: int, cause: Exception) -> None:
        super().__init__(str(cause))
        self.offer_id = offer_id
        self.cause = cause


class _Future:
    """A value set once, waited for from another thread."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._value: Any = None

    def set(self, value: Any) -> None:
        if not self._event.is_set():
            self._value = value
            self._event.set()

    def done(self) -> bool:
        return self._event.is_set()

    def get(self, timeout: float | None = None) -> Any:
        if not self._event.wait(timeout):
            raise TimeoutError
        return self._value


class _Conn:
    def __init__(self) -> None:
        self.stale = False
        self.socket: RelaySocket | None = None
        self.last_ping = 0.0
        self.last_pong = 0.0


class _OutJob:
    def __init__(self, offer_id: int, total: int) -> None:
        self.id = offer_id
        self.total = total
        self.reply = _Future()
        self.received = _Future()
        self.starts: Any = None  # "from" in the accept
        self.changed: list[int] = []
        self.sent = 0
        self.acked = 0
        self.cancelled = False
        self.cond = threading.Condition()

    def wake(self) -> None:
        with self.cond:
            self.cond.notify_all()


class _InJob:
    def __init__(self, offer_id: int, files: list[IncomingFile]) -> None:
        self.id = offer_id
        self.files = files
        self.total = sum(f.size for f in files)
        self.accepted = False
        self.index = -1
        self.sink: Sink | None = None
        self.starts: dict[int, int] = {}
        self.changed: list[int] = []
        self.file_bytes = 0
        self.received = 0
        self.last_ack = 0


def _counter(n: int) -> bytes:
    return n.to_bytes(8, "big")


def _nonce(n: int) -> bytes:
    return b"\0\0\0\0" + n.to_bytes(8, "big")


def _is_sha256(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _as_int(v: Any) -> int | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, float) and v.is_integer() and abs(v) < 9e15:
        return int(v)
    return None


class RoomSession:
    def __init__(
        self,
        relay_url: str,
        listener: Listener,
        saver: Saver | Callable[[IncomingFile], Any],
        connector: Connector = websocket_connector,
        app: str = "desktop",
        connect_timeout: float = CONNECT_TIMEOUT,
    ) -> None:
        base = relay_url.rstrip("/")
        if base.startswith("http"):
            base = "ws" + base[4:]
        self._base = base
        self._listener = listener
        # A plain function that makes a sink for each file still works; it never continues a transfer.
        self._saver: Saver = saver if hasattr(saver, "plan") else _FactorySaver(saver)  # type: ignore[assignment]
        self._proto = 1
        self._max = PROTOCOL_MAX  # tests set 1 to act like an older app
        self._connector = connector
        self._app = app
        self._connect_timeout = connect_timeout

        self.state = State.IDLE
        self.code: str | None = None
        self.role: str | None = None
        self.peer_app: str | None = None
        self.away: Away | None = None

        self._tasks: queue.Queue[Callable[[], None] | None] = queue.Queue()
        self._thread = threading.Thread(target=self._loop, name="sfe-room", daemon=True)
        self._thread.start()
        self._timers: list[threading.Timer] = []

        self._socket: RelaySocket | None = None
        self._conn: _Conn | None = None
        self._nameplate: str | None = None
        self._token: str | None = None
        self._peer_resume = False
        self._held = False  # sealed frames are kept, not sent, until the other side says what reached it
        self._ring: deque[tuple[int, bytes]] = deque()
        self._ring_bytes = 0
        self._reconnecting = False
        self._awaiting_resume = False
        self._keepalive: threading.Event | None = None
        self._exchange_timer: threading.Timer | None = None
        self._w = 1
        self._pake: spake2.State | None = None
        self._early_pake: bytes | None = None
        self._keys: spake2.Result | None = None
        self._confirmed = False
        self._send_lock = threading.RLock()
        self._send_key: AESGCM | None = None
        self._recv_key: AESGCM | None = None
        self._send_count = 0
        self._recv_count = 0
        self._got_hello = False
        self._closing = False
        self._outgoing: _OutJob | None = None
        self._incoming: _InJob | None = None
        self._discarding: int | None = None
        self._offer_seq = 0
        self._jobs_lock = threading.Lock()

    # ------------------------------------------------------------ the session thread

    def _loop(self) -> None:
        while True:
            task = self._tasks.get()
            if task is None:
                return
            try:
                task()
            except _SaveFailedError as e:
                self._save_failed(e)
            except Exception:
                self._fail("protocol")

    def _post(self, fn: Callable[[], None]) -> None:
        if self._thread.is_alive():
            self._tasks.put(fn)

    def _later(self, delay: float, fn: Callable[[], None]) -> threading.Timer:
        t = threading.Timer(delay, lambda: self._post(fn))
        t.daemon = True
        t.start()
        self._timers.append(t)
        return t

    def _set_state(self, s: State, error: str | None = None) -> None:
        self.state = s
        message = MESSAGES.get(error, MESSAGES["protocol"]) if error else None
        self._listener.on_state(s, error, message)

    # ------------------------------------------------------------ opening

    def host(self) -> str | None:
        """Open a new room. Returns the code to give the other person, or None if it failed (see on_state)."""
        self.role = "host"
        network_tries = 0
        for attempt in range(12):
            nameplate = nameplate_for(attempt)
            result = self._connect(nameplate, "host")
            if self._closing:
                return None
            if result == "taken":
                continue
            if result == "network":
                network_tries += 1
                if network_tries < CONNECT_TRIES:
                    continue
            if result != "ready":
                self._post(lambda r=result: self._fail(r))
                return None
            self._nameplate = nameplate
            code = make_code(nameplate)
            self._w = spake2.password_scalar(code)
            self.code = code

            def opened(c: str = code) -> None:
                self._set_state(State.WAITING)
                self._listener.on_code(c)

            self._post(opened)
            return code
        self._post(lambda: self._fail("taken"))
        return None

    def join(self, text: str) -> None:
        """Join the room for a code. Raises CodeError with a message to show if the code is malformed."""
        code, nameplate = parse_code(text)
        self.role = "guest"
        self.code = code
        self._w = spake2.password_scalar(code)
        self._post(lambda: self._set_state(State.CONNECTING))
        result = "network"
        for _ in range(CONNECT_TRIES):
            result = self._connect(nameplate, "guest")
            if self._closing:
                return
            if result != "network":
                break
        if result != "ready":
            self._post(lambda: self._fail(result))
            return
        self._nameplate = nameplate
        self._post(self._begin_exchange)

    def _connect(self, nameplate: str, role: str, resume: str | None = None) -> str:
        result = _Future()
        mine = _Conn()
        session = self

        class Events:
            def on_text(self, text: str) -> None:
                if text == "pong":
                    mine.last_pong = time.monotonic()
                    return
                try:
                    m = json.loads(text)
                except ValueError:
                    return
                if not isinstance(m, dict):
                    return
                if not result.done():
                    if m.get("t") == "ready":
                        if isinstance(m.get("resume"), str):
                            session._token = m["resume"]
                        result.set("ready")
                    else:
                        result.set(_reason(m) or "bad-request")
                    return
                if not mine.stale:
                    session._post(lambda: None if mine.stale else session._on_relay_notice(m))

            def on_binary(self, data: bytes) -> None:
                # Frames still arriving on a connection we gave up on are not counted.
                if not mine.stale:
                    session._post(lambda: None if mine.stale else session._handle_frame(data))

            def on_closed(self) -> None:
                if not result.done():
                    result.set("network")
                else:
                    session._post(lambda: session._on_relay_closed() if session._conn is mine else None)

        back = f"&resume={resume}" if resume else ""
        try:
            sock = self._connector(
                f"{self._base}/v1/rooms/{nameplate}?role={role}{back}", Events(), self._connect_timeout
            )
        except Exception:
            return "network"
        mine.socket = sock
        try:
            r = result.get(self._connect_timeout)
        except TimeoutError:
            r = "network"
        if r == "ready" and self._closing:
            with contextlib.suppress(Exception):
                sock.close()
            return "closed"
        if r == "ready":
            mine.last_pong = time.monotonic()
            self._conn = mine
            self._socket = sock
            self._start_keepalive(mine)
        else:
            mine.stale = True
            with contextlib.suppress(Exception):
                sock.close()
        return r

    def _start_keepalive(self, c: _Conn) -> None:
        if self._keepalive:
            self._keepalive.set()
        stop = threading.Event()
        self._keepalive = stop

        def run() -> None:
            while not stop.wait(PING_EVERY):
                self._post(lambda: self._ping(c))

        threading.Thread(target=run, name="sfe-room-ping", daemon=True).start()

    def _ping(self, c: _Conn) -> None:
        if self._conn is not c:
            return
        now = time.monotonic()
        # A laptop that slept can keep a connection that looks open but is gone.
        if c.last_ping > c.last_pong and now - c.last_ping > PONG_LATE:
            self._drop_relay(c)
            return
        if c.last_pong >= c.last_ping:
            c.last_ping = now
        if not (c.socket and c.socket.send_text("ping")):
            self._drop_relay(c)

    def _resumable(self) -> bool:
        """Both devices and the relay can pick up a dropped connection."""
        return self._token is not None and self._peer_resume and self.state == State.CONNECTED

    def _drop_relay(self, c: _Conn) -> None:
        """Stop using a relay connection, as if it had closed."""
        if self._conn is not c:
            return
        with contextlib.suppress(Exception):
            if c.socket:
                c.socket.drop()
        self._on_relay_closed()

    def _set_away(self, a: Away | None) -> None:
        if self.away == a:
            return
        self.away = a
        if self.state != State.CLOSED:
            self._listener.on_away(a)

    def _on_relay_notice(self, m: dict) -> None:
        t = m.get("t")
        if t == "peer":
            if self.role == "host" and self.state == State.WAITING:
                self._begin_exchange()
        elif t == "away":
            # The other device dropped out. Keep what we send until it is back and says what it has.
            if self._resumable():
                with self._send_lock:
                    self._held = True
                self._set_away(Away.PEER)
        elif t == "back":
            if self.away == Away.PEER:
                self._set_away(None)
        elif t in ("closed", "error"):
            self._fail(_reason(m) or "peer-left")

    def _on_relay_closed(self) -> None:
        if self.state == State.CLOSED:
            return
        if self._conn:
            self._conn.stale = True
        self._conn = None
        self._socket = None
        if self._keepalive:
            self._keepalive.set()
        if self._resumable():
            self._reconnect()
            return
        self._fail("peer-left" if self.state == State.CONNECTED else "network")

    def _reconnect(self) -> None:
        """Our connection to the relay dropped: get back into the room and carry on."""
        if self._reconnecting:
            return
        self._reconnecting = True
        with self._send_lock:
            self._held = True
        self._awaiting_resume = True
        self._set_away(Away.SELF)
        n, r, t = self._nameplate, self.role, self._token
        if not (n and r and t):
            self._fail("lost-connection")
            return

        def run() -> None:
            until = time.monotonic() + RESUME_FOR
            try:
                while self.state != State.CLOSED and not self._closing:
                    result = self._connect(n, r, t)
                    if self.state == State.CLOSED or self._closing:
                        if self._conn and self._conn.socket:
                            self._conn.socket.close()
                        return
                    if result == "ready":

                        def back() -> None:
                            self._set_away(None)
                            self._ask_resume()

                        self._post(back)
                        return
                    # The room is gone: the other device left, or this one was away too long.
                    if result != "network" or time.monotonic() >= until:
                        self._post(lambda: self._fail("lost-connection"))
                        return
                    time.sleep(RESUME_RETRY)
            finally:
                self._reconnecting = False

        threading.Thread(target=run, name="sfe-room-reconnect", daemon=True).start()

    def _ask_resume(self) -> None:
        """Tell the other device how much reached us; it answers the same and sends what we missed."""
        with self._send_lock:
            self._held = True
        self._awaiting_resume = True
        self._send_raw(bytes([FRAME_RESUME, 0]) + _counter(self._recv_count))

    def _on_resume_frame(self, frame: bytes) -> None:
        if len(frame) != 10 or not self._confirmed or not self._peer_resume:
            self._fail("protocol")
            return
        theirs = int.from_bytes(frame[2:10], "big")
        if frame[1] == 0:
            self._send_raw(bytes([FRAME_RESUME, 1]) + _counter(self._recv_count))
            self._resend(theirs)
        else:
            self._awaiting_resume = False
            with self._send_lock:
                held = self._held
            if held:
                self._resend(theirs)

    def _resend(self, start: int) -> None:
        """Send again every sealed frame from number ``start`` on, then carry on as normal."""
        with self._send_lock:
            if start > self._send_count:
                self._fail("protocol")
                return
            first = self._ring[0][0] if self._ring else self._send_count
            if start < first:
                self._fail("lost-connection")
                return
            s = self._socket
            for n, frame in self._ring:
                if n < start:
                    continue
                if not (s and s.send(bytes([FRAME_RESENT]) + _counter(n) + frame[1:])):
                    self._post(self._on_send_failed)
                    return
            self._held = False
        if self.away == Away.PEER:
            self._set_away(None)
        job = self._outgoing
        if job:
            job.wake()

    def _on_send_failed(self) -> None:
        if self.state == State.CLOSED:
            return
        c = self._conn
        if self._resumable():
            if c:
                self._drop_relay(c)
        else:
            self._fail("peer-left")

    def _begin_exchange(self) -> None:
        if self.state == State.CLOSED:
            return
        self._set_state(State.VERIFYING)
        st = spake2.start("A" if self.role == "host" else "B", self._w)
        self._pake = st
        self._send_raw(bytes([FRAME_PAKE]) + st.message)

        def too_slow() -> None:
            if self.state == State.VERIFYING:
                self._fail("timeout")

        self._exchange_timer = self._later(EXCHANGE_TIMEOUT, too_slow)
        if self._early_pake:
            early, self._early_pake = self._early_pake, None
            self._handle_frame(early)

    # ------------------------------------------------------------ frames

    def _send_raw(self, frame: bytes) -> None:
        with self._send_lock:
            s = self._socket
            if not (s and s.send(frame)):
                self._post(lambda: self._on_send_failed() if self._resumable() else self._fail("network"))

    def _seal(self, kind: int, body: bytes, even_if_closed: bool = False) -> bool:
        """Encrypt and send one message, in order. Safe from any thread."""
        with self._send_lock:
            if self.state == State.CLOSED and not even_if_closed:
                return False
            key = self._send_key
            if key is None:
                return False
            n = self._send_count
            self._send_count += 1
            frame = bytes([FRAME_SEALED]) + key.encrypt(_nonce(n), bytes([kind]) + body, None)
            if self._peer_resume or (self._confirmed and not self._got_hello):
                self._keep(n, frame)
            if self._held:
                return True
            s = self._socket
            ok = bool(s and s.send(frame))
            if not ok and not even_if_closed:
                self._post(self._on_send_failed)
            return ok or (self._peer_resume and self._token is not None)

    def _keep(self, n: int, frame: bytes) -> None:
        """Keep a sealed frame for sending again; old ones go once the ring is full. Under _send_lock."""
        self._ring.append((n, frame))
        self._ring_bytes += len(frame)
        while self._ring_bytes > RING_BYTES and len(self._ring) > 1:
            self._ring_bytes -= len(self._ring.popleft()[1])

    def _send_json(self, even_if_closed: bool = False, **fields: Any) -> bool:
        body = json.dumps(fields, separators=(",", ":"), ensure_ascii=False).encode()
        return self._seal(MSG_JSON, body, even_if_closed=even_if_closed)

    def _handle_frame(self, frame: bytes) -> None:
        if self.state == State.CLOSED or not frame:
            return
        kind = frame[0]
        if kind == FRAME_PAKE:
            if self._keys is not None:
                self._fail("wrong-code")
                return
            st = self._pake
            if st is None:
                self._early_pake = frame
                return
            try:
                result = spake2.finish(st, frame[1:])
            except ValueError:
                self._fail("wrong-code")
                return
            self._keys = result
            host_guest, guest_host = spake2.traffic_keys(result.Ke, result.TT)
            host = self.role == "host"
            with self._send_lock:
                self._send_key = AESGCM(host_guest if host else guest_host)
            self._recv_key = AESGCM(guest_host if host else host_guest)
            self._send_raw(bytes([FRAME_CONFIRM]) + result.confirm)
        elif kind == FRAME_CONFIRM:
            k = self._keys
            if k is None or self._confirmed or not spake2.same(frame[1:], k.expect):
                self._fail("wrong-code")
                return
            self._confirmed = True
            if self._exchange_timer:
                self._exchange_timer.cancel()
            self._pake = None
            self._send_json(
                t="hello", v=PROTOCOL, max=self._max, app=self._app, rtc=False, resume=self._token is not None
            )
        elif kind == FRAME_RESUME:
            self._on_resume_frame(frame)
        elif kind in (FRAME_SEALED, FRAME_RESENT):
            if not self._confirmed or self._recv_key is None:
                self._fail("protocol")
                return
            # Sent before the other side knew where we got to: it sends them again.
            if kind == FRAME_SEALED and self._awaiting_resume:
                return
            at = 1
            if kind == FRAME_RESENT:
                if len(frame) < 9:
                    self._fail("protocol")
                    return
                n = int.from_bytes(frame[1:9], "big")
                if n < self._recv_count:
                    return  # already have it
                if n > self._recv_count:
                    self._fail("protocol")
                    return
                at = 9
            n = self._recv_count
            self._recv_count += 1
            try:
                plain = self._recv_key.decrypt(_nonce(n), frame[at:], None)
            except InvalidTag:
                self._fail("protocol")
                return
            if not plain:
                self._fail("protocol")
            elif plain[0] == MSG_JSON:
                try:
                    m = json.loads(plain[1:].decode())
                except (ValueError, UnicodeDecodeError):
                    m = None
                if not isinstance(m, dict):
                    self._fail("protocol")
                    return
                self._handle_message(m)
            elif plain[0] == MSG_DATA:
                self._handle_data(plain[1:])
        else:
            self._fail("protocol")

    def _handle_message(self, m: dict) -> None:
        t = m.get("t")
        offer_id = _as_int(m.get("id"))
        out = self._outgoing if (self._outgoing and self._outgoing.id == offer_id) else None
        if t == "hello":
            if self._got_hello:
                return
            if _as_int(m.get("v")) != PROTOCOL:
                self._fail("protocol")
                return
            self._got_hello = True
            peer_max = _as_int(m.get("max")) or 1
            self._proto = 2 if peer_max >= 2 and self._max >= 2 else 1
            self.peer_app = m.get("app") if isinstance(m.get("app"), str) else None
            self._peer_resume = m.get("resume") is True
            if not self._peer_resume:
                with self._send_lock:
                    self._ring.clear()
                    self._ring_bytes = 0
            # A web page that could go direct falls back to the relay with us.
            self._set_state(State.CONNECTED)
        elif t in ("rtc-offer", "rtc-ready"):
            self._send_json(t="rtc-off")
        elif t == "offer":
            self._on_offer(m)
        elif t in ("accept", "decline"):
            if out:
                if t == "accept":
                    out.starts = m.get("from")
                out.reply.set(t)
        elif t == "received":
            if out:
                changed = m.get("changed")
                if self._proto >= 2 and isinstance(changed, list):
                    out.changed = [i for i in (_as_int(c) for c in changed) if i is not None]
                out.received.set(True)
        elif t == "ack":
            if out:
                with out.cond:
                    out.acked = max(out.acked, _as_int(m.get("bytes")) or 0)
                    out.cond.notify_all()
        elif t == "file":
            at = _as_int(m.get("at")) if "at" in m else 0
            self._on_file_start(offer_id, _as_int(m.get("i")), at)
        elif t == "file-end":
            self._on_file_end(offer_id, _as_int(m.get("i")), _as_int(m.get("size")), m.get("sha256"))
        elif t == "offer-end":
            self._on_offer_end(offer_id)
        elif t == "cancel":
            self._on_cancel(offer_id)
        elif t == "bye":
            self._fail("peer-left")

    # ------------------------------------------------------------ sending

    @property
    def protocol(self) -> int:
        """1, or 2 when both devices can send folders and continue a transfer."""
        return self._proto

    def send(self, files: list[Outgoing], progress: Callable[[Progress], None] | None = None) -> SendResult:
        """Offer files to the other device and send them if it accepts.

        Blocks until the transfer ends. Raises OSError if a file can't be read,
        ValueError if these files can't be sent to this device.
        """
        if self.state != State.CONNECTED:
            raise RuntimeError("Not connected")
        proto = self._proto
        limit = MAX_FILES_2 if proto >= 2 else MAX_FILES
        if not 1 <= len(files) <= limit:
            raise ValueError(f"Send between 1 and {limit:,} files at a time.")
        if proto < 2 and any(f.folders for f in files):
            raise ValueError("The other device needs an update to receive folders. Send the files on their own.")
        total = sum(f.size for f in files)
        with self._jobs_lock:
            if self._outgoing is not None:
                raise RuntimeError("Already sending")
            self._offer_seq += 1
            job = _OutJob(self._offer_seq, total)
            self._outgoing = job

        def report(p: Progress) -> None:
            self._listener.on_progress(p)
            if progress:
                progress(p)

        def changed() -> OSError:
            return OSError(f"{f.name} changed while it was being sent.")

        try:
            listing = []
            for f in files:
                entry: dict[str, Any] = {"name": f.name, "size": f.size, "type": f.type}
                if proto >= 2:
                    if f.folders:
                        entry["path"] = "/".join(f.folders)
                    if f.mtime is not None:
                        entry["mtime"] = f.mtime
                listing.append(entry)
            self._send_json(t="offer", id=job.id, files=listing)
            reply = job.reply.get()
            if reply != "accept":
                return SendResult.DECLINED if reply == "decline" else SendResult.CANCELLED
            starts = self._starts(job.starts, files) if proto >= 2 else {}
            if starts is None:
                # The other device asked to continue from past the end of a file: not something to go along with.
                job.cancelled = True
                self._send_json(t="cancel", id=job.id)
                return SendResult.CANCELLED
            for i, f in enumerate(files):
                at = starts.get(i, 0)
                h = hashlib.sha256() if proto >= 2 else None
                with f.open() as stream:
                    # The part the other device has already: read it only for the whole file's hash.
                    skipped = 0
                    while skipped < at:
                        if job.cancelled or self.state != State.CONNECTED:
                            return SendResult.CANCELLED
                        chunk = stream.read(min(1024 * 1024, at - skipped))
                        if not chunk:
                            raise changed()
                        assert h is not None
                        h.update(chunk)
                        skipped += len(chunk)
                    if at:
                        self._send_json(t="file", id=job.id, i=i, at=at)
                        job.sent += at
                        report(Progress(False, job.id, job.sent, total))
                    else:
                        self._send_json(t="file", id=job.id, i=i)
                    file_sent = at
                    while True:
                        if job.cancelled or self.state != State.CONNECTED:
                            return SendResult.CANCELLED
                        chunk = stream.read(CHUNK)
                        if not chunk:
                            break
                        if file_sent + len(chunk) > f.size:
                            raise changed()
                        with job.cond:
                            while job.sent - job.acked > WINDOW and not job.cancelled and self.state == State.CONNECTED:
                                job.cond.wait(1.0)
                        if not self._seal(MSG_DATA, chunk):
                            return SendResult.CANCELLED
                        if h is not None:
                            h.update(chunk)
                        file_sent += len(chunk)
                        job.sent += len(chunk)
                        report(Progress(False, job.id, job.sent, total))
                if file_sent != f.size:
                    raise changed()
                if h is not None:
                    self._send_json(t="file-end", id=job.id, i=i, size=f.size, sha256=h.hexdigest())
                else:
                    self._send_json(t="file-end", id=job.id, i=i, size=f.size)
            self._send_json(t="offer-end", id=job.id)
            # Once the other side says "received", the files are there, even if it leaves the room right after.
            if not job.received.get():
                return SendResult.CANCELLED
            report(Progress(False, job.id, total, total, finished=True))
            names = [files[i].name for i in sorted(set(job.changed)) if 0 <= i < len(files)]
            if names:
                self._listener.on_changed(False, job.id, names)
            return SendResult.SENT
        except OSError:
            job.cancelled = True
            self._send_json(t="cancel", id=job.id)
            raise
        finally:
            with self._jobs_lock:
                if self._outgoing is job:
                    self._outgoing = None

    @staticmethod
    def _starts(raw: Any, files: list[Outgoing]) -> dict[int, int] | None:
        """The bytes of each file the receiver has already ("from"), or None if that makes no sense."""
        if raw is None:
            return {}
        if not isinstance(raw, list):
            return None
        starts: dict[int, int] = {}
        for e in raw:
            i = _as_int(e.get("i")) if isinstance(e, dict) else None
            n = _as_int(e.get("bytes")) if isinstance(e, dict) else None
            if i is None or n is None or not 0 <= i < len(files) or not 0 <= n <= files[i].size or i in starts:
                return None
            if n:
                starts[i] = n
        return starts

    def cancel(self, offer_id: int) -> None:
        """Stop the transfer with this id, in either direction."""
        job = self._outgoing
        if job and job.id == offer_id:
            # Tell the other device first, so the cancel goes out before any new offer.
            self._send_json(t="cancel", id=offer_id)
            self._stop_out(job)
            return

        def run() -> None:
            if self._incoming and self._incoming.id == offer_id:
                self._abort_incoming()
                self._send_json(t="cancel", id=offer_id)

        self._post(run)

    @staticmethod
    def _stop_out(job: _OutJob) -> None:
        job.cancelled = True
        job.reply.set("cancel")
        job.received.set(False)
        job.wake()

    # ------------------------------------------------------------ receiving

    def _on_offer(self, m: dict) -> None:
        self._discarding = None
        offer_id = _as_int(m.get("id"))
        two = self._proto >= 2
        raw = m.get("files") if isinstance(m.get("files"), list) else []
        files = []
        for o in raw[: (MAX_FILES_2 if two else MAX_FILES)]:
            if not isinstance(o, dict) or not isinstance(o.get("name"), str):
                continue
            size = _as_int(o.get("size"))
            if size is None or size < 0:
                continue
            kind = o.get("type") if isinstance(o.get("type"), str) else ""
            folders: tuple[str, ...] = ()
            mtime = None
            if two:
                path = o.get("path")
                if path is not None:
                    parts = safe_folders(path) if isinstance(path, str) else None
                    if parts is None:
                        continue
                    folders = tuple(parts)
                mtime = _as_int(o.get("mtime"))
            files.append(IncomingFile(safe_filename(o["name"], "file"), size, kind[:100], folders, mtime))
        if offer_id is None or not files or len(files) != len(raw) or self._incoming is not None:
            self._send_json(t="decline", id=offer_id, why="busy" if self._incoming else "invalid")
            return
        job = _InJob(offer_id, files)
        self._incoming = job
        self._listener.on_offer(Offer(offer_id, files, job.total))

    def accept(self, offer_id: int) -> None:
        def run() -> None:
            job = self._incoming
            if job and job.id == offer_id and not job.accepted:
                job.accepted = True
                try:
                    have = self._saver.plan(Offer(offer_id, job.files, job.total))
                except Exception as e:
                    raise _SaveFailedError(job.id, e) from e
                if self._proto >= 2:
                    job.starts = {
                        i: n for i, n in (have or {}).items() if 0 <= i < len(job.files) and 0 < n <= job.files[i].size
                    }
                if job.starts:
                    starts = [{"i": i, "bytes": n} for i, n in sorted(job.starts.items())]
                    self._send_json(t="accept", id=offer_id, **{"from": starts})
                else:
                    self._send_json(t="accept", id=offer_id)
                self._listener.on_progress(Progress(True, offer_id, 0, job.total))

        self._post(run)

    def decline(self, offer_id: int) -> None:
        def run() -> None:
            if self._incoming and self._incoming.id == offer_id:
                self._incoming = None
                self._send_json(t="decline", id=offer_id)

        self._post(run)

    def _on_file_start(self, offer_id: int | None, i: int | None, at: int | None) -> None:
        if offer_id is not None and offer_id == self._discarding:
            return
        job = self._incoming
        if job is None or not job.accepted or job.id != offer_id or i != job.index + 1 or i >= len(job.files):
            self._fail("protocol")
            return
        if at != job.starts.get(i, 0):
            self._fail("protocol")
            return
        job.index = i
        job.file_bytes = at
        try:
            job.sink = self._saver.open(job.id, i, job.files[i], at)
        except Exception as e:
            raise _SaveFailedError(job.id, e) from e
        if at:
            # Skipped bytes count as received; say so now, or the sender waits for its window.
            job.received += at
            job.last_ack = job.received
            self._send_json(t="ack", id=job.id, bytes=job.received)
            self._listener.on_progress(Progress(True, job.id, job.received, job.total))

    def _save_failed(self, e: _SaveFailedError) -> None:
        """Saving went wrong on this device: stop the transfer, keep the room."""
        if not self._incoming or self._incoming.id != e.offer_id:
            return
        self._abort_incoming()
        self._send_json(t="cancel", id=e.offer_id)
        self._listener.on_save_failed(e.offer_id, str(e.cause) or N_("The file could not be saved."))

    def _handle_data(self, data: bytes) -> None:
        job = self._incoming
        if job is None and self._discarding is not None:
            return
        if job is None or job.sink is None:
            self._fail("protocol")
            return
        if job.file_bytes + len(data) > job.files[job.index].size:
            self._fail("protocol")
            return
        try:
            job.sink.write(data)
        except Exception as e:
            raise _SaveFailedError(job.id, e) from e
        job.file_bytes += len(data)
        job.received += len(data)
        if job.received - job.last_ack >= ACK_EVERY:
            job.last_ack = job.received
            self._send_json(t="ack", id=job.id, bytes=job.received)
        self._listener.on_progress(Progress(True, job.id, job.received, job.total))

    def _on_file_end(self, offer_id: int | None, i: int | None, size: int | None, sha256: Any) -> None:
        if offer_id is not None and offer_id == self._discarding:
            return
        job = self._incoming
        if job is None or job.sink is None or job.id != offer_id or i != job.index:
            self._fail("protocol")
            return
        meta = job.files[job.index]
        if job.file_bytes != meta.size or size != meta.size:
            self._fail("protocol")
            return
        if self._proto >= 2 and not _is_sha256(sha256):
            self._fail("protocol")
            return
        sink, job.sink = job.sink, None
        try:
            result = sink.close(sha256 if self._proto >= 2 else None)
        except FileChangedError:
            job.changed.append(job.index)
            result = None
        except Exception as e:
            job.sink = sink
            raise _SaveFailedError(job.id, e) from e
        self._send_json(t="ack", id=job.id, bytes=job.received)
        if result is not None or job.index not in job.changed:
            self._listener.on_file(ReceivedFile(job.id, job.index, meta, result))

    def _on_offer_end(self, offer_id: int | None) -> None:
        if offer_id is not None and offer_id == self._discarding:
            return
        job = self._incoming
        if job is None or job.id != offer_id or job.index != len(job.files) - 1 or job.sink is not None:
            self._fail("protocol")
            return
        self._incoming = None
        with contextlib.suppress(Exception):
            self._saver.done(offer_id)
        if job.changed:
            self._send_json(t="received", id=offer_id, changed=job.changed)
        else:
            self._send_json(t="received", id=offer_id)
        self._listener.on_progress(Progress(True, offer_id, job.total, job.total, finished=True))
        if job.changed:
            self._listener.on_changed(True, offer_id, [job.files[i].name for i in job.changed])
        self._listener.on_received(offer_id)

    def _on_cancel(self, offer_id: int | None) -> None:
        if offer_id is None:
            return
        if self._incoming and self._incoming.id == offer_id:
            self._abort_incoming()
            self._listener.on_cancelled(True, offer_id)
        job = self._outgoing
        if job and job.id == offer_id:
            self._stop_out(job)
            self._listener.on_cancelled(False, offer_id)

    def _abort_incoming(self, keep: bool = False) -> None:
        """Stop receiving. ``keep``: the room closed, so keep what arrived to continue later (protocol 2)."""
        job = self._incoming
        if job is None:
            return
        self._incoming = None
        self._discarding = job.id
        keep = keep and self._proto >= 2 and job.accepted
        if job.sink:
            with contextlib.suppress(Exception):
                kept = getattr(job.sink, "keep", None) if keep else None
                (kept or job.sink.abort)()
        if job.accepted:
            with contextlib.suppress(Exception):
                self._saver.stop(job.id, keep)

    # ------------------------------------------------------------ closing

    def _fail(self, code: str) -> None:
        if self.state != State.CLOSED:
            self._shut(code)

    def close(self) -> None:
        """Leave the room."""
        self._closing = True

        def run() -> None:
            if self.state == State.CLOSED:
                return
            if self.state == State.CONNECTED:
                self._send_json(t="bye", even_if_closed=True)
            self._shut(None)

        self._post(run)

    def wait_closed(self, timeout: float | None = None) -> bool:
        self._thread.join(timeout)
        return not self._thread.is_alive()

    def _shut(self, code: str | None) -> None:
        if self.state == State.CLOSED:
            return
        # The room closed part way: protocol 2 keeps what arrived, so the same files can continue in a new room.
        # Done before saying the room closed, so the app can show what's kept.
        self.state = State.CLOSED
        self._abort_incoming(keep=True)
        self._set_state(State.CLOSED, code)
        for t in self._timers:
            t.cancel()
        if self._keepalive:
            self._keepalive.set()
        if self._outgoing:
            self._stop_out(self._outgoing)
        if self._conn:
            self._conn.stale = True
        self._conn = None
        with self._send_lock:
            self._ring.clear()
            self._ring_bytes = 0
        s, self._socket = self._socket, None
        # close() tells the relay this device left on purpose, so the room ends now.
        if s:
            with contextlib.suppress(Exception):
                s.close()
        self._tasks.put(None)
