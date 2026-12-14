"""Keep one window open: a second launch hands its files to the app that is already running.

The right-click menus start the app once per file on some systems, so without this,
choosing "Encrypt with SFE" on five files would open five windows. The second launch
connects to a local socket that only this user can open, sends ``{"mode", "paths"}``
as one JSON line, waits for ``ok`` and quits. The running app adds the files to its
list; nothing is encrypted until the person presses the button.
"""

from __future__ import annotations

import getpass
import hashlib
import json
from collections.abc import Iterable
from pathlib import Path

from PySide6.QtCore import QObject, Signal
from PySide6.QtNetwork import QLocalServer, QLocalSocket

from sfe import APP_ID

MODES = (None, "encrypt", "decrypt")
MAX_REQUEST = 1_000_000  # bytes; plenty for a few thousand paths
TIMEOUT_MS = 1500


def server_name(tag: str = "") -> str:
    """A name per user, so two people on one computer each get their own window."""
    try:
        user = getpass.getuser()
    except Exception:  # noqa: BLE001 - no user name (rare); still one window per session
        user = ""
    digest = hashlib.sha256(f"{APP_ID}|{user}|{tag}".encode()).hexdigest()[:16]
    return f"sfe-{digest}"


def encode(mode: str | None, paths: Iterable[Path]) -> bytes:
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}")
    body = {"v": 1, "mode": mode, "paths": [str(Path(p).absolute()) for p in paths]}
    return json.dumps(body).encode() + b"\n"


def decode(data: bytes) -> tuple[str | None, list[Path]] | None:
    """The request, or None if it isn't one of ours."""
    try:
        body = json.loads(data.decode())
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(body, dict) or body.get("v") != 1:
        return None
    mode, paths = body.get("mode"), body.get("paths")
    if mode not in MODES or not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
        return None
    return mode, [Path(p) for p in paths if Path(p).is_absolute()]


def forward(name: str, mode: str | None, paths: Iterable[Path], timeout_ms: int = TIMEOUT_MS) -> bool:
    """Give the files to a running app. False if none is running (or it didn't answer)."""
    sock = QLocalSocket()
    sock.connectToServer(name)
    if not sock.waitForConnected(timeout_ms):
        return False
    try:
        sock.write(encode(mode, paths))
        if not sock.waitForBytesWritten(timeout_ms):
            return False
        reply = b""
        while b"\n" not in reply and sock.waitForReadyRead(timeout_ms):
            reply += bytes(sock.readAll().data())
        reply += bytes(sock.readAll().data())
        # The app is there and took the request (it may close before its "ok" is read).
        return not reply.startswith(b"no")
    finally:
        sock.abort()


class Listener(QObject):
    """The running app's side: emits ``received(mode, paths)`` for each later launch."""

    received = Signal(object, list)

    def __init__(self, name: str, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.name = name
        self.server = QLocalServer(self)
        self.server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        self.server.newConnection.connect(self._accept)

    def listen(self) -> bool:
        return self.server.listen(self.name)

    def take_over(self) -> bool:
        """Listen even if an app that crashed left its socket behind."""
        QLocalServer.removeServer(self.name)
        return self.server.listen(self.name)

    def close(self) -> None:
        self.server.close()

    def _accept(self) -> None:
        while self.server.hasPendingConnections():
            sock = self.server.nextPendingConnection()
            buffer = bytearray()

            def read(sock: QLocalSocket = sock, buffer: bytearray = buffer) -> None:
                buffer += bytes(sock.readAll().data())
                if len(buffer) > MAX_REQUEST:
                    sock.abort()
                    return
                if b"\n" not in buffer:
                    return
                request = decode(bytes(buffer).split(b"\n", 1)[0])
                sock.write(b"ok\n" if request else b"no\n")
                sock.flush()
                sock.disconnectFromServer()
                if request:
                    self.received.emit(*request)

            sock.readyRead.connect(read)
            sock.disconnected.connect(sock.deleteLater)
            if sock.bytesAvailable():
                read()


def claim_or_forward(name: str, mode: str | None, paths: list[Path]) -> Listener | None:
    """Become the one app, or hand the files to it.

    Returns a listening ``Listener`` when this launch should open the window, or None
    when the files went to the app that was already open (this launch should quit).
    """
    if forward(name, mode, paths):
        return None
    listener = Listener(name)
    if listener.listen():
        return listener
    # Someone else is listening (two launches at once) or a stale socket is left over.
    if forward(name, mode, paths):
        return None
    listener.take_over()
    return listener
