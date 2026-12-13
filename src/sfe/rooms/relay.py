"""A WebSocket to the room relay, using the ``websockets`` package."""

from __future__ import annotations

import contextlib
import socket
import threading
from collections.abc import Callable
from typing import Protocol

from sfe import __version__

# Frames over 1 MiB end the room on the relay, so nothing larger is expected back.
_MAX_FRAME = 2 * 1024 * 1024


class RelayEvents(Protocol):
    """Called from the socket's reader thread."""

    def on_text(self, text: str) -> None: ...
    def on_binary(self, data: bytes) -> None: ...
    def on_closed(self) -> None: ...


class RelaySocket(Protocol):
    def send(self, data: bytes) -> bool: ...
    def send_text(self, text: str) -> bool: ...
    def close(self) -> None:
        """Leave on purpose: the relay ends the room."""

    def drop(self) -> None:
        """Let go of a connection that stopped working, without leaving the room."""


Connector = Callable[[str, RelayEvents, float], RelaySocket]


class WebSocketRelay:
    """One connection to the relay. ``send`` may be called from any thread."""

    def __init__(self, url: str, events: RelayEvents, timeout: float) -> None:
        from websockets.sync.client import connect

        self._events = events
        self._closed = threading.Event()
        self._lock = threading.Lock()
        # Entered like a context manager, as newer websockets expects; close() and drop() end it.
        self._ws = connect(
            url,
            open_timeout=timeout,
            close_timeout=2,
            # The app sends its own "ping" text, which the relay answers and counts.
            ping_interval=None,
            max_size=_MAX_FRAME,
            compression=None,
            user_agent_header=f"SecureFileEncryptor/{__version__}",
        ).__enter__()
        threading.Thread(target=self._read, name="sfe-room-socket", daemon=True).start()

    def _read(self) -> None:
        try:
            for message in self._ws:
                if isinstance(message, str):
                    self._events.on_text(message)
                else:
                    self._events.on_binary(bytes(message))
        except Exception:
            pass
        finally:
            self._closed.set()
            self._events.on_closed()

    def _send(self, message: bytes | str) -> bool:
        if self._closed.is_set():
            return False
        try:
            with self._lock:
                self._ws.send(message)
            return True
        except Exception:
            return False

    def send(self, data: bytes) -> bool:
        return self._send(data)

    def send_text(self, text: str) -> bool:
        return self._send(text)

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._ws.close(1000, "bye")

    def drop(self) -> None:
        # Cut the connection without a goodbye, so the relay keeps our place.
        with contextlib.suppress(Exception):
            self._ws.socket.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(Exception):
            self._ws.socket.close()


def websocket_connector(url: str, events: RelayEvents, timeout: float) -> RelaySocket:
    return WebSocketRelay(url, events, timeout)
