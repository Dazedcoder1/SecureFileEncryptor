"""Rooms: send files to another device with a short code (docs/ROOMS.md)."""

from __future__ import annotations

import os

# The project's own relay, the same one the website and the Android app use.
# SFE_RELAY_URL or --relay picks another, for example one you host yourself.
DEFAULT_RELAY = "https://sfe-relay.securefileencryptor.workers.dev"


def relay_url(explicit: str | None = None) -> str:
    return (explicit or os.environ.get("SFE_RELAY_URL") or DEFAULT_RELAY).strip()
