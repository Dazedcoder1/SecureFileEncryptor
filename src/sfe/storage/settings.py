"""Persistent user settings, stored as JSON in the per-user config folder."""

from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
import threading
from dataclasses import asdict, dataclass, fields, replace
from pathlib import Path
from typing import Any

from sfe import APP_ID

logger = logging.getLogger(__name__)

THEMES = ("system", "light", "dark")
SECURITY_LEVELS = ("standard", "high")
LOCK_PASSWORD = "password"
LOCK_PUBLIC_KEY = "public-key"
LOCK_MODES = (LOCK_PASSWORD, LOCK_PUBLIC_KEY)
LANGUAGE_SETTINGS = ("en", "hi", "system")


def app_data_dir() -> Path:
    """Per-user data folder (overridable with SFE_DATA_DIR, used by tests).

    Windows: %APPDATA%\\SecureFileEncryptorPro
    macOS:   ~/Library/Application Support/SecureFileEncryptorPro
    Linux:   $XDG_CONFIG_HOME/SecureFileEncryptorPro (~/.config/...)
    """
    override = os.environ.get("SFE_DATA_DIR")
    if override:
        base = Path(override)
    elif sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home())) / APP_ID
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / APP_ID
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / APP_ID
    base.mkdir(parents=True, exist_ok=True)
    return base


@dataclass
class Settings:
    theme: str = "system"
    language: str = "en"  # "en", "hi" or "system"; English unless the user picks another
    security_level: str = "standard"
    output_dir: str = ""  # "" = save next to the original
    overwrite: bool = False  # False = keep both ("name (1).ext")
    hide_names: bool = False
    lock_with: str = LOCK_PASSWORD  # last choice on the Encrypt page
    sign_with: str = ""  # id of the key to sign with on the Encrypt page; "" = don't sign
    keep_history: bool = False  # privacy first: off until the user turns it on
    history_limit: int = 200
    window_geometry: str = ""
    rooms_folder: str = ""  # "" = the Downloads folder
    check_updates: bool = False  # privacy first: the app contacts nobody until the user turns this on
    last_update_check: float = 0.0  # Unix time of the last successful check

    def validated(self) -> Settings:
        s = self
        if s.theme not in THEMES:
            s = replace(s, theme="system")
        if s.language not in LANGUAGE_SETTINGS:
            s = replace(s, language="en")
        if s.security_level not in SECURITY_LEVELS:
            s = replace(s, security_level="standard")
        if s.lock_with not in LOCK_MODES:
            s = replace(s, lock_with=LOCK_PASSWORD)
        if not 10 <= s.history_limit <= 10_000:
            s = replace(s, history_limit=200)
        return s


class SettingsStore:
    """Thread-safe load/save around :class:`Settings`. Never raises on bad files."""

    FILENAME = "settings.json"

    def __init__(self, directory: Path | None = None) -> None:
        self._lock = threading.RLock()
        self.path = (directory or app_data_dir()) / self.FILENAME
        self.settings = self._load()

    def _load(self) -> Settings:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return Settings()
        except (OSError, ValueError) as exc:
            logger.warning("Settings file unreadable (%s); using defaults.", exc)
            return Settings()
        if not isinstance(data, dict):
            return Settings()
        defaults = Settings()
        values: dict[str, Any] = {}
        for f in fields(Settings):
            if f.name in data:
                value, expected = data[f.name], type(getattr(defaults, f.name))
                if isinstance(value, expected) and not (expected is int and isinstance(value, bool)):
                    values[f.name] = value
        return Settings(**values).validated()

    def update(self, **changes: Any) -> Settings:
        with self._lock:
            known = {f.name for f in fields(Settings)}
            unknown = set(changes) - known
            if unknown:
                raise KeyError(f"Unknown settings: {sorted(unknown)}")
            self.settings = replace(self.settings, **changes).validated()
            self.save()
            return self.settings

    def reset(self) -> Settings:
        with self._lock:
            self.settings = Settings()
            self.save()
            return self.settings

    def save(self) -> None:
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".settings-")
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(asdict(self.settings), fh, indent=2, sort_keys=True)
                os.replace(tmp, self.path)
            except OSError as exc:
                logger.error("Could not save settings: %s", exc)
