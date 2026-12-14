"""Runs the optional update check off the GUI thread (see sfe.updates)."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable

from PySide6.QtCore import QObject, Signal

from sfe import __version__, updates
from sfe.i18n import tr
from sfe.storage.settings import SettingsStore

logger = logging.getLogger(__name__)


class UpdateChecker(QObject):
    """Asks GitHub in a background thread and reports back on the GUI thread.

    ``done`` carries the newer release, or None when this is the latest version.
    ``failed`` carries a short message when GitHub couldn't be reached.
    """

    done = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        settings: SettingsStore,
        check: Callable[[str], updates.Release | None] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        super().__init__()
        self.settings = settings
        self._check = check
        self._clock = clock
        self._running = False
        self.latest: updates.Release | None = None

    def check_if_due(self) -> bool:
        """Check now if the user turned checks on and the last one was a day ago."""
        s = self.settings.settings
        if not s.check_updates or not updates.due(s.last_update_check, self._clock()):
            return False
        return self.check_now()

    def check_now(self) -> bool:
        if self._running or not self.settings.settings.check_updates:
            return False
        self._running = True
        threading.Thread(target=self._run, name="sfe-update-check", daemon=True).start()
        return True

    def _run(self) -> None:
        try:
            release = (self._check or updates.check)(__version__)
        except Exception as exc:  # noqa: BLE001 (any network problem just means "try again later")
            logger.info("Update check failed: %s", exc)
            self.settings.update(last_update_check=self._clock())  # one try a day, as the message says
            self._running = False
            self.failed.emit(tr("Couldn't reach GitHub. The app will try again tomorrow."))
            return
        self.settings.update(last_update_check=self._clock())
        self.latest = release
        self._running = False
        self.done.emit(release)
