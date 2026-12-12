"""Render README screenshots headlessly.

QT_QPA_PLATFORM=offscreen python scripts/screenshots.py docs/screenshots
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/screenshots").resolve()
    out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="sfe-shots-"))
    os.environ["SFE_DATA_DIR"] = str(work / "data")

    from PySide6.QtWidgets import QApplication

    from sfe.core import engine, jobs
    from sfe.gui import app as gui_app
    from sfe.gui import theme
    from sfe.storage.settings import SettingsStore, app_data_dir

    samples = work / "Documents"
    (samples / "Tax 2026").mkdir(parents=True)
    (samples / "Passport scan.pdf").write_bytes(os.urandom(2_400_000))
    (samples / "Client contract.docx").write_bytes(os.urandom(310_000))
    for i in range(14):
        (samples / "Tax 2026" / f"receipt-{i:02d}.pdf").write_bytes(os.urandom(90_000))
    vault = work / "Vault"
    vault.mkdir()
    engine.encrypt_file(samples / "Client contract.docx", vault / "Client contract.docx.sfep", b"correct horse battery")
    engine.encrypt_file(samples / "Passport scan.pdf", vault / "7f3a91c2d04be815.sfep", b"correct horse battery")

    app = QApplication(sys.argv[:1])
    gui_app._pick_font(app)  # noqa: SLF001
    data = app_data_dir()
    settings = SettingsStore(data)
    settings.update(keep_history=True)

    for name, palette in (("dark", theme.DARK), ("light", theme.LIGHT)):
        theme.hub.set(app, palette)
        win = gui_app.build_window(settings, data)
        win.resize(1180, 780)
        win.show()

        def shot(label: str) -> None:
            for _ in range(5):
                app.processEvents()
            win.grab().save(str(out / f"{label}-{name}.png"))  # noqa: B023

        shot("encrypt-empty")
        win.route_paths([samples / "Passport scan.pdf", samples / "Client contract.docx", samples / "Tax 2026"])
        win.encrypt_page.password.setText("Lantern-orbit-velvet-42")
        win.encrypt_page.confirm.setText("Lantern-orbit-velvet-42")
        shot("encrypt")
        page = win.encrypt_page
        page.progress.start("Encrypting", 3)
        page.progress.show()
        page.progress.update_progress(jobs.BatchProgress(2, 3, "Client contract.docx", 0.4, 0.62, 182e6, 3.4))
        page._set_inputs_enabled(False)  # noqa: SLF001
        page.submit_btn.setEnabled(False)
        shot("encrypt-progress")
        page.progress.hide()
        page._set_inputs_enabled(True)  # noqa: SLF001

        win.route_paths(sorted(vault.iterdir()))
        win.decrypt_page.password.setText("correct horse battery")
        rows = list(win.decrypt_page._rows.values())  # noqa: SLF001
        rows[0].set_state("done", "Saved as Passport scan.pdf")
        win.decrypt_page.banner.show_message("success", "1 item decrypted", "", "Show in folder")
        shot("decrypt")

        if win.history is not None:
            for op, n, size, ok, msg in (
                ("encrypt", "Tax 2026", 1_260_000, True, ""),
                ("encrypt", "Passport scan.pdf", 2_400_000, True, ""),
                ("decrypt", "7f3a91c2d04be815.sfep", 0, False, "The password is incorrect for this file."),
                ("decrypt", "Client contract.docx.sfep", 310_000, True, ""),
            ):
                win.history.add(op, n, size, ok, msg)
        win.go(3)
        shot("settings")
        win.go(2)
        shot("activity")
        win.close()
        if win.history is not None:
            win.history.clear()
    print(f"saved to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
