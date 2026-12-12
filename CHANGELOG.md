# Changelog

## Unreleased

### New

- Web version at https://dazedcoder1.github.io/SecureFileEncryptor/: encrypt and decrypt files and folders in the browser, on computers and phones, with nothing uploaded. It reads and writes the same `.sfep` files as the desktop app, including version 1 files.

## 2.0.0

A full redesign: new interface, new file format, new engine.

### New

- Redesigned desktop app with a sidebar, drag-and-drop queue, live progress with speed and time left, and light and dark themes that follow the system.
- Folders are packed into a single `.sfep` file and restored exactly, including empty folders.
- *Hide file names* option: encrypted files get random names; the real name comes back on decrypt.
- `sfe` command line: `encrypt`, `decrypt`, `info`, with `--password-stdin` for scripts.
- Password strength meter that catches common words, keyboard runs and the "Capital + digits + !" pattern, plus a one-click strong password suggestion.
- Wrong password and damaged file are reported separately, before any data is written.
- Standalone apps for Windows (installer and portable), macOS and Linux, built by CI.

### Security

- New format v2: Argon2id password hashing (64 MiB, or 256 MiB on *High*), HKDF key separation with key commitment, and STREAM segment authentication. See `docs/FORMAT.md`.
- File names, sizes and timestamps are now encrypted. Version 1 stored a SHA-256 of the original file in the clear header, which let anyone confirm a guess about the contents; version 2 stores nothing derived from the plaintext.
- Empty files and the end of every file are now authenticated, so truncation and appended data are always detected.
- Integrity is checked in one pass during decryption, so a file changing during encryption can no longer cause a false "integrity failed".
- Symlinks and special files inside folders are skipped instead of followed. Folder extraction refuses paths that would escape the target folder.

### Changed

- GUI toolkit moved from PyQt5 to PySide6 (Qt 6, LGPL). Qt 5 is out of support and PyQt5's GPL licence restricts how the app can be distributed.
- The activity list is **off by default**. When turned on it keeps only time, action, file name, size and result: no full paths and no file hashes. It lives in `activity.db`; the old `history.db` from version 1 is not read and can be deleted.
- Existing files are kept by default: a clash saves as `name (2).ext` unless you choose *Replace*.
- Requires Python 3.11.4 or newer when running from source (needed for safe folder extraction).

### Compatibility

- Version 1 files still decrypt. New files are always version 2, which version 1 of the app cannot open.
