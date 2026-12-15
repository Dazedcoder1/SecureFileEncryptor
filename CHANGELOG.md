# Changelog

## Unreleased

### Added

- A *Support* button on Patreon at the top of the home page, the web app and the Android app, and a Patreon link in the Android app's Settings.
- A *Support on Patreon* link on the home page (next to the downloads and at the bottom) and on the web app's About page.
- A home page at https://dazedcoder1.github.io/SecureFileEncryptor/ with what the app does, screenshots, and downloads for every system from the latest release, with the one for your device first. The web app moved to https://dazedcoder1.github.io/SecureFileEncryptor/app/. Room links and QR codes made by earlier versions, and old links to the app's pages, still open the app.

### Fixed

- The website fits narrow phones: the page buttons sit in one row you can swipe sideways, cards, key rows (their buttons line up in an even grid under the key) and the room code box no longer run off the side of the screen, and the About and Rooms cards stack on one column.
- The website no longer turns into the README page after some changes to the project. It is now rebuilt on every change, so the app always comes back on top.
- Release builds no longer stop when a release's tag isn't like `v2.2.0`. They take the version from the VERSION file instead and say so. *Build apps* can also be run by hand with a release tag to attach the downloads to that release, as *Android app* already could.

## 2.2.0

Translations (Hindi), signed files, passkey and security key unlock, QR codes, rooms on the desktop with folders and continuing, a right-click menu, opt-in update notices, and fixes for rooms and very large files.

### Fixed

- Opening a `.sfep` file from Explorer or Finder (double-click or *Open with*) now opens it in the app, ready to decrypt. Before, the Windows app started its command line instead, and the Mac app ignored the file.
- The website now really works offline. After the first visit it keeps a copy of itself (a service worker), so it opens and encrypts or decrypts with no connection. A new version downloads in the background, and the site shows "A new version of this site is ready" with a *Reload* button instead of changing in the middle of your work. Room traffic is never stored.
- The room server now limits how often one network can open (30) and join (20) rooms in 10 minutes, so a script can no longer close everyone's waiting rooms by joining them all. Past the limit the website and the Android app say "Too many attempts from this network. Try again later."
- The website can now handle very large files in Chrome and Edge on a computer: *Save straight to a folder* writes each result to disk as it is made instead of holding it in memory, and never replaces a file that is already there. It comes on by itself for files over 1 GB. Other browsers keep downloading as before and show a note when a file may be too large for them.
- Rooms no longer close with "The other device left the room" when someone opens their file picker or switches apps for a moment. The room waits up to 3 minutes for a device whose connection dropped, it reconnects by itself, and anything that was being sent carries on from where it stopped. The other device shows "Waiting for the other device…" meanwhile. If a direct device-to-device link drops, the website carries on through the room server.

### New

- **Hindi.** The desktop app, the website and the Android app can show their text in Hindi. Pick *Language* in Settings on the desktop (then restart the app) and on Android, or on the website's About page. English stays the default, whatever the device's language; *Same as system* (desktop) and *Phone's language* (Android) follow the device instead. The command line, the right-click menu labels and the names of files the apps make stay in English. All text now lives in one place per app (Qt `tr()` with `src/sfe/locale/sfe_hi.ts`, `web/src/locales/hi.json`, Android `strings.xml`), and tests check that every string has a translation.
- **Open your key with a passkey or a security key.** On the website, press *Passkey* next to your key on the Keys page; *Decrypt* then shows *Use passkey instead* (Face ID, Touch ID, Windows Hello, Android screen lock or a passkey in your password manager, in browsers that support the WebAuthn PRF extension). On the desktop, *Unlock with a security key* on the Keys page, then *Use my security key instead* on *Decrypt*, works with FIDO2 security keys such as a YubiKey (`sfe keys security-key NAME on` and `sfe decrypt --security-key` on the command line). It is off until you turn it on per key, it stays on that device only, and the passphrase always still works. Signing still asks for the passphrase. Files don't change. Android keeps fingerprint unlock for now. Details in `docs/FORMAT.md` ("Unlock copies") and SECURITY.md.
- **Signed files: see who a file came from.** Pick one of your keys under *Sign as* on *Encrypt* (desktop, website and Android) or use `sfe encrypt --sign KEY`. Whoever opens the file sees *Signed by* with your name if they saved your public key, or your key's fingerprint if not, and a file changed after signing does not open. Signatures use ML-DSA-65 and Ed25519 together (Composite ML-DSA, RFC 10073) and sit inside the encryption, so only people who can open the file see who signed it. Signing is off unless you choose a key. Signed files are format versions 4 and 5 (see `docs/FORMAT.md`); older apps can't open them. Your existing keys can sign, with no new backup needed.
- Public keys that can also check signatures are a longer `sfepub2` text, with a new fingerprint that covers both parts. Saving someone's `sfepub2` key replaces their older key and asks you to compare the new fingerprint. `sfepub1` keys still work for encrypting.
- **Privacy policy.** A plain-words page on the website says what the apps keep on your device, what the room server and Cloudflare's STUN server see, and that there are no accounts or analytics. Settings in the desktop and Android apps, the website's About page and the README link to it.
- **Right-click menu.** *Encrypt with SFE* and *Decrypt with SFE* in Windows Explorer, in Finder as Quick Actions, and in Files (Nautilus), Nemo, Caja and Dolphin on Linux. Turn them on in Settings, with `sfe menu add`, or in the Windows installer. They open the app with the files in its list, and a file opened while the app is running joins the window that is already open.
- Linux: each release now also has `SecureFileEncryptor-x86_64.AppImage`, one file that runs on most distributions without installing.
- Ready for F-Droid, winget and Homebrew: the F-Droid listing (text, icon, banner, and phone screenshots taken on an emulator) and build recipe, and a script that writes the winget manifest and a Homebrew cask for a release. [docs/STORE.md](docs/STORE.md) lists what is left to submit.
- The project now has a licence: the GNU General Public License, version 3 or later.
- **QR codes for room codes and key fingerprints.** Starting a room shows the code as a QR code (desktop, website, Android). *Scan code* on Android and the website joins by scanning it, and a phone's own camera app opens the website with the code filled in. *QR* on the Keys page shows a key's fingerprint as a QR code, and *Scan fingerprint* checks it against the keys you saved. The Android app asks for the camera only when you choose *Scan*; frames are read on the device and never kept or sent.
- **Update notices, if you want them.** *Tell me about new versions* in Settings is off by default. When on, the desktop app, and the Android app when it was installed from the APK, ask GitHub once a day for the newest version number and show a notice with a link to the release page. Nothing about you or your files is sent, and nothing is downloaded. See SECURITY.md.
- **Rooms send folders.** *Send folder* on the desktop, *Add folder* on the website and in the Android app, and `sfe room send FOLDER` send a whole folder, and it arrives with the same folders inside. The website saves a received folder as a `.zip`. Up to 10,000 files at a time.
- **A transfer that stopped part way can continue.** If a room closes before everything arrived (the connection dropped, or someone left), the desktop and Android app keep what arrived for 24 hours. Send the same files again in a new room and only the rest travels. *Discard* (or `sfe room receive --discard-unfinished`) deletes what was kept.
- Every file sent in a room is now checked with SHA-256 when it arrives. A file that changed since an earlier, unfinished try is not kept, and both sides say so.
- This is room protocol 2 (see `docs/ROOMS.md`). Older apps still send and receive single files with the new ones; to send them a folder, they need an update.
- **Rooms on the desktop.** A new *Rooms* page sends files to and from the website and the Android app with a code, and so do `sfe room send FILE...` and `sfe room receive`. The desktop app always goes through the room server. Received files go to Downloads unless you pick another folder, and `sfe room receive` asks before saving anything (or `--yes`).
- **Fingerprint or face unlock for your keys on Android** (Android 11 and newer, optional). Turn it on per key on the Keys page with the key's passphrase; *Decrypt* then shows *Use fingerprint or face*. The passphrase always still works. If a fingerprint or face is added to the phone, it turns itself off for safety and asks for the passphrase. The app asks for the fingerprint permission for this only; it can't read your fingerprints.
- **Public keys on the website.** A new *Keys* page creates keys, imports key backups (`.sfekey`) from the desktop app and keeps people's public keys. *Encrypt* can lock files for people's public keys, and *Decrypt* opens version 3 files with your key and its passphrase. Keys are kept only in that browser, encrypted with their passphrase, so save a backup of each key you create there.
- **Public keys on Android.** The Android app has a *Keys* page too (from *Manage keys* or Settings): create a key, share your public key, back it up as a `.sfekey` file or import one from the desktop app or the website, and keep people's public keys. *Encrypt* can lock files for people, and *Decrypt* opens version 3 files with your key and its passphrase.

### Changed

- Every release now has a `SHA256SUMS` file and a GitHub build attestation for each download, including the Android APK. The README's new *Verify your download* section says how to check them, and gives the APK signing certificate's fingerprint.
- The desktop app, the website and the Android app now share one version number, taken from the release tag (like `v2.1.0`). Each app shows it in Settings or About. The Android app said 2.0.0 before.
- The Android app's version code now follows the version (20100 for 2.1.0) instead of the build number, so an update always counts as newer.

## 2.1.0

Shipped in the releases named 2.0.1 and 2.0.2.

### Fixed

- Rooms no longer sit on "Connecting…". Reaching the room server now gives up after 15 seconds and tries again (three tries), the Android app tries IPv4 first so a network with broken IPv6 doesn't stall it, and the website shows "Opening a room…" while it gets a code. If the device that made a room has gone quiet (a phone whose page went to sleep), the room server tells the person joining straight away instead of leaving them waiting, and both apps say to keep the room open on screen until the other person joins.

### New

- **Rooms: send files to another device with a short code.** Start a room on the website or the Android app, give the other person the code (like `7-guitar-orbit`), and send files both ways. The code sets up a key with SPAKE2 (RFC 9382), so the room server only passes on data it can't read, and a wrong code closes the room. In browsers that allow it, files go straight from one device to the other. See `docs/ROOMS.md`; the room server is in `relay/` (Cloudflare Workers), and the *Room relay* workflow puts it online once the Cloudflare secrets are saved.
- The Android app now asks for internet access, used only by rooms.
- **Share files without sharing a password.** Create a key pair on the new *Keys* page (or `sfe keys new`), send people your public key, and encrypt files and folders for one or more of them with *Lock with: Public key* (or `sfe encrypt --to NAME`). Each person opens the file with their own private key and passphrase.
- Keys are post-quantum: ML-KEM-768 (FIPS 203, the standard form of CRYSTALS-Kyber) combined with X25519 as X-Wing, so a file stays safe unless both are broken. These files use the new format version 3; see `docs/FORMAT.md`.
- Private keys are stored encrypted with a passphrase (Argon2id) and can be backed up as `.sfekey` files. Public keys are short text you can paste into an email, with a fingerprint to check over the phone.
- `sfe keys list | new | export | backup | import | delete`, `sfe encrypt --to`, `sfe decrypt --key`.
- Android app: encrypt and decrypt files and folders on the phone, with the same `.sfep` files. Download `SecureFileEncryptor-Android.apk` from the release.
- Web version at https://dazedcoder1.github.io/SecureFileEncryptor/: encrypt and decrypt files and folders in the browser, on computers and phones, with nothing uploaded. It reads and writes the same `.sfep` files as the desktop app, including version 1 files.

### Changed

- Needs `cryptography` 48 or later.
- Adds two dependencies for rooms: `pycryptodomex` (P-256 arithmetic for SPAKE2) and `websockets` (the connection to the room server).
- Password-locked files are unchanged (format version 2), and every older file still opens. The web app opens password files only for now.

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
