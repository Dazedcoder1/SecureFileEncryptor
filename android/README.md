# Secure File Encryptor for Android

The Android app encrypts and decrypts files and whole folders with a password or for people's public keys, on the phone itself. It reads and writes the same `.sfep` files as the desktop app and the website (format v2 with a password, v3 with public keys, v4 and v5 when signed, and v1 for reading), so a file locked on one opens on the others.

**Download:** [SecureFileEncryptor-Android.apk](https://github.com/Dazedcoder1/SecureFileEncryptor/releases/latest/download/SecureFileEncryptor-Android.apk). Open it on the phone and allow installing from your browser or Files app when Android asks. Needs Android 8.0 or newer.

## What it does

- **Encrypt:** add files from any app (phone storage, Drive, Downloads) or a whole folder, choose a password or the people to encrypt for, and pick where to save. Options to hide file names and to pack several items into one encrypted file.
- **Decrypt:** add `.sfep` files; folders come back as folders. Files encrypted for you open with your key and its passphrase.
- **Keys:** create a key pair, share your public key, back up your private key as a `.sfekey` file, import a backup from the desktop app or the website, and keep people's public keys. Open it from *Manage keys* on Encrypt or Decrypt, or from Settings.
- **Signed files:** *Sign as* on Encrypt signs files with one of your keys; Decrypt shows who signed a file, and *Save the signer's key* adds a signer you haven't saved yet.
- **Fingerprint or face unlock (optional, Android 11 and newer):** on the Keys page, turn on *Unlock with fingerprint or face* for a key. Decrypt then shows *Use fingerprint or face*. The passphrase always works too.
- **Rooms:** send files and folders to another phone, a computer or someone on the website, with a short code. Received files go to your save folder, with their folders. A transfer that stopped part way continues in a new room within a day (when the save folder is on the phone's own storage). The room code also shows as a QR code, and *Scan code* joins by scanning one. See [docs/ROOMS.md](../docs/ROOMS.md).
- **Share to the app:** share files from another app to Secure File Encryptor, or open a `.sfep` file with it.
- **Settings:** light or dark look, security level (Standard or High), what to do when a name already exists, activity history, blocking screenshots, and the room server.

## How it is built

- Kotlin and Jetpack Compose (Material 3), with the desktop app's colours in light and dark.
- `core/` is a plain Kotlin library with the file format: AES-256-GCM in the STREAM construction (`javax.crypto`), Argon2id, scrypt, HKDF and PBKDF2 from [Bouncy Castle](https://www.bouncycastle.org/). Public keys use ML-KEM-768 and X25519 from Bouncy Castle, joined as X-Wing; only the short X-Wing combiner is written in the app, and it is checked against the draft's published test vectors. Signatures use ML-DSA-65 and Ed25519 from Bouncy Castle, combined as Composite ML-DSA (RFC 10073) and checked against its test vectors. Keys are kept in the app's private storage (`keys/mine` and `keys/contacts`), private keys sealed with their passphrase. Fingerprint unlock keeps a second copy of a key's secret in `keys/biometric`, sealed with AES-256-GCM under an Android Keystore key that only opens right after a strong (class 3) fingerprint or face check and that Android deletes if fingerprints or faces are added.
- Files are reached through Android's own file picker (Storage Access Framework), so the app asks for no storage permission. Internet access is used only by rooms to reach the room server ([OkHttp](https://square.github.io/okhttp/)). The camera is used only to scan QR codes, and the app asks for it the first time you choose *Scan*; frames are read on the phone by [ZXing](https://github.com/zxing/zxing) through CameraX and never kept or sent. The fingerprint permission is only for the optional fingerprint or face unlock of your keys.

## Tests

- `./gradlew :core:test` runs the core tests on any JDK 17+ (set `SFE_CORE_ONLY=1` to skip the app module when there is no Android SDK).
- Cross-checks with the Python core: CI makes files with `scripts/web_interop.py make`, the Kotlin tests decrypt them, and the files the Kotlin core writes are decrypted by `scripts/web_interop.py check`.
- Rooms: the core tests check SPAKE2 against RFC 9382 and send files through an in-memory relay; with `SFE_ROOM_RELAY` set to a running relay they also swap files and folders with the website's room engine and continue a transfer that stopped. On the emulator, the phone joins a room that the website's engine opened.
- On an emulator, CI installs the release APK and runs its built-in self-test, then the UI and on-device tests in `app/src/androidTest`.

## Room server

Builds use the room server in the `SFE_RELAY_URL` environment variable. In CI that comes from the `SFE_RELAY_URL` repository variable, or else from the relay the *Room relay* workflow put on Cloudflare (see [relay/README.md](../relay/README.md)). Without one, the Rooms tab asks for a server address in Settings.

## Version

`versionName` is the repo's `VERSION` file, or the release tag on release builds (see the main README). `versionCode` follows it: MAJOR×10000 + MINOR×100 + PATCH, so 2.1.0 is 20100. Earlier APKs used the CI run number (26 at most), so every new version counts as newer.

## Signing

Release APKs are signed with a key from these repository secrets, when present:

| Secret | Value |
| --- | --- |
| `SFE_KEYSTORE_BASE64` | the keystore file, base64-encoded |
| `SFE_KEYSTORE_PASSWORD` | keystore password |
| `SFE_KEY_ALIAS` | key alias |
| `SFE_KEY_PASSWORD` | key password (defaults to the keystore password) |

Without them CI signs with a temporary debug key. Android only installs an update over an existing copy when both are signed with the same key, so with the temporary key each new download has to replace the app (uninstall first). Encrypted files are not affected either way.

To make a key once:

```
keytool -genkeypair -v -keystore release.jks -alias sfe -keyalg RSA -keysize 4096 -validity 10000
base64 -w0 release.jks
```

Keep `release.jks` and its password safe: losing them means future versions can't update the installed app.
