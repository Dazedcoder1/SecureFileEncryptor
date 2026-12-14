# Secure File Encryptor Pro

Encrypt files and folders with a password, or share them using post-quantum public keys, on Windows, macOS and Linux. One clean window for people, one `sfe` command for scripts, and a file format built on standard, well-reviewed cryptography.

![Encrypt screen, dark theme](docs/screenshots/encrypt-dark.png)

**Home page and downloads:** [dazedcoder1.github.io/SecureFileEncryptor](https://dazedcoder1.github.io/SecureFileEncryptor/).

**Use it in your browser:** [dazedcoder1.github.io/SecureFileEncryptor/app](https://dazedcoder1.github.io/SecureFileEncryptor/app/). Nothing to install, and nothing is uploaded: files are encrypted on your own device, in the same `.sfep` format as the desktop app.

**On Android:** download [SecureFileEncryptor-Android.apk](https://github.com/Dazedcoder1/SecureFileEncryptor/releases/latest/download/SecureFileEncryptor-Android.apk) for files and whole folders on your phone, with a password or public keys, and optional fingerprint or face unlock for your keys. See [android/README.md](android/README.md).

## Features

- **Share without a password.** Send people your public key, and they can encrypt files that only you can open, or the other way round. Keys use ML-KEM-768 (CRYSTALS-Kyber) together with X25519, so files stay safe even against a future quantum computer.
- **Send with a code.** On the desktop app, the website and the Android app, start a room, read out a code like `7-guitar-orbit`, and send files straight to the other device, end-to-end encrypted. See [docs/ROOMS.md](docs/ROOMS.md).
- **Files and whole folders.** A folder becomes one `.sfep` file and comes back exactly as it was.
- **Drag and drop.** Drop anything on the window: encrypted files go to Decrypt, everything else to Encrypt.
- **Right-click menu.** *Encrypt with SFE* and *Decrypt with SFE* in Explorer, Finder (Quick Actions) and Linux file managers. They open the app with the files in its list.
- **Strong by default.** AES-256-GCM with Argon2id, a memory-hard password hash that makes guessing expensive.
- **Nothing leaks.** File names, sizes and contents are all inside the encryption. Turn on *Hide file names* and even the output file gets a random name.
- **Tamper-proof.** Any change, truncation or reordering of an encrypted file is detected, and a wrong password is told apart from a damaged file.
- **Big files are fine.** Data is streamed in 1 MiB pieces, so a 50 GB video never sits in memory.
- **Safe writes.** Output appears only when it is complete; a cancelled or failed job leaves nothing half-written behind.
- **Private by default.** The activity list is off until you turn it on, and even then it stores only time, action, file name, size and result.
- **No calls home.** The apps don't contact anything unless you use rooms or turn on *Tell me about new versions* (off by default), which asks GitHub once a day for the newest version number.
- **Light and dark themes**, following your system by default.
- **English and Hindi.** Pick *Language* in Settings on the desktop and Android, or on the website's About page. English is the default.
- **Command line** for automation: `sfe encrypt`, `sfe decrypt`, `sfe info`, `sfe keys`.
- **Opens older files.** Files made by version 1 of this app still decrypt.

## Screenshots

| Encrypt | Decrypt |
|---|---|
| ![Encrypt, light](docs/screenshots/encrypt-light.png) | ![Decrypt, light](docs/screenshots/decrypt-light.png) |
| **In progress** | **Settings** |
| ![Progress, dark](docs/screenshots/encrypt-progress-dark.png) | ![Settings, dark](docs/screenshots/settings-dark.png) |

## Web app

The [web version](https://dazedcoder1.github.io/SecureFileEncryptor/app/) runs entirely in the browser, on computers and phones. It encrypts and decrypts files and folders with the same format and settings as the desktop app, so files move freely between the two. Encryption happens on your device; nothing you encrypt is uploaded.

- Folders you decrypt in the browser download as a `.zip`.
- **Works offline.** After your first visit the site keeps a copy of itself, so it opens and encrypts or decrypts without a connection (Rooms still need one). When a new version is out, the site says so and switches when you press *Reload*.
- **Rooms** send files to another browser or the Android app with a short code. This is the one part of the site that uses a server, the room server in [`relay/`](relay/), which passes on encrypted data only.
- **Public keys:** the *Keys* page creates keys, imports a key backup (`.sfekey`) from the desktop app, and keeps the public keys of people you send files to. Your keys stay in that browser only, encrypted with their passphrase. Clearing the site's data or using a private window loses them, so save a backup of each key.
- **Very large files:** in Chrome and Edge on a computer, turn on *Save straight to a folder* (it comes on by itself for files over 1 GB) and pick a folder; results are written to disk as they are made. Other browsers, and all phone browsers, hold each result in memory until it is saved, so files over about 2 GB may not work there; use the desktop app or the Android app for those. Folders you decrypt are still unpacked in memory before they are zipped.

The source is in [`web/`](web/): `app/index.html` is the web app and `index.html` is the home page at the site's address, whose download links come from the latest release (see `web/scripts/release.mjs`). It is plain JavaScript, with WebCrypto for AES-256-GCM and HKDF, [hash-wasm](https://github.com/Daninet/hash-wasm) for Argon2id, and [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum) for ML-KEM-768 + X25519. CI checks on every change that files made by the Python core decrypt in the web app and the other way round.

```bash
cd web && npm ci
npm run dev      # local preview
npm test         # unit tests
```

## Install

**Download:** ready-made apps for Windows (installer or portable), macOS and Linux (an AppImage or a folder archive) are attached to each [release](https://github.com/Dazedcoder1/SecureFileEncryptor/releases/latest). On Linux, make the AppImage runnable (`chmod +x SecureFileEncryptor-x86_64.AppImage`) and open it. See [Verify your download](#verify-your-download) to check them.

**From source** (Python 3.11.4 or newer):

```bash
git clone https://github.com/Dazedcoder1/SecureFileEncryptor.git
cd SecureFileEncryptor
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install ".[gui]"
secure-file-encryptor        # the desktop app
sfe --help                   # the command line
```

Only need the command line? `pip install .` skips the GUI toolkit.

## Verify your download

Each release lists the SHA-256 of every download in a file called `SHA256SUMS`, and GitHub keeps a signed record (an *attestation*) that each download was built by this repository's workflows from the release's source. Releases published after this change have both.

1. **Check the file wasn't changed.** Download `SHA256SUMS` next to your download, then:
   - Linux: `sha256sum -c SHA256SUMS --ignore-missing`
   - macOS: `shasum -a 256 -c SHA256SUMS --ignore-missing`
   - Windows (PowerShell): `(Get-FileHash .\SecureFileEncryptor-Setup-2.1.1.exe).Hash` and compare it with that file's line in `SHA256SUMS` (case doesn't matter).
2. **Check where it was built** (needs the [GitHub CLI](https://cli.github.com/)): `gh attestation verify SecureFileEncryptor-Android.apk --repo Dazedcoder1/SecureFileEncryptor`. It prints the workflow and commit that built the file, and fails for a file this repository didn't build.
3. **Android:** every APK is signed with the project's own key. Its SHA-256 certificate fingerprint is:

   ```
   1D:44:E4:5B:56:B4:2F:08:AB:E2:FF:9A:FA:FA:58:FB:AC:18:43:25:7B:BB:3C:CC:C4:16:2A:16:F4:D1:05:E2
   ```

   Check it with `apksigner verify --print-certs SecureFileEncryptor-Android.apk` (from the Android SDK build tools). Android also refuses to install an update signed with any other key over the app you have.

## Using the app

1. Drop files or folders on the window, or use **Add files** / **Add folder**.
2. Type a password twice. The meter shows how hard it is to guess; **Suggest a strong password** makes one for you.
3. Press **Encrypt**. Each item becomes `name.sfep` next to the original, or in a folder you choose.

To decrypt, drop the `.sfep` files on the window, type the password and press **Decrypt**.

> **There is no password recovery.** If the password is lost, the data is gone. Keep it in a password manager.

### Right-click menu

Turn it on in **Settings → Right-click menu** (or run `sfe menu add`). Right-click files or folders and choose **Encrypt with SFE**, or right-click `.sfep` files and choose **Decrypt with SFE**. The app opens with them in its list; nothing happens until you type the password and press the button. If the app is already open, the files join that window.

- **Windows:** Explorer's right-click menu. On Windows 11 it is under **Show more options**. The installer can add the items for everyone (it asks); `sfe menu add` adds them for your user only.
- **macOS:** two Quick Actions, under **Quick Actions** in Finder's right-click menu. Move the app to Applications before turning this on, because the items point to where the app is.
- **Linux:** Files (Nautilus) and Caja list them under **Scripts**; Nemo and Dolphin show them directly. Restart the file manager once if they don't appear (`nautilus -q`). If you run the AppImage, turn this on from the AppImage and keep it in the same place.

`sfe menu remove` (or **Remove** in Settings) takes them away again. Both only touch the items this app added.

### Sharing with public keys

1. Open **Keys** and press **Create key**. Give it a name and a passphrase; the passphrase protects the key on this computer.
2. Send your **public key** to the people who will send you files: copy it into an email or chat, or save it as a `.sfepub` file. It is safe to share.
3. To encrypt for someone, add their public key with **Add contact**. On **Encrypt**, choose **Lock with: Public key**, tick the people (and yourself, if you want to open the file too) and press **Encrypt**.
4. To decrypt, drop the file on the window, pick your key and type its passphrase.

To show people a file came from you, pick your key under **Sign as** before you encrypt; it asks for the key's passphrase. Whoever opens the file sees **Signed by** and your name if they saved your public key, or your key's fingerprint if they didn't. Signing works with a password or with public keys, on the desktop, the website and Android.

To skip typing the passphrase, turn on **Unlock with a security key** for your key on **Keys** (a FIDO2 security key such as a YubiKey, with its PIN). On **Decrypt**, tick **Use my security key instead** and touch it. The website does the same with a passkey (**Passkey** on its Keys page, then **Use passkey instead**), and Android with your fingerprint. The passphrase always still works. On Linux, your user needs access to the security key; most systems set that up with the `libfido2` package.

Before you rely on someone's public key, check its fingerprint with them by phone or in person. In person, **QR** shows your fingerprint as a QR code, and **Scan fingerprint** on Android or the website checks theirs against the key you saved. Back up your private key with **Back up private key**: without it, files encrypted for you cannot be opened.

### Sending files with a code

1. Open **Rooms** and press **Start a room**. You get a code like `7-guitar-orbit`.
2. Read the code to the other person. They type it under **Join a room** on their computer, phone (Android app) or the website.
3. Once it says **Connected**, either side can press **Send files** or **Send folder**. The other side sees what's coming and presses **Accept** or **Decline**.

The code also shows as a QR code: the other person can scan it with **Scan code** in the Android app or on the website, or with their phone's camera to join on the website.

Received files go to your Downloads folder; **Change folder** picks another. A folder arrives with the same folders inside. Files are encrypted between the two devices, so the room server passes on data it can't read, and each file is checked when it arrives.

If the room closes before everything arrived, what did arrive is kept for 24 hours. Send the same files again in a new room and only the rest is sent. **Discard** deletes what was kept.

## Command line

```bash
sfe encrypt report.pdf photos/              # prompts for the password
sfe encrypt -o ~/vault --hide-names *.pdf   # random output names, into ~/vault
sfe decrypt photos.sfep                     # restores the photos/ folder
sfe info photos.sfep                        # format and settings, no password needed
sfe menu add                                # "Encrypt with SFE" in the right-click menu (menu remove / status)

# in scripts: read the password from stdin
printf '%s\n' "$PASS" | sfe encrypt --password-stdin backup.tar

# public keys
sfe keys new "Alice laptop"                     # create your key pair
sfe keys export "Alice laptop" -o alice.sfepub  # share this file
sfe keys import bob.sfepub                      # add a contact
sfe encrypt --to Bob --to me report.pdf         # for Bob and for you
sfe encrypt --to Bob --sign "Alice laptop" a.pdf # signed, so Bob sees it came from you
sfe decrypt report.pdf.sfep                     # asks for your key's passphrase
sfe keys list                                   # your keys, contacts and fingerprints
sfe keys security-key "Alice laptop" on         # open it with a FIDO2 security key too
sfe decrypt --security-key report.pdf.sfep      # touch the key instead of typing the passphrase

# send files to another device with a code
sfe room send report.pdf photo.jpg              # prints a code like 7-guitar-orbit
sfe room send Trip/                             # a whole folder
sfe room receive                                # asks for the code, then asks before saving
sfe room receive --code 7-guitar-orbit -o ~/in  # ...into ~/in
```

| Option | Meaning |
|---|---|
| `-o, --output DIR` | write results into `DIR` instead of next to each input |
| `-f, --force` | replace existing files instead of saving as `name (2).ext` |
| `--hide-names` | give encrypted files random names (the real name is restored on decrypt) |
| `--to NAME` | encrypt for a public key: a contact or key name, a fingerprint, a `.sfepub` file or `me`; repeat for more people |
| `--sign KEY` | sign the files with one of your keys, so people who open them see who made them |
| `--key NAME` | decrypt with this one of your keys (default: try them all) |
| `--strong` | slower, 256 MiB key derivation for very sensitive data |
| `--password-stdin` | read the password from the first line of stdin |
| `--allow-weak` | accept a password the strength check rejects |
| `-q, --quiet` | print errors only |
| `--code CODE` | `sfe room`: use this room code instead of asking (receive) or making one (send) |
| `-y, --yes` | `sfe room receive`: accept files without asking |
| `--discard-unfinished` | `sfe room receive`: delete what was kept from a transfer that stopped part way |
| `--relay URL` | `sfe room`: use another room server (also `SFE_ROOM_RELAY`) |

Exit codes: `0` all done, `1` some items failed, `2` usage error, `130` cancelled.

## Privacy

No accounts, no analytics, no tracking. Files are encrypted on your device and never uploaded; the apps only go online for Rooms or, if you turn it on, a daily check for new versions. The [privacy policy](https://dazedcoder1.github.io/SecureFileEncryptor/privacy.html) says what the apps keep on your device and what the room server and STUN server see.

## How it protects your data

| | |
|---|---|
| Cipher | AES-256-GCM, authenticated, in 1 MiB segments (STREAM construction) |
| Password hashing | Argon2id: 3 passes over 64 MiB (*Standard*) or 4 over 256 MiB (*High*, or `--strong`); scrypt where Argon2id is unavailable |
| Keys | HKDF-SHA256 splits the password key into an encryption key and a key commitment |
| Public keys | ML-KEM-768 + X25519 (the X-Wing hybrid) wraps a random file key for each recipient; private keys are sealed with Argon2id and AES-256-GCM |
| Signatures (optional) | ML-DSA-65 + Ed25519 (Composite ML-DSA, RFC 10073), inside the encryption |
| Per file | random 128-bit salt and random nonce prefix |
| Visible without password | only the format version, and the password-hashing settings or the number of recipients |

The full threat model and limits are in [SECURITY.md](SECURITY.md); the byte-level format is in [docs/FORMAT.md](docs/FORMAT.md).

## Project layout

```
src/sfe/
  core/        encryption engine, file format, password hashing (no GUI code)
  storage/     settings and the optional activity list
  gui/         PySide6 desktop app (pages, widgets, theme, icons)
  rooms/       sending files with a code: SPAKE2, the room engine, sfe room
  cli.py       the sfe command
  updates.py   the opt-in check for a newer release
tests/         pytest suite (core, CLI, storage and GUI)
packaging/     PyInstaller spec, Windows installer, Linux desktop entry and AppStream data, F-Droid draft
scripts/       build.py, checksums.py, make_icons.py, screenshots.py, appimage.py, store_images.py, store_manifests.py
fastlane/      F-Droid listing (text and pictures); see docs/STORE.md
web/           the browser version, including rooms (web/src/rooms/)
android/       the Android app
relay/         the room server (Cloudflare Worker)
```

## Development

```bash
pip install -e ".[dev]"
pytest                  # runs headless; the GUI tests use an offscreen display
ruff check . && ruff format --check .
python scripts/build.py # standalone app for this OS in dist/
python scripts/screenshots.py docs/screenshots
```

On Linux, Qt needs a few system libraries: `sudo apt install libegl1 libgl1 libxkbcommon0 libfontconfig1 libdbus-1-3`.

### Releasing

1. On `main`, set the version and move the CHANGELOG's *Unreleased* entries under a heading with that version (`## 2.1.1`). `python scripts/version.py stamp --tag v2.1.1` writes it into `VERSION` and the copies in `src/sfe/__init__.py` and `web/package.json`.
2. Publish a GitHub release with the tag `v` + that version, for example `v2.1.1`. A tag with another name still builds, with the version from the `VERSION` file, but the store files in `packaging/` need `v` tags. If a release ends up with no downloads, run *Build apps* and *Android app* by hand with its tag.

The *Build apps* workflow then builds the Windows installer and portable zip, the macOS app, the Linux AppImage and archive, and the *Android app* workflow builds the APK. Both take the version from the tag, attach their files to the release with a GitHub attestation for each, and then refresh `SHA256SUMS` on the release (the *Release checksums* workflow, which can also be run by hand for a tag). The website is built from `main`, so it shows the `VERSION` file. Each app shows its version in Settings or About.

## App stores

What is ready for F-Droid, winget, Homebrew and Linux, and what is left to submit: [docs/STORE.md](docs/STORE.md).

## Licence

GNU General Public License, version 3 or later. See [LICENSE](LICENSE).

### Security review

[docs/REVIEW.md](docs/REVIEW.md) is a pack for an outside reviewer: what to look at, the threat model, where the code is and how to run every test.

## Changes

See [CHANGELOG.md](CHANGELOG.md).
