# Security review pack

This page is for an outside reviewer. It says what to look at, what the
project claims, where the code is and how to run the tests. The specs are in
[FORMAT.md](FORMAT.md) (files) and [ROOMS.md](ROOMS.md) (sending with a code);
the user-facing promises and limits are in [SECURITY.md](../SECURITY.md).

Please review the commit on `main` named when the review is agreed, and report
findings privately as SECURITY.md describes.

## The project in one paragraph

Secure File Encryptor encrypts files and folders with a password (format
version 2) or for people's public keys (version 3, ML-KEM-768 + X25519 as
X-Wing). It ships as a desktop app and `sfe` command (Python, PySide6), a
website (plain JavaScript, built with Vite, hosted on GitHub Pages) and an
Android app (Kotlin). *Rooms* send files between two devices with a short code
(`7-guitar-orbit`): SPAKE2 turns the code into keys, and a small relay on
Cloudflare Workers passes on the encrypted frames. There are no accounts and
no analytics, and nothing is uploaded except through rooms.

## Scope

In order of priority:

1. **The X-Wing combiner.** The only public-key cryptography written in the
   project, twice: `src/sfe/core/pq.py` (ML-KEM-768 and X25519 from
   `cryptography` 48+, OpenSSL) and the Android core's `Pq.kt` (both from
   Bouncy Castle). Each expands the seed, joins the keys and hashes the shared
   secrets as draft-connolly-cfrg-xwing-kem says. The website takes the whole
   of X-Wing from `@noble/post-quantum` (`web/src/core/pq.js`).
2. **The file format**, versions 2 and 3, and private key files, on all
   three platforms (`src/sfe/core/`, `web/src/core/`,
   `android/core/.../core/`). Version 1 is read only and documented as weak.
3. **The room protocol** (`src/sfe/rooms/`, `web/src/rooms/`,
   `android/core/.../core/rooms/`): SPAKE2, key derivation, frame encryption
   and counters, resuming after a dropped connection, protocol 2 folders and
   continuing a transfer, and the WebRTC direct link on the website.
4. **The relay** (`relay/src/`): the one-guest rule that limits each room to
   one guess at the code, the per-network rate limits, resume tokens, and what
   it stores.
5. **The threat model** below: whether the claims hold and whether anything
   important is missing.

Out of scope: the internals of OpenSSL, `cryptography`, PyCryptodome,
WebCrypto, `@noble/curves`, `hash-wasm` and Bouncy Castle; the operating
systems; the UI beyond what it tells people about security; the build and
release pipeline (signing of the installers and APK, CI). Comments on these
are still welcome.

## Threat model

### What is protected

- The contents, name, size, dates and folder layout of an encrypted file.
- Files and messages sent in a room.
- Private keys at rest (sealed with a passphrase; on Android, optionally a
  second copy sealed by an Android Keystore key that needs a strong
  fingerprint or face check).

### Who the attacker is

| Attacker | Can | Claim |
|---|---|---|
| Holds an encrypted file | read and change it, run offline guessing on the password | learns only that it is a `.sfep` file, its version, its size to the nearest segment, and the password-hashing settings or the number of recipients; any change is detected; guessing costs one Argon2id run per guess |
| Has a future quantum computer | break X25519 | version 3 files stay safe while ML-KEM-768 holds |
| Runs or controls the relay | see and change every frame, open and close rooms | learns IP addresses, timing and sizes, never contents or names; gets at most one guess at a room's code (1 in 65,536), and a wrong guess ends the room with a message to both people |
| Is on the network | as the relay, plus see STUN traffic | as the relay |
| Sends you a file or offers files in a room | craft any header, metadata, tar stream, path or size | cannot make the app write outside the chosen folder, replace an existing file, or use unbounded memory or time |
| Is one of several recipients of a version 3 file | knows the file key | cannot give other recipients different contents in the same file (key commitment); **can** make a new file that looks like it came from the same sender (files are not signed) |

### What is not protected (accepted, and documented in SECURITY.md)

- A weak password; a compromised device; secrets left in memory.
- Who sent a file (no signatures yet; roadmap item 16 plans hybrid
  ML-DSA + Ed25519).
- That a public key belongs to the person it is named after: people must
  compare fingerprints out of band.
- Metadata seen by the relay, the STUN server and GitHub.
- Deleting the original after encrypting (deliberately not offered).
- Unfinished room transfers are kept unencrypted on disk for up to 24 hours.

## Where the code is

| Part | Python (desktop, CLI) | Website | Android |
|---|---|---|---|
| Format v2, STREAM segments | `src/sfe/core/format.py`, `src/sfe/core/stream.py`, `src/sfe/core/engine.py` | `web/src/core/sfep.js`, `web/src/core/format.js` | `android/core/src/main/kotlin/io/github/dazedcoder1/sfe/core/Format.kt`, `Stream.kt`, `Engine.kt` |
| Password hashing and its limits | `src/sfe/core/kdf.py` | `web/src/core/kdf.js` | `android/core/src/main/kotlin/io/github/dazedcoder1/sfe/core/Kdf.kt` |
| Names, paths, tar extraction | `src/sfe/core/paths.py`, `src/sfe/core/engine.py` | `web/src/core/names.js`, `web/src/core/tar.js` | `android/core/src/main/kotlin/io/github/dazedcoder1/sfe/core/Names.kt`, `Tar.kt` |
| Format v3, X-Wing, key files | `src/sfe/core/pq.py`, `src/sfe/core/keys.py`, `src/sfe/storage/keyring.py` | `web/src/core/pq.js`, `web/src/core/keys.js`, `web/src/core/v3.js`, `web/src/keystore.js` | `android/core/src/main/kotlin/io/github/dazedcoder1/sfe/core/Pq.kt`, `Keys.kt`, `KeyRing.kt` |
| Fingerprint or face unlock for keys | | | `android/app/src/main/java/io/github/dazedcoder1/sfe/BiometricUnlock.kt` |
| Version 1 (read only) | `src/sfe/core/legacy_v1.py` | `web/src/core/legacy.js` | `android/core/src/main/kotlin/io/github/dazedcoder1/sfe/core/LegacyV1.kt` |
| Room codes | `src/sfe/rooms/code.py` | `web/src/rooms/code.js` | `android/core/src/main/kotlin/io/github/dazedcoder1/sfe/core/rooms/RoomCode.kt` |
| SPAKE2 | `src/sfe/rooms/spake2.py` | `web/src/rooms/spake2.js` | `android/core/src/main/kotlin/io/github/dazedcoder1/sfe/core/rooms/Spake2.kt` |
| Room session (frames, resume, offers, continuing) | `src/sfe/rooms/session.py`, `src/sfe/rooms/files.py` | `web/src/rooms/session.js` | `android/core/src/main/kotlin/io/github/dazedcoder1/sfe/core/rooms/RoomSession.kt`, `RoomSaver.kt` |
| Relay | | `relay/src/index.js`, `relay/src/limits.js` | |

## Questions we would most like answered

**X-Wing**

- Do `pq.py` and `Pq.kt` match the current X-Wing draft exactly (seed
  expansion with SHAKE256 to 96 bytes, the order of the combiner's inputs, the
  label), and does `@noble/post-quantum`'s X-Wing match the same version? The
  vectors in `tests/data/xwing-test-vectors.json` come from the draft's
  repository; all three implementations are tested against them.
- `encapsulate` and `decapsulate` refuse an X25519 point that gives an all-zero
  secret, which the draft doesn't ask for. Is that harmless?
- Does `MLKEM768PublicKey.from_public_bytes` in `cryptography` do the FIPS 203
  encapsulation key check, or should the app do it?

**File format**

- Version 3 wraps the file key with AES-GCM under a key from each KEM secret,
  with a fixed all-zero nonce and only the 19-byte prelude as associated data.
  Is that sound, given that the segments authenticate the whole header?
- Is the key commitment (an HKDF output stored in the header, compared before
  decrypting) enough to stop a file opening to different contents for
  different recipients or passwords?
- Are the header limits (Argon2id memory up to 1 GiB, segments 4 KiB to 16 MiB,
  up to 64 recipients, 64 KiB metadata) tight enough against a crafted file?
- The STREAM nonce is a 7-byte random prefix, a 4-byte counter and a final
  flag. Is a random 56-bit prefix per file enough, given that every file also
  has its own key?

**Keys**

- The website keeps private keys in IndexedDB, sealed with their passphrase.
  Is anything else about a key, or its passphrase, left in the page's storage?
- On Android, fingerprint unlock keeps a second copy of the key sealed by a
  Keystore key that requires a strong biometric and is invalidated when a new
  one is enrolled. Is the way that copy is made, stored and removed sound?

**Rooms**

- The code's secret is 16 bits, protected by one guess per room and by the
  relay's rate limits. Is anything in the protocol or the relay able to give
  an attacker a second guess, or an offline test of a guess?
- `w` comes from HKDF over the whole code (room number included) and is
  reduced mod the P-256 order from 48 bytes. Any issue with that, or with the
  identities and associated data used?
- Each direction has its own AES-256-GCM key and a counter nonce, with no
  associated data. Resuming resends old ciphertext unchanged (`F` frames carry
  their counter). Can a relay that drops, repeats, delays or reorders frames
  get anything accepted out of order, or make a device encrypt two messages
  under one nonce?
- Protocol 2 lets a receiver ask to continue from a byte offset and then
  compares a SHA-256 of the whole file. Can a sender or receiver abuse `from`,
  `at`, `path` or the unfinished-transfer records to write outside the chosen
  folder or overwrite another file?
- On the website, the direct link carries the same encrypted frames over a
  WebRTC data channel. Does switching between the direct link and the relay
  open any gap?

**Relay**

- Can the one-guest rule be bypassed (for example with a resume token, a
  reconnect race, or many connections at once)?
- Do the rate limits by IPv4 address and IPv6 /64 hold up, and is anything
  kept longer than SECURITY.md says?

## How to run the tests

Everything runs offline except the room interop tests, which start a local
relay. Python 3.11+, Node 22 and JDK 17 are needed.

```bash
# Python: core, CLI, desktop app (headless), rooms against the RFC 9382 vector
pip install -e ".[dev]"
pytest -q
ruff check . && ruff format --check .

# Website: core and rooms
cd web && npm ci && npm test

# Relay
cd relay && npm ci && npm test

# Android core (no Android SDK needed for the core)
cd android && SFE_CORE_ONLY=1 ./gradlew :core:test
```

Tests that check the cryptography against published vectors:

| What | Test | Vectors |
|---|---|---|
| X-Wing | `tests/test_pq.py`, `web/test/pubkey.test.js`, `android/core/src/test/kotlin/io/github/dazedcoder1/sfe/core/KeysTest.kt` | `tests/data/xwing-test-vectors.json` (from the draft) |
| SPAKE2 P-256 | `tests/test_rooms.py`, `web/test/rooms.test.js`, `android/core/src/test/kotlin/io/github/dazedcoder1/sfe/core/rooms/Spake2Test.kt` | RFC 9382, appendix B |
| Saved files that must keep opening | `tests/test_pubkey.py` | `tests/data/*.sfep`, `tests/data/alice-fixture.sfekey` |
| Files made on one platform open on the others | `web/test/interop.test.js`, `android/core/src/test/kotlin/io/github/dazedcoder1/sfe/core/InteropTest.kt`, `scripts/web_interop.py` | made fresh by each run (below) |

Cross-platform checks, as CI runs them:

```bash
# Files made by Python open on the website and in the Android core, and back
python scripts/web_interop.py make /tmp/from-python
(cd web && SFE_PY_VECTORS=/tmp/from-python npm test)
(cd web && node scripts/make-vectors.mjs /tmp/from-web)
python scripts/web_interop.py check /tmp/from-web

# Rooms between Python, the website's engine and the Android core, through a local relay
(cd relay && npx wrangler dev --port 8787 --ip 127.0.0.1) &
SFE_ROOM_RELAY=http://127.0.0.1:8787 pytest -q tests/test_rooms.py
(cd android && SFE_CORE_ONLY=1 SFE_ROOM_RELAY=http://127.0.0.1:8787 ./gradlew :core:test)
```

The workflows in `.github/workflows/` (`ci.yml`, `web.yml`, `android.yml`)
run all of this on every pull request, and `android.yml` also runs the app on
an emulator.
