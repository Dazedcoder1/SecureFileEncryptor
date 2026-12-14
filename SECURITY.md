# Security

## Reporting a problem

Please report security issues privately through GitHub's **Report a vulnerability** button on the repository's Security tab, not in a public issue. Include the version, your OS and the steps to reproduce. You should get a reply within a week.

## What the app protects against

| Threat | How it is handled |
|---|---|
| Someone gets a copy of an encrypted file and guesses passwords offline | Argon2id with 64 MiB of memory and 3 passes per guess (256 MiB, 4 passes on *High*), a random 128-bit salt per file, and a password strength check that rejects common and predictable passwords |
| Someone reads the encrypted file to learn about its contents | The original name, size, timestamps and folder structure are inside the encryption. Nothing derived from the plaintext (no hash, no name) is stored in the clear. With *Hide file names* the output file name is random too |
| The file is changed, cut short, or its pieces reordered | AES-256-GCM authenticates every 1 MiB segment; segment numbers and a "last segment" flag are bound into each nonce, and the whole header is authenticated with every segment (STREAM construction) |
| A wrong password silently produces garbage | A key commitment stored in the header tells a wrong password apart from a damaged file, before any data is decrypted |
| Someone records encrypted files today and decrypts them later with a quantum computer | Files shared with public keys use ML-KEM-768 (FIPS 203) together with X25519 (the X-Wing hybrid), so breaking them needs both an attack on ML-KEM and an attack on X25519. Password files use only symmetric cryptography, which quantum computers are not known to break |
| Someone steals a private key file | The key file is encrypted with its passphrase using Argon2id and AES-256-GCM, so it is only as useful to a thief as the passphrase is weak |
| Someone with your Android phone uses fingerprint unlock | It is off unless you turn it on for a key. Then a second copy of the key is sealed with an Android Keystore key that needs a strong fingerprint or face check every time (not the screen-lock PIN) and never leaves the phone. If a fingerprint or face is added to the phone, Android destroys that Keystore key and the app goes back to asking for the passphrase |
| Someone with your computer uses passkey or security key unlock | It is off unless you turn it on for a key, on the website (passkey) or the desktop app (FIDO2 security key). Then a second copy of the key is sealed with an output only that passkey or security key can produce, and the passkey or security key must check it's you (PIN, fingerprint or face) every time. A stolen security key without its PIN opens nothing. Someone who has both your unlocked computer and your passkey or security key with its PIN can open your key |
| A crafted `.sfep` file attacks the app | Header values (password-hashing cost, segment size, metadata size) are range-checked before any work is done; folder archives are extracted with Python's `data` filter, so no absolute paths, `..`, links or device files can escape the target folder; decrypted names are sanitised |
| A crash or cancel leaves half-written output | Output goes to a temporary file beside the target and is renamed into place only after the last segment is authenticated |
| Someone on the network, or the room server, reads files sent in a room | Rooms agree a key from the room code with SPAKE2 (RFC 9382) and encrypt every message with AES-256-GCM, so the server only passes on ciphertext. The server gets at most one guess at a code per room (1 in 65,536), and a wrong guess closes the room for both people with a message saying so. Each network address may open 30 and join 20 rooms per 10 minutes, so a script can't walk through the room numbers closing waiting rooms or guessing codes. Details in [docs/ROOMS.md](docs/ROOMS.md) |
| The website changes under you while you work | The site keeps a copy of itself in the browser and runs from that copy, also offline. A new version is downloaded in the background and used only after you press *Reload*. The copy holds the site's own files only; nothing you encrypt or decrypt and no room traffic is ever stored in it |
| The app itself leaks what you encrypted | Passwords are never written to disk or logs. The activity list is off by default and, when on, stores only time, action, file name, size and result |

## Limits

These are outside what any file-encryption app can promise:

- **A weak password is the weak point.** Argon2id slows guessing down a lot, but cannot save a short or reused password. Use the suggested password or a password manager.
- **No recovery.** There is no back door and no reset. A forgotten password means the data is gone.
- **The original stays where it was.** Encrypting makes a copy; the app does not delete the original. Secure deletion is unreliable on SSDs and journaling file systems, so use full-disk encryption if originals must not be recoverable.
- **A compromised computer is game over.** Malware or someone with access to your unlocked machine can capture the password as you type it or read files after decryption.
- **Memory.** Python cannot reliably wipe secrets from memory; a password and keys may stay in RAM until the process exits.
- **Public keys must be checked.** The app cannot know that a public key really belongs to the person it is named after. Compare fingerprints with them by phone or in person before you encrypt anything sensitive for them.
- **Only signed files say who sent them.** Anyone who has your public key can encrypt a file for you, so an unsigned file you can open is not proof of who made it. A sender can sign a file with *Sign as* (or `sfe encrypt --sign`). A valid signature proves that whoever holds that key made this exact file and that nobody changed it since; it does not prove the key belongs to the person it is named after, so compare fingerprints as for encrypting. The signature is inside the encryption, so only people who can open the file see who signed it. Signatures use ML-DSA-65 together with Ed25519 (Composite ML-DSA, RFC 10073), and both must check out. Everyone a file was encrypted for gets exactly the same contents.
- **A lost private key cannot be recovered.** Back it up; files encrypted only for that key are gone without it.
- **Keys on Android live in the app.** The Android app keeps your private keys in its private storage, encrypted with their passphrase, and leaves them out of Android backups. Uninstalling the app deletes them, so save a backup of each key you create there. Fingerprint unlock, when you turn it on, adds a copy sealed by the Android Keystore in the same private storage; it is also left out of backups, and turning it off or deleting the key removes it.
- **Keys on the website live in the browser.** The website keeps your private keys in the browser's own storage, encrypted with their passphrase. Anyone who can copy that browser profile can try to guess the passphrase, and clearing the site's data deletes the keys.
- **Scanning QR codes uses the camera.** The Android app asks for the camera the first time you choose *Scan code* or *Scan fingerprint*, and the website asks the browser. Frames are read on the device and never kept or sent. A scan only ever fills in a room code or checks a fingerprint; a scanned link is never opened. A fingerprint's QR code holds only the fingerprint, so a scan can confirm a key you already have but never gives you one.
- **Passkey and security key unlock stay on one device.** The extra sealed copy lives only where you turned it on: in the browser's storage on the website, in `keys/unlock/` (owner-only) on the desktop. It is not in key backups. The passphrase always still works, so losing the passkey or security key only loses the shortcut. Turning it off or deleting the key removes the copy; the passkey or security key itself is not changed. Signing a file (*Sign as*) still asks for the passphrase. On Android, fingerprint unlock does the same job.
- **Rooms show who is talking to whom.** The room server sees both devices' IP addresses, when the room was open and roughly how much was sent. To limit attempts it keeps a count of recent room attempts per IP address (IPv6: per /64), and deletes it once 10 minutes have passed without one. A direct link also shows each device's IP address to the other and to Cloudflare's STUN server; turn off *Direct connection* on the Rooms page to always use the server. Read the code to the other person in a way you trust, and don't post it publicly. The QR code of a room holds the same code, so treat it the same way: let only the person you're sending to scan it.
- **Unfinished room transfers stay on disk for a day.** When a room closes part way, the desktop and Android apps keep what arrived, unencrypted like any received file, in the save folder: finished files where they belong, the file that was arriving under a hidden name (`.sfe-….partial`), and a small record in the hidden `.sfe-unfinished` folder listing the files' names, sizes and dates. All of it is deleted after 24 hours, when the transfer finishes, or when you press *Discard*. Cancelling a transfer keeps nothing.
- **Update notices ask GitHub.** *Tell me about new versions* in Settings (desktop, and Android copies installed from the APK) is off by default. When on, the app asks `api.github.com` at most once a day for this project's latest release. GitHub sees your IP address, the time and that someone runs this app; the request carries no version number, settings, account or anything about your files. The app never downloads or installs anything: it shows a notice with a link to the release page. Copies from an app store don't offer it, because the store updates them.
- **One window per user.** So that files opened from the right-click menu join the window that is already open, the desktop app listens on a local socket (a named pipe on Windows) that only your user account can open. Another app running as you can use it to add files to the app's list, nothing more: it can't start a job, read a password or see results. The right-click items themselves are small files or registry entries in your own user account, added only when you turn them on.
- **What is visible:** that a file is a `.sfep` file, its approximate size (to the nearest segment), and either the password-hashing settings or how many people it was encrypted for (never who).

The [privacy policy](https://dazedcoder1.github.io/SecureFileEncryptor/privacy.html) says the same in plain words: what the apps keep on your device, what the room server, the STUN server and GitHub see, and that there are no accounts or analytics.

For a full review, [docs/REVIEW.md](docs/REVIEW.md) sets out the scope, the threat model, where the code is and how to run the tests.

## Cryptography used

All primitives come from the [`cryptography`](https://cryptography.io) library (OpenSSL); nothing is home-made.

- AES-256-GCM, 96-bit nonces, 128-bit tags
- Argon2id (RFC 9106), or scrypt when the installed OpenSSL lacks Argon2id
- ML-KEM-768 (FIPS 203) and X25519 (RFC 7748), combined as X-Wing (draft-connolly-cfrg-xwing-kem); only the short X-Wing combiner is written in the app, and it is tested against the draft's published test vectors
- HKDF-SHA256 for key separation and key commitment
- STREAM online authenticated encryption (Hoang, Reyhanitabar, Rogaway, Vizár, 2015)
- On the website: AES-256-GCM and HKDF from WebCrypto, Argon2id from [hash-wasm](https://github.com/Daninet/hash-wasm), and X-Wing from [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum) (`ml_kem768_x25519`), checked against the same X-Wing test vectors
- On Android: AES-256-GCM and HKDF from `javax.crypto`, and Argon2id, scrypt, ML-KEM-768 and X25519 from [Bouncy Castle](https://www.bouncycastle.org/), with the same X-Wing combiner as the desktop app, checked against the same test vectors. Optional fingerprint unlock uses AES-256-GCM with a key held in the Android Keystore (hardware-backed where the phone has it) and the system's BiometricPrompt
- Passkey and security key unlock: the WebAuthn PRF extension in the browser, and FIDO2 `hmac-secret` through Yubico's [`fido2`](https://github.com/Yubico/python-fido2) library on the desktop (Windows' own WebAuthn API on Windows); the sealed copy uses HKDF-SHA256 and AES-256-GCM as above, checked against RFC 5869 vectors and shared test vectors
- Rooms: SPAKE2 (RFC 9382, P-256) from [@noble/curves](https://github.com/paulmillr/noble-curves) on the website, Bouncy Castle on Android and [PyCryptodome](https://www.pycryptodome.org/) on the desktop, checked against the RFC's test vectors; AES-256-GCM and HKDF from WebCrypto, `javax.crypto` and `cryptography`

The byte layout is in [docs/FORMAT.md](docs/FORMAT.md).

## Files from version 1

Version 1 files (PBKDF2, a plaintext SHA-256 in the header) can still be decrypted but are never created. Re-encrypt them to get the stronger format: version 1 headers reveal a hash of the original file, which lets anyone confirm a guess about its contents.

## Supported versions

| Version | Supported |
|---|---|
| 2.x | Yes |
| 1.x | No (decrypt their files with 2.x) |
