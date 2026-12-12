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
| A crafted `.sfep` file attacks the app | Header values (password-hashing cost, segment size, metadata size) are range-checked before any work is done; folder archives are extracted with Python's `data` filter, so no absolute paths, `..`, links or device files can escape the target folder; decrypted names are sanitised |
| A crash or cancel leaves half-written output | Output goes to a temporary file beside the target and is renamed into place only after the last segment is authenticated |
| The app itself leaks what you encrypted | Passwords are never written to disk or logs. The activity list is off by default and, when on, stores only time, action, file name, size and result |

## Limits

These are outside what any file-encryption app can promise:

- **A weak password is the weak point.** Argon2id slows guessing down a lot, but cannot save a short or reused password. Use the suggested password or a password manager.
- **No recovery.** There is no back door and no reset. A forgotten password means the data is gone.
- **The original stays where it was.** Encrypting makes a copy; the app does not delete the original. Secure deletion is unreliable on SSDs and journaling file systems, so use full-disk encryption if originals must not be recoverable.
- **A compromised computer is game over.** Malware or someone with access to your unlocked machine can capture the password as you type it or read files after decryption.
- **Memory.** Python cannot reliably wipe secrets from memory; a password and keys may stay in RAM until the process exits.
- **What is visible:** that a file is a `.sfep` file, its approximate size (to the nearest segment), and the password-hashing settings.

## Cryptography used

All primitives come from the [`cryptography`](https://cryptography.io) library (OpenSSL); nothing is home-made.

- AES-256-GCM, 96-bit nonces, 128-bit tags
- Argon2id (RFC 9106), or scrypt when the installed OpenSSL lacks Argon2id
- HKDF-SHA256 for key separation and key commitment
- STREAM online authenticated encryption (Hoang, Reyhanitabar, Rogaway, Vizár, 2015)

The byte layout is in [docs/FORMAT.md](docs/FORMAT.md).

## Files from version 1

Version 1 files (PBKDF2, a plaintext SHA-256 in the header) can still be decrypted but are never created. Re-encrypt them to get the stronger format: version 1 headers reveal a hash of the original file, which lets anyone confirm a guess about its contents.

## Supported versions

| Version | Supported |
|---|---|
| 2.x | Yes |
| 1.x | No (decrypt their files with 2.x) |
