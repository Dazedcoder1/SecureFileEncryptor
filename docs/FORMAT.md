# The `.sfep` file format

All integers are unsigned and big-endian. Every `.sfep` file starts with the ASCII magic `SFEP` and a version byte:

| Version | Unlocked with | Written by |
|---:|---|---|
| 1 | password (PBKDF2) | app 1.x; read only now |
| 2 | password (Argon2id or scrypt) | *Lock with: Password* |
| 3 | private key (ML-KEM-768 + X25519) | *Lock with: Public key* |

Versions 2 and 3 share the same segment layout and differ only in their header and in where the keys come from.

# Version 2: password

A version 2 file is a 74-byte header followed by a sequence of segments.

## Header (74 bytes)

| Offset | Size | Field | Notes |
|---:|---:|---|---|
| 0 | 4 | magic | ASCII `SFEP` |
| 4 | 1 | version | `2` |
| 5 | 1 | kdf_id | `1` = Argon2id, `2` = scrypt |
| 6 | 4 | time_cost | Argon2id: passes (1 to 10). scrypt: log2(N) (14 to 22) |
| 10 | 4 | memory | Argon2id: KiB (8 MiB to 1 GiB). scrypt: r (1 to 32) |
| 14 | 1 | parallelism | Argon2id: lanes (1 to 16). scrypt: p (1 to 4) |
| 15 | 16 | salt | random per file |
| 31 | 7 | nonce_prefix | random per file |
| 38 | 4 | chunk_size | plaintext bytes per data segment, 4 KiB to 16 MiB (default 1 MiB) |
| 42 | 32 | commitment | see below |

Readers must reject out-of-range values before running the KDF, so a crafted header cannot make the app allocate gigabytes or spin for minutes.

Defaults for new files: Argon2id t=3, m=64 MiB, p=4 (*Standard*) or t=4, m=256 MiB, p=4 (*High*). Where Argon2id is unavailable, scrypt N=2^17 or 2^18, r=8, p=1.

## Keys

```
master     = KDF(password_utf8_nfc, salt, params)               32 bytes
enc_key    = HKDF-SHA256(master, salt=none, info="SFEP v2 encryption key", 32)
commitment = HKDF-SHA256(master, salt=none, info="SFEP v2 key commitment", 32)
```

The password is normalised to Unicode NFC before encoding, so the same password typed on different systems gives the same key.

On decryption, the reader derives `commitment` and compares it with the header in constant time. A mismatch means a wrong password. A match means the key is right, so any later authentication failure means the file is damaged. The commitment also makes the file decrypt under exactly one key (key commitment), which plain AES-GCM does not guarantee.

## Segments

Each segment is

```
length      4    uint32, size of the ciphertext including the 16-byte tag
ciphertext  n    AES-256-GCM(enc_key, nonce, plaintext, aad = the whole header)
```

with the 96-bit nonce

```
nonce = nonce_prefix (7) || counter (4, uint32, starts at 0) || final (1, 0x01 on the last segment, else 0x00)
```

This is the STREAM construction. Because the counter and the final flag are inside every nonce, and the header is the associated data of every segment:

- reordering, duplicating or dropping segments fails authentication;
- cutting the file short fails, since the new last segment was sealed as "not final";
- appending data fails, since the real last segment is then read as "not final";
- changing any header field fails every segment.

A reader knows a segment is final when the file ends right after it.

### Segment 0: metadata

Segment 0 is never final. Its plaintext is UTF-8 JSON, at most 64 KiB:

```json
{"v": 1, "kind": "file",   "name": "report.pdf", "size": 48213, "mtime": 1765500000.0}
{"v": 1, "kind": "folder", "name": "photos", "files": 212, "size": 734003200}
```

`name` is the original name and is sanitised before use (no path separators, no reserved names). Unknown keys must be ignored.

### Segments 1 to n: content

The content split into `chunk_size` pieces; the last piece may be shorter or empty (an empty file has exactly one empty final segment).

- `kind = "file"`: the file's bytes.
- `kind = "folder"`: a POSIX PAX tar stream of the folder, containing only regular files and directories, with owner names and ids cleared. Readers extract it with a filter that refuses absolute paths, `..`, links and special files (Python's `tarfile` `data` filter).

# Version 3: public key

A version 3 file is encrypted for one or more people's public keys, so nobody has to share a password. Each recipient's key is a hybrid of ML-KEM-768 (FIPS 203, the standardised form of CRYSTALS-Kyber) and X25519, combined exactly as the X-Wing KEM ([draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)). An attacker has to break both ML-KEM and X25519 to read the file: the post-quantum half protects against a future quantum computer, the classical half against a flaw in the newer algorithm.

## Header

| Offset | Size | Field | Notes |
|---:|---:|---|---|
| 0 | 4 | magic | ASCII `SFEP` |
| 4 | 1 | version | `3` |
| 5 | 1 | kem_id | `1` = X-Wing (ML-KEM-768 + X25519) |
| 6 | 7 | nonce_prefix | random per file |
| 13 | 4 | chunk_size | as in version 2 |
| 17 | 2 | count | number of recipient entries, 1 to 64 |
| 19 | 1168 × count | recipients | see below |
| … | 32 | commitment | key commitment, see below |

The first 19 bytes are the *prelude*. Each recipient entry is

```
capsule      1120   X-Wing ciphertext: ML-KEM-768 ciphertext (1088) || X25519 ephemeral public key (32)
wrapped_key    48   AES-256-GCM(wrap_key, nonce = 12 zero bytes, file_key, aad = prelude)
```

Entries carry no key id or name, so a file does not reveal who can open it. A reader tries every entry with every private key it has.

## Keys

```
file_key        = 32 random bytes, one per file
for each recipient public key pk:
  ss, capsule   = X-Wing.Encapsulate(pk)
  wrap_key      = HKDF-SHA256(ss, salt=none, info="SFEP v3 file key wrap", 32)
enc_key         = HKDF-SHA256(file_key, salt=none, info="SFEP v3 encryption key", 32)
commitment      = HKDF-SHA256(file_key, salt=none, info="SFEP v3 key commitment", 32)
```

Every `wrap_key` comes from a fresh KEM shared secret and encrypts exactly one message, so the fixed all-zero nonce is safe. X-Wing decapsulation never fails: a capsule meant for someone else gives a random secret, and the wrapped key then fails authentication, so the reader moves on to the next entry.

When an entry opens, the reader checks that the file key matches `commitment` before decrypting anything. That guarantees every recipient gets the same contents: a sender cannot give different people different file keys in one file.

Segments are exactly as in version 2, with `enc_key` from above and the whole version 3 header as associated data, so changing, adding or removing a recipient entry breaks every segment.

## Private key files (`.sfekey`)

A private key is a 32-byte X-Wing seed. On disk it is sealed with a passphrase using the same password hashing as version 2 files:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | magic, ASCII `SFEK` |
| 4 | 1 | version, `1` |
| 5 | 1 | kem_id, `1` |
| 6 | 1 | kdf_id, as in version 2 |
| 7 | 4 | time_cost |
| 11 | 4 | memory |
| 15 | 1 | parallelism |
| 16 | 16 | salt |
| 32 | 12 | nonce |
| 44 | 8 | created, Unix time |
| 52 | 2 | name length *n* |
| 54 | *n* | name, UTF-8 |
| 54 + *n* | 1216 | public key |
| 1270 + *n* | 48 | AES-256-GCM(key, nonce, seed, aad = every byte before this field) |

```
key = HKDF-SHA256(KDF(passphrase, salt, params), salt=none, info="SFE private key file v1", 32)
```

The name and public key are readable without the passphrase, so the app can list keys; they are authenticated, so they cannot be changed without the passphrase. After unlocking, the reader recomputes the public key from the seed and checks that it matches.

The app keeps your keys in its data folder under `keys/mine/` (owner-only permissions) and other people's public keys under `keys/contacts/`. The website keeps the same `.sfekey` bytes and public key text in the browser's IndexedDB (database `sfe-keys`), and nowhere else.

## Public keys (`.sfepub`)

A public key is shared as a few lines of text:

```
# Secure File Encryptor public key
# Name: Alice
# Fingerprint: BD78 4BF9 FC6C BD3D 5E72
sfepub1<base64url without padding of: kem_id (1) || public key (1216) || checksum (4)>
```

`checksum` is the first 4 bytes of SHA-256(kem_id || public key) and catches copy-and-paste damage. The `#` lines are comments: the name is only a suggestion and is never trusted. A key wrapped over several lines is accepted.

```
fingerprint = first 20 hex digits of SHA-256("SFE public key fingerprint v1" || kem_id || public key), in groups of 4
```

The fingerprint is what people compare, by phone or in person, to be sure a public key really belongs to the person it claims to.

### Fingerprints in QR codes

To compare fingerprints without reading 20 characters aloud, the apps show a key's fingerprint as a QR code (*QR* on the desktop's and the website's Keys page and on Android) holding

```
SFE-FINGERPRINT:3F1C98A0B2D40E7A51C9
```

the prefix and the fingerprint's 20 hex digits without spaces. *Scan fingerprint* on the website and on Android reads it (the prefix in any case, spaces allowed) and says whether it matches a saved contact, one of your own keys, or the key being added. Anything else is refused. The QR code holds only the fingerprint, never the key itself: the key still comes from the person, and the scan checks it. `tests/data/qr.json` has the text and codes drawn by the desktop app, read on every platform.

## X-Wing, for reference

```
expanded = SHAKE256(seed, 96)
ML-KEM-768 key pair = ML-KEM.KeyGen_internal(d = expanded[0:32], z = expanded[32:64])
X25519 private key  = expanded[64:96]
public key  = ML-KEM public key (1184) || X25519 public key (32)
shared secret = SHA3-256(ss_ML-KEM || ss_X25519 || X25519 ephemeral public key || X25519 recipient public key || label)
label = the 6 bytes 5c 2e 2f 2f 5e 5c (ASCII \.//^\)
```

ML-KEM and X25519 come from the `cryptography` library (`cryptography` 48 or later); only this combiner is written in the app, and it is checked against the draft's published test vectors in `tests/test_pq.py`. The website uses X-Wing whole from @noble/post-quantum (`ml_kem768_x25519`), checked against the same vectors in `web/test/pubkey.test.js`. The Android app takes ML-KEM-768 and X25519 from Bouncy Castle and has the same short combiner, checked against the same vectors in `android/core/src/test/.../KeysTest.kt`.

# Version 1 (read only)

Version 1 files start with `SFEP` and version byte `1`. They used PBKDF2-HMAC-SHA256 (600,000 iterations by default), a key check value, 4 MiB AES-GCM chunks, and stored a SHA-256 of the plaintext in the header. The app still decrypts them; writers never produce them.
