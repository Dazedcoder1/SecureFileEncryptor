# The `.sfep` file format, version 2

All integers are unsigned and big-endian. A file is a 74-byte header followed by a sequence of segments.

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
ciphertext  n    AES-256-GCM(enc_key, nonce, plaintext, aad = the 74-byte header)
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

## Version 1 (read only)

Version 1 files start with `SFEP` and version byte `1`. They used PBKDF2-HMAC-SHA256 (600,000 iterations by default), a key check value, 4 MiB AES-GCM chunks, and stored a SHA-256 of the plaintext in the header. Version 2 readers still decrypt them; writers never produce them.
