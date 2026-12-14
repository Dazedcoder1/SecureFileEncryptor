# Design note: signed files (who sent this?)

Roadmap item 16. Status: **approved ("Build as proposed") and built** on the
desktop, the command line, the website and Android. The byte-level format is in
`docs/FORMAT.md`, *Versions 4 and 5: signed*. One detail settled while
building: the ML-DSA half signs M' with the label as its FIPS 204 context, as
RFC 10073 says.

## What it adds

Today anyone who has your public key can make a file for you, so a file you
can open says nothing about who made it (SECURITY.md, "Files do not say who
sent them"). With this, the sender can **sign** a file with their own key, and
the person who opens it sees:

> **Signed by Alice** · fingerprint `3F1C 98A0 …`

or, for a key they haven't saved, *"Signed by a key you haven't saved"* with
its fingerprint. A file whose signature doesn't check out is treated like a
damaged file: nothing is written.

Signing is optional and off until the sender picks a key to sign with.
Unsigned files stay exactly as they are today.

## The signature: Composite ML-DSA (RFC 10073)

Hybrid, like the encryption: a signature counts only if **both** halves
verify, so forging one needs a break of ML-DSA-65 (FIPS 204, post-quantum)
**and** of Ed25519 (RFC 8032).

Nothing new is invented for this. The two are combined exactly as
[RFC 10073](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/)
(Composite ML-DSA, the IETF standard that came out of
draft-ietf-lamps-pq-composite-sigs) does for **MLDSA65-Ed25519-SHA512**:

- signature = ML-DSA-65 signature (3309 bytes) ‖ Ed25519 signature (64) = 3373 bytes
- signing public key = ML-DSA-65 key (1952) ‖ Ed25519 key (32) = 1984 bytes
- both sign the same message representative,
  `"CompositeAlgorithmSignatures2025" ‖ label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`,
  with the label `COMPSIG-MLDSA65-Ed25519-SHA512`

The libraries do the rest, as they do now: `cryptography` (ML-DSA since 47;
the app already needs 48) on the desktop, `@noble/post-quantum` and
`@noble/curves` on the website (both already used), Bouncy Castle on
Android. The tests check each platform against the RFC's test vectors, plus
RFC 8032's Ed25519 vectors and the NIST ML-DSA key generation vectors.

## Keys: your existing key learns to sign

I suggest not adding a second kind of key. Your private key is already a
32-byte seed; the signing keys come from it:

```
s           = SHAKE256("SFE signing key v1" ‖ seed, 64 bytes)
ML-DSA-65   = ML-DSA.KeyGen_internal(ξ = s[0:32])
Ed25519     = private key s[32:64]
```

RFC 10073 allows deriving both halves from one seed (section 3.1.1) and leaves
the details to the application; this is the same pattern X-Wing uses for its
two halves. So:

- **Key files (`.sfekey`) don't change.** Every key people already have can
  sign, and backups stay valid.
- **The public key gets bigger.** A new text form, `sfepub2`, carries the
  encryption key (1216 bytes) and the signing key (1984): about 4,300
  characters instead of 1,650. Still fine to paste or send as a file.
- **The fingerprint changes once.** It now covers both parts
  (`"SFE public key fingerprint v2" ‖ …`), still 20 hex digits. People who
  already compared fingerprints compare the new one once; the app says so
  when it upgrades a saved contact.
- `sfepub1` keys still import and still work for encrypting. Showing who
  signed a file needs the sender's `sfepub2` key.

The other choice is a separate signing key with its own file, backup and
fingerprint. It keeps today's fingerprints, but doubles what people have to
keep safe and compare. I don't recommend it.

## The file format: versions 4 and 5

A signature can't be added to version 2 or 3 without changing the header, so
signed files get new version numbers. Each is the old version with a
signature at the end:

| Version | Like | Signed |
|---:|---|---|
| 4 | version 2 (password) | yes |
| 5 | version 3 (public key) | yes |

The header is byte-for-byte the old one except the version byte. Segments
work as before, with **one more segment at the end**, the signature segment,
which is the STREAM final segment:

```
kem_id (1) ‖ signer's public key (1216 + 1984) ‖ signature (3373)
```

so a signed file is about 6.6 KB bigger.

**The signature is inside the encryption.** Only people who can open the file
learn who signed it; to everyone else a signed file looks like any other
`.sfep` (apart from the version byte). Signing the ciphertext outside would
let anyone holding the file see who sent it.

What is signed:

```
M   = "SFEP signed file v1" ‖ header ‖ SHA-512(len(metadata) (4) ‖ metadata ‖ content)
ctx = empty
```

where `metadata` is segment 0's JSON and `content` is the plaintext of
segments 1 to n. Because the **header** is in M (password settings, nonce,
recipients, key commitment):

- a recipient can't re-encrypt Alice's signed file to someone else and have
  it still show *"Signed by Alice"*: a new header breaks the signature;
- the signature can't be moved to another file.

Nothing in the file can be changed, cut or reordered without breaking either
the encryption (as today) or the signature.

## In the apps

- **Encrypt:** a *Sign as* choice next to *Lock with*: *Don't sign* (the
  default) or one of your keys. Signing needs the key's passphrase (or the
  fingerprint unlock on Android). The choice is remembered.
- **Decrypt:** each result shows *Signed by …*, *Signed by a key you haven't
  saved* (fingerprint, and a button to save that key as a contact after
  comparing), or nothing for unsigned files.
- **Command line:** `sfe encrypt --sign KEY …`; `sfe decrypt` prints the
  signer; `sfe info` says a file is signed but not by whom (that's inside the
  encryption).
- **Keys page:** shows the new fingerprint, and offers to replace a saved
  `sfepub1` contact with their `sfepub2` key.

## Compatibility

- Every file the apps write today still opens. Version 2 and 3 files are
  unchanged and stay the default when nobody signs.
- Older apps can't open versions 4 and 5. They already say a file was made
  with a newer version of the app.
- `docs/FORMAT.md` gets the new versions and `sfepub2`; SECURITY.md's
  "Files do not say who sent them" changes to say what a signature does and
  doesn't prove (that the holder of that key made this exact file, not that
  the key belongs to the named person: fingerprints still need comparing).
- Interop tests: signed files made on each platform open and verify on the
  others, and a changed byte anywhere fails.

## What I need you to decide

1. **Signing key from the existing key** (recommended), or a separate
   signing key?
2. **Signature inside the encryption** (recommended), or outside where anyone
   can see who signed?
3. **Off by default** (recommended): files are only signed when the sender
   picks *Sign as*.

With your approval of this note I'll build it on all three platforms in one
pull request for this item.
