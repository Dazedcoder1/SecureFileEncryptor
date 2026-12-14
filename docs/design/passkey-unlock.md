# Design note: unlock with a passkey or a security key

Roadmap item 20. Status: **approved ("Build as proposed") and built** for the website and the desktop app. Android keeps fingerprint unlock until the `Dazedcoder1.github.io` repository exists.

## What it adds

Today, opening a file encrypted for your key means typing that key's
passphrase (Android can already use your fingerprint instead, roadmap item 9).
With this, you can unlock your key with:

- a **passkey** on the website (Face ID, Touch ID, Windows Hello, Android
  screen lock, or a passkey saved in your password manager), and later on
  Android;
- a **security key** such as a YubiKey on the desktop app (USB, with its PIN
  or fingerprint).

It is optional and off until you turn it on for a key: *Keys → Unlock with
passkey* (website) or *Unlock with security key* (desktop).

## The main choice: unlock keys, don't change files

**Proposed:** the passkey or security key unlocks one of **your private keys**,
the same way fingerprint unlock already does on Android. Files themselves don't
change.

So to open files without typing anything, you encrypt them **for your own key**
(*Encrypt for → Me*, or `sfe encrypt --to me`) instead of with a password.
Files encrypted with a password still need that password: a password file's key
comes only from the password, and nothing else can stand in for it.

Why this way:

- **No file format or room protocol change.** Every file stays readable by every
  app, with the passphrase, as today.
- **You can't lock yourself out.** The `.sfekey` file and its passphrase are
  untouched and always work. Losing the phone or the YubiKey costs you nothing
  but the shortcut. Files encrypted straight to a passkey would be lost with it.
- **It's local.** The extra copy lives only on the device where you set it up.
  Backups (`.sfekey`) are unchanged.

**Not proposed (tell me if you want it instead):** a new file type that a passkey
opens directly, with no key pair. That needs file format version 6, works only
where that exact passkey is, and has no recovery.

## How it works

On each device, turning it on stores a second copy of the key's 32-byte secret
seed, sealed with a key that only the passkey or security key can produce. Both
use the same standard trick: the authenticator holds a secret it never reveals,
and for a 32-byte input it returns a 32-byte output (HMAC-SHA-256 inside the
authenticator).

- **Website and Android:** the WebAuthn **PRF** extension (W3C WebAuthn Level 3).
- **Desktop:** the FIDO2 **hmac-secret** extension (CTAP 2.1), which is what PRF
  uses underneath, so the same security keys work.

```
output = authenticator PRF / hmac-secret (credential, salt = SHA-256("SFE unlock v1" ‖ key id))
wrap   = HKDF-SHA256(output, salt = random 32 bytes, info = "SFE unlock wrap v1" ‖ key id, 32)
copy   = AES-256-GCM(wrap, random nonce, seed, aad = "SFE unlock v1" ‖ key id ‖ credential id)
```

Stored next to the key: the credential id, the HKDF salt, the nonce and `copy`.
Unlocking asks the authenticator again, recomputes `wrap`, opens `copy`, then
recomputes the public key from the seed and checks that it matches (as with the
passphrase). Nothing new is invented: HKDF-SHA256 and AES-256-GCM are the ones
the apps already use, and the tests check HKDF against the RFC 5869 vectors.

The authenticator must check it's you (**user verification required**: PIN,
fingerprint or face), so a stolen YubiKey alone doesn't unlock anything.

Where the copy lives:

- **Website:** in IndexedDB next to the key (`sfe-keys`), only in that browser.
  The passkey belongs to the site `dazedcoder1.github.io`.
- **Desktop:** `keys/unlock/<key id>.json` in the app's data folder, owner-only.
- **Android:** app-private storage, left out of backups, like fingerprint unlock.

Turning it off, or deleting the key, deletes the copy. The passkey or security
key itself isn't touched (the app can't delete it).

## Per platform

**Website (first).** Recent Chrome, Edge and Safari support PRF with most
passkeys; support in Firefox and on some Windows Hello setups is newer or
missing. The app tries it once while you set it up and only keeps it if the
passkey really returned a PRF output; otherwise it says "This passkey can't
unlock keys. Your passphrase still works."

**Desktop.** Uses Yubico's `fido2` Python library (BSD licence, a library, not a
service), the one new dependency. Any FIDO2 security key with hmac-secret
works: YubiKey 5 and Bio, Google Titan, SoloKey, Nitrokey 3. On Windows the app
goes through Windows' own WebAuthn API, so it needs an up-to-date Windows 10 or 11 and
shows the Windows security key prompt. On Linux the key must be accessible to
your user (the usual `libfido2`/`u2f` udev rules). Not YubiKey's older OTP
"challenge-response" slot: it needs special setup and only works with YubiKeys.

**Android (needs one thing from you).** A passkey that also works on the website
must be tied to the site. Android checks that through a small file,
`https://dazedcoder1.github.io/.well-known/assetlinks.json`, which lists the
APK's signing key fingerprint. Because the website is a project page
(`/SecureFileEncryptor/`), that file can only come from a separate repository
named `Dazedcoder1.github.io` (free, your account). Until then, Android keeps
its fingerprint unlock, which already covers the phone.

## What this changes in the docs

- docs/FORMAT.md: a short "Unlock copies (stored on one device only)" section
  with the formula above and the stored fields.
- SECURITY.md: "Passkey and security key unlock" next to the fingerprint unlock
  bullet: what is stored where, that the passphrase still works, and that
  someone with your unlocked device **and** your passkey can open your key.
- README: the Keys page section; CHANGELOG under Unreleased.

## Tests

- RFC 5869 HKDF vectors; seal/open round trips; wrong credential, wrong key id
  and changed bytes are refused.
- Website: a fake authenticator in the tests stands in for `navigator.credentials`.
- Desktop: a pretend security key in the tests stands in for `fido2`'s client
  (`fido2` ships no software authenticator), so CI needs no hardware. The
  options the app builds are checked with `fido2`'s own parser.
- Shared test vectors (`tests/data/unlock.json`): a fixed PRF output, salt and
  nonce give the same `copy` in Python, JavaScript and Kotlin.
- Not testable in CI: a real passkey and a real YubiKey. I'll say so in the PR.

## Decisions for you

1. **Scope:** unlock keys only (proposed), or also a new file type opened
   directly by a passkey (format version 6)?
2. **Desktop:** FIDO2 security keys through the `fido2` library (proposed)?
3. **Android:** wait for the `Dazedcoder1.github.io` repository and keep
   fingerprint unlock until then (proposed), or skip passkeys on Android?
