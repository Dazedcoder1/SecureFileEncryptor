/**
 * Unlock copies: open one of your keys with a passkey (WebAuthn PRF), matching
 * sfe/core/unlock.py and docs/FORMAT.md ("Unlock copies"):
 *   input  = SHA-256("SFE unlock v1" || key id)
 *   wrap   = HKDF-SHA256(PRF output, salt = 32 random bytes, info = "SFE unlock wrap v1" || key id)
 *   copy   = AES-256-GCM(wrap, 12-byte nonce, seed, aad = "SFE unlock v1" || key id || credential id)
 * Everything is WebCrypto. The copy is stored only in this browser.
 */
import { invalidKey, SfeError } from './errors.js';
import { equalBytes, subtle } from './kdf.js';
import { publicKeyOf, SEED_SIZE } from './pq.js';
import { keyId as keyIdOf } from './keys.js';
import { signingKeyOf } from './sig.js';
import { N_ } from './text.js';

export const UNLOCK_VERSION = 1;
export const PASSKEY = 'passkey';
export const SECURITY_KEY = 'security-key';
const KINDS = [PASSKEY, SECURITY_KEY];

const enc = new TextEncoder();
const DOMAIN = enc.encode('SFE unlock v1');
const WRAP_INFO = enc.encode('SFE unlock wrap v1');

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) {
    out.set(p, i);
    i += p.length;
  }
  return out;
};

export function b64url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function unb64url(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('not base64url');
  const s = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

function idBytes(keyId) {
  if (typeof keyId !== 'string' || !/^[0-9a-f]{20}$/.test(keyId)) throw invalidKey(N_('That key id is not valid.'));
  return enc.encode(keyId);
}

/** The 32 bytes given to the passkey for this key (WebAuthn PRF `eval.first`). */
export async function prfInput(keyId) {
  return new Uint8Array(await subtle().digest('SHA-256', concat(DOMAIN, idBytes(keyId))));
}

/** HKDF-SHA256 with a salt; `length` bytes out. */
export async function hkdfSalted(ikm, salt, info, length = 32) {
  const key = await subtle().importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await subtle().deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, length * 8));
}

async function wrapKey(output, salt, keyId) {
  if (!(output instanceof Uint8Array) || output.length !== 32) {
    throw invalidKey(N_('The passkey or security key gave an answer of the wrong length.'));
  }
  const raw = await hkdfSalted(output, salt, concat(WRAP_INFO, idBytes(keyId)));
  return subtle().importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

const aad = (keyId, credential) => concat(DOMAIN, idBytes(keyId), credential);

const damaged = () => invalidKey(N_('The saved passkey unlock is damaged. Turn it off and on again.'));

/** Check a stored copy (the JSON shape shared with the desktop app) and decode its bytes. */
export function readCopy(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw damaged();
  if (data.v !== UNLOCK_VERSION) throw invalidKey(N_('This unlock was set up by a newer version of the app.'));
  let parts;
  try {
    parts = {
      credential: unb64url(data.credential),
      salt: unb64url(data.salt),
      nonce: unb64url(data.nonce),
      sealed: unb64url(data.copy),
    };
  } catch {
    throw damaged();
  }
  if (
    !KINDS.includes(data.kind) ||
    typeof data.key !== 'string' ||
    !/^[0-9a-f]{20}$/.test(data.key) ||
    parts.credential.length < 1 ||
    parts.credential.length > 1023 ||
    parts.salt.length !== 32 ||
    parts.nonce.length !== 12 ||
    parts.sealed.length !== SEED_SIZE + 16
  ) {
    throw damaged();
  }
  return { kind: data.kind, keyId: data.key, added: Number(data.added) || 0, ...parts };
}

/**
 * Seal `seed` with the authenticator's 32-byte `output`. `salt` and `nonce` are for test vectors only.
 * @returns {Promise<object>} the copy as stored: {v, kind, key, credential, salt, nonce, copy, added}
 */
export async function sealCopy({ output, seed, keyId, credential, kind = PASSKEY, salt, nonce }) {
  if (!KINDS.includes(kind)) throw new Error(`unknown kind ${kind}`);
  if (!(seed instanceof Uint8Array) || seed.length !== SEED_SIZE) throw new Error('bad seed');
  if (!(credential instanceof Uint8Array) || credential.length < 1 || credential.length > 1023) {
    throw new Error('bad credential id');
  }
  salt = salt ?? globalThis.crypto.getRandomValues(new Uint8Array(32));
  nonce = nonce ?? globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await wrapKey(output, salt, keyId);
  const sealed = new Uint8Array(
    await subtle().encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad(keyId, credential), tagLength: 128 }, key, seed),
  );
  return {
    v: UNLOCK_VERSION,
    kind,
    key: keyId,
    credential: b64url(credential),
    salt: b64url(salt),
    nonce: b64url(nonce),
    copy: b64url(sealed),
    added: Math.floor(Date.now() / 1000),
  };
}

/** The seed back, or a wrong-password error if this passkey isn't the one. */
export async function openSeed(stored, output) {
  const c = readCopy(stored);
  const key = await wrapKey(output, c.salt, c.keyId);
  try {
    return new Uint8Array(
      await subtle().decrypt(
        { name: 'AES-GCM', iv: c.nonce, additionalData: aad(c.keyId, c.credential), tagLength: 128 },
        key,
        c.sealed,
      ),
    );
  } catch {
    throw new SfeError('wrong-password', N_("This passkey or security key doesn't unlock this key."));
  }
}

/**
 * Unlock a key with a stored copy. `info` is keyFileInfo() of its `.sfekey` file.
 * @returns {Promise<{seed: Uint8Array, name: string, created: number, publicKey: Uint8Array, signingKey: Uint8Array}>}
 */
export async function openKey(stored, output, info) {
  if (stored?.key !== keyIdOf(info.publicKey)) throw invalidKey(N_('This unlock belongs to another key.'));
  const seed = await openSeed(stored, output);
  if (!equalBytes(publicKeyOf(seed), info.publicKey)) throw invalidKey(N_('This unlock belongs to another key.'));
  return { seed, name: info.name, created: info.created, publicKey: info.publicKey, signingKey: signingKeyOf(seed) };
}
