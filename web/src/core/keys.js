/**
 * Key pairs for public-key encryption, matching sfe/core/keys.py and docs/FORMAT.md.
 *
 * - A public key travels as text: a few `#` comment lines for people and one
 *   `sfepub1<base64url(kem_id || key || checksum)>` line, or, with its signing key,
 *   `sfepub2<base64url(kem_id || key || signing key || checksum)>`.
 * - A private key is a 32-byte X-Wing seed, kept only as a `.sfekey` file: sealed with
 *   AES-256-GCM under a key from the passphrase (Argon2id, as for password files).
 *   Name, creation time and public key are readable without the passphrase and are
 *   authenticated with the seed.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import { invalidKey, SfeError } from './errors.js';
import { LEVELS, validateParams } from './format.js';
import { deriveMasterKey, equalBytes, hkdf, importAesKey, passwordBytes, subtle } from './kdf.js';
import { checkPublicKey, newSeed, PUBLIC_KEY_SIZE, publicKeyOf, SEED_SIZE } from './pq.js';
import { checkSigningKey, SIGNING_KEY_SIZE, signingKeyOf } from './sig.js';
import { N_, fill } from './text.js';

export const KEM_XWING = 1;
export const PUBLIC_PREFIX = 'sfepub1'; // encryption key only
export const PUBLIC_PREFIX_V2 = 'sfepub2'; // encryption key and signing key
export const PUBLIC_EXTENSION = '.sfepub';
export const PRIVATE_EXTENSION = '.sfekey';
export const MAX_NAME_LENGTH = 64;

const enc = new TextEncoder();
const PRIV_MAGIC = enc.encode('SFEK');
const PRIV_VERSION = 1;
const PRIV_HEAD_SIZE = 54;
const PRIV_INFO = enc.encode('SFE private key file v1');
const FINGERPRINT_DOMAIN = enc.encode('SFE public key fingerprint v1');
const FINGERPRINT_DOMAIN_V2 = enc.encode('SFE public key fingerprint v2');
const TAG = 16;

const damagedPublic = () => invalidKey(N_('This public key is damaged (it may have been copied incompletely).'));
const damagedPrivate = () => invalidKey(N_('This private key file is damaged.'));
const unknownKem = () => invalidKey(N_('This key uses a kind of encryption this version of the app does not know.'));

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};

/** Trim and normalise a key's display name. Names are labels only and never trusted. */
export function cleanName(name) {
  let s = String(name ?? '').normalize('NFC');
  // As Python's str.isprintable(): drop control, format and unassigned characters and
  // every kind of space except the ordinary one, then squeeze runs of spaces.
  s = s.replace(/[\p{C}\p{Z}]/gu, (c) => (c === ' ' ? ' ' : ''));
  s = s.split(' ').filter(Boolean).join(' ');
  return Array.from(s).slice(0, MAX_NAME_LENGTH).join('');
}

// ---------------------------------------------------------------- public keys
const group = (digest) =>
  Array.from(digest.subarray(0, 10), (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase().match(/.{4}/g).join(' ');

/**
 * 20 hex digits in groups of four, for checking a key with its owner. Covers the
 * signing key too when there is one (fingerprint v2).
 */
export function fingerprint(publicKey, signingKey) {
  if (!signingKey?.length) return fingerprintV1(publicKey);
  return group(sha256(concat(FINGERPRINT_DOMAIN_V2, Uint8Array.of(KEM_XWING), publicKey, signingKey)));
}

/** The fingerprint of the encryption key alone (what sfepub1 keys show). */
export const fingerprintV1 = (publicKey) => group(sha256(concat(FINGERPRINT_DOMAIN, Uint8Array.of(KEM_XWING), publicKey)));

/** Version 1 fingerprint without spaces, lower case: the key's id. It stays the same when a contact gets its signing key. */
export const keyId = (publicKey) => fingerprintV1(publicKey).replace(/ /g, '').toLowerCase();

/** True if both are the same complete key, signing key included. */
export const sameSigner = (a, b) =>
  Boolean(a?.signingKey?.length) && equalBytes(a.key, b.key) && equalBytes(a.signingKey, b.signingKey ?? new Uint8Array(0));

const b64url = (bytes) => {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const fromB64url = (text) => {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) throw damagedPublic();
  const bin = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};

/** The one-line form: `sfepub1…`, or `sfepub2…` with a signing key. */
export function encodePublicKey(publicKey, signingKey) {
  const signed = Boolean(signingKey?.length);
  const body = concat(Uint8Array.of(KEM_XWING), publicKey, signed ? signingKey : new Uint8Array(0));
  return (signed ? PUBLIC_PREFIX_V2 : PUBLIC_PREFIX) + b64url(concat(body, sha256(body).subarray(0, 4)));
}

/** The text people send each other, as the desktop app writes it. */
export function publicKeyText(publicKey, name = '', signingKey) {
  const lines = ['# Secure File Encryptor public key'];
  const clean = cleanName(name);
  if (clean) lines.push(`# Name: ${clean}`);
  lines.push(`# Fingerprint: ${fingerprint(publicKey, signingKey)}`, encodePublicKey(publicKey, signingKey), '');
  return lines.join('\n');
}

/**
 * Read one `sfepub1…` or `sfepub2…` line (spaces and line breaks inside it are ignored).
 * @returns {{key: Uint8Array, signingKey: Uint8Array|undefined}}
 */
export function decodePublicKeyLine(line) {
  const text = String(line).replace(/\s+/g, '');
  let signed;
  if (text.startsWith(PUBLIC_PREFIX_V2)) signed = true;
  else if (text.startsWith(PUBLIC_PREFIX)) signed = false;
  else throw invalidKey(N_('This is not a Secure File Encryptor public key.'));
  const raw = fromB64url(text.slice(PUBLIC_PREFIX.length));
  if (raw.length < 6) throw damagedPublic();
  const body = raw.subarray(0, raw.length - 4);
  if (!equalBytes(sha256(body).subarray(0, 4), raw.subarray(raw.length - 4))) throw damagedPublic();
  if (body[0] !== KEM_XWING) throw unknownKem();
  if (body.length !== 1 + PUBLIC_KEY_SIZE + (signed ? SIGNING_KEY_SIZE : 0)) {
    throw invalidKey(N_('This public key has the wrong length.'));
  }
  const key = body.slice(1, 1 + PUBLIC_KEY_SIZE);
  checkPublicKey(key);
  if (!signed) return { key, signingKey: undefined };
  const signingKey = body.slice(1 + PUBLIC_KEY_SIZE);
  checkSigningKey(signingKey);
  return { key, signingKey };
}

/** The encryption key of one public key line. */
export const decodePublicKey = (line) => decodePublicKeyLine(line).key;

/**
 * Parse a `.sfepub` file or pasted text. The `# Name:` line is optional and only
 * a suggestion. `signingKey` is there for `sfepub2` keys only.
 * @returns {{key: Uint8Array, name: string, signingKey: Uint8Array|undefined}}
 */
export function parsePublicKey(text) {
  let name = '';
  let keyLine = null;
  for (const rawLine of String(text).split(/\r\n|\r|\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('#')) {
      const comment = line.slice(1).trim();
      if (comment.toLowerCase().startsWith('name:') && !name) name = comment.slice(5).trim();
      continue;
    }
    if (keyLine !== null) {
      if (line.startsWith(PUBLIC_PREFIX) || line.startsWith(PUBLIC_PREFIX_V2)) {
        throw invalidKey(N_('This text holds more than one public key. Add them one at a time.'));
      }
      keyLine += line; // a key wrapped over several lines
    } else {
      keyLine = line;
    }
  }
  if (keyLine === null) throw invalidKey(N_('No public key was found in this text.'));
  const { key, signingKey } = decodePublicKeyLine(keyLine);
  return { key, name: cleanName(name), signingKey };
}

// --------------------------------------------------------------- private keys
export const isKeyFile = (bytes) => bytes.length >= 4 && PRIV_MAGIC.every((b, i) => bytes[i] === b);

async function fileKey(passphrase, salt, params) {
  const master = await deriveMasterKey(passwordBytes(passphrase), salt, params);
  return importAesKey(await hkdf(master, PRIV_INFO));
}

function parseKeyFile(data) {
  if (!(data instanceof Uint8Array)) data = new Uint8Array(data);
  if (data.length < PRIV_HEAD_SIZE || !isKeyFile(data)) {
    throw invalidKey(N_('This is not a Secure File Encryptor private key file.'));
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  if (data[4] !== PRIV_VERSION) throw invalidKey(N_('This private key was made by a newer version of the app.'));
  if (data[5] !== KEM_XWING) throw unknownKem();
  const params = { kdfId: data[6], timeCost: dv.getUint32(7), memory: dv.getUint32(11), parallelism: data[15] };
  const salt = data.slice(16, 32);
  const nonce = data.slice(32, 44);
  const created = Number(dv.getBigUint64(44));
  const nameLength = dv.getUint16(52);
  if (nameLength > 4 * MAX_NAME_LENGTH) throw damagedPrivate();
  const pkStart = PRIV_HEAD_SIZE + nameLength;
  const pkEnd = pkStart + PUBLIC_KEY_SIZE;
  if (data.length !== pkEnd + SEED_SIZE + TAG) throw damagedPrivate();
  let name;
  try {
    name = cleanName(new TextDecoder('utf-8', { fatal: true }).decode(data.subarray(PRIV_HEAD_SIZE, pkStart)));
    validateParams(params);
  } catch {
    throw damagedPrivate();
  }
  const publicKey = data.slice(pkStart, pkEnd);
  return { info: { name, created, params, publicKey }, salt, nonce, clear: data.subarray(0, pkEnd), sealed: data.subarray(pkEnd) };
}

/** Name, creation time (Unix seconds), password-hashing settings and public key, without the passphrase. */
export function keyFileInfo(data) {
  return parseKeyFile(data).info;
}

/**
 * Make a new key pair and seal it with `passphrase`.
 * @returns {Promise<{file: Uint8Array, publicKey: Uint8Array, signingKey: Uint8Array, name: string, created: number}>}
 */
export async function createKey(name, passphrase, { params = LEVELS.standard, seed = newSeed(), created } = {}) {
  const clean = cleanName(name);
  const when = created ?? Math.floor(Date.now() / 1000);
  const file = await sealKey({ seed, name: clean, created: when }, passphrase, params);
  return { file, publicKey: publicKeyOf(seed), signingKey: signingKeyOf(seed), name: clean, created: when };
}

/** The `.sfekey` bytes for a seed. */
export async function sealKey({ seed, name, created }, passphrase, params = LEVELS.standard) {
  validateParams(params);
  const nameBytes = enc.encode(cleanName(name));
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const head = new Uint8Array(PRIV_HEAD_SIZE);
  const dv = new DataView(head.buffer);
  head.set(PRIV_MAGIC, 0);
  head[4] = PRIV_VERSION;
  head[5] = KEM_XWING;
  head[6] = params.kdfId;
  dv.setUint32(7, params.timeCost);
  dv.setUint32(11, params.memory);
  head[15] = params.parallelism;
  head.set(salt, 16);
  head.set(nonce, 32);
  dv.setBigUint64(44, BigInt(created));
  dv.setUint16(52, nameBytes.length);
  const clear = concat(head, nameBytes, publicKeyOf(seed));
  const key = await fileKey(passphrase, salt, params);
  const sealed = new Uint8Array(
    await subtle().encrypt({ name: 'AES-GCM', iv: nonce, additionalData: clear, tagLength: 128 }, key, seed),
  );
  return concat(clear, sealed);
}

/**
 * Open a `.sfekey` file. The signing key is not stored in the file; it is derived from the seed.
 * @returns {Promise<{seed: Uint8Array, name: string, created: number, publicKey: Uint8Array, signingKey: Uint8Array}>}
 */
export async function unlockKey(data, passphrase) {
  const { info, salt, nonce, clear, sealed } = parseKeyFile(data);
  const key = await fileKey(passphrase, salt, info.params);
  let seed;
  try {
    seed = new Uint8Array(
      await subtle().decrypt({ name: 'AES-GCM', iv: nonce, additionalData: clear, tagLength: 128 }, key, sealed),
    );
  } catch {
    throw new SfeError('wrong-password', fill(N_('The passphrase for the key “{name}” is incorrect.'), { name: info.name || 'unnamed' }));
  }
  if (!equalBytes(publicKeyOf(seed), info.publicKey)) throw damagedPrivate();
  return { seed, name: info.name, created: info.created, publicKey: info.publicKey, signingKey: signingKeyOf(seed) };
}
