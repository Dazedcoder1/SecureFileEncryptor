/**
 * Version 3 headers: files encrypted for people's public keys, matching
 * sfe/core/format.py (HeaderV3) and sfe/core/engine.py. See docs/FORMAT.md.
 *
 *   prelude (19)   magic "SFEP", version 3 (5 when signed), kem_id, nonce_prefix (7), chunk_size (4), count (2)
 *   recipients     count x (capsule 1120 || AES-256-GCM(wrap_key, zero nonce, file_key, aad = prelude) 48)
 *   commitment 32  HKDF(file_key, "SFEP v3 key commitment")
 */
import { corrupted, invalidFormat, notRecipient, SfeError, unsupported } from './errors.js';
import {
  COMMITMENT_SIZE, isPubkeyVersion, MAGIC, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, NONCE_PREFIX_SIZE, PUBKEY_VERSION, SIGNED_PUBKEY_VERSION,
} from './format.js';
import { equalBytes, hkdf, importAesKey, subtle } from './kdf.js';
import { CAPSULE_SIZE, decapsulate, encapsulate } from './pq.js';
import { N_, fill } from './text.js';

export { PUBKEY_VERSION };
export const KEM_XWING = 1;
export const PRELUDE_SIZE = 19;
export const WRAPPED_KEY_SIZE = 48;
export const RECIPIENT_SIZE = CAPSULE_SIZE + WRAPPED_KEY_SIZE;
export const MAX_RECIPIENTS = 64;
const FILE_KEY_SIZE = 32;

const enc = new TextEncoder();
const INFO_WRAP = enc.encode('SFEP v3 file key wrap');
const INFO_ENC = enc.encode('SFEP v3 encryption key');
const INFO_COMMIT = enc.encode('SFEP v3 key commitment');
const ZERO_NONCE = new Uint8Array(12);

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

function prelude(noncePrefix, chunkSize, count, signed) {
  const out = new Uint8Array(PRELUDE_SIZE);
  const dv = new DataView(out.buffer);
  out.set(MAGIC, 0);
  out[4] = signed ? SIGNED_PUBKEY_VERSION : PUBKEY_VERSION;
  out[5] = KEM_XWING;
  out.set(noncePrefix, 6);
  dv.setUint32(13, chunkSize);
  dv.setUint16(17, count);
  return out;
}

async function aes(rawKey, mode, data, aad) {
  const key = await importAesKey(rawKey);
  const params = { name: 'AES-GCM', iv: ZERO_NONCE, additionalData: aad, tagLength: 128 };
  return new Uint8Array(await subtle()[mode](params, key, data));
}

/**
 * A random file key sealed to every public key in `recipients` (duplicates dropped).
 * @param {Uint8Array[]} recipients public keys
 * @returns {Promise<{header: Uint8Array, noncePrefix: Uint8Array, encKey: Uint8Array}>}
 */
export async function newHeaderV3(recipients, chunkSize, signed = false) {
  const unique = new Map();
  for (const pk of recipients) if (!unique.has(hex(pk))) unique.set(hex(pk), pk);
  if (!unique.size) throw new SfeError('invalid-key', N_('Choose at least one person to encrypt for.'));
  if (unique.size > MAX_RECIPIENTS) {
    throw new SfeError('invalid-key', fill(N_('A file can be encrypted for at most {n} people.'), { n: MAX_RECIPIENTS }));
  }
  const fileKey = globalThis.crypto.getRandomValues(new Uint8Array(FILE_KEY_SIZE));
  const noncePrefix = globalThis.crypto.getRandomValues(new Uint8Array(NONCE_PREFIX_SIZE));
  const head = prelude(noncePrefix, chunkSize, unique.size, signed);
  const header = new Uint8Array(PRELUDE_SIZE + unique.size * RECIPIENT_SIZE + COMMITMENT_SIZE);
  header.set(head, 0);
  let at = PRELUDE_SIZE;
  for (const pk of unique.values()) {
    const { sharedSecret, capsule } = encapsulate(pk);
    // Each wrapping key comes from a fresh KEM secret and is used once, so a fixed nonce is safe.
    const wrapped = await aes(await hkdf(sharedSecret, INFO_WRAP), 'encrypt', fileKey, head);
    header.set(capsule, at);
    header.set(wrapped, at + CAPSULE_SIZE);
    at += RECIPIENT_SIZE;
  }
  header.set(await hkdf(fileKey, INFO_COMMIT), at);
  return { header, noncePrefix, encKey: await hkdf(fileKey, INFO_ENC) };
}

/** Size of the whole v3 header, from its first 19 bytes (checked). */
export function headerV3Size(head) {
  if (head.length < PRELUDE_SIZE) throw invalidFormat(N_('The file is too short to be an encrypted file.'));
  if (!MAGIC.every((b, i) => head[i] === b)) throw invalidFormat();
  if (!isPubkeyVersion(head[4])) {
    throw unsupported(fill(N_('This file uses format version {version}, which this version of the app cannot open.'), { version: head[4] }));
  }
  if (head[5] !== KEM_XWING) throw unsupported(N_('This file uses a kind of public-key encryption this app does not know.'));
  const dv = new DataView(head.buffer, head.byteOffset, head.byteLength);
  const chunkSize = dv.getUint32(13);
  if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
    throw invalidFormat(N_('The file header is damaged (bad chunk size).'));
  }
  const count = dv.getUint16(17);
  if (count < 1 || count > MAX_RECIPIENTS) throw invalidFormat(N_('The file header is damaged (bad number of recipients).'));
  return PRELUDE_SIZE + count * RECIPIENT_SIZE + COMMITMENT_SIZE;
}

/** Parse a whole v3 header (its raw bytes are the segments' associated data). */
export function readHeaderV3(raw) {
  const size = headerV3Size(raw);
  if (raw.length !== size) throw corrupted(N_('The file is incomplete (it may have been cut off).'));
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const count = dv.getUint16(17);
  const recipients = [];
  for (let i = 0, at = PRELUDE_SIZE; i < count; i++, at += RECIPIENT_SIZE) {
    recipients.push({ capsule: raw.subarray(at, at + CAPSULE_SIZE), wrapped: raw.subarray(at + CAPSULE_SIZE, at + RECIPIENT_SIZE) });
  }
  return {
    noncePrefix: raw.slice(6, 13),
    chunkSize: dv.getUint32(13),
    prelude: raw.subarray(0, PRELUDE_SIZE),
    recipients,
    commitment: raw.subarray(size - COMMITMENT_SIZE),
    signed: raw[4] === SIGNED_PUBKEY_VERSION,
  };
}

/**
 * Try every recipient entry with every private key (entries carry no key ids, so a
 * file doesn't reveal who can open it). The file key must match the commitment, so
 * every recipient gets the same contents.
 * @param {Uint8Array[]} seeds unlocked private keys
 * @returns {Promise<Uint8Array>} the encryption key for the segments
 */
export async function unwrapFileKey(header, seeds) {
  for (const seed of seeds) {
    for (const r of header.recipients) {
      const shared = decapsulate(seed, r.capsule);
      let fileKey;
      try {
        fileKey = await aes(await hkdf(shared, INFO_WRAP), 'decrypt', r.wrapped, header.prelude);
      } catch {
        continue;
      }
      if (fileKey.length !== FILE_KEY_SIZE || !equalBytes(await hkdf(fileKey, INFO_COMMIT), header.commitment)) {
        throw corrupted();
      }
      return hkdf(fileKey, INFO_ENC);
    }
  }
  throw notRecipient(seeds.length === 1 ? N_('This file was not encrypted for your key.') : N_('This file was not encrypted for any of your keys.'));
}
