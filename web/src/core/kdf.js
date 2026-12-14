/**
 * Password-based key derivation, matching sfe/core/kdf.py:
 *   master     = Argon2id | scrypt (password NFC UTF-8, salt, params)   32 bytes
 *   enc_key    = HKDF-SHA256(master, salt=none, "SFEP v2 encryption key")
 *   commitment = HKDF-SHA256(master, salt=none, "SFEP v2 key commitment")
 * Argon2id and scrypt come from hash-wasm; HKDF, AES-GCM from WebCrypto.
 */
import { argon2id, scrypt } from 'hash-wasm';
import { KDF_ARGON2ID, KDF_SCRYPT, validateParams } from './format.js';
import { SfeError } from './errors.js';
import { N_ } from './text.js';

const enc = new TextEncoder();
const INFO_ENC = enc.encode('SFEP v2 encryption key');
const INFO_COMMIT = enc.encode('SFEP v2 key commitment');

export const subtle = () => globalThis.crypto.subtle;

/** Encode a password the same way on every platform (NFC + UTF-8). */
export function passwordBytes(password) {
  return enc.encode(password.normalize('NFC'));
}

export async function deriveMasterKey(password, salt, params) {
  if (!password || password.length === 0) throw new Error('password must not be empty');
  validateParams(params);
  try {
    if (params.kdfId === KDF_ARGON2ID) {
      return await argon2id({
        password,
        salt,
        parallelism: params.parallelism,
        iterations: params.timeCost,
        memorySize: params.memory,
        hashLength: 32,
        outputType: 'binary',
      });
    }
    if (params.kdfId === KDF_SCRYPT) {
      return await scrypt({
        password,
        salt,
        costFactor: 2 ** params.timeCost,
        blockSize: params.memory,
        parallelism: params.parallelism,
        hashLength: 32,
        outputType: 'binary',
      });
    }
  } catch (err) {
    if (err instanceof RangeError || /memory/i.test(String(err && err.message))) {
      throw new SfeError(
        'kdf',
        N_("This device doesn't have enough free memory for this file's security level. Try a computer, or the desktop app."),
      );
    }
    throw err;
  }
  throw new SfeError('kdf', N_('The file uses an unknown key-derivation method.'));
}

/** HKDF-SHA256 with no salt, 32 bytes out. */
export async function hkdf(master, info) {
  const key = await subtle().importKey('raw', master, 'HKDF', false, ['deriveBits']);
  const bits = await subtle().deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info }, key, 256);
  return new Uint8Array(bits);
}

/** @returns {Promise<{encKey: Uint8Array, commitment: Uint8Array}>} */
export async function splitMasterKey(master) {
  const [encKey, commitment] = await Promise.all([hkdf(master, INFO_ENC), hkdf(master, INFO_COMMIT)]);
  return { encKey, commitment };
}

export async function importAesKey(raw) {
  return subtle().importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

/** Constant-time comparison of two byte arrays. */
export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
