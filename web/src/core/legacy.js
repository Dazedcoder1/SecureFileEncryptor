/**
 * Read-only support for files made by version 1.x of the app:
 * PBKDF2-HMAC-SHA256, a key check value, 4 MiB AES-GCM chunks and a SHA-256
 * of the plaintext in the cleartext header. Matches sfe/core/legacy_v1.py.
 */
import { createSHA256 } from 'hash-wasm';
import { checkCancel, corrupted, invalidFormat, wrongPassword } from './errors.js';
import { equalBytes, subtle } from './kdf.js';
import { N_ } from './text.js';

export const LEGACY_HEADER_SIZE = 85; // >4sBI16s4sQ16s32s
const CHUNK = 4 * 1024 * 1024;
const TAG = 16;
const MAX_ITERATIONS = 10_000_000;

export function readLegacyHeader(raw) {
  if (raw.length !== LEGACY_HEADER_SIZE) throw invalidFormat(N_('The file is too short to be an encrypted file.'));
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const iterations = dv.getUint32(5);
  if (iterations < 1 || iterations > MAX_ITERATIONS) throw invalidFormat(N_('The file header is damaged (bad iteration count).'));
  return {
    iterations,
    salt: raw.slice(9, 25),
    prefix: raw.slice(25, 29),
    total: Number(dv.getBigUint64(29)),
    kcv: raw.slice(37, 53),
    hash: raw.slice(53, 85),
  };
}

/**
 * Decrypt a v1 file. Returns the plaintext as a Blob, only after every chunk
 * and the stored hash have been checked.
 */
export async function decryptLegacy(blob, passwordBytes, { onProgress, signal } = {}) {
  const raw = new Uint8Array(await blob.slice(0, LEGACY_HEADER_SIZE).arrayBuffer());
  const h = readLegacyHeader(raw);
  const base = await subtle().importKey('raw', passwordBytes, 'PBKDF2', false, ['deriveBits']);
  const material = new Uint8Array(
    await subtle().deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: h.salt, iterations: h.iterations }, base, 384),
  );
  if (!equalBytes(material.subarray(32), h.kcv)) throw wrongPassword();
  const key = await subtle().importKey('raw', material.subarray(0, 32), { name: 'AES-GCM' }, false, ['decrypt']);

  const digest = await createSHA256();
  digest.init();
  const parts = [];
  let written = 0;
  let index = 0;
  let pos = LEGACY_HEADER_SIZE;
  const size = blob.size;
  while (pos < size) {
    checkCancel(signal);
    if (pos + 4 > size) throw corrupted(N_('The file is incomplete (it may have been cut off).'));
    const len = new DataView(await blob.slice(pos, pos + 4).arrayBuffer()).getUint32(0);
    if (!(len > TAG && len <= CHUNK + TAG)) throw corrupted(N_('The file is damaged (invalid segment length).'));
    if (pos + 4 + len > size) throw corrupted(N_('The file is incomplete (it may have been cut off).'));
    const ct = await blob.slice(pos + 4, pos + 4 + len).arrayBuffer();
    const iv = new Uint8Array(12);
    iv.set(h.prefix, 0);
    new DataView(iv.buffer).setBigUint64(4, BigInt(index));
    let pt;
    try {
      pt = new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: raw, tagLength: 128 }, key, ct));
    } catch {
      throw corrupted();
    }
    digest.update(pt);
    parts.push(pt);
    written += pt.length;
    index++;
    pos += 4 + len;
    if (onProgress) onProgress(pos, size);
  }
  if (written !== h.total || !equalBytes(digest.digest('binary'), h.hash)) {
    throw corrupted(N_('The file is incomplete or damaged.'));
  }
  return new Blob(parts);
}
