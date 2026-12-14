/**
 * The `.sfep` container, format version 2 (and 4, the same with a signature). See docs/FORMAT.md.
 *
 * HEADER (74 bytes, also the AAD of every segment)
 *   magic 4 | version 1 | kdf_id 1 | time_cost 4 | memory 4 | parallelism 1 |
 *   salt 16 | nonce_prefix 7 | chunk_size 4 | commitment 32
 */
import { invalidFormat, unsupported } from './errors.js';
import { N_, fill } from './text.js';

export const MAGIC = new Uint8Array([0x53, 0x46, 0x45, 0x50]); // "SFEP"
export const VERSION = 2;
export const LEGACY_VERSION = 1;
export const PUBKEY_VERSION = 3;
export const SIGNED_VERSION = 4; // version 2 + signature
export const SIGNED_PUBKEY_VERSION = 5; // version 3 + signature
export const KNOWN_VERSIONS = [LEGACY_VERSION, VERSION, PUBKEY_VERSION, SIGNED_VERSION, SIGNED_PUBKEY_VERSION];
export const isSignedVersion = (v) => v === SIGNED_VERSION || v === SIGNED_PUBKEY_VERSION;
export const isPubkeyVersion = (v) => v === PUBKEY_VERSION || v === SIGNED_PUBKEY_VERSION;

// Signed files end with a signature segment: kem_id 1 | encryption key 1216 | signing key 1984 | signature 3373.
export const SIGNATURE_SEGMENT_SIZE = 1 + 1216 + 1984 + 3373;
export const SIGNED_FILE_DOMAIN = new TextEncoder().encode('SFEP signed file v1');
export const EXTENSION = '.sfep';

export const SALT_SIZE = 16;
export const NONCE_PREFIX_SIZE = 7;
export const TAG_SIZE = 16;
export const COMMITMENT_SIZE = 32;
export const DEFAULT_CHUNK_SIZE = 1024 * 1024;
export const MIN_CHUNK_SIZE = 4 * 1024;
export const MAX_CHUNK_SIZE = 16 * 1024 * 1024;
export const MAX_METADATA_SIZE = 64 * 1024;
export const HEADER_SIZE = 74;

export const KDF_ARGON2ID = 1;
export const KDF_SCRYPT = 2;
const MAX_MEMORY_BYTES = 1024 * 1024 * 1024;

/** Parameters for new files, the same as the desktop app's. */
export const LEVELS = {
  standard: { kdfId: KDF_ARGON2ID, timeCost: 3, memory: 64 * 1024, parallelism: 4 },
  high: { kdfId: KDF_ARGON2ID, timeCost: 4, memory: 256 * 1024, parallelism: 4 },
};

export function memoryBytes(p) {
  if (p.kdfId === KDF_ARGON2ID) return p.memory * 1024;
  if (p.kdfId === KDF_SCRYPT) return 128 * p.memory * 2 ** p.timeCost * p.parallelism;
  return 0;
}

export function describeParams(p) {
  const mib = Math.floor(memoryBytes(p) / (1024 * 1024));
  if (p.kdfId === KDF_ARGON2ID) return fill(N_('Argon2id, {mib} MiB, {passes} passes, {lanes} lanes'), { mib, passes: p.timeCost, lanes: p.parallelism });
  if (p.kdfId === KDF_SCRYPT) return fill(N_('scrypt, N=2^{log}, r={r}, p={p} ({mib} MiB)'), { log: p.timeCost, r: p.memory, p: p.parallelism, mib });
  return 'unknown';
}

/** Reject parameters a legitimate file would never carry, before running the KDF. */
export function validateParams(p) {
  let ok;
  if (p.kdfId === KDF_ARGON2ID) {
    ok =
      p.timeCost >= 1 && p.timeCost <= 10 &&
      p.memory >= 8 * 1024 && p.memory <= MAX_MEMORY_BYTES / 1024 &&
      p.parallelism >= 1 && p.parallelism <= 16 &&
      p.memory >= 8 * p.parallelism;
  } else if (p.kdfId === KDF_SCRYPT) {
    ok =
      p.timeCost >= 14 && p.timeCost <= 22 &&
      p.memory >= 1 && p.memory <= 32 &&
      p.parallelism >= 1 && p.parallelism <= 4 &&
      memoryBytes(p) <= MAX_MEMORY_BYTES;
  } else {
    throw invalidFormat(N_('The file uses an unknown key-derivation method.'));
  }
  if (!ok) throw invalidFormat(N_("The file's key-derivation settings are out of range."));
}

/** @returns {Uint8Array} the 74-byte header (version 4 when `signed`) */
export function packHeader({ params, salt, noncePrefix, chunkSize, commitment, signed = false }) {
  const out = new Uint8Array(HEADER_SIZE);
  const dv = new DataView(out.buffer);
  out.set(MAGIC, 0);
  out[4] = signed ? SIGNED_VERSION : VERSION;
  out[5] = params.kdfId;
  dv.setUint32(6, params.timeCost);
  dv.setUint32(10, params.memory);
  out[14] = params.parallelism;
  out.set(salt, 15);
  out.set(noncePrefix, 31);
  dv.setUint32(38, chunkSize);
  out.set(commitment, 42);
  return out;
}

export function unpackHeader(raw) {
  if (raw.length !== HEADER_SIZE) throw invalidFormat(N_('The file is too short to be an encrypted file.'));
  if (!hasMagic(raw)) throw invalidFormat();
  if (raw[4] !== VERSION && raw[4] !== SIGNED_VERSION) {
    throw unsupported(fill(N_('This file uses format version {version}, which this version of the app cannot open.'), { version: raw[4] }));
  }
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const params = {
    kdfId: raw[5],
    timeCost: dv.getUint32(6),
    memory: dv.getUint32(10),
    parallelism: raw[14],
  };
  validateParams(params);
  const chunkSize = dv.getUint32(38);
  if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
    throw invalidFormat(N_('The file header is damaged (bad chunk size).'));
  }
  return {
    params,
    salt: raw.slice(15, 31),
    noncePrefix: raw.slice(31, 38),
    chunkSize,
    commitment: raw.slice(42, 74),
    signed: raw[4] === SIGNED_VERSION,
  };
}

export function hasMagic(raw) {
  return raw.length >= 4 && MAGIC.every((b, i) => raw[i] === b);
}

/** Format version from the first 5 bytes. */
export function peekVersion(prefix) {
  if (prefix.length < 5 || !hasMagic(prefix)) throw invalidFormat();
  const v = prefix[4];
  if (!KNOWN_VERSIONS.includes(v)) {
    throw unsupported(fill(N_('This file uses format version {version}, which this version of the app cannot open.'), { version: v }));
  }
  return v;
}

/** 96-bit STREAM nonce: prefix (7) || counter (4, BE) || final flag (1). */
export function segmentNonce(prefix, counter, final) {
  const n = new Uint8Array(12);
  n.set(prefix, 0);
  new DataView(n.buffer).setUint32(7, counter);
  n[11] = final ? 1 : 0;
  return n;
}
