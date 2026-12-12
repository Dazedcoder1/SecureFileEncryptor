/**
 * Encrypt and decrypt `.sfep` files (format v2) in the browser or Node.
 * Byte-for-byte compatible with the desktop app (sfe/core/engine.py).
 */
import { downloadZip } from 'client-zip';
import {
  DEFAULT_CHUNK_SIZE, HEADER_SIZE, LEGACY_VERSION, LEVELS, MAX_METADATA_SIZE, MIN_CHUNK_SIZE, MAX_CHUNK_SIZE,
  NONCE_PREFIX_SIZE, SALT_SIZE, TAG_SIZE, packHeader, peekVersion, segmentNonce, unpackHeader, describeParams,
} from './format.js';
import { checkCancel, corrupted, SfeError, wrongPassword } from './errors.js';
import { deriveMasterKey, equalBytes, importAesKey, passwordBytes, splitMasterKey, subtle } from './kdf.js';
import { estimateTarSize, TarReader, tarStream } from './tar.js';
import { encryptedName, legacyOriginalName, safeFilename } from './names.js';
import { decryptLegacy, LEGACY_HEADER_SIZE, readLegacyHeader } from './legacy.js';

export const KIND_FILE = 'file';
export const KIND_FOLDER = 'folder';
const MAX_SEGMENTS = 2 ** 32 - 1;

const u32 = (n) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
};

class SegmentWriter {
  constructor(key, prefix, aad) {
    this.key = key;
    this.prefix = prefix;
    this.aad = aad;
    this.counter = 0;
    this.parts = [];
    this.finished = false;
  }

  async write(data, final) {
    if (this.finished) throw new Error('stream already finished');
    if (this.counter >= MAX_SEGMENTS) throw new SfeError('too-large', 'The file is too large for this format.');
    const iv = segmentNonce(this.prefix, this.counter, final);
    const ct = new Uint8Array(
      await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: this.aad, tagLength: 128 }, this.key, data),
    );
    this.parts.push(u32(ct.length), ct);
    this.counter++;
    this.finished = final;
  }
}

/**
 * Encrypt a stream of plaintext chunks into a `.sfep` Blob.
 * @param {AsyncIterable<Uint8Array>} body
 */
async function encryptBody({ password, params, chunkSize, metadata, body, total, onProgress, signal }) {
  if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) throw new Error('chunkSize out of range');
  const pw = passwordBytes(password);
  const salt = crypto.getRandomValues(new Uint8Array(SALT_SIZE));
  const noncePrefix = crypto.getRandomValues(new Uint8Array(NONCE_PREFIX_SIZE));
  onProgress?.(0, total, 'key');
  const master = await deriveMasterKey(pw, salt, params);
  const { encKey, commitment } = await splitMasterKey(master);
  checkCancel(signal);
  const header = packHeader({ params, salt, noncePrefix, chunkSize, commitment });
  const writer = new SegmentWriter(await importAesKey(encKey), noncePrefix, header);
  await writer.write(new TextEncoder().encode(JSON.stringify(metadata)), false);

  // Hold back one full chunk: only at the end do we know which one is final.
  let buf = new Uint8Array(chunkSize * 2);
  let fill = 0;
  let done = 0;
  for await (const chunk of body) {
    checkCancel(signal);
    let data = chunk;
    while (data.length) {
      const n = Math.min(buf.length - fill, data.length);
      buf.set(data.subarray(0, n), fill);
      fill += n;
      data = data.subarray(n);
      while (fill > chunkSize) {
        await writer.write(buf.slice(0, chunkSize), false);
        buf.copyWithin(0, chunkSize, fill);
        fill -= chunkSize;
      }
    }
    done += chunk.length;
    onProgress?.(Math.min(done, total), total, 'data');
  }
  await writer.write(buf.slice(0, fill), true);
  onProgress?.(total, total, 'data');
  return new Blob([header, ...writer.parts], { type: 'application/octet-stream' });
}

async function* blobChunks(blob, size = DEFAULT_CHUNK_SIZE) {
  for (let off = 0; off < blob.size; off += size) {
    yield new Uint8Array(await blob.slice(off, Math.min(off + size, blob.size)).arrayBuffer());
  }
}

/**
 * Encrypt one file.
 * @param {File|Blob} file
 * @returns {Promise<{blob: Blob, fileName: string}>}
 */
export async function encryptFile(file, password, opts = {}) {
  const { level = 'standard', params = LEVELS[level], chunkSize = DEFAULT_CHUNK_SIZE, hideName = false, name = file.name } = opts;
  const mtime = (file.lastModified ?? Date.now()) / 1000;
  const metadata = { v: 1, kind: KIND_FILE, name, size: file.size, mtime };
  const blob = await encryptBody({
    password, params, chunkSize, metadata, body: blobChunks(file), total: file.size,
    onProgress: opts.onProgress, signal: opts.signal,
  });
  return { blob, fileName: encryptedName(name, hideName) };
}

/**
 * Pack a folder into one encrypted file.
 * @param {string} name top folder name
 * @param {Array<{path: string, file?: File, dir?: boolean}>} entries paths relative to the top folder
 */
export async function encryptFolder(name, entries, password, opts = {}) {
  const { level = 'standard', params = LEVELS[level], chunkSize = DEFAULT_CHUNK_SIZE, hideName = false } = opts;
  const full = [{ path: name, dir: true }, ...entries.map((e) => ({ ...e, path: `${name}/${e.path}` }))];
  const { files, size, total } = estimateTarSize(full);
  const metadata = { v: 1, kind: KIND_FOLDER, name, files, size };
  const blob = await encryptBody({
    password, params, chunkSize, metadata, body: tarStream(full), total,
    onProgress: opts.onProgress, signal: opts.signal,
  });
  return { blob, fileName: encryptedName(name, hideName) };
}

/** Read and authenticate the v2 segments of `blob`, yielding plaintext. */
async function* readSegments(blob, key, header, raw, signal) {
  const size = blob.size;
  let pos = HEADER_SIZE;
  let counter = 0;
  const incomplete = () => corrupted('The file is incomplete (it may have been cut off).');
  if (pos >= size) throw incomplete();
  while (true) {
    checkCancel(signal);
    if (pos + 4 > size) throw incomplete();
    const len = new DataView(await blob.slice(pos, pos + 4).arrayBuffer()).getUint32(0);
    const limit = (counter === 0 ? MAX_METADATA_SIZE : header.chunkSize) + TAG_SIZE;
    if (len < TAG_SIZE || len > limit) throw corrupted('The file is damaged (invalid segment length).');
    const end = pos + 4 + len;
    if (end > size) throw incomplete();
    const final = end === size;
    const ct = await blob.slice(pos + 4, end).arrayBuffer();
    let pt;
    try {
      pt = new Uint8Array(
        await subtle().decrypt(
          { name: 'AES-GCM', iv: segmentNonce(header.noncePrefix, counter, final), additionalData: raw, tagLength: 128 },
          key, ct,
        ),
      );
    } catch {
      throw corrupted();
    }
    if (counter === 0 && final) throw corrupted('The file is damaged (no content after the metadata).');
    yield { pt, pos: end, final };
    counter++;
    pos = end;
    if (final) return;
  }
}

/**
 * Decrypt a `.sfep` file (v2 or v1).
 * @returns {Promise<{kind: string, name: string, version: number, size: number,
 *   blob?: Blob, entries?: Array<{path: string, dir: boolean, blob: Blob|null, mtime: number}>, mtime?: number}>}
 *   For folders, `entries` lists the folder's contents (paths start with the folder name).
 */
export async function decryptFile(file, password, { onProgress, signal, fileName = file.name } = {}) {
  const prefix = new Uint8Array(await file.slice(0, 5).arrayBuffer());
  const version = peekVersion(prefix);
  const pw = passwordBytes(password);
  onProgress?.(0, file.size, 'key');

  if (version === LEGACY_VERSION) {
    const blob = await decryptLegacy(file, pw, { onProgress: (d, t) => onProgress?.(d, t, 'data'), signal });
    return { kind: KIND_FILE, name: safeFilename(legacyOriginalName(fileName)), version, size: blob.size, blob };
  }

  const raw = new Uint8Array(await file.slice(0, HEADER_SIZE).arrayBuffer());
  const header = unpackHeader(raw);
  const master = await deriveMasterKey(pw, header.salt, header.params);
  const { encKey, commitment } = await splitMasterKey(master);
  if (!equalBytes(commitment, header.commitment)) throw wrongPassword();
  const key = await importAesKey(encKey);

  const segments = readSegments(file, key, header, raw, signal);
  const first = await segments.next();
  let meta;
  try {
    meta = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(first.value.pt));
  } catch {
    throw corrupted("The file's metadata is damaged.");
  }
  if (!meta || typeof meta !== 'object' || (meta.kind !== KIND_FILE && meta.kind !== KIND_FOLDER)) {
    throw corrupted("The file's metadata is damaged.");
  }
  const name = safeFilename(String(meta.name ?? ''));

  if (meta.kind === KIND_FILE) {
    const parts = [];
    let size = 0;
    for await (const { pt, pos } of segments) {
      parts.push(pt);
      size += pt.length;
      onProgress?.(pos, file.size, 'data');
    }
    const mtime = typeof meta.mtime === 'number' ? meta.mtime : undefined;
    return { kind: KIND_FILE, name, version, size, blob: new Blob(parts), mtime };
  }

  const tar = new TarReader();
  for await (const { pt, pos } of segments) {
    tar.push(pt);
    onProgress?.(pos, file.size, 'data');
  }
  const all = tar.end();
  const entries = all.filter((e) => e.path === name || e.path.startsWith(name + '/'));
  if (!entries.length) throw corrupted('The folder inside this file is damaged.');
  const size = Number.isInteger(meta.size) ? meta.size : 0;
  return { kind: KIND_FOLDER, name, version, size, entries };
}

/** Zip a decrypted folder so it can be downloaded as one file. */
export async function folderToZip(entries) {
  const inputs = entries
    .filter((e) => e.dir || e.blob)
    .map((e) =>
      e.dir
        ? { name: e.path + '/', lastModified: new Date(e.mtime * 1000) }
        : { name: e.path, input: e.blob, size: e.blob.size, lastModified: new Date(e.mtime * 1000) },
    );
  return downloadZip(inputs).blob();
}

/** Describe an encrypted file without the password. */
export async function inspect(file) {
  const prefix = new Uint8Array(await file.slice(0, 5).arrayBuffer());
  const version = peekVersion(prefix);
  if (version === LEGACY_VERSION) {
    const h = readLegacyHeader(new Uint8Array(await file.slice(0, LEGACY_HEADER_SIZE).arrayBuffer()));
    return { version, kdf: `PBKDF2-HMAC-SHA256, ${h.iterations.toLocaleString('en')} iterations`, size: file.size };
  }
  const header = unpackHeader(new Uint8Array(await file.slice(0, HEADER_SIZE).arrayBuffer()));
  return { version, kdf: describeParams(header.params), chunkSize: header.chunkSize, size: file.size };
}

export { LEVELS };
