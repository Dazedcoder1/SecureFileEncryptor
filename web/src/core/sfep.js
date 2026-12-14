/**
 * Encrypt and decrypt `.sfep` files in the browser or Node: format v2 (password),
 * v3 (public keys), v4 and v5 (v2 and v3 signed by the sender) and v1 (read only).
 * Byte-for-byte compatible with the desktop app (sfe/core/engine.py).
 */
import { sha512 } from '@noble/hashes/sha2.js';
import { downloadZip } from 'client-zip';
import {
  DEFAULT_CHUNK_SIZE, HEADER_SIZE, LEGACY_VERSION, LEVELS, MAX_METADATA_SIZE, MIN_CHUNK_SIZE, MAX_CHUNK_SIZE,
  NONCE_PREFIX_SIZE, SALT_SIZE, TAG_SIZE, packHeader, peekVersion, segmentNonce, unpackHeader, describeParams,
  isPubkeyVersion, SIGNATURE_SEGMENT_SIZE, SIGNED_FILE_DOMAIN,
} from './format.js';
import { checkCancel, corrupted, notRecipient, SfeError, wrongMode, wrongPassword } from './errors.js';
import { deriveMasterKey, equalBytes, importAesKey, passwordBytes, splitMasterKey, subtle } from './kdf.js';
import { estimateTarSize, TarReader, tarStream } from './tar.js';
import { encryptedName, legacyOriginalName, safeFilename } from './names.js';
import { decryptLegacy, LEGACY_HEADER_SIZE, readLegacyHeader } from './legacy.js';
import { headerV3Size, KEM_XWING, newHeaderV3, PRELUDE_SIZE, readHeaderV3, unwrapFileKey } from './v3.js';
import { PUBLIC_KEY_SIZE, publicKeyOf } from './pq.js';
import { sign, SIGNING_KEY_SIZE, signingKeyOf, verify } from './sig.js';
import { N_, fill } from './text.js';

export const MODE_PASSWORD = 'password';
export const MODE_PUBLIC_KEY = 'public-key';

export const KIND_FILE = 'file';
export const KIND_FOLDER = 'folder';
const MAX_SEGMENTS = 2 ** 32 - 1;

const u32 = (n) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
};

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};

/** SHA-512 over len(metadata) || metadata || content: the part of a signed file's message that grows. */
function contentHasher(metadata) {
  const h = sha512.create();
  h.update(concat(u32(metadata.length), metadata));
  return h;
}

/** What a signed file's signature covers. */
const signedMessage = (raw, contentHash) => concat(SIGNED_FILE_DOMAIN, raw, contentHash);

/**
 * Check a signed file's last segment. Returns the signer's full public key
 * ({key, signingKey}): who signed it is for the caller to look up among saved keys.
 */
function checkSignature(block, raw, contentHash) {
  if (!block || block.length !== SIGNATURE_SEGMENT_SIZE) throw corrupted(N_("The file's signature is damaged."));
  if (block[0] !== KEM_XWING) throw corrupted(N_('This file is signed with a kind of key this app does not know.'));
  const end = 1 + PUBLIC_KEY_SIZE;
  const signer = { key: block.slice(1, end), signingKey: block.slice(end, end + SIGNING_KEY_SIZE) };
  let valid;
  try {
    valid = verify(signer.signingKey, signedMessage(raw, contentHash), block.subarray(end + SIGNING_KEY_SIZE));
  } catch {
    throw corrupted(N_("The file's signature is damaged."));
  }
  if (!valid) throw corrupted(N_("The file's signature does not match: it was changed after it was signed."));
  return signer;
}

/**
 * Where output goes when it shouldn't be held in memory: called once with the
 * output's file name, it returns something to write to, such as a file on disk.
 * @typedef {(fileName: string) => Promise<{write(data: Uint8Array): Promise<void>}>} Output
 */

class SegmentWriter {
  constructor(key, prefix, aad, sink = null) {
    this.key = key;
    this.prefix = prefix;
    this.aad = aad;
    this.sink = sink;
    this.counter = 0;
    this.parts = [];
    this.finished = false;
  }

  async write(data, final) {
    if (this.finished) throw new Error('stream already finished');
    if (this.counter >= MAX_SEGMENTS) throw new SfeError('too-large', N_('The file is too large for this format.'));
    const iv = segmentNonce(this.prefix, this.counter, final);
    const ct = new Uint8Array(
      await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: this.aad, tagLength: 128 }, this.key, data),
    );
    if (this.sink) {
      const seg = new Uint8Array(4 + ct.length);
      seg.set(u32(ct.length));
      seg.set(ct, 4);
      await this.sink.write(seg);
    } else {
      this.parts.push(u32(ct.length), ct);
    }
    this.counter++;
    this.finished = final;
  }
}

/**
 * Encrypt a stream of plaintext chunks into a `.sfep` Blob, or into `sink` when given
 * (then the result is never held in memory and null is returned).
 * @param {AsyncIterable<Uint8Array>} body
 */
async function encryptBody({ password, recipients, params, chunkSize, metadata, body, total, onProgress, signal, sink = null, signer = null }) {
  if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) throw new Error('chunkSize out of range');
  if (signer && signer.length !== 32) throw new Error('signer must be a 32-byte private key seed');
  const signed = Boolean(signer);
  onProgress?.(0, total, 'key');
  const { header, noncePrefix, encKey } = recipients
    ? await newHeaderV3(recipients, chunkSize, signed)
    : await newHeaderV2(password, params, chunkSize, signed);
  checkCancel(signal);
  if (sink) await sink.write(header);
  const writer = new SegmentWriter(await importAesKey(encKey), noncePrefix, header, sink);
  const metaBytes = new TextEncoder().encode(JSON.stringify(metadata));
  await writer.write(metaBytes, false);
  const hasher = signed ? contentHasher(metaBytes) : null;
  const writeContent = async (data, final) => {
    hasher?.update(data);
    await writer.write(data, final);
  };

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
        await writeContent(buf.slice(0, chunkSize), false);
        buf.copyWithin(0, chunkSize, fill);
        fill -= chunkSize;
      }
    }
    done += chunk.length;
    onProgress?.(Math.min(done, total), total, 'data');
  }
  // A signed file's last content segment is not final: the signature segment follows it.
  await writeContent(buf.slice(0, fill), !signed);
  if (signed) {
    const signature = sign(signer, signedMessage(header, hasher.digest()));
    await writer.write(concat(Uint8Array.of(KEM_XWING), publicKeyOf(signer), signingKeyOf(signer), signature), true);
  }
  onProgress?.(total, total, 'data');
  return sink ? null : new Blob([header, ...writer.parts], { type: 'application/octet-stream' });
}

async function newHeaderV2(password, params, chunkSize, signed = false) {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_SIZE));
  const noncePrefix = crypto.getRandomValues(new Uint8Array(NONCE_PREFIX_SIZE));
  const master = await deriveMasterKey(passwordBytes(password), salt, params);
  const { encKey, commitment } = await splitMasterKey(master);
  return { header: packHeader({ params, salt, noncePrefix, chunkSize, commitment, signed }), noncePrefix, encKey };
}

/** Public keys from the options, or null for a password file; never both. */
function recipientsOf(password, opts) {
  const recipients = opts.recipients ?? null;
  if (recipients && password) throw new Error('give a password or recipients, not both');
  if (!recipients && !password) throw new Error('give a password or recipients');
  return recipients;
}

async function* blobChunks(blob, size = DEFAULT_CHUNK_SIZE) {
  for (let off = 0; off < blob.size; off += size) {
    yield new Uint8Array(await blob.slice(off, Math.min(off + size, blob.size)).arrayBuffer());
  }
}

/**
 * Encrypt one file, with a password (format v2) or, when `opts.recipients` lists
 * public keys and `password` is null, for those people (format v3). With
 * `opts.signer` (an unlocked private key's 32-byte seed) the file is also signed
 * (format v4 or v5).
 * @param {File|Blob} file
 * @param {{output?: Output, recipients?: Uint8Array[], signer?: Uint8Array}} opts with `output`, the result is written there and `blob` is null
 * @returns {Promise<{blob: Blob|null, fileName: string}>}
 */
export async function encryptFile(file, password, opts = {}) {
  const { level = 'standard', params = LEVELS[level], chunkSize = DEFAULT_CHUNK_SIZE, hideName = false, name = file.name } = opts;
  const mtime = (file.lastModified ?? Date.now()) / 1000;
  const metadata = { v: 1, kind: KIND_FILE, name, size: file.size, mtime };
  const fileName = encryptedName(name, hideName);
  const recipients = recipientsOf(password, opts);
  const sink = opts.output ? await opts.output(fileName) : null;
  const blob = await encryptBody({
    password, recipients, params, chunkSize, metadata, body: blobChunks(file), total: file.size,
    onProgress: opts.onProgress, signal: opts.signal, sink, signer: opts.signer ?? null,
  });
  return { blob, fileName };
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
  const fileName = encryptedName(name, hideName);
  const recipients = recipientsOf(password, opts);
  const sink = opts.output ? await opts.output(fileName) : null;
  const blob = await encryptBody({
    password, recipients, params, chunkSize, metadata, body: tarStream(full), total,
    onProgress: opts.onProgress, signal: opts.signal, sink, signer: opts.signer ?? null,
  });
  return { blob, fileName };
}

/**
 * Read and authenticate the segments of `blob` (`raw` is the header), yielding plaintext.
 * In a signed file the final segment is the signature, not content.
 */
async function* readSegments(blob, key, header, raw, signal, signed = false) {
  const size = blob.size;
  let pos = raw.length;
  let counter = 0;
  const incomplete = () => corrupted(N_('The file is incomplete (it may have been cut off).'));
  if (pos >= size) throw incomplete();
  while (true) {
    checkCancel(signal);
    if (pos + 4 > size) throw incomplete();
    const len = new DataView(await blob.slice(pos, pos + 4).arrayBuffer()).getUint32(0);
    const contentLimit = signed ? Math.max(header.chunkSize, SIGNATURE_SEGMENT_SIZE) : header.chunkSize;
    const limit = (counter === 0 ? MAX_METADATA_SIZE : contentLimit) + TAG_SIZE;
    if (len < TAG_SIZE || len > limit) throw corrupted(N_('The file is damaged (invalid segment length).'));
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
    if (counter === 0 && final) throw corrupted(N_('The file is damaged (no content after the metadata).'));
    if (signed && final && counter === 1) throw corrupted(N_('The file is damaged (no content before the signature).'));
    if (signed && !final && counter > 0 && pt.length > header.chunkSize) {
      throw corrupted(N_('The file is damaged (invalid segment length).'));
    }
    yield { pt, pos: end, final };
    counter++;
    pos = end;
    if (final) return;
  }
}

/**
 * Decrypt a `.sfep` file (v2 or v1).
 * With `output`, a decrypted file (not a folder) is written there as it is
 * decrypted and `blob` is null. Each piece is authenticated before it is
 * written, but a file that turns out to be cut short is only noticed at the end,
 * so the caller must throw the output away if this fails.
 * @returns {Promise<{kind: string, name: string, version: number, size: number,
 *   blob?: Blob|null, entries?: Array<{path: string, dir: boolean, blob: Blob|null, mtime: number}>, mtime?: number}>}
 *   For folders, `entries` lists the folder's contents (paths start with the folder name).
 */
export async function decryptFile(file, password, { onProgress, signal, fileName = file.name, output, identities } = {}) {
  const prefix = new Uint8Array(await file.slice(0, 5).arrayBuffer());
  const version = peekVersion(prefix);
  if (isPubkeyVersion(version)) {
    return decryptV3(file, identities, { onProgress, signal, output });
  }
  if (!password) throw wrongMode(N_('This file was locked with a password, not a key. Enter its password to open it.'));
  const pw = passwordBytes(password);
  onProgress?.(0, file.size, 'key');

  if (version === LEGACY_VERSION) {
    const blob = await decryptLegacy(file, pw, { onProgress: (d, t) => onProgress?.(d, t, 'data'), signal });
    const name = safeFilename(legacyOriginalName(fileName));
    if (!output) return { kind: KIND_FILE, name, version, size: blob.size, blob };
    // Version 1 files are checked as a whole before anything comes out, so this one stays in memory.
    const sink = await output(name);
    for await (const chunk of blobChunks(blob)) await sink.write(chunk);
    return { kind: KIND_FILE, name, version, size: blob.size, blob: null };
  }

  const raw = new Uint8Array(await file.slice(0, HEADER_SIZE).arrayBuffer());
  const header = unpackHeader(raw);
  const master = await deriveMasterKey(pw, header.salt, header.params);
  const { encKey, commitment } = await splitMasterKey(master);
  if (!equalBytes(commitment, header.commitment)) throw wrongPassword();
  return decryptSegments(file, await importAesKey(encKey), header, raw, version, { onProgress, signal, output });
}

/**
 * Open a version 3 file with one of the private keys in `identities`: an array of
 * 32-byte seeds, or a function that returns one (called only for such files).
 */
async function decryptV3(file, identities, { onProgress, signal, output }) {
  if (!identities) {
    throw wrongMode(N_('This file was encrypted for a public key, so it opens with the matching private key, not a password.'));
  }
  onProgress?.(0, file.size, 'key');
  const head = new Uint8Array(await file.slice(0, PRELUDE_SIZE).arrayBuffer());
  const raw = new Uint8Array(await file.slice(0, headerV3Size(head)).arrayBuffer());
  const header = readHeaderV3(raw);
  const seeds = typeof identities === 'function' ? await identities() : identities;
  if (!seeds || !seeds.length) {
    throw notRecipient(N_('This file was encrypted for a public key. Create or import your key first.'));
  }
  const encKey = await unwrapFileKey(header, seeds);
  checkCancel(signal);
  return decryptSegments(file, await importAesKey(encKey), header, raw, raw[4], { onProgress, signal, output });
}

async function decryptSegments(file, key, header, raw, version, { onProgress, signal, output }) {
  const signed = Boolean(header.signed);
  const segments = readSegments(file, key, header, raw, signal, signed);
  const first = await segments.next();
  let meta;
  try {
    meta = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(first.value.pt));
  } catch {
    throw corrupted(N_("The file's metadata is damaged."));
  }
  if (!meta || typeof meta !== 'object' || (meta.kind !== KIND_FILE && meta.kind !== KIND_FOLDER)) {
    throw corrupted(N_("The file's metadata is damaged."));
  }
  const name = safeFilename(String(meta.name ?? ''));
  const hasher = signed ? contentHasher(first.value.pt) : null;
  let signatureBlock = null;
  /** Content segments, with the signature segment kept aside (and the content hashed) in a signed file. */
  async function* content() {
    for await (const seg of segments) {
      if (signed && seg.final) {
        signatureBlock = seg.pt;
        return;
      }
      hasher?.update(seg.pt);
      yield seg;
    }
  }
  // Checked after every byte has been read; output written so far must be thrown away if it fails.
  const signerOf = () => (signed ? { signer: checkSignature(signatureBlock, raw, hasher.digest()) } : {});

  if (meta.kind === KIND_FILE) {
    const sink = output ? await output(name) : null;
    const parts = [];
    let size = 0;
    for await (const { pt, pos } of content()) {
      if (sink) await sink.write(pt);
      else parts.push(pt);
      size += pt.length;
      onProgress?.(pos, file.size, 'data');
    }
    const mtime = typeof meta.mtime === 'number' ? meta.mtime : undefined;
    const who = signerOf();
    return { kind: KIND_FILE, name, version, size, blob: sink ? null : new Blob(parts), mtime, ...who };
  }

  const tar = new TarReader();
  for await (const { pt, pos } of content()) {
    tar.push(pt);
    onProgress?.(pos, file.size, 'data');
  }
  const all = tar.end();
  const who = signerOf();
  const entries = all.filter((e) => e.path === name || e.path.startsWith(name + '/'));
  if (!entries.length) throw corrupted(N_('The folder inside this file is damaged.'));
  const size = Number.isInteger(meta.size) ? meta.size : 0;
  return { kind: KIND_FOLDER, name, version, size, entries, ...who };
}

/** Zip a decrypted folder so it can be downloaded as one file, or write the zip to `sink`. */
export async function folderToZip(entries, sink = null) {
  const inputs = entries
    .filter((e) => e.dir || e.blob)
    .map((e) =>
      e.dir
        ? { name: e.path + '/', lastModified: new Date(e.mtime * 1000) }
        : { name: e.path, input: e.blob, size: e.blob.size, lastModified: new Date(e.mtime * 1000) },
    );
  const response = downloadZip(inputs);
  if (!sink) return response.blob();
  const reader = response.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return null;
    await sink.write(value);
  }
}

/** Describe an encrypted file without the password. */
export async function inspect(file) {
  const prefix = new Uint8Array(await file.slice(0, 5).arrayBuffer());
  const version = peekVersion(prefix);
  if (version === LEGACY_VERSION) {
    const h = readLegacyHeader(new Uint8Array(await file.slice(0, LEGACY_HEADER_SIZE).arrayBuffer()));
    return { version, kdf: fill(N_('PBKDF2-HMAC-SHA256, {n} iterations'), { n: h.iterations.toLocaleString('en') }), size: file.size };
  }
  if (isPubkeyVersion(version)) {
    const head = new Uint8Array(await file.slice(0, PRELUDE_SIZE).arrayBuffer());
    const header = readHeaderV3(new Uint8Array(await file.slice(0, headerV3Size(head)).arrayBuffer()));
    return {
      version, mode: MODE_PUBLIC_KEY, recipients: header.recipients.length, chunkSize: header.chunkSize, size: file.size,
      signed: header.signed,
    };
  }
  const header = unpackHeader(new Uint8Array(await file.slice(0, HEADER_SIZE).arrayBuffer()));
  return { version, mode: MODE_PASSWORD, kdf: describeParams(header.params), chunkSize: header.chunkSize, size: file.size, signed: header.signed };
}

/** MODE_PASSWORD or MODE_PUBLIC_KEY for an encrypted file (throws if it isn't one). */
export async function fileMode(file) {
  const version = peekVersion(new Uint8Array(await file.slice(0, 5).arrayBuffer()));
  return isPubkeyVersion(version) ? MODE_PUBLIC_KEY : MODE_PASSWORD;
}

export { LEVELS };
