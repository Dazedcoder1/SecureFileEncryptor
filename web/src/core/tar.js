/**
 * Minimal POSIX (PAX) tar writer and a safe streaming reader, for folders.
 *
 * The writer produces what Python's tarfile reads in "r|" mode: ustar headers,
 * with a PAX extended header whenever a name is not plain ASCII or too long,
 * owner names and ids cleared. The reader accepts regular files and folders
 * only, and refuses absolute paths and ".." the way Python's "data" filter does.
 */
import { corrupted } from './errors.js';
import { N_ } from './text.js';

const BLOCK = 512;
const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: false });

function writeString(buf, offset, length, str) {
  const bytes = enc.encode(str);
  buf.set(bytes.subarray(0, length), offset);
}

function writeOctal(buf, offset, length, value) {
  // length - 1 octal digits followed by NUL
  const s = Math.floor(value).toString(8).padStart(length - 1, '0');
  writeString(buf, offset, length - 1, s);
  buf[offset + length - 1] = 0;
}

function checksum(block) {
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 32 : block[i];
  return sum;
}

function ustarHeader({ name, size, mode, mtime, type }) {
  const h = new Uint8Array(BLOCK);
  writeString(h, 0, 100, name);
  writeOctal(h, 100, 8, mode);
  writeOctal(h, 108, 8, 0); // uid
  writeOctal(h, 116, 8, 0); // gid
  writeOctal(h, 124, 12, size < 8 ** 11 ? size : 0);
  writeOctal(h, 136, 12, Math.max(0, Math.min(mtime, 8 ** 11 - 1)));
  h[156] = type.charCodeAt(0);
  writeString(h, 257, 6, 'ustar\0');
  writeString(h, 263, 2, '00');
  writeOctal(h, 329, 8, 0);
  writeOctal(h, 337, 8, 0);
  const sum = checksum(h);
  writeString(h, 148, 8, sum.toString(8).padStart(6, '0') + '\0 ');
  return h;
}

function paxRecord(key, value) {
  const body = ` ${key}=${value}\n`;
  const bodyLen = enc.encode(body).length;
  let len = bodyLen + 1;
  while (String(len).length + bodyLen !== len) len = String(len).length + bodyLen;
  return `${len}${body}`;
}

function pad(size) {
  const rem = size % BLOCK;
  return rem ? new Uint8Array(BLOCK - rem) : null;
}

function isPlainAscii(s) {
  return /^[\x20-\x7e]*$/.test(s);
}

/** Header blocks (PAX + ustar) for one entry. */
export function entryHeader(name, size, mtime, isDir) {
  const blocks = [];
  const pax = [];
  if (!isPlainAscii(name) || enc.encode(name).length > 99) pax.push(paxRecord('path', name));
  if (size >= 8 ** 11) pax.push(paxRecord('size', String(size)));
  if (pax.length) {
    const data = enc.encode(pax.join(''));
    blocks.push(ustarHeader({ name: '././@PaxHeader', size: data.length, mode: 0o644, mtime, type: 'x' }));
    blocks.push(data);
    const p = pad(data.length);
    if (p) blocks.push(p);
  }
  const shortName = isPlainAscii(name) ? name.slice(0, 99) : 'entry';
  blocks.push(ustarHeader({ name: shortName, size: isDir ? 0 : size, mode: isDir ? 0o755 : 0o644, mtime, type: isDir ? '5' : '0' }));
  return blocks;
}

/**
 * Stream a folder as tar.
 * @param {Array<{path: string, file?: Blob & {lastModified?: number}, dir?: boolean, mtime?: number}>} entries
 *   paths use "/" and include the top folder; folders end without "/".
 * @param {number} readSize
 * @returns {AsyncGenerator<Uint8Array>}
 */
export async function* tarStream(entries, readSize = 1024 * 1024) {
  for (const e of entries) {
    const mtime = Math.floor((e.mtime ?? (e.file && e.file.lastModified) ?? Date.now()) / 1000);
    if (e.dir) {
      for (const b of entryHeader(e.path + '/', 0, mtime, true)) yield b;
      continue;
    }
    const size = e.file.size;
    for (const b of entryHeader(e.path, size, mtime, false)) yield b;
    for (let off = 0; off < size; off += readSize) {
      yield new Uint8Array(await e.file.slice(off, Math.min(off + readSize, size)).arrayBuffer());
    }
    const p = pad(size);
    if (p) yield p;
  }
  yield new Uint8Array(BLOCK * 2);
}

/** Total tar bytes, roughly, for progress (same estimate as the desktop app). */
export function estimateTarSize(entries) {
  let files = 0;
  let size = 0;
  for (const e of entries) if (!e.dir) { files++; size += e.file.size; }
  return { files, size, total: size + 1024 * (files + 1) };
}

// ----------------------------------------------------------------- reader
function parseOctal(buf, offset, length) {
  if (buf[offset] & 0x80) {
    // GNU base-256
    let v = 0;
    for (let i = 1; i < length; i++) v = v * 256 + buf[offset + i];
    return v;
  }
  const s = dec.decode(buf.subarray(offset, offset + length)).replace(/\0.*$/s, '').trim();
  if (!s) return 0;
  if (!/^[0-7]+$/.test(s)) throw corrupted(N_('The folder inside this file could not be unpacked safely.'));
  return parseInt(s, 8);
}

function cString(buf, offset, length) {
  const sub = buf.subarray(offset, offset + length);
  const end = sub.indexOf(0);
  return dec.decode(end === -1 ? sub : sub.subarray(0, end));
}

function parsePax(data) {
  const out = {};
  let pos = 0;
  while (pos < data.length) {
    const sp = data.indexOf(0x20, pos);
    if (sp === -1) break;
    const len = parseInt(dec.decode(data.subarray(pos, sp)), 10);
    if (!(len > 0) || pos + len > data.length) throw corrupted(N_('The folder inside this file could not be unpacked safely.'));
    const rec = dec.decode(data.subarray(sp + 1, pos + len - 1));
    const eq = rec.indexOf('=');
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    pos += len;
  }
  return out;
}

/** Normalise a member name; throw if it would escape the destination. */
export function safeMemberPath(name) {
  const unsafe = () => corrupted(N_('The folder inside this file could not be unpacked safely.'));
  if (name.startsWith('/') || name.startsWith('\\') || /^[A-Za-z]:/.test(name)) throw unsafe();
  const parts = [];
  for (const part of name.split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') throw unsafe();
    parts.push(part);
  }
  return parts.join('/');
}

/**
 * Push parser. Feed decrypted bytes with `push()`, call `end()` at the end.
 * Collects entries as {path, dir, blob, mtime}; file data is held as Blob parts.
 */
export class TarReader {
  constructor() {
    this.entries = [];
    this._buf = new Uint8Array(0);
    this._state = 'header';
    this._remaining = 0; // data bytes left in current entry
    this._padding = 0;
    this._current = null;
    this._paxNext = {};
    this._gnuName = null;
    this._ended = false;
  }

  push(chunk) {
    if (this._ended) return;
    let data = chunk;
    while (data.length) {
      if (this._state === 'data') {
        const n = Math.min(this._remaining, data.length);
        if (n) this._current.parts.push(data.slice(0, n));
        this._remaining -= n;
        data = data.subarray(n);
        if (this._remaining === 0) this._finishEntryData();
        continue;
      }
      if (this._state === 'skip') {
        const n = Math.min(this._padding, data.length);
        this._padding -= n;
        data = data.subarray(n);
        if (this._padding === 0) this._state = 'header';
        continue;
      }
      if (this._state === 'done') return;
      // header: need 512 bytes
      const need = BLOCK - this._buf.length;
      const take = data.subarray(0, need);
      const merged = new Uint8Array(this._buf.length + take.length);
      merged.set(this._buf);
      merged.set(take, this._buf.length);
      this._buf = merged;
      data = data.subarray(take.length);
      if (this._buf.length === BLOCK) {
        const block = this._buf;
        this._buf = new Uint8Array(0);
        this._header(block);
      }
    }
  }

  _header(block) {
    if (block.every((b) => b === 0)) {
      this._state = 'done';
      return;
    }
    const stored = parseOctal(block, 148, 8);
    let signed = 0;
    for (let i = 0; i < BLOCK; i++) signed += i >= 148 && i < 156 ? 32 : (block[i] << 24) >> 24;
    if (stored !== checksum(block) && stored !== signed) throw corrupted(N_('The folder inside this file is damaged.'));
    const type = String.fromCharCode(block[156] || 0x30);
    const isUstar = cString(block, 257, 6).startsWith('ustar');
    let name = cString(block, 0, 100);
    if (isUstar) {
      const prefix = cString(block, 345, 155);
      if (prefix) name = prefix + '/' + name;
    }
    let size = parseOctal(block, 124, 12);
    let mtime = parseOctal(block, 136, 12);
    const pax = this._paxNext;
    if (type !== 'x' && type !== 'g') {
      this._paxNext = {};
      if (pax.path !== undefined) name = pax.path;
      else if (this._gnuName !== null) name = this._gnuName;
      if (pax.size !== undefined) size = Number(pax.size);
      if (pax.mtime !== undefined) mtime = Number(pax.mtime);
      this._gnuName = null;
    }
    if (!Number.isFinite(size) || size < 0) throw corrupted(N_('The folder inside this file is damaged.'));
    let kind;
    if (type === 'x' || type === 'g' || type === 'L') kind = 'meta';
    else if (type === '0' || type === '7') kind = 'file';
    else if (type === '5') kind = 'dir';
    else kind = 'skip'; // links, devices, fifos: never extracted
    if (kind === 'dir') size = 0;
    this._current = { type, kind, name, mtime, parts: [] };
    this._remaining = size;
    this._padding = (BLOCK - (size % BLOCK)) % BLOCK;
    if (size === 0) this._finishEntryData();
    else this._state = 'data';
  }

  _finishEntryData() {
    const cur = this._current;
    if (cur.kind === 'meta') {
      const data = concat(cur.parts);
      if (cur.type === 'x') this._paxNext = parsePax(data);
      else if (cur.type === 'L') this._gnuName = cString(data, 0, data.length);
    } else if (cur.kind === 'file' || cur.kind === 'dir') {
      const path = safeMemberPath(cur.name);
      if (path) {
        this.entries.push({
          path,
          dir: cur.kind === 'dir',
          blob: cur.kind === 'file' ? new Blob(cur.parts) : null,
          mtime: cur.mtime,
        });
      }
    }
    this._current = null;
    if (this._padding) this._state = 'skip';
    else this._state = 'header';
  }

  end() {
    this._ended = true;
    if (this._state === 'data' || this._buf.length) throw corrupted(N_('The folder inside this file is damaged.'));
    return this.entries;
  }
}

function concat(parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
