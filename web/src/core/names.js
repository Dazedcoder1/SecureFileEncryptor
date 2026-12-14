/** Output naming, matching sfe/core/paths.py. */
import { EXTENSION } from './format.js';

const RESERVED = new Set(['CON', 'PRN', 'AUX', 'NUL']);
for (let i = 1; i <= 9; i++) {
  RESERVED.add(`COM${i}`);
  RESERVED.add(`LPT${i}`);
}
const BAD = new Set('<>:"/\\|?*');

/** Reduce a name taken from inside an encrypted file to one plain filename. */
export function safeFilename(name, fallback = 'decrypted') {
  const parts = String(name).replace(/\\/g, '/').split('/');
  let out = '';
  for (const ch of parts[parts.length - 1]) out += BAD.has(ch) || ch.charCodeAt(0) < 32 ? '_' : ch;
  out = out.trim().replace(/\.+$/, '');
  if (!out || out === '.' || out === '..') return fallback;
  if (RESERVED.has(out.split('.')[0].toUpperCase())) out = '_' + out;
  return Array.from(out).slice(0, 240).join('');
}

function cleanPart(part) {
  let out = '';
  for (const ch of part) out += BAD.has(ch) || ch.charCodeAt(0) < 32 ? '_' : ch;
  out = out.trim().replace(/\.+$/, '');
  if (!out || out === '.' || out === '..') return '';
  if (RESERVED.has(out.split('.')[0].toUpperCase())) out = '_' + out;
  return Array.from(out).slice(0, 240).join('');
}

export const MAX_FOLDER_PATH = 1000;
export const MAX_FOLDER_DEPTH = 32;

/**
 * The folders a received file goes into, from the "/"-separated path the other
 * device sent (docs/ROOMS.md, "Protocol 2"). Each part is cleaned like a file
 * name. null if the path is too long or too deep to accept.
 * Matches safe_folders in sfe/core/paths.py (tests/data/room-paths.json).
 */
export function safeFolders(path) {
  if (Array.from(String(path)).length > MAX_FOLDER_PATH) return null;
  const parts = String(path).replace(/\\/g, '/').split('/').map(cleanPart).filter(Boolean);
  return parts.length <= MAX_FOLDER_DEPTH ? parts : null;
}

export function randomHex(bytes) {
  const b = globalThis.crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

export function encryptedName(name, hideName) {
  return hideName ? randomHex(8) + EXTENSION : name + EXTENSION;
}

/** Name for a decrypted version 1 file (v1 kept no name inside). */
export function legacyOriginalName(fileName) {
  return fileName.toLowerCase().endsWith(EXTENSION) && fileName.length > EXTENSION.length
    ? fileName.slice(0, -EXTENSION.length)
    : fileName + '.decrypted';
}
