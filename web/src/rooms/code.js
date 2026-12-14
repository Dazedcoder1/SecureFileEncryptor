// Room codes look like "7-guitar-orbit": the room number the relay knows, then
// two words that only the two devices know. The whole code is the password for
// the key exchange (see docs/ROOMS.md).
import { WORDS } from './words.js';
import { N_, fill } from '../core/text.js';

const INDEX = new Map(WORDS.map((w, i) => [w, i]));

/** Room numbers to try in order: short ones first, longer when those are busy. */
export function nameplateFor(attempt) {
  const span = attempt < 4 ? [1, 99] : attempt < 8 ? [100, 999] : [1000, 9999];
  const r = globalThis.crypto.getRandomValues(new Uint32Array(1))[0];
  return String(span[0] + (r % (span[1] - span[0] + 1)));
}

export function makeCode(nameplate) {
  const [a, b] = globalThis.crypto.getRandomValues(new Uint8Array(2));
  return `${nameplate}-${WORDS[a]}-${WORDS[b]}`;
}

/** Tidy what someone typed: case, spaces, dashes. */
export function normalizeCode(text) {
  return String(text)
    .trim()
    .toLowerCase()
    .replace(/[\s_.,–—]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
}

/**
 * Check a typed code. Returns { code, nameplate } or { error } with a message
 * to show. Close misspellings of a word are not guessed; the person retypes.
 */
export function parseCode(text) {
  const code = normalizeCode(text);
  const parts = code.split('-');
  if (parts.length !== 3 || !/^[1-9][0-9]{0,3}$/.test(parts[0])) {
    return { error: N_('A room code is a number and two words, like 7-guitar-orbit.') };
  }
  const unknown = parts.slice(1).filter((w) => !INDEX.has(w));
  if (unknown.length) {
    return { error: fill(N_("\"{word}\" isn't one of the code words. Check the spelling."), { word: unknown[0] }) };
  }
  return { code, nameplate: parts[0] };
}

/** Code words starting with what has been typed, for suggestions. */
export function completions(prefix, limit = 5) {
  const p = prefix.toLowerCase();
  if (!p) return [];
  return WORDS.filter((w) => w.startsWith(p)).slice(0, limit);
}
