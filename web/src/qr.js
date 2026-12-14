// QR codes for room codes and key fingerprints (docs/ROOMS.md, docs/FORMAT.md).
// The text in a code is the same on every platform: a room's join link, or
// "SFE-FINGERPRINT:" and the fingerprint. Only the code or the fingerprint is
// ever used from a scan; a scanned link is never opened.
import { generate, correction } from 'lean-qr';
import { parseCode } from './rooms/code.js';

export const WEBSITE = 'https://dazedcoder1.github.io/SecureFileEncryptor/';
const JOIN = '#room=';
const FINGERPRINT_PREFIX = 'SFE-FINGERPRINT:';
const QUIET = 4; // modules of light border the QR standard asks for

/** The text in a room's QR code. site: this page's own address, so copies hosted elsewhere link to themselves. */
export const roomLink = (code, site = WEBSITE) => `${site}${JOIN}${code}`;

/** The text in a fingerprint's QR code ("3F1C 98A0 …" in, no spaces out). */
export const fingerprintText = (fp) => FINGERPRINT_PREFIX + fp.replace(/ /g, '').toUpperCase();

/** What scanned text holds: { kind: 'room' | 'fingerprint' | 'unknown', value }. */
export function readScan(raw) {
  const text = String(raw ?? '').trim();
  if (text.slice(0, FINGERPRINT_PREFIX.length).toUpperCase() === FINGERPRINT_PREFIX) {
    const hex = text.slice(FINGERPRINT_PREFIX.length).replace(/\s/g, '').toUpperCase();
    if (/^[0-9A-F]{20}$/.test(hex)) return { kind: 'fingerprint', value: hex.match(/.{4}/g).join(' ') };
    return { kind: 'unknown', value: '' };
  }
  let candidate = text;
  const at = text.indexOf(JOIN);
  if (at >= 0) candidate = text.slice(at + JOIN.length);
  else if (text.includes('://')) return { kind: 'unknown', value: '' };
  try {
    candidate = decodeURIComponent(candidate);
  } catch {
    return { kind: 'unknown', value: '' };
  }
  const parsed = parseCode(candidate);
  return parsed.error ? { kind: 'unknown', value: '' } : { kind: 'room', value: parsed.code };
}

/** The code's dark modules as rows of booleans, without the quiet zone. */
export function qrRows(text) {
  const code = generate(text, { minCorrectionLevel: correction.M });
  return Array.from({ length: code.size }, (_, y) => Array.from({ length: code.size }, (_, x) => code.get(x, y)));
}

/** Draws text as a QR code on a canvas: always black on white, so cameras read it in either theme. */
export function drawQr(canvas, text, pixels = 220) {
  canvas.dataset.text = text;
  const rows = qrRows(text);
  const n = rows.length + 2 * QUIET;
  const scale = Math.max(1, Math.floor((pixels * (globalThis.devicePixelRatio || 1)) / n));
  canvas.width = canvas.height = n * scale;
  canvas.style.width = canvas.style.height = `${pixels}px`;
  const ctx = canvas.getContext('2d');
  if (!ctx) return; // no canvas support (tests)
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#000';
  rows.forEach((row, y) => row.forEach((dark, x) => dark && ctx.fillRect((x + QUIET) * scale, (y + QUIET) * scale, scale, scale)));
}
