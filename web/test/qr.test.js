// QR codes (src/qr.js): the shared text rules, and that codes from every app scan.
import { beforeAll, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { prepareZXingModule, readBarcodes } from 'zxing-wasm/reader';
import { WEBSITE, fingerprintText, qrRows, readScan, roomLink } from '../src/qr.js';

const DATA = JSON.parse(readFileSync(`${process.cwd()}/../tests/data/qr.json`, 'utf8'));

// The image a camera would see: dark modules black, a white border, scale pixels per module.
globalThis.ImageData ??= class {
  constructor(data, width, height) {
    Object.assign(this, { data, width, height, colorSpace: 'srgb' });
  }
};
function picture(rows, scale = 4, quiet = 4) {
  const n = (rows.length + 2 * quiet) * scale;
  const data = new Uint8ClampedArray(n * n * 4).fill(255);
  rows.forEach((row, y) =>
    row.forEach((dark, x) => {
      if (!dark) return;
      for (let dy = 0; dy < scale; dy++)
        for (let dx = 0; dx < scale; dx++) {
          const i = (((y + quiet) * scale + dy) * n + (x + quiet) * scale + dx) * 4;
          data[i] = data[i + 1] = data[i + 2] = 0;
        }
    }),
  );
  return new ImageData(data, n, n);
}
async function decode(rows) {
  const found = await readBarcodes(picture(rows), { formats: ['QRCode'] });
  return found.filter((r) => r.isValid).map((r) => r.text);
}

describe('QR codes', () => {
  beforeAll(() => {
    // The website loads this file from its own address (src/scan.js); here, from disk.
    const wasmBinary = readFileSync('node_modules/zxing-wasm/dist/reader/zxing_reader.wasm').buffer;
    prepareZXingModule({ overrides: { wasmBinary }, fireImmediately: true });
  });

  it('builds the same text as the other apps', () => {
    expect(WEBSITE).toBe(DATA.website);
    for (const r of DATA.rooms) expect(roomLink(r.code)).toBe(r.text);
    for (const f of DATA.fingerprints) expect(fingerprintText(f.fingerprint)).toBe(f.text);
    expect(roomLink('7-guitar-orbit', 'https://sfe.example.org/app/')).toBe('https://sfe.example.org/app/#room=7-guitar-orbit');
  });

  it('reads scanned text like the other apps', () => {
    for (const s of DATA.scans) expect(readScan(s.text), s.text).toEqual({ kind: s.kind, value: s.value });
  });

  it('draws codes that scan', async () => {
    for (const text of [...DATA.rooms.map((r) => r.text), ...DATA.fingerprints.map((f) => f.text)]) {
      expect(await decode(qrRows(text))).toEqual([text]);
    }
  });

  it('reads the codes the desktop app draws', async () => {
    for (const c of DATA.desktop_codes) {
      expect(await decode(c.rows.map((r) => [...r].map((b) => b === '1')))).toEqual([c.text]);
    }
  });
});
