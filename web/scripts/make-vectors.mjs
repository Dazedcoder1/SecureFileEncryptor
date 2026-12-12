// Encrypt test files with the web core, for the Python core to decrypt:
//   node scripts/make-vectors.mjs OUT_DIR && python scripts/web_interop.py check OUT_DIR
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { encryptFile, encryptFolder } from '../src/core/sfep.js';
import { KDF_ARGON2ID, KDF_SCRYPT, LEVELS } from '../src/core/format.js';

const out = process.argv[2];
if (!out) throw new Error('usage: node scripts/make-vectors.mjs OUT_DIR');
mkdirSync(out, { recursive: true });

const FAST = { kdfId: KDF_ARGON2ID, timeCost: 1, memory: 8 * 1024, parallelism: 1 };
const SCRYPT = { kdfId: KDF_SCRYPT, timeCost: 14, memory: 8, parallelism: 1 };
const PASSWORD = 'correct horse battery staple';
const sha = (b) => createHash('sha256').update(b).digest('hex');
const content = (n, seed) => {
  const parts = [];
  let block = createHash('sha256').update(String(seed)).digest();
  let len = 0;
  while (len < n) { block = createHash('sha256').update(block).digest(); parts.push(block); len += block.length; }
  return new Uint8Array(Buffer.concat(parts).subarray(0, n));
};

const cases = [];
async function addFile(label, name, data, { password = PASSWORD, params = FAST, chunkSize = 4096 } = {}) {
  const { blob } = await encryptFile(new File([data], name, { lastModified: 1765500000000 }), password, { params, chunkSize });
  writeFileSync(join(out, `${label}.sfep`), new Uint8Array(await blob.arrayBuffer()));
  cases.push({ file: `${label}.sfep`, password, kind: 'file', name, size: data.length, sha256: sha(data) });
}

await addFile('small', 'hello.txt', new TextEncoder().encode('Hello from the browser.\n'));
await addFile('empty', 'empty.bin', new Uint8Array(0));
await addFile('exact-chunks', 'two-chunks.bin', content(8192, 1));
await addFile('multi-chunk', 'photo.jpg', content(4096 * 3 + 123, 2));
await addFile('unicode', 'café résumé ✓.txt', content(5000, 3), { password: 'pa\u0308sswo\u0308rd ✓' });
await addFile('scrypt', 'scrypt.dat', content(10_000, 4), { params: SCRYPT });
await addFile('standard', 'default-settings.pdf', content(1024 * 1024 + 5, 5), { params: LEVELS.standard, chunkSize: 1024 * 1024 });

const long = 'long-' + 'x'.repeat(120);
const files = {
  'notes.txt': new TextEncoder().encode('folder notes'),
  'receipts/march.pdf': content(9000, 6),
  'receipts/émoji ✓.txt': new TextEncoder().encode('unicode name'),
  [`receipts/deep/${long}/file.bin`]: content(4097, 7),
  'zero.dat': new Uint8Array(0),
};
const dirs = ['receipts', 'receipts/deep', `receipts/deep/${long}`, 'empty dir'];
const entries = [
  ...dirs.map((d) => ({ path: d, dir: true })),
  ...Object.entries(files).map(([p, d]) => ({ path: p, file: new File([d], p.split('/').pop()) })),
];
const { blob } = await encryptFolder('Tax 2026', entries, PASSWORD, { params: FAST, chunkSize: 4096 });
writeFileSync(join(out, 'folder.sfep'), new Uint8Array(await blob.arrayBuffer()));
cases.push({
  file: 'folder.sfep', password: PASSWORD, kind: 'folder', name: 'Tax 2026',
  files: Object.entries(files).map(([p, d]) => ({ path: `Tax 2026/${p}`, sha256: sha(d) })),
  dirs: ['Tax 2026', ...dirs.map((d) => `Tax 2026/${d}`)],
});

writeFileSync(join(out, 'manifest.json'), JSON.stringify({ cases }, null, 1));
console.log(`wrote ${cases.length} vectors to ${out}`);
