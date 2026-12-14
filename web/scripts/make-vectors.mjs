// Encrypt test files with the web core, for the Python core to decrypt:
//   node scripts/make-vectors.mjs OUT_DIR && python scripts/web_interop.py check OUT_DIR
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { encryptFile, encryptFolder } from '../src/core/sfep.js';
import { KDF_ARGON2ID, KDF_SCRYPT, LEVELS } from '../src/core/format.js';
import { publicKeyOf } from '../src/core/pq.js';
import { fingerprint, publicKeyText, sealKey } from '../src/core/keys.js';
import { signingKeyOf } from '../src/core/sig.js';
import { reseal } from './forge.mjs';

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

// Version 3: encrypted for public keys. `seed` opens it, `others` must not.
const hex = (b) => Buffer.from(b).toString('hex');
const alice = content(32, 20);
const bob = content(32, 21);
const carol = content(32, 22);
async function addV3(label, name, data, recipients, opener) {
  const { blob: v3 } = await encryptFile(new File([data], name), null, { recipients: recipients.map(publicKeyOf), chunkSize: 4096 });
  writeFileSync(join(out, `${label}.sfep`), new Uint8Array(await v3.arrayBuffer()));
  cases.push({
    file: `${label}.sfep`, seed: hex(opener), others: [hex(carol)], kind: 'file', name, size: data.length, sha256: sha(data), version: 3,
  });
}
await addV3('v3-alice', 'for alice.txt', new TextEncoder().encode('Only Alice can read this.\n'), [alice], alice);
await addV3('v3-two-bob', 'shared.bin', content(4096 * 2 + 9, 23), [alice, bob], bob);
await addV3('v3-empty', 'empty.bin', new Uint8Array(0), [bob], bob);
const photo = content(5000, 24);
const { blob: v3folder } = await encryptFolder('Photos', [{ path: 'a.jpg', file: new File([photo], 'a.jpg') }], null, {
  recipients: [publicKeyOf(alice)], chunkSize: 4096,
});
writeFileSync(join(out, 'v3-folder.sfep'), new Uint8Array(await v3folder.arrayBuffer()));
cases.push({
  file: 'v3-folder.sfep', seed: hex(alice), others: [hex(bob)], kind: 'folder', name: 'Photos',
  files: [{ path: 'Photos/a.jpg', sha256: sha(photo) }], dirs: ['Photos'], version: 3,
});

// Versions 4 and 5: signed by Dave. `signer` is his fingerprint; a forged file must be refused.
const dave = content(32, 25);
const daveFingerprint = fingerprint(publicKeyOf(dave), signingKeyOf(dave));
async function addSigned(label, name, data, { recipients, opener, password } = {}) {
  const opts = recipients ? { recipients: recipients.map(publicKeyOf), signer: dave, chunkSize: 4096 } : { params: FAST, signer: dave };
  const { blob: signed } = await encryptFile(new File([data], name), password ?? null, opts);
  writeFileSync(join(out, `${label}.sfep`), new Uint8Array(await signed.arrayBuffer()));
  const who = recipients ? { seed: hex(opener), others: [hex(carol)], version: 5 } : { password, version: 4 };
  cases.push({ file: `${label}.sfep`, ...who, kind: 'file', name, size: data.length, sha256: sha(data), signer: daveFingerprint });
  return signed;
}
const signedV5 = await addSigned('v5-signed', 'signed.bin', content(4096 * 2 + 3, 26), { recipients: [alice, bob], opener: bob });
await addSigned('v5-signed-empty', 'empty.txt', new Uint8Array(0), { recipients: [bob], opener: bob });
await addSigned('v4-signed', 'signed with a password.txt', new TextEncoder().encode('signed in a browser'), { password: PASSWORD });
const { blob: signedFolder } = await encryptFolder('Docs', [{ path: 'b.txt', file: new File(['bee'], 'b.txt') }], null, {
  recipients: [publicKeyOf(alice)], signer: dave, chunkSize: 4096,
});
writeFileSync(join(out, 'v5-signed-folder.sfep'), new Uint8Array(await signedFolder.arrayBuffer()));
cases.push({
  file: 'v5-signed-folder.sfep', seed: hex(alice), others: [hex(carol)], kind: 'folder', name: 'Docs',
  files: [{ path: 'Docs/b.txt', sha256: sha(new TextEncoder().encode('bee')) }], dirs: ['Docs'], signer: daveFingerprint, version: 5,
});
// What Bob could try: other contents under Dave's signature.
const forged = await reseal(bob, signedV5, (segments) => [segments[0], new TextEncoder().encode('not what Dave signed'), segments.at(-1)]);
writeFileSync(join(out, 'v5-forged.sfep'), new Uint8Array(await forged.arrayBuffer()));
cases.push({ file: 'v5-forged.sfep', seed: hex(bob), others: [hex(carol)], refuse: 'signature', version: 5 });

const KEY_PASSPHRASE = 'ke\u0301y passphrase ✓'; // decomposed on purpose
const keys = [];
for (const [name, seed, params] of [['Alice', alice, FAST], ['Bob', bob, SCRYPT]]) {
  const file = `${name.toLowerCase()}.sfekey`;
  writeFileSync(join(out, file), await sealKey({ seed, name, created: 1765600000 }, KEY_PASSPHRASE, params));
  const pk = publicKeyOf(seed);
  const signingKey = signingKeyOf(seed);
  keys.push({
    file, passphrase: KEY_PASSPHRASE, name, seed: hex(seed), fingerprint: fingerprint(pk, signingKey), fingerprint_v1: fingerprint(pk),
    text: publicKeyText(pk, name, signingKey),
  });
}

writeFileSync(join(out, 'manifest.json'), JSON.stringify({ cases, keys }, null, 1));
console.log(`wrote ${cases.length} vectors to ${out}`);
