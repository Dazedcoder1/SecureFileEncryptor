import { describe, expect, it } from 'vitest';
import { decryptFile, encryptFile, encryptFolder, folderToZip, inspect } from '../src/core/sfep.js';
import { HEADER_SIZE, KDF_ARGON2ID, KDF_SCRYPT } from '../src/core/format.js';
import { safeFilename } from '../src/core/names.js';
import { safeMemberPath, TarReader, tarStream } from '../src/core/tar.js';
import { generate, policyIssues } from '../src/core/passwords.js';

const FAST = { kdfId: KDF_ARGON2ID, timeCost: 1, memory: 8 * 1024, parallelism: 1 };
const PW = 'correct horse battery staple';
const bytes = (n, seed = 1) => {
  const out = new Uint8Array(n);
  let x = seed * 2654435761;
  for (let i = 0; i < n; i++) { x = (x * 1103515245 + 12345) >>> 0; out[i] = x >>> 24; }
  return out;
};
const toBytes = async (blob) => new Uint8Array(await blob.arrayBuffer());
const fileOf = async (blob, name = 'x.sfep') => new File([await toBytes(blob)], name);

async function roundtrip(data, opts = {}) {
  const src = new File([data], 'data.bin', { lastModified: 1765500000000 });
  const { blob, fileName } = await encryptFile(src, PW, { params: FAST, chunkSize: 4096, ...opts });
  const out = await decryptFile(await fileOf(blob, fileName), PW);
  return { blob, fileName, out };
}

describe('file round trip', () => {
  for (const n of [0, 1, 4095, 4096, 4097, 8192, 20_000]) {
    it(`${n} bytes`, async () => {
      const data = bytes(n, n + 1);
      const { fileName, out } = await roundtrip(data);
      expect(fileName).toBe('data.bin.sfep');
      expect(out.name).toBe('data.bin');
      expect(out.mtime).toBe(1765500000);
      expect(await toBytes(out.blob)).toEqual(data);
    });
  }

  it('hides the name when asked, and restores it', async () => {
    const { fileName, out } = await roundtrip(bytes(10), { hideName: true });
    expect(fileName).toMatch(/^[0-9a-f]{16}\.sfep$/);
    expect(out.name).toBe('data.bin');
  });

  it('works with scrypt and a non-ASCII password in either Unicode form', async () => {
    const pw = 'cafe\u0301 ✓';
    const src = new File([bytes(100)], 'a.txt');
    const params = { kdfId: KDF_SCRYPT, timeCost: 14, memory: 8, parallelism: 1 };
    const { blob } = await encryptFile(src, pw, { params });
    const out = await decryptFile(await fileOf(blob), 'caf\u00e9 ✓');
    expect(await toBytes(out.blob)).toEqual(bytes(100));
    expect((await inspect(await fileOf(blob))).kdf).toMatch(/^scrypt/);
  });
});

describe('tampering', () => {
  const setup = async () => {
    const { blob } = await encryptFile(new File([bytes(10_000)], 'a.bin'), PW, { params: FAST, chunkSize: 4096 });
    return toBytes(blob);
  };
  const expectCode = async (data, code) =>
    expect(decryptFile(new File([data], 'a.sfep'), PW)).rejects.toMatchObject({ code });

  it('wrong password', async () => {
    const data = await setup();
    await expect(decryptFile(new File([data], 'a.sfep'), 'wrong password!')).rejects.toMatchObject({ code: 'wrong-password' });
  });
  it('flipped ciphertext byte', async () => {
    const data = await setup();
    data[data.length - 30] ^= 1;
    await expectCode(data, 'corrupted');
  });
  it('flipped header byte (chunk size field)', async () => {
    const data = await setup();
    data[39] ^= 0x01; // still a valid chunk size, so only AAD catches it
    await expectCode(data, 'corrupted');
  });
  it('truncated at a segment boundary', async () => {
    const data = await setup();
    // header + meta segment + two 4096-byte segments
    const view = new DataView(data.buffer);
    let pos = HEADER_SIZE;
    for (let i = 0; i < 3; i++) pos += 4 + view.getUint32(pos);
    await expectCode(data.slice(0, pos), 'corrupted');
  });
  it('appended data', async () => {
    const data = await setup();
    const longer = new Uint8Array(data.length + 20);
    longer.set(data);
    await expectCode(longer, 'corrupted');
  });
  it('not an encrypted file', async () => {
    await expectCode(new TextEncoder().encode('hello world, not encrypted'), 'invalid-format');
  });
  it('a future format version', async () => {
    const data = await setup();
    data[4] = 9;
    await expectCode(data, 'unsupported');
  });
  it('an unsigned file relabelled as signed', async () => {
    const data = await setup();
    data[4] = 4; // the header is checked with every segment, so this can't pass
    await expectCode(data, 'corrupted');
  });
  it('out-of-range KDF memory is refused before running the KDF', async () => {
    const data = await setup();
    new DataView(data.buffer).setUint32(10, 4 * 1024 * 1024); // 4 GiB
    await expectCode(data, 'invalid-format');
  });
});

describe('folders', () => {
  it('round trip with nested, unicode, long and empty entries', async () => {
    const long = 'long-' + 'y'.repeat(150);
    const entries = [
      { path: 'a.txt', file: new File([bytes(10)], 'a.txt') },
      { path: 'sub', dir: true },
      { path: 'sub/é ✓.bin', file: new File([bytes(5000, 2)], 'é ✓.bin') },
      { path: `sub/${long}`, dir: true },
      { path: `sub/${long}/z.bin`, file: new File([bytes(0)], 'z.bin') },
      { path: 'empty', dir: true },
    ];
    const { blob, fileName } = await encryptFolder('My Folder', entries, PW, { params: FAST, chunkSize: 4096 });
    expect(fileName).toBe('My Folder.sfep');
    const out = await decryptFile(await fileOf(blob), PW);
    expect(out.kind).toBe('folder');
    expect(out.name).toBe('My Folder');
    const files = Object.fromEntries(out.entries.filter((e) => !e.dir).map((e) => [e.path, e.blob]));
    expect(Object.keys(files).sort()).toEqual(['My Folder/a.txt', `My Folder/sub/${long}/z.bin`, 'My Folder/sub/é ✓.bin']);
    expect(await toBytes(files['My Folder/sub/é ✓.bin'])).toEqual(bytes(5000, 2));
    expect(out.entries.filter((e) => e.dir).map((e) => e.path)).toContain('My Folder/empty');
    const zip = await toBytes(await folderToZip(out.entries));
    expect([zip[0], zip[1], zip[2], zip[3]]).toEqual([0x50, 0x4b, 0x03, 0x04]);
  });

  it('refuses paths that escape the folder', () => {
    expect(() => safeMemberPath('../evil')).toThrow();
    expect(() => safeMemberPath('/etc/passwd')).toThrow();
    expect(() => safeMemberPath('a/../../b')).toThrow();
    expect(() => safeMemberPath('C:/x')).toThrow();
    expect(safeMemberPath('./a//b/')).toBe('a/b');
  });

  it('skips links in a tar stream', async () => {
    const chunks = [];
    for await (const c of tarStream([{ path: 'top', dir: true }, { path: 'top/f', file: new File([bytes(3)], 'f') }])) chunks.push(c);
    const all = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
    let off = 0;
    for (const c of chunks) { all.set(c, off); off += c.length; }
    // turn the file entry into a symlink and fix its checksum
    const h = all.subarray(512, 1024);
    h[156] = '2'.charCodeAt(0);
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : h[i];
    h.set(new TextEncoder().encode(sum.toString(8).padStart(6, '0') + '\0 '), 148);
    const r = new TarReader();
    r.push(all);
    expect(r.end().map((e) => e.path)).toEqual(['top']);
  });
});

describe('names and passwords', () => {
  it('sanitises names from inside files', () => {
    expect(safeFilename('../../etc/passwd')).toBe('passwd');
    expect(safeFilename('a\\b\\c.txt')).toBe('c.txt');
    expect(safeFilename('CON.txt')).toBe('_CON.txt');
    expect(safeFilename('bad:name?.txt')).toBe('bad_name_.txt');
    expect(safeFilename('...')).toBe('decrypted');
  });
  it('generates strong passwords', () => {
    for (let i = 0; i < 20; i++) {
      const pw = generate();
      expect(pw).toHaveLength(20);
      expect(policyIssues(pw, pw)).toEqual([]);
    }
  });
  it('blocks weak or mismatched passwords', () => {
    expect(policyIssues('short')).toHaveLength(1);
    expect(policyIssues('password123')).toEqual(['This password is too easy to guess.']);
    expect(policyIssues('correct horse battery', 'correct horse')).toEqual(["The passwords don't match."]);
  });
});
