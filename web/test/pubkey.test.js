// Public keys and version 3 files on the web, checked against the X-Wing draft's
// test vectors and the fixtures the desktop app made (tests/data).
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { decapsulate, encapsulate, newSeed, publicKeyOf, checkPublicKey } from '../src/core/pq.js';
import {
  cleanName, createKey, decodePublicKey, encodePublicKey, fingerprint, isKeyFile, keyFileInfo, keyId,
  parsePublicKey, publicKeyText, sealKey, unlockKey,
} from '../src/core/keys.js';
import { decryptFile, encryptFile, encryptFolder, fileMode, inspect, MODE_PASSWORD, MODE_PUBLIC_KEY } from '../src/core/sfep.js';
import { KDF_ARGON2ID } from '../src/core/format.js';

const DATA = join(import.meta.dirname, '..', '..', 'tests', 'data');
const fixture = (name) => new File([readFileSync(join(DATA, name))], name);
const h = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const toBytes = async (blob) => new Uint8Array(await blob.arrayBuffer());
const FAST = { kdfId: KDF_ARGON2ID, timeCost: 1, memory: 8 * 1024, parallelism: 1 };
const SEED_A = Uint8Array.from({ length: 32 }, (_, i) => i);
const SEED_B = Uint8Array.from({ length: 32 }, (_, i) => i + 32);
const bytes = (n, seed = 1) => {
  const out = new Uint8Array(n);
  let x = seed * 2654435761;
  for (let i = 0; i < n; i++) { x = (x * 1103515245 + 12345) >>> 0; out[i] = x >>> 24; }
  return out;
};

describe('X-Wing', () => {
  // From draft-connolly-cfrg-xwing-kem, the same file the Python tests use.
  const vectors = JSON.parse(readFileSync(join(DATA, 'xwing-test-vectors.json'), 'utf8'));

  for (const [i, v] of vectors.entries()) {
    it(`matches test vector ${i}`, () => {
      expect(toHex(publicKeyOf(h(v.sk)))).toBe(v.pk);
      expect(toHex(decapsulate(h(v.sk), h(v.ct)))).toBe(v.ss);
      const out = xwing.encapsulate(h(v.pk), h(v.eseed));
      expect(toHex(out.cipherText)).toBe(v.ct);
      expect(toHex(out.sharedSecret)).toBe(v.ss);
    });
  }

  it('round trips, and another key gets an unrelated secret', () => {
    const seed = newSeed();
    const { sharedSecret, capsule } = encapsulate(publicKeyOf(seed));
    expect(capsule.length).toBe(1120);
    expect(decapsulate(seed, capsule)).toEqual(sharedSecret);
    expect(decapsulate(newSeed(), capsule)).not.toEqual(sharedSecret);
  });

  it('refuses bad keys and capsules', () => {
    expect(() => checkPublicKey(new Uint8Array(100))).toThrow(expect.objectContaining({ code: 'invalid-key' }));
    expect(() => checkPublicKey(new Uint8Array(1216).fill(0xff))).toThrow(expect.objectContaining({ code: 'invalid-key' }));
    const lowOrder = publicKeyOf(newSeed());
    lowOrder.fill(0, 1184);
    expect(() => encapsulate(lowOrder)).toThrow(expect.objectContaining({ code: 'invalid-key' }));
    expect(() => decapsulate(newSeed(), new Uint8Array(10))).toThrow(expect.objectContaining({ code: 'corrupted' }));
  });
});

describe('public keys', () => {
  it('match the desktop app: fingerprint, text and id', () => {
    const pk = publicKeyOf(SEED_A);
    expect(fingerprint(pk)).toBe('BD78 4BF9 FC6C BD3D 5E72');
    expect(keyId(pk)).toBe('bd784bf9fc6cbd3d5e72');
    const text = publicKeyText(pk, 'Seed A');
    expect(text.split('\n').slice(0, 3)).toEqual([
      '# Secure File Encryptor public key', '# Name: Seed A', '# Fingerprint: BD78 4BF9 FC6C BD3D 5E72',
    ]);
    expect(text.split('\n')[3]).toMatch(/^sfepub1AW9UCYoKDmQRRmFLaWC6YNhgPWL0R_mrSZtHvWkGzECwYdhjSj6IkG8oSVjnRBymxyXLuXCVt2caRitmgcnmWAu8jWCxSfpgJhBDr7u/);
  });

  it('read back from pasted text, wrapped lines included', () => {
    const pk = publicKeyOf(newSeed());
    const line = encodePublicKey(pk);
    expect(parsePublicKey(publicKeyText(pk, 'Bob'))).toEqual({ key: pk, name: 'Bob' });
    const wrapped = `  # name: Carol \r\n${line.slice(0, 500)}\n${line.slice(500, 1000)}\n  ${line.slice(1000)}\n`;
    expect(parsePublicKey(wrapped)).toEqual({ key: pk, name: 'Carol' });
    expect(decodePublicKey(line)).toEqual(pk);
  });

  it('refuse damaged or wrong text', () => {
    const line = encodePublicKey(publicKeyOf(newSeed()));
    const code = expect.objectContaining({ code: 'invalid-key' });
    const flip = line.slice(0, 50) + (line[50] === 'A' ? 'B' : 'A') + line.slice(51);
    expect(() => parsePublicKey(flip)).toThrow(/damaged/);
    expect(() => parsePublicKey(line.slice(0, -10))).toThrow(code);
    expect(() => parsePublicKey('# just a comment')).toThrow(/No public key/);
    expect(() => parsePublicKey('hello')).toThrow(/not a Secure File Encryptor public key/);
    expect(() => parsePublicKey(`${line}\n${line}`)).toThrow(/more than one/);
    expect(() => parsePublicKey(line.replace('sfepub1', 'sfepub1$'))).toThrow(code);
  });

  it('clean names the way the desktop app does', () => {
    expect(cleanName('  Alice\tLaptop  ')).toBe('AliceLaptop');
    expect(cleanName('Bob Smith')).toBe('BobSmith');
    expect(cleanName('é')).toBe('é');
    expect(cleanName('x'.repeat(70))).toBe('x'.repeat(64));
    expect(cleanName('zero​width')).toBe('zerowidth');
    expect(cleanName('line\nbreak')).toBe('linebreak');
    expect(cleanName('😀  emoji ')).toBe('😀 emoji');
  });
});

describe('private key files', () => {
  it('open the desktop app’s fixture', async () => {
    const data = new Uint8Array(readFileSync(join(DATA, 'alice-fixture.sfekey')));
    expect(isKeyFile(data)).toBe(true);
    const info = keyFileInfo(data);
    expect(info.name).toBe('Alice fixture');
    expect(info.created).toBe(1765584000);
    expect(fingerprint(info.publicKey)).toBe('BD78 4BF9 FC6C BD3D 5E72');
    const key = await unlockKey(data, 'fixture passphrase 1');
    expect(key.seed).toEqual(SEED_A);
    await expect(unlockKey(data, 'wrong')).rejects.toMatchObject({ code: 'wrong-password', message: expect.stringContaining('Alice fixture') });
  });

  it('round trip, and keep name and public key readable', async () => {
    const made = await createKey('  Dana   phone ', 'a good passphrase', { params: FAST, created: 1765600000 });
    expect(made.name).toBe('Dana phone');
    const info = keyFileInfo(made.file);
    expect(info).toMatchObject({ name: 'Dana phone', created: 1765600000, params: FAST });
    expect(info.publicKey).toEqual(made.publicKey);
    const key = await unlockKey(made.file, 'a good passphrase');
    expect(publicKeyOf(key.seed)).toEqual(made.publicKey);
  });

  it('notice any change', async () => {
    const file = await sealKey({ seed: SEED_B, name: 'Eve', created: 1 }, 'pass phrase', FAST);
    for (const at of [60, file.length - 1]) {
      const bad = file.slice();
      bad[at] ^= 1;
      await expect(unlockKey(bad, 'pass phrase')).rejects.toMatchObject({ code: 'wrong-password' });
    }
    expect(() => keyFileInfo(file.slice(0, -1))).toThrow(/damaged/);
    expect(() => keyFileInfo(new Uint8Array(100))).toThrow(/not a Secure File Encryptor private key/);
    const newer = file.slice();
    newer[4] = 2;
    expect(() => keyFileInfo(newer)).toThrow(/newer version/);
  });
});

describe('version 3 files', () => {
  it('open the desktop app’s fixtures for each recipient', async () => {
    for (const seed of [SEED_A, SEED_B]) {
      const out = await decryptFile(fixture('v3-file-two-recipients.sfep'), null, { identities: [seed] });
      expect(out.version).toBe(3);
      expect(await out.blob.text()).toBe('A version 3 file, encrypted for two public keys.\n');
    }
    const folder = await decryptFile(fixture('v3-folder.sfep'), null, { identities: [SEED_A] });
    expect(folder.kind).toBe('folder');
    const note = folder.entries.find((e) => e.path.endsWith('inner/n.txt'));
    expect(await note.blob.text()).toBe('folder fixture v3\n');
    await expect(decryptFile(fixture('v3-folder.sfep'), null, { identities: [SEED_B] }))
      .rejects.toMatchObject({ code: 'not-recipient' });
  });

  it('open with a sealed key, asked for only when needed', async () => {
    const data = new Uint8Array(readFileSync(join(DATA, 'alice-fixture.sfekey')));
    let asked = 0;
    const identities = async () => { asked++; return [(await unlockKey(data, 'fixture passphrase 1')).seed]; };
    const out = await decryptFile(fixture('v3-file-two-recipients.sfep'), null, { identities });
    expect(out.name).toBeTruthy();
    expect(asked).toBe(1);
  });

  for (const size of [0, 1, 4095, 4096, 3 * 4096 + 7]) {
    it(`round trip ${size} bytes`, async () => {
      const data = bytes(size, size + 2);
      const seed = newSeed();
      const { blob, fileName } = await encryptFile(new File([data], 'msg.bin'), null, {
        recipients: [publicKeyOf(seed)], chunkSize: 4096,
      });
      const file = new File([await toBytes(blob)], fileName);
      expect(await fileMode(file)).toBe(MODE_PUBLIC_KEY);
      expect(await inspect(file)).toMatchObject({ version: 3, recipients: 1, chunkSize: 4096 });
      const out = await decryptFile(file, null, { identities: [seed] });
      expect(await toBytes(out.blob)).toEqual(data);
      expect(out.name).toBe('msg.bin');
    });
  }

  it('let every recipient open the file, once each', async () => {
    const seeds = [newSeed(), newSeed(), newSeed()];
    const pks = seeds.map(publicKeyOf);
    const { blob } = await encryptFile(new File([bytes(5000)], 'a.txt'), null, { recipients: [pks[0], pks[1], pks[0], pks[2]] });
    const file = new File([await toBytes(blob)], 'a.txt.sfep');
    expect((await inspect(file)).recipients).toBe(3);
    for (const seed of seeds) {
      expect(await toBytes((await decryptFile(file, null, { identities: [newSeed(), seed] })).blob)).toEqual(bytes(5000));
    }
    await expect(decryptFile(file, null, { identities: [newSeed(), newSeed()] }))
      .rejects.toMatchObject({ code: 'not-recipient', message: 'This file was not encrypted for any of your keys.' });
  });

  it('encrypt folders', async () => {
    const seed = newSeed();
    const { blob } = await encryptFolder('Trip', [{ path: 'day1.txt', file: new File([bytes(900)], 'day1.txt') }], null, {
      recipients: [publicKeyOf(seed)],
    });
    const out = await decryptFile(new File([await toBytes(blob)], 'Trip.sfep'), null, { identities: [seed] });
    expect(out.entries.map((e) => e.path).sort()).toEqual(['Trip', 'Trip/day1.txt']);
  });

  it('reveal no names or keys in the file', async () => {
    const seed = newSeed();
    const pk = publicKeyOf(seed);
    const { blob } = await encryptFile(new File([bytes(10)], 'secret-name.bin'), null, { recipients: [pk] });
    const raw = Buffer.from(await toBytes(blob));
    expect(raw.includes(Buffer.from(pk.subarray(0, 64)))).toBe(false);
    expect(raw.includes(Buffer.from('secret-name'))).toBe(false);
  });

  it('notice a changed header', async () => {
    const seed = newSeed();
    const { blob } = await encryptFile(new File([bytes(100)], 'a'), null, { recipients: [publicKeyOf(seed), publicKeyOf(newSeed())] });
    const good = await toBytes(blob);
    for (const at of [8, 19 + 1168 + 5, 19 + 2 * 1168 + 3]) {
      const bad = good.slice();
      bad[at] ^= 1;
      await expect(decryptFile(new File([bad], 'a.sfep'), null, { identities: [seed] })).rejects.toMatchObject({
        code: expect.stringMatching(/corrupted|not-recipient/),
      });
    }
    await expect(decryptFile(new File([good.slice(0, 500)], 'a.sfep'), null, { identities: [seed] }))
      .rejects.toMatchObject({ code: 'corrupted' });
  });

  it('say which way a file opens', async () => {
    const seed = newSeed();
    const { blob: v3 } = await encryptFile(new File([bytes(10)], 'a'), null, { recipients: [publicKeyOf(seed)] });
    await expect(decryptFile(new File([v3], 'a.sfep'), 'a password'))
      .rejects.toMatchObject({ code: 'wrong-mode', message: expect.stringContaining('private key') });
    const { blob: v2 } = await encryptFile(new File([bytes(10)], 'a'), 'a password', { params: FAST });
    expect(await fileMode(new File([v2], 'a.sfep'))).toBe(MODE_PASSWORD);
    await expect(decryptFile(new File([v2], 'a.sfep'), null, { identities: [seed] }))
      .rejects.toMatchObject({ code: 'wrong-mode', message: expect.stringContaining('password') });
    await expect(encryptFile(new File([bytes(1)], 'a'), 'pw', { recipients: [publicKeyOf(seed)] })).rejects.toThrow();
    await expect(encryptFile(new File([bytes(1)], 'a'), null, { recipients: [] })).rejects.toMatchObject({ code: 'invalid-key' });
    const many = Array.from({ length: 65 }, () => publicKeyOf(newSeed()));
    await expect(encryptFile(new File([bytes(1)], 'a'), null, { recipients: many })).rejects.toThrow(/at most 64/);
  });
});
