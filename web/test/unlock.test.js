// Unlock copies, checked against RFC 5869 and the vectors shared with Python and Kotlin.
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { b64url, hkdfSalted, openKey, openSeed, prfInput, readCopy, sealCopy, unb64url } from '../src/core/unlock.js';
import { createKey, keyFileInfo, keyId } from '../src/core/keys.js';
import { KDF_ARGON2ID } from '../src/core/format.js';

const DATA = JSON.parse(readFileSync(new URL('../../tests/data/unlock.json', import.meta.url), 'utf8'));
const hex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const FAST = { kdfId: KDF_ARGON2ID, timeCost: 1, memory: 8 * 1024, parallelism: 1 };
const ID = '0123456789abcdef0123';
const out = new Uint8Array(32).fill(0x11);
const seed = new Uint8Array(32).fill(0x22);

describe('unlock copies', () => {
  for (const c of DATA.hkdf_rfc5869) {
    it(`HKDF matches RFC 5869 ${c.case}`, async () => {
      expect(toHex(await hkdfSalted(hex(c.ikm), hex(c.salt), hex(c.info), c.length))).toBe(c.okm);
    });
  }

  for (const v of DATA.vectors) {
    it(`matches the shared ${v.kind} vector`, async () => {
      expect(toHex(await prfInput(v.key_id))).toBe(v.prf_input);
      const copy = await sealCopy({
        output: hex(v.output),
        seed: hex(v.seed),
        keyId: v.key_id,
        credential: hex(v.credential),
        kind: v.kind,
        salt: hex(v.salt),
        nonce: hex(v.nonce),
      });
      expect(toHex(unb64url(copy.copy))).toBe(v.copy);
      expect(toHex(await openSeed(copy, hex(v.output)))).toBe(v.seed);
    });
  }

  it('uses a fresh salt and nonce each time, and refuses the wrong passkey', async () => {
    const a = await sealCopy({ output: out, seed, keyId: ID, credential: hex('0102') });
    const b = await sealCopy({ output: out, seed, keyId: ID, credential: hex('0102') });
    expect(a.salt).not.toBe(b.salt);
    expect(a.copy).not.toBe(b.copy);
    expect(await openSeed(a, out)).toEqual(seed);
    await expect(openSeed(a, new Uint8Array(32).fill(0x12))).rejects.toMatchObject({ code: 'wrong-password' });
  });

  it('refuses a copy moved to another credential or key', async () => {
    const a = await sealCopy({ output: out, seed, keyId: ID, credential: hex('0102') });
    await expect(openSeed({ ...a, credential: b64url(hex('0103')) }, out)).rejects.toMatchObject({ code: 'wrong-password' });
    await expect(openSeed({ ...a, key: 'f'.repeat(20) }, out)).rejects.toMatchObject({ code: 'wrong-password' });
  });

  it('refuses damaged or newer copies', async () => {
    const a = await sealCopy({ output: out, seed, keyId: ID, credential: hex('0102') });
    expect(readCopy(a).keyId).toBe(ID);
    for (const change of [{ kind: 'password' }, { key: 'ABC' }, { salt: 'AAAA' }, { copy: 'AA' }, { credential: '' }, { nonce: '!!' }]) {
      expect(() => readCopy({ ...a, ...change })).toThrow(/damaged/);
    }
    expect(() => readCopy({ ...a, v: 2 })).toThrow(/newer version/);
    expect(() => readCopy(null)).toThrow(/damaged/);
    await expect(sealCopy({ output: new Uint8Array(16), seed, keyId: ID, credential: hex('01') })).rejects.toThrow(/wrong length/);
    await expect(prfInput('ABC')).rejects.toThrow(/not valid/);
  });

  it('unlocks a real key, and only that key', async () => {
    const k = await createKey('Laptop', 'a passphrase', { params: FAST, created: 7 });
    const other = await createKey('Other', 'a passphrase', { params: FAST, created: 8 });
    const info = keyFileInfo(k.file);
    const copy = await sealCopy({ output: out, seed: await seedOf(k.file), keyId: keyId(info.publicKey), credential: hex('aa') });
    const opened = await openKey(copy, out, info);
    expect(opened).toMatchObject({ name: 'Laptop', created: 7, publicKey: k.publicKey });
    await expect(openKey(copy, out, keyFileInfo(other.file))).rejects.toThrow(/another key/);
    const wrong = await sealCopy({ output: out, seed, keyId: keyId(info.publicKey), credential: hex('aa') });
    await expect(openKey(wrong, out, info)).rejects.toThrow(/another key/);
  });
});

async function seedOf(file) {
  const { unlockKey } = await import('../src/core/keys.js');
  return (await unlockKey(file, 'a passphrase')).seed;
}
