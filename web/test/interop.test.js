// Files encrypted by the Python core (scripts/web_interop.py make DIR) must
// decrypt here byte for byte. Set SFE_PY_VECTORS=DIR to run.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { decryptFile } from '../src/core/sfep.js';
import { estimate } from '../src/core/passwords.js';
import { fingerprint, keyFileInfo, parsePublicKey, unlockKey } from '../src/core/keys.js';
import { publicKeyOf } from '../src/core/pq.js';
import { signingKeyOf } from '../src/core/sig.js';

const dir = process.env.SFE_PY_VECTORS;
const seeds = (c) => (c.seed ? [Uint8Array.from(Buffer.from(c.seed, 'hex'))] : undefined);
const open = (file, c, opts = {}) => decryptFile(file, c.password ?? null, { ...opts, identities: seeds(c) });
const sha = async (blob) => createHash('sha256').update(new Uint8Array(await blob.arrayBuffer())).digest('hex');

describe.skipIf(!dir)('files from the desktop app', () => {
  const manifest = dir ? JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8')) : { cases: [], strength: [] };

  for (const c of manifest.cases.filter((x) => x.refuse)) {
    it(`refuses the forged file ${c.file}`, async () => {
      const file = new File([readFileSync(join(dir, c.file))], c.file);
      await expect(open(file, c)).rejects.toMatchObject({ code: 'corrupted', message: expect.stringContaining(c.refuse) });
    }, 60_000);
  }

  for (const c of manifest.cases.filter((x) => !x.refuse)) {
    it(`decrypts ${c.file}`, async () => {
      const file = new File([readFileSync(join(dir, c.file))], c.file);
      const out = await open(file, c);
      expect(out.kind).toBe(c.kind);
      expect(out.name).toBe(c.name);
      expect(out.version).toBe(c.version ?? 2);
      if (c.signer) expect(fingerprint(out.signer.key, out.signer.signingKey)).toBe(c.signer);
      else expect(out.signer).toBeUndefined();
      if (c.kind === 'file') {
        expect(out.blob.size).toBe(c.size);
        expect(await sha(out.blob)).toBe(c.sha256);
      } else {
        const files = out.entries.filter((e) => !e.dir);
        expect(files.map((e) => e.path).sort()).toEqual(c.files.map((f) => f.path).sort());
        for (const f of c.files) {
          expect(await sha(files.find((e) => e.path === f.path).blob)).toBe(f.sha256);
        }
        const dirs = out.entries.filter((e) => e.dir).map((e) => e.path);
        for (const d of c.dirs) expect(dirs).toContain(d);
      }
    }, 60_000);

    if (c.kind === 'file') {
      it(`decrypts ${c.file} straight to an output`, async () => {
        const file = new File([readFileSync(join(dir, c.file))], c.file);
        const hash = createHash('sha256');
        let size = 0;
        const output = async (name) => {
          expect(name).toBe(c.name);
          return { write: async (data) => { hash.update(data); size += data.length; } };
        };
        const out = await open(file, c, { output });
        expect(out.blob).toBeNull();
        expect(size).toBe(c.size);
        expect(hash.digest('hex')).toBe(c.sha256);
      }, 60_000);
    }

    if (c.seed) {
      it(`refuses to open ${c.file} with another key`, async () => {
        const file = new File([readFileSync(join(dir, c.file))], c.file);
        const others = c.others.map((s) => Uint8Array.from(Buffer.from(s, 'hex')));
        await expect(decryptFile(file, null, { identities: others })).rejects.toMatchObject({ code: 'not-recipient' });
      });
    } else {
      it(`rejects a wrong password for ${c.file}`, async () => {
        const file = new File([readFileSync(join(dir, c.file))], c.file);
        await expect(decryptFile(file, 'not the password')).rejects.toMatchObject({ code: 'wrong-password' });
      }, 60_000);
    }
  }

  for (const k of manifest.keys ?? []) {
    it(`unlocks the key file ${k.file}`, async () => {
      const data = new Uint8Array(readFileSync(join(dir, k.file)));
      expect(keyFileInfo(data).name).toBe(k.name);
      const key = await unlockKey(data, k.passphrase);
      expect(Buffer.from(key.seed).toString('hex')).toBe(k.seed);
      expect(fingerprint(publicKeyOf(key.seed), signingKeyOf(key.seed))).toBe(k.fingerprint);
      if (k.fingerprint_v1) expect(fingerprint(publicKeyOf(key.seed))).toBe(k.fingerprint_v1);
      const parsed = parsePublicKey(k.text);
      expect(fingerprint(parsed.key, parsed.signingKey)).toBe(k.fingerprint);
      expect(parsePublicKey(k.text).name).toBe(k.name);
    }, 60_000);
  }

  it('rates passwords the same as the desktop app', () => {
    for (const s of manifest.strength) {
      const r = estimate(s.password);
      expect([s.password, r.strength, r.hint]).toEqual([s.password, s.strength, s.hint]);
    }
  });
});
