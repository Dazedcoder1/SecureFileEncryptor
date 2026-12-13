// Files encrypted by the Python core (scripts/web_interop.py make DIR) must
// decrypt here byte for byte. Set SFE_PY_VECTORS=DIR to run.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { decryptFile } from '../src/core/sfep.js';
import { estimate } from '../src/core/passwords.js';

const dir = process.env.SFE_PY_VECTORS;
const sha = async (blob) => createHash('sha256').update(new Uint8Array(await blob.arrayBuffer())).digest('hex');

describe.skipIf(!dir)('files from the desktop app', () => {
  const manifest = dir ? JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8')) : { cases: [], strength: [] };

  for (const c of manifest.cases) {
    it(`decrypts ${c.file}`, async () => {
      const file = new File([readFileSync(join(dir, c.file))], c.file);
      const out = await decryptFile(file, c.password);
      expect(out.kind).toBe(c.kind);
      expect(out.name).toBe(c.name);
      expect(out.version).toBe(c.version ?? 2);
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
        const out = await decryptFile(file, c.password, { output });
        expect(out.blob).toBeNull();
        expect(size).toBe(c.size);
        expect(hash.digest('hex')).toBe(c.sha256);
      }, 60_000);
    }

    it(`rejects a wrong password for ${c.file}`, async () => {
      const file = new File([readFileSync(join(dir, c.file))], c.file);
      await expect(decryptFile(file, 'not the password')).rejects.toMatchObject({ code: 'wrong-password' });
    }, 60_000);
  }

  it('rates passwords the same as the desktop app', () => {
    for (const s of manifest.strength) {
      const r = estimate(s.password);
      expect([s.password, r.strength, r.hint]).toEqual([s.password, s.strength, s.hint]);
    }
  });
});
