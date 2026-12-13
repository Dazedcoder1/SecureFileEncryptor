// Saving results straight to disk: the core's `output` option and the folder helpers.
import { describe, expect, it } from 'vitest';
import { decryptFile, encryptFile, encryptFolder, folderToZip } from '../src/core/sfep.js';
import { KDF_ARGON2ID } from '../src/core/format.js';
import { BIG, canSaveToFolder, folderOutput, freeName, numberedName } from '../src/save.js';

const FAST = { kdfId: KDF_ARGON2ID, timeCost: 1, memory: 8 * 1024, parallelism: 1 };
const PW = 'correct horse battery staple';
const bytes = (n, seed = 1) => {
  const out = new Uint8Array(n);
  let x = seed * 2654435761;
  for (let i = 0; i < n; i++) { x = (x * 1103515245 + 12345) >>> 0; out[i] = x >>> 24; }
  return out;
};
const toBytes = async (blob) => new Uint8Array(await blob.arrayBuffer());
const join = (chunks) => {
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  return out;
};

/** Collects what the core writes, like a file opened for writing. */
function memoryOutput() {
  const files = new Map();
  const output = async (name) => {
    const chunks = [];
    files.set(name, chunks);
    return { write: async (data) => { chunks.push(new Uint8Array(data)); } };
  };
  return { output, files, bytes: (name) => join(files.get(name)) };
}

class NotFound extends Error { name = 'NotFoundError'; }

/** A stand-in for FileSystemDirectoryHandle: files appear only once they are closed. */
class FakeFolder {
  name = 'Results';
  files = new Map();
  async getFileHandle(name, { create = false } = {}) {
    if (!this.files.has(name)) {
      if (!create) throw new NotFound(name);
      this.files.set(name, new Uint8Array(0));
    }
    return {
      createWritable: async () => {
        const chunks = [];
        let state = 'open';
        return {
          write: async (data) => { if (state !== 'open') throw new Error('closed'); chunks.push(new Uint8Array(data)); },
          close: async () => { state = 'closed'; this.files.set(name, join(chunks)); },
          abort: async () => { state = 'aborted'; },
        };
      },
    };
  }
  async removeEntry(name) {
    if (!this.files.delete(name)) throw new NotFound(name);
  }
}

describe('writing results as they are made', () => {
  it('encrypts a file into the output and keeps nothing in memory', async () => {
    const data = bytes(20_000);
    const out = memoryOutput();
    const res = await encryptFile(new File([data], 'notes.txt'), PW, { params: FAST, chunkSize: 4096, output: out.output });
    expect(res.blob).toBeNull();
    expect(res.fileName).toBe('notes.txt.sfep');
    const back = await decryptFile(new File([out.bytes('notes.txt.sfep')], 'notes.txt.sfep'), PW);
    expect(await toBytes(back.blob)).toEqual(data);
  });

  it('writes exactly the bytes it would have kept in memory', async () => {
    const data = bytes(10_000, 3);
    const enc = await encryptFile(new File([data], 'a.bin'), PW, { params: FAST, chunkSize: 4096 });
    const file = new File([await toBytes(enc.blob)], enc.fileName);
    const out = memoryOutput();
    const res = await decryptFile(file, PW, { output: out.output });
    expect(res.blob).toBeNull();
    expect(res.size).toBe(data.length);
    expect(out.bytes('a.bin')).toEqual(data);
  });

  it('encrypts a folder into the output', async () => {
    const entries = [
      { path: 'a.txt', file: new File([bytes(100)], 'a.txt') },
      { path: 'sub/b.txt', file: new File([bytes(5000, 2)], 'b.txt') },
    ];
    const out = memoryOutput();
    const res = await encryptFolder('Photos', entries, PW, { params: FAST, chunkSize: 4096, output: out.output });
    expect(res.blob).toBeNull();
    const back = await decryptFile(new File([out.bytes('Photos.sfep')], 'Photos.sfep'), PW);
    expect(back.kind).toBe('folder');
    const b = back.entries.find((e) => e.path === 'Photos/sub/b.txt');
    expect(await toBytes(b.blob)).toEqual(bytes(5000, 2));
  });

  it('zips a folder into the output the same as in memory', async () => {
    const entries = [
      { path: 'F', dir: true, blob: null, mtime: 1765500000 },
      { path: 'F/x.txt', dir: false, blob: new Blob([bytes(3000)]), mtime: 1765500000 },
    ];
    const inMemory = await toBytes(await folderToZip(entries));
    const chunks = [];
    const none = await folderToZip(entries, { write: async (d) => { chunks.push(new Uint8Array(d)); } });
    expect(none).toBeNull();
    expect(join(chunks)).toEqual(inMemory);
  });

  it('opens no output when the password is wrong', async () => {
    const enc = await encryptFile(new File([bytes(100)], 'a.bin'), PW, { params: FAST });
    const out = memoryOutput();
    await expect(
      decryptFile(new File([await toBytes(enc.blob)], enc.fileName), 'wrong password', { output: out.output }),
    ).rejects.toMatchObject({ code: 'wrong-password' });
    expect(out.files.size).toBe(0);
  });

  it('fails on a cut-short file, and the folder ends up without it', async () => {
    const enc = await encryptFile(new File([bytes(20_000)], 'a.bin'), PW, { params: FAST, chunkSize: 4096 });
    const full = await toBytes(enc.blob);
    const cut = new File([full.slice(0, full.length - 4100)], enc.fileName);
    const folder = new FakeFolder();
    const save = folderOutput(folder);
    await expect(decryptFile(cut, PW, { output: save.output })).rejects.toMatchObject({ code: 'corrupted' });
    await save.discard();
    expect([...folder.files.keys()]).toEqual([]);
  });
});

describe('saving into a folder', () => {
  it('numbers names that are taken', () => {
    expect(numberedName('report.pdf', 1)).toBe('report.pdf');
    expect(numberedName('report.pdf', 2)).toBe('report (2).pdf');
    expect(numberedName('archive.tar.sfep', 3)).toBe('archive.tar (3).sfep');
    expect(numberedName('README', 2)).toBe('README (2)');
    expect(numberedName('.env', 2)).toBe('.env (2)');
  });

  it('never replaces a file that is already there', async () => {
    const folder = new FakeFolder();
    folder.files.set('a.txt', bytes(3));
    folder.files.set('a (2).txt', bytes(3));
    expect(await freeName(folder, 'a.txt')).toBe('a (3).txt');
    expect(await freeName(folder, 'b.txt')).toBe('b.txt');
    const save = folderOutput(folder);
    const w = await save.output('a.txt');
    await w.write(bytes(5, 9));
    await save.finish();
    expect(save.names).toEqual(['a (3).txt']);
    expect(folder.files.get('a.txt')).toEqual(bytes(3));
    expect(folder.files.get('a (3).txt')).toEqual(bytes(5, 9));
  });

  it('a whole encrypt and decrypt through the folder', async () => {
    const folder = new FakeFolder();
    const data = bytes(9000, 4);
    const enc = folderOutput(folder);
    await encryptFile(new File([data], 'pic.jpg'), PW, { params: FAST, chunkSize: 4096, output: enc.output });
    await enc.finish();
    const sealed = folder.files.get('pic.jpg.sfep');
    folder.files.set('pic.jpg', bytes(1));
    const dec = folderOutput(folder);
    await decryptFile(new File([sealed], 'pic.jpg.sfep'), PW, { output: dec.output });
    await dec.finish();
    expect(dec.names).toEqual(['pic (2).jpg']);
    expect(folder.files.get('pic (2).jpg')).toEqual(data);
  });

  it('knows where it can save to a folder', () => {
    class Handle {}
    Handle.prototype.createWritable = () => {};
    expect(canSaveToFolder({ showDirectoryPicker: () => {}, FileSystemFileHandle: Handle })).toBe(true);
    expect(canSaveToFolder({ FileSystemFileHandle: Handle })).toBe(false);
    expect(canSaveToFolder({ showDirectoryPicker: () => {}, FileSystemFileHandle: class {} })).toBe(false);
    expect(canSaveToFolder({})).toBe(false);
    expect(BIG).toBe(1024 ** 3);
  });
});
