// The page's worker (src/worker.js) with public keys: it encrypts for people,
// unlocks your key once per run, forgets it afterwards, and makes new keys.
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createKey, keyFileInfo, publicKeyText } from '../src/core/keys.js';
import { publicKeyOf } from '../src/core/pq.js';
import { KDF_ARGON2ID } from '../src/core/format.js';

const unlocks = vi.hoisted(() => ({ count: 0 }));
vi.mock('../src/core/keys.js', async (importOriginal) => {
  const real = await importOriginal();
  return {
    ...real,
    unlockKey: async (...args) => {
      unlocks.count++;
      return real.unlockKey(...args);
    },
    // New keys get quick settings here; the real worker uses Standard.
    createKey: (name, passphrase) => real.createKey(name, passphrase, { params: FAST }),
  };
});

const FAST = vi.hoisted(() => ({ kdfId: 1, timeCost: 1, memory: 8 * 1024, parallelism: 1 }));
const replies = new Map();
let nextId = 1;
function send(message) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    replies.set(id, { resolve, reject });
    globalThis.self.onmessage({ data: { ...message, id } });
  });
}

describe('the worker', () => {
  let key;
  beforeAll(async () => {
    expect(FAST.kdfId).toBe(KDF_ARGON2ID);
    globalThis.self = {
      postMessage(msg) {
        const r = replies.get(msg.id);
        if (!r || msg.type === 'progress') return;
        replies.delete(msg.id);
        if (msg.type === 'done') r.resolve(msg.result);
        else r.reject(msg);
      },
    };
    await import('../src/worker.js');
    key = await createKey('Me', 'my key passphrase', { params: FAST });
  });
  afterAll(() => { delete globalThis.self; });

  const encrypt = async (text, name) => {
    const out = await send({
      type: 'encrypt',
      password: null,
      recipients: [key.publicKey],
      item: { kind: 'file', file: new File([text], name) },
    });
    return new File([out.blob], out.fileName);
  };

  it('encrypts for public keys and decrypts with the key, unlocking it once per run', async () => {
    const files = [await encrypt('one', 'a.txt'), await encrypt('two', 'b.txt')];
    const mine = { id: 'me', file: key.file, passphrase: 'my key passphrase' };
    unlocks.count = 0;
    const out = [];
    for (const file of files) out.push(await send({ type: 'decrypt', password: '', key: mine, run: 7, file }));
    expect(await out[0].blob.text()).toBe('one');
    expect(await out[1].blob.text()).toBe('two');
    expect(out[1].version).toBe(3);
    expect(unlocks.count).toBe(1);
    globalThis.self.onmessage({ data: { type: 'forget', run: 7 } });
    await send({ type: 'decrypt', password: '', key: mine, run: 7, file: files[0] });
    expect(unlocks.count).toBe(2);
  });

  it('reports a wrong passphrase and lets the next try unlock again', async () => {
    const file = await encrypt('three', 'c.txt');
    const bad = { id: 'me', file: key.file, passphrase: 'nope' };
    await expect(send({ type: 'decrypt', key: bad, run: 8, file })).rejects.toMatchObject({
      code: 'wrong-password', message: 'The passphrase for the key “Me” is incorrect.',
    });
    const good = { ...bad, passphrase: 'my key passphrase' };
    const out = await send({ type: 'decrypt', key: good, run: 9, file });
    expect(await out.blob.text()).toBe('three');
  });

  it('says when a file needs a password instead', async () => {
    const out = await send({ type: 'encrypt', password: 'a password', level: 'standard', item: { kind: 'file', file: new File(['x'], 'x') } });
    const file = new File([out.blob], out.fileName);
    await expect(send({ type: 'decrypt', password: '', key: { id: 'me', file: key.file, passphrase: 'p' }, run: 1, file }))
      .rejects.toMatchObject({ code: 'wrong-mode' });
  });

  it('signs with your key, reports who signed, and passes back the signing key it learned', async () => {
    const mine = { id: 'me', file: key.file, passphrase: 'my key passphrase' };
    const enc = await send({
      type: 'encrypt', password: null, recipients: [key.publicKey], signKey: mine, run: 10,
      item: { kind: 'file', file: new File(['signed'], 's.txt') },
    });
    expect(enc.signingKeys).toEqual({ me: key.signingKey });
    await expect(
      send({ type: 'encrypt', password: null, recipients: [key.publicKey], signKey: { ...mine, passphrase: 'nope' }, run: 11, item: { kind: 'file', file: new File(['x'], 'x') } }),
    ).rejects.toMatchObject({ code: 'wrong-password' });
    const out = await send({ type: 'decrypt', key: mine, run: 12, file: new File([enc.blob], enc.fileName) });
    expect(out.version).toBe(5);
    expect(out.signer).toEqual({ key: key.publicKey, signingKey: key.signingKey });
  });

  it('seals a passkey unlock copy and opens files with it, without the passphrase', async () => {
    const output = new Uint8Array(32).fill(7);
    const credential = new Uint8Array([1, 2, 3]);
    await expect(send({ type: 'seal-unlock', file: key.file, passphrase: 'wrong', output, credential }))
      .rejects.toMatchObject({ code: 'wrong-password' });
    const copy = await send({ type: 'seal-unlock', file: key.file, passphrase: 'my key passphrase', output, credential });
    expect(copy).toMatchObject({ v: 1, kind: 'passkey', key: expect.stringMatching(/^[0-9a-f]{20}$/) });
    expect(JSON.stringify(copy)).not.toContain('passphrase');
    const file = await encrypt('four', 'd.txt');
    unlocks.count = 0;
    const out = await send({ type: 'decrypt', key: { id: 'me', file: key.file, passkey: { copy, output } }, run: 20, file });
    expect(await out.blob.text()).toBe('four');
    expect(unlocks.count).toBe(0); // the passphrase was never needed
    const wrong = { id: 'me', file: key.file, passkey: { copy, output: new Uint8Array(32).fill(8) } };
    await expect(send({ type: 'decrypt', key: wrong, run: 21, file })).rejects.toMatchObject({ code: 'wrong-password' });
  });

  it('makes new keys', async () => {
    const made = await send({ type: 'create-key', name: ' New  key ', passphrase: 'passphrase here' });
    expect(made.name).toBe('New key');
    expect(keyFileInfo(made.file).publicKey).toEqual(made.publicKey);
    expect(publicKeyText(made.publicKey)).toMatch(/^# Secure File Encryptor public key/);
    expect(publicKeyOf(new Uint8Array(32)).length).toBe(1216);
  });
});
