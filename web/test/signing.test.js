// Signed files (formats 4 and 5) and sfepub2 keys, against the RFC's and the desktop app's vectors.
import { readFileSync } from 'node:fs';
import { IDBFactory } from 'fake-indexeddb';
import { describe, expect, it } from 'vitest';
import { decryptFile, encryptFile, encryptFolder, inspect } from '../src/core/sfep.js';
import { KDF_ARGON2ID } from '../src/core/format.js';
import {
  createKey, encodePublicKey, fingerprint, fingerprintV1, keyId, parsePublicKey, publicKeyText, sameSigner, unlockKey,
} from '../src/core/keys.js';
import { publicKeyOf } from '../src/core/pq.js';
import * as sig from '../src/core/sig.js';
import { reseal } from '../scripts/forge.mjs';
import { openKeyStore } from '../src/keystore.js';

const FAST = { kdfId: KDF_ARGON2ID, timeCost: 1, memory: 8 * 1024, parallelism: 1 };
const data = (name) => new URL(`../../tests/data/${name}`, import.meta.url);
const json = (name) => JSON.parse(readFileSync(data(name), 'utf-8'));
const b64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const hex = (s) => new Uint8Array(Buffer.from(s, 'hex'));
const seq = (start) => Uint8Array.from({ length: 32 }, (_, i) => start + i);
const text = (s) => new TextEncoder().encode(s);
const toBytes = async (blob) => new Uint8Array(await blob.arrayBuffer());
const ALICE = seq(0);
const BOB = seq(32);
const DAVE = seq(64); // the signer of the desktop app's fixtures

describe('composite ML-DSA-65 + Ed25519 (RFC 10073)', () => {
  const v = json('composite-mldsa65-ed25519.json');
  const sk = b64(v.sk);

  it('matches the RFC test vector', () => {
    expect(sig.compositePublicKey(sk.subarray(0, 32), sk.subarray(32))).toEqual(b64(v.pk));
    expect(sig.verify(b64(v.pk), b64(v.m), b64(v.s))).toBe(true);
    expect(sig.verify(b64(v.pk), b64(v.m), b64(v.sWithContext), b64(v.ctx))).toBe(true);
    expect(sig.verify(b64(v.pk), b64(v.m), b64(v.s), b64(v.ctx))).toBe(false);
    // Ed25519 is deterministic, so that half must come out byte for byte.
    const mine = sig.compositeSign(sk.subarray(0, 32), sk.subarray(32), b64(v.m));
    expect(mine.subarray(3309)).toEqual(b64(v.s).subarray(3309));
    expect(sig.verify(b64(v.pk), b64(v.m), mine)).toBe(true);
  });

  it('needs both halves to be valid', () => {
    const pk = b64(v.pk);
    const s = b64(v.s);
    for (const at of [10, 3309 + 10]) {
      const bad = s.slice();
      bad[at] ^= 1;
      expect(sig.verify(pk, b64(v.m), bad)).toBe(false);
    }
    expect(sig.verify(pk, text('another message'), s)).toBe(false);
    expect(sig.verify(pk, b64(v.m), s.subarray(1))).toBe(false);
    expect(() => sig.verify(pk.subarray(1), b64(v.m), s)).toThrow(/wrong length/);
  });
});

describe('signing keys and sfepub2', () => {
  const vectors = json('signing-keys.json');

  it('match the desktop app', () => {
    for (const k of vectors.keys) {
      const seed = hex(k.seed);
      const signingKey = sig.signingKeyOf(seed);
      const pk = publicKeyOf(seed);
      expect(encodePublicKey(pk, signingKey)).toBe(k.public);
      expect(fingerprint(pk, signingKey)).toBe(k.fingerprint);
      expect(fingerprintV1(pk)).toBe(k.fingerprint_v1);
      expect(keyId(pk)).toBe(k.id);
      expect(sig.verify(signingKey, b64(vectors.message), b64(k.signature))).toBe(true);
      expect(sig.verify(signingKey, b64(vectors.message), sig.sign(seed, b64(vectors.message)))).toBe(true);
      const parsed = parsePublicKey(`# Name: Test\n${k.public}`);
      expect(parsed).toEqual({ key: pk, name: 'Test', signingKey });
    }
  });

  it('keep sfepub1 keys working, and refuse damaged ones', () => {
    const pk = publicKeyOf(ALICE);
    const signingKey = sig.signingKeyOf(ALICE);
    const v1 = encodePublicKey(pk);
    expect(v1.startsWith('sfepub1')).toBe(true);
    expect(parsePublicKey(v1).signingKey).toBeUndefined();
    expect(fingerprint(pk)).toBe(fingerprintV1(pk));
    expect(fingerprint(pk, signingKey)).not.toBe(fingerprintV1(pk));
    const v2 = encodePublicKey(pk, signingKey);
    // An sfepub1 body under the sfepub2 prefix (and the reverse) has the wrong length.
    expect(() => parsePublicKey(`sfepub2${v1.slice(7)}`)).toThrow(/wrong length/);
    expect(() => parsePublicKey(`sfepub1${v2.slice(7)}`)).toThrow(/wrong length/);
    expect(() => parsePublicKey(`${v2}\n${v1}`)).toThrow(/more than one/);
    expect(() => parsePublicKey(v2.slice(0, -8))).toThrow(/damaged|wrong length/);
    const text2 = publicKeyText(pk, 'Alice', signingKey);
    expect(text2).toContain(`# Fingerprint: ${fingerprint(pk, signingKey)}`);
    expect(sameSigner(parsePublicKey(text2), { key: pk, signingKey })).toBe(true);
    expect(sameSigner(parsePublicKey(v1), { key: pk, signingKey })).toBe(false);
  });

  it('come with a new key and when a key is unlocked', async () => {
    const made = await createKey('Me', 'a long passphrase', { params: FAST, seed: ALICE });
    expect(made.signingKey).toEqual(sig.signingKeyOf(ALICE));
    expect((await unlockKey(made.file, 'a long passphrase')).signingKey).toEqual(made.signingKey);
  });
});

describe('files from the desktop app', () => {
  it('opens its signed password file (version 4) and names the signer', async () => {
    const out = await decryptFile(new File([readFileSync(data('v4-file-signed.sfep'))], 'v4.sfep'), 'correct horse battery staple');
    expect(out.version).toBe(4);
    expect(await out.blob.text()).toBe('A version 4 file: locked with a password and signed.\n');
    expect(out.signer).toEqual({ key: publicKeyOf(DAVE), signingKey: sig.signingKeyOf(DAVE) });
  });

  it('opens its signed public-key file (version 5)', async () => {
    const file = new File([readFileSync(data('v5-file-signed.sfep'))], 'v5.sfep');
    expect(await inspect(file)).toMatchObject({ version: 5, mode: 'public-key', signed: true });
    const out = await decryptFile(file, null, { identities: [ALICE] });
    expect(out.version).toBe(5);
    expect(await out.blob.text()).toBe('A version 5 file: encrypted for a public key and signed.\n');
    expect(fingerprint(out.signer.key, out.signer.signingKey)).toBe(json('signing-keys.json').keys[2].fingerprint);
  });
});

describe('signed files made here', () => {
  const signer = { key: publicKeyOf(DAVE), signingKey: sig.signingKeyOf(DAVE) };

  for (const n of [0, 1, 4095, 4096, 9000]) {
    it(`${n} bytes, for a key`, async () => {
      const body = Uint8Array.from({ length: n }, (_, i) => (i * 7) & 255);
      const { blob } = await encryptFile(new File([body], 'a.bin'), null, { recipients: [publicKeyOf(BOB)], signer: DAVE, chunkSize: 4096 });
      const out = await decryptFile(new File([blob], 'a.sfep'), null, { identities: [BOB] });
      expect(out.version).toBe(5);
      expect(await toBytes(out.blob)).toEqual(body);
      expect(out.signer).toEqual(signer);
    });
  }

  it('with a password', async () => {
    const { blob } = await encryptFile(new File(['hello'], 'a.txt'), 'a password', { params: FAST, signer: DAVE });
    expect(await inspect(new File([blob], 'a.sfep'))).toMatchObject({ version: 4, signed: true });
    const out = await decryptFile(new File([blob], 'a.sfep'), 'a password');
    expect(out.version).toBe(4);
    expect(out.signer).toEqual(signer);
  });

  it('a folder', async () => {
    const entries = [{ path: 'notes.txt', file: new File(['notes'], 'notes.txt') }, { path: 'empty', dir: true }];
    const { blob } = await encryptFolder('Trip', entries, null, { recipients: [publicKeyOf(BOB)], signer: DAVE });
    const out = await decryptFile(new File([blob], 'Trip.sfep'), null, { identities: [BOB] });
    expect(out.kind).toBe('folder');
    expect(out.entries.map((e) => e.path).sort()).toEqual(['Trip', 'Trip/empty', 'Trip/notes.txt']);
    expect(out.signer).toEqual(signer);
  });

  it('unsigned files have no signer and keep their old versions', async () => {
    const { blob } = await encryptFile(new File(['x'], 'a.txt'), null, { recipients: [publicKeyOf(BOB)] });
    const out = await decryptFile(new File([blob], 'a.sfep'), null, { identities: [BOB] });
    expect(out.version).toBe(3);
    expect(out.signer).toBeUndefined();
    expect(await inspect(new File([blob], 'a.sfep'))).toMatchObject({ signed: false });
  });

  it("doesn't show who signed it before the file is opened", async () => {
    const { blob } = await encryptFile(new File(['x'], 'a.txt'), null, { recipients: [publicKeyOf(BOB)], signer: DAVE });
    const raw = await toBytes(blob);
    const needle = publicKeyOf(DAVE).subarray(0, 32);
    const found = raw.findIndex((_, i) => needle.every((b, j) => raw[i + j] === b));
    expect(found).toBe(-1);
  });
});

describe('forgeries are refused', () => {
  const make = async (body = 'the real contents') =>
    (await encryptFile(new File([body], 'a.txt'), null, { recipients: [publicKeyOf(BOB)], signer: DAVE, chunkSize: 4096 })).blob;
  const open = (file) => decryptFile(file, null, { identities: [BOB] });

  it('other contents under the same signature', async () => {
    const file = await reseal(BOB, await make(), ([meta, , signature]) => [meta, text('other contents'), signature]);
    await expect(open(file)).rejects.toMatchObject({ code: 'corrupted', message: expect.stringContaining('does not match') });
  });

  it("someone else's signature", async () => {
    // Alice signs the same contents for Bob; her signature can't be moved into Dave's file.
    const other = await encryptFile(new File(['the real contents'], 'a.txt'), null, { recipients: [publicKeyOf(BOB)], signer: ALICE, chunkSize: 4096 });
    let block;
    await reseal(BOB, other.blob, (s) => { block = s[s.length - 1]; return s; });
    const file = await reseal(BOB, await make(), ([meta, content]) => [meta, content, block]);
    await expect(open(file)).rejects.toMatchObject({ message: expect.stringContaining('does not match') });
  });

  it('a file resealed unchanged still opens', async () => {
    await expect(open(await reseal(BOB, await make(), (s) => s))).resolves.toMatchObject({ version: 5 });
  });

  it('a missing signature', async () => {
    // The last content segment is then taken for the signature, and it is the wrong size.
    const file = await reseal(BOB, await make('x'.repeat(5000)), ([meta, a, b]) => [meta, a, b]);
    await expect(open(file)).rejects.toMatchObject({ message: "The file's signature is damaged." });
  });

  it('no content before the signature', async () => {
    const file = await reseal(BOB, await make(), ([meta, , signature]) => [meta, signature]);
    await expect(open(file)).rejects.toMatchObject({ message: 'The file is damaged (no content before the signature).' });
  });

  it('a signature with an unknown kind of key', async () => {
    const file = await reseal(BOB, await make(), ([meta, content, signature]) => {
      const odd = signature.slice();
      odd[0] = 2;
      return [meta, content, odd];
    });
    await expect(open(file)).rejects.toMatchObject({ message: 'This file is signed with a kind of key this app does not know.' });
  });

  it('a content segment larger than the chunk size', async () => {
    const big = 'x'.repeat(5000);
    const file = await reseal(BOB, await make(big), ([meta, a, b, signature]) => [meta, new Uint8Array([...a, ...b]), signature]);
    await expect(open(file)).rejects.toMatchObject({ message: 'The file is damaged (invalid segment length).' });
  });
});

describe('key store', () => {
  it('keeps the signing key of your own keys', async () => {
    const store = await openKeyStore(new IDBFactory());
    const made = await createKey('Me', 'a long passphrase', { params: FAST, seed: ALICE });
    const before = await store.addMine(made.file); // as an import: no signing key yet
    expect(before.signingKey).toBeUndefined();
    expect(before.fingerprint).toBe(fingerprintV1(made.publicKey));
    await store.rememberSigningKey(before.id, made.signingKey);
    const [after] = await store.mine();
    expect(after.signingKey).toEqual(made.signingKey);
    expect(after.fingerprint).toBe(fingerprint(made.publicKey, made.signingKey));
    expect(await store.whoSigned({ key: made.publicKey, signingKey: made.signingKey })).toMatchObject({ name: 'Me', yours: true });
    store.close();
  });

  it('upgrades a contact to its signing key and keeps its name', async () => {
    const store = await openKeyStore(new IDBFactory());
    const pk = publicKeyOf(DAVE);
    const signingKey = sig.signingKeyOf(DAVE);
    await store.addContact(publicKeyText(pk, 'Dave'), 'Dave from work');
    expect(await store.whoSigned({ key: pk, signingKey })).toBeNull(); // an sfepub1 key can't vouch for a signature
    const c = await store.addContact(publicKeyText(pk, 'Someone', signingKey));
    expect(c).toMatchObject({ name: 'Dave from work', upgraded: true, fingerprint: fingerprint(pk, signingKey) });
    const again = await store.addContact(publicKeyText(pk, 'Dave')); // an older copy doesn't drop the signing key
    expect(again.signingKey).toEqual(signingKey);
    expect(again.upgraded).toBeUndefined();
    expect(await store.whoSigned({ key: pk, signingKey })).toMatchObject({ name: 'Dave' });
    expect(await store.whoSigned({ key: pk, signingKey: sig.signingKeyOf(BOB) })).toBeNull();
    store.close();
  });
});
