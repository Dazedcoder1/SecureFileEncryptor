// The browser key store, run against an in-memory IndexedDB.
import { IDBFactory } from 'fake-indexeddb';
import { describe, expect, it } from 'vitest';
import { openKeyStore } from '../src/keystore.js';
import { createKey, publicKeyText } from '../src/core/keys.js';
import { newSeed, publicKeyOf } from '../src/core/pq.js';
import { KDF_ARGON2ID } from '../src/core/format.js';

const FAST = { kdfId: KDF_ARGON2ID, timeCost: 1, memory: 8 * 1024, parallelism: 1 };

describe('key store', () => {
  it('keeps your keys only as sealed files, and lists them', async () => {
    const idb = new IDBFactory();
    const store = await openKeyStore(idb);
    expect(await store.mine()).toEqual([]);
    const a = await createKey('Alice laptop', 'a passphrase', { params: FAST, created: 100 });
    const b = await createKey('Alice phone', 'a passphrase', { params: FAST, created: 50 });
    const added = await store.addMine(a.file);
    expect(added).toMatchObject({ name: 'Alice laptop', created: 100, publicKey: a.publicKey });
    await store.addMine(b.file);
    await store.addMine(a.file); // the same key again is stored once
    const mine = await store.mine();
    expect(mine.map((k) => k.name)).toEqual(['Alice phone', 'Alice laptop']);
    expect(mine[1].file).toEqual(a.file);
    store.close();

    // Still there after the page is opened again; nothing but the sealed bytes is kept.
    const again = await openKeyStore(idb);
    expect((await again.mine()).length).toBe(2);
    const raw = await new Promise((resolve) => {
      const req = idb.open('sfe-keys');
      req.onsuccess = () => {
        const get = req.result.transaction('mine').objectStore('mine').getAll();
        get.onsuccess = () => { resolve(get.result); req.result.close(); };
      };
    });
    expect(Object.keys(raw[0]).sort()).toEqual(['file', 'id']);
    await again.removeMine(mine[0].id);
    expect((await again.mine()).map((k) => k.name)).toEqual(['Alice laptop']);
    again.close();
  });

  it('refuses a damaged key file', async () => {
    const store = await openKeyStore(new IDBFactory());
    await expect(store.addMine(new Uint8Array(200))).rejects.toMatchObject({ code: 'invalid-key' });
    store.close();
  });

  it('keeps people’s public keys, with the name you give', async () => {
    const store = await openKeyStore(new IDBFactory());
    const bob = publicKeyOf(newSeed());
    const added = await store.addContact(publicKeyText(bob, 'Bob'));
    expect(added).toMatchObject({ name: 'Bob', publicKey: bob });
    await store.addContact(publicKeyText(bob, 'Bob'), 'Bob at work');
    const carol = await store.addContact(publicKeyText(publicKeyOf(newSeed())));
    expect(carol.name).toBe('Unnamed key');
    expect((await store.contacts()).map((c) => c.name)).toEqual(['Bob at work', 'Unnamed key']);
    await expect(store.addContact('not a key')).rejects.toMatchObject({ code: 'invalid-key' });
    await store.removeContact(added.id);
    expect((await store.contacts()).length).toBe(1);
    store.close();
  });

  it('won’t add your own key as a contact', async () => {
    const store = await openKeyStore(new IDBFactory());
    const me = await createKey('Me', 'a passphrase', { params: FAST });
    await store.addMine(me.file);
    await expect(store.addContact(publicKeyText(me.publicKey, 'Me'))).rejects.toThrow(/your own keys/);
    store.close();
  });

  it('keeps a passkey unlock copy per key, and deletes it with the key', async () => {
    const idb = new IDBFactory();
    // A store made by the earlier version (no unlock store) is upgraded in place.
    await new Promise((resolve) => {
      const req = idb.open('sfe-keys', 1);
      req.onupgradeneeded = () => {
        req.result.createObjectStore('mine', { keyPath: 'id' });
        req.result.createObjectStore('contacts', { keyPath: 'id' });
      };
      req.onsuccess = () => { req.result.close(); resolve(); };
    });
    const store = await openKeyStore(idb);
    const me = await createKey('Me', 'a passphrase', { params: FAST });
    const { id } = await store.addMine(me.file);
    expect((await store.mine())[0].passkey).toBe(null);
    const copy = { v: 1, kind: 'passkey', key: id, credential: 'AQI', salt: 'x', nonce: 'y', copy: 'z', added: 1 };
    await store.setUnlock(copy);
    expect((await store.mine())[0].passkey).toEqual(copy);
    await expect(store.setUnlock({ ...copy, key: 'f'.repeat(20) })).rejects.toThrow(/not in this browser/);
    await store.removeUnlock(id);
    expect((await store.mine())[0].passkey).toBe(null);
    await store.setUnlock(copy);
    await store.removeMine(id);
    await store.addMine(me.file);
    expect((await store.mine())[0].passkey).toBe(null); // gone with the key
    store.close();
  });

  it('says so when the browser has no storage', async () => {
    await expect(openKeyStore(null)).rejects.toMatchObject({ code: 'unsupported' });
  });
});
