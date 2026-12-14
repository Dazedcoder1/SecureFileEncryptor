// Where the website keeps keys: this browser's IndexedDB, nowhere else.
//
//   mine      your key pairs, stored only as the passphrase-encrypted .sfekey bytes
//   contacts  other people's public keys, as their public key text
//   unlock    passkey unlock copies of your keys (core/unlock.js), one per key at most
//
// Each record's id is the key's fingerprint without spaces, so a key is never stored
// twice. Nothing here is ever sent anywhere. Clearing the site's data deletes the keys,
// which is why the Keys page asks people to save a backup of each key they create.
import { SfeError } from './core/errors.js';
import { fingerprint, keyFileInfo, keyId, parsePublicKey, publicKeyText } from './core/keys.js';

const DB = 'sfe-keys';
const VERSION = 2; // 2 added the unlock store

function request(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

/** Opens the store. `indexedDB` can be passed in for tests. */
export async function openKeyStore(idb = globalThis.indexedDB) {
  if (!idb) throw new SfeError('unsupported', 'This browser cannot keep keys. Try another browser, or use the desktop app.');
  const open = idb.open(DB, VERSION);
  open.onupgradeneeded = () => {
    const db = open.result;
    if (!db.objectStoreNames.contains('mine')) db.createObjectStore('mine', { keyPath: 'id' });
    if (!db.objectStoreNames.contains('contacts')) db.createObjectStore('contacts', { keyPath: 'id' });
    if (!db.objectStoreNames.contains('unlock')) db.createObjectStore('unlock', { keyPath: 'id' });
  };
  let db;
  try {
    db = await request(open);
  } catch {
    throw new SfeError('unsupported', "This browser didn't let the page keep keys (private windows often don't).");
  }

  const tx = (store, mode, fn) =>
    new Promise((resolve, reject) => {
      const t = db.transaction(store, mode);
      const out = fn(t.objectStore(store));
      t.oncomplete = () => resolve(out && out.readyState !== undefined ? out.result : out);
      t.onerror = () => reject(t.error);
      t.onabort = () => reject(t.error);
    });
  const all = (store) => tx(store, 'readonly', (s) => s.getAll());

  return {
    /** Your keys: { id, name, created, fingerprint, publicKey, file, passkey }, oldest first. */
    async mine() {
      const [rows, unlocks] = await Promise.all([all('mine'), all('unlock')]);
      const copies = new Map(unlocks.map((u) => [u.id, u.copy]));
      return rows
        .map(({ id, file }) => {
          const info = keyFileInfo(file);
          return {
            id,
            name: info.name || 'Unnamed key',
            created: info.created,
            fingerprint: fingerprint(info.publicKey),
            publicKey: info.publicKey,
            file,
            passkey: copies.get(id) || null,
          };
        })
        .sort((a, b) => a.created - b.created || a.name.localeCompare(b.name));
    },

    /** Stores a .sfekey file (made here or imported). Returns the key as mine() lists it. */
    async addMine(file) {
      const info = keyFileInfo(file); // checks the file before it is kept
      const id = keyId(info.publicKey);
      await tx('mine', 'readwrite', (s) => s.put({ id, file: new Uint8Array(file) }));
      return (await this.mine()).find((k) => k.id === id);
    },

    async removeMine(id) {
      await tx('mine', 'readwrite', (s) => s.delete(id));
      await tx('unlock', 'readwrite', (s) => s.delete(id));
    },

    /** Keeps a passkey unlock copy for one of your keys, replacing any earlier one. */
    async setUnlock(copy) {
      const mine = await tx('mine', 'readonly', (s) => s.get(copy.key));
      if (!mine) throw new SfeError('invalid-key', 'That key is not in this browser.');
      await tx('unlock', 'readwrite', (s) => s.put({ id: copy.key, copy }));
    },

    async removeUnlock(id) {
      await tx('unlock', 'readwrite', (s) => s.delete(id));
    },

    /** People's public keys: { id, name, fingerprint, publicKey, text }, by name. */
    async contacts() {
      const rows = await all('contacts');
      return rows
        .map(({ id, text }) => {
          const { key, name } = parsePublicKey(text);
          return { id, name: name || 'Unnamed key', fingerprint: fingerprint(key), publicKey: key, text };
        })
        .sort((a, b) => a.name.localeCompare(b.name));
    },

    /** Adds pasted or opened public key text, with an optional name that replaces its own. */
    async addContact(text, name = '') {
      const parsed = parsePublicKey(text);
      const id = keyId(parsed.key);
      const mine = await tx('mine', 'readonly', (s) => s.get(id));
      if (mine) throw new SfeError('invalid-key', 'This is the public key of one of your own keys.');
      const stored = publicKeyText(parsed.key, name.trim() || parsed.name);
      await tx('contacts', 'readwrite', (s) => s.put({ id, text: stored }));
      return (await this.contacts()).find((c) => c.id === id);
    },

    async removeContact(id) {
      await tx('contacts', 'readwrite', (s) => s.delete(id));
    },

    close() {
      db.close();
    },
  };
}
