// Where the website keeps keys: this browser's IndexedDB, nowhere else.
//
//   mine      your key pairs, stored only as the passphrase-encrypted .sfekey bytes, and,
//             once known, the key's public line with its signing key (`sfepub2…`). The
//             signing key is derived from the private key, so it is only known after the
//             key was made here or unlocked once.
//   contacts  other people's public keys, as their public key text
//   unlock    passkey unlock copies of your keys (core/unlock.js), one per key at most
//
// Each record's id is the key's version 1 fingerprint without spaces, so a key is never
// stored twice. Nothing here is ever sent anywhere. Clearing the site's data deletes the keys,
// which is why the Keys page asks people to save a backup of each key they create.
import { SfeError } from './core/errors.js';
import { equalBytes } from './core/kdf.js';
import {
  decodePublicKeyLine, encodePublicKey, fingerprint, keyFileInfo, keyId, parsePublicKey, publicKeyText, sameSigner,
} from './core/keys.js';
import { N_ } from './core/text.js';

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
  if (!idb) throw new SfeError('unsupported', N_('This browser cannot keep keys. Try another browser, or use the desktop app.'));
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
    throw new SfeError('unsupported', N_("This browser didn't let the page keep keys (private windows often don't)."));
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
    /**
     * Your keys: { id, name, created, fingerprint, publicKey, signingKey, file, passkey }, oldest
     * first. `signingKey` is undefined until the key has been made here or unlocked once;
     * `passkey` is the passkey unlock copy, or null.
     */
    async mine() {
      const [rows, unlocks] = await Promise.all([all('mine'), all('unlock')]);
      const copies = new Map(unlocks.map((u) => [u.id, u.copy]));
      return rows
        .map(({ id, file, line }) => {
          const info = keyFileInfo(file);
          const signingKey = savedSigningKey(line, info.publicKey);
          return {
            id, name: info.name || 'Unnamed key', created: info.created, fingerprint: fingerprint(info.publicKey, signingKey),
            publicKey: info.publicKey, signingKey, file,
            passkey: copies.get(id) || null,
          };
        })
        .sort((a, b) => a.created - b.created || a.name.localeCompare(b.name));
    },

    /** Stores a .sfekey file (made here or imported), with its signing key when known. Returns the key as mine() lists it. */
    async addMine(file, signingKey) {
      const info = keyFileInfo(file); // checks the file before it is kept
      const id = keyId(info.publicKey);
      const old = await tx('mine', 'readonly', (s) => s.get(id));
      const line = signingKey?.length ? encodePublicKey(info.publicKey, signingKey) : old?.line;
      await tx('mine', 'readwrite', (s) => s.put({ id, file: new Uint8Array(file), ...(line ? { line } : {}) }));
      return (await this.mine()).find((k) => k.id === id);
    },

    /** Keeps the signing key of one of your keys, learned when it was unlocked. */
    async rememberSigningKey(id, signingKey) {
      const row = await tx('mine', 'readonly', (s) => s.get(id));
      if (!row || savedSigningKey(row.line, keyFileInfo(row.file).publicKey)) return;
      const line = encodePublicKey(keyFileInfo(row.file).publicKey, signingKey);
      await tx('mine', 'readwrite', (s) => s.put({ ...row, line }));
    },

    async removeMine(id) {
      await tx('mine', 'readwrite', (s) => s.delete(id));
      await tx('unlock', 'readwrite', (s) => s.delete(id));
    },

    /** Keeps a passkey unlock copy for one of your keys, replacing any earlier one. */
    async setUnlock(copy) {
      const mine = await tx('mine', 'readonly', (s) => s.get(copy.key));
      if (!mine) throw new SfeError('invalid-key', N_('That key is not in this browser.'));
      await tx('unlock', 'readwrite', (s) => s.put({ id: copy.key, copy }));
    },

    async removeUnlock(id) {
      await tx('unlock', 'readwrite', (s) => s.delete(id));
    },

    /** People's public keys: { id, name, fingerprint, publicKey, signingKey, text }, by name. */
    async contacts() {
      const rows = await all('contacts');
      return rows
        .map(({ id, text }) => {
          const { key, name, signingKey } = parsePublicKey(text);
          return { id, name: name || 'Unnamed key', fingerprint: fingerprint(key, signingKey), publicKey: key, signingKey, text };
        })
        .sort((a, b) => a.name.localeCompare(b.name));
    },

    /**
     * Adds pasted or opened public key text, with an optional name that replaces its own.
     * A key with its signing key (sfepub2) for a contact saved without one replaces it and
     * keeps the saved name; the result then has `upgraded: true`, because its fingerprint
     * changed and is worth comparing again. A key without a signing key never replaces one with it.
     */
    async addContact(text, name = '') {
      const parsed = parsePublicKey(text);
      const id = keyId(parsed.key);
      const mine = await tx('mine', 'readonly', (s) => s.get(id));
      if (mine) throw new SfeError('invalid-key', N_('This is the public key of one of your own keys.'));
      const old = await tx('contacts', 'readonly', (s) => s.get(id));
      const before = old ? parsePublicKey(old.text) : null;
      let signingKey = parsed.signingKey;
      let upgraded = false;
      if (before?.signingKey && !signingKey) signingKey = before.signingKey;
      else if (before && signingKey && !before.signingKey) upgraded = true;
      const label = name.trim() || (upgraded ? before.name : '') || parsed.name;
      const stored = publicKeyText(parsed.key, label, signingKey);
      await tx('contacts', 'readwrite', (s) => s.put({ id, text: stored }));
      const contact = (await this.contacts()).find((c) => c.id === id);
      return upgraded ? { ...contact, upgraded } : contact;
    },

    /** Your key or the contact whose full public key (signing key included) signed a file, or null. */
    async whoSigned(signer) {
      const people = [...(await this.mine()).map((k) => ({ ...k, yours: true })), ...(await this.contacts())];
      return people.find((p) => sameSigner({ key: p.publicKey, signingKey: p.signingKey }, signer)) ?? null;
    },

    async removeContact(id) {
      await tx('contacts', 'readwrite', (s) => s.delete(id));
    },

    close() {
      db.close();
    },
  };
}

/** The signing key in a stored `sfepub2` line, if the line belongs to `publicKey`. */
function savedSigningKey(line, publicKey) {
  if (!line) return undefined;
  try {
    const { key, signingKey } = decodePublicKeyLine(line);
    return equalBytes(key, publicKey) ? signingKey : undefined;
  } catch {
    return undefined;
  }
}
