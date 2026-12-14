// @vitest-environment jsdom
// The Keys page (src/keys/ui.js) in a simulated browser with an in-memory IndexedDB.
import 'fake-indexeddb/auto';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { File as NodeFile } from 'node:buffer';
import { createKey, keyFileInfo, parsePublicKey, publicKeyText, unlockKey } from '../src/core/keys.js';
import { newSeed, publicKeyOf } from '../src/core/pq.js';
import { signingKeyOf } from '../src/core/sig.js';
import { KDF_ARGON2ID } from '../src/core/format.js';
import { keyId } from '../src/core/keys.js';
import { openSeed, PASSKEY, sealCopy } from '../src/core/unlock.js';
import { createHmac } from 'node:crypto';

const here = `${process.cwd()}/test/`;
const FAST = { kdfId: KDF_ARGON2ID, timeCost: 1, memory: 8 * 1024, parallelism: 1 };
const $ = (id) => document.getElementById(id);
const rows = (id) => [...$(id).querySelectorAll('.item')];
const names = (id) => rows(id).map((r) => r.querySelector('.item-name').textContent);
const press = (label, within = document) =>
  [...within.querySelectorAll('button')].find((b) => b.textContent.trim() === label || b.title === label).click();
async function until(check, what, ms = 10_000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (check()) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error(`timed out waiting for ${what}`);
}
// jsdom's Blob can't be read with text() or arrayBuffer(), only with FileReader.
const read = (blob) =>
  new Promise((resolve) => {
    const r = new FileReader();
    r.onload = () => resolve(new Uint8Array(r.result));
    r.readAsArrayBuffer(blob);
  });
const type = (id, value) => {
  $(id).value = value;
  $(id).dispatchEvent(new Event('input'));
};
const pickFile = (id, file) => {
  Object.defineProperty($(id), 'files', { value: [file], configurable: true });
  $(id).dispatchEvent(new Event('change'));
};

describe('the Keys page', () => {
  const saved = [];
  const changes = vi.fn();
  let ui;

  beforeAll(async () => {
    const html = readFileSync(`${here}../app/index.html`, 'utf8');
    document.body.innerHTML = html.slice(html.indexOf('<body'), html.lastIndexOf('</body>')).replace(/^<body[^>]*>/, '');
    $('keys-page').hidden = false;
    ui = await import('../src/keys/ui.js');
    const el = (tag, cls, t) => {
      const e = document.createElement(tag);
      if (cls) e.className = cls;
      if (t !== undefined) e.textContent = t;
      return e;
    };
    ui.initKeys({
      el,
      saveBlob: (blob, name) => saved.push({ blob, name }),
      // The page sends 'create-key' to the worker; here it runs in place, with quick settings.
      runJob: async (msg) => {
        if (msg.type === 'check-key') return !!(await unlockKey(msg.file, msg.passphrase));
        if (msg.type === 'seal-unlock') {
          const k = await unlockKey(msg.file, msg.passphrase);
          return sealCopy({ output: msg.output, seed: k.seed, keyId: keyId(k.publicKey), credential: msg.credential, kind: PASSKEY });
        }
        return createKey(msg.name, msg.passphrase, { params: FAST });
      },
      onChange: changes,
    });
    await ui.showKeys();
  });

  it('starts empty and says what to do', () => {
    expect($('my-keys').textContent).toMatch(/You have no key yet/);
    expect($('contacts').textContent).toMatch(/Add the public keys/);
  });

  it('creates a key after checking the name and passphrase', async () => {
    press('Create a key');
    expect($('create-card').hidden).toBe(false);
    press('Create key');
    expect($('new-key-issue').textContent).toBe('Give the key a name.');
    type('new-key-name', 'Alice laptop');
    type('new-key-pass', 'short');
    type('new-key-pass2', 'short');
    press('Create key');
    expect($('new-key-issue').textContent).toMatch(/passphrase needs at least/);
    type('new-key-pass', 'a long and lovely passphrase');
    type('new-key-pass2', 'a long and lovely passphrase!');
    press('Create key');
    expect($('new-key-issue').textContent).toBe("The passphrases don't match.");
    type('new-key-pass2', 'a long and lovely passphrase');
    press('Create key');
    await until(() => names('my-keys').length === 1, 'the new key');
    expect(names('my-keys')).toEqual(['Alice laptop']);
    expect($('keys-banner-text').textContent).toMatch(/Created “Alice laptop”/);
    expect($('create-card').hidden).toBe(true);
    expect($('new-key-pass').value).toBe('');
    expect(changes).toHaveBeenCalled();
  });

  it('saves the public key to share and an encrypted backup', async () => {
    const row = rows('my-keys')[0];
    const fp = row.querySelector('.fp').textContent;
    press('Share', row);
    press('Backup', row);
    const [pub, backup] = saved.slice(-2);
    expect(pub.name).toBe('Alice laptop.sfepub');
    const parsed = parsePublicKey(new TextDecoder().decode(await read(pub.blob)));
    expect(parsed.name).toBe('Alice laptop');
    expect(backup.name).toBe('Alice laptop.sfekey');
    const file = await read(backup.blob);
    expect(keyFileInfo(file).name).toBe('Alice laptop');
    const key = await unlockKey(file, 'a long and lovely passphrase');
    expect(publicKeyOf(key.seed)).toEqual(parsed.key);
    // A key made here shares its signing key too, so people can check files it signs.
    expect(parsed.signingKey).toEqual(signingKeyOf(key.seed));
    expect(fp).toMatch(/^[0-9A-F]{4}( [0-9A-F]{4}){4}$/);
  });

  it('copies the public key', async () => {
    const writeText = vi.fn(async () => {});
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    press('Copy', rows('my-keys')[0]);
    await until(() => writeText.mock.calls.length, 'the copy');
    expect(writeText.mock.calls[0][0]).toMatch(/^# Secure File Encryptor public key\n# Name: Alice laptop\n/);
    expect(writeText.mock.calls[0][0]).toContain('\nsfepub2');
  });

  it('adds someone’s key after showing its fingerprint', async () => {
    const bob = publicKeyOf(newSeed());
    type('contact-text', 'sfepub1broken');
    expect($('contact-check').classList.contains('danger')).toBe(true);
    expect($('contact-add').disabled).toBe(true);
    type('contact-text', publicKeyText(bob, 'Bob'));
    expect($('contact-check').textContent).toMatch(/^Valid key\. Fingerprint: [0-9A-F ]{24}\./);
    expect($('contact-add').disabled).toBe(false);
    type('contact-name', 'Bob at work');
    press('Add');
    await until(() => names('contacts').length === 1, 'the contact');
    expect(names('contacts')).toEqual(['Bob at work']);
    expect($('contact-text').value).toBe('');
  });

  it("updates a contact when their key gains a signing key, and asks to compare it again", async () => {
    const seed = newSeed();
    type('contact-text', publicKeyText(publicKeyOf(seed), 'Dana'));
    expect($('contact-check').textContent).toContain('older key without a signing key');
    press('Add');
    await until(() => names('contacts').includes('Dana'), 'Dana');
    ui.addContactFrom(publicKeyText(publicKeyOf(seed), '', signingKeyOf(seed)));
    expect($('contact-check').textContent).not.toContain('older key');
    press('Add');
    await until(() => $('keys-banner-text').textContent.startsWith('Updated “Dana”'), 'the update');
    expect($('keys-banner-text').textContent).toContain('Compare it with them once more');
    expect(names('contacts').filter((n) => n === 'Dana')).toHaveLength(1);
    const confirm = window.confirm;
    window.confirm = () => true;
    press('Remove “Dana”');
    await until(() => !names('contacts').includes('Dana'), 'Dana removed');
    window.confirm = confirm;
  });

  it('shows your fingerprint as a QR code, and checks a scanned one', async () => {
    HTMLDialogElement.prototype.showModal ??= function showModal() { this.open = true; };
    HTMLDialogElement.prototype.close ??= function close() { this.open = false; };
    const mineRow = rows('my-keys')[0];
    const fp = mineRow.querySelector('.fp').textContent;
    press('Show the fingerprint as a QR code', mineRow);
    expect($('qr-dialog').open).toBe(true);
    expect($('qr-canvas').dataset.text).toBe(`SFE-FINGERPRINT:${fp.replace(/ /g, '')}`);
    expect($('qr-fp').textContent).toBe(fp);
    $('qr-close').click();
    expect($('qr-dialog').open).toBe(false);

    const bobFp = rows('contacts')[0].querySelector('.fp').textContent;
    expect(ui.matchFingerprint(bobFp)).toEqual({ ok: true, text: 'It matches the key you saved for Bob at work.' });
    expect(ui.matchFingerprint(fp).text).toMatch(/^It's your own key/);
    expect(ui.matchFingerprint('0000 0000 0000 0000 0000', { pending: '0000 0000 0000 0000 0000' }).ok).toBe(true);
    const unknown = ui.matchFingerprint('1111 2222 3333 4444 5555');
    expect(unknown.ok).toBe(false);
    expect(unknown.text).toMatch(/No key you saved has the fingerprint 1111 2222 3333 4444 5555/);
  });

  it('imports a key backup, and takes a public key file as a contact', async () => {
    const other = await createKey('Alice phone', 'another good passphrase', { params: FAST, created: 1 });
    pickFile('key-import-input', new NodeFile([other.file], 'Alice phone.sfekey'));
    await until(() => names('my-keys').length === 2, 'the imported key');
    expect(names('my-keys')).toEqual(['Alice phone', 'Alice laptop']);
    pickFile('key-import-input', new NodeFile([publicKeyText(publicKeyOf(newSeed()), 'Carol')], 'carol.sfepub'));
    await until(() => names('contacts').length === 2, 'the contact from a file');
    expect(names('contacts')).toContain('Carol');
  });

  it('turns passkey unlock on after checking the passphrase, and off again', async () => {
    const made = [];
    const secret = Buffer.alloc(32, 3);
    const authData = new Uint8Array(37);
    authData[32] = 0x05; // user present and verified
    const credentials = {
      async create({ publicKey }) {
        made.push(publicKey);
        return {
          rawId: new Uint8Array([1, 2, 3]).buffer,
          response: { getAuthenticatorData: () => authData.buffer },
          getClientExtensionResults: () => ({
            prf: { enabled: true, results: { first: createHmac('sha256', secret).update(publicKey.extensions.prf.eval.first).digest() } },
          }),
        };
      },
    };
    Object.defineProperty(window, 'isSecureContext', { value: true, configurable: true });
    window.PublicKeyCredential = function PublicKeyCredential() {};
    Object.defineProperty(navigator, 'credentials', { value: credentials, configurable: true });
    await ui.showKeys();
    const row = () => rows('my-keys').find((r) => r.querySelector('.item-name').textContent === 'Alice laptop');
    press('Passkey', row());
    expect($('passkey-dialog').open).toBe(true);
    press('Turn on');
    expect($('passkey-issue').textContent).toMatch(/passphrase first/);
    type('passkey-pass', 'not it');
    press('Turn on');
    await until(() => !$('passkey-issue').hidden, 'the wrong passphrase');
    expect($('passkey-issue').textContent).toMatch(/incorrect/);
    expect(made.length).toBe(0); // no passkey made for a typo
    type('passkey-pass', 'a long and lovely passphrase');
    press('Turn on');
    await until(() => row().textContent.includes('Opens with a passkey'), 'passkey unlock');
    expect(made[0].authenticatorSelection.userVerification).toBe('required');
    expect($('passkey-dialog').open).toBe(false);
    const { mine } = await ui.loadKeys();
    const key = mine.find((k) => k.name === 'Alice laptop');
    const output = new Uint8Array(createHmac('sha256', secret).update(made[0].extensions.prf.eval.first).digest());
    expect(await openSeed(key.passkey, output)).toEqual((await unlockKey(key.file, 'a long and lovely passphrase')).seed);

    window.confirm = vi.fn(() => true);
    press('Passkey off', row());
    await until(() => !row().textContent.includes('Opens with a passkey'), 'passkey off');
    expect((await ui.loadKeys()).mine.find((k) => k.name === 'Alice laptop').passkey).toBe(null);
    delete window.PublicKeyCredential;
    await ui.showKeys();
  });

  it('deletes only after asking', async () => {
    window.confirm = vi.fn(() => false);
    press('Delete your key “Alice phone”');
    await new Promise((r) => setTimeout(r, 50));
    expect(names('my-keys').length).toBe(2);
    expect(window.confirm.mock.calls[0][0]).toMatch(/can never be opened again unless you have a backup/);
    window.confirm = vi.fn(() => true);
    press('Delete your key “Alice phone”');
    await until(() => names('my-keys').length === 1, 'the delete');
    press('Remove “Carol”');
    await until(() => names('contacts').length === 1, 'the removal');
  });

  it('gives the other pages the keys', async () => {
    const { mine, contacts } = await ui.loadKeys();
    expect(mine.map((k) => k.name)).toEqual(['Alice laptop']);
    expect(contacts.map((k) => k.name)).toEqual(['Bob at work']);
  });
});
