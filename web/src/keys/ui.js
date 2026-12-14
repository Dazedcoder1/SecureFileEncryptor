// The Keys page: your key pairs and the public keys of people you send files to.
// Keys live only in this browser (see keystore.js); nothing here is uploaded.
import { icon } from '../icons.js';
import { openKeyStore } from '../keystore.js';
import { fingerprint, isKeyFile, parsePublicKey, PRIVATE_EXTENSION, PUBLIC_EXTENSION, publicKeyText } from '../core/keys.js';
import { policyIssues } from '../core/passwords.js';
import { safeFilename } from '../core/names.js';
import { drawQr, fingerprintText } from '../qr.js';
import { canScan, scan } from '../scan.js';
import { createPasskey, passkeySupported } from './passkey.js';
import { message, t } from '../i18n.js';

const $ = (id) => document.getElementById(id);
let h; // helpers from main.js: el, saveBlob, runJob, onChange
let store = null;
let storeError = '';
let mine = [];
let contacts = [];
let creating = false;
let passkeyKey = null; // the key the passkey dialog is for
let passkeyBusy = false;

/** The open key store, or null with storeError set when this browser can't keep keys. */
export async function keyStore() {
  if (store || storeError) return store;
  try {
    store = await openKeyStore();
  } catch (err) {
    storeError = err.message;
  }
  return store;
}

/** Your keys and contacts, as the Encrypt and Decrypt pages list them. */
export async function loadKeys() {
  const s = await keyStore();
  if (!s) return { mine: [], contacts: [], error: storeError };
  [mine, contacts] = await Promise.all([s.mine(), s.contacts()]);
  return { mine, contacts, error: '' };
}

function banner(text, sub = '', isError = false) {
  const b = $('keys-banner');
  b.hidden = false;
  b.classList.toggle('error', isError);
  const ico = b.querySelector('.banner-icon');
  ico.replaceWith(Object.assign(icon(isError ? 'alert' : 'check'), { className: 'ico banner-icon' }));
  const box = $('keys-banner-text');
  box.textContent = message(text);
  if (sub) box.append(h.el('span', 'small', message(sub)));
}
const hideBanner = () => { $('keys-banner').hidden = true; };

function button(label, iconName, onClick, title) {
  const b = h.el('button', 'btn small-btn');
  b.append(icon(iconName), document.createTextNode(label));
  if (title) b.title = title;
  b.addEventListener('click', onClick);
  return b;
}

function row(iconName, name, sub, buttons) {
  const li = h.el('li', 'item has-actions');
  const box = h.el('div', 'item-icon');
  box.append(icon(iconName));
  const body = h.el('div', 'item-body');
  body.append(h.el('div', 'item-name', name), sub);
  const actions = h.el('div', 'item-actions wrap');
  actions.append(...buttons);
  li.append(box, body, actions);
  return li;
}

function fp(text) {
  const f = h.el('div', 'fp', text);
  f.title = t('Fingerprint. Compare it with the other person (for example on a call) to be sure the key is theirs.');
  return f;
}

// A key imported from a backup only learns its signing key when it is first unlocked
// (on Decrypt, or with Sign as on Encrypt). Until then its public key can't be used to check signatures.
const NO_SIGNING_KEY = t('This copy has no signing key yet, so people can encrypt for you but not check files you sign. Use the key once (Decrypt, or Sign as on Encrypt), then share it again.');

async function copyPublic(k) {
  try {
    await navigator.clipboard.writeText(publicKeyText(k.publicKey, k.name, k.signingKey));
    const sub = t('Paste it into an email or chat. Fingerprint: {fingerprint}', { fingerprint: fingerprint(k.publicKey, k.signingKey) });
    banner(t('Public key copied'), k.yours && !k.signingKey ? `${sub}. ${NO_SIGNING_KEY}` : sub);
  } catch {
    banner(t("Couldn't copy the public key"), t('Save it to a file instead.'), true);
  }
}

function render() {
  const list = $('my-keys');
  list.replaceChildren();
  if (storeError) {
    list.append(h.el('li', 'empty', message(storeError)));
  } else if (!mine.length) {
    list.append(h.el('li', 'empty', t('You have no key yet. Create one, then send your public key to the people who will send you files.')));
  }
  for (const key of mine) {
    const created = key.created ? t('Created {date}', { date: new Date(key.created * 1000).toLocaleDateString() }) : '';
    const sub = h.el('div', 'item-sub');
    sub.append(fp(key.fingerprint));
    if (created) sub.append(h.el('div', 'small', created));
    if (key.passkey) sub.append(h.el('div', 'small', t('Opens with a passkey in this browser.')));
    const passkeyButtons = !passkeySupported()
      ? []
      : key.passkey
        ? [button(t('Passkey off'), 'shield', () => passkeyOff(key), t('Stop opening this key with a passkey'))]
        : [button(t('Passkey'), 'shield', () => showPasskey(key), t('Open this key with a passkey instead of the passphrase'))];
    list.append(
      row('key', key.name, sub, [
        ...passkeyButtons,
        button(t('QR'), 'qr', () => showQr(key), t('Show the fingerprint as a QR code')),
        button(t('Copy'), 'copy', () => copyPublic({ ...key, yours: true }), t('Copy public key')),
        button(t('Share'), 'upload', () => savePublic(key), t('Save public key to share')),
        button(t('Backup'), 'download', () => backup(key), t('Save a backup of the private key')),
        trash(t('Delete your key “{name}”', { name: key.name }), () => removeMine(key)),
      ]),
    );
  }

  const people = $('contacts');
  people.replaceChildren();
  if (!contacts.length && !storeError) people.append(h.el('li', 'empty', t('Add the public keys of people you want to send files to.')));
  for (const c of contacts) {
    const sub = h.el('div', 'item-sub');
    sub.append(fp(c.fingerprint));
    people.append(
      row('users', c.name, sub, [
        button(t('Copy'), 'copy', () => copyPublic(c), t('Copy public key')),
        trash(t('Remove “{name}”', { name: c.name }), () => removeContact(c)),
      ]),
    );
  }
  for (const id of ['key-new', 'key-import', 'contact-open']) $(id).disabled = !!storeError;
  updateContactCheck();
}

function showQr(key) {
  $('qr-title').textContent = key.name;
  $('qr-fp').textContent = key.fingerprint;
  const canvas = $('qr-canvas');
  canvas.setAttribute('aria-label', t('Fingerprint {fingerprint} as a QR code', { fingerprint: key.fingerprint }));
  drawQr(canvas, fingerprintText(key.fingerprint));
  $('qr-dialog').showModal();
}

/** What a scanned fingerprint matches: a saved key, the key being added, or nothing. */
export function matchFingerprint(found, { mine: own = mine, contacts: people = contacts, pending = '' } = {}) {
  const contact = people.find((c) => c.fingerprint === found);
  if (contact) return { ok: true, text: t('It matches the key you saved for {name}.', { name: contact.name }) };
  const key = own.find((k) => k.fingerprint === found);
  if (key) return { ok: true, text: t("It's your own key “{name}”.", { name: key.name }) };
  if (pending && pending === found) return { ok: true, text: t('It matches the key you are adding. You can add it.') };
  return {
    ok: false,
    text: t("No key you saved has the fingerprint {found}. Don't rely on a key until its fingerprint matches.", { found }),
  };
}

function pendingFingerprint() {
  try {
    const { key, signingKey } = parsePublicKey($('contact-text').value.trim());
    return fingerprint(key, signingKey);
  } catch {
    return '';
  }
}

async function scanFingerprint() {
  const found = await scan('fingerprint', t('Scan a key fingerprint'));
  if (!found) return;
  const result = matchFingerprint(found.value, { pending: pendingFingerprint() });
  banner(result.ok ? t('Fingerprint matches') : t("Fingerprint doesn't match"), result.text, !result.ok);
}

function trash(label, onClick) {
  const b = h.el('button', 'icon-btn');
  b.setAttribute('aria-label', label);
  b.title = label;
  b.append(icon('trash'));
  b.addEventListener('click', onClick);
  return b;
}

async function refresh() {
  await loadKeys();
  render();
  h.onChange();
}

function savePublic(key) {
  const name = safeFilename(key.name, 'public key') + PUBLIC_EXTENSION;
  h.saveBlob(new Blob([publicKeyText(key.publicKey, key.name, key.signingKey)], { type: 'text/plain' }), name);
  banner(t('Public key saved'), key.signingKey ? t('Send this file to the people who will send you files.') : NO_SIGNING_KEY);
}

function backup(key) {
  h.saveBlob(new Blob([key.file], { type: 'application/octet-stream' }), safeFilename(key.name, 'key') + PRIVATE_EXTENSION);
  banner(t('Private key backed up'), t('The backup is encrypted with your passphrase. Keep it somewhere safe, like a USB drive or your password manager.'));
}

async function removeMine(key) {
  const ok = window.confirm(
    t('Delete your key “{name}”?\n\nFiles encrypted for this key can never be opened again unless you have a backup.', { name: key.name }),
  );
  if (!ok) return;
  await store.removeMine(key.id);
  await refresh();
  banner(t('Deleted “{name}”', { name: key.name }));
}

async function removeContact(c) {
  if (!window.confirm(t('Remove “{name}” from your contacts?\n\nYou can add their key again later.', { name: c.name }))) return;
  await store.removeContact(c.id);
  await refresh();
}

// ---------------------------------------------------------------- passkey unlock

function showPasskey(key) {
  passkeyKey = key;
  $('passkey-title').textContent = t('Unlock “{name}” with a passkey', { name: key.name });
  $('passkey-pass').value = '';
  $('passkey-issue').hidden = true;
  $('passkey-dialog').showModal();
  $('passkey-pass').focus();
}

function passkeyIssue(text) {
  $('passkey-issue').textContent = message(text);
  $('passkey-issue').hidden = false;
}

async function passkeyOn() {
  const key = passkeyKey;
  const passphrase = $('passkey-pass').value;
  if (!key || passkeyBusy) return;
  if (!passphrase) return passkeyIssue(t("Enter the key's passphrase first."));
  passkeyBusy = true;
  $('passkey-on').disabled = true;
  try {
    // The passphrase is checked before a passkey is made, so a typo doesn't leave a stray passkey.
    await h.runJob({ type: 'check-key', file: key.file, passphrase });
    const { credential, output } = await createPasskey(key);
    const copy = await h.runJob({ type: 'seal-unlock', file: key.file, passphrase, credential, output });
    await store.setUnlock(copy);
    $('passkey-dialog').close();
    await refresh();
    banner(t('“{name}” now opens with your passkey', { name: key.name }), t('On the Decrypt page, choose Use passkey instead. The passphrase still works.'));
  } catch (err) {
    if (err.code !== 'cancelled') passkeyIssue(err.message);
  } finally {
    passkeyBusy = false;
    $('passkey-on').disabled = false;
  }
}

async function passkeyOff(key) {
  if (!window.confirm(t('Stop opening “{name}” with a passkey?\n\nThe passphrase still works. You can turn the passkey on again later.', { name: key.name }))) return;
  await store.removeUnlock(key.id);
  await refresh();
  banner(t('“{name}” opens with its passphrase only', { name: key.name }), t('You can also delete the passkey from your browser or password manager.'));
}

// ---------------------------------------------------------------- create

function showCreate(on) {
  $('create-card').hidden = !on;
  if (on) $('new-key-name').focus();
}

async function create() {
  if (creating) return;
  const name = $('new-key-name').value.trim();
  const pass = $('new-key-pass').value;
  const issues = [];
  if (!name) issues.push(t('Give the key a name.'));
  issues.push(...policyIssues(pass, $('new-key-pass2').value).map((s) => s.replace(/password/g, 'passphrase')));
  $('new-key-issue').hidden = !issues.length;
  $('new-key-issue').textContent = message(issues[0] || '');
  if (issues.length) return;
  creating = true;
  $('new-key-create').disabled = true;
  $('new-key-label').textContent = t('Creating…');
  try {
    const key = await h.runJob({ type: 'create-key', name, passphrase: pass });
    await store.addMine(key.file, key.signingKey);
    for (const id of ['new-key-name', 'new-key-pass', 'new-key-pass2']) $(id).value = '';
    showCreate(false);
    await refresh();
    banner(t('Created “{name}”', { name: key.name }), t('Share your public key with the Copy or Share button. Save a backup of the private key somewhere safe.'));
  } catch (err) {
    banner(t("Couldn't create the key"), err.message, true);
  } finally {
    creating = false;
    $('new-key-create').disabled = false;
    $('new-key-label').textContent = t('Create key');
  }
}

// ---------------------------------------------------------------- import and add

async function importFile(file) {
  const data = new Uint8Array(await file.arrayBuffer());
  if (!isKeyFile(data)) {
    // A public key file picked here is taken as someone else's key.
    $('contact-text').value = new TextDecoder().decode(data.subarray(0, 20000));
    updateContactCheck();
    return addContact();
  }
  try {
    const key = await store.addMine(data);
    await refresh();
    banner(t('Imported “{name}”', { name: key.name }), t('Fingerprint: {fingerprint}', { fingerprint: key.fingerprint }));
  } catch (err) {
    banner(t("Couldn't import the key"), err.message, true);
  }
}

function updateContactCheck() {
  const text = $('contact-text').value.trim();
  const check = $('contact-check');
  check.classList.remove('danger');
  $('contact-add').disabled = !text || !!storeError;
  if (!text) {
    check.textContent = t('The fingerprint will show here. Check it with the person before you rely on the key.');
    return;
  }
  try {
    const { key, name, signingKey } = parsePublicKey(text);
    if (name && !$('contact-name').value) $('contact-name').placeholder = name;
    check.textContent = t('Valid key. Fingerprint: {fingerprint}. Ask the person to read theirs to you to be sure it really is their key.', { fingerprint: fingerprint(key, signingKey) });
    if (!signingKey) check.textContent += ' ' + t('This is an older key without a signing key: you can encrypt for them, but not check files they sign.');
  } catch (err) {
    check.textContent = message(err.message);
    check.classList.add('danger');
    $('contact-add').disabled = true;
  }
}

async function addContact() {
  try {
    const c = await store.addContact($('contact-text').value, $('contact-name').value);
    $('contact-text').value = '';
    $('contact-name').value = '';
    $('contact-name').placeholder = t('Their name (optional)');
    await refresh();
    if (c.upgraded) {
      banner(t('Updated “{name}”', { name: c.name }), t('Their key now includes a signing key, so its fingerprint changed to {fingerprint}. Compare it with them once more.', { fingerprint: c.fingerprint }));
    } else {
      banner(t('Added “{name}”', { name: c.name }), t('You can now encrypt files for them on the Encrypt page.'));
    }
  } catch (err) {
    banner(t("Couldn't add the contact"), err.message, true);
  }
}

// ---------------------------------------------------------------- wiring

/** Fills in Add a contact with a public key (for example a file's signer), for the person to check and add. */
export function addContactFrom(text) {
  $('contact-text').value = text;
  $('contact-name').value = '';
  updateContactCheck();
  $('contact-name').focus();
}

/** Called when the Keys page is shown. */
export async function showKeys() {
  await loadKeys();
  render();
}

export function initKeys(helpers) {
  h = helpers;
  $('keys-banner-close').addEventListener('click', hideBanner);
  $('key-new').addEventListener('click', () => showCreate($('create-card').hidden));
  $('new-key-create').addEventListener('click', create);
  for (const id of ['new-key-name', 'new-key-pass', 'new-key-pass2']) {
    $(id).addEventListener('keydown', (e) => { if (e.key === 'Enter') create(); });
    $(id).addEventListener('input', () => { $('new-key-issue').hidden = true; });
  }
  $('key-import').addEventListener('click', () => $('key-import-input').click());
  $('key-import-input').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    e.target.value = '';
    if (file) await importFile(file);
  });
  $('contact-text').addEventListener('input', updateContactCheck);
  $('contact-add').addEventListener('click', addContact);
  $('fp-scan').hidden = !canScan();
  $('fp-scan').addEventListener('click', scanFingerprint);
  $('qr-close').addEventListener('click', () => $('qr-dialog').close());
  $('passkey-on').addEventListener('click', passkeyOn);
  $('passkey-cancel').addEventListener('click', () => $('passkey-dialog').close());
  $('passkey-pass').addEventListener('keydown', (e) => { if (e.key === 'Enter') passkeyOn(); });
  $('passkey-pass').addEventListener('input', () => { $('passkey-issue').hidden = true; });
  $('contact-open').addEventListener('click', () => $('contact-input').click());
  $('contact-input').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    e.target.value = '';
    if (!file) return;
    $('contact-text').value = (await file.text()).slice(0, 20000);
    updateContactCheck();
  });
}
