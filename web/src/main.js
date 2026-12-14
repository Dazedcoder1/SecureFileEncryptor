import './styles.css';
import { hydrateIcons, icon, setIcon } from './icons.js';
import { estimate, generate, policyIssues } from './core/passwords.js';
import { safeFilename } from './core/names.js';
import { fingerprint, publicKeyText, sameSigner } from './core/keys.js';
import { initRooms, roomsActive, showRooms } from './rooms/ui.js';
import { keepOfflineCopy } from './offline/register.js';
import { BIG, canSaveToFolder } from './save.js';
import { addContactFrom, initKeys, keyStore, loadKeys, showKeys } from './keys/ui.js';
import { passkeyOutput, passkeySupported } from './keys/passkey.js';
import { language, message, saveLanguage, t, tn, translatePage } from './i18n.js';

// ------------------------------------------------------------------ helpers
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

function human(n) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return i === 0 ? `${n} B` : `${n.toFixed(1)} ${units[i]}`;
}
const fingerprintOf = (k) => fingerprint(k.key, k.signingKey);
const plural = (n, word) =>
  ({
    file: () => tn('{n} file', '{n} files', n),
    item: () => tn('{n} item', '{n} items', n),
    ITEM: () => tn('{n} ITEM', '{n} ITEMS', n),
  })[word]();

function saveBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = el('a');
  a.href = url;
  a.download = name;
  a.rel = 'noopener';
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 120_000);
}

/** The format version of an encrypted file (1 to 5), or 0 for any other file. */
async function encryptedVersion(file) {
  if (file.size < 5) return 0;
  const b = new Uint8Array(await file.slice(0, 5).arrayBuffer());
  return b[0] === 0x53 && b[1] === 0x46 && b[2] === 0x45 && b[3] === 0x50 ? b[4] || 0 : 0;
}
const looksEncrypted = async (file) => (await encryptedVersion(file)) > 0;
// Files encrypted for public keys: version 3, and version 5 when signed.
const isPubkeyVersion = (v) => v === 3 || v === 5;

// ------------------------------------------------------------------ theme
const THEME_KEY = 'sfe-theme';
const systemDark = window.matchMedia('(prefers-color-scheme: dark)');
function currentTheme() {
  const saved = localStorage.getItem(THEME_KEY);
  return saved === 'light' || saved === 'dark' ? saved : systemDark.matches ? 'dark' : 'light';
}
function applyTheme() {
  const theme = currentTheme();
  document.documentElement.dataset.theme = theme;
  const btn = $('theme-toggle');
  setIcon(btn.querySelector('.ico'), theme === 'dark' ? 'sun' : 'moon');
  btn.querySelector('.label').textContent = theme === 'dark' ? t('Light mode') : t('Dark mode');
  btn.setAttribute('aria-label', theme === 'dark' ? t('Switch to light mode') : t('Switch to dark mode'));
}

// ------------------------------------------------------------------ worker
const worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
const pending = new Map();
let nextId = 1;
worker.onmessage = (e) => {
  const msg = e.data;
  const job = pending.get(msg.id);
  if (!job) return;
  if (msg.type === 'progress') job.onProgress(msg);
  else {
    pending.delete(msg.id);
    if (msg.type === 'done') job.resolve(msg.result);
    else job.reject(msg);
  }
};
function runJob(request, onProgress) {
  const id = nextId++;
  const promise = new Promise((resolve, reject) => pending.set(id, { resolve, reject, onProgress }));
  worker.postMessage({ ...request, id });
  return { id, promise };
}

// ------------------------------------------------------------------ state
const PAGES = {
  encrypt: {
    title: t('Encrypt'),
    subtitle: t("Lock files and folders with a password, or for someone's public key. Only the password, or the matching private key, opens them."),
    dropIcon: 'lock',
    dropTitle: t('Drop files or folders to encrypt'),
    dropTitleTouch: t('Choose files to encrypt'),
    dropSub: t('Each file becomes a .sfep file. A folder is packed into a single .sfep file, names included.'),
    dropSubTouch:
      t('Pick one or more files. To keep several together, turn on Pack into one file. For a whole folder, compress it to a .zip in your Files app and add the zip.'),
    verb: t('Encrypt'),
    runIcon: 'lock',
  },
  decrypt: {
    title: t('Decrypt'),
    subtitle: t('Open .sfep files with their password, or with your key if they were encrypted for you.'),
    dropIcon: 'unlock',
    dropTitle: t('Drop .sfep files to decrypt'),
    dropTitleTouch: t('Choose .sfep files to decrypt'),
    dropSub: t('Original names are restored. Encrypted folders download as a .zip. Files from the desktop app, including version 1, open too.'),
    verb: t('Decrypt'),
    runIcon: 'unlock',
  },
};
const lists = { encrypt: [], decrypt: [] };
const passwords = { encrypt: ['', ''], decrypt: ['', ''] };
let page = 'encrypt';
let running = null; // { mode, cancelled, jobId }
let itemSeq = 1;
// Public keys: how Encrypt locks files, the people ticked, and the keys this browser holds.
const LOCK_KEY = 'sfe-lock';
let lockWith = localStorage.getItem(LOCK_KEY) === 'key' ? 'key' : 'password';
let keyring = { mine: [], contacts: [], error: '' };
const SIGN_KEY = 'sfe-sign-as';
const ticked = new Set();
let tickedOnce = false;
let runSeq = 1;
const touchOnly = window.matchMedia('(hover: none)').matches;
const folderPickerSupported = 'webkitdirectory' in document.createElement('input') && !/iPhone|iPad|iPod/.test(navigator.userAgent);

// ------------------------------------------------------------------ navigation
function showPage(name) {
  // A shared room link opens the Rooms page with the code filled in.
  if (name.startsWith('room=')) {
    showRooms(decodeURIComponent(name.slice(5)));
    name = 'rooms';
  }
  if (!['encrypt', 'decrypt', 'keys', 'rooms', 'about'].includes(name)) name = 'encrypt';
  if (PAGES[page]) passwords[page] = [$('pw').value, $('pw2').value];
  page = name;
  for (const b of document.querySelectorAll('.nav-btn')) {
    if (b.dataset.page === name) {
      b.setAttribute('aria-current', 'page');
      // On phones the page buttons scroll sideways: keep the current one in view.
      const nav = b.parentElement;
      if (nav.scrollWidth > nav.clientWidth) {
        nav.scrollLeft = Math.max(0, b.offsetLeft - nav.offsetLeft - (nav.clientWidth - b.offsetWidth) / 2);
      }
    } else b.removeAttribute('aria-current');
  }
  $('about-page').hidden = name !== 'about';
  $('rooms-page').hidden = name !== 'rooms';
  $('keys-page').hidden = name !== 'keys';
  $('crypto-page').hidden = !PAGES[name];
  if (location.hash !== `#${name}`) history.replaceState(null, '', `#${name}`);
  if (name === 'rooms') showRooms();
  if (name === 'keys') showKeys();
  if (!PAGES[name]) return;

  const cfg = PAGES[name];
  const enc = name === 'encrypt';
  $('page-title').textContent = cfg.title;
  $('page-subtitle').textContent = cfg.subtitle;
  setIcon($('drop-icon'), cfg.dropIcon);
  $('drop-title').textContent = touchOnly ? cfg.dropTitleTouch : cfg.dropTitle;
  $('drop-sub').textContent = touchOnly && cfg.dropSubTouch && !folderPickerSupported ? cfg.dropSubTouch : cfg.dropSub;
  $('add-folder').hidden = !enc || !folderPickerSupported;
  $('pw2-wrap').hidden = !enc;
  $('suggest').hidden = !enc;
  $('pw-note').hidden = !enc;
  $('options-card').hidden = !enc;
  $('lock-card').hidden = !enc;
  $('pw').autocomplete = enc ? 'new-password' : 'current-password';
  $('pw').placeholder = t('Password');
  [$('pw').value, $('pw2').value] = passwords[name];
  hideBanner();
  updatePassword();
  renderList();
}

// ------------------------------------------------------------------ password
function updatePassword() {
  const enc = page === 'encrypt';
  const pw = $('pw').value;
  const strength = $('strength');
  strength.hidden = !enc || !pw;
  if (enc && pw) {
    const r = estimate(pw);
    const colours = ['--danger', '--danger', '--warning', '--success', '--success'];
    $('meter-fill').style.width = `${Math.max(r.score, 6)}%`;
    $('meter-fill').style.background = `var(${colours[r.strength]})`;
    $('strength-label').textContent = t('Strength: {level}', { level: message(r.label) });
    $('strength-hint').textContent = message(r.hint);
  }
  const pw2 = $('pw2').value;
  const issue = $('pw-issue');
  issue.hidden = true;
  if (enc && pw2 && pw2 !== pw && pw2.length >= Math.min(pw.length, 1)) {
    if (!pw.startsWith(pw2)) {
      issue.textContent = t("The passwords don't match.");
      issue.hidden = false;
    }
  }
  updateRunButton();
}

function toggleEye(btn) {
  const input = $(btn.dataset.target);
  const show = input.type === 'password';
  input.type = show ? 'text' : 'password';
  setIcon(btn.querySelector('.ico'), show ? 'eye-off' : 'eye');
  btn.setAttribute('aria-label', show ? t('Hide password') : t('Show password'));
}

async function suggestPassword() {
  const pw = generate(20);
  for (const id of ['pw', 'pw2']) {
    $(id).value = pw;
    $(id).type = 'text';
  }
  for (const b of document.querySelectorAll('.eye')) {
    setIcon(b.querySelector('.ico'), 'eye-off');
    b.setAttribute('aria-label', t('Hide password'));
  }
  updatePassword();
  let copied = false;
  try {
    await navigator.clipboard.writeText(pw);
    copied = true;
  } catch {
    /* clipboard not allowed; the password is visible to copy by hand */
  }
  $('strength-hint').textContent = copied
    ? t('Copied to your clipboard. Save it in your password manager before you continue.')
    : t('Save this password somewhere safe before you continue.');
}

// ------------------------------------------------------------------ adding items
function addItems(list, items) {
  for (const it of items) list.push({ id: itemSeq++, status: 'queued', ...it });
  hideBanner();
  renderList();
}

function folderItemFromEntries(name, files, dirs) {
  const entries = [
    ...[...dirs].sort().map((path) => ({ path, dir: true })),
    ...files.map(({ path, file }) => ({ path, file })),
  ];
  const size = files.reduce((n, f) => n + f.file.size, 0);
  return { kind: 'folder', name, entries, size, count: files.length };
}

/** Files from <input webkitdirectory>, grouped by top folder. */
function foldersFromInput(fileList) {
  const groups = new Map();
  for (const file of fileList) {
    const parts = (file.webkitRelativePath || file.name).split('/');
    const top = parts.shift();
    if (!groups.has(top)) groups.set(top, { files: [], dirs: new Set() });
    const g = groups.get(top);
    for (let i = 1; i < parts.length; i++) g.dirs.add(parts.slice(0, i).join('/'));
    g.files.push({ path: parts.join('/'), file });
  }
  return [...groups].map(([name, g]) => folderItemFromEntries(name, g.files, g.dirs));
}

const readEntries = (reader) => new Promise((res, rej) => reader.readEntries(res, rej));
const entryFile = (entry) => new Promise((res, rej) => entry.file(res, rej));

async function walkDirectory(dirEntry) {
  const files = [];
  const dirs = new Set();
  async function walk(dir, prefix) {
    const reader = dir.createReader();
    for (;;) {
      const batch = await readEntries(reader);
      if (!batch.length) break;
      for (const entry of batch) {
        const path = prefix ? `${prefix}/${entry.name}` : entry.name;
        if (entry.isDirectory) {
          dirs.add(path);
          await walk(entry, path);
        } else if (entry.isFile) {
          files.push({ path, file: await entryFile(entry) });
        }
      }
    }
  }
  await walk(dirEntry, '');
  return { files, dirs };
}

async function itemsFromDrop(dataTransfer) {
  const out = [];
  const entries = [...dataTransfer.items]
    .filter((i) => i.kind === 'file')
    .map((i) => (i.webkitGetAsEntry ? i.webkitGetAsEntry() : null));
  if (entries.length && entries.every(Boolean)) {
    for (const entry of entries) {
      if (entry.isDirectory) {
        const { files, dirs } = await walkDirectory(entry);
        out.push({ dir: true, name: entry.name, files, dirs });
      } else {
        out.push({ file: await entryFile(entry) });
      }
    }
  } else {
    for (const file of dataTransfer.files) out.push({ file });
  }
  return out;
}

async function addToDecrypt(files) {
  const items = [];
  for (const file of files) {
    const version = await encryptedVersion(file);
    items.push(
      version
        ? { kind: 'file', name: file.name, size: file.size, file, version }
        : { kind: 'file', name: file.name, size: file.size, file, status: 'error', error: t('This is not a file encrypted by Secure File Encryptor.'), invalid: true },
    );
  }
  addItems(lists.decrypt, items);
}

async function handleDropped(dropped) {
  if (page === 'decrypt') {
    const files = [];
    for (const d of dropped) {
      if (d.dir) files.push(...d.files.map((f) => f.file).filter((f) => f.name.toLowerCase().endsWith('.sfep')));
      else files.push(d.file);
    }
    await addToDecrypt(files);
    return;
  }
  // Encrypting: if everything dropped is already encrypted, offer it to Decrypt instead.
  const plainFiles = dropped.filter((d) => !d.dir).map((d) => d.file);
  if (plainFiles.length && plainFiles.length === dropped.length) {
    const flags = await Promise.all(plainFiles.map(looksEncrypted));
    if (flags.every(Boolean)) {
      showPage('decrypt');
      await addToDecrypt(plainFiles);
      showBanner(t('These files are already encrypted, so they were added to Decrypt.'), '', false);
      return;
    }
  }
  addItems(
    lists.encrypt,
    dropped.map((d) =>
      d.dir ? folderItemFromEntries(d.name, d.files, d.dirs) : { kind: 'file', name: d.file.name, size: d.file.size, file: d.file },
    ),
  );
}

// ------------------------------------------------------------------ list
function renderList() {
  if (!PAGES[page]) return;
  updateKeyCards();
  const list = lists[page];
  const ul = $('items');
  ul.replaceChildren();
  $('list-head').hidden = list.length === 0;
  $('list-count').textContent = plural(list.length, 'ITEM');
  $('clear-list').disabled = !!running;
  for (const item of list) ul.append(renderItem(item));
  updateRunButton();
  updateSaveCard();
}

// ------------------------------------------------------------------ saving
// Where the browser allows it, results can be written straight into a folder as they
// are made. Otherwise each result is held in memory until it is downloaded, which is
// fine for most files but not for very large ones.
const folderSaving = canSaveToFolder(window);
let folderChoiceTouched = false;

function updateSaveCard() {
  const items = todoItems(page);
  const total = items.reduce((sum, item) => sum + (item.size || 0), 0);
  const big = items.some((item) => item.size >= BIG) || (packing() && total >= BIG);
  if (folderSaving && big && !folderChoiceTouched) $('to-folder').checked = true;
  $('to-folder-row').hidden = !folderSaving;
  $('memory-note').hidden = folderSaving || !big;
  $('save-card').hidden = !folderSaving && !big;
}

async function pickFolder() {
  try {
    return await window.showDirectoryPicker({ id: 'sfe-results', mode: 'readwrite', startIn: 'downloads' });
  } catch (err) {
    if (err && err.name !== 'AbortError') showBanner(t("That folder can't be used."), t('Pick another one, or turn off Save straight to a folder.'), true);
    return null;
  }
}

function itemSubtitle(item) {
  if (item.status === 'error') return item.error;
  if (item.status === 'done') {
    const saved = page === 'encrypt' || item.result.kind === 'file'
      ? t('Saved as {fileName}', { fileName: item.result.fileName })
      : t('Folder saved as {fileName}', { fileName: item.result.fileName });
    const who = signerNote(item);
    return who ? `${saved} · ${who}` : saved;
  }
  if (item.status === 'working') {
    if (item.phase === 'key') return t('Preparing the key…');
    if (item.phase === 'zip') return t('Packing the folder…');
    const pct = item.total ? Math.floor((item.done / item.total) * 100) : 0;
    return page === 'encrypt' ? t('Encrypting… {pct}%', { pct }) : t('Decrypting… {pct}%', { pct });
  }
  if (item.kind === 'folder') return t('Folder · {count} · {size}', { count: plural(item.count, 'file'), size: human(item.size) });
  return human(item.size);
}

function renderItem(item) {
  const li = el('li', `item ${item.status}`);
  li.dataset.id = item.id;
  const iconBox = el('div', 'item-icon');
  iconBox.append(icon(item.kind === 'folder' ? 'folder' : page === 'decrypt' ? 'file-lock' : 'file'));
  const body = el('div', 'item-body');
  body.append(el('div', 'item-name', item.name), el('div', 'item-sub', itemSubtitle(item)));
  if (item.status === 'working') {
    const bar = el('div', `item-progress${item.phase === 'data' ? '' : ' indeterminate'}`);
    const fill = el('div');
    if (item.phase === 'data' && item.total) fill.style.width = `${(item.done / item.total) * 100}%`;
    bar.append(fill);
    body.append(bar);
  }
  const actions = el('div', 'item-actions');
  if (item.status === 'done') {
    const dl = el('button', 'btn small-btn');
    dl.append(icon('download'), document.createTextNode(t('Save')));
    dl.title = t('Save {fileName} again', { fileName: item.result.fileName });
    dl.addEventListener('click', () => saveBlob(item.result.blob, item.result.fileName));
    const ok = el('span', 'ok');
    ok.append(icon('check'));
    // A result written straight to a folder isn't kept in the page, so it can't be saved again.
    if (item.result.blob) actions.append(dl);
    if (item.signer && !signedBy(item.signer)) {
      const save = el('button', 'btn small-btn');
      save.append(icon('users'), document.createTextNode(t('Save key')));
      save.title = t("Save the signer's public key as a contact");
      save.addEventListener('click', () => {
        showPage('keys');
        addContactFrom(publicKeyText(item.signer.key, '', item.signer.signingKey));
      });
      actions.append(save);
    }
    actions.append(ok);
  }
  if (item.status !== 'working') {
    const rm = el('button', 'icon-btn');
    rm.setAttribute('aria-label', t('Remove {name}', { name: item.name }));
    rm.append(icon('x'));
    rm.disabled = !!running;
    rm.addEventListener('click', () => {
      const list = lists[page];
      list.splice(list.indexOf(item), 1);
      renderList();
    });
    actions.append(rm);
  }
  li.append(iconBox, body, actions);
  return li;
}

function updateItem(item) {
  const li = $('items').querySelector(`[data-id="${item.id}"]`);
  if (li) li.replaceWith(renderItem(item));
}

// ------------------------------------------------------------------ packing
const todoItems = (mode) => lists[mode].filter((i) => i.status !== 'done' && !i.invalid);
const packing = () => page === 'encrypt' && $('pack').checked && todoItems('encrypt').length >= 2;

function updatePackRow() {
  const show = page === 'encrypt' && todoItems('encrypt').length >= 2;
  $('pack-row').hidden = !show;
  $('pack-name-wrap').hidden = !show || !$('pack').checked;
  $('pack').disabled = !!running;
  $('pack-name').disabled = !!running;
}

function uniqueName(name, taken) {
  if (!taken.has(name)) return name;
  const dot = name.lastIndexOf('.');
  const [stem, ext] = dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, ''];
  for (let n = 2; ; n++) {
    const candidate = `${stem} (${n})${ext}`;
    if (!taken.has(candidate)) return candidate;
  }
}

/** Joins the queued items into one folder item, for encrypting as a single .sfep. */
function packItems(items, name) {
  const taken = new Set();
  const entries = [];
  let size = 0;
  let count = 0;
  for (const item of items) {
    const top = uniqueName(item.name, taken);
    taken.add(top);
    if (item.kind === 'folder') {
      entries.push({ path: top, dir: true });
      for (const e of item.entries) entries.push({ ...e, path: `${top}/${e.path}` });
      count += item.count;
    } else {
      entries.push({ path: top, file: item.file });
      count += 1;
    }
    size += item.size;
  }
  return { id: itemSeq++, status: 'queued', kind: 'folder', name, entries, size, count };
}

function updateRunButton() {
  if (!PAGES[page]) return;
  updatePackRow();
  const cfg = PAGES[page];
  const todo = lists[page].filter((i) => i.status !== 'done' && !i.invalid).length;
  const runBtn = $('run');
  setIcon(runBtn.querySelector('.ico'), cfg.runIcon);
  if (running && running.mode === page) {
    $('run-label').textContent = page === 'encrypt' ? t('Encrypting…') : t('Decrypting…');
    runBtn.disabled = true;
    $('cancel').hidden = false;
    return;
  }
  $('cancel').hidden = true;
  $('run-label').textContent = packing()
    ? t('Encrypt into one file')
    : !todo
      ? cfg.verb
      : page === 'encrypt'
        ? tn('Encrypt {n} item', 'Encrypt {n} items', todo)
        : tn('Decrypt {n} item', 'Decrypt {n} items', todo);
  runBtn.disabled = !!running || todo === 0 || !ready();
  const usable = page === 'decrypt' && passkeySupported() && !!chosenKey()?.passkey;
  $('key-passkey').hidden = !usable;
  $('key-passkey').disabled = !!running || todo === 0 || !passkeyReady();
}

/** Whether what the run needs (password, people or key) has been given. */
function ready() {
  if (page === 'encrypt') {
    const signing = !chosenSigner() || !!$('sign-pass').value;
    return signing && (lockWith === 'key' ? chosenRecipients().length > 0 : !!$('pw').value);
  }
  const { needKey, needPassword } = needs();
  return (!needPassword || !!$('pw').value) && (!needKey || (!!chosenKey() && !!$('key-pass').value));
}

/** Whether Decrypt can run with the chosen key's passkey in place of its passphrase. */
function passkeyReady() {
  if (page !== 'decrypt' || !passkeySupported()) return false;
  const { needKey, needPassword } = needs();
  return needKey && !!chosenKey()?.passkey && (!needPassword || !!$('pw').value);
}

// ------------------------------------------------------------------ public keys
/** Which Decrypt needs: a password, a key, or both, from the versions of the files listed. */
function needs() {
  const items = todoItems('decrypt');
  const needKey = items.some((i) => isPubkeyVersion(i.version));
  return { needKey, needPassword: !needKey || items.some((i) => !isPubkeyVersion(i.version)) };
}

const chosenRecipients = () => [...keyring.mine, ...keyring.contacts].filter((k) => ticked.has(k.id));
const chosenKey = () => keyring.mine.find((k) => k.id === $('key-select').value) || null;
/** Your key chosen under Sign as, or null for Don't sign. */
const chosenSigner = () => keyring.mine.find((k) => k.id === $('sign-select').value) || null;

async function refreshKeys() {
  keyring = await loadKeys();
  const ids = new Set([...keyring.mine, ...keyring.contacts].map((k) => k.id));
  for (const id of [...ticked]) if (!ids.has(id)) ticked.delete(id);
  // With just one key of your own, it is ticked the first time, so you can open the files too.
  if (!tickedOnce && keyring.mine.length === 1) ticked.add(keyring.mine[0].id);
  if (keyring.mine.length || keyring.contacts.length) tickedOnce = true;
  renderRecipients();
  renderKeySelect();
  renderSignSelect();
  updateKeyCards();
  if (PAGES[page]) renderList();
  updateRunButton();
}

function renderRecipients() {
  const box = $('recipient-list');
  box.replaceChildren();
  const all = [...keyring.mine.map((k) => ({ ...k, yours: true })), ...keyring.contacts];
  if (!all.length) {
    box.append(el('div', 'small', message(keyring.error) || t("No keys yet. Create your own key, or add someone's public key, on the Keys page.")));
    return;
  }
  for (const k of all) {
    const label = el('label');
    const box2 = el('input');
    box2.type = 'checkbox';
    box2.checked = ticked.has(k.id);
    box2.addEventListener('change', () => {
      if (box2.checked) ticked.add(k.id);
      else ticked.delete(k.id);
      updateRunButton();
    });
    label.title = t('Fingerprint: {fingerprint}', { fingerprint: k.fingerprint });
    label.append(box2, el('span', '', k.yours ? t('{name} (you)', { name: k.name }) : k.name), el('span', 'fp', k.fingerprint.slice(0, 9)));
    box.append(label);
  }
}

function renderKeySelect() {
  const select = $('key-select');
  const before = select.value;
  select.replaceChildren();
  for (const k of keyring.mine) {
    const opt = el('option', '', k.name);
    opt.value = k.id;
    opt.title = t('Fingerprint: {fingerprint}', { fingerprint: k.fingerprint });
    select.append(opt);
  }
  if (keyring.mine.some((k) => k.id === before)) select.value = before;
}

function renderSignSelect() {
  const select = $('sign-select');
  const wanted = select.value || localStorage.getItem(SIGN_KEY) || '';
  select.replaceChildren(Object.assign(el('option', '', t("Don't sign")), { value: '' }));
  for (const k of keyring.mine) {
    const opt = el('option', '', k.name);
    opt.value = k.id;
    opt.title = t('Fingerprint: {fingerprint}', { fingerprint: k.fingerprint });
    select.append(opt);
  }
  select.value = keyring.mine.some((k) => k.id === wanted) ? wanted : '';
}

/** Who signed a decrypted file, in a few words, or '' for a file that isn't signed. */
/** Your key or the contact that signed a decrypted file (full key match), or null. */
function signedBy(signer) {
  const people = [...keyring.mine.map((k) => ({ ...k, yours: true })), ...keyring.contacts];
  return people.find((p) => sameSigner({ key: p.publicKey, signingKey: p.signingKey }, signer)) ?? null;
}

function signerNote(item) {
  if (!item.signer) return '';
  const who = signedBy(item.signer);
  if (who) return who.yours ? t('Signed by you ({name})', { name: who.name }) : t('Signed by {name}', { name: who.name });
  return t("Signed by a key you haven't saved ({fingerprint})", { fingerprint: fingerprintOf(item.signer) });
}

function updateKeyCards() {
  const enc = page === 'encrypt';
  const byKey = enc && lockWith === 'key';
  for (const b of document.querySelectorAll('[data-lock]')) b.setAttribute('aria-checked', String(b.dataset.lock === lockWith));
  $('lock-note').textContent = lockWith === 'key'
    ? t("Encrypt for people's public keys (ML-KEM-768 + X25519, quantum-safe). No password to share: only their private keys open the files.")
    : t('Anyone with the password can open the files.');
  $('recipients-card').hidden = !byKey;
  $('sign-card').hidden = !enc;
  const signer = chosenSigner();
  $('sign-pass-wrap').hidden = !signer;
  $('sign-note').textContent = !keyring.mine.length
    ? t('To sign files, create a key on the Keys page.')
    : signer
      ? t('People who have your public key will see that the files came from you, unchanged.')
      : t('Signing shows the people who open the files that they came from you.');
  $('level-wrap').hidden = byKey;
  const { needKey, needPassword } = enc ? { needKey: false, needPassword: !byKey } : needs();
  $('pw-card').hidden = !needPassword;
  $('key-card').hidden = !needKey;
  const noKeys = !keyring.mine.length;
  $('key-select-wrap').hidden = noKeys;
  $('key-pass-wrap').hidden = noKeys;
  $('key-note').textContent = noKeys
    ? message(keyring.error) || t('Some files here were encrypted for a public key, and you have no key yet. Import your key backup on the Keys page.')
    : t('Some files here were encrypted for a public key. Choose your key and enter its passphrase.');
}

// ------------------------------------------------------------------ banner
function showBanner(text, sub, isError) {
  const b = $('banner');
  b.hidden = false;
  b.classList.toggle('error', !!isError);
  setIcon(b.querySelector('.banner-icon'), isError ? 'alert' : 'check');
  const box = $('banner-text');
  box.textContent = text;
  if (sub) box.append(el('span', 'small', sub));
}
function hideBanner() {
  $('banner').hidden = true;
}

// ------------------------------------------------------------------ run
async function run({ passkey = false } = {}) {
  const mode = page;
  const pw = $('pw').value;
  const byKey = mode === 'encrypt' && lockWith === 'key';
  if (passkey ? !passkeyReady() : !ready()) return;
  if (mode === 'encrypt' && !byKey) {
    const issues = policyIssues(pw, $('pw2').value);
    if (issues.length) {
      $('pw-issue').textContent = message(issues[0]);
      $('pw-issue').hidden = false;
      return;
    }
  }
  let todo = todoItems(mode);
  if (!todo.length) return;
  const recipients = byKey ? chosenRecipients().map((k) => k.publicKey) : null;
  const { needKey } = mode === 'decrypt' ? needs() : { needKey: false };
  const myKey = needKey ? chosenKey() : null;
  let key = myKey ? { id: myKey.id, file: myKey.file, passphrase: $('key-pass').value } : null;
  if (key && passkey) {
    // Asked first, while the click still counts as the user's.
    try {
      key = { id: myKey.id, file: myKey.file, passkey: { copy: myKey.passkey, output: await passkeyOutput(myKey.passkey) } };
    } catch (err) {
      if (err.code !== 'cancelled') showBanner(t("Couldn't use the passkey"), `${message(err.message)} ${t('You can type the passphrase instead.')}`, true);
      return;
    }
  }
  const signer = mode === 'encrypt' ? chosenSigner() : null;
  const signKey = signer ? { id: signer.id, file: signer.file, passphrase: $('sign-pass').value } : null;
  const runId = runSeq++;
  // The folder is asked for first, while the click still counts as the user's.
  const folder = folderSaving && $('to-folder').checked ? await pickFolder() : null;
  if (folderSaving && $('to-folder').checked && !folder) return;
  if (mode === 'encrypt' && packing()) {
    const name = safeFilename($('pack-name').value.trim(), 'My files');
    const bundle = packItems(todo, name);
    const list = lists.encrypt;
    const at = list.indexOf(todo[0]);
    for (const item of todo) list.splice(list.indexOf(item), 1);
    list.splice(at, 0, bundle);
    todo = [bundle];
  }
  running = { mode, cancelled: false, jobId: null };
  hideBanner();
  const level = $('level').value;
  const hideName = $('hide-names').checked;
  for (const item of todo) {
    item.status = 'queued';
    item.error = undefined;
  }
  renderList();

  let ok = 0;
  let failed = 0;
  let wrongPassword = 0;
  let wrongMessage = '';
  for (const item of todo) {
    if (running.cancelled) break;
    item.status = 'working';
    item.phase = 'key';
    if (page === mode) updateItem(item);
    const message =
      mode === 'encrypt'
        ? {
            type: 'encrypt',
            password: byKey ? null : pw,
            recipients,
            level,
            hideName,
            signKey,
            run: runId,
            item: item.kind === 'folder' ? { kind: 'folder', name: item.name, entries: item.entries } : { kind: 'file', file: item.file },
          }
        : { type: 'decrypt', password: pw, key, run: runId, file: item.file };
    if (folder) message.folder = folder;
    const job = runJob(message, (p) => {
      item.phase = p.phase;
      item.done = p.done;
      item.total = p.total;
      if (page === mode) updateItem(item);
    });
    running.jobId = job.id;
    try {
      item.result = await job.promise;
      await learnSigningKeys(item.result.signingKeys);
      item.signer = item.result.signer;
      item.status = 'done';
      ok++;
      if (!item.result.saved) saveBlob(item.result.blob, item.result.fileName);
    } catch (err) {
      if (err.code === 'cancelled') {
        item.status = 'queued';
      } else {
        item.status = 'error';
        item.error = message(err.message);
        failed++;
        if (err.code === 'wrong-password') {
          wrongPassword++;
          wrongMessage = message(err.message);
        }
      }
    }
    if (page === mode) updateItem(item);
  }
  const cancelled = running.cancelled;
  running = null;
  if (key || signKey) worker.postMessage({ type: 'forget', run: runId });
  if (page === mode) {
    renderList();
    const where = !ok ? '' : folder ? t('They are in the folder {name}.', { name: folder.name }) : t('Your browser saved the results to your downloads.');
    if (cancelled) {
      const text = mode === 'encrypt'
        ? tn('Stopped. {n} item encrypted.', 'Stopped. {n} items encrypted.', ok)
        : tn('Stopped. {n} item decrypted.', 'Stopped. {n} items decrypted.', ok);
      showBanner(text, where, false);
    }
    else if (failed && wrongPassword === failed && !ok) showBanner(wrongMessage || t('The password is incorrect.'), t('Check it and try again.'), true);
    else if (failed) {
      const text = mode === 'encrypt'
        ? tn('{n} item encrypted, {failed} failed.', '{n} items encrypted, {failed} failed.', ok, { failed })
        : tn('{n} item decrypted, {failed} failed.', '{n} items decrypted, {failed} failed.', ok, { failed });
      showBanner(text, where, true);
    }
    else {
      const text = mode === 'encrypt'
        ? tn('{n} item encrypted', '{n} items encrypted', ok)
        : tn('{n} item decrypted', '{n} items decrypted', ok);
      showBanner(text, where, false);
    }
  }
}

/** Keeps the signing keys of your own keys that the worker learned while unlocking them. */
async function learnSigningKeys(found) {
  if (!found) return;
  const store = await keyStore();
  if (!store) return;
  for (const [id, signingKey] of Object.entries(found)) await store.rememberSigningKey(id, signingKey);
  keyring = await loadKeys();
}

// ------------------------------------------------------------------ offline copy
// The site keeps a copy of itself so it works without a connection. When a newer
// version has been downloaded, offer to switch, but never in the middle of work.
function offerUpdate(apply) {
  $('update-note').hidden = false;
  $('update-reload').onclick = () => {
    if (running || roomsActive()) {
      $('update-text').textContent = t('A new version is ready. Finish what you are doing, then press Reload.');
      return;
    }
    apply();
  };
}

function cancel() {
  if (!running) return;
  running.cancelled = true;
  if (running.jobId) worker.postMessage({ type: 'cancel', id: running.jobId });
}

// ------------------------------------------------------------------ wiring
function init() {
  translatePage();
  hydrateIcons();
  applyTheme();
  systemDark.addEventListener('change', applyTheme);
  $('theme-toggle').addEventListener('click', () => {
    localStorage.setItem(THEME_KEY, currentTheme() === 'dark' ? 'light' : 'dark');
    applyTheme();
  });

  $('language').value = language();
  $('language').addEventListener('change', () => {
    if (running || roomsActive()) {
      $('language').value = language();
      $('language-note').textContent = t('Finish what you are doing, then pick the language again.');
      return;
    }
    saveLanguage($('language').value);
    location.reload();
  });

  for (const b of document.querySelectorAll('.nav-btn')) b.addEventListener('click', () => showPage(b.dataset.page));
  window.addEventListener('hashchange', () => showPage(location.hash.slice(1)));

  for (const id of ['pw', 'pw2']) $(id).addEventListener('input', updatePassword);
  $('key-pass').addEventListener('input', updateRunButton);
  $('key-pass').addEventListener('keydown', (e) => { if (e.key === 'Enter' && !$('run').disabled) run(); });
  $('key-select').addEventListener('change', updateRunButton);
  $('key-passkey').addEventListener('click', () => run({ passkey: true }));
  $('sign-select').addEventListener('change', () => {
    localStorage.setItem(SIGN_KEY, $('sign-select').value);
    updateKeyCards();
    updateRunButton();
  });
  $('sign-pass').addEventListener('input', updateRunButton);
  for (const b of document.querySelectorAll('[data-lock]')) {
    b.addEventListener('click', () => {
      lockWith = b.dataset.lock;
      localStorage.setItem(LOCK_KEY, lockWith);
      updateKeyCards();
      updateRunButton();
    });
  }
  for (const b of document.querySelectorAll('.manage-keys')) b.addEventListener('click', () => showPage('keys'));
  $('pw').addEventListener('keydown', (e) => { if (e.key === 'Enter' && !$('run').disabled) run(); });
  $('pw2').addEventListener('keydown', (e) => { if (e.key === 'Enter' && !$('run').disabled) run(); });
  for (const b of document.querySelectorAll('.eye')) b.addEventListener('click', () => toggleEye(b));
  $('suggest').addEventListener('click', suggestPassword);
  $('pack').addEventListener('change', () => { updateRunButton(); updateSaveCard(); });
  $('to-folder').addEventListener('change', () => { folderChoiceTouched = true; });
  $('level').addEventListener('change', () => {
    $('level-note').textContent =
      $('level').value === 'high'
        ? t('Slower, and needs 256 MB of free memory. Best on computers.')
        : t('Works well on phones and computers.');
  });

  $('add-files').addEventListener('click', (e) => { e.stopPropagation(); $('file-input').click(); });
  $('add-folder').addEventListener('click', (e) => { e.stopPropagation(); $('folder-input').click(); });
  $('file-input').addEventListener('change', async (e) => {
    const files = [...e.target.files];
    e.target.value = '';
    if (page === 'decrypt') await addToDecrypt(files);
    else await handleDropped(files.map((file) => ({ file })));
  });
  $('folder-input').addEventListener('change', (e) => {
    const items = foldersFromInput([...e.target.files]);
    e.target.value = '';
    addItems(lists.encrypt, items);
  });

  const zone = $('dropzone');
  zone.addEventListener('click', (e) => {
    if (e.target.closest('button, input')) return;
    $('file-input').click();
  });
  zone.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('file-input').click(); } });
  let depth = 0;
  zone.addEventListener('dragenter', (e) => { e.preventDefault(); depth++; zone.classList.add('active'); });
  zone.addEventListener('dragleave', () => { if (--depth <= 0) { depth = 0; zone.classList.remove('active'); } });
  zone.addEventListener('dragover', (e) => e.preventDefault());
  zone.addEventListener('drop', async (e) => {
    e.preventDefault();
    depth = 0;
    zone.classList.remove('active');
    if (running) return;
    await handleDropped(await itemsFromDrop(e.dataTransfer));
  });
  // A file dropped anywhere else would make the browser navigate away from the page.
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => e.preventDefault());

  $('clear-list').addEventListener('click', () => { lists[page].length = 0; hideBanner(); renderList(); });
  $('banner-close').addEventListener('click', hideBanner);
  $('run').addEventListener('click', () => run());
  $('cancel').addEventListener('click', cancel);
  window.addEventListener('beforeunload', (e) => { if (running || roomsActive()) { e.preventDefault(); e.returnValue = ''; } });
  initRooms({ human, plural, saveBlob, el });
  if (import.meta.env.PROD) keepOfflineCopy({ onUpdate: offerUpdate });
  initKeys({ el, saveBlob, runJob: (message) => runJob(message, () => {}).promise, onChange: refreshKeys });
  refreshKeys();

  showPage(location.hash.slice(1) || 'encrypt');
}

init();
