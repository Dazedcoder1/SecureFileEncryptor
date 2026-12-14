// The Rooms page: start or join a room, then send and receive files.
import { downloadZip } from 'client-zip';
import { hydrateIcons, icon } from '../icons.js';
import { RoomSession } from './session.js';
import { completions, normalizeCode, parseCode } from './code.js';
import { drawQr, roomLink } from '../qr.js';
import { canScan, scan } from '../scan.js';
import { message, t, tn } from '../i18n.js';

export const RELAY_URL = (import.meta.env?.VITE_SFE_RELAY_URL || '').trim();
const ICE_SERVERS = [{ urls: 'stun:stun.cloudflare.com:3478' }];
const DIRECT_KEY = 'sfe-room-direct';
const folderPicker = typeof document !== 'undefined' && 'webkitdirectory' in document.createElement('input') && !/iPhone|iPad|iPod/.test(navigator.userAgent);
const listNames = (names) =>
  names.length > 3 ? t('{names} and {n} more', { names: names.slice(0, 3).join(', '), n: names.length - 3 }) : names.join(', ');

const $ = (id) => document.getElementById(id);
let h; // helpers from main.js
let session = null;
let queue = []; // picked to send: { file } or { folder, files, size }
let transfers = []; // rows shown in the FILES list
let received = []; // { name, folders, blob }
let sending = null; // offer id while sending
let pendingOffer = null;
let wakeLock = null;
let rowSeq = 1;
let lastPaint = 0;

export function roomsActive() {
  return !!session && session.state !== 'closed' && session.state !== 'idle';
}

/** This page's address, so links and QR codes from a copy hosted elsewhere point back to it. */
const siteAddress = () => `${location.origin}${location.pathname}`;

/** Called when the Rooms page is shown; code comes from a shared link. */
export function showRooms(code) {
  if (code && !roomsActive()) {
    $('room-code-input').value = normalizeCode(code);
    setTimeout(() => $('room-join').focus(), 0);
  }
  render();
}

// Messages from the room session are English; message() translates them.
function banner(text) {
  $('room-banner').hidden = !text;
  $('room-banner-text').textContent = message(text || '');
}

async function holdWakeLock(on) {
  try {
    if (on && !wakeLock && 'wakeLock' in navigator) wakeLock = await navigator.wakeLock.request('screen');
    if (!on && wakeLock) {
      await wakeLock.release();
      wakeLock = null;
    }
  } catch {
    /* not allowed; the transfer still works while the page is open */
  }
}

// ---------------------------------------------------------------- session

function newSession() {
  const direct = localStorage.getItem(DIRECT_KEY) !== 'off' && 'RTCPeerConnection' in window;
  const s = new RoomSession({
    relayUrl: RELAY_URL,
    RTCPeerConnection: direct ? window.RTCPeerConnection : null,
    iceServers: ICE_SERVERS,
    app: 'web',
  });
  s.on('state', (e) => {
    if (s !== session) return;
    if (e.state === 'closed') {
      if (e.message) banner(e.message);
      sending = null;
      pendingOffer = null;
      for (const x of transfers) if (x.status === 'working' || x.status === 'waiting') x.status = 'stopped';
      holdWakeLock(false);
    }
    if (e.state === 'connected') holdWakeLock(true);
    render();
  });
  s.on('offer', (o) => {
    pendingOffer = o;
    render();
  });
  s.on('progress', (p) => {
    const row = transfers.find((x) => x.offer === p.id && x.dir === p.dir && x.status !== 'done');
    if (row && p.phase !== 'offered') {
      row.done = p.done;
      row.total = p.total;
      if (p.phase === 'sending' || p.phase === 'receiving') row.status = 'working';
    }
    const now = performance.now();
    if (now - lastPaint > 120 || p.phase === 'done') {
      lastPaint = now;
      renderTransfers();
    }
  });
  s.on('file', (f) => {
    const folders = f.folders ?? [];
    const item = { name: f.name, folders, blob: f.result };
    received.push(item);
    if (folders.length) {
      // A folder shows as one row, saved as a .zip with its folders inside.
      let row = transfers.find((x) => x.offer === f.id && x.dir === 'in' && x.folder === folders[0]);
      if (!row) {
        row = { id: rowSeq++, dir: 'in', offer: f.id, folder: folders[0], name: folders[0], size: 0, status: 'done', items: [] };
        transfers.unshift(row);
      }
      row.items.push(item);
      row.size += f.size;
    } else {
      transfers.unshift({ id: rowSeq++, dir: 'in', name: f.name, size: f.size, status: 'done', blob: f.result });
    }
    renderTransfers();
  });
  // Same words as the desktop app: the file was not kept, the rest of the transfer went on.
  s.on('changed', (c) => banner(
      tn('{names} changed since last time. Send it again.', '{names} changed since last time. Send them again.', c.names.length, {
        names: listNames(c.names),
      }),
    ));
  s.on('received', (r) => {
    transfers = transfers.filter((x) => !(x.dir === 'in' && x.offer === r.id && x.summary));
    renderTransfers();
  });
  s.on('cancelled', (c) => {
    for (const x of transfers) if (x.offer === c.id && x.dir === c.dir && x.status !== 'done') x.status = 'stopped';
    if (c.dir === 'in') banner(t('The other device stopped sending.'));
    renderTransfers();
  });
  return s;
}

async function startRoom() {
  banner('');
  resetLists();
  session = newSession();
  render();
  try {
    await session.host();
  } catch (e) {
    banner(e.message);
  }
  render();
}

async function joinRoom(e) {
  e?.preventDefault();
  const parsed = parseCode($('room-code-input').value);
  const issue = $('room-code-issue');
  issue.hidden = !parsed.error;
  issue.textContent = message(parsed.error || '');
  if (parsed.error) return;
  banner('');
  resetLists();
  session = newSession();
  render();
  try {
    await session.join(parsed.code);
    $('room-code-input').value = '';
  } catch (err) {
    banner(err.message);
  }
  render();
}

function leave() {
  if (!session) return;
  if ((sending || transfers.some((x) => x.status === 'working')) && !confirm(t('Leave the room? Files still on their way will stop.'))) return;
  session.close();
  session = null;
  render();
}

function resetLists() {
  queue = [];
  transfers = [];
  received = [];
  sending = null;
  pendingOffer = null;
}

// ---------------------------------------------------------------- sending

const sameFile = (a, b) => a.name === b.name && a.size === b.size && a.lastModified === b.lastModified;

function addFiles(files) {
  const fresh = files.filter((f) => f.size >= 0 && !queue.some((q) => q.file && sameFile(q.file, f)));
  queue.push(...fresh.map((file) => ({ file })));
  renderQueue();
}

/** A picked or dropped folder: its files, each knowing the folders it sits in (from the top folder down). */
function addFolder(name, entries) {
  const files = entries.map(({ path, file }) => {
    file.folders = [name, ...path.split('/').slice(0, -1)];
    return file;
  });
  if (!files.length) {
    banner(t('{name} has no files to send.', { name }));
    return;
  }
  queue = queue.filter((q) => q.folder !== name);
  queue.push({ folder: name, files, size: files.reduce((n, f) => n + f.size, 0) });
  renderQueue();
}

/** Files from <input webkitdirectory>, grouped by top folder. */
function addFoldersFromInput(fileList) {
  const groups = new Map();
  for (const file of fileList) {
    const parts = (file.webkitRelativePath || file.name).split('/');
    const top = parts.shift();
    if (!groups.has(top)) groups.set(top, []);
    groups.get(top).push({ path: parts.join('/') || file.name, file });
  }
  for (const [name, entries] of groups) addFolder(name, entries);
}

const readEntries = (reader) => new Promise((res, rej) => reader.readEntries(res, rej));
const entryFile = (entry) => new Promise((res, rej) => entry.file(res, rej));

async function walkDirectory(dirEntry) {
  const files = [];
  async function walk(dir, prefix) {
    const reader = dir.createReader();
    for (;;) {
      const batch = await readEntries(reader);
      if (!batch.length) break;
      for (const entry of batch) {
        const path = prefix ? `${prefix}/${entry.name}` : entry.name;
        if (entry.isDirectory) await walk(entry, path);
        else if (entry.isFile) files.push({ path, file: await entryFile(entry) });
      }
    }
  }
  await walk(dirEntry, '');
  return files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

async function addDropped(dataTransfer) {
  const entries = [...(dataTransfer?.items ?? [])].filter((i) => i.kind === 'file').map((i) => i.webkitGetAsEntry?.() ?? null);
  if (entries.length && entries.every(Boolean)) {
    const loose = [];
    for (const entry of entries) {
      if (entry.isDirectory) addFolder(entry.name, await walkDirectory(entry));
      else loose.push(await entryFile(entry));
    }
    addFiles(loose);
  } else {
    addFiles([...(dataTransfer?.files ?? [])].filter((f) => f.size > 0 || f.type));
  }
}

const queuedFiles = (items) => items.flatMap((q) => (q.folder ? q.files : [q.file]));

async function send() {
  if (!session || session.state !== 'connected' || !queue.length || sending) return;
  const picked = queue;
  const files = queuedFiles(picked);
  queue = [];
  const total = files.reduce((n, f) => n + f.size, 0);
  const row = {
    id: rowSeq++,
    dir: 'out',
    name: picked.length === 1 ? (picked[0].folder ?? picked[0].file.name) : h.plural(files.length, 'file'),
    size: total,
    status: 'waiting',
    done: 0,
    total,
  };
  transfers.unshift(row);
  renderQueue();
  renderTransfers();
  const offerId = session.offerSeq + 1;
  row.offer = offerId;
  sending = offerId;
  render();
  let result;
  try {
    result = await session.send(files);
  } catch (e) {
    result = 'error';
    banner(e.message);
  }
  row.status = result === 'sent' ? 'done' : result === 'declined' ? 'declined' : 'stopped';
  sending = null;
  if (result === 'error') {
    // Nothing went: put the picks back, so the person can change them.
    transfers = transfers.filter((x) => x !== row);
    queue = [...picked, ...queue];
  }
  render();
}

function stopSending() {
  if (sending && session) session.cancel(sending);
}

// ---------------------------------------------------------------- receiving

function acceptOffer() {
  if (!pendingOffer || !session) return;
  const o = pendingOffer;
  pendingOffer = null;
  transfers.unshift({
    id: rowSeq++,
    dir: 'in',
    offer: o.id,
    summary: true,
    name: o.files.length === 1 ? o.files[0].name : h.plural(o.files.length, 'file'),
    size: o.total,
    status: 'working',
    done: 0,
    total: o.total,
  });
  session.accept(o.id);
  render();
}

function declineOffer() {
  if (!pendingOffer || !session) return;
  session.decline(pendingOffer.id);
  pendingOffer = null;
  render();
}

/** A .zip of received files, with their folders. Names that clash get " (2)", " (3)"… */
export function zipEntries(items) {
  const seen = new Set();
  return items.map(({ name, folders = [], blob }) => {
    const path = [...folders, name].join('/');
    let n = path;
    for (let i = 2; seen.has(n.toLowerCase()); i++) n = path.replace(/(\.[^./]*)?$/, ` (${i})$1`);
    seen.add(n.toLowerCase());
    return { name: n, input: blob, lastModified: new Date() };
  });
}

async function saveZip(items, name) {
  if (!items.length) return;
  const blob = await downloadZip(zipEntries(items)).blob();
  h.saveBlob(blob, name);
}

const saveAll = () => saveZip(received, 'Received files.zip');

// ---------------------------------------------------------------- drawing

function render() {
  const off = !RELAY_URL;
  const state = session?.state ?? 'idle';
  const live = ['opening', 'connecting', 'verifying', 'linking', 'connected'].includes(state);
  $('room-off').hidden = !off;
  $('room-start').hidden = off || (state !== 'idle' && state !== 'closed');
  $('room-wait').hidden = off || state !== 'waiting';
  $('room-live').hidden = off || !(live || (state === 'closed' && transfers.length));
  if (state === 'waiting' && $('room-code').textContent !== session.code) {
    $('room-code').textContent = session.code;
    drawQr($('room-qr'), roomLink(session.code, siteAddress()));
  }

  const connected = state === 'connected';
  $('room-dot').classList.toggle('on', connected && !session.away);
  $('room-leave').hidden = state === 'closed';
  let title = t('Connecting…');
  let sub = t('Checking the code with the other device.');
  if (state === 'opening') {
    title = t('Opening a room…');
    sub = t('Reaching the room server.');
  }
  if (state === 'connecting') sub = t('Reaching the room server.');
  if (state === 'verifying' && session?.slow) {
    sub =
      session.role === 'guest'
        ? t('Waiting for the device that made the room. Its room page needs to be open on screen.')
        : t('Waiting for the other device to answer.');
  }
  if (state === 'linking') sub = t('Trying a direct connection…');
  if (connected) {
    title = t('Connected');
    sub =
      session.transport === 'direct'
        ? t('Direct connection to the other device.')
        : t('Through the room server, end-to-end encrypted.');
    if (session.away === 'self') {
      title = t('Reconnecting…');
      sub = t('This device lost its connection to the room. Getting back in, and nothing sent so far is lost.');
    } else if (session.away === 'peer') {
      title = t('Waiting for the other device…');
      sub = t('It stepped away, for example to pick a file. The room stays open for a few minutes until it comes back.');
    }
  }
  if (state === 'closed') {
    title = t('Room closed');
    sub = t('Files you received are still here to save.');
  }
  $('room-status-title').textContent = title;
  $('room-status-sub').textContent = sub;

  $('room-drop').hidden = !connected;
  $('room-send').closest('.col-side').hidden = !connected;
  const offer = connected ? pendingOffer : null;
  $('room-offer').hidden = !offer;
  if (offer) {
    $('room-offer-text').textContent = t('The other device wants to send you {count} ({size}).', { count: h.plural(offer.files.length, 'file'), size: h.human(offer.total) });
    const ul = $('room-offer-list');
    ul.replaceChildren(...offer.files.slice(0, 50).map((f) => fileRow([...(f.folders ?? []), f.name].join('/'), h.human(f.size), 'file')));
    if (offer.files.length > 50) ul.append(h.el('li', 'small', t('and {n} more', { n: offer.files.length - 50 })));
  }
  renderQueue();
  renderTransfers();
}

function fileRow(name, sub, iconName, actions) {
  const li = h.el('li', 'item');
  const box = h.el('div', 'item-icon');
  box.append(icon(iconName));
  const body = h.el('div', 'item-body');
  body.append(h.el('div', 'item-name', name), h.el('div', 'item-sub', sub));
  li.append(box, body);
  if (actions) li.append(actions);
  return li;
}

function renderQueue() {
  const ul = $('room-queue');
  ul.replaceChildren(
    ...queue.map((q, i) => {
      const name = q.folder ?? q.file.name;
      const actions = h.el('div', 'item-actions');
      const rm = h.el('button', 'icon-btn');
      rm.setAttribute('aria-label', t('Remove {name}', { name }));
      rm.append(icon('x'));
      rm.addEventListener('click', () => {
        queue.splice(i, 1);
        renderQueue();
      });
      actions.append(rm);
      return q.folder
        ? fileRow(name, `${h.plural(q.files.length, 'file')} · ${h.human(q.size)}`, 'folder', actions)
        : fileRow(name, h.human(q.file.size), 'file', actions);
    }),
  );
  const connected = session?.state === 'connected';
  const count = queuedFiles(queue).length;
  $('room-send').disabled = !connected || !queue.length || !!sending;
  $('room-send-label').textContent = count > 1 ? t('Send {n} files', { n: count.toLocaleString('en') }) : t('Send');
  $('room-send').hidden = !!sending;
  $('room-stop').hidden = !sending;
}

function transferSub(x) {
  const pct = x.total ? Math.floor((x.done / x.total) * 100) : 0;
  const out = x.dir === 'out';
  switch (x.status) {
    case 'waiting':
      return t('Waiting for the other device to accept…');
    case 'working':
      return out
        ? t('Sending… {pct}% of {size}', { pct, size: h.human(x.total) })
        : t('Receiving… {pct}% of {size}', { pct, size: h.human(x.total) });
    case 'done':
      return out ? t('Sent · {size}', { size: h.human(x.size) }) : t('Received · {size}', { size: h.human(x.size) });
    case 'declined':
      return t('The other device said no.');
    default:
      return t('Stopped');
  }
}

function renderTransfers() {
  const ul = $('room-transfers');
  $('room-transfers-head').hidden = !transfers.length;
  $('room-save-all').hidden = received.length < 2;
  ul.replaceChildren(
    ...transfers.map((x) => {
      let actions = null;
      if (x.dir === 'in' && x.status === 'done' && (x.blob || x.items)) {
        actions = h.el('div', 'item-actions');
        const dl = h.el('button', 'btn small-btn');
        dl.append(icon('download'), document.createTextNode(x.items ? t('Save as .zip') : t('Save')));
        dl.addEventListener('click', () => (x.items ? saveZip(x.items, `${x.name}.zip`) : h.saveBlob(x.blob, x.name)));
        actions.append(dl);
      }
      if (x.dir === 'in' && x.summary && x.status === 'working') {
        actions = h.el('div', 'item-actions');
        const stop = h.el('button', 'icon-btn');
        stop.setAttribute('aria-label', t('Stop receiving'));
        stop.append(icon('x'));
        stop.addEventListener('click', () => session?.cancel(x.offer));
        actions.append(stop);
      }
      const sub = x.items && x.status === 'done' ? t('Received · {count} · {size}', { count: h.plural(x.items.length, 'file'), size: h.human(x.size) }) : transferSub(x);
      const li = fileRow(x.name, sub, x.dir === 'out' ? 'send' : x.items ? 'folder' : 'download', actions);
      li.classList.toggle('done', x.status === 'done');
      li.classList.toggle('error', x.status === 'declined' || x.status === 'stopped');
      if (x.status === 'working' || x.status === 'waiting') {
        const bar = h.el('div', `item-progress${x.status === 'waiting' ? ' indeterminate' : ''}`);
        const fill = h.el('div');
        if (x.status === 'working' && x.total) fill.style.width = `${(x.done / x.total) * 100}%`;
        bar.append(fill);
        li.querySelector('.item-body').append(bar);
      }
      return li;
    }),
  );
}

// ---------------------------------------------------------------- wiring

async function copy(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    const label = btn.lastChild.textContent;
    btn.lastChild.textContent = t('Copied');
    setTimeout(() => (btn.lastChild.textContent = label), 1500);
  } catch {
    /* clipboard not allowed: the code is on screen */
  }
}

export function initRooms(helpers) {
  h = helpers;
  hydrateIcons($('rooms-page'));
  const direct = $('room-direct');
  direct.checked = localStorage.getItem(DIRECT_KEY) !== 'off';
  direct.disabled = !('RTCPeerConnection' in window);
  direct.addEventListener('change', () => localStorage.setItem(DIRECT_KEY, direct.checked ? 'on' : 'off'));

  // Picking a file or switching apps can hide this page and drop its connection.
  // When it is shown again, check the room connection and keep the screen awake.
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState !== 'visible' || !session) return;
    session.checkConnection();
    if (session.state === 'connected') {
      wakeLock = null; // the browser let go of it when the page was hidden
      holdWakeLock(true);
    }
  });

  $('room-host').addEventListener('click', startRoom);
  $('room-join-form').addEventListener('submit', joinRoom);
  $('room-scan').hidden = !canScan();
  $('room-scan').addEventListener('click', async () => {
    const found = await scan('room', t('Scan a room code'));
    if (!found) return;
    $('room-code-input').value = found.value;
    $('room-join-form').requestSubmit();
  });
  const input = $('room-code-input');
  input.addEventListener('input', () => {
    $('room-code-issue').hidden = true;
    const last = normalizeCode(input.value).split('-');
    const stem = last.slice(0, -1).join('-');
    const list = last.length > 1 ? completions(last[last.length - 1]).map((w) => `${stem}-${w}`) : [];
    $('room-words').replaceChildren(...list.map((v) => Object.assign(document.createElement('option'), { value: v })));
  });
  $('room-cancel-wait').addEventListener('click', leave);
  $('room-leave').addEventListener('click', leave);
  $('room-banner-close').addEventListener('click', () => banner(''));
  $('room-copy-code').addEventListener('click', (e) => copy(session?.code ?? '', e.currentTarget));
  $('room-copy-link').addEventListener('click', (e) => copy(roomLink(session?.code ?? '', siteAddress()), e.currentTarget));
  $('room-accept').addEventListener('click', acceptOffer);
  $('room-decline').addEventListener('click', declineOffer);
  $('room-send').addEventListener('click', send);
  $('room-stop').addEventListener('click', stopSending);
  $('room-save-all').addEventListener('click', saveAll);

  $('room-add').addEventListener('click', (e) => {
    e.stopPropagation();
    $('room-file-input').click();
  });
  $('room-file-input').addEventListener('change', (e) => {
    addFiles([...e.target.files]);
    e.target.value = '';
  });
  $('room-add-folder').hidden = !folderPicker;
  $('room-add-folder').addEventListener('click', (e) => {
    e.stopPropagation();
    $('room-folder-input').click();
  });
  $('room-folder-input').addEventListener('change', (e) => {
    addFoldersFromInput([...e.target.files]);
    e.target.value = '';
  });
  const zone = $('room-drop');
  zone.addEventListener('click', (e) => {
    if (!e.target.closest('button, input')) $('room-file-input').click();
  });
  zone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      $('room-file-input').click();
    }
  });
  let depth = 0;
  zone.addEventListener('dragenter', (e) => {
    e.preventDefault();
    depth++;
    zone.classList.add('active');
  });
  zone.addEventListener('dragleave', () => {
    if (--depth <= 0) {
      depth = 0;
      zone.classList.remove('active');
    }
  });
  zone.addEventListener('dragover', (e) => e.preventDefault());
  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    depth = 0;
    zone.classList.remove('active');
    addDropped(e.dataTransfer).catch(() => banner(t('Could not read what was dropped. Try Add files or Add folder.')));
  });
  render();
}
