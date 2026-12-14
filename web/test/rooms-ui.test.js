// @vitest-environment jsdom
// The Rooms page (src/rooms/ui.js) in a simulated browser: a person on the page
// starts a room, another device joins with the code, and files go both ways.
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { Blob as NodeBlob, File as NodeFile } from 'node:buffer';
import { RoomSession } from '../src/rooms/session.js';

// jsdom's own File has no arrayBuffer(); real browsers' do, like Node's.
const File = NodeFile;

// Run from web/, as npm test does. (jsdom's URL can't turn file: addresses into paths.)
const here = `${process.cwd()}/test/`;
const repo = (p) => `${here}../../${p}`;
const haveRelay = !!process.env.SFE_RELAY_URL || existsSync(repo('relay/node_modules/wrangler'));

const $ = (id) => document.getElementById(id);
const text = (id) => $(id).textContent;
const visible = (id) => {
  for (let e = $(id); e; e = e.parentElement) if (e.hidden) return false;
  return true;
};
async function until(check, what, ms = 20_000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (check()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`timed out waiting for ${what}`);
}

describe.skipIf(!haveRelay)('the Rooms page', () => {
  let relay;
  const saved = [];
  beforeAll(async () => {
    const { startRelay } = await import('../../relay/test/helpers.js');
    relay = await startRelay();
    vi.stubEnv('VITE_SFE_RELAY_URL', relay.url);
    const html = readFileSync(`${here}../app/index.html`, 'utf8');
    document.body.innerHTML = html.slice(html.indexOf('<body'), html.lastIndexOf('</body>')).replace(/^<body[^>]*>/, '');
    $('rooms-page').hidden = false; // main.js shows it when the Rooms tab is picked
    const { initRooms } = await import('../src/rooms/ui.js');
    const el = (tag, cls, t) => {
      const e = document.createElement(tag);
      if (cls) e.className = cls;
      if (t !== undefined) e.textContent = t;
      return e;
    };
    initRooms({
      el,
      human: (n) => `${n} B`,
      plural: (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`,
      saveBlob: (blob, name) => saved.push({ blob, name }),
    });
  }, 120_000);
  afterAll(async () => {
    vi.unstubAllEnvs();
    await relay?.stop();
  });

  it('starts a room, takes a file, sends one back and leaves', async () => {
    expect(visible('room-start')).toBe(true);
    expect(visible('room-off')).toBe(false);

    $('room-host').click();
    await until(() => visible('room-wait') && /^\d+-[a-z]+-[a-z]+$/.test(text('room-code')), 'the room code');
    const code = text('room-code');
    expect($('room-qr').dataset.text).toBe(`${location.origin}${location.pathname}#room=${code}`);

    // The other device: the room engine with no page.
    const other = new RoomSession({ relayUrl: relay.url, app: 'android' });
    const got = [];
    other.on('offer', (o) => other.accept(o.id));
    other.on('file', (f) => got.push(f));
    await other.join(code);
    await until(() => text('room-status-title') === 'Connected', 'Connected');
    expect(visible('room-drop')).toBe(true);
    expect(visible('room-wait')).toBe(false);

    // They send a file; the page asks first.
    const sending = other.send([new File(['hello from the phone'], 'note.txt', { type: 'text/plain' })]);
    await until(() => visible('room-offer'), 'the offer');
    expect(text('room-offer-text')).toContain('1 file');
    expect($('room-offer-list').textContent).toContain('note.txt');
    $('room-accept').click();
    expect(await sending).toBe('sent');
    await until(() => $('room-transfers').textContent.includes('Received'), 'the received file');
    const save = [...$('room-transfers').querySelectorAll('button')].find((b) => b.textContent.includes('Save'));
    save.click();
    expect(saved[0].name).toBe('note.txt');
    const read = await new Promise((r) => {
      const fr = new FileReader();
      fr.onload = () => r(fr.result);
      fr.readAsText(saved[0].blob);
    });
    expect(read).toBe('hello from the phone');

    // The page sends two files back.
    const input = $('room-file-input');
    Object.defineProperty(input, 'files', {
      configurable: true,
      value: [new File(['a'.repeat(1000)], 'a.txt'), new File([new Uint8Array(200_000)], 'b.bin')],
    });
    input.dispatchEvent(new Event('change'));
    expect(text('room-send-label')).toBe('Send 2 files');
    expect($('room-send').disabled).toBe(false);
    $('room-send').click();
    await until(() => $('room-transfers').textContent.includes('Sent'), 'Sent');
    expect(got.map((f) => [f.name, f.size])).toEqual([['a.txt', 1000], ['b.bin', 200_000]]);
    expect(got[1].result.size).toBe(200_000);

    // Leaving tells the other device.
    const left = new Promise((r) => other.on('state', (e) => e.state === 'closed' && r(e.code)));
    $('room-leave').click();
    expect(await left).toBe('peer-left');
    expect(visible('room-start')).toBe(true);
  }, 60_000);

  it('sends a folder and saves a received folder as a .zip with its folders', async () => {
    $('room-host').click();
    await until(() => visible('room-wait') && /^\d+-[a-z]+-[a-z]+$/.test(text('room-code')), 'the room code');
    const other = new RoomSession({ relayUrl: relay.url, app: 'desktop' });
    const got = [];
    other.on('offer', (o) => other.accept(o.id));
    other.on('file', (f) => got.push(f));
    await other.join(text('room-code'));
    await until(() => text('room-status-title') === 'Connected', 'Connected');

    // The page picks a folder.
    const picked = (path, body) => {
      const f = new File([body], path.split('/').pop());
      Object.defineProperty(f, 'webkitRelativePath', { value: path });
      return f;
    };
    const input = $('room-folder-input');
    Object.defineProperty(input, 'files', {
      configurable: true,
      value: [picked('Trip/Day 1/a.jpg', 'aaa'), picked('Trip/notes.txt', 'nn')],
    });
    input.dispatchEvent(new Event('change'));
    expect($('room-queue').textContent).toContain('Trip');
    expect(text('room-send-label')).toBe('Send 2 files');
    $('room-send').click();
    await until(() => $('room-transfers').textContent.includes('Sent'), 'Sent');
    expect(got.map((f) => [f.folders.join('/'), f.name])).toEqual([
      ['Trip/Day 1', 'a.jpg'],
      ['Trip', 'notes.txt'],
    ]);

    // The other device sends a folder back. (Received files are kept as Blobs; jsdom's Blob
    // has no stream(), which the .zip needs, so use Node's, like a real browser's.)
    vi.stubGlobal('Blob', NodeBlob);
    const back = (name, folders, body) => Object.assign(new File([body], name), { folders });
    const sending = other.send([back('x.txt', ['Album'], 'x'), back('y.txt', ['Album', 'Old'], 'y'), back('x.txt', ['Album'], 'z')]);
    await until(() => visible('room-offer'), 'the offer');
    expect($('room-offer-list').textContent).toContain('Album/Old/y.txt');
    $('room-accept').click();
    expect(await sending).toBe('sent');
    await until(() => $('room-transfers').textContent.includes('3 files'), 'the received folder');
    const save = [...$('room-transfers').querySelectorAll('button')].find((b) => b.textContent.includes('Save as .zip'));
    const before = saved.length;
    save.click();
    await until(() => saved.length > before, 'the saved .zip');
    expect(saved.at(-1).name).toBe('Album.zip');
    const { zipEntries } = await import('../src/rooms/ui.js');
    expect(zipEntries([{ name: 'x.txt', folders: ['Album'] }, { name: 'y.txt', folders: ['Album', 'Old'] }, { name: 'x.txt', folders: ['Album'] }, { name: 'n' }]).map((e) => e.name)).toEqual([
      'Album/x.txt',
      'Album/Old/y.txt',
      'Album/x (2).txt',
      'n',
    ]);
    vi.unstubAllGlobals();
    $('room-leave').click();
  }, 60_000);

  it('explains a code that is not right', async () => {
    $('room-code-input').value = '12-guitar-orbitt';
    $('room-join-form').dispatchEvent(new Event('submit', { cancelable: true }));
    expect(visible('room-code-issue')).toBe(true);
    expect(text('room-code-issue')).toContain('orbitt');

    $('room-code-input').value = '9876-guitar-orbit';
    $('room-join-form').dispatchEvent(new Event('submit', { cancelable: true }));
    await until(() => visible('room-banner') && text('room-banner-text').includes('no room'), 'the no-room message');
    expect(visible('room-start')).toBe(true);
  }, 30_000);
});
