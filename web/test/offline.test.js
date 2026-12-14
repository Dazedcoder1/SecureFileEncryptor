// The offline copy: the service worker built by scripts/offline.mjs and the page side.
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import vm from 'node:vm';
import { afterAll, describe, expect, it } from 'vitest';
import { build } from 'vite';
import { appFiles, cacheName, pageFiles, serviceWorkerSource } from '../scripts/offline.mjs';
import { keepOfflineCopy } from '../src/offline/register.js';

const SITE = 'https://example.github.io/SecureFileEncryptor/';
const FILES = ['index.html', 'assets/index-abc.js', 'assets/worker-def.js', 'assets/index-123.css', 'icon.svg'];

/** Cache Storage kept in memory. */
function fakeCaches() {
  const stores = new Map();
  const open = async (name) => {
    if (!stores.has(name)) stores.set(name, new Map());
    const store = stores.get(name);
    return {
      addAll: async (requests) => {
        for (const r of requests) {
          const response = await globalThis.fetch(r);
          if (!response.ok) throw new TypeError(`bad response for ${r.url}`);
          store.set(r.url, response);
        }
      },
      match: async (url) => store.get(typeof url === 'string' ? url : url.url)?.clone(),
    };
  };
  return {
    stores,
    open,
    keys: async () => [...stores.keys()],
    delete: async (name) => stores.delete(name),
  };
}

/** Runs the service worker source in a stand-in for its global scope. */
function runWorker(source, { online = true } = {}) {
  const listeners = {};
  const caches = fakeCaches();
  const fetched = [];
  const state = { online, skipped: false, claimed: false };
  const fetch = async (req) => {
    const url = typeof req === 'string' ? req : req.url;
    fetched.push(url);
    if (!state.online) throw new TypeError('offline');
    return new Response(`network ${url}`, { status: 200 });
  };
  const self = {
    location: { href: `${SITE}sw.js` },
    addEventListener: (type, fn) => { listeners[type] = fn; },
    skipWaiting: () => { state.skipped = true; },
    clients: { claim: async () => { state.claimed = true; } },
  };
  vm.runInNewContext(source, { self, caches, fetch, Request, Response, URL, Set });
  globalThis.fetch = fetch;
  const lifecycle = async (type, data) => {
    let wait;
    listeners[type]({ data, waitUntil: (p) => { wait = p; } });
    await wait;
  };
  /** What the worker answers for a request, or null when it lets the network handle it. */
  const request = async (url, { method = 'GET', mode = 'no-cors' } = {}) => {
    let answer = null;
    listeners.fetch({ request: { url, method, mode }, respondWith: (p) => { answer = p; } });
    if (!answer) return null;
    return (await answer).text();
  };
  return { caches, fetched, state, lifecycle, request };
}

const realFetch = globalThis.fetch;
afterAll(() => { globalThis.fetch = realFetch; });

describe('service worker', () => {
  const source = serviceWorkerSource(FILES, 'sfe-new');

  it('keeps a copy of every file when installed', async () => {
    const sw = runWorker(source);
    await sw.lifecycle('install');
    const kept = [...sw.caches.stores.get('sfe-new').keys()].sort();
    expect(kept).toEqual([SITE, ...FILES.slice(1).map((f) => SITE + f)].sort());
  });

  it('opens and works with no connection', async () => {
    const sw = runWorker(source);
    await sw.lifecycle('install');
    sw.state.online = false;
    sw.fetched.length = 0;
    expect(await sw.request(SITE, { mode: 'navigate' })).toBe(`network ${SITE}`);
    expect(await sw.request(`${SITE}index.html`)).toBe(`network ${SITE}`);
    expect(await sw.request(`${SITE}?utm=x#room=7-guitar-orbit`, { mode: 'navigate' })).toBe(`network ${SITE}`);
    expect(await sw.request(`${SITE}assets/worker-def.js`)).toBe(`network ${SITE}assets/worker-def.js`);
    expect(sw.fetched).toEqual([]);
  });

  it('never answers or keeps room traffic or anything else', async () => {
    const sw = runWorker(source);
    await sw.lifecycle('install');
    expect(await sw.request('https://sfe-relay.example.workers.dev/room?role=host')).toBeNull();
    expect(await sw.request('https://stun.cloudflare.com/')).toBeNull();
    expect(await sw.request(`${SITE}other.html`, { mode: 'navigate' })).toBeNull();
    expect(await sw.request(`${SITE}assets/index-abc.js`, { method: 'POST' })).toBeNull();
    expect(await sw.request('https://example.github.io/elsewhere/')).toBeNull();
    expect(sw.caches.stores.get('sfe-new').size).toBe(FILES.length);
  });

  it('removes older copies only when it takes over', async () => {
    const sw = runWorker(source);
    await sw.caches.open('sfe-old');
    await sw.caches.open('someone-else');
    await sw.lifecycle('install');
    expect(await sw.caches.keys()).toContain('sfe-old');
    await sw.lifecycle('activate');
    expect((await sw.caches.keys()).sort()).toEqual(['sfe-new', 'someone-else']);
    expect(sw.state.claimed).toBe(true);
  });

  it('waits for the page before switching versions', async () => {
    const sw = runWorker(source);
    await sw.lifecycle('install');
    expect(sw.state.skipped).toBe(false);
    await sw.lifecycle('message', { type: 'something else' });
    expect(sw.state.skipped).toBe(false);
    await sw.lifecycle('message', { type: 'skip-waiting' });
    expect(sw.state.skipped).toBe(true);
  });

  it('gets a new cache name whenever a file changes', () => {
    const a = cacheName(new Map([['a.js', 'one'], ['b.css', 'two']]));
    expect(a).toMatch(/^sfe-[0-9a-f]{16}$/);
    expect(cacheName(new Map([['b.css', 'two'], ['a.js', 'one']]))).toBe(a);
    expect(cacheName(new Map([['a.js', 'one!'], ['b.css', 'two']]))).not.toBe(a);
    expect(cacheName(new Map([['a.js', 'one']]))).not.toBe(a);
  });
});

/** A stand-in for navigator.serviceWorker and its registration. */
function fakeContainer({ controlled = true, waiting = false } = {}) {
  const events = {};
  const regEvents = {};
  const posted = [];
  const worker = (state) => {
    const ev = {};
    return {
      state,
      postMessage: (m) => posted.push(m),
      addEventListener: (t, f) => { ev[t] = f; },
      set: function (s) { this.state = s; ev.statechange?.(); },
    };
  };
  const registration = {
    waiting: waiting ? worker('installed') : null,
    installing: null,
    addEventListener: (t, f) => { regEvents[t] = f; },
  };
  return {
    posted,
    registration,
    container: {
      controller: controlled ? {} : null,
      addEventListener: (t, f) => { events[t] = f; },
      register: async () => registration,
    },
    newVersion() {
      const w = worker('installing');
      registration.installing = w;
      regEvents.updatefound();
      registration.waiting = w;
      w.set('installed');
    },
    controllerChange: () => events.controllerchange(),
  };
}

describe('update notice', () => {
  it('says nothing on the first visit', async () => {
    const f = fakeContainer({ controlled: false });
    const offers = [];
    let reloads = 0;
    await keepOfflineCopy({ serviceWorker: f.container, onUpdate: (apply) => offers.push(apply), reload: () => reloads++ });
    f.newVersion();
    f.controllerChange();
    expect(offers).toEqual([]);
    expect(reloads).toBe(0);
  });

  it('offers a new version and switches only when asked', async () => {
    const f = fakeContainer();
    const offers = [];
    let reloads = 0;
    await keepOfflineCopy({ serviceWorker: f.container, onUpdate: (apply) => offers.push(apply), reload: () => reloads++ });
    expect(offers).toHaveLength(0);
    f.newVersion();
    expect(offers).toHaveLength(1);
    expect(f.posted).toEqual([]);
    offers[0]();
    expect(f.posted).toEqual([{ type: 'skip-waiting' }]);
    f.controllerChange();
    expect(reloads).toBe(1);
  });

  it('offers a version that was already waiting when the page opened', async () => {
    const f = fakeContainer({ waiting: true });
    const offers = [];
    await keepOfflineCopy({ serviceWorker: f.container, onUpdate: (apply) => offers.push(apply) });
    expect(offers).toHaveLength(1);
  });

  it('carries on without an offline copy where the browser refuses one', async () => {
    const container = { addEventListener: () => {}, register: async () => { throw new Error('denied'); } };
    expect(await keepOfflineCopy({ serviceWorker: container, onUpdate: () => {} })).toBeNull();
    expect(await keepOfflineCopy({ serviceWorker: undefined, onUpdate: () => {} })).toBeNull();
  });
});

describe('which files are kept offline', () => {
  it('reads the files a page points to', () => {
    const html = '<link href="../icon.svg"><img src="./a.png" srcset="../x.png 1x, ../y%20z.png 2x"><a href="#top"></a><a href="https://example.com/b.js"></a>';
    expect([...pageFiles(html, 'app/')].sort()).toEqual(['app/a.png', 'icon.svg', 'x.png', 'y z.png']);
  });

  it("keeps the app's files, relative to app/, and leaves out the home page's", () => {
    const contents = new Map([
      ['index.html', '<script src="./go.js"></script><link href="./icon.svg"><img src="./assets/shot.png"><a href="./privacy.html"></a>'],
      ['app/index.html', '<link href="../icon.svg"><a href="../privacy.html"></a>'],
      ['assets/app-1.js', 'x'],
      ['assets/shot.png', 'png'],
      ['go.js', 'go'],
      ['sw.js', 'old'],
      ['icon.svg', 'svg'],
      ['privacy.html', 'p'],
    ]);
    expect([...appFiles(contents).keys()].sort()).toEqual(['../assets/app-1.js', '../icon.svg', '../privacy.html', 'index.html']);
  });
});

describe('built site', () => {
  const out = mkdtempSync(join(tmpdir(), 'sfe-web-'));
  afterAll(() => rmSync(out, { recursive: true, force: true }));

  it("lists every file of the app in the app's service worker, and keeps the pages locked down", async () => {
    await build({ root: join(import.meta.dirname, '..'), logLevel: 'silent', build: { outDir: out, emptyOutDir: true } });
    const walk = (dir) =>
      readdirSync(dir).flatMap((n) => (statSync(join(dir, n)).isDirectory() ? walk(join(dir, n)) : [join(dir, n)]));
    const built = walk(out).map((p) => relative(out, p).split(sep).join('/'));
    const sw = readFileSync(join(out, 'app', 'sw.js'), 'utf8');
    const files = JSON.parse(sw.match(/const FILES = (\[.*\]);/)[1]);
    const home = readFileSync(join(out, 'index.html'), 'utf8');
    const homeOnly = built.filter((p) => p === 'index.html' || p === 'go.js' || /\.png$/.test(p) || /^assets\/home-/.test(p));
    expect(homeOnly.filter((p) => p.endsWith('.png')).length).toBeGreaterThan(0);
    const expected = built
      .filter((p) => !homeOnly.includes(p) && p !== 'sw.js' && p !== 'app/sw.js')
      .map((p) => (p === 'app/index.html' ? '' : `../${p}`));
    expect(files.sort()).toEqual(expected.sort());
    expect(sw).toMatch(/const CACHE = "sfe-[0-9a-f]{16}";/);
    const app = readFileSync(join(out, 'app', 'index.html'), 'utf8');
    expect(app).toContain("worker-src 'self'");
    expect(app).toContain("default-src 'self'");
    expect(home).toContain("connect-src 'none'");
    expect(home).not.toContain('%SFE_');
    // The old address keeps a worker that only retires the old offline copy.
    expect(readFileSync(join(out, 'sw.js'), 'utf8')).toContain('unregister()');
    // The web app is installed from app/ and stays the same app as before it moved.
    const manifest = JSON.parse(readFileSync(join(out, 'manifest.webmanifest'), 'utf8'));
    expect(manifest).toMatchObject({ id: '/SecureFileEncryptor/', start_url: './app/', scope: './app/' });
  }, 60_000);
});
