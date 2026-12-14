// Service worker: keeps a copy of the site on the device so it opens and works
// without a connection. scripts/offline.mjs fills in CACHE and FILES at build time.
//
// - Only the site's own files are answered from the copy. Everything else, including
//   all room traffic, goes to the network untouched and is never stored.
// - A new version is downloaded in the background and waits. The page offers to
//   switch to it, so nothing changes in the middle of someone's work.
const CACHE = __CACHE__;
const FILES = __FILES__;
const PREFIX = 'sfe-';

const scope = new URL('./', self.location.href).href;
const urls = FILES.map((file) => new URL(file, scope).href);
const known = new Set(urls);

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(urls.map((url) => new Request(url, { cache: 'reload' })))),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    (async () => {
      for (const key of await caches.keys()) {
        if (key.startsWith(PREFIX) && key !== CACHE) await caches.delete(key);
      }
      await self.clients.claim();
    })(),
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'skip-waiting') self.skipWaiting();
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  let key = url.origin + url.pathname;
  if (key === scope + 'index.html') key = scope;
  if (!known.has(key)) return;
  event.respondWith(
    caches
      .open(CACHE)
      .then((cache) => cache.match(key))
      .then((hit) => hit || fetch(request)),
  );
});
