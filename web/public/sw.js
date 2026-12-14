// The web app used to live at the site's address, with its offline copy kept by a
// service worker here. It now lives in app/, with its own worker there, and this
// address is the home page, which loads from the network.
//
// Browsers that kept the old worker fetch this file when they check for updates. It
// takes the old worker's place and removes itself. A page of the old app that is still
// open keeps getting its files from the old copy, so nothing breaks under someone's
// work; the app in app/ deletes that copy once it runs.
self.addEventListener('install', () => self.skipWaiting());

self.addEventListener('activate', (event) => {
  event.waitUntil(self.registration.unregister());
});

self.addEventListener('fetch', (event) => {
  // Pages are never answered from the old copy, so the home page always loads fresh.
  if (event.request.method !== 'GET' || event.request.mode === 'navigate') return;
  event.respondWith(caches.match(event.request).then((hit) => hit || fetch(event.request)));
});
