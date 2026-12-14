// Page side of the offline copy: registers the service worker and tells the page
// when a new version of the site is ready, so the switch happens when the user says.

/**
 * @param {object} opts
 * @param {(apply: () => void) => void} opts.onUpdate called when a new version waits; apply() switches to it
 * @param {ServiceWorkerContainer} [opts.serviceWorker]
 * @param {string} [opts.url]
 * @param {() => void} [opts.reload]
 * @returns {Promise<ServiceWorkerRegistration|null>}
 */
export async function keepOfflineCopy({
  onUpdate,
  serviceWorker = globalThis.navigator?.serviceWorker,
  url = './sw.js',
  reload = () => globalThis.location.reload(),
}) {
  if (!serviceWorker) return null;
  let asked = false;
  serviceWorker.addEventListener('controllerchange', () => {
    // The first visit also gets a controller; only reload when the user asked for it.
    if (asked) reload();
  });
  let registration;
  try {
    registration = await serviceWorker.register(url);
  } catch {
    return null; // Private windows and some browsers refuse; the site still works online.
  }
  const apply = () => {
    asked = true;
    registration.waiting?.postMessage({ type: 'skip-waiting' });
  };
  // A waiting worker is a new version only if an older one already controls this page.
  const check = () => {
    if (registration.waiting && serviceWorker.controller) onUpdate(apply);
  };
  check();
  registration.addEventListener('updatefound', () => {
    const next = registration.installing;
    next?.addEventListener('statechange', () => {
      if (next.state === 'installed') check();
    });
  });
  return registration;
}
