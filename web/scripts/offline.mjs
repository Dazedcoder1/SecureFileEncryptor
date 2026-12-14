// Build step for the offline copy: writes app/sw.js, next to the web app's page, with the
// list of every file the app needs and a cache name that changes whenever any of them does.
// The home page (index.html) and the files only it uses, like the screenshots, are left
// out: they aren't needed to encrypt or decrypt without a connection.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const TEMPLATE = new URL('../src/offline/sw.js', import.meta.url);

/** The service worker's source for these files (paths relative to the site's folder). */
export function serviceWorkerSource(files, cache) {
  const list = files.map((f) => (f === 'index.html' ? '' : f)).sort();
  return readFileSync(TEMPLATE, 'utf8')
    .replace('__CACHE__', JSON.stringify(cache))
    .replace('__FILES__', JSON.stringify(list));
}

/** A cache name from the files' names and contents. */
export function cacheName(contents) {
  const hash = createHash('sha256');
  for (const [name, data] of [...contents].sort(([a], [b]) => (a < b ? -1 : 1))) {
    hash.update(name).update('\0').update(data).update('\0');
  }
  return `sfe-${hash.digest('hex').slice(0, 16)}`;
}

function walk(dir, base = dir, out = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, base, out);
    else out.push(relative(base, full).split(sep).join('/'));
  }
  return out;
}

/** Files a built page points to (src, href, srcset), as paths from the site's folder. */
export function pageFiles(html, folder = '') {
  const out = new Set();
  const base = new URL(folder, 'https://site.invalid/');
  for (const m of html.matchAll(/\s(?:src|href|srcset)="([^"]+)"/g)) {
    for (const part of m[1].split(',')) {
      const ref = part.trim().split(/\s+/)[0];
      if (!ref || ref.startsWith('#') || /^[a-z][a-z0-9+.-]*:/i.test(ref)) continue;
      const url = new URL(ref, base);
      if (url.origin === base.origin) out.add(decodeURIComponent(url.pathname.slice(1)));
    }
  }
  return out;
}

/** The files to keep offline, as paths from app/ (the app's page is 'index.html'). */
export function appFiles(contents) {
  const text = (name) => (contents.has(name) ? String(contents.get(name)) : '');
  const app = pageFiles(text('app/index.html'), 'app/');
  const homeOnly = [...pageFiles(text('index.html'))].filter((f) => !app.has(f));
  const skip = new Set(['index.html', 'sw.js', 'app/sw.js', ...homeOnly]);
  const kept = new Map([...contents].filter(([name]) => !skip.has(name)));
  const fromApp = (name) => (name === 'app/index.html' ? 'index.html' : name.startsWith('app/') ? name.slice(4) : `../${name}`);
  return new Map([...kept].map(([name, data]) => [fromApp(name), data]));
}

export function offlinePlugin() {
  let publicDir = '';
  return {
    name: 'sfe-offline',
    apply: 'build',
    configResolved(config) {
      publicDir = config.publicDir;
    },
    writeBundle(options, bundle) {
      const contents = new Map();
      for (const [name, item] of Object.entries(bundle)) {
        if (name.endsWith('.map')) continue;
        contents.set(name, item.type === 'chunk' ? item.code : item.source);
      }
      if (publicDir) {
        for (const name of walk(publicDir)) contents.set(name, readFileSync(join(publicDir, name)));
      }
      const files = appFiles(contents);
      const source = serviceWorkerSource([...files.keys()], cacheName(files));
      writeFileSync(join(options.dir, 'app', 'sw.js'), source);
    },
  };
}
