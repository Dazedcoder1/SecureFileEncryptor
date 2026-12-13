// Build step for the offline copy: writes sw.js next to index.html with the list of
// every file the site needs and a cache name that changes whenever any of them does.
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
      contents.delete('sw.js');
      const source = serviceWorkerSource([...contents.keys()], cacheName(contents));
      writeFileSync(join(options.dir, 'sw.js'), source);
    },
  };
}
