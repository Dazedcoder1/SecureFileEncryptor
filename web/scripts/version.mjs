// The app's version comes from the VERSION file at the top of the repo, which the
// release build fills in from the release tag (see scripts/version.py).
import { readFileSync } from 'node:fs';

const VERSION_URL = new URL('../../VERSION', import.meta.url);

export function appVersion() {
  const v = readFileSync(VERSION_URL, 'utf8').trim();
  if (!/^\d+\.\d+\.\d+$/.test(v)) throw new Error(`VERSION holds '${v}', not a version like 2.1.0`);
  return v;
}

// Fills in %SFE_VERSION% in index.html.
export function versionHtml(html, version = appVersion()) {
  return html.replaceAll('%SFE_VERSION%', version);
}
