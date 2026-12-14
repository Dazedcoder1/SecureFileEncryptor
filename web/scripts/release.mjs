// Download links on the home page (index.html).
//
// Every download but one has the same name in each release, so the page links to it
// through releases/latest/download/<name>, which GitHub sends to the newest release.
// The Windows installer's name carries the version, so the build looks it up: web.yml
// saves the latest release's details to a file named by SFE_RELEASE_JSON, and runs again
// once "Build apps" has attached a new release's downloads. Without that file (a local
// build, or GitHub not answering) the installer button opens the latest release's page.
import { readFileSync } from 'node:fs';

export const REPO = 'https://github.com/Dazedcoder1/SecureFileEncryptor';
export const LATEST = `${REPO}/releases/latest`;

const SETUP = /^SecureFileEncryptor-Setup-[0-9A-Za-z.]+(-[0-9A-Za-z.]+)*\.exe$/;
const VERSION = /^v?(\d+\.\d+\.\d+)$/;

/** What the page needs from a GitHub release (the API's JSON), or the fallbacks. */
export function releaseLinks(release) {
  const assets = Array.isArray(release?.assets) ? release.assets : [];
  const setup = assets.map((a) => a?.name).find((name) => typeof name === 'string' && SETUP.test(name));
  const version = [release?.name, release?.tag_name]
    .map((v) => (typeof v === 'string' ? v.trim().match(VERSION) : null))
    .find(Boolean)?.[1];
  return {
    setup: setup ? `${LATEST}/download/${setup}` : LATEST,
    label: version ? `Latest release: version ${version}` : 'Latest release',
  };
}

/** The release saved by the workflow, or null. */
export function savedRelease(path = process.env.SFE_RELEASE_JSON) {
  if (!path) return null;
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return null;
  }
}

/** Fills in %SFE_SETUP_URL% and %SFE_RELEASE_LABEL% in the home page. */
export function releaseHtml(html, links = releaseLinks(savedRelease())) {
  return html.replaceAll('%SFE_SETUP_URL%', links.setup).replaceAll('%SFE_RELEASE_LABEL%', links.label);
}
