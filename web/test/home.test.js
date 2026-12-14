// The home page: download links from the latest release, the download for this device,
// and old links to the web app being sent on to app/.
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { LATEST, releaseHtml, releaseLinks } from '../scripts/release.mjs';
import { platformOf } from '../landing/landing.js';

const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');

describe('download links', () => {
  it("finds the Windows installer and version in the latest release", () => {
    const links = releaseLinks({
      name: '2.2.0',
      tag_name: 'Securityfour',
      assets: [{ name: 'SecureFileEncryptor-Android.apk' }, { name: 'SecureFileEncryptor-Setup-2.2.0.exe' }],
    });
    expect(links).toEqual({ setup: `${LATEST}/download/SecureFileEncryptor-Setup-2.2.0.exe`, label: 'Latest release: version 2.2.0' });
    expect(releaseLinks({ name: 'Big update', tag_name: 'v2.3.1', assets: [] }).label).toBe('Latest release: version 2.3.1');
  });

  it('falls back to the release page when it knows nothing', () => {
    for (const release of [null, {}, { assets: 'x' }, { assets: [{ name: 'SecureFileEncryptor-Setup-"><script>.exe' }], name: '<b>' }]) {
      expect(releaseLinks(release)).toEqual({ setup: LATEST, label: 'Latest release' });
    }
  });

  it('fills in every placeholder on the home page', () => {
    const out = releaseHtml(html, releaseLinks(null));
    expect(out).not.toContain('%SFE_');
    expect(out).toContain(`href="${LATEST}"`);
    for (const name of ['Android.apk', 'macOS.zip', 'x86_64.AppImage', 'Linux.tar.gz', 'Windows-portable.zip', 'SHA256SUMS']) {
      expect(out).toContain(`${LATEST}/download/${name === 'SHA256SUMS' ? name : `SecureFileEncryptor-${name}`}"`);
    }
  });
});

describe('download for this device', () => {
  it('reads the device from the browser', () => {
    expect(platformOf('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0')).toBe('windows');
    expect(platformOf('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15')).toBe('mac');
    expect(platformOf('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15', 5)).toBeNull();
    expect(platformOf('Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/133.0')).toBe('linux');
    expect(platformOf('Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Mobile Safari/537.36')).toBe('android');
    expect(platformOf('Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148')).toBeNull();
  });

  it('has a download card for each device it can pick', () => {
    for (const os of ['windows', 'mac', 'linux', 'android']) expect(html).toContain(`data-os="${os}"`);
  });
});

describe('old links to the web app', () => {
  const go = readFileSync(new URL('../public/go.js', import.meta.url), 'utf8');
  const visit = (hash) => {
    let went = null;
    const location = { hash, replace: (to) => (went = to) };
    new Function('location', go)(location);
    return went;
  };

  it('sends room codes and app pages on to app/', () => {
    expect(visit('#room=7-guitar-orbit')).toBe('app/#room=7-guitar-orbit');
    expect(visit('#keys')).toBe('app/#keys');
    expect(visit('#encrypt')).toBe('app/#encrypt');
  });

  it("stays on the home page for its own sections", () => {
    for (const hash of ['', '#download', '#features', '#keysmith']) expect(visit(hash)).toBeNull();
    for (const id of html.matchAll(/\sid="([^"]+)"/g)) expect(visit(`#${id[1]}`)).toBeNull();
  });
});
