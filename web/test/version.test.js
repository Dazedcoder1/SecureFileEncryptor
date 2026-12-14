import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { appVersion, versionHtml } from '../scripts/version.mjs';

const repoVersion = readFileSync(new URL('../../VERSION', import.meta.url), 'utf8').trim();

describe('app version', () => {
  it('comes from the VERSION file', () => {
    expect(appVersion()).toBe(repoVersion);
    expect(JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version).toBe(repoVersion);
  });

  it('is filled into the page, in the sidebar and on About', () => {
    const html = readFileSync(new URL('../app/index.html', import.meta.url), 'utf8');
    expect(html.match(/%SFE_VERSION%/g)).toHaveLength(2);
    const out = versionHtml(html, '9.8.7');
    expect(out).not.toContain('%SFE_VERSION%');
    expect(out).toContain('Version 9.8.7 · AES-256-GCM');
    expect(out).toContain('<p id="about-version">Version 9.8.7</p>');
  });
});
