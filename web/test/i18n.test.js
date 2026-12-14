// @vitest-environment jsdom
// Translations: the strings file covers every text in the code and index.html, and
// the page, its messages and the core's errors come out in Hindi when it is chosen.
import { afterEach, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { catalogs, checkCatalog, collectStrings } from '../scripts/strings.js';
import { language, message, savedLanguage, saveLanguage, setLanguage, t, tn, translatePage } from '../src/i18n.js';
import { estimate, MIN_LENGTH, policyIssues } from '../src/core/passwords.js';
import { describeParams, KDF_ARGON2ID } from '../src/core/format.js';

const html = readFileSync(`${process.cwd()}/app/index.html`, 'utf8').replaceAll('%SFE_VERSION%', '2.1.0');

afterEach(() => {
  setLanguage('en');
  localStorage.clear();
});

describe('strings file', () => {
  const { strings, problems } = collectStrings();

  it('finds the text in the code and the page', () => {
    expect(problems).toEqual([]);
    expect(strings.has('Encrypt')).toBe(true); // index.html and main.js
    expect(strings.has('The password is incorrect for this file.')).toBe(true); // core error, marked N_
    expect(strings.has('{n} file')).toBe(true); // tn()
    expect(strings.has('Version {version} · AES-256-GCM')).toBe(true);
    expect(strings.has('The code and the <0>file format</0> are public on <1>GitHub</1>.')).toBe(true);
    expect(strings.has('7-guitar-orbit')).toBe(false); // translate="no"
  });

  it('every language has every string, with the same placeholders', () => {
    const all = catalogs();
    expect(all.map((c) => c.file.split('/').pop())).toEqual(['hi.json']);
    for (const { catalog } of all) expect(checkCatalog(catalog, strings)).toEqual([]);
  });
});

describe('English', () => {
  it('is the default', () => {
    expect(savedLanguage()).toBe('en');
    expect(language()).toBe('en');
    expect(t('Encrypt')).toBe('Encrypt');
    expect(tn('{n} file', '{n} files', 3)).toBe('3 files');
    expect(message('Cancelled.')).toBe('Cancelled.');
  });

  it('falls back to English for an unknown saved language', () => {
    localStorage.setItem('sfe-language', 'xx');
    expect(savedLanguage()).toBe('en');
    saveLanguage('hi');
    expect(savedLanguage()).toBe('hi');
  });
});

describe('Hindi', () => {
  it('translates text, counts and placeholders', () => {
    setLanguage('hi');
    expect(t('Encrypt')).toBe('एन्क्रिप्ट');
    expect(tn('{n} file', '{n} files', 1)).toMatch(/^1 /);
    expect(t('Sending… {pct}% of {size}', { pct: 40, size: '2.0 MB' })).toBe('भेजा जा रहा है… 2.0 MB का 40%');
    expect(t('Not in the strings file')).toBe('Not in the strings file');
  });

  it('translates messages from the core, values and all', () => {
    setLanguage('hi');
    expect(message('The password is incorrect for this file.')).not.toBe('The password is incorrect for this file.');
    expect(message(estimate('abc').hint)).toBe(t('Use at least {n} characters.', { n: MIN_LENGTH }));
    expect(message(policyIssues('abc', 'abc')[0])).toContain(String(MIN_LENGTH));
    const kdf = describeParams({ kdfId: KDF_ARGON2ID, memory: 65536, timeCost: 3, parallelism: 4 });
    expect(message(kdf)).toBe(t('Argon2id, {mib} MiB, {passes} passes, {lanes} lanes', { mib: 64, passes: 3, lanes: 4 }));
    // Two known sentences joined into one message.
    const two = 'The other device left the room. Too many attempts from this network. Try again later.';
    expect(message(two)).not.toContain('The other device');
    expect(message('Something new from a later version.')).toBe('Something new from a later version.');
  });

  it('translates the page, keeping links in place', () => {
    document.documentElement.innerHTML = new DOMParser().parseFromString(html, 'text/html').documentElement.innerHTML;
    setLanguage('hi');
    translatePage(document);
    expect(document.documentElement.lang).toBe('hi');
    expect(document.querySelector('.nav-btn[data-page="encrypt"]').textContent.trim()).toBe('एन्क्रिप्ट');
    expect(document.querySelector('.version').textContent).toBe('वर्शन 2.1.0 · AES-256-GCM');
    expect(document.getElementById('pw').placeholder).toBe('पासवर्ड');
    expect(document.getElementById('room-code-input').placeholder).toBe('7-guitar-orbit');
    expect(document.querySelector('.brand-name').textContent).toBe('Secure File');
    const source = [...document.querySelectorAll('[data-i18n-html]')].find((p) => p.textContent.includes('GitHub'));
    const links = [...source.querySelectorAll('a')];
    expect(links.map((a) => a.textContent)).toEqual(['फ़ाइल फ़ॉर्मेट', 'GitHub']);
    expect(links[1].href).toBe('https://github.com/Dazedcoder1/SecureFileEncryptor');
    expect(links[1].target).toBe('_blank');
  });
});
