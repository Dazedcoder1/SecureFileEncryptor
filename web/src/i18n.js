/**
 * Translations for the website.
 *
 * Text people read goes through `t()` (or `tn()` when it depends on a count). The
 * English text is the key, and `{name}` placeholders are filled in after
 * translating, so a translation can put them in another order. Messages from the
 * core and the worker (errors, mostly) stay in English there, marked with `N_()`,
 * and are translated where they are shown with `message()`.
 *
 * Each language is one JSON file in ./locales, English text -> translation. The
 * language is chosen on the About page and kept in this browser; English is the
 * default, and anything not translated stays in English.
 */
import hi from './locales/hi.json';
import { fill } from './core/text.js';
import { ATTRIBUTES, htmlKey, SKIP, squash } from './page-text.js';

export { N_, fill } from './core/text.js';
export { ATTRIBUTES, htmlKey } from './page-text.js';

/** Language code -> its own name, as shown on the About page. */
export const LANGUAGES = { en: 'English', hi: 'हिन्दी' };
const CATALOGS = { hi };
export const STORAGE_KEY = 'sfe-language';

const PLACEHOLDER = /\{(\w+)\}/g;
let current = 'en';
let catalog = {};
let patterns = [];

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function patternOf(source) {
  if (!/\{\w+\}/.test(source)) return null;
  let out = '';
  let last = 0;
  const seen = new Set();
  for (const m of source.matchAll(PLACEHOLDER)) {
    out += escapeRegExp(source.slice(last, m.index));
    out += seen.has(m[1]) ? `\\k<${m[1]}>` : `(?<${m[1]}>[\\s\\S]+?)`;
    seen.add(m[1]);
    last = m.index + m[0].length;
  }
  out += escapeRegExp(source.slice(last));
  return new RegExp(`^${out}$`);
}

/** Use `language` from now on ('en' or one of LANGUAGES). */
export function setLanguage(language) {
  current = language in LANGUAGES ? language : 'en';
  catalog = CATALOGS[current] || {};
  patterns = Object.entries(catalog)
    .map(([source, text]) => [patternOf(source), text])
    .filter(([p]) => p)
    // Longer sources first, so a specific message wins over a general one.
    .sort((a, b) => b[0].source.length - a[0].source.length);
}

export const language = () => current;

/** The language saved in this browser, or English. */
export function savedLanguage() {
  try {
    const saved = globalThis.localStorage?.getItem(STORAGE_KEY);
    return saved in LANGUAGES ? saved : 'en';
  } catch {
    return 'en';
  }
}

/** Save the choice for the next page load. */
export function saveLanguage(language) {
  try {
    globalThis.localStorage?.setItem(STORAGE_KEY, language);
  } catch {
    // Private windows may not keep it; the page stays in the current language.
  }
}

/** Translate `source` and fill in its `{name}` placeholders. */
export function t(source, values) {
  return fill(catalog[source] ?? source, values);
}

/** Like t(), picking the English form by `n` (`{n}` is filled in too). */
export function tn(one, many, n, values = {}) {
  return t(n === 1 ? one : many, { n, ...values });
}

/** Translate a finished message from the core, such as an error, placeholders and all. */
export function message(text) {
  if (!text || current === 'en') return text;
  if (text in catalog) return catalog[text];
  for (const [pattern, translated] of patterns) {
    const m = pattern.exec(text);
    if (m) return fill(translated, m.groups);
  }
  // A message made of known sentences (for example two joined errors).
  const pieces = text.split(/(?<=[.!?])\s+/);
  if (pieces.length > 1) {
    const done = pieces.map(message);
    if (done.some((p, i) => p !== pieces[i])) return done.join(' ');
  }
  return text;
}

function translateHtml(el) {
  const translated = catalog[htmlKey(el)];
  if (!translated) return;
  const children = [...el.children];
  const out = [];
  for (const m of translated.matchAll(/<(\d+)>([\s\S]*?)<\/\1>|[^<]+/g)) {
    if (m[1] === undefined) {
      out.push(el.ownerDocument.createTextNode(m[0]));
      continue;
    }
    const original = children[Number(m[1])];
    if (!original) return; // a broken translation: keep the English
    const copy = original.cloneNode(false);
    copy.textContent = m[2];
    out.push(copy);
  }
  el.replaceChildren(...out);
}

/** Translate the text and labels written in index.html. */
export function translatePage(doc = document) {
  doc.documentElement.lang = current;
  if (current === 'en') return;
  const body = doc.body;
  for (const el of body.querySelectorAll('[data-i18n-html]')) {
    if (!el.closest(SKIP)) translateHtml(el);
  }
  const walker = doc.createTreeWalker(body, 4 /* NodeFilter.SHOW_TEXT */);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const parent = node.parentElement;
    if (!parent || parent.closest(SKIP) || parent.closest('[data-i18n-html]')) continue;
    const text = squash(node.nodeValue);
    if (!text) continue;
    const translated = message(text);
    if (translated !== text) node.nodeValue = node.nodeValue.replace(node.nodeValue.trim(), translated);
  }
  for (const el of body.querySelectorAll(ATTRIBUTES.map((a) => `[${a}]`).join(','))) {
    if (el.closest(SKIP)) continue;
    for (const name of ATTRIBUTES) {
      const value = el.getAttribute(name);
      if (value) el.setAttribute(name, message(value));
    }
  }
  doc.title = message(doc.title);
}

setLanguage(savedLanguage());
