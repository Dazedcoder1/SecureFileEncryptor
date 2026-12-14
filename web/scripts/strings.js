// The website's strings file: every text people read, English -> translation.
//
//   node scripts/strings.js           check src/locales/*.json against the code
//   node scripts/strings.js --update  add new strings (empty) and drop unused ones
//
// Strings are found in the code as the first argument of t() and N_(), the first
// two of tn(), and in index.html (text, labels and placeholders). test/i18n.test.js
// runs the same check, so a string missing from a strings file fails the tests.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseAst } from 'vite';
import { JSDOM } from 'jsdom';
import { ATTRIBUTES, htmlKey, SKIP, squash } from '../src/page-text.js';

const WEB = join(dirname(fileURLToPath(import.meta.url)), '..');
const SRC = join(WEB, 'src');
export const LOCALES = join(SRC, 'locales');
const CALLS = { t: [0], N_: [0], tn: [0, 1] };

function jsFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) return e.name === 'locales' ? [] : jsFiles(path);
    return e.name.endsWith('.js') ? [path] : [];
  });
}

function fromCode(add, problems) {
  for (const file of jsFiles(SRC)) {
    const name = relative(WEB, file);
    if ([join('src', 'i18n.js'), join('src', 'core', 'text.js'), join('src', 'page-text.js')].includes(name)) continue;
    const ast = parseAst(readFileSync(file, 'utf8'));
    const visit = (node) => {
      if (!node || typeof node.type !== 'string') return;
      if (node.type === 'CallExpression' && node.callee.type === 'Identifier' && node.callee.name in CALLS) {
        for (const i of CALLS[node.callee.name]) {
          const arg = node.arguments[i];
          if (arg?.type === 'Literal' && typeof arg.value === 'string') add(arg.value, name);
          else problems.push(`${name}: ${node.callee.name}() needs plain text, not code, as its text`);
        }
      }
      for (const [k, v] of Object.entries(node)) {
        if (k === 'start' || k === 'end') continue;
        if (Array.isArray(v)) v.forEach(visit);
        else if (v && typeof v === 'object') visit(v);
      }
    };
    visit(ast);
  }
}

function fromPage(add) {
  const html = readFileSync(join(WEB, 'app', 'index.html'), 'utf8').replaceAll('%SFE_VERSION%', '{version}');
  const doc = new JSDOM(html).window.document;
  const page = (text) => /[A-Za-z]/.test(text) && add(text, 'index.html');
  for (const el of doc.body.querySelectorAll('[data-i18n-html]')) if (!el.closest(SKIP)) page(htmlKey(el));
  const walker = doc.createTreeWalker(doc.body, 4);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const parent = node.parentElement;
    if (parent.closest(SKIP) || parent.closest('[data-i18n-html]')) continue;
    page(squash(node.nodeValue));
  }
  for (const el of doc.body.querySelectorAll(ATTRIBUTES.map((a) => `[${a}]`).join(','))) {
    if (el.closest(SKIP)) continue;
    for (const a of ATTRIBUTES) if (el.getAttribute(a)) page(el.getAttribute(a));
  }
  page(doc.title);
}

/** Every string people read: English text -> the files it is in; and anything wrong with the code. */
export function collectStrings() {
  const strings = new Map();
  const problems = [];
  const add = (text, where) => {
    if (!strings.has(text)) strings.set(text, new Set());
    strings.get(text).add(where);
  };
  fromCode(add, problems);
  fromPage(add);
  return { strings, problems };
}

const placeholders = (text) => [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join(',');
const tags = (text) => [...text.matchAll(/<(\d+)>/g)].map((m) => m[1]).sort().join(',');

/** What is wrong with one strings file. */
export function checkCatalog(catalog, strings) {
  const out = [];
  for (const text of strings.keys()) {
    if (!(text in catalog)) out.push(`missing: ${JSON.stringify(text)}`);
    else if (!catalog[text]) out.push(`not translated: ${JSON.stringify(text)}`);
    else if (placeholders(catalog[text]) !== placeholders(text)) out.push(`placeholders differ: ${JSON.stringify(text)}`);
    else if (tags(catalog[text]) !== tags(text)) out.push(`<n> tags differ: ${JSON.stringify(text)}`);
  }
  for (const text of Object.keys(catalog)) if (!strings.has(text)) out.push(`no longer used: ${JSON.stringify(text)}`);
  return out;
}

export const catalogs = () =>
  readdirSync(LOCALES)
    .filter((f) => f.endsWith('.json'))
    .map((f) => ({ file: join(LOCALES, f), catalog: JSON.parse(readFileSync(join(LOCALES, f), 'utf8')) }));

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { strings, problems } = collectStrings();
  let bad = problems.length;
  problems.forEach((p) => console.log(p));
  for (const { file, catalog } of catalogs()) {
    if (process.argv.includes('--update')) {
      const next = {};
      for (const text of [...strings.keys()].sort()) next[text] = catalog[text] ?? '';
      writeFileSync(file, `${JSON.stringify(next, null, 2)}\n`);
    }
    const issues = checkCatalog(JSON.parse(readFileSync(file, 'utf8')), strings);
    issues.forEach((i) => console.log(`${relative(WEB, file)}: ${i}`));
    bad += issues.length;
  }
  console.log(`${strings.size} strings`);
  process.exit(bad ? 1 : 0);
}
