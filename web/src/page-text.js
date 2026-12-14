// How the text of index.html is found and keyed, for i18n.js and scripts/strings.js.

/** Attributes of index.html that people read (or hear). */
export const ATTRIBUTES = ['placeholder', 'aria-label', 'title', 'alt'];
/** Parts of the page that stay as they are. */
export const SKIP = 'script, style, code, [translate="no"]';
export const squash = (text) => text.replace(/\s+/g, ' ').trim();

/**
 * The strings-file key of an element marked `data-i18n-html`: its text, with each
 * child element written as <0>…</0>, <1>…</1> by position, so a translation can
 * move the links and bold words around: "<0>Download the app</0> for Windows".
 */
export function htmlKey(el) {
  let i = 0;
  const parts = [...el.childNodes].map((node) => {
    if (node.nodeType === 1) {
      const n = i++;
      return `<${n}>${squash(node.textContent)}</${n}>`;
    }
    return node.nodeType === 3 ? node.nodeValue : '';
  });
  return squash(parts.join(''));
}
