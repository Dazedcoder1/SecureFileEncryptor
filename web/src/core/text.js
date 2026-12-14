/**
 * Marks for text that people read. The core and the worker stay in English: they
 * mark messages with `N_()` so the strings file can list them, and the page
 * translates them when it shows them (see `message()` in ../i18n.js).
 */

/** Mark `text` for translation without translating it here. */
export const N_ = (text) => text;

/** Fill `{name}` placeholders in `text`. */
export const fill = (text, values = {}) =>
  text.replace(/\{(\w+)\}/g, (whole, name) => (name in values ? String(values[name]) : whole));
