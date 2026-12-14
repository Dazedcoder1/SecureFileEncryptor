/**
 * Password strength estimate and generator, matching sfe/core/passwords.py.
 * A guess-count model: "Password1!" ticks every box and is still weak,
 * while a long lowercase passphrase is strong.
 */
import { N_, fill } from './text.js';
export const MIN_LENGTH = 8;

const COMMON = new Set([
  'password', 'passw0rd', '123456', '12345678', '123456789', '1234567890', 'qwerty', 'qwertyuiop', 'abc123',
  '111111', '123123', 'letmein', 'welcome', 'monkey', 'dragon', 'football', 'baseball', 'iloveyou', 'admin',
  'login', 'master', 'sunshine', 'princess', 'shadow', 'superman', 'trustno1', 'starwars', 'whatever', 'hello',
  'freedom', 'secret', 'computer', 'michael', 'jordan', 'hunter', 'charlie', 'ashley', 'batman', 'access',
  'mustang', 'flower', 'summer', 'winter', 'india', 'cricket', 'asdfgh', 'zxcvbn', '000000', '654321', '696969',
  '1q2w3e4r', 'q1w2e3r4', 'qazwsx', 'pass', 'test',
]);
const SEQUENCES = ['abcdefghijklmnopqrstuvwxyz', '0123456789', 'qwertyuiopasdfghjklzxcvbnm'];
export const LABELS = [N_('Very weak'), N_('Weak'), N_('Fair'), N_('Strong'), N_('Very strong')];

function charsetSize(pw) {
  let size = 0;
  if (/[a-z]/.test(pw)) size += 26;
  if (/[A-Z]/.test(pw)) size += 26;
  if (/\d/.test(pw)) size += 10;
  if (/[^a-zA-Z0-9\s]/.test(pw)) size += 33;
  if (/\s/.test(pw)) size += 1;
  if ([...pw].some((c) => c.codePointAt(0) > 127)) size += 100;
  return Math.max(size, 1);
}

function effectiveLength(pw) {
  const chars = [...pw.toLowerCase()];
  let length = 0;
  let prev = '';
  chars.forEach((ch, i) => {
    const inSeq = i > 0 && SEQUENCES.some((s) => s.includes(prev + ch) || s.includes(ch + prev));
    length += ch === prev || inSeq ? 0.25 : 1;
    prev = ch;
  });
  return length;
}

/** @returns {{strength: number, label: string, bits: number, hint: string, score: number}} */
export function estimate(password) {
  const report = (strength, bits, hint) => ({
    strength, bits, hint, label: LABELS[strength], score: Math.max(0, Math.min(100, Math.floor((bits * 100) / 80))),
  });
  if (!password) return report(0, 0, N_('Enter a password.'));
  const lower = password.toLowerCase();
  const stripped = lower.replace(/[\d\W_]+$/u, '');
  if (COMMON.has(lower) || COMMON.has(stripped) || new Set(password).size <= 2) {
    return report(0, 5, N_('This is one of the first passwords anyone would try.'));
  }
  let bits = effectiveLength(password) * Math.log2(charsetSize(password));
  for (const word of COMMON) if (word.length >= 4 && lower.includes(word)) bits -= word.length * 2.5;
  if (/^[A-Z][a-z]+[\d\W_]{1,4}$/.test(password)) bits *= 0.7;
  bits = Math.max(bits, 1);
  if ([...password].length < MIN_LENGTH) return report(0, bits, fill(N_('Use at least {n} characters.'), { n: MIN_LENGTH }));
  if (bits < 36) return report(1, bits, N_('Make it longer. A few unrelated words work well.'));
  if (bits < 50) return report(2, bits, N_('Good start. Add another word or a few more characters.'));
  if (bits < 70) return report(3, bits, N_('Strong password.'));
  return report(4, bits, N_('Excellent password.'));
}

/** Problems that block encryption: length, guessability and match. */
export function policyIssues(password, confirmation) {
  const issues = [];
  if ([...password].length < MIN_LENGTH) issues.push(fill(N_('The password needs at least {n} characters.'), { n: MIN_LENGTH }));
  else if (estimate(password).strength === 0) issues.push(N_('This password is too easy to guess.'));
  if (confirmation !== undefined && password !== confirmation) issues.push(N_("The passwords don't match."));
  return issues;
}

const ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.!@#%+=?';

function randomIndex(n) {
  // Rejection sampling so every character is equally likely.
  const limit = Math.floor(2 ** 32 / n) * n;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
}

/** Random password from a CSPRNG with at least one lower, upper, digit and symbol. */
export function generate(length = 20) {
  for (;;) {
    let pw = '';
    for (let i = 0; i < length; i++) pw += ALPHABET[randomIndex(ALPHABET.length)];
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw) && /\d/.test(pw) && /[^a-zA-Z0-9]/.test(pw)) return pw;
  }
}
