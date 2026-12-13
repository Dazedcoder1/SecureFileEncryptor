// SPAKE2 as in RFC 9382, suite SPAKE2-P256-SHA256-HKDF-HMAC.
//
// Two devices that share a short code agree on a strong key. Someone watching
// or relaying the messages learns nothing about the code or the key, and can't
// test guesses offline: each guess needs a live exchange, and a room allows one.
// Point arithmetic comes from @noble/curves; hashing, HKDF and HMAC from Web Crypto.
import { p256 } from '@noble/curves/nist.js';

const Point = p256.Point;
const ORDER = Point.Fn.ORDER;
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

// RFC 9382 section 6.
const M = Point.fromHex('02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f');
const N = Point.fromHex('03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49');

export const ID_HOST = 'sfe-room host';
export const ID_GUEST = 'sfe-room guest';
export const AAD = 'sfe-room v1';
export const POINT_BYTES = 65;

const toBigInt = (bytes) => {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
};
const fromBigInt = (n, len) => {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
};
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};
const lenPrefixed = (bytes) => {
  const len = new Uint8Array(8);
  new DataView(len.buffer).setBigUint64(0, BigInt(bytes.length), true);
  return concat(len, bytes);
};
const asBytes = (v) => (typeof v === 'string' ? enc.encode(v) : v);

export async function sha256(bytes) {
  return new Uint8Array(await subtle.digest('SHA-256', bytes));
}
export async function hkdf(ikm, salt, info, length) {
  const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: asBytes(info) }, key, length * 8);
  return new Uint8Array(bits);
}
export async function hmac(key, data) {
  const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', k, data));
}

function randomScalar() {
  for (;;) {
    const x = toBigInt(globalThis.crypto.getRandomValues(new Uint8Array(32)));
    if (x > 0n && x < ORDER) return x;
  }
}

/** The scalar w for a room code. 48 bytes of HKDF output keep the reduction unbiased. */
export async function passwordScalar(code) {
  const out = await hkdf(enc.encode(code), new Uint8Array(0), `${AAD} password`, 48);
  const w = toBigInt(out) % ORDER;
  return w === 0n ? 1n : w;
}

/**
 * Begin the exchange. side is 'A' (the host) or 'B' (the guest).
 * Returns the state to keep and the message to send (65 bytes).
 */
export function start(side, w, x = randomScalar()) {
  const T = side === 'A' ? M : N;
  const X = Point.BASE.multiply(x);
  const msg = T.multiply(w).add(X).toBytes(false);
  return { state: { side, w, x, msg }, message: msg };
}

/**
 * Finish with the other side's message. Returns the shared key Ke, the
 * transcript TT, our confirmation MAC to send, and the MAC we expect back.
 */
export async function finish(state, peerMsg, { idA = ID_HOST, idB = ID_GUEST, aad = AAD } = {}) {
  if (!(peerMsg instanceof Uint8Array) || peerMsg.length !== POINT_BYTES || peerMsg[0] !== 4) {
    throw new Error('bad key exchange message');
  }
  const peer = Point.fromBytes(peerMsg);
  peer.assertValidity();
  const U = state.side === 'A' ? N : M;
  const K = peer.subtract(U.multiply(state.w)).multiply(state.x);
  if (K.equals(Point.ZERO)) throw new Error('bad key exchange message');
  const [pA, pB] = state.side === 'A' ? [state.msg, peerMsg] : [peerMsg, state.msg];
  const TT = concat(
    lenPrefixed(asBytes(idA)),
    lenPrefixed(asBytes(idB)),
    lenPrefixed(pA),
    lenPrefixed(pB),
    lenPrefixed(K.toBytes(false)),
    lenPrefixed(fromBigInt(state.w, 32)),
  );
  const digest = await sha256(TT);
  const Ke = digest.slice(0, 16);
  const Ka = digest.slice(16, 32);
  const kc = await hkdf(Ka, new Uint8Array(0), concat(enc.encode('ConfirmationKeys'), asBytes(aad)), 32);
  const KcA = kc.slice(0, 16);
  const KcB = kc.slice(16, 32);
  const cA = await hmac(KcA, TT);
  const cB = await hmac(KcB, TT);
  return {
    Ke,
    TT,
    K: K.toBytes(false),
    debug: { Ka, KcA, KcB, cA, cB },
    confirm: state.side === 'A' ? cA : cB,
    expect: state.side === 'A' ? cB : cA,
  };
}

/** Constant-time comparison of two MACs. */
export function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

/** The two AES-256-GCM keys for after the exchange, one per direction. */
export async function trafficKeys(Ke, TT) {
  const salt = await sha256(TT);
  return {
    hostToGuest: await hkdf(Ke, salt, `${AAD} host->guest`, 32),
    guestToHost: await hkdf(Ke, salt, `${AAD} guest->host`, 32),
  };
}
