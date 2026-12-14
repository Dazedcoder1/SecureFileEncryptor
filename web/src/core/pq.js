/**
 * X-Wing hybrid key encapsulation (ML-KEM-768 + X25519), matching sfe/core/pq.py.
 * The whole KEM, combiner included, comes from @noble/post-quantum, and is checked
 * against the draft's published test vectors in test/pubkey.test.js.
 *
 * Sizes: private key (seed) 32 bytes, public key 1216, capsule 1120, shared secret 32.
 */
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { corrupted, invalidKey } from './errors.js';
import { N_ } from './text.js';

export const SEED_SIZE = 32;
export const PUBLIC_KEY_SIZE = 1216;
export const CAPSULE_SIZE = 1120;
const MLKEM_PK = 1184;

const badKey = () => invalidKey(N_('This public key is not valid.'));
const badCapsule = () => corrupted(N_('The file header is damaged (bad key capsule).'));

export function newSeed() {
  return globalThis.crypto.getRandomValues(new Uint8Array(SEED_SIZE));
}

/** The 1216-byte public key (ML-KEM-768 key, then X25519 key) for a seed. */
export function publicKeyOf(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== SEED_SIZE) throw new Error('seed must be 32 bytes');
  return xwing.keygen(seed).publicKey;
}

/** Throw unless `pk` is a well-formed X-Wing public key (FIPS 203 encapsulation key check). */
export function checkPublicKey(pk) {
  if (!(pk instanceof Uint8Array) || pk.length !== PUBLIC_KEY_SIZE) {
    throw invalidKey(N_('This public key has the wrong length.'));
  }
  try {
    // Throws when any ML-KEM coefficient is out of range.
    ml_kem768.encapsulate(pk.subarray(0, MLKEM_PK));
  } catch {
    throw badKey();
  }
}

/** @returns {{sharedSecret: Uint8Array, capsule: Uint8Array}} */
export function encapsulate(pk) {
  checkPublicKey(pk);
  let out;
  try {
    out = xwing.encapsulate(pk);
  } catch {
    throw badKey(); // for example an X25519 key that gives an all-zero secret
  }
  return { sharedSecret: out.sharedSecret, capsule: out.cipherText };
}

/**
 * The shared secret in `capsule` for the private key `seed`. A capsule made for
 * someone else gives an unrelated secret rather than an error, so callers must
 * check the result by authenticating something with it.
 */
export function decapsulate(seed, capsule) {
  if (capsule.length !== CAPSULE_SIZE) throw badCapsule();
  try {
    return xwing.decapsulate(capsule, seed);
  } catch {
    throw badCapsule();
  }
}
