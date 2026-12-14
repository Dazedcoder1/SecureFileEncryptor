/**
 * Hybrid signatures: Composite ML-DSA MLDSA65-Ed25519-SHA512 (RFC 10073), matching
 * sfe/core/sig.py. ML-DSA-65 comes from @noble/post-quantum and Ed25519 from
 * @noble/curves; this file only joins them as the RFC says, and is checked against
 * the RFC's test vectors in test/signing.test.js.
 *
 *   M' = "CompositeAlgorithmSignatures2025" || label || len(ctx) || ctx || SHA-512(M)
 *
 * Both halves sign M' (ML-DSA with the label as its context) and both must verify.
 * The signing key comes from the same 32-byte seed as the encryption key:
 *
 *   s = SHAKE256("SFE signing key v1" || seed, 64); ML-DSA-65 = KeyGen(s[0:32]); Ed25519 = s[32:64]
 *
 * Sizes: public key 1984 bytes (1952 + 32), signature 3373 bytes (3309 + 64).
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { invalidKey } from './errors.js';
import { N_ } from './text.js';

export const SIGNING_KEY_SIZE = 1984;
export const SIGNATURE_SIZE = 3373;
const MLDSA_PK = 1952;
const MLDSA_SIG = 3309;

const enc = new TextEncoder();
const PREFIX = enc.encode('CompositeAlgorithmSignatures2025');
export const LABEL = enc.encode('COMPSIG-MLDSA65-Ed25519-SHA512');
const DERIVE = enc.encode('SFE signing key v1');

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};

/** M' from RFC 10073: what both component algorithms sign. */
export function messageRepresentative(message, ctx = new Uint8Array(0)) {
  if (ctx.length > 255) throw new Error('context too long');
  return concat(PREFIX, LABEL, Uint8Array.of(ctx.length), ctx, sha512(message));
}

/** Both component key pairs from their raw forms (RFC 10073's 64-byte private key). */
function componentKeys(mldsaSeed, ed25519Private) {
  const ml = ml_dsa65.keygen(mldsaSeed);
  return { ml, edSecret: ed25519Private, publicKey: concat(ml.publicKey, ed25519.getPublicKey(ed25519Private)) };
}

export function compositePublicKey(mldsaSeed, ed25519Private) {
  return componentKeys(mldsaSeed, ed25519Private).publicKey;
}

export function compositeSign(mldsaSeed, ed25519Private, message, ctx = new Uint8Array(0)) {
  const { ml, edSecret } = componentKeys(mldsaSeed, ed25519Private);
  const rep = messageRepresentative(message, ctx);
  return concat(ml_dsa65.sign(rep, ml.secretKey, { context: LABEL }), ed25519.sign(rep, edSecret));
}

/** Throw unless both halves of a signing key are well formed. */
export function checkSigningKey(publicKey) {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== SIGNING_KEY_SIZE) {
    throw invalidKey(N_('This signing key has the wrong length.'));
  }
  try {
    ed25519.Point.fromBytes(publicKey.subarray(MLDSA_PK));
  } catch {
    throw invalidKey(N_('This signing key is damaged.'));
  }
}

/** True only if both the ML-DSA-65 and the Ed25519 signature are valid. */
export function verify(publicKey, message, signature, ctx = new Uint8Array(0)) {
  checkSigningKey(publicKey);
  if (signature.length !== SIGNATURE_SIZE) return false;
  const rep = messageRepresentative(message, ctx);
  try {
    return (
      ml_dsa65.verify(signature.subarray(0, MLDSA_SIG), rep, publicKey.subarray(0, MLDSA_PK), { context: LABEL }) &&
      ed25519.verify(signature.subarray(MLDSA_SIG), rep, publicKey.subarray(MLDSA_PK), { zip215: false })
    );
  } catch {
    return false;
  }
}

function derive(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('seed must be 32 bytes');
  const s = shake256(concat(DERIVE, seed), { dkLen: 64 });
  return [s.subarray(0, 32), s.subarray(32)];
}

/** The 1984-byte signing public key that belongs to a private key seed. */
export const signingKeyOf = (seed) => compositePublicKey(...derive(seed));

/** Sign `message` (empty context) with the signing key derived from `seed`. */
export const sign = (seed, message) => compositeSign(...derive(seed), message);
