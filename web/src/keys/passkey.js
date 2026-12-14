// Passkey unlock for the website: WebAuthn with the PRF extension.
//
// A passkey that supports PRF gives a 32-byte secret for a fixed input, and only after
// the person unlocks it (fingerprint, face, PIN). That secret seals a second copy of a
// key's seed (core/unlock.js); the copy stays in this browser. The .sfekey file and its
// passphrase are unchanged and always work. Nothing is sent to a server: the page makes
// up its own challenge, because no one checks the answer except the AES-GCM tag.
import { SfeError } from '../core/errors.js';
import { PASSKEY, prfInput, readCopy } from '../core/unlock.js';
import { N_ } from '../core/text.js';

const UV = 0x04; // authenticator data flag: user verified
const random = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const toBytes = (b) => (b instanceof Uint8Array ? b : new Uint8Array(b));

const noPrf = () =>
  new SfeError(
    'unsupported',
    N_("This passkey can't unlock keys. Try another passkey, a security key, or a newer browser. Your passphrase still works."),
  );
const notVerified = () =>
  new SfeError('unsupported', N_("The passkey didn't check it was you (no fingerprint, face or PIN), so it wasn't used."));

/** Whether this browser can try passkey unlock at all. The passkey itself may still lack PRF. */
export function passkeySupported(win = globalThis) {
  return !!(win.isSecureContext && win.PublicKeyCredential && win.navigator?.credentials?.create);
}

function cancelled(err) {
  if (err && (err.name === 'NotAllowedError' || err.name === 'AbortError')) {
    return new SfeError('cancelled', N_('The passkey was cancelled or timed out.'));
  }
  return err;
}

function verified(authData) {
  const data = authData && toBytes(authData);
  return !!data && data.length > 32 && (data[32] & UV) !== 0;
}

/** Ask the passkey for its secret for `keyId`. Returns 32 bytes, or throws. */
async function evaluate(credentials, keyId, credentialId) {
  let got;
  try {
    got = await credentials.get({
      publicKey: {
        challenge: random(32),
        allowCredentials: [{ type: 'public-key', id: credentialId }],
        userVerification: 'required',
        timeout: 120000,
        extensions: { prf: { eval: { first: await prfInput(keyId) } } },
      },
    });
  } catch (err) {
    throw cancelled(err);
  }
  if (!got) throw new SfeError('cancelled', N_('The passkey was cancelled or timed out.'));
  if (!verified(got.response?.authenticatorData)) throw notVerified();
  const first = got.getClientExtensionResults?.()?.prf?.results?.first;
  if (!first) throw noPrf();
  const out = toBytes(first);
  if (out.length !== 32) throw noPrf();
  return out;
}

/**
 * Make a new passkey for one of your keys and get its secret.
 * @returns {Promise<{credential: Uint8Array, output: Uint8Array}>}
 */
export async function createPasskey(key, credentials = globalThis.navigator.credentials) {
  const input = await prfInput(key.id);
  let made;
  try {
    made = await credentials.create({
      publicKey: {
        rp: { name: 'Secure File Encryptor' }, // this site only
        user: { id: random(16), name: `${key.name} (${key.id.slice(0, 8)})`, displayName: key.name },
        challenge: random(32),
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        authenticatorSelection: { userVerification: 'required', residentKey: 'discouraged' },
        attestation: 'none',
        timeout: 120000,
        extensions: { prf: { eval: { first: input } } },
      },
    });
  } catch (err) {
    throw cancelled(err);
  }
  if (!made) throw new SfeError('cancelled', N_('The passkey was cancelled or timed out.'));
  const credential = toBytes(made.rawId);
  const prf = made.getClientExtensionResults?.()?.prf;
  if (!prf || prf.enabled === false) throw noPrf();
  const authData = made.response?.getAuthenticatorData?.();
  const first = prf.results?.first;
  // Some passkeys answer while they are made; most need asking once more.
  if (first && verified(authData) && toBytes(first).length === 32) return { credential, output: toBytes(first) };
  return { credential, output: await evaluate(credentials, key.id, credential) };
}

/** The passkey's secret for a stored unlock copy (asks for fingerprint, face or PIN). */
export async function passkeyOutput(copy, credentials = globalThis.navigator.credentials) {
  const c = readCopy(copy);
  if (c.kind !== PASSKEY) throw new SfeError('unsupported', N_('This unlock was set up in the desktop app.'));
  return evaluate(credentials, c.keyId, c.credential);
}
