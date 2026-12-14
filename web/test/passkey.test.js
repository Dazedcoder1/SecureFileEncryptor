// Passkey unlock on the website, against a fake authenticator that implements PRF
// the way WebAuthn does: a per-credential HMAC of the input, only after user verification.
import { createHmac, randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { createPasskey, passkeyOutput, passkeySupported } from '../src/keys/passkey.js';
import { openSeed, prfInput, sealCopy } from '../src/core/unlock.js';

const ID = '0123456789abcdef0123';
const KEY = { id: ID, name: 'Laptop' };

function fakeAuthenticator({ prf = true, uv = true, prfOnCreate = false } = {}) {
  const secrets = new Map();
  const calls = { create: [], get: [] };
  const authData = () => {
    const d = new Uint8Array(37);
    d[32] = 0x01 | (uv ? 0x04 : 0);
    return d.buffer;
  };
  const evalPrf = (id, input) =>
    new Uint8Array(createHmac('sha256', secrets.get(Buffer.from(id).toString('hex'))).update(input).digest()).buffer;
  return {
    calls,
    async create({ publicKey }) {
      calls.create.push(publicKey);
      const id = randomBytes(16);
      secrets.set(id.toString('hex'), randomBytes(32));
      const first = publicKey.extensions.prf.eval.first;
      return {
        rawId: new Uint8Array(id).buffer,
        response: { getAuthenticatorData: authData },
        getClientExtensionResults: () =>
          prf ? { prf: { enabled: true, ...(prfOnCreate ? { results: { first: evalPrf(id, first) } } : {}) } } : {},
      };
    },
    async get({ publicKey }) {
      calls.get.push(publicKey);
      const id = publicKey.allowCredentials[0].id;
      if (!secrets.has(Buffer.from(id).toString('hex'))) throw Object.assign(new Error('no'), { name: 'NotAllowedError' });
      return {
        response: { authenticatorData: authData() },
        getClientExtensionResults: () => (prf ? { prf: { results: { first: evalPrf(id, publicKey.extensions.prf.eval.first) } } } : {}),
      };
    },
  };
}

describe('passkey unlock', () => {
  it('makes a passkey, seals a copy, and opens it again later', async () => {
    const auth = fakeAuthenticator();
    const { credential, output } = await createPasskey(KEY, auth);
    expect(auth.calls.create[0].authenticatorSelection.userVerification).toBe('required');
    expect(auth.calls.create[0].extensions.prf.eval.first).toEqual(await prfInput(ID));
    expect(auth.calls.get.length).toBe(1); // asked once more for the secret
    const seed = new Uint8Array(32).fill(5);
    const copy = await sealCopy({ output, seed, keyId: ID, credential });
    const again = await passkeyOutput(copy, auth);
    expect(auth.calls.get[1].userVerification).toBe('required');
    expect(await openSeed(copy, again)).toEqual(seed);
  });

  it('uses the secret given while the passkey is made, when there is one', async () => {
    const auth = fakeAuthenticator({ prfOnCreate: true });
    const { output } = await createPasskey(KEY, auth);
    expect(output.length).toBe(32);
    expect(auth.calls.get.length).toBe(0);
  });

  it('refuses passkeys without PRF or without checking it was you', async () => {
    await expect(createPasskey(KEY, fakeAuthenticator({ prf: false }))).rejects.toThrow(/can't unlock keys/);
    await expect(createPasskey(KEY, fakeAuthenticator({ uv: false }))).rejects.toThrow(/didn't check it was you/);
  });

  it('turns a cancelled prompt into a plain message', async () => {
    const auth = fakeAuthenticator();
    const copy = await sealCopy({ output: new Uint8Array(32), seed: new Uint8Array(32), keyId: ID, credential: new Uint8Array([9]) });
    await expect(passkeyOutput(copy, auth)).rejects.toMatchObject({ code: 'cancelled' });
    await expect(passkeyOutput({ ...copy, kind: 'security-key' }, auth)).rejects.toThrow(/desktop app/);
  });

  it('knows when the browser can try', () => {
    expect(passkeySupported({ isSecureContext: true, PublicKeyCredential: {}, navigator: { credentials: { create() {} } } })).toBe(true);
    expect(passkeySupported({ isSecureContext: false, PublicKeyCredential: {}, navigator: { credentials: { create() {} } } })).toBe(false);
    expect(passkeySupported({ isSecureContext: true, navigator: {} })).toBe(false);
  });
});
