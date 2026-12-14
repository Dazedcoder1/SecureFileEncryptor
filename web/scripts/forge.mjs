// Build forged signed files for tests (test/signing.test.js, scripts/make-vectors.mjs).
import { segmentNonce } from '../src/core/format.js';
import { importAesKey, subtle } from '../src/core/kdf.js';
import { headerV3Size, readHeaderV3, unwrapFileKey } from '../src/core/v3.js';

const toBytes = async (blob) => new Uint8Array(await blob.arrayBuffer());

/**
 * Decrypt a version 5 file's segments with the private key `seed` and seal
 * `change(segments)` again under the same header: what anyone the file was sent to
 * could try. For tests only.
 */
export async function reseal(seed, blob, change) {
  const raw = await toBytes(blob);
  const header = readHeaderV3(raw.subarray(0, headerV3Size(raw.subarray(0, 19))));
  const headerBytes = raw.subarray(0, headerV3Size(raw));
  const key = await importAesKey(await unwrapFileKey(header, [seed]));
  const plain = [];
  let pos = headerBytes.length;
  while (pos < raw.length) {
    const len = new DataView(raw.buffer, raw.byteOffset + pos).getUint32(0);
    const end = pos + 4 + len;
    const iv = segmentNonce(header.noncePrefix, plain.length, end === raw.length);
    plain.push(new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: headerBytes, tagLength: 128 }, key, raw.subarray(pos + 4, end))));
    pos = end;
  }
  const next = change(plain);
  const parts = [headerBytes];
  for (let i = 0; i < next.length; i++) {
    const iv = segmentNonce(header.noncePrefix, i, i === next.length - 1);
    const ct = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: headerBytes, tagLength: 128 }, key, next[i]));
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, ct.length);
    parts.push(len, ct);
  }
  return new File(parts, 'forged.sfep');
}
