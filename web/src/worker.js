// Runs encryption and decryption off the main thread so the page stays responsive.
import { decryptFile, encryptFile, encryptFolder, folderToZip } from './core/sfep.js';
import { SfeError } from './core/errors.js';
import { createKey, keyFileInfo, keyId, unlockKey } from './core/keys.js';
import { openKey, PASSKEY, sealCopy } from './core/unlock.js';
import { LEVELS } from './core/format.js';
import { folderOutput } from './save.js';
import { N_, fill } from './core/text.js';

const jobs = new Map();
// Private keys unlocked for the current run, so a passphrase is checked once, not once
// per file. The page sends 'forget' when the run ends; the seeds never leave this worker.
const unlocked = new Map();

// Signing keys of your own keys learned while unlocking them, sent back with each result
// so the page can keep them (they are public; the seeds never leave this worker).
const learned = new Map();

function unlockFor(msg, key = msg.key) {
  const id = `${msg.run}:${key.id}`;
  if (!unlocked.has(id)) {
    const p = (
      key.passkey ? openKey(key.passkey.copy, key.passkey.output, keyFileInfo(key.file)) : unlockKey(key.file, key.passphrase)
    ).then((k) => {
      learned.set(key.id, k.signingKey);
      return [k.seed];
    });
    p.catch(() => unlocked.delete(id));
    unlocked.set(id, p);
  }
  return unlocked.get(id);
}

self.onmessage = async (event) => {
  const msg = event.data;
  if (msg.type === 'cancel') {
    jobs.get(msg.id)?.abort();
    return;
  }
  if (msg.type === 'forget') {
    for (const id of unlocked.keys()) if (id.startsWith(`${msg.run}:`)) unlocked.delete(id);
    return;
  }
  const controller = new AbortController();
  jobs.set(msg.id, controller);
  let last = 0;
  const onProgress = (done, total, phase) => {
    const now = performance.now();
    if (phase === 'data' && done < total && now - last < 80) return;
    last = now;
    self.postMessage({ type: 'progress', id: msg.id, done, total, phase });
  };
  // With a folder from the page, results are written straight into it as they are made.
  const folder = msg.folder ? folderOutput(msg.folder) : null;
  const opts = { onProgress, signal: controller.signal, output: folder?.output };
  try {
    let result;
    if (msg.type === 'create-key') {
      // Keys get the Standard setting, as on the desktop.
      const key = await createKey(msg.name, msg.passphrase, { params: LEVELS.standard });
      self.postMessage({ type: 'done', id: msg.id, result: key });
      return;
    } else if (msg.type === 'check-key') {
      await unlockKey(msg.file, msg.passphrase); // throws for a wrong passphrase
      self.postMessage({ type: 'done', id: msg.id, result: true });
      return;
    } else if (msg.type === 'seal-unlock') {
      // Passkey unlock: the passphrase proves it's your key, then the seed is sealed with
      // the passkey's secret. Only the sealed copy goes back to the page.
      const key = await unlockKey(msg.file, msg.passphrase);
      const copy = await sealCopy({
        output: msg.output,
        seed: key.seed,
        keyId: keyId(key.publicKey),
        credential: msg.credential,
        kind: PASSKEY,
      });
      self.postMessage({ type: 'done', id: msg.id, result: copy });
      return;
    } else if (msg.type === 'encrypt') {
      const signer = msg.signKey ? (await unlockFor(msg, msg.signKey))[0] : undefined;
      const options = { ...opts, level: msg.level, hideName: msg.hideName, recipients: msg.recipients, signer };
      const out =
        msg.item.kind === 'folder'
          ? await encryptFolder(msg.item.name, msg.item.entries, msg.password, options)
          : await encryptFile(msg.item.file, msg.password, options);
      result = { blob: out.blob, fileName: out.fileName, kind: msg.item.kind };
    } else {
      const identities = msg.key ? () => unlockFor(msg) : undefined;
      const out = await decryptFile(msg.file, msg.password || null, { ...opts, identities });
      if (out.kind === 'folder') {
        self.postMessage({ type: 'progress', id: msg.id, done: 1, total: 1, phase: 'zip' });
        const sink = folder ? await folder.output(`${out.name}.zip`) : null;
        const zip = await folderToZip(out.entries, sink);
        result = { blob: zip, fileName: `${out.name}.zip`, kind: 'folder', name: out.name, version: out.version, signer: out.signer };
      } else {
        const type = guessType(out.name);
        const blob = out.blob && type ? new Blob([out.blob], { type }) : out.blob;
        result = { blob, fileName: out.name, kind: 'file', name: out.name, version: out.version, signer: out.signer };
      }
    }
    if (folder) {
      await folder.finish();
      // The name in the folder can differ when a file with that name was already there.
      result = { ...result, blob: null, saved: true, fileName: folder.names[folder.names.length - 1] };
    }
    if (learned.size) {
      result = { ...result, signingKeys: Object.fromEntries(learned) };
      learned.clear();
    }
    self.postMessage({ type: 'done', id: msg.id, result });
  } catch (err) {
    await folder?.discard();
    const known = err instanceof SfeError;
    const saving = !known && SAVE_ERRORS[err && err.name];
    if (!known && !saving) console.error(err);
    self.postMessage({
      type: 'error',
      id: msg.id,
      code: known ? err.code : saving ? 'save' : 'internal',
      message: known ? err.message : saving || fill(N_('Something went wrong: {reason}'), { reason: err && err.message ? err.message : err }),
    });
  } finally {
    jobs.delete(msg.id);
  }
};

const SAVE_ERRORS = {
  QuotaExceededError: N_("There isn't enough free space on the disk."),
  NotAllowedError: N_("The browser didn't let the page write to that folder. Try again and allow it."),
  NoModificationAllowedError: N_("That folder can't be written to. Pick another one."),
};

const TYPES = {
  pdf: 'application/pdf', txt: 'text/plain', jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png',
  gif: 'image/gif', webp: 'image/webp', heic: 'image/heic', mp4: 'video/mp4', mov: 'video/quicktime',
  mp3: 'audio/mpeg', zip: 'application/zip', csv: 'text/csv', json: 'application/json',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
};

function guessType(name) {
  const ext = name.includes('.') ? name.split('.').pop().toLowerCase() : '';
  return TYPES[ext] || '';
}
