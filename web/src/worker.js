// Runs encryption and decryption off the main thread so the page stays responsive.
import { decryptFile, encryptFile, encryptFolder, folderToZip } from './core/sfep.js';
import { SfeError } from './core/errors.js';

const jobs = new Map();

self.onmessage = async (event) => {
  const msg = event.data;
  if (msg.type === 'cancel') {
    jobs.get(msg.id)?.abort();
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
  const opts = { onProgress, signal: controller.signal };
  try {
    let result;
    if (msg.type === 'encrypt') {
      const options = { ...opts, level: msg.level, hideName: msg.hideName };
      const out =
        msg.item.kind === 'folder'
          ? await encryptFolder(msg.item.name, msg.item.entries, msg.password, options)
          : await encryptFile(msg.item.file, msg.password, options);
      result = { blob: out.blob, fileName: out.fileName, kind: msg.item.kind };
    } else {
      const out = await decryptFile(msg.file, msg.password, opts);
      if (out.kind === 'folder') {
        self.postMessage({ type: 'progress', id: msg.id, done: 1, total: 1, phase: 'zip' });
        const zip = await folderToZip(out.entries);
        result = { blob: zip, fileName: `${out.name}.zip`, kind: 'folder', name: out.name, version: out.version };
      } else {
        const type = guessType(out.name);
        const blob = type ? new Blob([out.blob], { type }) : out.blob;
        result = { blob, fileName: out.name, kind: 'file', name: out.name, version: out.version };
      }
    }
    self.postMessage({ type: 'done', id: msg.id, result });
  } catch (err) {
    const known = err instanceof SfeError;
    if (!known) console.error(err);
    self.postMessage({
      type: 'error',
      id: msg.id,
      code: known ? err.code : 'internal',
      message: known ? err.message : `Something went wrong: ${err && err.message ? err.message : err}`,
    });
  } finally {
    jobs.delete(msg.id);
  }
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
