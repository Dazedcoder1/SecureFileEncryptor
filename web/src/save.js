// Saving results straight into a folder the user picks (File System Access API),
// so a large result is written to disk as it is made instead of being held in memory.
// Browsers without the API keep using a normal download.
import { N_, fill } from './core/text.js';

/** Results at least this big are worth saving straight to a folder. */
export const BIG = 1024 ** 3;

/** True where the page can ask for a folder and write files into it as they are made. */
export function canSaveToFolder(scope = globalThis) {
  return (
    typeof scope.showDirectoryPicker === 'function' &&
    typeof scope.FileSystemFileHandle === 'function' &&
    typeof scope.FileSystemFileHandle.prototype.createWritable === 'function'
  );
}

/** "report.pdf", "report (2).pdf", "report (3).pdf"… */
export function numberedName(name, n) {
  if (n < 2) return name;
  const dot = name.lastIndexOf('.');
  return dot > 0 ? `${name.slice(0, dot)} (${n})${name.slice(dot)}` : `${name} (${n})`;
}

async function exists(dir, name) {
  try {
    await dir.getFileHandle(name);
    return true;
  } catch (err) {
    if (err && err.name === 'NotFoundError') return false;
    // A folder or something we can't read with that name: treat it as taken.
    if (err && err.name === 'TypeMismatchError') return true;
    throw err;
  }
}

/** A name in `dir` that nothing has yet, so saving never replaces a file. */
export async function freeName(dir, name) {
  for (let n = 1; n < 10000; n++) {
    const candidate = numberedName(name, n);
    if (!(await exists(dir, candidate))) return candidate;
  }
  throw new Error(fill(N_('There are too many files named like {name} in that folder.'), { name }));
}

/**
 * Write results into `dir`. `output` matches the core's `output` option: give it a
 * file name and it opens a new file to write to. Call `finish()` when the job worked
 * and `discard()` when it didn't; the browser only puts the file in the folder when
 * it is finished, and a discarded one is removed.
 * @param {FileSystemDirectoryHandle} dir
 */
export function folderOutput(dir) {
  const open = [];
  return {
    async output(name) {
      const fileName = await freeName(dir, name);
      const handle = await dir.getFileHandle(fileName, { create: true });
      const writable = await handle.createWritable();
      open.push({ fileName, writable });
      return { write: (data) => writable.write(data) };
    },
    /** Names of the files written so far. */
    get names() {
      return open.map((o) => o.fileName);
    },
    async finish() {
      for (const o of open) await o.writable.close();
    },
    async discard() {
      for (const o of open) {
        await o.writable.abort().catch(() => {});
        await dir.removeEntry(o.fileName).catch(() => {});
      }
      open.length = 0;
    },
  };
}
