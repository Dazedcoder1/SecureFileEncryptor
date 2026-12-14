// The camera scanner: reads a QR code for a room code or a key fingerprint.
// Frames stay in the browser. The browser's own detector is used where there is
// one; otherwise ZXing (zxing-wasm), loaded from this site only when needed.
import { readScan } from './qr.js';
import { t } from './i18n.js';

const $ = (id) => document.getElementById(id);
const EVERY_MS = 200;
const MAX_SIDE = 800; // frames are scaled down to this before decoding

export const canScan = () => !!globalThis.navigator?.mediaDevices?.getUserMedia;

let zxing = null;
function loadZxing() {
  zxing ??= (async () => {
    const [{ prepareZXingModule, readBarcodes }, { default: wasmUrl }] = await Promise.all([
      import('zxing-wasm/reader'),
      import('zxing-wasm/reader/zxing_reader.wasm?url'),
    ]);
    // Never the CDN the library uses by default: the file comes with this site.
    prepareZXingModule({ overrides: { locateFile: (path, prefix) => (path.endsWith('.wasm') ? wasmUrl : prefix + path) }, fireImmediately: true });
    return async (image) => (await readBarcodes(image, { formats: ['QRCode'], maxNumberOfSymbols: 1 })).find((r) => r.isValid)?.text ?? null;
  })();
  return zxing;
}

async function makeDecoder() {
  if ('BarcodeDetector' in globalThis) {
    try {
      if ((await globalThis.BarcodeDetector.getSupportedFormats()).includes('qr_code')) {
        const detector = new globalThis.BarcodeDetector({ formats: ['qr_code'] });
        return async (image) => (await detector.detect(image))[0]?.rawValue ?? null;
      }
    } catch {
      // fall through to ZXing
    }
  }
  return loadZxing();
}

const WRONG = {
  room: t("That QR code isn't a room code. Scan the code shown on the other device."),
  fingerprint: t("That QR code isn't a key fingerprint. On the other device, open Keys and show the key's QR code."),
};

/**
 * Opens the scanner and resolves with { kind, value } for the first code of the wanted kind
 * ('room' or 'fingerprint'), or null if the person closes it.
 */
export function scan(kind, title) {
  const dialog = $('scan-dialog');
  const video = $('scan-video');
  const note = $('scan-note');
  $('scan-title').textContent = title;
  note.textContent = t('Point the camera at the QR code.');
  note.classList.remove('danger');
  let stream = null;
  let timer = 0;
  let done = false;

  return new Promise((resolve) => {
    const finish = (result) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      for (const track of stream?.getTracks() ?? []) track.stop();
      video.srcObject = null;
      if (dialog.open) dialog.close();
      resolve(result);
    };
    const problem = (text) => {
      note.textContent = text;
      note.classList.add('danger');
    };
    dialog.onclose = () => finish(null);
    $('scan-close').onclick = () => finish(null);
    dialog.showModal();

    (async () => {
      try {
        stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } }, audio: false });
      } catch (err) {
        problem(
          err?.name === 'NotAllowedError'
            ? t('The camera is blocked for this site. Allow it in the browser’s site settings, or type it in instead.')
            : t('No camera could be opened. Type it in instead.'),
        );
        return;
      }
      if (done) return finish(null);
      video.srcObject = stream;
      await video.play().catch(() => {});
      let decode;
      try {
        decode = await makeDecoder();
      } catch {
        problem(t("The QR reader couldn't start in this browser. Type it in instead."));
        return;
      }
      const canvas = document.createElement('canvas');
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      const tick = async () => {
        if (done) return;
        if (video.videoWidth) {
          const scale = Math.min(1, MAX_SIDE / Math.max(video.videoWidth, video.videoHeight));
          canvas.width = Math.round(video.videoWidth * scale);
          canvas.height = Math.round(video.videoHeight * scale);
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          const text = await decode(ctx.getImageData(0, 0, canvas.width, canvas.height)).catch(() => null);
          if (text !== null) {
            const found = readScan(text);
            if (found.kind === kind) return finish(found);
            problem(WRONG[kind]);
          }
        }
        timer = setTimeout(tick, EVERY_MS);
      };
      tick();
    })();
  });
}
