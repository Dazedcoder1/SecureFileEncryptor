import { defineConfig, loadEnv } from 'vite';
import { offlinePlugin } from './scripts/offline.mjs';
import { versionHtml } from './scripts/version.mjs';

// The room server's address is fixed at build time (VITE_SFE_RELAY_URL), and the
// page's Content-Security-Policy allows connections to that one server only.
function relayCsp(relayUrl) {
  let origins = '';
  if (relayUrl) {
    const u = new URL(relayUrl);
    if (!/^(https|wss):$/.test(u.protocol) && !['localhost', '127.0.0.1'].includes(u.hostname)) {
      throw new Error('VITE_SFE_RELAY_URL must be an https:// address');
    }
    const host = u.host;
    const secure = u.protocol === 'https:' || u.protocol === 'wss:';
    origins = secure ? ` https://${host} wss://${host}` : ` http://${host} ws://${host}`;
  }
  return {
    name: 'sfe-relay-csp',
    transformIndexHtml(html) {
      return html.replace("connect-src 'self'", `connect-src 'self'${origins}`);
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), 'VITE_');
  const relay = (process.env.VITE_SFE_RELAY_URL ?? env.VITE_SFE_RELAY_URL ?? '').trim();
  return {
    base: './',
    plugins: [relayCsp(relay), { name: 'sfe-version', transformIndexHtml: (html) => versionHtml(html) }, offlinePlugin()],
    build: {
      target: 'es2022',
      modulePreload: { polyfill: false },
      assetsInlineLimit: 0,
    },
    worker: { format: 'es' },
    test: { include: ['test/**/*.test.js'], testTimeout: 30_000 },
  };
});
