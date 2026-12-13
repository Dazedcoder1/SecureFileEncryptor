import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

/**
 * Start the relay with `wrangler dev` on a free port, or use SFE_RELAY_URL.
 * Resolves to { url, stop }.
 */
export async function startRelay(vars = {}) {
  if (process.env.SFE_RELAY_URL && !Object.keys(vars).length) return { url: process.env.SFE_RELAY_URL.replace(/\/$/, ''), stop: async () => {} };
  // Several test files may start a relay at once, so pick fresh ports and try again on a clash.
  for (let attempt = 1; ; attempt++) {
    try {
      return await launch(vars);
    } catch (e) {
      if (attempt >= 4 || !/already in use/i.test(e.message)) throw e;
    }
  }
}

async function launch(vars) {
  const port = 20000 + Math.floor(Math.random() * 20000);
  const inspector = 40000 + Math.floor(Math.random() * 20000);
  const child = spawn(
    process.execPath,
    [path.join(root, 'node_modules/wrangler/bin/wrangler.js'), 'dev', '--port', String(port), '--inspector-port', String(inspector), '--ip', '127.0.0.1', '--show-interactive-dev-session=false', '--persist-to', mkdtempSync(path.join(tmpdir(), 'sfe-relay-')), ...Object.entries(vars).flatMap(([k, v]) => ['--var', `${k}:${v}`])],
    { cwd: root, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, WRANGLER_SEND_METRICS: 'false', CI: '1' } },
  );
  let log = '';
  child.stdout.on('data', (d) => (log += d));
  child.stderr.on('data', (d) => (log += d));
  const url = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 90_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`wrangler dev exited:\n${log}`);
    try {
      const r = await fetch(url);
      if (r.ok) break;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  if (Date.now() >= deadline) {
    child.kill();
    throw new Error(`wrangler dev did not start:\n${log}`);
  }
  return {
    url,
    stop: async () => {
      child.kill('SIGTERM');
      await new Promise((r) => (child.exitCode !== null ? r() : child.once('exit', r)));
    },
  };
}
