// Temporary: open rooms between two real Chromium pages, many times, and log
// where each one stops. Usage: node browser-rooms.mjs <siteUrl> <runs>
import { chromium } from 'playwright';

const site = process.argv[2];
const runs = Number(process.argv[3] || 10);
const browser = await chromium.launch();

async function page(name, direct) {
  const ctx = await browser.newContext();
  const p = await ctx.newPage();
  p.on('console', (m) => console.log(`  [${name} console] ${m.type()}: ${m.text()}`));
  p.on('pageerror', (e) => console.log(`  [${name} error] ${e.message}`));
  await p.goto(`${site}#rooms`);
  if (!direct) await p.evaluate(() => localStorage.setItem('sfe-room-direct', 'off'));
  await p.reload();
  return { p, ctx, name };
}

const status = async (x) =>
  x.p.evaluate(() => {
    const t = document.getElementById('room-status-title')?.textContent;
    const s = document.getElementById('room-status-sub')?.textContent;
    const live = !document.getElementById('room-live').hidden;
    const wait = !document.getElementById('room-wait').hidden;
    const banner = document.getElementById('room-banner').hidden ? '' : document.getElementById('room-banner-text').textContent;
    return `${wait ? 'WAIT ' : ''}${live ? `${t} / ${s}` : '-'}${banner ? ` [banner: ${banner}]` : ''}`;
  });

async function one(label, { hostDirect = true, guestDirect = true, freezeHostMs = 0 } = {}) {
  const host = await page('host', hostDirect);
  const guest = await page('guest', guestDirect);
  const t0 = Date.now();
  await host.p.click('#room-host');
  await host.p.waitForFunction(() => !document.getElementById('room-wait').hidden, null, { timeout: 30000 });
  const code = (await host.p.textContent('#room-code')).trim();
  let cdp;
  if (freezeHostMs) {
    cdp = await host.ctx.newCDPSession(host.p);
    await cdp.send('Page.setWebLifecycleState', { state: 'frozen' });
  }
  await guest.p.fill('#room-code-input', code);
  await guest.p.click('#room-join');
  const seen = { host: [], guest: [] };
  let result = 'stuck';
  for (let i = 0; i < 180; i++) {
    if (freezeHostMs && Date.now() - t0 > freezeHostMs && cdp) {
      await cdp.send('Page.setWebLifecycleState', { state: 'active' });
      cdp = null;
    }
    const hs = cdp ? '(frozen)' : await status(host);
    const gs = await status(guest);
    const ms = Date.now() - t0;
    if (seen.host.at(-1)?.[1] !== hs) seen.host.push([ms, hs]);
    if (seen.guest.at(-1)?.[1] !== gs) seen.guest.push([ms, gs]);
    if (hs.startsWith('Connected') && gs.startsWith('Connected')) {
      result = `ok in ${ms} ms`;
      break;
    }
    if (hs.startsWith('Room closed') || gs.startsWith('Room closed')) {
      result = `closed after ${ms} ms`;
      break;
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  console.log(`${label}: ${result} (code ${code})`);
  for (const [who, list] of Object.entries(seen)) for (const [ms, s] of list) console.log(`    ${who} ${ms}ms ${s}`);
  await host.ctx.close();
  await guest.ctx.close();
  return result;
}

const tally = {};
const cases = [
  ['direct on both', {}],
  ['relay only', { hostDirect: false, guestDirect: false }],
  ['host direct, guest relay', { guestDirect: false }],
  ['host page frozen 20s after code', { freezeHostMs: 20000 }],
  ['host page frozen 40s after code', { freezeHostMs: 40000 }],
];
for (const [label, opts] of cases) {
  const n = label.startsWith('host page frozen') ? 1 : runs;
  for (let i = 0; i < n; i++) {
    const r = await one(`${label} #${i + 1}`, opts);
    const k = `${label}: ${r.split(' ')[0]}`;
    tally[k] = (tally[k] || 0) + 1;
  }
}
console.log('SUMMARY', JSON.stringify(tally, null, 1));
await browser.close();
