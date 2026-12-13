// Runs the relay with `wrangler dev` (no Cloudflare account needed) and checks
// how rooms behave. Set SFE_RELAY_URL to test a relay that is already running.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startRelay } from './helpers.js';

let relay;
before(async () => {
  relay = await startRelay();
});
after(async () => {
  await relay?.stop();
});

const room = () => String(1000 + Math.floor(Math.random() * 8999));

function connect(n, role, resume) {
  const ws = new WebSocket(`${relay.url.replace(/^http/, 'ws')}/v1/rooms/${n}?role=${role}${resume ? `&resume=${resume}` : ''}`);
  ws.binaryType = 'arraybuffer';
  const queue = [];
  const waiters = [];
  const push = (item) => {
    const w = waiters.shift();
    if (w) w(item);
    else queue.push(item);
  };
  const handle = { ws, next: null, token: null };
  ws.onmessage = (e) => {
    if (typeof e.data !== 'string') return push(new Uint8Array(e.data));
    const msg = JSON.parse(e.data);
    // Each device gets its own token for coming back to the room; keep it aside.
    if (msg.t === 'ready') {
      assert.match(msg.resume, /^[0-9a-f]{32}$/);
      handle.token = msg.resume;
      delete msg.resume;
    }
    push(msg);
  };
  ws.onclose = (e) => push({ t: 'socket-closed', code: e.code });
  const next = (ms = 10_000) =>
    queue.length
      ? Promise.resolve(queue.shift())
      : new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('timed out waiting for a message')), ms);
          waiters.push((item) => {
            clearTimeout(timer);
            resolve(item);
          });
        });
  handle.next = next;
  return handle;
}

test('health check', async () => {
  const r = await fetch(relay.url);
  assert.deepEqual(await r.json(), { service: 'sfe-relay', protocol: 1 });
});

test('two devices meet and messages pass both ways unchanged', async () => {
  const n = room();
  const host = connect(n, 'host');
  assert.deepEqual(await host.next(), { t: 'ready' });
  const guest = connect(n, 'guest');
  assert.deepEqual(await guest.next(), { t: 'ready' });
  assert.deepEqual(await host.next(), { t: 'peer' });

  const big = new Uint8Array(200_000).map((_, i) => i % 251);
  host.ws.send(big);
  assert.deepEqual(await guest.next(), big);
  guest.ws.send(new Uint8Array([1, 2, 3]));
  assert.deepEqual(await host.next(), new Uint8Array([1, 2, 3]));

  guest.ws.close(1000, 'bye');
  assert.deepEqual(await host.next(), { t: 'closed', code: 'peer-left' });
  assert.equal((await host.next()).t, 'socket-closed');
});

test('a guest needs a room, and a room takes one guest', async () => {
  const n = room();
  const lost = connect(n, 'guest');
  assert.deepEqual(await lost.next(), { t: 'error', code: 'no-room' });

  const host = connect(n, 'host');
  assert.deepEqual(await host.next(), { t: 'ready' });
  const second = connect(n, 'host');
  assert.deepEqual(await second.next(), { t: 'error', code: 'taken' });

  const guest = connect(n, 'guest');
  assert.deepEqual(await guest.next(), { t: 'ready' });
  const late = connect(n, 'guest');
  assert.deepEqual(await late.next(), { t: 'error', code: 'full' });

  host.ws.close(1000, 'bye');
  assert.deepEqual(await guest.next(), { t: 'closed', code: 'peer-left' });
});

test('a device whose connection drops can come back and carry on', async () => {
  const n = room();
  const host = connect(n, 'host');
  await host.next();
  const guest = connect(n, 'guest');
  await guest.next();
  await host.next(); // peer

  // The guest's phone opens its file picker and the connection drops.
  guest.ws.close();
  assert.deepEqual(await host.next(), { t: 'away' });
  // What the host sends meanwhile goes nowhere, with no error back.
  host.ws.send(new Uint8Array([9]));
  // Nobody else can take the guest's place.
  const other = connect(n, 'guest');
  assert.deepEqual(await other.next(), { t: 'error', code: 'full' });
  const wrong = connect(n, 'guest', 'f'.repeat(32));
  assert.deepEqual(await wrong.next(), { t: 'error', code: 'no-room' });
  const asHost = connect(n, 'host', guest.token);
  assert.deepEqual(await asHost.next(), { t: 'error', code: 'no-room' });

  const back = connect(n, 'guest', guest.token);
  assert.deepEqual(await back.next(), { t: 'ready', resumed: true });
  assert.equal(back.token, guest.token);
  assert.deepEqual(await host.next(), { t: 'back' });
  host.ws.send(new Uint8Array([1, 2]));
  assert.deepEqual(await back.next(), new Uint8Array([1, 2]));
  back.ws.send(new Uint8Array([3]));
  assert.deepEqual(await host.next(), new Uint8Array([3]));

  back.ws.close(1000, 'bye');
  assert.deepEqual(await host.next(), { t: 'closed', code: 'peer-left' });
});

test('a device that comes back on a new connection replaces its old one', async () => {
  const n = room();
  const host = connect(n, 'host');
  await host.next();
  const guest = connect(n, 'guest');
  await guest.next();
  await host.next(); // peer
  // The relay may not have noticed the old connection is gone yet.
  const again = connect(n, 'host', host.token);
  assert.deepEqual(await again.next(), { t: 'ready', resumed: true });
  assert.deepEqual(await guest.next(), { t: 'back' });
  // When the old connection finally ends, the room carries on.
  host.ws.close();
  await new Promise((r) => setTimeout(r, 300));
  guest.ws.send(new Uint8Array([7]));
  assert.deepEqual(await again.next(), new Uint8Array([7]));
  again.ws.close(1000, 'bye');
  assert.deepEqual(await guest.next(), { t: 'closed', code: 'peer-left' });
});

test('a room nobody has joined yet closes when the host leaves', async () => {
  const n = room();
  const host = connect(n, 'host');
  await host.next();
  host.ws.close();
  await host.next();
  await new Promise((r) => setTimeout(r, 300));
  const back = connect(n, 'host', host.token);
  assert.deepEqual(await back.next(), { t: 'error', code: 'no-room' });
});

test('the room is free again once both devices left', async () => {
  const n = room();
  const a = connect(n, 'host');
  await a.next();
  a.ws.close();
  await a.next();
  await new Promise((r) => setTimeout(r, 300));
  const b = connect(n, 'host');
  assert.deepEqual(await b.next(), { t: 'ready' });
  b.ws.close();
});

test('bad requests are refused', async () => {
  for (const path of ['/v1/rooms/0?role=host', '/v1/rooms/12345?role=host', '/v1/rooms/7?role=admin']) {
    const ws = new WebSocket(`${relay.url.replace(/^http/, 'ws')}${path}`);
    const msg = await new Promise((resolve) => (ws.onmessage = (e) => resolve(JSON.parse(e.data))));
    assert.deepEqual(msg, { t: 'error', code: 'bad-request' });
  }
});

test('keep-alive pings are answered', async () => {
  const n = room();
  const host = connect(n, 'host');
  await host.next();
  const pong = new Promise((resolve) => {
    const prev = host.ws.onmessage;
    host.ws.onmessage = (e) => (e.data === 'pong' ? resolve(true) : prev(e));
  });
  host.ws.send('ping');
  assert.equal(await pong, true);
  host.ws.close();
});
