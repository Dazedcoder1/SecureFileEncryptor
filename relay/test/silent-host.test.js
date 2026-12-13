// A guest isn't left waiting on a host that stopped answering (say, a phone
// whose page went to sleep after it showed the code).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startRelay } from './helpers.js';

let relay;
before(async () => {
  relay = await startRelay({ HOST_SILENT_SECONDS: '3' });
});
after(async () => {
  await relay?.stop();
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function open(path) {
  const ws = new WebSocket(`${relay.url.replace(/^http/, 'ws')}${path}`);
  const msgs = [];
  ws.onmessage = (e) => {
    if (e.data === 'pong') return;
    const msg = typeof e.data === 'string' ? JSON.parse(e.data) : e.data;
    if (msg.t === 'ready') delete msg.resume;
    msgs.push(msg);
  };
  const closed = new Promise((resolve) => (ws.onclose = resolve));
  const opened = new Promise((resolve, reject) => {
    ws.onopen = resolve;
    ws.onerror = reject;
  });
  return { ws, msgs, closed, opened };
}

test('a host that went quiet: the guest is told at once and the room closes', async () => {
  const host = open('/v1/rooms/61?role=host');
  await host.opened;
  await sleep(4500); // no pings
  const guest = open('/v1/rooms/61?role=guest');
  await guest.closed;
  await host.closed;
  assert.deepEqual(guest.msgs, [{ t: 'error', code: 'no-room', why: 'host-away' }]);
  assert.deepEqual(host.msgs, [{ t: 'ready' }, { t: 'closed', code: 'expired', why: 'asleep' }]);
  // The number can be used for a new room straight away.
  const again = open('/v1/rooms/61?role=host');
  await again.opened;
  await sleep(300);
  assert.deepEqual(again.msgs, [{ t: 'ready' }]);
  again.ws.close();
});

test('a host that keeps pinging stays in its room', async () => {
  const host = open('/v1/rooms/62?role=host');
  await host.opened;
  const timer = setInterval(() => host.ws.send('ping'), 1000);
  await sleep(4500);
  const guest = open('/v1/rooms/62?role=guest');
  await sleep(500);
  clearInterval(timer);
  assert.deepEqual(guest.msgs, [{ t: 'ready' }]);
  assert.deepEqual(host.msgs, [{ t: 'ready' }, { t: 'peer' }]);
  guest.ws.close();
  host.ws.close();
});
