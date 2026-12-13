// A device that steps away and doesn't come back in time ends the room.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startRelay } from './helpers.js';

let relay;
before(async () => {
  relay = await startRelay({ AWAY_SECONDS: '2' });
});
after(async () => {
  await relay?.stop();
});

function open(path) {
  const ws = new WebSocket(`${relay.url.replace(/^http/, 'ws')}${path}`);
  const msgs = [];
  let token = null;
  ws.onmessage = (e) => {
    const msg = JSON.parse(e.data);
    if (msg.t === 'ready') {
      token = msg.resume;
      delete msg.resume;
    }
    msgs.push(msg);
  };
  const closed = new Promise((resolve) => (ws.onclose = resolve));
  const opened = new Promise((resolve, reject) => {
    ws.onopen = resolve;
    ws.onerror = reject;
  });
  return { ws, msgs, closed, opened, token: () => token };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('the room closes when a device stays away too long', async () => {
  const host = open('/v1/rooms/71?role=host');
  await host.opened;
  const guest = open('/v1/rooms/71?role=guest');
  await guest.opened;
  await sleep(300);
  const token = guest.token();
  guest.ws.close();
  await host.closed;
  assert.deepEqual(host.msgs, [{ t: 'ready' }, { t: 'peer' }, { t: 'away' }, { t: 'closed', code: 'peer-left', why: 'away-too-long' }]);
  const late = open(`/v1/rooms/71?role=guest&resume=${token}`);
  await late.closed;
  assert.deepEqual(late.msgs, [{ t: 'error', code: 'no-room' }]);
});

test('coming back in time keeps the room open', async () => {
  const host = open('/v1/rooms/72?role=host');
  await host.opened;
  const guest = open('/v1/rooms/72?role=guest');
  await guest.opened;
  await sleep(300);
  guest.ws.close();
  await sleep(1000);
  const back = open(`/v1/rooms/72?role=guest&resume=${guest.token()}`);
  await back.opened;
  await sleep(2500); // past the first deadline
  assert.deepEqual(host.msgs, [{ t: 'ready' }, { t: 'peer' }, { t: 'away' }, { t: 'back' }]);
  assert.deepEqual(back.msgs, [{ t: 'ready', resumed: true }]);
  back.ws.close(1000, 'bye');
  await host.closed;
});
