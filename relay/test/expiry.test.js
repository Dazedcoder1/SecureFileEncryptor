// Rooms close by themselves when nobody joins in time.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startRelay } from './helpers.js';

let relay;
before(async () => {
  relay = await startRelay({ WAIT_MINUTES: '0.05' });
});
after(async () => {
  await relay?.stop();
});

test('a room nobody joins expires', async () => {
  const ws = new WebSocket(`${relay.url.replace(/^http/, 'ws')}/v1/rooms/42?role=host`);
  const msgs = [];
  const closed = new Promise((resolve) => (ws.onclose = resolve));
  ws.onmessage = (e) => {
    const msg = JSON.parse(e.data);
    if (msg.t === 'ready') delete msg.resume;
    msgs.push(msg);
  };
  await closed;
  assert.deepEqual(msgs, [{ t: 'ready' }, { t: 'closed', code: 'expired' }]);
});
