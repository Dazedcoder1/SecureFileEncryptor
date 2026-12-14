// Opening and joining rooms is limited per network address (src/limits.js).
// `wrangler dev` passes on the CF-Connecting-IP header a test sets, which
// Cloudflare itself always sets to the real address.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startRelay } from './helpers.js';
import { networkOf } from '../src/limits.js';

let relay;
before(async () => {
  relay = await startRelay({ HOST_ATTEMPTS: 3, JOIN_ATTEMPTS: 2, ATTEMPT_MINUTES: 10 });
});
after(async () => {
  await relay?.stop();
});

let next = 2000 + Math.floor(Math.random() * 5000);
const room = () => String(next++);

/** Opens a socket as if from `ip` and resolves with its first message (and the socket). */
function open(n, role, ip, resume) {
  const headers = ip ? { 'CF-Connecting-IP': ip } : {};
  const back = resume ? `&resume=${resume}` : '';
  const ws = new WebSocket(`${relay.url.replace(/^http/, 'ws')}/v1/rooms/${n}?role=${role}${back}`, { headers });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('no answer')), 10_000);
    ws.onmessage = (e) => {
      clearTimeout(timer);
      resolve({ msg: JSON.parse(e.data), ws });
    };
    ws.onerror = () => {
      clearTimeout(timer);
      reject(new Error('socket error'));
    };
  });
}

const tooMany = (msg) => {
  assert.equal(msg.t, 'error');
  assert.equal(msg.code, 'bad-request', 'older apps show the code');
  assert.equal(msg.why, 'too-many');
  assert.ok(msg.retry > 0 && msg.retry <= 600, `retry ${msg.retry}`);
};

test('network addresses: IPv4 as is, IPv6 by its /64, loopback not limited', () => {
  assert.equal(networkOf('203.0.113.7'), '203.0.113.7');
  assert.equal(networkOf('2001:db8:1:2:3:4:5:6'), '2001:db8:1:2::/64');
  assert.equal(networkOf('2001:db8:1:2::9'), '2001:db8:1:2::/64');
  assert.equal(networkOf('2001:0DB8:0001:0002:ffff::1'), '2001:db8:1:2::/64');
  assert.equal(networkOf('2001:db8::1'), '2001:db8:0:0::/64');
  assert.equal(networkOf('::ffff:203.0.113.7'), '203.0.113.7');
  assert.equal(networkOf('127.0.0.1'), null);
  assert.equal(networkOf('::1'), null);
  assert.equal(networkOf(null), null);
});

test('joining is limited per address, and other addresses carry on', async () => {
  for (let i = 0; i < 2; i++) {
    const { msg } = await open(room(), 'guest', '198.51.100.1');
    assert.deepEqual(msg, { t: 'error', code: 'no-room' });
  }
  tooMany((await open(room(), 'guest', '198.51.100.1')).msg);
  // A room that exists doesn't help: the attempt isn't passed on, so the room stays open.
  const n = room();
  const host = await open(n, 'host', '198.51.100.9');
  assert.equal(host.msg.t, 'ready');
  tooMany((await open(n, 'guest', '198.51.100.1')).msg);
  const guest = await open(n, 'guest', '198.51.100.2');
  assert.equal(guest.msg.t, 'ready', 'the room was still free for the real guest');
  host.ws.close(1000, 'bye');
  guest.ws.close(1000, 'bye');
});

test('opening rooms is limited per address, apart from joining', async () => {
  const ip = '198.51.100.3';
  const hosts = [];
  for (let i = 0; i < 3; i++) {
    const h = await open(room(), 'host', ip);
    assert.equal(h.msg.t, 'ready');
    hosts.push(h.ws);
  }
  tooMany((await open(room(), 'host', ip)).msg);
  // Joining has its own count.
  assert.deepEqual((await open(room(), 'guest', ip)).msg, { t: 'error', code: 'no-room' });
  for (const ws of hosts) ws.close(1000, 'bye');
});

test('one IPv6 /64 counts as one address', async () => {
  assert.equal((await open(room(), 'guest', '2001:db8:aa:1::1')).msg.code, 'no-room');
  assert.equal((await open(room(), 'guest', '2001:db8:aa:1::2')).msg.code, 'no-room');
  tooMany((await open(room(), 'guest', '2001:db8:aa:1:ffff::3')).msg);
  assert.equal((await open(room(), 'guest', '2001:db8:aa:2::1')).msg.code, 'no-room');
});

test('coming back to a room is not counted', async () => {
  const ip = '198.51.100.4';
  const n = room();
  const host = await open(n, 'host', '198.51.100.5');
  const guest = await open(n, 'guest', ip);
  assert.equal(guest.msg.t, 'ready');
  assert.equal((await open(room(), 'guest', ip)).msg.code, 'no-room');
  tooMany((await open(room(), 'guest', ip)).msg);
  // The guest's connection drops; it comes back with its token although its joins are used up.
  guest.ws.close(4000, 'gone');
  await new Promise((r) => setTimeout(r, 300));
  const back = await open(n, 'guest', ip, guest.msg.resume);
  assert.equal(back.msg.t, 'ready');
  assert.equal(back.msg.resumed, true);
  host.ws.close(1000, 'bye');
  back.ws.close(1000, 'bye');
});

test('tests on this computer (no address) are not limited', async () => {
  for (let i = 0; i < 5; i++) {
    assert.deepEqual((await open(room(), 'guest')).msg, { t: 'error', code: 'no-room' });
  }
});

test('attempts come back as time passes', async () => {
  // Two joins per 6 seconds: one comes back every 3 seconds.
  const quick = await startRelay({ JOIN_ATTEMPTS: 2, ATTEMPT_MINUTES: 0.1 });
  const saved = relay;
  relay = quick;
  try {
    const ip = '198.51.100.6';
    await open(room(), 'guest', ip);
    await open(room(), 'guest', ip);
    const refused = (await open(room(), 'guest', ip)).msg;
    tooMany(refused);
    assert.ok(refused.retry <= 3, `retry ${refused.retry}`);
    await new Promise((r) => setTimeout(r, refused.retry * 1000 + 300));
    assert.equal((await open(room(), 'guest', ip)).msg.code, 'no-room');
  } finally {
    relay = saved;
    await quick.stop();
  }
});
