// Room relay for Secure File Encryptor.
//
// Two devices meet in a room named by a short number (the first part of a room
// code like 7-guitar-orbit). The relay passes binary messages from one device to
// the other and nothing else. Everything the devices send is already end-to-end
// encrypted with a key that the rest of the room code sets up (SPAKE2, see
// docs/ROOMS.md), so the relay can't read files, names or sizes beyond the
// length of each message. Nothing is stored: a message is forwarded as it
// arrives, and the room is gone as soon as either device leaves.
//
// Each room is one Durable Object, keyed by its number. It uses the WebSocket
// hibernation API, so a room that is waiting costs nothing. A second kind of
// Durable Object counts how often each network address opens and joins rooms.

import { attemptsLeft, Limits } from './limits.js';

export { Limits };

const ROOM_RE = /^[1-9][0-9]{0,3}$/;
const MAX_FRAME = 1024 * 1024;

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*', 'cache-control': 'no-store' },
  });

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/' || url.pathname === '/v1') {
      return json({ service: 'sfe-relay', protocol: 1 });
    }
    const m = url.pathname.match(/^\/v1\/rooms\/([^/]+)$/);
    if (!m) return json({ error: 'not-found' }, 404);
    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
      return json({ error: 'websocket-required' }, 426);
    }
    const room = m[1];
    const role = url.searchParams.get('role');
    if (!ROOM_RE.test(room) || (role !== 'host' && role !== 'guest')) {
      return refuse('bad-request');
    }
    // Opening and joining rooms is limited per network address, so a script
    // can't walk through every room number. Coming back to a room needs its
    // secret token, so that isn't counted.
    if (!url.searchParams.get('resume')) {
      const wait = await attemptsLeft(request, env, role);
      if (wait > 0) return refuse('bad-request', { why: 'too-many', retry: wait });
    }
    const stub = env.ROOMS.get(env.ROOMS.idFromName(room));
    return stub.fetch(request);
  },
};

// Browsers can't read the HTTP status of a refused WebSocket, so refusals are
// sent as a message on an accepted socket that is then closed.
function refuse(code, extra = {}) {
  const [client, server] = Object.values(new WebSocketPair());
  server.accept();
  server.send(JSON.stringify({ t: 'error', code, ...extra }));
  server.close(4000, code);
  return new Response(null, { status: 101, webSocket: client });
}

const newToken = () => {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
};

const send = (ws, msg) => {
  try {
    ws.send(typeof msg === 'string' ? msg : JSON.stringify(msg));
  } catch {
    /* already closed */
  }
};
const closeWith = (ws, code, reason) => {
  try {
    ws.close(code, reason);
  } catch {
    /* already closed */
  }
};

export class Room {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    // Keep-alive pings are answered without waking the room.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  minutes(name, fallback) {
    const v = Number(this.env[name]);
    return Number.isFinite(v) && v > 0 ? v : fallback;
  }

  sockets(role) {
    return this.ctx.getWebSockets(role);
  }

  async fetch(request) {
    const params = new URL(request.url).searchParams;
    const role = params.get('role');
    const resume = params.get('resume');
    const [client, server] = Object.values(new WebSocketPair());
    if (resume) return this.rejoin(role, resume, client, server);
    const hosts = this.sockets('host');
    const guests = this.sockets('guest');
    const used = await this.ctx.storage.get('used');

    let error = null;
    let why = null;
    if (role === 'host') {
      if (hosts.length || guests.length) error = 'taken';
    } else if (!hosts.length) {
      error = 'no-room';
    } else if (guests.length || used) {
      error = 'full';
    } else if (await this.hostAway(hosts)) {
      // The device that made the room has stopped answering, most likely a phone
      // whose page went to sleep. Close the room now rather than leave the guest
      // waiting on a device that can't reply. Older apps know 'no-room'; newer
      // ones show the reason in 'why'.
      for (const h of hosts) {
        send(h, { t: 'closed', code: 'expired', why: 'asleep' });
        closeWith(h, 1000, 'asleep');
      }
      await this.clear();
      error = 'no-room';
      why = 'host-away';
    }
    if (error) {
      server.accept();
      server.send(JSON.stringify(why ? { t: 'error', code: error, why } : { t: 'error', code: error }));
      server.close(4000, error);
      return new Response(null, { status: 101, webSocket: client });
    }

    this.ctx.acceptWebSocket(server, [role]);
    // A device whose connection drops (a phone picking a file, a change of
    // network) can come back with this token and carry on.
    const token = newToken();
    if (role === 'host') {
      await this.ctx.storage.deleteAll();
      await this.ctx.storage.put({ created: Date.now(), 'token:host': token });
      await this.ctx.storage.setAlarm(Date.now() + this.minutes('WAIT_MINUTES', 15) * 60_000);
      send(server, { t: 'ready', resume: token });
    } else {
      // A room takes one guest only. If the code was wrong, or someone else got
      // in first, the room closes and the sender starts a new one.
      const ends = Date.now() + this.minutes('MAX_HOURS', 6) * 3_600_000;
      await this.ctx.storage.put({ used: true, ends, 'token:guest': token });
      await this.ctx.storage.setAlarm(ends);
      send(server, { t: 'ready', resume: token });
      for (const h of hosts) send(h, { t: 'peer' });
    }
    return new Response(null, { status: 101, webSocket: client });
  }

  /** A device that dropped out of a room it was in comes back. */
  async rejoin(role, token, client, server) {
    const refuseWith = (code) => {
      server.accept();
      server.send(JSON.stringify({ t: 'error', code }));
      server.close(4000, code);
      return new Response(null, { status: 101, webSocket: client });
    };
    if (role !== 'host' && role !== 'guest') return refuseWith('bad-request');
    const stored = await this.ctx.storage.get(['used', `token:${role}`]);
    if (!stored.get('used') || stored.get(`token:${role}`) !== token) return refuseWith('no-room');
    // An old connection of this device that the relay still thinks is open is replaced.
    const old = this.sockets(role);
    this.ctx.acceptWebSocket(server, [role]);
    for (const o of old) closeWith(o, 4001, 'replaced');
    await this.ctx.storage.delete(`away:${role}`);
    await this.scheduleAlarm();
    send(server, { t: 'ready', resume: token, resumed: true });
    for (const o of this.sockets(role === 'host' ? 'guest' : 'host')) send(o, { t: 'back' });
    return new Response(null, { status: 101, webSocket: client });
  }

  /** The next alarm: when the room ends, or when a device that stepped away runs out of time. */
  async scheduleAlarm() {
    const s = await this.ctx.storage.get(['ends', 'away:host', 'away:guest']);
    const times = [s.get('ends'), s.get('away:host'), s.get('away:guest')].filter((t) => typeof t === 'number');
    if (times.length) await this.ctx.storage.setAlarm(Math.min(...times));
  }

  /**
   * True when every host socket has been silent for longer than
   * HOST_SILENT_SECONDS. Devices send "ping" every 25 seconds while they wait
   * (a page in the background may slow that to about once a minute), and the
   * relay notes when it last answered one.
   */
  async hostAway(hosts) {
    const limit = this.minutes('HOST_SILENT_SECONDS', 150) * 1000;
    const created = (await this.ctx.storage.get('created')) ?? 0;
    let seen = created;
    for (const h of hosts) {
      const t = this.ctx.getWebSocketAutoResponseTimestamp?.(h);
      if (t) seen = Math.max(seen, t.getTime());
    }
    return seen > 0 && Date.now() - seen > limit;
  }

  async webSocketMessage(ws, message) {
    if (typeof message === 'string') {
      // The only text a device sends is "ping", answered by the auto-response.
      return;
    }
    const [role] = this.ctx.getTags(ws);
    const other = this.sockets(role === 'host' ? 'guest' : 'host');
    if (message.byteLength > MAX_FRAME) {
      await this.shutdown('too-large');
      return;
    }
    if (!other.length) {
      // While the other device is away, what it misses is sent again by the
      // sender once it is back (see docs/ROOMS.md), so the relay keeps nothing.
      if (!(await this.ctx.storage.get('used'))) send(ws, { t: 'error', code: 'no-peer' });
      return;
    }
    for (const o of other) {
      try {
        o.send(message);
      } catch {
        /* that connection is closing; its close handler decides what happens */
      }
    }
  }

  async webSocketClose(ws, code, reason) {
    await this.dropped(ws, code === 1000 && reason === 'bye');
  }

  async webSocketError(ws) {
    await this.dropped(ws, false);
  }

  /**
   * A device's connection ended. Leaving on purpose ends the room. Otherwise,
   * once both devices are in, the room waits AWAY_SECONDS for it to come back.
   */
  async dropped(ws, onPurpose) {
    const [role] = this.ctx.getTags(ws);
    // Replaced by a newer connection of the same device: nothing changed.
    if (this.sockets(role).some((o) => o !== ws)) return;
    if (onPurpose || !(await this.ctx.storage.get('used'))) {
      await this.leave(ws);
      return;
    }
    // With nobody left in the room there is no one to come back to.
    const others = this.sockets(role === 'host' ? 'guest' : 'host');
    if (!others.length) {
      await this.leave(ws);
      return;
    }
    await this.ctx.storage.put(`away:${role}`, Date.now() + this.minutes('AWAY_SECONDS', 180) * 1000);
    await this.scheduleAlarm();
    for (const o of others) send(o, { t: 'away' });
  }

  async leave(ws) {
    closeWith(ws, 1000, 'bye');
    for (const o of this.ctx.getWebSockets()) {
      if (o === ws) continue;
      send(o, { t: 'closed', code: 'peer-left' });
      closeWith(o, 1000, 'peer-left');
    }
    await this.clear();
  }

  async shutdown(code, why) {
    for (const o of this.ctx.getWebSockets()) {
      send(o, why ? { t: 'closed', code, why } : { t: 'closed', code });
      closeWith(o, 1000, code);
    }
    await this.clear();
  }

  async clear() {
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
  }

  async alarm() {
    const s = await this.ctx.storage.get(['used', 'ends', 'away:host', 'away:guest']);
    const now = Date.now();
    if (!s.get('used') || now >= (s.get('ends') ?? 0)) {
      await this.shutdown('expired');
      return;
    }
    if (now >= (s.get('away:host') ?? Infinity) || now >= (s.get('away:guest') ?? Infinity)) {
      await this.shutdown('peer-left', 'away-too-long');
      return;
    }
    await this.scheduleAlarm();
  }
}
