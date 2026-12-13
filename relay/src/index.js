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
// hibernation API, so a room that is waiting costs nothing.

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
    const stub = env.ROOMS.get(env.ROOMS.idFromName(room));
    return stub.fetch(request);
  },
};

// Browsers can't read the HTTP status of a refused WebSocket, so refusals are
// sent as a message on an accepted socket that is then closed.
function refuse(code) {
  const [client, server] = Object.values(new WebSocketPair());
  server.accept();
  server.send(JSON.stringify({ t: 'error', code }));
  server.close(4000, code);
  return new Response(null, { status: 101, webSocket: client });
}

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
    const role = new URL(request.url).searchParams.get('role');
    const [client, server] = Object.values(new WebSocketPair());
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
    if (role === 'host') {
      await this.ctx.storage.deleteAll();
      await this.ctx.storage.put('created', Date.now());
      await this.ctx.storage.setAlarm(Date.now() + this.minutes('WAIT_MINUTES', 15) * 60_000);
      send(server, { t: 'ready' });
    } else {
      // A room takes one guest only. If the code was wrong, or someone else got
      // in first, the room closes and the sender starts a new one.
      await this.ctx.storage.put('used', true);
      await this.ctx.storage.setAlarm(Date.now() + this.minutes('MAX_HOURS', 6) * 3_600_000);
      send(server, { t: 'ready' });
      for (const h of hosts) send(h, { t: 'peer' });
    }
    return new Response(null, { status: 101, webSocket: client });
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
      send(ws, { t: 'error', code: 'no-peer' });
      return;
    }
    for (const o of other) {
      try {
        o.send(message);
      } catch {
        await this.shutdown('peer-left');
        return;
      }
    }
  }

  async webSocketClose(ws) {
    await this.leave(ws);
  }

  async webSocketError(ws) {
    await this.leave(ws);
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

  async shutdown(code) {
    for (const o of this.ctx.getWebSockets()) {
      send(o, { t: 'closed', code });
      closeWith(o, 1000, code);
    }
    await this.clear();
  }

  async clear() {
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
  }

  async alarm() {
    await this.shutdown('expired');
  }
}
