// A room session: two devices joined by a room code, sending files to each
// other end-to-end encrypted. The protocol is described in docs/ROOMS.md.
//
// Works in browsers and in Node 22 (tests). Pass RTCPeerConnection to try a
// direct device-to-device link; without it everything goes through the relay,
// still encrypted.
import { makeCode, nameplateFor, parseCode } from './code.js';
import { finish, passwordScalar, sameBytes, start, trafficKeys } from './spake2.js';
import { createSHA256 } from 'hash-wasm';
import { safeFilename, safeFolders } from '../core/names.js';
import { N_, fill } from '../core/text.js';

export const PROTOCOL = 1; // "v" in hello; never changes
export const PROTOCOL_MAX = 2; // "max" in hello: protocol 2 adds folders and continuing (docs/ROOMS.md)
export const CHUNK = 64 * 1024;
const WINDOW = 4 * 1024 * 1024; // unacknowledged bytes in flight
const ACK_EVERY = 1024 * 1024;
const MAX_FILES = 1000;
const MAX_FILES_2 = 10_000;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const FRAME_PAKE = 0x50; // 'P'
const FRAME_CONFIRM = 0x43; // 'C'
const FRAME_SEALED = 0x45; // 'E'
const FRAME_RESUME = 0x52; // 'R': after a dropped connection, how many sealed frames arrived
const FRAME_RESENT = 0x46; // 'F': a sealed frame sent again, with its number
const MSG_JSON = 0x01;
const MSG_DATA = 0x02;
const DIRECT_WAIT_MS = 8000;
const DIRECT_FOLLOW_MS = 5000;
const EXCHANGE_TIMEOUT_MS = 30_000;
const SLOW_EXCHANGE_MS = 8000; // then say what we're waiting for
const CONNECT_TIMEOUT_MS = 15_000; // one try at reaching the relay
const CONNECT_TRIES = 3;
const RESUME_MS = 3 * 60_000; // how long a device that dropped out keeps trying to come back
const RESUME_RETRY_MS = 2000;
const RING_BYTES = 12 * 1024 * 1024; // sent frames kept to send again after a drop
const PONG_LATE_MS = 20_000; // a ping unanswered this long: the connection is gone

export const MESSAGES = {
  'no-room': N_("There's no room with that code. Check the number, or ask for a new code."),
  full: N_('Someone has already joined that room. Ask the sender for a new code.'),
  'wrong-code':
    N_("The code didn't match, so the room closed. If you typed it, check it with the other person. A new room is needed either way."),
  'peer-left': N_('The other device left the room.'),
  expired: N_('The room closed because it was open too long.'),
  'too-large': N_('The room closed: a message was too large.'),
  taken: N_('Could not open a room right now. Try again.'),
  network: N_("Couldn't reach the room server. Check your internet connection and try again."),
  timeout: N_('The other device stopped responding.'),
  protocol: N_('The other device sent something this version does not understand.'),
  'direct-lost': N_('The direct connection to the other device dropped.'),
  'away-too-long': N_("The other device didn't come back in time, so the room closed."),
  'lost-connection': N_("This device lost its connection to the room and couldn't get back in time, so the room closed."),
  'bad-request': N_('The room server refused the request.'),
  'too-many': N_('Too many attempts from this network. Try again later.'),
  'host-away':
    N_("The device that made this room isn't answering anymore. Its page may have gone to sleep. Ask them for a new code, and to keep the room open on screen until you join."),
  asleep:
    N_('The room closed because this page was asleep when the other device tried to join. Start a new room, and keep this page open on screen until they join.'),
};

/** The message for a relay notice: newer relays explain more in 'why'. */
const reasonFor = (msg) => (msg.why && MESSAGES[msg.why] ? msg.why : msg.code);

const te = new TextEncoder();
const td = new TextDecoder();

class Emitter {
  constructor() {
    this.handlers = new Map();
  }
  on(type, fn) {
    if (!this.handlers.has(type)) this.handlers.set(type, new Set());
    this.handlers.get(type).add(fn);
    return () => this.handlers.get(type)?.delete(fn);
  }
  emit(type, detail) {
    for (const fn of this.handlers.get(type) ?? []) {
      try {
        fn(detail);
      } catch (e) {
        console.error(e);
      }
    }
  }
}

/** Collects a received file in memory as a Blob, letting the browser page it to disk. */
export function blobSink(meta) {
  let blob = new Blob([]);
  let parts = [];
  let held = 0;
  return {
    async write(chunk) {
      parts.push(chunk);
      held += chunk.length;
      if (held >= 16 * 1024 * 1024) {
        blob = new Blob([blob, ...parts]);
        parts = [];
        held = 0;
      }
    },
    async close() {
      return new Blob([blob, ...parts], { type: meta.type || 'application/octet-stream' });
    },
    async abort() {
      parts = [];
    },
  };
}

/** The bytes of each file the receiver has already ("from" in its accept), or null if that makes no sense. */
export function startsFrom(raw, files) {
  const starts = new Map();
  if (raw === undefined || raw === null) return starts;
  if (!Array.isArray(raw)) return null;
  for (const e of raw) {
    const i = e?.i;
    const n = e?.bytes;
    if (!Number.isSafeInteger(i) || !Number.isSafeInteger(n) || i < 0 || i >= files.length || n < 0 || n > files[i].size || starts.has(i)) return null;
    if (n) starts.set(i, n);
  }
  return starts;
}

const counterBytes = (n) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
};
const readCounter = (frame, at) => Number(new DataView(frame.buffer, frame.byteOffset + at, 8).getBigUint64(0));

const nonceFor = (n) => {
  const iv = new Uint8Array(12);
  new DataView(iv.buffer).setBigUint64(4, BigInt(n));
  return iv;
};

export class RoomSession extends Emitter {
  /**
   * @param {object} opts
   * @param {string} opts.relayUrl  https://… or wss://… address of the relay
   * @param {typeof WebSocket} [opts.WebSocket]
   * @param {typeof RTCPeerConnection|null} [opts.RTCPeerConnection] enables direct links
   * @param {RTCIceServer[]} [opts.iceServers]
   * @param {(meta) => {write, close, abort}} [opts.sink] where received files go
   * @param {string} [opts.app] short label for the other device, e.g. "web"
   * @param {number} [opts.max] highest protocol to speak (tests use 1 to act like an older app)
   * @param {number} [opts.connectTimeoutMs] how long one try at reaching the relay may take
   */
  constructor(opts) {
    super();
    this.opts = { WebSocket: globalThis.WebSocket, RTCPeerConnection: null, iceServers: [], sink: blobSink, app: 'web', ...opts };
    this.state = 'idle';
    this.code = null;
    this.role = null;
    this.transport = null; // 'relay' | 'direct'
    this.peer = null; // the other device's hello
    this.proto = 1; // 2 when both devices can send folders and continue a transfer
    this.ws = null;
    this.pc = null;
    this.dc = null;
    this.out = null; // where sealed frames go
    this.sendCount = 0;
    this.recvCount = 0;
    this.sendChain = Promise.resolve();
    this.recvChain = Promise.resolve();
    this.directLive = false;
    this.directInbox = [];
    this.outgoing = null; // the transfer we are sending
    this.incoming = null; // the transfer we are receiving
    this.offerSeq = 0;
    this.waiters = new Map();
    // Coming back after a dropped connection (see docs/ROOMS.md, "Resuming").
    this.nameplate = null;
    this.token = null; // from the relay, to rejoin this room
    this.away = null; // null | 'self' (reconnecting) | 'peer' (the other device stepped away)
    this.held = false; // sealed frames are kept, not sent, until the other side says what it has
    this.ring = []; // [{ n, ct }] sealed frames already made, newest last
    this.ringBytes = 0;
    this.arrived = 0; // sealed frames that reached us, counted as they arrive
    this.lastPong = 0;
    this.lastPing = 0;
  }

  /** Both devices and the relay can pick up a dropped connection. */
  resumable() {
    return !!(this.token && this.peer?.resume && this.state === 'connected');
  }

  setState(state, extra) {
    this.state = state;
    this.emit('state', { state, ...extra });
  }

  // ---------------------------------------------------------------- opening

  /** Open a new room and wait for someone to join. Emits 'code'. */
  async host() {
    this.role = 'host';
    this.setState('opening');
    let networkTries = 0;
    for (let attempt = 0; attempt < 12; attempt++) {
      const nameplate = nameplateFor(attempt);
      const result = await this.connect(nameplate, 'host');
      if (this.state === 'closed') return null;
      if (result === 'taken') continue;
      // A slow or dropped first connection is common on phones: try again.
      if (result === 'network' && ++networkTries < CONNECT_TRIES) continue;
      if (result !== 'ready') return this.fail(result);
      this.nameplate = nameplate;
      this.code = makeCode(nameplate);
      this.w = await passwordScalar(this.code);
      this.setState('waiting');
      this.emit('code', this.code);
      return this.code;
    }
    return this.fail('taken');
  }

  /** Join the room for a code someone gave you. */
  async join(text) {
    const parsed = parseCode(text);
    if (parsed.error) throw new Error(parsed.error);
    this.role = 'guest';
    this.code = parsed.code;
    this.w = await passwordScalar(this.code);
    this.setState('connecting');
    let result;
    for (let tries = 0; tries < CONNECT_TRIES; tries++) {
      result = await this.connect(parsed.nameplate, 'guest');
      if (this.state === 'closed') return;
      if (result !== 'network') break;
    }
    if (result !== 'ready') return this.fail(result);
    this.nameplate = parsed.nameplate;
    this.beginExchange();
  }

  relayBase() {
    return this.opts.relayUrl.replace(/\/+$/, '').replace(/^http/, 'ws');
  }

  /** Resolves with 'ready', or a relay error code. */
  connect(nameplate, role, resume = null) {
    return new Promise((resolve) => {
      let settled = false;
      const settle = (v) => {
        if (!settled) {
          settled = true;
          resolve(v);
        }
      };
      let ws;
      try {
        const back = resume ? `&resume=${encodeURIComponent(resume)}` : '';
        ws = new this.opts.WebSocket(`${this.relayBase()}/v1/rooms/${nameplate}?role=${role}${back}`);
      } catch {
        settle('network');
        return;
      }
      ws.binaryType = 'arraybuffer';
      // Without a deadline a stalled connection would show "Connecting…" forever.
      const deadline = setTimeout(() => {
        if (settled) return;
        settle('network');
        try {
          ws.close();
        } catch {
          /* ignore */
        }
      }, this.opts.connectTimeoutMs ?? CONNECT_TIMEOUT_MS);
      ws.onmessage = (e) => {
        if (typeof e.data === 'string') {
          if (e.data === 'pong') {
            if (this.ws === ws) this.lastPong = Date.now();
            return;
          }
          let msg;
          try {
            msg = JSON.parse(e.data);
          } catch {
            return;
          }
          if (!settled) {
            clearTimeout(deadline);
            if (this.state === 'closed') {
              ws.close();
              settle('closed');
              return;
            }
            if (msg.t === 'ready') {
              this.ws = ws;
              if (this.transport !== 'direct') this.out = ws;
              if (typeof msg.resume === 'string') this.token = msg.resume;
              this.lastPong = Date.now();
              this.lastPing = 0;
              clearInterval(this.keepAlive);
              this.keepAlive = setInterval(() => this.ping(), 25_000);
              settle('ready');
            } else settle(reasonFor(msg) || 'bad-request');
            return;
          }
          if (this.ws === ws) this.onRelayNotice(msg);
          return;
        }
        // Frames still arriving on a connection we gave up on are not counted.
        if (this.ws === ws) this.receive(new Uint8Array(e.data));
      };
      ws.onerror = () => {
        clearTimeout(deadline);
        settle('network');
      };
      ws.onclose = () => {
        clearTimeout(deadline);
        settle('network');
        if (this.ws === ws) this.onRelayClosed();
      };
    });
  }

  onRelayNotice(msg) {
    if (msg.t === 'peer' && this.role === 'host' && this.state === 'waiting') {
      this.beginExchange();
    } else if (msg.t === 'away' && this.resumable()) {
      // The other device dropped out, most likely to pick a file. Keep what we
      // send until it is back and says what it has.
      this.held = true;
      this.setAway('peer');
    } else if (msg.t === 'back') {
      if (this.away === 'peer') this.setAway(null);
    } else if (msg.t === 'closed' || msg.t === 'error') {
      this.fail(reasonFor(msg) || 'peer-left');
    }
  }

  setAway(away) {
    if (this.away === away) return;
    this.away = away;
    if (this.state !== 'closed') this.emit('state', { state: this.state, away, transport: this.transport, peer: this.peer });
  }

  ping() {
    const ws = this.ws;
    if (!ws || ws.readyState !== 1) return;
    // A phone that slept can keep a connection that looks open but is gone.
    if (this.lastPing > this.lastPong && Date.now() - this.lastPing > PONG_LATE_MS) return this.dropRelay(ws);
    try {
      if (this.lastPong >= this.lastPing) this.lastPing = Date.now();
      ws.send('ping');
    } catch {
      this.dropRelay(ws);
    }
  }

  /** Called when the page is shown again: check the connection is still there. */
  checkConnection() {
    const ws = this.ws;
    if (!ws || this.state === 'closed') return;
    const asked = Date.now();
    try {
      ws.send('ping');
    } catch {
      return this.dropRelay(ws);
    }
    setTimeout(() => {
      if (this.ws === ws && this.lastPong < asked) this.dropRelay(ws);
    }, 5000);
  }

  /** Stop using this relay connection, as if it had closed. */
  dropRelay(ws) {
    if (this.ws !== ws) return;
    try {
      ws.close();
    } catch {
      /* ignore */
    }
    this.onRelayClosed();
  }

  onRelayClosed() {
    if (this.state === 'closed') return;
    this.ws = null;
    clearInterval(this.keepAlive);
    if (this.resumable()) {
      this.reconnect();
      return;
    }
    this.fail(this.state === 'connected' ? 'peer-left' : 'network');
  }

  /** Our connection to the relay dropped: get back into the room and carry on. */
  async reconnect() {
    if (this.reconnecting) return;
    this.reconnecting = true;
    this.held = true;
    this.awaitingResume = true;
    if (this.out !== this.dc || this.transport !== 'direct') this.out = null;
    // The direct link usually goes with it; if not, it carries on.
    this.setAway('self');
    const until = Date.now() + RESUME_MS;
    try {
      while (this.state !== 'closed') {
        const result = await this.connect(this.nameplate, this.role, this.token);
        if (this.state === 'closed') return;
        if (result === 'ready') {
          if (this.transport === 'direct' && this.dc?.readyState !== 'open') this.toRelay();
          this.setAway(null);
          this.askResume();
          return;
        }
        // The room is gone: the other device left, or it waited too long.
        if (result !== 'network') return this.fail('lost-connection');
        if (Date.now() >= until) return this.fail('lost-connection');
        await new Promise((r) => setTimeout(r, RESUME_RETRY_MS));
      }
    } finally {
      this.reconnecting = false;
    }
  }

  /** Go on through the relay after the direct link dropped. */
  toRelay() {
    this.dropDirect();
    this.directLive = false;
    this.directInbox = [];
    this.transport = 'relay';
    this.out = this.ws;
    this.emit('state', { state: this.state, transport: 'relay', peer: this.peer, away: this.away });
  }

  /** Tell the other device how much reached us; it answers the same and sends what we missed. */
  askResume() {
    this.held = true;
    // Sealed frames sent before the other side heard this are dropped here; they come again.
    this.awaitingResume = true;
    this.sendRaw(new Uint8Array([FRAME_RESUME, 0, ...counterBytes(this.arrived)]));
  }

  onResumeFrame(frame) {
    if (frame.length !== 10 || !this.confirmed || !this.peer?.resume) return this.fail('protocol');
    const theirs = readCounter(frame, 2);
    if (frame[1] === 0) {
      this.sendRaw(new Uint8Array([FRAME_RESUME, 1, ...counterBytes(this.arrived)]));
      this.resend(theirs);
    } else {
      this.awaitingResume = false;
      if (this.held) this.resend(theirs);
    }
  }

  /** Send again every sealed frame from number `from` on, then carry on as normal. */
  resend(from) {
    this.sendChain = this.sendChain.then(() => {
      if (this.state === 'closed') return;
      if (from > this.sendCount) return this.fail('protocol');
      const first = this.ring.length ? this.ring[0].n : this.sendCount;
      if (from < first) return this.fail('lost-connection');
      const out = this.out;
      try {
        for (const { n, ct } of this.ring) {
          if (n < from) continue;
          const frame = new Uint8Array(ct.length + 9);
          frame[0] = FRAME_RESENT;
          frame.set(counterBytes(n), 1);
          frame.set(ct, 9);
          out?.send(frame);
        }
      } catch {
        return this.onSendFailed();
      }
      this.held = false;
      if (this.away === 'peer') this.setAway(null);
      this.outgoing?.wake?.();
    });
  }

  onSendFailed() {
    if (this.transport === 'direct') return this.onDirectClosed();
    if (this.resumable() && this.ws) return this.dropRelay(this.ws);
    this.fail('peer-left');
  }

  onDirectClosed() {
    if (this.transport !== 'direct' || this.state === 'closed') return;
    if (!this.resumable()) return this.fail('direct-lost');
    this.awaitingResume = true;
    this.held = true;
    this.toRelay();
    if (this.ws) this.askResume();
    else this.reconnect();
  }

  beginExchange() {
    this.setState('verifying');
    const { state, message } = start(this.role === 'host' ? 'A' : 'B', this.w);
    this.pake = state;
    this.sendRaw(new Uint8Array([FRAME_PAKE, ...message]));
    this.exchangeTimer = setTimeout(() => this.state === 'verifying' && this.fail('timeout'), EXCHANGE_TIMEOUT_MS);
    this.slowTimer = setTimeout(() => {
      if (this.state !== 'verifying' || this.keys) return;
      this.slow = true; // the other device hasn't answered yet
      this.emit('state', { state: this.state, slow: true });
    }, SLOW_EXCHANGE_MS);
  }

  // ---------------------------------------------------------------- frames

  sendRaw(frame) {
    this.sendChain = this.sendChain.then(() => {
      try {
        this.out?.send(frame);
      } catch {
        this.fail('network');
      }
    });
    return this.sendChain;
  }

  /** Encrypt and send one message, in order. */
  seal(type, body, evenIfClosed = false) {
    const n = this.sendCount++;
    this.sendChain = this.sendChain.then(async () => {
      if (this.state === 'closed' && !evenIfClosed) return;
      const plain = new Uint8Array(body.length + 1);
      plain[0] = type;
      plain.set(body, 1);
      const ct = new Uint8Array(await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonceFor(n) }, this.sendKey, plain));
      if (this.peer?.resume || (this.confirmed && !this.peer)) this.keep(n, ct);
      const out = this.out;
      if (!out || this.held) return;
      const frame = new Uint8Array(ct.length + 1);
      frame[0] = FRAME_SEALED;
      frame.set(ct, 1);
      try {
        out.send(frame);
      } catch {
        this.onSendFailed();
      }
    });
    return this.sendChain;
  }

  /** Keep a sealed frame for sending again; old ones go once the ring is full. */
  keep(n, ct) {
    this.ring.push({ n, ct });
    this.ringBytes += ct.length;
    while (this.ringBytes > RING_BYTES && this.ring.length > 1) this.ringBytes -= this.ring.shift().ct.length;
  }

  sendJson(msg, evenIfClosed = false) {
    return this.seal(MSG_JSON, te.encode(JSON.stringify(msg)), evenIfClosed);
  }

  receive(frame, fromDirect = false) {
    if (fromDirect && !this.directLive) {
      this.directInbox.push(frame);
      return;
    }
    if (frame[0] === FRAME_RESUME) return this.onResumeFrame(frame);
    if (frame[0] === FRAME_RESENT) {
      if (frame.length < 9 || !this.confirmed) return this.fail('protocol');
      const n = readCounter(frame, 1);
      if (n < this.arrived) return; // already have it
      if (n > this.arrived) return this.fail('protocol');
      const sealed = new Uint8Array(frame.length - 8);
      sealed[0] = FRAME_SEALED;
      sealed.set(frame.subarray(9), 1);
      frame = sealed;
    }
    if (frame[0] === FRAME_SEALED) {
      if (this.awaitingResume) return;
      this.arrived++;
    }
    this.recvChain = this.recvChain
      .then(() => this.handleFrame(frame))
      .catch((e) => {
        console.error(e);
        this.fail('protocol');
      });
  }

  async handleFrame(frame) {
    if (this.state === 'closed' || !frame.length) return;
    const kind = frame[0];
    if (kind === FRAME_PAKE && this.pake && !this.keys) {
      const result = await finish(this.pake, frame.subarray(1));
      this.keys = result;
      this.slow = false;
      const keys = await trafficKeys(result.Ke, result.TT);
      const imp = (raw) => globalThis.crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
      this.sendKey = await imp(this.role === 'host' ? keys.hostToGuest : keys.guestToHost);
      this.recvKey = await imp(this.role === 'host' ? keys.guestToHost : keys.hostToGuest);
      await this.sendRaw(new Uint8Array([FRAME_CONFIRM, ...result.confirm]));
      return;
    }
    if (kind === FRAME_CONFIRM && this.keys && !this.confirmed) {
      if (!sameBytes(frame.subarray(1), this.keys.expect)) {
        this.fail('wrong-code');
        return;
      }
      this.confirmed = true;
      clearTimeout(this.exchangeTimer);
      this.pake = null;
      this.sendJson({ t: 'hello', v: PROTOCOL, max: this.opts.max ?? PROTOCOL_MAX, app: this.opts.app, rtc: !!this.opts.RTCPeerConnection, resume: !!this.token });
      return;
    }
    if (kind === FRAME_SEALED && this.confirmed) {
      const n = this.recvCount++;
      let plain;
      try {
        plain = new Uint8Array(
          await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonceFor(n) }, this.recvKey, frame.subarray(1)),
        );
      } catch {
        this.fail('protocol');
        return;
      }
      if (plain[0] === MSG_JSON) await this.handleMessage(JSON.parse(td.decode(plain.subarray(1))));
      else if (plain[0] === MSG_DATA) await this.handleData(plain.subarray(1));
      return;
    }
    this.fail(kind === FRAME_PAKE || kind === FRAME_CONFIRM ? 'wrong-code' : 'protocol');
  }

  // ---------------------------------------------------------------- messages

  async handleMessage(msg) {
    switch (msg.t) {
      case 'hello':
        if (this.peer) return;
        if (msg.v !== PROTOCOL) return this.fail('protocol');
        this.peer = msg;
        this.proto = Number.isSafeInteger(msg.max) && msg.max >= 2 && (this.opts.max ?? PROTOCOL_MAX) >= 2 ? 2 : 1;
        if (this.opts.RTCPeerConnection && msg.rtc) {
          this.setState('linking');
          // Not awaited: the answer and ICE candidates arrive as messages too.
          if (this.role === 'host') this.offerDirect();
        } else this.ready('relay');
        return;
      case 'rtc-offer':
        return this.answerDirect(msg.sdp);
      case 'rtc-answer':
        return this.pc?.setRemoteDescription({ type: 'answer', sdp: msg.sdp });
      case 'rtc-ice':
        if (this.pc && msg.c) await this.pc.addIceCandidate(msg.c).catch(() => {});
        return;
      case 'rtc-ready':
        if (this.role === 'host') this.switchToDirect();
        else this.followDirect();
        return;
      case 'rtc-off':
        this.dropDirect();
        return this.ready('relay');
      case 'offer':
        return this.onOffer(msg);
      case 'accept':
      case 'decline':
      case 'received':
        this.resolveWaiter(`${msg.t}:${msg.id}`, msg);
        if (msg.t === 'decline') this.resolveWaiter(`accept:${msg.id}`, msg);
        return;
      case 'ack':
        if (this.outgoing?.id === msg.id) {
          this.outgoing.acked = Math.max(this.outgoing.acked, msg.bytes);
          this.outgoing.wake?.();
        }
        return;
      case 'file':
        return this.onFileStart(msg);
      case 'file-end':
        return this.onFileEnd(msg);
      case 'offer-end':
        return this.onOfferEnd(msg);
      case 'cancel':
        return this.onCancel(msg);
      case 'bye':
        return this.fail('peer-left');
      default:
        return; // newer message types are ignored
    }
  }

  ready(transport) {
    this.transport = transport;
    this.setState('connected', { transport, peer: this.peer });
  }

  // ---------------------------------------------------------------- direct link

  makePeerConnection() {
    const pc = new this.opts.RTCPeerConnection({ iceServers: this.opts.iceServers });
    pc.onicecandidate = (e) => {
      if (e.candidate) this.sendJson({ t: 'rtc-ice', c: e.candidate.toJSON ? e.candidate.toJSON() : e.candidate });
    };
    this.pc = pc;
    return pc;
  }

  /** Returns a promise that says whether the channel opened. */
  watchChannel(dc) {
    dc.binaryType = 'arraybuffer';
    this.dc = dc;
    const opened = new Promise((resolve) => {
      if (dc.readyState === 'open') resolve(true);
      dc.addEventListener('open', () => resolve(true));
      dc.addEventListener('close', () => resolve(false));
    });
    dc.bufferedAmountLowThreshold = 1024 * 1024;
    dc.onmessage = (e) => this.receive(new Uint8Array(e.data), true);
    dc.onclose = () => {
      if (this.dc === dc) this.onDirectClosed();
    };
    return opened;
  }

  async offerDirect() {
    try {
      const pc = this.makePeerConnection();
      this.dcOpen = this.watchChannel(pc.createDataChannel('sfe', { ordered: true }));
      await pc.setLocalDescription(await pc.createOffer());
      this.sendJson({ t: 'rtc-offer', sdp: pc.localDescription.sdp });
      const open = await Promise.race([this.dcOpen, new Promise((r) => setTimeout(() => r(false), DIRECT_WAIT_MS))]);
      if (open && this.state === 'linking') {
        this.sendJson({ t: 'rtc-ready' });
        return;
      }
    } catch (e) {
      console.warn('direct link failed', e);
    }
    this.sendJson({ t: 'rtc-off' });
    this.dropDirect();
    this.ready('relay');
  }

  async answerDirect(sdp) {
    if (this.role !== 'guest' || !this.opts.RTCPeerConnection) return;
    try {
      const pc = this.makePeerConnection();
      this.dcOpen = new Promise((resolve) => {
        pc.ondatachannel = (e) => this.watchChannel(e.channel).then(resolve);
      });
      await pc.setRemoteDescription({ type: 'offer', sdp });
      await pc.setLocalDescription(await pc.createAnswer());
      this.sendJson({ t: 'rtc-answer', sdp: pc.localDescription.sdp });
    } catch (e) {
      console.warn('direct link failed', e);
    }
  }

  // Guest: the host says its side of the direct link is open.
  async followDirect() {
    const open = this.dcOpen
      ? await Promise.race([this.dcOpen, new Promise((r) => setTimeout(() => r(false), DIRECT_FOLLOW_MS))])
      : false;
    if (open && this.dc?.readyState === 'open') {
      await this.sendJson({ t: 'rtc-ready' });
      this.switchToDirect();
    } else {
      await this.sendJson({ t: 'rtc-off' });
      this.dropDirect();
      this.ready('relay');
    }
  }

  switchToDirect() {
    this.sendChain = this.sendChain.then(() => {
      this.out = this.dc;
    });
    this.directLive = true;
    const queued = this.directInbox;
    this.directInbox = [];
    for (const f of queued) this.receive(f, true);
    this.ready('direct');
  }

  dropDirect() {
    try {
      this.dc?.close();
      this.pc?.close();
    } catch {
      /* ignore */
    }
    this.dc = null;
    this.pc = null;
  }

  // ---------------------------------------------------------------- sending

  waitFor(key) {
    return new Promise((resolve) => this.waiters.set(key, resolve));
  }
  resolveWaiter(key, value) {
    const fn = this.waiters.get(key);
    if (fn) {
      this.waiters.delete(key);
      fn(value);
    }
  }

  /** Wait until the transport has room for more, so memory stays bounded. */
  async drain() {
    const out = this.out;
    const limit = 2 * 1024 * 1024;
    while (out && out.bufferedAmount > limit && this.state === 'connected') {
      if (out === this.dc) {
        await new Promise((r) => {
          const done = () => {
            out.removeEventListener('bufferedamountlow', done);
            r();
          };
          out.addEventListener('bufferedamountlow', done);
          setTimeout(done, 500);
        });
      } else await new Promise((r) => setTimeout(r, 20));
    }
  }

  /**
   * Offer files to the other device and send them if it accepts.
   * files: Blob/File-like objects with name, size and slice(). In protocol 2 a
   * file may carry folders (["Trip", "day 1"], top first); its date
   * (lastModified, or mtime in seconds) lets the other device continue it.
   * Resolves with 'sent', 'declined' or 'cancelled'.
   */
  async send(files) {
    if (this.state !== 'connected') throw new Error('Not connected');
    if (this.outgoing) throw new Error('Already sending');
    const two = this.proto >= 2;
    const limit = two ? MAX_FILES_2 : MAX_FILES;
    if (!files.length || files.length > limit) throw new Error(fill(N_('Send between 1 and {n} files at a time.'), { n: limit.toLocaleString('en') }));
    if (!two && files.some((f) => f.folders?.length)) {
      throw new Error(N_('The other device needs an update to receive folders. Send the files on their own.'));
    }
    const id = ++this.offerSeq;
    const list = files.map((f) => {
      const entry = { name: f.name, size: f.size, type: f.type || '' };
      if (two) {
        if (f.folders?.length) entry.path = f.folders.join('/');
        const mtime = Number.isSafeInteger(f.mtime) ? f.mtime : f.lastModified ? Math.floor(f.lastModified / 1000) : null;
        if (mtime !== null) entry.mtime = mtime;
      }
      return entry;
    });
    const total = list.reduce((n, f) => n + f.size, 0);
    const job = { id, files, total, sent: 0, acked: 0, cancelled: false, wake: null };
    this.outgoing = job;
    try {
      await this.sendJson({ t: 'offer', id, files: list });
      this.emit('progress', { dir: 'out', id, phase: 'offered', done: 0, total });
      const reply = await Promise.race([this.waitFor(`accept:${id}`), this.closedPromise()]);
      if (!reply || reply.t === 'decline') return reply ? 'declined' : 'cancelled';
      const starts = two ? startsFrom(reply.from, files) : new Map();
      if (!starts) {
        // The other device asked to continue from past the end of a file: not something to go along with.
        job.cancelled = true;
        this.sendJson({ t: 'cancel', id });
        return 'cancelled';
      }
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        const at = starts.get(i) ?? 0;
        const hasher = two ? await createSHA256() : null;
        // The part the other device has already: read only for the whole file's hash.
        for (let off = 0; off < at; off += 1024 * 1024) {
          if (job.cancelled || this.state !== 'connected') return 'cancelled';
          hasher.update(new Uint8Array(await f.slice(off, Math.min(off + 1024 * 1024, at)).arrayBuffer()));
        }
        if (at) {
          await this.sendJson({ t: 'file', id, i, at });
          job.sent += at;
          this.emit('progress', { dir: 'out', id, phase: 'sending', done: job.sent, total, file: i });
        } else await this.sendJson({ t: 'file', id, i });
        for (let off = at; off < f.size; off += CHUNK) {
          if (job.cancelled || this.state !== 'connected') return 'cancelled';
          while (job.sent - job.acked > WINDOW && !job.cancelled && this.state === 'connected') {
            await new Promise((r) => {
              job.wake = r;
              setTimeout(r, 1000);
            });
          }
          await this.drain();
          const chunk = new Uint8Array(await f.slice(off, Math.min(off + CHUNK, f.size)).arrayBuffer());
          this.seal(MSG_DATA, chunk);
          hasher?.update(chunk);
          job.sent += chunk.length;
          this.emit('progress', { dir: 'out', id, phase: 'sending', done: job.sent, total, file: i });
        }
        if (hasher) await this.sendJson({ t: 'file-end', id, i, size: f.size, sha256: hasher.digest('hex') });
        else await this.sendJson({ t: 'file-end', id, i, size: f.size });
      }
      await this.sendJson({ t: 'offer-end', id });
      const done = await Promise.race([this.waitFor(`received:${id}`), this.closedPromise()]);
      if (!done || job.cancelled) return 'cancelled';
      this.emit('progress', { dir: 'out', id, phase: 'done', done: total, total });
      const changed = two && Array.isArray(done.changed) ? done.changed.filter((i) => Number.isSafeInteger(i) && i >= 0 && i < files.length) : [];
      if (changed.length) this.emit('changed', { dir: 'out', id, names: [...new Set(changed)].sort((x, y) => x - y).map((i) => files[i].name) });
      return 'sent';
    } finally {
      if (this.outgoing === job) this.outgoing = null;
    }
  }

  closedPromise() {
    if (!this._closed) this._closed = new Promise((r) => (this._closedResolve = () => r(null)));
    return this._closed;
  }

  /** Stop the transfer with this id, in either direction. */
  cancel(id) {
    if (this.outgoing?.id === id) {
      this.outgoing.cancelled = true;
      this.outgoing.wake?.();
      this.resolveWaiter(`accept:${id}`, { t: 'decline', id });
      this.resolveWaiter(`received:${id}`, null);
    }
    if (this.incoming?.id === id) this.abortIncoming();
    this.sendJson({ t: 'cancel', id });
  }

  // ---------------------------------------------------------------- receiving

  onOffer(msg) {
    this.discarding = undefined;
    const two = this.proto >= 2;
    const files = Array.isArray(msg.files) ? msg.files : [];
    const folders = files.map((f) => (two && f?.path !== undefined ? (typeof f.path === 'string' ? safeFolders(f.path) : null) : []));
    const valid =
      Number.isSafeInteger(msg.id) &&
      files.length > 0 &&
      files.length <= (two ? MAX_FILES_2 : MAX_FILES) &&
      files.every((f, i) => f && typeof f.name === 'string' && Number.isSafeInteger(f.size) && f.size >= 0 && folders[i]);
    if (!valid || this.incoming) {
      this.sendJson({ t: 'decline', id: msg.id, why: this.incoming ? 'busy' : 'invalid' });
      return;
    }
    const clean = files.map((f, i) => ({
      name: safeFilename(f.name, 'file'),
      size: f.size,
      type: typeof f.type === 'string' ? f.type.slice(0, 100) : '',
      folders: folders[i],
      mtime: two && Number.isSafeInteger(f.mtime) ? f.mtime : null,
    }));
    const total = clean.reduce((n, f) => n + f.size, 0);
    this.incoming = { id: msg.id, files: clean, total, accepted: false, index: -1, sink: null, hasher: null, changed: [], fileBytes: 0, received: 0, lastAck: 0 };
    this.emit('offer', { id: msg.id, files: clean, total });
  }

  accept(id) {
    const job = this.incoming;
    if (!job || job.id !== id || job.accepted) return;
    job.accepted = true;
    this.sendJson({ t: 'accept', id });
    this.emit('progress', { dir: 'in', id, phase: 'receiving', done: 0, total: job.total });
  }

  decline(id) {
    if (this.incoming?.id !== id) return;
    this.incoming = null;
    this.sendJson({ t: 'decline', id });
  }

  /** After a cancel, what the sender had already sent for that transfer is dropped. */
  discarded(id) {
    return this.discarding !== undefined && this.discarding === id;
  }

  async onFileStart(msg) {
    if (this.discarded(msg.id)) return;
    const job = this.incoming;
    if (!job || !job.accepted || job.id !== msg.id || msg.i !== job.index + 1 || msg.i >= job.files.length) {
      return this.fail('protocol');
    }
    // This page keeps received files in memory, so it never asks to continue: every file starts at 0.
    if ((msg.at ?? 0) !== 0) return this.fail('protocol');
    job.index = msg.i;
    job.fileBytes = 0;
    job.hasher = this.proto >= 2 ? await createSHA256() : null;
    job.sink = await this.opts.sink(job.files[msg.i]);
  }

  async handleData(chunk) {
    const job = this.incoming;
    if (!job && this.discarding !== undefined) return;
    if (!job?.sink) return this.fail('protocol');
    const meta = job.files[job.index];
    if (job.fileBytes + chunk.length > meta.size) return this.fail('protocol');
    await job.sink.write(chunk.slice());
    job.hasher?.update(chunk);
    job.fileBytes += chunk.length;
    job.received += chunk.length;
    if (job.received - job.lastAck >= ACK_EVERY) {
      job.lastAck = job.received;
      this.sendJson({ t: 'ack', id: job.id, bytes: job.received });
    }
    this.emit('progress', { dir: 'in', id: job.id, phase: 'receiving', done: job.received, total: job.total, file: job.index });
  }

  async onFileEnd(msg) {
    if (this.discarded(msg.id)) return;
    const job = this.incoming;
    if (!job?.sink || msg.id !== job.id || msg.i !== job.index) return this.fail('protocol');
    const meta = job.files[job.index];
    if (job.fileBytes !== meta.size || msg.size !== meta.size) return this.fail('protocol');
    if (job.hasher && !(typeof msg.sha256 === 'string' && SHA256_HEX.test(msg.sha256))) return this.fail('protocol');
    const sink = job.sink;
    job.sink = null;
    if (job.hasher && job.hasher.digest('hex') !== msg.sha256) {
      await sink.abort?.();
      job.changed.push(job.index);
      this.sendJson({ t: 'ack', id: job.id, bytes: job.received });
      return;
    }
    const result = await sink.close();
    this.sendJson({ t: 'ack', id: job.id, bytes: job.received });
    this.emit('file', { id: job.id, index: job.index, name: meta.name, size: meta.size, type: meta.type, folders: meta.folders, result });
  }

  onOfferEnd(msg) {
    if (this.discarded(msg.id)) return;
    const job = this.incoming;
    if (!job || msg.id !== job.id || job.index !== job.files.length - 1 || job.sink) return this.fail('protocol');
    this.incoming = null;
    this.sendJson(job.changed.length ? { t: 'received', id: msg.id, changed: job.changed } : { t: 'received', id: msg.id });
    this.emit('progress', { dir: 'in', id: msg.id, phase: 'done', done: job.total, total: job.total });
    if (job.changed.length) this.emit('changed', { dir: 'in', id: msg.id, names: job.changed.map((i) => job.files[i].name) });
    this.emit('received', { id: msg.id, files: job.files, total: job.total });
  }

  onCancel(msg) {
    if (this.incoming?.id === msg.id) {
      this.abortIncoming();
      this.emit('cancelled', { dir: 'in', id: msg.id });
    }
    if (this.outgoing?.id === msg.id) {
      this.outgoing.cancelled = true;
      this.outgoing.wake?.();
      this.resolveWaiter(`accept:${msg.id}`, { t: 'decline', id: msg.id });
      this.resolveWaiter(`received:${msg.id}`, null);
      this.emit('cancelled', { dir: 'out', id: msg.id });
    }
  }

  abortIncoming() {
    const job = this.incoming;
    this.incoming = null;
    if (job) this.discarding = job.id;
    job?.sink?.abort?.();
  }

  // ---------------------------------------------------------------- closing

  fail(code) {
    if (this.state === 'closed') return;
    this.close(code);
  }

  /** Leave the room. code says why, for the 'state' event. */
  close(code = null) {
    if (this.state === 'closed') return;
    const wasConnected = this.state === 'connected';
    if (wasConnected && !code && this.out) {
      // Leaving on purpose: tell the other device, then close.
      this.sendJson({ t: 'bye' }, true).finally(() => this.teardown());
    }
    this.setState('closed', { code, message: code ? (MESSAGES[code] ?? MESSAGES.protocol) : null });
    clearTimeout(this.exchangeTimer);
    clearTimeout(this.slowTimer);
    this.abortIncoming();
    if (this.outgoing) {
      this.outgoing.cancelled = true;
      this.outgoing.wake?.();
    }
    this._closedResolve?.();
    for (const fn of this.waiters.values()) fn(null);
    this.waiters.clear();
    if (!(wasConnected && !code)) this.teardown();
  }

  teardown() {
    clearInterval(this.keepAlive);
    this.dropDirect();
    this.ring = [];
    this.ringBytes = 0;
    try {
      // 'bye' tells the relay this device left on purpose, so the room ends now.
      this.ws?.close(1000, 'bye');
    } catch {
      /* ignore */
    }
    this.ws = null;
    this.out = null;
  }
}
