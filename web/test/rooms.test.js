import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { WORDS } from '../src/rooms/words.js';
import { completions, makeCode, normalizeCode, parseCode } from '../src/rooms/code.js';
import { finish, start } from '../src/rooms/spake2.js';
import { RoomSession, startsFrom } from '../src/rooms/session.js';
import { safeFolders } from '../src/core/names.js';

const repo = (p) => fileURLToPath(new URL(`../../${p}`, import.meta.url));
const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (h) => new Uint8Array(Buffer.from(h, 'hex'));

describe('room codes', () => {
  it('use the shared word list', () => {
    const shared = readFileSync(repo('docs/room-words.txt'), 'utf8').split(/\s+/).filter(Boolean);
    expect(WORDS).toEqual(shared);
    expect(new Set(WORDS).size).toBe(256);
  });

  it('look like 7-guitar-orbit', () => {
    const code = makeCode('7');
    expect(code).toMatch(/^7-[a-z]+-[a-z]+$/);
    expect(parseCode(code)).toEqual({ code, nameplate: '7' });
  });

  it('forgive spaces and capitals', () => {
    expect(normalizeCode('  7 Guitar  ORBIT ')).toBe('7-guitar-orbit');
    expect(parseCode('12_guitar.orbit').code).toBe('12-guitar-orbit');
  });

  it('explain what is wrong', () => {
    expect(parseCode('guitar-orbit').error).toMatch(/number and two words/);
    expect(parseCode('0-guitar-orbit').error).toMatch(/number and two words/);
    expect(parseCode('7-guitar-orbt').error).toMatch(/"orbt"/);
  });

  it('suggest words', () => {
    expect(completions('gu')).toEqual(['guitar']);
    expect(completions('')).toEqual([]);
  });
});

describe('room folders (protocol 2)', () => {
  it('clean folder paths the same way as the desktop app', () => {
    const { cases } = JSON.parse(readFileSync(repo('tests/data/room-paths.json'), 'utf8'));
    expect(cases.length).toBeGreaterThan(10);
    for (const c of cases) expect([c.in.slice(0, 40), safeFolders(c.in)]).toEqual([c.in.slice(0, 40), c.out]);
  });

  it('check where the receiver asks to continue from', () => {
    const files = [{ size: 10 }, { size: 0 }];
    expect(startsFrom(undefined, files)).toEqual(new Map());
    expect(startsFrom([{ i: 0, bytes: 4 }], files)).toEqual(new Map([[0, 4]]));
    expect(startsFrom([{ i: 0, bytes: 0 }], files)).toEqual(new Map());
    expect(startsFrom([{ i: 0, bytes: 11 }], files)).toBeNull();
    expect(startsFrom([{ i: 2, bytes: 1 }], files)).toBeNull();
    expect(startsFrom([{ i: 0, bytes: 1 }, { i: 0, bytes: 2 }], files)).toBeNull();
    expect(startsFrom([{ i: 0, bytes: -1 }], files)).toBeNull();
    expect(startsFrom({ i: 0 }, files)).toBeNull();
  });
});

describe('SPAKE2 (RFC 9382 test vector, P256-SHA256-HKDF-HMAC)', () => {
  it('matches every value in the RFC', async () => {
    const w = 0x2ee57912099d31560b3a44b1184b9b4866e904c49d12ac5042c97dca461b1a5fn;
    const x = 0x43dd0fd7215bdcb482879fca3220c6a968e66d70b1356cac18bb26c84a78d729n;
    const y = 0xdcb60106f276b02606d8ef0a328c02e4b629f84f89786af5befb0bc75b6e66ben;
    const a = start('A', w, x);
    const b = start('B', w, y);
    expect(hex(a.message)).toBe(
      '04a56fa807caaa53a4d28dbb9853b9815c61a411118a6fe516a8798434751470f9010153ac33d0d5f2047ffdb1a3e42c9b4e6be662766e1eeb4116988ede5f912c',
    );
    expect(hex(b.message)).toBe(
      '0406557e482bd03097ad0cbaa5df82115460d951e3451962f1eaf4367a420676d09857ccbc522686c83d1852abfa8ed6e4a1155cf8f1543ceca528afb591a1e0b7',
    );
    const opt = { idA: 'server', idB: 'client', aad: new Uint8Array(0) };
    const ra = await finish(a.state, b.message, opt);
    const rb = await finish(b.state, a.message, opt);
    expect(hex(ra.K)).toBe(
      '0412af7e89717850671913e6b469ace67bd90a4df8ce45c2af19010175e37eed69f75897996d539356e2fa6a406d528501f907e04d97515fbe83db277b715d3325',
    );
    expect(hex(rb.K)).toBe(hex(ra.K));
    expect(hex(ra.Ke)).toBe('0e0672dc86f8e45565d338b0540abe69');
    expect(hex(ra.debug.Ka)).toBe('15bdf72e2b35b5c9e5663168e960a91b');
    expect(hex(ra.debug.KcA)).toBe('00c12546835755c86d8c0db7851ae86f');
    expect(hex(ra.debug.KcB)).toBe('a9fa3406c3b781b93d804485430ca27a');
    expect(hex(ra.confirm)).toBe('58ad4aa88e0b60d5061eb6b5dd93e80d9c4f00d127c65b3b35b1b5281fee38f0');
    expect(hex(rb.confirm)).toBe('d3e2e547f1ae04f2dbdbf0fc4b79f8ecff2dff314b5d32fe9fcef2fb26dc459b');
    expect(hex(ra.expect)).toBe(hex(rb.confirm));
  });

  it('gives different keys for different codes', async () => {
    const a = start('A', 5n);
    const b = start('B', 6n);
    const ra = await finish(a.state, b.message);
    const rb = await finish(b.state, a.message);
    expect(hex(ra.Ke)).not.toBe(hex(rb.Ke));
    expect(hex(ra.expect)).not.toBe(hex(rb.confirm));
  });

  it('refuses points that are not on the curve', async () => {
    const a = start('A', 5n);
    const bad = unhex('04' + '11'.repeat(64));
    await expect(finish(a.state, bad)).rejects.toThrow();
  });
});

// The full protocol against the real relay, run by `wrangler dev`.
const haveRelay = !!process.env.SFE_RELAY_URL || existsSync(repo('relay/node_modules/wrangler'));
describe.skipIf(!haveRelay)('sending through a room', () => {
  let relay;
  beforeAll(async () => {
    const { startRelay } = await import('../../relay/test/helpers.js');
    relay = await startRelay();
  }, 120_000);
  afterAll(async () => relay?.stop());

  const content = (n, seed) => {
    const out = new Uint8Array(n);
    let x = seed;
    for (let i = 0; i < n; i++) {
      x = (x * 1103515245 + 12345) >>> 0;
      out[i] = x >>> 24;
    }
    return out;
  };
  const until = (session, state) =>
    new Promise((resolve) => {
      if (session.state === state) resolve(session);
      const off = session.on('state', (e) => {
        if (e.state === state) {
          off();
          resolve(e);
        }
      });
    });

  async function pair(hostOpts = {}, guestOpts = {}, Guest = RoomSession) {
    const host = new RoomSession({ relayUrl: relay.url, app: 'test', ...hostOpts });
    const guest = new Guest({ relayUrl: relay.url, app: 'test', ...guestOpts });
    const code = await host.host();
    await guest.join(code);
    await Promise.all([until(host, 'connected'), until(guest, 'connected')]);
    return { host, guest, code };
  }

  it('sends files both ways, intact', async () => {
    const { host, guest } = await pair();
    expect(host.transport).toBe('relay');
    expect(guest.peer.app).toBe('test');

    const files = [
      new File([content(5_300_000, 1)], 'big.bin'),
      new File([new Uint8Array(0)], 'empty.txt'),
      new File([content(70_000, 2)], 'sub/../photo.jpg', { type: 'image/jpeg' }),
    ];
    const got = [];
    guest.on('offer', (o) => {
      expect(o.files.map((f) => f.name)).toEqual(['big.bin', 'empty.txt', 'photo.jpg']);
      guest.accept(o.id);
    });
    guest.on('file', (f) => got.push(f));
    expect(await host.send(files)).toBe('sent');
    expect(got.map((f) => [f.name, f.size])).toEqual([
      ['big.bin', 5_300_000],
      ['empty.txt', 0],
      ['photo.jpg', 70_000],
    ]);
    for (let i = 0; i < files.length; i++) {
      expect(hex(new Uint8Array(await got[i].result.arrayBuffer()))).toBe(hex(new Uint8Array(await files[i].arrayBuffer())));
    }

    // And back the other way, in the same room.
    const back = [];
    host.on('offer', (o) => host.accept(o.id));
    host.on('file', (f) => back.push(f));
    expect(await guest.send([new File([content(1000, 3)], 'reply.txt')])).toBe('sent');
    expect(back[0].name).toBe('reply.txt');

    const left = until(host, 'closed');
    guest.close();
    expect((await left).code).toBe('peer-left');
  }, 60_000);

  const inFolders = (data, name, folders, mtime = 1_700_000_000) => {
    const f = new File([data], name, { lastModified: mtime * 1000 });
    f.folders = folders;
    return f;
  };

  it('sends a folder, keeping its folders', async () => {
    const { host, guest } = await pair();
    expect(host.proto).toBe(2);
    const files = [inFolders(content(200_000, 4), 'a.jpg', ['Trip', 'Day 1']), inFolders(content(10, 5), 'notes.txt', ['Trip']), new File(['x'], 'loose.txt')];
    let offer;
    const got = [];
    guest.on('offer', (o) => {
      offer = o;
      guest.accept(o.id);
    });
    guest.on('file', (f) => got.push(f));
    expect(await host.send(files)).toBe('sent');
    expect(offer.files.map((f) => [f.folders, f.name, f.mtime])).toEqual([
      [['Trip', 'Day 1'], 'a.jpg', 1_700_000_000],
      [['Trip'], 'notes.txt', 1_700_000_000],
      [[], 'loose.txt', expect.any(Number)],
    ]);
    expect(got.map((f) => [f.folders.join('/'), f.name])).toEqual([
      ['Trip/Day 1', 'a.jpg'],
      ['Trip', 'notes.txt'],
      ['', 'loose.txt'],
    ]);
    expect(hex(new Uint8Array(await got[0].result.arrayBuffer()))).toBe(hex(content(200_000, 4)));
    host.close();
  }, 30_000);

  it('asks for an update before sending folders to an older app', async () => {
    const { host, guest } = await pair({}, { max: 1 });
    expect(host.proto).toBe(1);
    guest.on('offer', (o) => {
      expect(o.files[0].folders).toEqual([]);
      guest.accept(o.id);
    });
    await expect(host.send([inFolders('x', 'a.txt', ['Trip'])])).rejects.toThrow(/needs an update to receive folders/);
    // Loose files still go.
    expect(await host.send([new File(['x'], 'a.txt')])).toBe('sent');
    host.close();
  }, 30_000);

  it('tells the receiver when a file did not arrive as sent', async () => {
    const { host, guest } = await pair();
    // Spoil the hash the sender reports for the second file, as if it changed while being read.
    const sendJson = host.sendJson.bind(host);
    host.sendJson = (m) => sendJson(m.t === 'file-end' && m.i === 1 ? { ...m, sha256: '0'.repeat(64) } : m);
    const got = [];
    const changed = { in: null, out: null };
    guest.on('offer', (o) => guest.accept(o.id));
    guest.on('file', (f) => got.push(f.name));
    guest.on('changed', (c) => (changed.in = c.names));
    host.on('changed', (c) => (changed.out = c.names));
    expect(await host.send([new File(['one'], 'one.txt'), new File(['two'], 'two.txt')])).toBe('sent');
    expect(got).toEqual(['one.txt']);
    expect(changed).toEqual({ in: ['two.txt'], out: ['two.txt'] });
    host.close();
  }, 30_000);

  it('sends only the rest of a file the other device already has part of', async () => {
    // The website never continues a transfer itself (received files are kept in memory), but
    // the desktop and Android apps do: act like one of them.
    const data = content(300_000, 6);
    const have = 128 * 1024;
    class Continuing extends RoomSession {
      accept(id) {
        this.incoming.accepted = true;
        this.sendJson({ t: 'accept', id, from: [{ i: 1, bytes: have }] });
      }
      async onFileStart(msg) {
        if (msg.i !== 1) return super.onFileStart(msg);
        this.startedAt = msg.at;
        await super.onFileStart({ ...msg, at: 0 });
        const job = this.incoming;
        job.hasher.update(data.subarray(0, have));
        await job.sink.write(data.slice(0, have));
        job.fileBytes = have;
        job.received += have;
      }
    }
    const { host, guest } = await pair({}, {}, Continuing);
    const got = [];
    let sentBytes = 0;
    const seal = host.seal.bind(host);
    host.seal = (type, body) => {
      sentBytes += body.length;
      return seal(type, body);
    };
    guest.on('offer', (o) => guest.accept(o.id));
    guest.on('file', (f) => got.push(f));
    expect(await host.send([new File(['a'], 'a.txt'), new File([data], 'big.bin')])).toBe('sent');
    expect(guest.startedAt).toBe(have);
    expect(got.map((f) => f.name)).toEqual(['a.txt', 'big.bin']);
    expect(hex(new Uint8Array(await got[1].result.arrayBuffer()))).toBe(hex(data));
    // Only the missing part of big.bin crossed (plus a.txt and the messages).
    expect(sentBytes).toBeLessThan(300_000 - have + 10_000);
    host.close();
  }, 30_000);

  it('ends the room when asked to continue past the end of a file', async () => {
    class Greedy extends RoomSession {
      accept(id) {
        this.incoming.accepted = true;
        this.sendJson({ t: 'accept', id, from: [{ i: 0, bytes: 99 }] });
      }
    }
    const { host, guest } = await pair({}, {}, Greedy);
    guest.on('offer', (o) => guest.accept(o.id));
    expect(await host.send([new File(['short'], 'a.txt')])).toBe('cancelled');
    host.close();
  }, 30_000);

  it('lets the receiver say no', async () => {
    const { host, guest } = await pair();
    guest.on('offer', (o) => guest.decline(o.id));
    expect(await host.send([new File(['hi'], 'a.txt')])).toBe('declined');
    host.close();
  }, 30_000);

  it('can stop a transfer part way', async () => {
    const { host, guest } = await pair();
    guest.on('offer', (o) => guest.accept(o.id));
    let cancelled = false;
    guest.on('progress', (p) => {
      if (p.dir === 'in' && p.done > 1_000_000 && !cancelled) {
        cancelled = true;
        guest.cancel(p.id);
      }
    });
    expect(await host.send([new File([content(8_000_000, 4)], 'long.bin')])).toBe('cancelled');
    // The room still works afterwards.
    const got = [];
    guest.on('file', (f) => got.push(f));
    expect(await host.send([new File(['again'], 'b.txt')])).toBe('sent');
    expect(got.map((f) => f.name)).toEqual(['b.txt']);
    host.close();
  }, 60_000);

  it('a wrong code closes the room for both', async () => {
    const host = new RoomSession({ relayUrl: relay.url });
    const code = await host.host();
    const [n, a, b] = code.split('-');
    const wrong = `${n}-${b === 'zebra' ? 'apple' : 'zebra'}-${a}`;
    const guest = new RoomSession({ relayUrl: relay.url });
    const hostClosed = until(host, 'closed');
    const guestClosed = until(guest, 'closed');
    await guest.join(wrong);
    expect((await guestClosed).code).toBe('wrong-code');
    expect(['wrong-code', 'peer-left']).toContain((await hostClosed).code);
    // Nobody can try again in that room.
    const third = new RoomSession({ relayUrl: relay.url });
    const thirdClosed = until(third, 'closed');
    await third.join(code);
    expect((await thirdClosed).code).toBe('no-room');
  }, 30_000);

  it('goes device to device when both can', async () => {
    const { RTCPeerConnection } = await import('node-datachannel/polyfill');
    const opts = { relayUrl: relay.url, RTCPeerConnection, iceServers: [] };
    const host = new RoomSession(opts);
    const guest = new RoomSession(opts);
    await guest.join(await host.host());
    await Promise.all([until(host, 'connected'), until(guest, 'connected')]);
    expect(host.transport).toBe('direct');
    expect(guest.transport).toBe('direct');
    const got = [];
    guest.on('offer', (o) => guest.accept(o.id));
    guest.on('file', (f) => got.push(f));
    const data = content(3_000_000, 5);
    expect(await host.send([new File([data], 'direct.bin')])).toBe('sent');
    expect(hex(new Uint8Array(await got[0].result.arrayBuffer()))).toBe(hex(data));
    host.on('offer', (o) => host.accept(o.id));
    expect(await guest.send([new File(['ok'], 'back.txt')])).toBe('sent');
    host.close();
    guest.close();
  }, 60_000);

  it('uses the relay when only one side can go direct', async () => {
    const { RTCPeerConnection } = await import('node-datachannel/polyfill');
    const host = new RoomSession({ relayUrl: relay.url, RTCPeerConnection, iceServers: [] });
    const guest = new RoomSession({ relayUrl: relay.url });
    await guest.join(await host.host());
    await Promise.all([until(host, 'connected'), until(guest, 'connected')]);
    expect(host.transport).toBe('relay');
    host.close();
  }, 30_000);

  // Phones often drop the connection while a file picker is open or the app is
  // in the background. The room waits, and the transfer carries on.
  const dropMidway = async (which) => {
    const { host, guest } = await pair();
    const dropper = which === 'sender' ? host : guest;
    const other = dropper === host ? guest : host;
    const seen = [];
    other.on('state', (e) => e.away !== undefined && seen.push(e.away));
    const mine = [];
    dropper.on('state', (e) => e.away !== undefined && mine.push(e.away));
    guest.on('offer', (o) => guest.accept(o.id));
    let dropped = false;
    guest.on('progress', (p) => {
      if (p.dir === 'in' && p.done > 1_500_000 && !dropped) {
        dropped = true;
        dropper.ws.close(); // not a 'bye': the connection just went
      }
    });
    const got = [];
    guest.on('file', (f) => got.push(f));
    const data = content(6_000_000, 7);
    expect(await host.send([new File([data], 'whole.bin')])).toBe('sent');
    expect(dropped).toBe(true);
    expect(hex(new Uint8Array(await got[0].result.arrayBuffer()))).toBe(hex(data));
    expect(mine).toContain('self');
    expect(mine.at(-1)).toBe(null);
    expect(seen).toContain('peer');
    // The room still works both ways afterwards.
    host.on('offer', (o) => host.accept(o.id));
    expect(await guest.send([new File(['after'], 'after.txt')])).toBe('sent');
    const left = until(other, 'closed');
    dropper.close();
    expect((await left).code).toBe('peer-left');
  };

  it('carries on when the receiving device drops out for a moment', () => dropMidway('receiver'), 60_000);
  it('carries on when the sending device drops out for a moment', () => dropMidway('sender'), 60_000);

  it('goes on through the relay when the direct link drops', async () => {
    const { RTCPeerConnection } = await import('node-datachannel/polyfill');
    const opts = { relayUrl: relay.url, RTCPeerConnection, iceServers: [] };
    const host = new RoomSession(opts);
    const guest = new RoomSession(opts);
    await guest.join(await host.host());
    await Promise.all([until(host, 'connected'), until(guest, 'connected')]);
    expect(host.transport).toBe('direct');
    guest.on('offer', (o) => guest.accept(o.id));
    let dropped = false;
    guest.on('progress', (p) => {
      if (p.dir === 'in' && p.done > 1_000_000 && !dropped) {
        dropped = true;
        guest.dc.close();
      }
    });
    const got = [];
    guest.on('file', (f) => got.push(f));
    const data = content(4_000_000, 8);
    expect(await host.send([new File([data], 'mixed.bin')])).toBe('sent');
    expect(hex(new Uint8Array(await got[0].result.arrayBuffer()))).toBe(hex(data));
    expect(host.transport).toBe('relay');
    expect(guest.transport).toBe('relay');
    host.close();
  }, 60_000);

  it('says when there is no such room', async () => {
    const guest = new RoomSession({ relayUrl: relay.url });
    const closed = until(guest, 'closed');
    await guest.join('9876-apple-zebra');
    expect((await closed).message).toMatch(/no room with that code/);
  });
});

// Getting into a room on a poor connection, or with a host that went to sleep.
describe.skipIf(!haveRelay)('getting into a room', () => {
  let relay;
  beforeAll(async () => {
    const { startRelay } = await import('../../relay/test/helpers.js');
    relay = await startRelay({ HOST_SILENT_SECONDS: '2', AWAY_SECONDS: '2' });
  }, 120_000);
  afterAll(async () => relay?.stop());

  const until = (session, state) =>
    new Promise((resolve) => {
      if (session.state === state) resolve({ state });
      const off = session.on('state', (e) => {
        if (e.state === state) {
          off();
          resolve(e);
        }
      });
    });

  // A WebSocket whose first few connections stall without an answer.
  const flaky = (stalls) => {
    const made = { stalled: 0 };
    class Flaky {
      constructor(url) {
        if (made.stalled < stalls) {
          made.stalled++;
          return { readyState: 0, close() {}, send() {} };
        }
        return new WebSocket(url);
      }
    }
    return { Flaky, made };
  };

  it('tries again when the room server does not answer', async () => {
    const h = flaky(2);
    const g = flaky(1);
    const host = new RoomSession({ relayUrl: relay.url, WebSocket: h.Flaky, connectTimeoutMs: 300 });
    const guest = new RoomSession({ relayUrl: relay.url, WebSocket: g.Flaky, connectTimeoutMs: 300 });
    const states = [];
    host.on('state', (e) => states.push(e.state));
    const code = await host.host();
    expect(states[0]).toBe('opening');
    expect(h.made.stalled).toBe(2);
    await guest.join(code);
    expect(g.made.stalled).toBe(1);
    await Promise.all([until(host, 'connected'), until(guest, 'connected')]);
    host.close();
  }, 30_000);

  it('gives up with a message when the room server never answers', async () => {
    const h = flaky(99);
    const host = new RoomSession({ relayUrl: relay.url, WebSocket: h.Flaky, connectTimeoutMs: 200 });
    const closed = until(host, 'closed');
    await host.host();
    expect((await closed).message).toMatch(/Couldn't reach the room server/);
    expect(h.made.stalled).toBe(3);
  });

  it('closes the room when the other device does not come back in time', async () => {
    const host = new RoomSession({ relayUrl: relay.url });
    const guest = new RoomSession({ relayUrl: relay.url });
    await guest.join(await host.host());
    await Promise.all([until(host, 'connected'), until(guest, 'connected')]);
    guest.reconnect = async () => {}; // this guest never gets back
    const closed = until(host, 'closed');
    guest.ws.close();
    expect((await closed).message).toMatch(/didn't come back in time/);
  }, 30_000);

  it('tells the device that dropped out when its room is gone', async () => {
    const host = new RoomSession({ relayUrl: relay.url });
    const guest = new RoomSession({ relayUrl: relay.url });
    await guest.join(await host.host());
    await Promise.all([until(host, 'connected'), until(guest, 'connected')]);
    const hostClosed = until(host, 'closed');
    const guestClosed = until(guest, 'closed');
    // The guest can't reach the server for longer than the room waits.
    const { WebSocket: Real } = globalThis;
    let blocked = true;
    guest.opts.WebSocket = class {
      constructor(url) {
        if (blocked) throw new Error('offline');
        return new Real(url);
      }
    };
    guest.ws.close();
    await hostClosed;
    blocked = false;
    expect((await guestClosed).message).toMatch(/lost its connection to the room/);
  }, 30_000);

  it('tells the guest at once when the host stopped answering', async () => {
    const host = new RoomSession({ relayUrl: relay.url });
    const guest = new RoomSession({ relayUrl: relay.url });
    const code = await host.host();
    const hostClosed = until(host, 'closed');
    await new Promise((r) => setTimeout(r, 3500)); // no keep-alive ping in that time
    const guestClosed = until(guest, 'closed');
    await guest.join(code);
    expect((await guestClosed).message).toMatch(/isn't answering anymore/);
    expect((await hostClosed).message).toMatch(/asleep/);
  }, 30_000);
});

// The room server limits how often one network may open and join rooms.
describe.skipIf(!haveRelay)('too many attempts', () => {
  let relay;
  beforeAll(async () => {
    const { startRelay } = await import('../../relay/test/helpers.js');
    relay = await startRelay({ HOST_ATTEMPTS: '1', JOIN_ATTEMPTS: '1' });
  }, 120_000);
  afterAll(async () => relay?.stop());

  // Cloudflare sets CF-Connecting-IP itself; the local test relay takes it from the request.
  const from = (ip) =>
    class {
      constructor(url) {
        return new WebSocket(url, { headers: { 'CF-Connecting-IP': ip } });
      }
    };
  const closedWith = (session) =>
    new Promise((resolve) => {
      const off = session.on('state', (e) => {
        if (e.state === 'closed') {
          off();
          resolve(e);
        }
      });
    });

  it('says so when joining, and when opening a room', async () => {
    const WS = from('198.51.100.20');
    const first = new RoomSession({ relayUrl: relay.url, WebSocket: WS });
    const firstClosed = closedWith(first);
    await first.join('9876-apple-zebra');
    expect((await firstClosed).message).toMatch(/no room with that code/);

    const second = new RoomSession({ relayUrl: relay.url, WebSocket: WS });
    const secondClosed = closedWith(second);
    await second.join('9875-apple-zebra');
    const e = await secondClosed;
    expect(e.code).toBe('too-many');
    expect(e.message).toBe('Too many attempts from this network. Try again later.');

    const host = new RoomSession({ relayUrl: relay.url, WebSocket: WS });
    expect(await host.host()).toBeTruthy();
    const again = new RoomSession({ relayUrl: relay.url, WebSocket: WS });
    const againClosed = closedWith(again);
    expect(await again.host()).toBeFalsy();
    expect((await againClosed).code).toBe('too-many');
    host.close();
  }, 30_000);
});
