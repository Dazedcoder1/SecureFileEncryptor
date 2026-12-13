// A room peer driven from the command line, used by the Android core's interop
// test (android/core/.../rooms/RoomInteropTest.kt) to check that the website's
// room engine and the Kotlin one work together through a real relay.
//
//   node room-peer.mjs <relay-url> host  <files> [expect]   receive first, then send
//   node room-peer.mjs <relay-url> <code> <files> [expect]  send first, then receive, then leave
//
// <files> and [expect] are comma lists of name:size:seed; a name with "/" is a file in
// folders (protocol 2), and every file has the same date, so a transfer that
// stopped can continue. Prints one line per event:
// CODE c, CONNECTED app, FILE name size sha256, RECEIVED, CHECK ok|bad, SENT result,
// CHANGED names, CLOSED why. CHECK compares what arrived with [expect], when given.
// SFE_PEER_MAX=1 in the environment makes it act like an app from before protocol 2.
import { createHash } from 'node:crypto';
import { RoomSession } from '../src/rooms/session.js';

const [relayUrl, mode, spec = '', expectSpec = ''] = process.argv.slice(2);
const say = (...parts) => console.log(parts.join(' '));

function content(size, seed) {
  const out = Buffer.alloc(Math.ceil(size / 32) * 32);
  let block = createHash('sha256').update(String(seed)).digest();
  for (let o = 0; o < size; o += 32) {
    block = createHash('sha256').update(block).digest();
    block.copy(out, o);
  }
  return out.subarray(0, size);
}

const files = spec
  ? spec.split(',').map((s) => {
      const [path, size, seed] = s.split(':');
      const parts = path.split('/');
      const file = new File([content(Number(size), Number(seed))], parts.pop(), { lastModified: 1_700_000_000_000 });
      if (parts.length) file.folders = parts;
      return file;
    })
  : [];

const got = [];
const sink = (meta) => {
  const hash = createHash('sha256');
  return {
    write: (b) => hash.update(b),
    close: () => {
      const line = `${[...(meta.folders ?? []), meta.name].join('/')} ${meta.size} ${hash.digest('hex')}`;
      got.push(line);
      say('FILE', line);
    },
    abort: () => {},
  };
};

const max = Number(process.env.SFE_PEER_MAX) || undefined;
const room = new RoomSession({ relayUrl, sink, app: 'interop', max });
let connected;
const ready = new Promise((r) => (connected = r));
let gotFiles;
const received = new Promise((r) => (gotFiles = r));
room.on('state', (s) => {
  if (s.state === 'connected') connected(s);
  if (s.state === 'closed') {
    say('CLOSED', s.code || 'none');
    // Give a goodbye message time to go out.
    setTimeout(() => process.exit(0), 300);
  }
});
room.on('code', (c) => say('CODE', c));
room.on('changed', (c) => say('CHANGED', c.names.join(',')));
room.on('offer', (o) => room.accept(o.id));
room.on('received', () => {
  say('RECEIVED');
  if (expectSpec) {
    const want = expectSpec.split(',').map((e) => {
      const [name, size, seed] = e.split(':');
      return `${name} ${size} ${createHash('sha256').update(content(Number(size), Number(seed))).digest('hex')}`;
    });
    say('CHECK', JSON.stringify(want) === JSON.stringify(got) ? 'ok' : `bad got ${got.join('; ')}`);
  }
  gotFiles();
});

const send = async () => say('SENT', files.length ? await room.send(files) : 'nothing');

if (mode === 'host') await room.host();
else await room.join(mode);
await ready;
say('CONNECTED', room.peer?.app);
if (mode === 'host') {
  await received;
  await send();
} else {
  await send();
  await received;
  room.close();
}
setTimeout(() => {
  say('CLOSED', 'timeout');
  process.exit(1);
}, 60_000).unref();
