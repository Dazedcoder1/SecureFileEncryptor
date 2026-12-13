// A room peer driven from the command line, used by the Android core's interop
// test (android/core/.../rooms/RoomInteropTest.kt) to check that the website's
// room engine and the Kotlin one work together through a real relay.
//
//   node room-peer.mjs <relay-url> host  <files>   receive first, then send
//   node room-peer.mjs <relay-url> <code> <files>  send first, then receive, then leave
//
// <files> is a comma list of name:size:seed. Prints one line per event:
// CODE c, CONNECTED app, FILE name size sha256, RECEIVED, SENT result, CLOSED why.
import { createHash } from 'node:crypto';
import { RoomSession } from '../src/rooms/session.js';

const [relayUrl, mode, spec = ''] = process.argv.slice(2);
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
      const [name, size, seed] = s.split(':');
      return new File([content(Number(size), Number(seed))], name);
    })
  : [];

const sink = (meta) => {
  const hash = createHash('sha256');
  return {
    write: (b) => hash.update(b),
    close: () => say('FILE', meta.name, meta.size, hash.digest('hex')),
    abort: () => {},
  };
};

const room = new RoomSession({ relayUrl, sink, app: 'interop' });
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
room.on('offer', (o) => room.accept(o.id));
room.on('received', () => {
  say('RECEIVED');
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
