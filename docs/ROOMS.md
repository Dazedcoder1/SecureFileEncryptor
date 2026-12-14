# Rooms: sending files with a code

A room joins two devices for a while so they can send files to each other. One
person starts a room and gets a code like `7-guitar-orbit`; the other types it
in. The code sets up a key that only the two devices know, so the room server
in the middle passes on data it cannot read. When both browsers allow it, the
files go straight from one device to the other instead.

The website (`web/src/rooms/`), the Android app (`android/core/.../rooms/`)
and the desktop app and `sfe room` command (`src/sfe/rooms/`) speak the
protocol below, and CI checks that they work with each other through a real
relay (`relay/`).

## Codes

`<number>-<word>-<word>`. The number (1 to 9999) names the room on the server;
the two words come from the 256 in [`room-words.txt`](room-words.txt), chosen at
random, and are the secret: 16 bits. Codes are typed in lower case; spaces and
capitals are accepted and turned into the same code.

Sixteen bits are enough because each room allows exactly one guess. The server
lets one device join a room, ever, and a wrong code ends the room for both
sides, with a message saying the code didn't match. Someone who wants to get in
has to guess before the real person joins, and has a 1 in 65,536 chance. This is
the same design as Magic Wormhole.

### QR codes

The device that starts a room also shows the code as a QR code (desktop app,
website, Android). It holds the website's join link,

```
https://dazedcoder1.github.io/SecureFileEncryptor/#room=7-guitar-orbit
```

so the other person can scan it with *Scan code* in the Android app or on the
website, or with their phone's own camera app, which opens the website with the
code filled in. The code is in the part after `#`, which browsers never send to
any server, GitHub Pages included.

Reading a scan, every app takes only the code: the text after `#room=` (with
`%xx` escapes undone), or plain text that is itself a code. Any other link, and
any code that isn't valid, is refused with "That QR code isn't a room code". A
scanned link is never opened. The same text, and how each app reads it, is
checked on every platform from `tests/data/qr.json`. Scanning is done on the
device (ZXing on Android, `zxing-wasm` on the website); camera frames are never
kept or sent.

## Key exchange

SPAKE2 (RFC 9382) with the P256-SHA256-HKDF-HMAC suite, where

- `w = HKDF-SHA256(ikm = code as UTF-8, salt = empty, info = "sfe-room v1 password", 48 bytes)` read as a big-endian number, mod the P-256 order (1 if that is 0). 48 bytes keep the reduction unbiased.
- A is the device that started the room, B the one that joined.
- `idA = "sfe-room host"`, `idB = "sfe-room guest"`, `AAD = "sfe-room v1"`.
- Points are sent uncompressed (65 bytes) and checked to be on the curve.

Each side sends its confirmation MAC (`cA` or `cB`) and checks the other's in
constant time. If it doesn't match, the code was wrong and the room closes.

Then two AES-256-GCM keys, one per direction:

```
salt = SHA-256(TT)
host→guest = HKDF-SHA256(Ke, salt, "sfe-room v1 host->guest", 32)
guest→host = HKDF-SHA256(Ke, salt, "sfe-room v1 guest->host", 32)
```

The test vectors from RFC 9382 are in the tests on both sides.

## Frames

Every WebSocket (or direct-link) message is one frame:

| First byte | Then |
|---|---|
| `0x50` `P` | the SPAKE2 message, 65 bytes |
| `0x43` `C` | the confirmation MAC, 32 bytes |
| `0x45` `E` | AES-256-GCM ciphertext and tag of one message |
| `0x52` `R` | resuming: `0` (asking) or `1` (answering), then an 8-byte big-endian count of `E` frames that arrived |
| `0x46` `F` | an `E` frame sent again: its 8-byte big-endian counter, then the ciphertext and tag |

The GCM nonce is 4 zero bytes and an 8-byte big-endian counter, starting at 0
for each direction, so frames can't be dropped, repeated or reordered without
the next one failing. There is no associated data. Inside, the first byte says
what the message is: `0x01` JSON (UTF-8), `0x02` a piece of a file (64 KiB at
most).

## Messages

| `t` | Fields | Meaning |
|---|---|---|
| `hello` | `v` (1), `max`, `app`, `rtc`, `resume` | first message after the key check; `max` is the highest protocol this side speaks (missing means 1), `rtc` says whether this side can try a direct link, `resume` whether it can pick up a dropped connection |
| `rtc-offer`, `rtc-answer`, `rtc-ice` | `sdp` or `c` | WebRTC set-up, only when both said `rtc: true` |
| `rtc-ready`, `rtc-off` | | switch to the direct link, or stay on the relay |
| `offer` | `id`, `files: [{name, size, type}]` | wants to send these |
| `accept`, `decline` | `id`, `why` | the answer |
| `file` | `id`, `i` | file number `i` starts; data pieces follow |
| `file-end` | `id`, `i`, `size` | file `i` is complete |
| `offer-end` | `id` | all files sent |
| `ack` | `id`, `bytes` | received this many bytes of the offer so far |
| `received` | `id` | everything arrived |
| `cancel` | `id` | stop this transfer (either side) |
| `bye` | | leaving the room |

Senders keep at most 4 MiB unacknowledged; receivers acknowledge every 1 MiB
and at the end of each file. Received names are cut to a plain file name
(no folders, no `..`), and sizes are checked against what was offered.

## Protocol 2: folders and continuing a transfer

A room speaks protocol 2 when **both** `hello` messages have `max` of 2 or
more; `v` stays 1, so apps from before protocol 2 keep working with newer ones
on protocol 1. Codes, keys, frames and the relay are the same in both. The
design is in [design/rooms-2.md](design/rooms-2.md).

Protocol 2 adds fields to existing messages:

| Message | New fields |
|---|---|
| `offer` | per file: `path`, the folders it sits in, `/` between them (missing for a loose file); `mtime`, when it last changed, in whole seconds |
| `accept` | `from: [{i, bytes}]`, bytes of file `i` the receiver already has |
| `file` | `at`, the byte the data starts from (missing means 0) |
| `file-end` | `sha256`, hex SHA-256 of the **whole** file |
| `received` | `changed: [i]`, files that did not match (see below) |

An offer may hold up to 10,000 files (1,000 in protocol 1).

### Folders

The receiver never trusts `path`. It changes `\` to `/`, splits on `/`, and
cleans each part like a file name (bad characters become `_`, `.` and `..`
and empty parts are dropped, Windows device names get a `_` in front, 240
characters at most). A `path` longer than 1,000 characters or deeper than 32
folders makes the offer invalid (`decline` with `why: "invalid"`). The cases
every app must agree on are in `tests/data/room-paths.json`.

Each top folder of an offer gets a new folder in the receiving folder. If one
of that name is there already, it gets the next free name (`Trip (1)`);
nothing is merged into a folder that was already there, apart from continuing
a transfer into the folder it started in.

A device that speaks only protocol 1 gets no `path`, and an app asked to send
a folder to it says the other device needs an update.

### Continuing

When a room closes part way through a protocol 2 offer (the connection or the
other device went away, or someone left the room), the receiver keeps what it
saved: finished files stay, and the file it was writing stays under a hidden
name in its folder. A record in the hidden folder `.sfe-unfinished` in the
receiving folder lists the offer's files (path, name, size, `mtime`), where
each one went and how far it got. A cancelled transfer keeps nothing, as
before. Records and the partial files they list are deleted after 24 hours,
or when the person chooses *Discard*.

When files are offered again, the receiver matches each one against the
records by path, name, size and `mtime` (all four). For a match it sends
`from` in its `accept`: the whole size for a finished file, or the saved part
of the unfinished one rounded down to a whole 64 KiB. The top folders of the
offer go back into the folders they used last time. The sender refuses a
`from` larger than the file.

The sender starts file `i` at `at` = that number of bytes and still sends a
`sha256` of the whole file, reading the part it skips from its own disk. Both
sides count skipped bytes as sent in `ack` numbers and progress, and the
receiver sends an `ack` straight after a `file` with `at`, so the sender's
window moves on. A receiver that gets an `at` other than the `from` it asked
for ends the room (`protocol`). The receiver
hashes the kept part and the new data and compares:

- same: the file is finished (a file that was already finished is left as it was);
- different: the file changed on one side since last time. A partial file is
  deleted, a finished one is left alone and forgotten, and `received` lists
  it in `changed`, so both apps can say *"photo.jpg changed since last time.
  Send it again."*

Every protocol 2 file carries `sha256`, continued or not. The website keeps
received files in the page until they are saved, so it can't keep an
unfinished file after the room closes; it starts those from the beginning,
and can always continue as a sender.

## Resuming

Phones often drop their connection while a file picker is open or the app is in
the background. When both `hello` messages said `resume: true`, the room waits:

1. The relay gives each device a token in `ready` (`{"t":"ready","resume":…}`).
   A device whose connection drops, or that hears nothing back from a `ping` for
   20 seconds, connects again with `?role=…&resume=TOKEN` every 2 seconds for up
   to 3 minutes. Meanwhile it sends nothing.
2. The relay tells the other device `{"t":"away"}`, and `{"t":"back"}` when it
   returns. The other device keeps what it sends instead of sending it.
3. The device that came back sends `R 0` with the number of `E` frames that
   reached it, and drops `E` frames until the answer. The other device answers
   `R 1` with its own count, then sends again, as `F` frames, every frame from
   the count it was given, and carries on. On `R 1` the first device does the
   same. A receiver drops an `F` frame it already has.
4. Each side keeps the last 12 MiB of frames it sent for this. Because a sender
   has at most 4 MiB unacknowledged, that always covers what was missed.

If the direct link drops while the relay connection is fine, the website goes
on through the relay the same way, starting at step 3. Nothing about the
encryption changes: resent frames keep their counters, so each is still checked.

## Direct link

Both sides must support WebRTC (the website in most browsers; the Android app
and the desktop app always use the relay for now, and say `rtc: false`). The room host creates a data channel and an
offer; candidates come from Cloudflare's STUN server, and there is no TURN, so
if the devices can't reach each other the room stays on the relay. The host
waits up to 8 seconds for the channel to open, then sends `rtc-ready` or
`rtc-off`; the guest answers the same way, and both switch together. No file
data moves while this is decided. Frames on the direct link are the same
encrypted frames, with the same counters, so the link adds no trust.

A direct link shows each device's IP address to the other and to the STUN
server. Turn it off on the Rooms page (the website remembers the choice) to
always go through the relay.

## The desktop app and `sfe room`

The desktop app has a *Rooms* page, and the command line has
`sfe room send FILE...` and `sfe room receive`. Both use the same engine
(`src/sfe/rooms/session.py`) and go through the relay at
`https://sfe-relay.securefileencryptor.workers.dev` unless `--relay URL` or
the `SFE_ROOM_RELAY` environment variable names another one.

- SPAKE2 uses [PyCryptodome](https://www.pycryptodome.org/)'s P-256 point
  arithmetic (`pycryptodomex`), because the `cryptography` package has no
  point addition. HKDF, HMAC and AES-GCM come from `cryptography` and the
  standard library. `tests/test_rooms.py` checks it against the RFC 9382
  test vector.
- Received files are written to a hidden temporary file in the chosen folder
  and renamed when the last byte has arrived and the file has been flushed to
  disk, so a cancelled or broken transfer leaves nothing behind. Names are
  cleaned the same way as on the other platforms, and an existing file is
  never replaced (`name (2).ext`).
- `sfe room receive` asks before saving anything. Without a terminal to ask
  on, it declines unless `--yes` is given. It says when a transfer that
  stopped part way is waiting in the folder; `--discard-unfinished` deletes it.

## Where each app saves

- **Desktop and `sfe room`:** into the chosen folder, with folders made as
  needed. Unfinished transfers continue as described above.
- **Android:** into the save folder picked in the app (Storage Access
  Framework). It continues unfinished transfers when that folder is on the
  phone's own storage; other storage providers can't reopen a file to add to
  it, so there the transfer starts over.
- **Website:** keeps received files in the page until they are saved. A
  received folder is saved as a `.zip` with the same folders inside. It never
  continues as a receiver (it sends no `from`).

## The relay

A Cloudflare Worker with one Durable Object per room number
([`relay/src/index.js`](../relay/src/index.js)):

- `GET /v1/rooms/{number}?role=host|guest` upgrades to a WebSocket.
- A host opens an unused number; a guest joins a number with a host and no
  guest so far. Errors come back as `{"t":"error","code":…}` with `taken`,
  `no-room`, `full` or `bad-request` (`why` `too-many`: see below). A newer relay may add a `why` with a more exact
  reason, for example `{"t":"error","code":"no-room","why":"host-away"}`; apps
  that don't know the `why` use the `code`.
- Each network address (an IPv4 address, or an IPv6 /64) may open `HOST_ATTEMPTS`
  (30) rooms and join `JOIN_ATTEMPTS` (20) rooms per `ATTEMPT_MINUTES` (10);
  attempts come back gradually over that time. Coming back to a room with a
  token doesn't count. Past the limit the relay answers
  `{"t":"error","code":"bad-request","why":"too-many","retry":<seconds>}`, which
  apps that don't know `too-many` show as a refused request. The counts are the
  only thing kept about an address, and they are deleted once they have run
  down. Without a limit, a script could join every waiting room as its guest,
  which closes it, and take one guess at each code.
- The relay notes when it last answered each host's `ping`. If a guest arrives
  and the host has been silent for longer than `HOST_SILENT_SECONDS` (150), the
  host is most likely a phone whose page went to sleep: the relay closes the
  host with `{"t":"closed","code":"expired","why":"asleep"}` and refuses the
  guest with `no-room` / `host-away`, rather than leaving the guest waiting.
- Apps give up on one try at reaching the relay after 15 seconds and try up to
  three times.
- Binary frames are passed to the other side unchanged; text frames other than
  `ping` (answered with `pong`) are ignored. Frames over 1 MiB end the room.
- Once both devices are in, a connection that closes without `1000 bye` (the
  close code apps send when they leave on purpose) doesn't end the room: the
  other side gets `{"t":"away"}`, frames to the missing device are dropped, and
  the device can come back with its token (see *Resuming*). After
  `AWAY_SECONDS` (180) without it, the room closes with
  `{"t":"closed","code":"peer-left","why":"away-too-long"}`. A token only works
  for its own room and role; a new connection with it replaces an older one.
- A room with nobody joined closes after 15 minutes, any room after 6 hours,
  and a room ends when either side leaves on purpose, or when both are gone.
  Nothing is stored after that.

The relay sees IP addresses, room numbers, when rooms open and close, and how
many bytes pass. It never sees the code, file names or contents.
