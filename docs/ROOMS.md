# Rooms: sending files with a code

A room joins two devices for a while so they can send files to each other. One
person starts a room and gets a code like `7-guitar-orbit`; the other types it
in. The code sets up a key that only the two devices know, so the room server
in the middle passes on data it cannot read. When both browsers allow it, the
files go straight from one device to the other instead.

The website (`web/src/rooms/`) and the Android app
(`android/core/.../rooms/`) speak the protocol below, and CI checks that they
work with each other through a real relay (`relay/`).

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

The GCM nonce is 4 zero bytes and an 8-byte big-endian counter, starting at 0
for each direction, so frames can't be dropped, repeated or reordered without
the next one failing. There is no associated data. Inside, the first byte says
what the message is: `0x01` JSON (UTF-8), `0x02` a piece of a file (64 KiB at
most).

## Messages

| `t` | Fields | Meaning |
|---|---|---|
| `hello` | `v` (1), `app`, `rtc` | first message after the key check; `rtc` says whether this side can try a direct link |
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

## Direct link

Both sides must support WebRTC (the website in most browsers; the Android app
always uses the relay for now). The room host creates a data channel and an
offer; candidates come from Cloudflare's STUN server, and there is no TURN, so
if the devices can't reach each other the room stays on the relay. The host
waits up to 8 seconds for the channel to open, then sends `rtc-ready` or
`rtc-off`; the guest answers the same way, and both switch together. No file
data moves while this is decided. Frames on the direct link are the same
encrypted frames, with the same counters, so the link adds no trust.

A direct link shows each device's IP address to the other and to the STUN
server. Turn it off on the Rooms page (the website remembers the choice) to
always go through the relay.

## The relay

A Cloudflare Worker with one Durable Object per room number
([`relay/src/index.js`](../relay/src/index.js)):

- `GET /v1/rooms/{number}?role=host|guest` upgrades to a WebSocket.
- A host opens an unused number; a guest joins a number with a host and no
  guest so far. Errors come back as `{"t":"error","code":…}` with `taken`,
  `no-room`, `full` or `bad-request`. A newer relay may add a `why` with a more exact
  reason, for example `{"t":"error","code":"no-room","why":"host-away"}`; apps
  that don't know the `why` use the `code`.
- The relay notes when it last answered each host's `ping`. If a guest arrives
  and the host has been silent for longer than `HOST_SILENT_SECONDS` (150), the
  host is most likely a phone whose page went to sleep: the relay closes the
  host with `{"t":"closed","code":"expired","why":"asleep"}` and refuses the
  guest with `no-room` / `host-away`, rather than leaving the guest waiting.
- Apps give up on one try at reaching the relay after 15 seconds and try up to
  three times.
- Binary frames are passed to the other side unchanged; text frames other than
  `ping` (answered with `pong`) are ignored. Frames over 1 MiB end the room.
- A room with nobody joined closes after 15 minutes, any room after 6 hours,
  and a room ends when either side leaves. Nothing is stored after that.

The relay sees IP addresses, room numbers, when rooms open and close, and how
many bytes pass. It never sees the code, file names or contents.
