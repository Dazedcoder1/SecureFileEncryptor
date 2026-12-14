# Design note: rooms protocol 2 (folders and continuing a transfer)

Roadmap item 8. Status: **proposal, waiting for approval.** Nothing here is
built yet.

## What it adds

1. **Folders.** Send a folder, or several, and the other device gets the same
   folder tree.
2. **Continue an interrupted transfer.** If a room closes part way through a
   big file (laptop shut, phone out of battery, the 3-minute reconnect window
   ran out), sending the same files again in a new room picks up where it
   stopped instead of starting over.

Today's rooms already survive a dropped connection inside one room
(`docs/ROOMS.md`, "Resuming"). This is for when the room itself is gone.

## What stays the same

The code, SPAKE2, the key labels (`"sfe-room v1 …"`), the frames (`P C E R F`),
the relay and its URL are unchanged. The relay needs no change and no deploy.
Only the JSON messages inside the encrypted frames change.

## Version and compatibility

Today's apps close the room with "protocol" if `hello.v` is not `1`. So `v`
stays `1`, and a new field says what else a device can do:

```json
{"t": "hello", "v": 1, "max": 2, "app": "desktop", "rtc": false, "resume": true}
```

- A room speaks protocol 2 only when **both** `hello` messages have `max >= 2`.
  Otherwise everything works exactly like today. Old apps ignore `max`.
- A new app talking to an old app (one without `max`) sends files only, with no
  folder fields. If you try to send a folder there, it says:
  *"The other device needs an update to receive folders."* Plain files still go.
- No message type is removed, so a protocol 2 device can always fall back.

`PROTOCOL_MAX = 2` becomes a constant in all three engines, and
`docs/ROOMS.md` gets a "Protocol 2" section.

## Folders

### Offer

Each file in an `offer` can have a `path`, the folder it sits in, relative to
what was picked, with `/` between parts:

```json
{"t": "offer", "id": 3, "files": [
  {"name": "a.jpg", "size": 120400, "type": "image/jpeg", "path": "Trip/Day 1"},
  {"name": "notes.txt", "size": 812, "type": "text/plain", "path": "Trip"},
  {"name": "loose.pdf", "size": 9100, "type": "application/pdf"}
]}
```

- Only regular files are sent. Symbolic links, devices and empty folders are
  skipped, and the sender lists what it skipped before sending.
- Up to 10,000 files per offer in protocol 2 (1,000 today), so a photo folder
  fits. The receiver still checks every size against the offer.

### Receiving

The receiver never trusts `path`:

- It splits on `/` and cleans each part with the same rule as file names today
  (`safe_filename` and its web/Android copies): no `..`, no `.`, no empty
  parts, no drive letters or `\`, no reserved Windows names, at most 255 bytes
  a part, at most 32 levels and 1,000 characters in all. A part that cleans
  to nothing is dropped. Anything left can only land inside the chosen folder.
- Each top folder is created once per offer. If `Trip` already exists, the
  whole tree goes into `Trip (2)`. Nothing is merged into or written over an
  existing folder.
- The accept prompt says "3 files in 2 folders (124 KB)" and lists the top
  folders.

### Per platform

- **Desktop and `sfe room send`:** *Send folder* button and drag and drop;
  `sfe room send DIR` sends the folder. Received trees go into the chosen
  folder.
- **Android:** a *Send folder* button using the system folder picker
  (`ACTION_OPEN_DOCUMENT_TREE`). Received folders are created in the folder the
  person picks, through the same system picker. No new permission.
- **Website:** send with a folder picker or by dropping a folder. Receive into
  a folder the person picks where the browser allows it (`showDirectoryPicker`,
  Chrome and Edge on computers). Elsewhere, Safari, Firefox and phones, the
  tree is saved as one `.zip` built as it arrives with **client-zip**, which
  the website already uses. The zip is stored, not compressed. No new library.

## Continuing an interrupted transfer

### Idea

The receiver keeps what arrived. When the same files are offered again in a
new room, the receiver tells the sender how much it already has, and the sender
starts each file from there. At the end of every file, a SHA-256 of the whole
file proves both sides have the same bytes.

### Keeping what arrived (receiver)

When a protocol 2 room ends during a transfer, the receiver keeps the partial
file it is writing instead of deleting it. Next to it, in the same hidden
`.sfe-…` style, a small record holds: the file's path and name, its offered
size, the sender's `mtime` from the offer, and how many bytes are saved.

- Partial files are kept for **24 hours**, then deleted the next time the app
  opens. The Rooms page shows "1 unfinished file from earlier (1.2 GB of
  3 GB)" with **Discard**. `sfe room receive` prints the same and has
  `--discard-unfinished`.
- Files that finished are never touched again.

### Offer and accept

The `offer` gains `mtime` (seconds, from the sender's file system) per file.
The receiver matches each offered file against its unfinished ones by path,
name, size and `mtime`. All four must match.

`accept` gains `from`, the bytes it already has for matching files:

```json
{"t": "accept", "id": 3, "from": [{"i": 0, "bytes": 1288490188}]}
```

`bytes` is rounded down to a whole 64 KiB piece. The sender checks it is not
more than the file's size.

### Sending from a point

`file` gains `at`, the byte the data starts from (0 if missing):

```json
{"t": "file", "id": 3, "i": 0, "at": 1288490188}
```

`file-end` gains `sha256`, the hex SHA-256 of the **whole** file. When
continuing, the sender reads the part it skips to compute it, which is a local
disk read. The receiver hashes its whole file the same way (the kept part,
then the new data) and compares:

- **Same:** the file is finished as today.
- **Different** (the file changed on either side, or a kept part was damaged):
  the receiver deletes the file and the room says *"photo.jpg changed since
  last time. Send it again."* The rest of the offer carries on.

Protocol 2 sends `sha256` on every file, continued or not, so every file is
checked from end to end. Each frame is still authenticated by AES-GCM as
today.

### Hashing libraries

Python `hashlib`, Android `MessageDigest`, and on the website **hash-wasm**'s
streaming SHA-256, already a dependency, because WebCrypto can't hash in
pieces. Tests check each against the NIST SHA-256 vectors.

### On the website

A browser can keep an unfinished file only when it saves straight to disk
(File System Access). There the file handle and record are kept in IndexedDB
for 24 hours. Where the browser holds the file in memory, nothing can be kept
after the page closes, so it starts from zero as today. The page says so in a
line on the accept prompt. Sending from the website can always continue,
because the sender keeps nothing.

## Privacy and security

- An unfinished file is plaintext on the receiver's disk, like a finished
  one, but hidden and deleted after 24 hours. SECURITY.md will say so. Today a
  cancelled transfer leaves nothing.
- `mtime` tells the other device when each file was last changed. It goes only
  to the other device, inside the encrypted channel.
- Paths show folder names to the other device only, inside the encrypted
  channel. The relay sees nothing new.
- A sender can't use `at` or `from` to read anything back: data only flows from
  sender to receiver, and the receiver decides what it keeps.

## Tests

- Unit tests on each platform for path cleaning, with the same list of bad
  paths shared in a test data file (`tests/data/room-paths.json`), and for
  matching and the 24-hour clean-up.
- Interop through a local relay in CI, Python ↔ website ↔ Android:
  - a folder tree each way
  - a room closed at a set point mid-file, then the same files in a new room,
    continuing, with the hash checked
  - a file changed between the rooms, which reports "changed"
  - a protocol 2 device with a device that says no `max` (today's apps), with
    files only and the folder message
- The website's zip fallback, opened with Python's `zipfile`.

## Decisions for you

1. **Website fallback:** save folders as a stored `.zip` (client-zip, already
   used) on browsers that can't write folders. The other choice is to refuse
   folders there.
2. **Keep unfinished files for 24 hours.** The other choices are 7 days or not
   keeping them.
3. **10,000 files per offer** in protocol 2.

Once approved, I'll build it as one PR, `roadmap/8-rooms-folders`, covering
the desktop, CLI, website and Android, with the interop tests.
