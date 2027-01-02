# 2B2T Relay protocol, version 1

Status: draft, last changed 2027-01-02 (messages now live for 15 minutes instead of 7 days, and
at most 10 per sender wait for a device; the wire format is unchanged). The reference implementation is in this repository
(`crates/relay-protocol` and `crates/relay-client`, Rust). Every client (Fabric mod, ZenithProxy
plugin, bots) implements this document; the relay server implements sections 2–5.

`PROTO = "2b2t-relay/1"`. All binary values in JSON are **base64url without padding** ("b64").
Integers in binary layouts are big-endian. `||` means concatenation. `0x00` is a single zero byte.
UUIDs in JSON are lower-case with dashes; in binary layouts they are their 16 raw bytes.

---

## 1. Goals and threat model

- Private messages between Minecraft accounts, routed through a relay instead of in-game chat.
- Only the owner of a Minecraft account can connect as that account (Mojang session check).
- The relay operator cannot read messages and cannot add or swap device keys: clients only use
  a device key that carries a Mojang signature, or one the user trusted by hand (6.4).
- Anyone can run their own relay.

The relay **can see** who messages whom, when, message sizes, IP addresses, who is online and
when each device logged in. It **can** drop or delay messages, refuse to serve keys and leave
devices out of a key list. It **cannot** read, alter or forge messages, as long as clients follow
section 6.4. The relay is assumed to be hostile in everything clients check.

Other logged-in players can see whether an account is online (5.4) and, through the `created`
time of its bundles (4.1), roughly when each of its devices last logged in.

Not in version 1: forward secrecy (version 2, section 8), groups/channels (never).

---

## 2. Transport

- One WebSocket per client at `wss://<host>/ws`, text frames, one JSON object per frame,
  max frame size 64 KiB.
- Discovery: `GET https://<host>/.well-known/2b2t-relay` returns
  `{"proto":"2b2t-relay/1","ws":"wss://<host>/ws"}`.
- Every JSON message has a type field `t`. Client requests may carry `rid` (string, ≤ 32 chars);
  the response to that request echoes it.
- Errors: `{"t":"error","rid":…,"code":"…","msg":"…"}`. Codes: `bad_request`, `auth_failed`,
  `not_authenticated`, `not_found`, `rate_limited`, `too_large`, `too_many_devices`,
  `queue_full`, `internal`. After an `auth_failed` the server closes the connection.
- WebSocket upgrades that carry an `Origin` header are refused: browsers always send one,
  Minecraft clients and bots do not, so web pages cannot use a visitor's browser as a client.
- The server pings every 30 seconds and closes connections that send nothing for 90 seconds, or
  that do not take a frame within 10 seconds.

---

## 3. Login

### 3.1 Flow

1. On connect the server sends
   `{"t":"hello","proto":"2b2t-relay/1","host":"relay.example.com","nonce":"b64(32 bytes)","expires_in":60}`.
2. The client computes
   ```
   fp       = SHA-256(ik_sig public key)                       (32 bytes, section 4)
   input    = "2b2t-relay/1" || 0x00 || "auth" || 0x00 || host || 0x00 || nonce || fp
   serverId = mcHexDigest(SHA-1(input))
   ```
   `host` is the lower-case hostname **the client connected to**, never the `host` value from
   `hello` (that one is informational). This stops a malicious relay from passing a login on
   to another relay.
3. The client calls Mojang:
   `POST https://sessionserver.mojang.com/session/minecraft/join`
   `{"accessToken":…,"selectedProfile":"<uuid without dashes>","serverId":serverId}`.
   The access token goes to Mojang only, never to the relay.
4. The client sends
   `{"t":"auth","username":"<name>","bundle":{…section 4…},"revoke":["b64(device id)",…]}`.
   `revoke` is optional: the user's other devices to remove.
5. The server recomputes `serverId` from its own nonce, its own configured hostname and the
   submitted bundle, then calls
   `GET https://sessionserver.mojang.com/session/minecraft/hasJoined?username=…&serverId=…`.
   It requires HTTP 200, the returned UUID to equal `bundle.uuid`, and a valid bundle.
6. Success: `{"t":"ready","uuid":"…","username":"<Mojang's casing>","device":"b64","verified":true|false}`.
   Then the server delivers queued messages (section 5.3).

`mcHexDigest(d)`: interpret the 20-byte digest `d` as a signed two's-complement big-endian
integer and print it in lower-case hex without leading zeros, with a `-` if negative (Java's
`new BigInteger(d).toString(16)`, as used by every Minecraft server).

The nonce is valid once, for 60 seconds, on that connection only. A connection that has not
authenticated within 60 seconds is closed.

### 3.2 Why the relay picks the nonce

If the client chose `serverId`, any Minecraft server a player joins could re-use the
`(username, serverId)` pair it saw to log in to the relay as that player. Deriving `serverId`
from a relay-chosen nonce and the relay's hostname makes that impossible.

### 3.3 Names

Accounts are UUIDs. The relay stores the name each UUID last logged in with. If a name moves to
a different UUID (name change, then re-use), lookups by name return the new UUID; clients pin
UUIDs and warn (section 6.4). There is no registration of any kind; a UUID exists on the relay
once it has logged in.

---

## 4. Device keys and bundles

Each install of a client (one Minecraft instance, one bot) is a **device** with
- `device`: 16 random bytes,
- `ik_sig`: Ed25519 key pair,
- `ik_dh`: X25519 key pair,

stored locally and never uploaded except the public halves. A user may have at most 8 active
devices; a device stays active while it is connected, and for 30 days after it was last seen.

A device id belongs to the first account that logs in with it; the server refuses it for any
other account, also after the device was revoked or expired. Queues and connections are always
addressed by (account uuid, device id).

### 4.1 Bundle

```json
{
  "v": 1,
  "uuid": "069a79f4-44e9-4726-a5be-fca90e38aaf5",
  "device": "b64(16)",
  "ik_sig": "b64(32)",
  "ik_dh": "b64(32)",
  "created": 1766000000000,
  "mojang": { "key": "b64(DER SubjectPublicKeyInfo)", "expires": 1766100000000, "sig": "b64" },
  "binding": "b64",
  "self": "b64(64)"
}
```

```
BINDING_BYTES = "2b2t-relay/1" || 0x00 || "bundle" || 0x00
                || uuid(16) || device(16) || ik_sig(32) || ik_dh(32) || created(int64)
self    = Ed25519 signature by ik_sig over BINDING_BYTES
binding = RSASSA-PKCS1-v1_5 with SHA-256, by the Mojang profile PRIVATE key, over BINDING_BYTES
```

`mojang` and `binding` are present together or not at all. `created` is milliseconds since the
Unix epoch; clients create a fresh bundle (same keys, new `created` and signatures) at every
login, and the server rejects bundles whose `created` is more than 10 minutes away from its clock.

### 4.2 Mojang signature

Since 1.19 every Microsoft account gets a profile key pair from
`POST https://api.minecraftservices.com/player/certificates` (the game fetches it on start).
Mojang signs it:

```
mojang.sig = RSASSA-PKCS1-v1_5 with SHA-1, by a Mojang key, over
             uuid(16) || mojang.expires(int64) || mojang.key (DER bytes)
```

The verifying keys are `playerCertificateKeys` in `GET https://api.minecraftservices.com/publickeys`
(clients cache them and ship a copy). Only the account owner has the profile private key, so a
bundle with a valid `binding` cannot be made by the relay.

### 4.3 Verification

A bundle is **verified** when:
1. `self` is valid;
2. `mojang.sig` is valid under one of Mojang's keys;
3. `binding` is valid under `mojang.key`;
4. `created <= mojang.expires`.

A bundle without `mojang` is **unverified**. Anyone who controls the relay can make one up for any
account, so clients use an unverified device only after the user trusted that exact device by
hand (6.4). A bundle with a `mojang` block that fails 2–4 is rejected by server and clients.
Clients always verify bundles themselves, with Mojang's keys fetched from Mojang; the server's
`verified` flag is a hint only. A client that cannot get Mojang's keys treats nothing as verified
and tries again later.

---

## 5. Relay requests

All of these require a completed login.

### 5.1 Keys

`{"t":"keys","rid":"1","user":"<name or uuid>"}` →
`{"t":"keys","rid":"1","uuid":"…","username":"…","devices":[{bundle…,"verified":true}, …]}`
or `not_found`.

### 5.2 Send

`{"t":"send","rid":"2","to":"<uuid>","id":"b64(16)","env":"b64(envelope)"}` →
`{"t":"sent","rid":"2","id":"…","online":<number of target devices currently connected>}`

The server parses only the envelope header (6.1). Every recipient device in it must be an active
device of `to` or another active device of the sender, and must appear once. The server queues the
envelope for each of those devices, then pushes it to the ones that are online. `env` is at most
16 KiB after decoding.

Queue rules, per recipient device:
- A sender with 10 messages waiting for a device loses its own oldest one there to make room.
- When a device's queue is full (1000), the sender with the most messages in it loses its oldest
  one. A few accounts therefore cannot keep everyone else out of a queue.
- A device that was removed in the meantime is skipped.

The request fails with `queue_full` when the sender's queued messages exceed its byte limit or
the relay's storage limit is reached, and with `not_found` when no device took the message.

### 5.3 Delivery and acknowledgement

```
{"t":"msg","id":"…","from":"<uuid>","from_name":"…","from_device":"b64","to":"<uuid>","ts":<server ms>,"env":"b64"}
```

The client answers `{"t":"ack","ids":["…",…]}` once it has processed (or discarded) a message;
only then does the server delete it from that device's queue. Unacknowledged messages are
re-sent at the next login. Queues hold at most 10 messages per sender and 1000 per device, and
a message that has waited for 15 minutes is deleted and no longer delivered.

After login the server sends waiting messages oldest first, 100 at a time. It sends the next 100
once the client has acknowledged at least 50 since the last batch, so a client must acknowledge
what it has dealt with to receive the rest.

### 5.4 Presence

`{"t":"watch","users":["<uuid>",…]}` replaces the watch list (max 200). The server answers with
`{"t":"presence","uuid":"…","online":true|false}` for each, and again whenever one changes.
Any logged-in account may watch any other; there is no consent step in version 1.

### 5.5 Limits (defaults)

| What | Limit |
|---|---|
| Connections per IP (IPv6: per /64) | 16 |
| Connections, whole relay | 4096 |
| Logins per IP (IPv6: per /64) | 10 per minute |
| Logins per IPv6 /48 | 60 per minute |
| Connections per account | 16 |
| Requests per connection | 10 per second, burst 20, plus 2 for every message delivered to the client (its key lookup and its `ack`; unused ones are capped at 800) |
| Messages queued per device | 1000 |
| Messages queued per sender per device | 10 |
| Bytes queued per sender, all recipients | 32 MiB |
| Bytes queued, whole relay | 512 MiB |
| Messages sent per account | 120 per minute |
| Login checks sent to Mojang (whole relay) | 20 per second, 32 at once; half of the rate is kept for accounts that have logged in before |
| Message lifetime in queue | 15 minutes |

---

## 6. End-to-end encryption

### 6.1 Envelope (binary)

```
u8    version = 1
16B   sender_device
u8    n            (1–32 recipient entries)
n × {
  16B  recipient_device
  32B  eph          (ephemeral X25519 public key, fresh per entry)
  u16  len
  len  ciphertext   (includes the 16-byte Poly1305 tag)
}
```

One envelope has an entry for every active device of the recipient and every other active
device of the sender (so the sender's other clients see what was sent).

### 6.2 Per-entry encryption

S = sender device, R = recipient device.

```
dh1  = X25519(eph_private, R.ik_dh)
dh2  = X25519(S.ik_dh_private, R.ik_dh)          (proves the sender; stays deniable)
salt = eph || S.ik_dh || R.ik_dh
info = "2b2t-relay/1" || 0x00 || "msg" || 0x00 || S.uuid(16) || S.device || R.uuid(16) || R.device
key  = HKDF-SHA256(salt, ikm = dh1 || dh2, info, 32 bytes)
ct   = ChaCha20-Poly1305(key, nonce = 12 zero bytes, plaintext, aad = message id (16 bytes))
```

Every entry uses a fresh ephemeral key, so each key is used once and the zero nonce is safe.
Implementations must reject an all-zero X25519 result. The recipient computes
`dh1 = X25519(R.ik_dh_private, eph)` and `dh2 = X25519(R.ik_dh_private, S.ik_dh)`.

This is the same construction as HPKE's authenticated mode (RFC 9180 `AuthEncap`), written out
so that Java 21, Rust and Go can implement it with their standard libraries.

### 6.3 Plaintext

```
u8    version = 1
u8    type    = 1 (text)
i64   timestamp (sender clock, ms)
16B   message id (same as the outer id)
16B   recipient account uuid (who the message is for)
rest  UTF-8 text, at most 1024 bytes
```

The recipient uuid lets the sender's other devices show who a sent message went to without
trusting the relay, and lets a recipient reject a message that was meant for someone else.

Text is cleaned by the sender before encrypting and by the receiver after decrypting, so that a
message cannot fake extra chat lines, recolour text or rewrite a terminal: line feed, carriage
return and tab become a space; all other control characters (Unicode category Cc), `§` (U+00A7),
U+2028, U+2029, U+202A–U+202E and U+2066–U+2069 are removed. Clients that print to a terminal
also strip control characters from every name and relay-supplied string they print.

### 6.4 Receiving

1. Sender identity comes from the server's `from` and `from_device`, then the sender's bundle
   (5.1). The `keys` reply must be for exactly the uuid that was asked for. Decryption only
   succeeds if the sender holds that device's `ik_dh` key.
2. If the sender's device is not accepted under the trust rules below, the message is dropped
   and acknowledged; the user is told once per session that a message from an untrusted device
   was blocked, and how to trust it.
3. Find your own entry, decrypt, discard on any failure.
4. Reject if the inner id differs from the outer id, if the inner recipient uuid is not yours
   (unless the message comes from your own account), if the id was seen before, or if the
   timestamp is more than 5 minutes in the future. A message whose timestamp is more than 15
   minutes old is discarded and acknowledged without showing it or acting on it; the client
   says so at most once per sender and session. Seen ids must be kept
   on disk for 8 days so a relay cannot replay messages after a restart; if the list is capped,
   anything at or below the newest forgotten timestamp is rejected. If the list is missing or
   unreadable for a device that already existed, the client rejects everything older than two
   minutes before that moment.
5. Acknowledge every message except when processing failed for a temporary reason: the sender's
   keys could not be fetched, the relay answered `internal` or `rate_limited`, or Mojang's keys
   are not available. Such a message is tried again (the reference clients retry every 20
   seconds) and is delivered again at the next login if it was never acknowledged.
6. Bots must check the sender's UUID before acting on a command.

Names and display: the relay is never trusted to say which account a name belongs to. Clients
resolve names to uuids themselves (from pins, else Mojang:
`GET https://api.minecraftservices.com/minecraft/profile/lookup/name/<name>`), ask the relay
for keys by uuid, and show names from their pins or Mojang
(`GET https://sessionserver.mojang.com/session/minecraft/profile/<uuid>`).

Stale bundles: a device re-signs its bundle at every login, so clients ignore bundles whose
`created` is more than 31 days old (a relay could otherwise keep serving a revoked device).

**Trust rules.** Clients remember `name → uuid` and, per account, `device id → ik_sig key` with a
flag saying whether the user trusted that device by hand. For every device in a `keys` reply:

- A bundle that fails verification (4.3) or is stale is ignored.
- A remembered device id whose `ik_sig` changed is refused, and the user is warned.
- A verified device is used and remembered (a new one on a known account is a quiet notice).
- An unverified device is used only if the user trusted that exact device by hand
  (`/relay trust <name> <device>`, which shows the device ids to choose from). It is never
  trusted automatically, not on first contact and not for the client's own account: a relay can
  invent an unverified device for anyone, and a device it adds to your own account would receive
  a copy of everything you send.
- At login a client records its own device as trusted, so its own bundle is always accepted.
- A name that now belongs to a different UUID is shown to the user as a warning, and the old
  entry for that name is removed.

If the remembered data cannot be read, the client moves the file aside, tells the user and
starts with nothing trusted by hand; it must not continue silently. Changes are written one at a
time, each to its own temporary file that then replaces the old one.

**Safety number** (`/relay verify <name>`), the same for both players when they see the same
devices:

```
side(uuid, keys) = SHA-256("2b2t-relay/1 safety number" || uuid(16) || keys)
                   keys = the distinct ik_sig keys (32 bytes each), sorted as byte strings
number           = SHA-256(side(A) || side(B))      A = the account whose uuid bytes sort first
shown as           the first 20 bytes, as 5 groups of 8 lower-case hex digits
```

A side's keys are those of every device the relay lists for that account, whether the client
uses it or not, leaving out only bundles that are ignored as invalid or stale; for the client's
own account its own device key is always included. If the relay shows either player a device the other
does not see, or hides one, the numbers differ. There is no number when a side has no keys.
Test vector: A = sixteen `0x01` bytes with keys thirty-two `0x01` and thirty-two `0x03`,
B = sixteen `0x02` bytes with key thirty-two `0x02` → `6ec36040 a19bd84d 77d011a9 51676594 67f6afa1`.

---

## 7. Client behaviour (Minecraft)

- Intercept `/msg`, `/w`, `/tell`, `/whisper`, `/r`.
- Watch recent contacts (5.4) to know who is reachable.
- Send through the relay when the target has at least one active device; offline recipients get
  it at their next login. Otherwise follow the user's setting `fallback = ask | in-game | block`
  (default `ask`); in-game messages are plaintext through the Minecraft server and labelled so.
- Show relay messages like whispers with a lock marker; `/r` replies on the same path.

---

## 7a. Known limitations of version 1

- No forward secrecy: anyone who steals a device's key file can decrypt past messages sent to it.
- Key-compromise impersonation: the static-static DH that authenticates senders means that whoever
  steals device R's `ik_dh` private key can also forge messages *to R* that appear to come from
  anyone. Protect key files; version 2's ratchet reduces this window.
- An account that cannot get a Mojang profile key has only unverified devices, and every
  contact has to trust each of them by hand. A message from a device that is not yet trusted is
  dropped, not kept; the sender has to send it again.
- A revoked device stays usable by other clients for up to 31 days if the relay keeps serving
  its last bundle, and a relay can leave devices out of a key list (the safety number shows the
  second, not the first).
- Presence and device login times are visible to every logged-in account (5.4, 4.1).
- A sender could encrypt different text to different devices of the same recipient.

## 8. Planned for version 2

- Forward secrecy: signed prekeys in the bundle and a Double Ratchet per device pair.
- Encrypted delivery receipts.
- Optional hiding of presence from non-contacts.
