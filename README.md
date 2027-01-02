# 2B2T Relay

End-to-end encrypted direct messages between Minecraft players, without going through in-game
chat. Built for the 2b2t community (pearl bots, friends, bases), usable with any server.

- **Log in with your Minecraft account.** The relay checks your login with Mojang, the same way a
  Minecraft server does. No passwords or registration. Your access token is only sent to Mojang.
- **End-to-end encrypted.** Messages are encrypted on your device for the recipient's devices.
  The relay only passes them on. Device keys are signed with the account's Mojang-issued profile
  key, which the relay does not have, and clients only encrypt to devices with such a signature
  (or to a device you chose to trust by hand). See [Security](#security) for what this does and
  does not protect against, and use a client of version 0.2.0 or newer.
- **Short offline delivery.** Messages for someone who is offline wait (encrypted) for up to 15
  minutes, at most 10 per sender. After that they are discarded: the relay is for talking to
  people who are around, not a mailbox.
- **Run your own.** One small Rust binary plus an installer that sets up HTTPS for your domain.

Clients: the [Fabric mod](https://github.com/musheck/2b2t-relay-mod) and the
[ZenithProxy plugin](https://github.com/musheck/2b2t-relay-zenith), plus `2b2t-relay-cli` in this
repository for testing.

## What the relay operator can and cannot see

| Can see | Cannot see |
|---|---|
| Which accounts message each other, when, and how much | Message contents |
| IP addresses of connected clients | Your Minecraft access token |
| Who is online, and when each device last logged in | Private keys |

The operator can also refuse or delay delivery. Anyone who wants to avoid trusting a particular
operator can run their own relay.

**What other players can see.** Anyone logged in to the relay can ask whether an account is
online right now (up to 200 accounts per connection), and a key lookup shows when each of an
account's devices last logged in, to within a few minutes. There is no way to hide this yet, so
treat "is on the relay" as public, the same as the tab list.

The full design, including the cryptography, is in [PROTOCOL.md](PROTOCOL.md).

## Run your own relay

You need a Debian or Ubuntu server with systemd and a domain name. A small VPS is enough: 1 vCPU
and 1 GB of memory (less has not been load-tested). With the default limits, queued messages take
at most about 512 MB of disk.

```sh
git clone https://github.com/musheck/2b2t-relay
cd 2b2t-relay
sudo ./install.sh
```

The installer asks for your domain and one of two modes:

**direct** – the server gets its own HTTPS certificate from Let's Encrypt (through Caddy).
Point an `A` record (and `AAAA` if you have IPv6) for your domain at the server, with the
Cloudflare proxy **off** (grey cloud). Ports 80 and 443 must be reachable.

**tunnel** – the relay is reached through a Cloudflare Tunnel. No ports are opened, the server's
IP stays hidden and Cloudflare absorbs DDoS attacks. Recommended for 2b2t. Create a tunnel in the
Cloudflare dashboard (Zero Trust → Networks → Tunnels), give the installer its token, then add a
public hostname for your domain with service `HTTP` → `127.0.0.1:8080`.

Non-interactive examples:

```sh
sudo ./install.sh --domain relay.example.com --mode direct --email you@example.com --yes
sudo ./install.sh --domain relay.example.com --mode tunnel --tunnel-token-file token.txt --yes
```

The tunnel token is stored in `/etc/cloudflared/2b2t-relay-tunnel.env`, readable by root only.
Delete `token.txt` afterwards.

By default the installer downloads the release binary that matches your checkout. Add
`--from-source` to build it on the server instead (as an unprivileged user; needs about 1.5 GB
of memory), or build elsewhere with `cargo build --release -p relay-server` and pass
`--binary path/to/2b2t-relay`.

What gets installed:

| Path | What |
|---|---|
| `/usr/local/bin/2b2t-relay` | the relay |
| `/etc/2b2t-relay/config.toml` | configuration |
| `/var/lib/2b2t-relay/` | accounts, device keys (public), queued encrypted messages |
| `2b2t-relay.service` | systemd service, sandboxed, runs as user `relay2b2t` |
| Caddy or cloudflared | HTTPS in front of the relay, from the vendor's apt repository |
| ufw rules (only if you say yes) | SSH (+ 80/443 in direct mode) only |

**Firewall.** The installer leaves the firewall alone unless you agree at the prompt or pass
`--firewall yes`. It then keeps every port open that SSH uses (including ports set with
`ListenAddress` and the port of your current session), lists any other service that is reachable
from outside (TCP and UDP, for example WireGuard) and does not turn ufw on over those unless you
confirm or pass `--firewall force`. If ufw is already on, it only adds rules for ports 80 and 443
in direct mode.

**Updates.** Caddy and cloudflared come from their vendors' apt repositories (the installer adds
a repository only if its signing key has the fingerprint written in `install.sh`), so
`sudo apt update && sudo apt upgrade` updates them along with the rest of the system. To update
the relay itself:

```sh
git pull && sudo ./install.sh          # keeps your config
```

A Caddyfile written by the installer is left alone on later runs. If it has to be rewritten
(`--reconfigure`), the old one is saved next to it as `Caddyfile.bak.<time>` first.

Useful commands:

```sh
journalctl -u 2b2t-relay -f            # logs
sudo systemctl restart 2b2t-relay      # after editing the config
sudo ./uninstall.sh [--purge]          # remove (--purge also deletes data)
```

### Checking a release

Release binaries are built by GitHub Actions from the tagged commit, and each one has a signed
build attestation. `SHA256SUMS` in the release only protects against a damaged download; the
attestation shows where the file was built. To check a binary (needs the GitHub CLI):

```sh
gh attestation verify 2b2t-relay-x86_64-linux --repo musheck/2b2t-relay
```

Releases from 0.2.0 on have attestations. Files of a published release are never replaced. The
installer does not run this check for you, so if you do not want to trust the download, verify
it and pass it with `--binary`, or use `--from-source`.

## Configuration

`/etc/2b2t-relay/config.toml`:

```toml
public_host = "relay.example.com"   # every login is bound to this name
listen = "127.0.0.1:8080"
data_dir = "/var/lib/2b2t-relay"
client_ip_header = "x-forwarded-for" # or "cf-connecting-ip" (tunnel), "none" (no proxy)

[limits]                              # defaults shown
connections_per_ip = 16               # IPv6: per /64
max_connections = 4096                # whole relay
logins_per_ip_per_minute = 10         # IPv6: per /64
logins_per_prefix_per_minute = 60     # IPv6 only: per /48
connections_per_account = 16
requests_per_second = 10              # per connection; receiving a message gives 2 extra
request_burst = 20
devices_per_account = 8
device_ttl_days = 30                  # devices not connected for this long are removed
queue_per_device = 1000               # when full, the sender with the most messages loses its oldest
queue_per_sender = 10                 # per sender, per recipient device; then its own oldest goes
queue_sender_mb = 32                  # queued bytes per sender, all recipients together
queue_total_mb = 512                  # queued bytes, whole relay
sends_per_account_per_minute = 120
mojang_checks_per_second = 20         # whole relay; half is kept for accounts that logged in before
mojang_checks_in_flight = 32
message_ttl_minutes = 15              # undelivered messages are deleted after this; clients discard
                                      # anything older than 15 minutes anyway
watch_max = 200
```

## Try it locally

```sh
cargo run -p relay-server -- dev                     # relay + FAKE Mojang on 127.0.0.1:8080
cargo run -p relay-cli -- --relay ws://127.0.0.1:8080/ws --dev Alice
cargo run -p relay-cli -- --relay ws://127.0.0.1:8080/ws --dev Bob     # second terminal
```

Then type `/msg Bob hello` in Alice's window. Dev mode lets anyone log in as any name, so it only
listens on localhost.

Against a real relay, use a Minecraft access token (keep it secret, it is your account):

```sh
MC_ACCESS_TOKEN=... cargo run -p relay-cli -- --relay wss://relay.example.com/ws
```

## Repository layout

| Crate | |
|---|---|
| `crates/relay-protocol` | wire formats and cryptography shared by server and clients |
| `crates/relay-server` | the relay (`2b2t-relay` binary) |
| `crates/relay-client` | client library (login, key pinning, encryption) for bots and tools |
| `crates/relay-cli` | interactive test client (`2b2t-relay-cli`) |

```sh
cargo test --workspace     # unit and end-to-end tests
```

## Security

The cryptography uses the standard RustCrypto and dalek crates: Ed25519 and X25519,
HKDF-SHA256, ChaCha20-Poly1305, and RSA to check Mojang's signatures.

**What protects your messages from the relay.** A client encrypts only to devices whose key is
signed with the account's Mojang profile key, which only the account owner has. A device without
that signature is never used automatically: you have to trust that exact device by hand
(`/relay trust <player> <device>`), ideally after comparing safety numbers (`/relay verify`)
with the other player over another channel. A relay can still refuse to deliver, and it can hide
a device from you, but it cannot add one of its own.

**Versions before 0.2.0 did not hold this.** They trusted an unverified device the first time
they saw an account, including your own account, so a relay operator who changed the server
could read what a newly installed client sent and could pose as a player on first contact. An
independent audit of 0.1.1 found this, together with denial-of-service and installer problems;
all are fixed in 0.2.0 except the points below. If you used an older client, update it. Trust
remembered by older clients for unverified devices is dropped on update and has to be given
again by hand.

Known limitations (more in PROTOCOL.md section 7a):

- No forward secrecy: a stolen device key file exposes past messages sent to that device.
  Planned for protocol version 2.
- Presence and last login times are visible to every logged-in player (see above).
- A message that arrives from a device you have not trusted is dropped, not kept: the sender has
  to send it again after you trust the device.
- A revoked device can stay trusted by other clients for up to 31 days if the relay keeps
  serving its last key bundle.
- The `rsa` crate has an open advisory (RUSTSEC-2023-0071, a timing side channel in private-key
  operations). The relay only verifies RSA signatures, which the advisory does not affect, and
  clients sign once per login with blinding enabled. Version 0.10 of the crate fixes it; moving
  to it is planned.
- The installer has automated checks for its individual steps but is not tested end to end on
  every Debian and Ubuntu release. Read what it prints.

Please report security problems privately to the maintainers rather than in a public issue.

## License

MIT
