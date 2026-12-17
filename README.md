# 2B2T Relay

End-to-end encrypted direct messages between Minecraft players, without going through in-game
chat. Built for the 2b2t community (pearl bots, friends, bases), usable with any server.

- **Log in with your Minecraft account.** The relay checks your login with Mojang, the same way a
  Minecraft server does. No passwords or registration. Your access token is only sent to Mojang.
- **End-to-end encrypted.** Messages are encrypted on your device for the recipient's devices.
  The relay only passes them on. It cannot read them and cannot swap in its own keys, because
  every device key is signed with the account's Mojang-issued profile key.
- **Offline delivery.** Messages for someone who is offline wait (encrypted) for up to 7 days.
- **Run your own.** One small Rust binary plus an installer that sets up HTTPS for your domain.

Clients: the Meteor addon, the standalone Fabric mod and the ZenithProxy plugin (coming), plus
`2b2t-relay-cli` in this repository for testing.

## What the relay operator can and cannot see

| Can see | Cannot see |
|---|---|
| Which accounts message each other, when, and how much | Message contents |
| IP addresses of connected clients | Your Minecraft access token |
| Who is online | Private keys |

The operator can also refuse or delay delivery. Anyone who wants to avoid trusting a particular
operator can run their own relay.

The full design, including the cryptography, is in [PROTOCOL.md](PROTOCOL.md).

## Run your own relay

You need a Debian or Ubuntu server with systemd (1 vCPU / 512 MB is plenty) and a domain name.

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
sudo RELAY_TUNNEL_TOKEN=eyJ... ./install.sh --domain relay.example.com --mode tunnel --yes
```

Until release binaries are published, add `--from-source` to build on the server (needs about
1.5 GB of memory), or build elsewhere with `cargo build --release -p relay-server` and pass
`--binary path/to/2b2t-relay`.

What gets installed:

| Path | What |
|---|---|
| `/usr/local/bin/2b2t-relay` | the relay |
| `/etc/2b2t-relay/config.toml` | configuration |
| `/var/lib/2b2t-relay/` | accounts, device keys (public), queued encrypted messages |
| `2b2t-relay.service` | systemd service, sandboxed, runs as user `relay2b2t` |
| Caddy or cloudflared | HTTPS in front of the relay |
| ufw rules (optional) | SSH (+ 80/443 in direct mode) only |

Useful commands:

```sh
journalctl -u 2b2t-relay -f            # logs
sudo systemctl restart 2b2t-relay      # after editing the config
sudo ./install.sh                      # upgrade (keeps your config)
sudo ./uninstall.sh [--purge]          # remove (--purge also deletes data)
```

## Configuration

`/etc/2b2t-relay/config.toml`:

```toml
public_host = "relay.example.com"   # every login is bound to this name
listen = "127.0.0.1:8080"
data_dir = "/var/lib/2b2t-relay"
client_ip_header = "x-forwarded-for" # or "cf-connecting-ip" (tunnel), "none" (no proxy)

[limits]                              # defaults shown
connections_per_ip = 16
logins_per_ip_per_minute = 10
connections_per_account = 16
requests_per_second = 10
request_burst = 20
devices_per_account = 8
device_ttl_days = 30                  # devices unused this long are removed
queue_per_device = 1000
queue_per_sender = 100                # per sender, per recipient device
sends_per_account_per_minute = 120
mojang_checks_per_second = 20         # whole relay; protects against Mojang rate limits
mojang_checks_in_flight = 32
message_ttl_days = 7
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
HKDF-SHA256, ChaCha20-Poly1305, and RSA to check Mojang's signatures. The design has had one
independent review pass; its findings are fixed and covered by tests. Known limitations of
version 1 are listed in PROTOCOL.md section 7a. The most important: there is no forward secrecy,
so a stolen device key file exposes past messages sent to that device. Forward secrecy is
planned for version 2.

The `rsa` crate has an open advisory (RUSTSEC-2023-0071, a timing side channel in private-key
operations). The relay only verifies RSA signatures, which the advisory does not affect. Clients
sign once per login with blinding enabled.

Please report security problems privately to the maintainers rather than in a public issue.

## License

MIT
