//! Interactive test client for 2B2T Relay.
//!
//!   Local dev relay:  2b2t-relay-cli --relay ws://127.0.0.1:8080/ws --dev Alice
//!   Real relay:       MC_ACCESS_TOKEN=... 2b2t-relay-cli --relay wss://relay.example.com/ws

use std::path::{Path, PathBuf};

use clap::Parser;
use relay_client::{Client, ConnectOptions, Endpoints, Event};
use relay_protocol::device::{DeviceKeys, StoredDeviceKeys};
use tokio::io::{AsyncBufReadExt, BufReader};

#[derive(Parser)]
#[command(name = "2b2t-relay-cli", version, about = "Test client for 2B2T Relay")]
struct Args {
    /// Relay WebSocket URL, e.g. wss://relay.example.com/ws
    #[arg(long)]
    relay: String,
    /// Log in to a `2b2t-relay dev` server as this name (fake Mojang).
    #[arg(long)]
    dev: Option<String>,
    /// Environment variable holding a real Minecraft access token.
    #[arg(long, default_value = "MC_ACCESS_TOKEN")]
    token_env: String,
    /// Where device keys and pins are kept.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Name of the local profile (separate keys per profile).
    #[arg(long, default_value = "default")]
    profile: String,
    /// Remove one of your other devices (b64 id) while logging in. Repeatable.
    #[arg(long)]
    revoke: Vec<String>,
}

const HELP: &str = "commands:
  /msg <name> <text>   send an encrypted message
  /r <text>            reply to the last person who messaged you
  /watch <name> ...    get online/offline updates
  /keys <name>         list someone's devices and how far we trust them
  /verify <name>       show the safety number to compare with <name>
  /trust <name> <dev>  use one device of <name> that is not Mojang-verified
  /untrust <name>      take that back
  /devices             list your own devices
  /quit";

#[tokio::main]
async fn main() {
    if let Err(e) = run(Args::parse()).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let (endpoints, token, profile) = match &args.dev {
        Some(name) => (
            Endpoints::dev(&args.relay),
            format!("dev:{name}"),
            format!("dev-{name}"),
        ),
        None => {
            let token = std::env::var(&args.token_env).map_err(|_| {
                format!(
                    "set {} to a Minecraft access token, or use --dev",
                    args.token_env
                )
            })?;
            (Endpoints::mojang(&args.relay), token, args.profile.clone())
        }
    };
    let base = args.state_dir.clone().unwrap_or_else(default_state_dir);
    let dir = base.join(endpoints.host()?).join(&profile);
    std::fs::create_dir_all(&dir)?;
    let (keys, new_device) = load_or_create_keys(&dir.join("device.json"))?;
    let pins_path = dir.join("pins.json");
    let (pins, pins_problem) = relay_client::load_pins(&pins_path);
    if let Some(p) = pins_problem {
        println!("! {p}");
    }

    println!("connecting to {} ...", args.relay);
    let (client, mut events) = Client::connect(ConnectOptions {
        endpoints,
        access_token: token,
        keys,
        pins,
        pins_path: Some(pins_path),
        seen_path: Some(dir.join("seen.json")),
        new_device,
        revoke: args.revoke.clone(),
    })
    .await?;
    println!(
        "logged in as {} ({}), device {} [{}]\n{HELP}",
        client.username(),
        client.uuid(),
        client.device_id(),
        // Only what the relay reports; other players check the certificate themselves.
        if client.verified() {
            "the relay reports it as Mojang-verified"
        } else {
            "unverified: others must /trust this device before they can message you"
        }
    );

    let mut last_from: Option<String> = None;
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    loop {
        tokio::select! {
            ev = events.recv() => match ev {
                Some(Event::Message { from_name, from_uuid, to_uuid, text, from_self, warning, .. }) => {
                    let warn = warning.map(|w| format!(" (! {w})")).unwrap_or_default();
                    if from_self {
                        say(&format!("[relay] you -> {to_uuid}: {text}{warn}"));
                    } else {
                        say(&format!("[relay] {from_name}: {text}{warn}"));
                        last_from = Some(from_uuid);
                    }
                }
                Some(Event::Presence { uuid, online }) => say(&format!("* {uuid} is {}", if online { "online" } else { "offline" })),
                Some(Event::Notice(n)) => say(&format!("! {n}")),
                Some(Event::Disconnected(r)) => { say(&format!("disconnected: {r}")); break; }
                None => break,
            },
            line = lines.next_line() => {
                let Some(line) = line? else { break };
                if !handle(&client, line.trim(), &mut last_from).await { break; }
            }
        }
    }
    client.close().await;
    Ok(())
}

async fn handle(client: &Client, line: &str, last_from: &mut Option<String>) -> bool {
    if line.is_empty() {
        return true;
    }
    let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
    let rest = rest.trim();
    let result: Result<(), relay_client::ClientError> = async {
        match cmd {
            "/quit" | "/exit" => return Ok(()),
            "/msg" | "/w" | "/tell" => {
                let Some((to, text)) = rest.split_once(' ') else {
                    println!("usage: /msg <name> <text>");
                    return Ok(());
                };
                report(client.send_text(to, text).await?);
            }
            "/r" => match last_from.clone() {
                Some(to) => report(client.send_text(&to, rest).await?),
                None => println!("nobody to reply to yet"),
            },
            "/watch" => {
                let mut uuids = Vec::new();
                for name in rest.split_whitespace() {
                    uuids.push(relay_protocol::format_uuid(
                        &client.lookup(name).await?.uuid,
                    ));
                }
                client.watch(uuids).await?;
            }
            "/keys" | "/devices" => {
                let who = if cmd == "/devices" {
                    client.uuid()
                } else {
                    rest.to_string()
                };
                let peer = client.lookup(&who).await?;
                println!(
                    "{} ({})",
                    peer.username,
                    relay_protocol::format_uuid(&peer.uuid)
                );
                print_devices(&peer);
            }
            "/trust" => {
                let Some((who, device)) = rest.split_once(' ') else {
                    println!("usage: /trust <name> <device>   (devices: /keys <name>)");
                    return Ok(());
                };
                let (peer, id) = client.trust(who, device.trim()).await?;
                say(&format!("now using device {id} of {}", peer.username));
            }
            "/untrust" => {
                let n = client.untrust(rest).await?;
                say(&format!("removed your trust for {n} device(s) of {rest}"));
            }
            "/verify" => {
                say(&format!(
                    "safety number with {rest}: {}\ncompare it with them outside the relay; it is the same for both of you.",
                    client.safety_number(rest).await?
                ));
                print_devices(&client.lookup(rest).await?);
            }
            "/help" => println!("{HELP}"),
            _ => println!("unknown command; /help lists them"),
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        say(&format!("! {e}"));
    }
    !matches!(cmd, "/quit" | "/exit")
}

/// Prints text that may contain data from the relay or other players. Terminal control
/// characters are removed, so nobody can redraw the screen or fake other lines.
fn say(text: &str) {
    let clean: String = text
        .chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .collect();
    println!("{clean}");
}

fn print_devices(peer: &relay_client::Peer) {
    for d in &peer.devices {
        say(&format!(
            "  device {}  {}  {}{}",
            relay_protocol::b64(&d.bundle.device),
            match d.trust {
                relay_protocol::bundle::Trust::Verified => "Mojang-verified",
                relay_protocol::bundle::Trust::Unverified => "NOT verified",
            },
            if d.accepted { "used" } else { "NOT used" },
            d.note
                .as_ref()
                .map(|n| format!("  ({n})"))
                .unwrap_or_default()
        ));
    }
    if peer.devices.is_empty() {
        println!("  (no devices)");
    }
}

fn report(r: relay_client::SendReport) {
    for n in &r.notes {
        say(&format!("! {n}"));
    }
    if r.online > 0 {
        println!("(delivered to {} online device(s))", r.online);
    } else {
        println!("(recipient offline: it waits for up to 15 minutes)");
    }
}

fn default_state_dir() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("2b2t-relay-cli")
}

/// The device keys, and whether they were created just now.
fn load_or_create_keys(path: &Path) -> Result<(DeviceKeys, bool), Box<dyn std::error::Error>> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let stored: StoredDeviceKeys = serde_json::from_slice(&bytes)?;
            Ok((DeviceKeys::from_stored(&stored)?, false))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let keys = DeviceKeys::generate();
            let json = serde_json::to_vec_pretty(&keys.to_stored())?;
            write_private(path, &json)?;
            Ok((keys, true))
        }
        // Never replace keys we merely failed to read.
        Err(e) => Err(format!("could not read {}: {e}", path.display()).into()),
    }
}

/// Writes a file readable only by the current user.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(data)
}
