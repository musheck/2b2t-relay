//! Interactive test client for 2B2T Relay.
//!
//!   Local dev relay:  2b2t-relay-cli --relay ws://127.0.0.1:8080/ws --dev Alice
//!   Real relay:       MC_ACCESS_TOKEN=... 2b2t-relay-cli --relay wss://relay.example.com/ws

use std::path::{Path, PathBuf};

use clap::Parser;
use relay_client::{Client, ConnectOptions, Endpoints, Event, Pins};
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
  /trust <name>        trust all current devices of <name>
  /verify <name>       show the safety number to compare with <name>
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
    let keys = load_or_create_keys(&dir.join("device.json"))?;
    let pins_path = dir.join("pins.json");
    let pins: Pins = std::fs::read(&pins_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    println!("connecting to {} ...", args.relay);
    let (client, mut events) = Client::connect(ConnectOptions {
        endpoints,
        access_token: token,
        keys,
        pins,
        pins_path: Some(pins_path),
        seen_path: Some(dir.join("seen.json")),
        revoke: args.revoke.clone(),
    })
    .await?;
    println!(
        "logged in as {} ({}), device {} [{}]\n{HELP}",
        client.username(),
        client.uuid(),
        client.device_id(),
        if client.verified() {
            "Mojang-verified"
        } else {
            "unverified"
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
                        println!("[relay] you -> {to_uuid}: {text}{warn}");
                    } else {
                        println!("[relay] {from_name}: {text}{warn}");
                        last_from = Some(from_uuid);
                    }
                }
                Some(Event::Presence { uuid, online }) => println!("* {uuid} is {}", if online { "online" } else { "offline" }),
                Some(Event::Notice(n)) => println!("! {n}"),
                Some(Event::Disconnected(r)) => { println!("disconnected: {r}"); break; }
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
                for d in &peer.devices {
                    println!(
                        "  device {}  {:?}  {}{}",
                        relay_protocol::b64(&d.bundle.device),
                        d.trust,
                        if d.accepted { "trusted" } else { "NOT trusted" },
                        d.note
                            .as_ref()
                            .map(|n| format!("  ({n})"))
                            .unwrap_or_default()
                    );
                }
            }
            "/trust" => {
                let peer = client.trust(rest).await?;
                println!(
                    "trusting {} device(s) of {}",
                    peer.devices.len(),
                    peer.username
                );
            }
            "/verify" => println!(
                "safety number with {rest}: {}",
                client.safety_number(rest).await?
            ),
            "/help" => println!("{HELP}"),
            _ => println!("unknown command; /help lists them"),
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        println!("! {e}");
    }
    !matches!(cmd, "/quit" | "/exit")
}

fn report(r: relay_client::SendReport) {
    for n in &r.notes {
        println!("! {n}");
    }
    if r.online > 0 {
        println!("(delivered to {} online device(s))", r.online);
    } else {
        println!("(recipient offline: queued for up to 7 days)");
    }
}

fn default_state_dir() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("2b2t-relay-cli")
}

fn load_or_create_keys(path: &Path) -> Result<DeviceKeys, Box<dyn std::error::Error>> {
    if let Ok(bytes) = std::fs::read(path) {
        let stored: StoredDeviceKeys = serde_json::from_slice(&bytes)?;
        return Ok(DeviceKeys::from_stored(&stored)?);
    }
    let keys = DeviceKeys::generate();
    let json = serde_json::to_vec_pretty(&keys.to_stored())?;
    write_private(path, &json)?;
    Ok(keys)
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
