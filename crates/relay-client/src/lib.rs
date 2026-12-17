//! 2B2T Relay client: logs in with a Minecraft account, keeps key pins, and sends and receives
//! end-to-end encrypted messages. Used by `2b2t-relay-cli` and the tests; bots can embed it.

mod seen;
pub mod trust;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use relay_protocol::auth::{device_fingerprint, server_id};
use relay_protocol::bundle::{Bundle, Trust};
use relay_protocol::device::DeviceKeys;
use relay_protocol::envelope::{open, seal, Envelope, Party, Plaintext};
use relay_protocol::messages::{ClientMsg, ErrorCode, ServerMsg};
use relay_protocol::mojang::{MojangKeys, PlayerCertificate};
use relay_protocol::{
    b64, format_uuid, format_uuid_plain, parse_uuid, random_bytes, unb64, unb64_fixed, MessageId,
    Uuid,
};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

pub use trust::{safety_number, Pins};

const MAX_AGE_MS: i64 = 7 * 86_400_000;
const MAX_FUTURE_MS: i64 = 5 * 60_000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("network: {0}")]
    Net(String),
    #[error("Mojang: {0}")]
    Mojang(String),
    #[error("relay refused: {code:?}: {msg}")]
    Relay { code: ErrorCode, msg: String },
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("{0} has no device we trust yet (see /trust)")]
    NoTrustedDevices(String),
    #[error("connection closed")]
    Closed,
}

pub type Result<T> = std::result::Result<T, ClientError>;

/// Where the relay and Mojang are.
#[derive(Clone, Debug)]
pub struct Endpoints {
    /// e.g. `wss://relay.example.com/ws`
    pub relay_url: String,
    pub session_url: String,
    pub services_url: String,
}

impl Endpoints {
    pub fn mojang(relay_url: &str) -> Self {
        Self {
            relay_url: relay_url.to_string(),
            session_url: "https://sessionserver.mojang.com".into(),
            services_url: "https://api.minecraftservices.com".into(),
        }
    }

    /// For `2b2t-relay dev`: the fake Mojang lives on the relay itself.
    pub fn dev(relay_url: &str) -> Self {
        let http = relay_url
            .replacen("ws://", "http://", 1)
            .replacen("wss://", "https://", 1);
        let base = format!("{}/fake-mojang", http.trim_end_matches("/ws"));
        Self {
            relay_url: relay_url.to_string(),
            session_url: base.clone(),
            services_url: base,
        }
    }

    /// The hostname part of the relay URL: what the login proof is bound to.
    pub fn host(&self) -> Result<String> {
        let rest = self
            .relay_url
            .strip_prefix("wss://")
            .or_else(|| self.relay_url.strip_prefix("ws://"))
            .ok_or_else(|| {
                ClientError::Protocol("relay URL must start with wss:// or ws://".into())
            })?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        // A URL like wss://good.example@evil.example/ws would connect to evil.example while
        // looking like good.example; refuse anything unusual in the authority part.
        if authority.contains(['@', '\\', ' ', '%']) {
            return Err(ClientError::Protocol(
                "relay URL must not contain user info or escapes".into(),
            ));
        }
        let host = if let Some(v6) = authority.strip_prefix('[') {
            v6.split(']').next().unwrap_or_default()
        } else {
            authority.split(':').next().unwrap_or_default()
        };
        if host.is_empty() {
            return Err(ClientError::Protocol("relay URL has no host".into()));
        }
        Ok(host.to_ascii_lowercase())
    }
}

#[derive(Clone, Debug)]
pub enum Event {
    Message {
        id: String,
        from_uuid: String,
        from_name: String,
        to_uuid: String,
        text: String,
        sent_ms: i64,
        /// Sent by one of our own other devices.
        from_self: bool,
        /// Set when the sender's device is not one we trust yet.
        warning: Option<String>,
    },
    Presence {
        uuid: String,
        online: bool,
    },
    Notice(String),
    Disconnected(String),
}

#[derive(Clone, Debug)]
pub struct SendReport {
    pub id: String,
    /// Recipient devices online right now (0 means it waits in the queue).
    pub online: u32,
    pub devices: usize,
    pub notes: Vec<String>,
}

/// A player's devices after applying our pins.
#[derive(Clone, Debug)]
pub struct Peer {
    pub uuid: Uuid,
    pub username: String,
    pub devices: Vec<trust::DeviceDecision>,
    pub bundles: Vec<Bundle>,
    pub notes: Vec<String>,
}

enum Outgoing {
    Msg(Box<ClientMsg>),
    Close,
}

struct Inner {
    out: mpsc::Sender<Outgoing>,
    pending: Mutex<HashMap<String, oneshot::Sender<ServerMsg>>>,
    next_rid: AtomicU64,
    keys: DeviceKeys,
    uuid: Uuid,
    username: String,
    verified: bool,
    pins: Mutex<Pins>,
    pins_path: Option<PathBuf>,
    mojang_keys: MojangKeys,
    seen: Mutex<seen::SeenCache>,
    seen_path: Option<PathBuf>,
    events: mpsc::Sender<Event>,
    http: reqwest::Client,
    endpoints: Endpoints,
}

#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Client {
    // Never prints key material.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("uuid", &self.uuid())
            .field("device", &self.device_id())
            .finish()
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as i64
}

fn net<E: std::fmt::Display>(e: E) -> ClientError {
    ClientError::Net(e.to_string())
}

#[derive(serde::Deserialize)]
struct ProfileResponse {
    id: String,
    name: String,
}

pub struct ConnectOptions {
    pub endpoints: Endpoints,
    /// Minecraft (Microsoft) access token. In dev mode: `dev:<name>`.
    pub access_token: String,
    pub keys: DeviceKeys,
    pub pins: Pins,
    /// Where to save pins after changes (None: keep in memory only).
    pub pins_path: Option<PathBuf>,
    /// Where to remember processed message ids, so a relay cannot replay old messages after a
    /// restart. Strongly recommended for bots. None: memory only.
    pub seen_path: Option<PathBuf>,
    /// Own devices to remove while logging in.
    pub revoke: Vec<String>,
}

impl Client {
    pub async fn connect(opts: ConnectOptions) -> Result<(Client, mpsc::Receiver<Event>)> {
        let ep = &opts.endpoints;
        let host = ep.host()?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(net)?;
        let bearer = format!("Bearer {}", opts.access_token);

        let profile: ProfileResponse = http
            .get(format!("{}/minecraft/profile", ep.services_url))
            .header("authorization", &bearer)
            .send()
            .await
            .map_err(net)?
            .error_for_status()
            .map_err(|e| {
                ClientError::Mojang(format!(
                    "profile lookup failed ({}); is the access token valid?",
                    e.status().map(|s| s.as_u16()).unwrap_or(0)
                ))
            })?
            .json()
            .await
            .map_err(net)?;
        let uuid =
            parse_uuid(&profile.id).map_err(|_| ClientError::Mojang("bad profile id".into()))?;

        let mut notices = Vec::new();
        let mojang_keys = match fetch_text(&http, &format!("{}/publickeys", ep.services_url), None)
            .await
        {
            Ok(t) => MojangKeys::from_publickeys_json(&t).unwrap_or_default(),
            Err(e) => {
                notices.push(format!("could not fetch Mojang's public keys ({e}); verified devices will show as unverified"));
                MojangKeys::default()
            }
        };
        let cert = match http
            .post(format!("{}/player/certificates", ep.services_url))
            .header("authorization", &bearer)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {
                PlayerCertificate::from_certificates_json(&r.text().await.map_err(net)?).ok()
            }
            _ => None,
        };
        if cert.is_none() {
            notices.push("no Mojang profile key available; this device will be unverified".into());
        }

        let (mut ws, _) = tokio_tungstenite::connect_async(ep.relay_url.as_str())
            .await
            .map_err(net)?;
        let hello = read_server_msg(&mut ws).await?;
        let ServerMsg::Hello { nonce, .. } = hello else {
            return Err(ClientError::Protocol("expected hello".into()));
        };
        let nonce: [u8; 32] =
            unb64_fixed(&nonce, "nonce").map_err(|e| ClientError::Protocol(e.to_string()))?;

        let bundle = Bundle::create(&opts.keys, &uuid, now_ms(), cert.as_ref())
            .map_err(|e| ClientError::Protocol(e.to_string()))?;
        let sid = server_id(
            &host,
            &nonce,
            &device_fingerprint(&opts.keys.ik_sig_public()),
        );
        let join = http
            .post(format!("{}/session/minecraft/join", ep.session_url))
            .json(&serde_json::json!({"accessToken": opts.access_token, "selectedProfile": format_uuid_plain(&uuid), "serverId": sid}))
            .send()
            .await
            .map_err(net)?;
        if !join.status().is_success() {
            return Err(ClientError::Mojang(format!(
                "session join failed (HTTP {})",
                join.status().as_u16()
            )));
        }

        let auth = ClientMsg::Auth {
            username: profile.name.clone(),
            bundle,
            revoke: opts.revoke.clone(),
        };
        ws.send(Message::Text(
            serde_json::to_string(&auth).expect("json").into(),
        ))
        .await
        .map_err(net)?;
        let verified = match read_server_msg(&mut ws).await? {
            ServerMsg::Ready { verified, .. } => verified,
            ServerMsg::Error { code, msg, .. } => return Err(ClientError::Relay { code, msg }),
            _ => return Err(ClientError::Protocol("expected ready".into())),
        };

        let (out_tx, mut out_rx) = mpsc::channel::<Outgoing>(256);
        let (ev_tx, ev_rx) = mpsc::channel::<Event>(1024);
        let inner = Arc::new(Inner {
            out: out_tx,
            pending: Mutex::new(HashMap::new()),
            next_rid: AtomicU64::new(1),
            keys: opts.keys,
            uuid,
            username: profile.name.clone(),
            verified,
            pins: Mutex::new({
                let mut p = opts.pins;
                p.note_name(&profile.name, &uuid);
                p
            }),
            pins_path: opts.pins_path,
            mojang_keys,
            seen: Mutex::new(
                opts.seen_path
                    .as_deref()
                    .map(seen::SeenCache::load)
                    .unwrap_or_default(),
            ),
            seen_path: opts.seen_path,
            events: ev_tx.clone(),
            http: http.clone(),
            endpoints: opts.endpoints.clone(),
        });
        for n in notices {
            let _ = ev_tx.send(Event::Notice(n)).await;
        }

        let (mut sink, mut stream) = ws.split();
        tokio::spawn(async move {
            while let Some(m) = out_rx.recv().await {
                let frame = match m {
                    Outgoing::Msg(m) => {
                        Message::Text(serde_json::to_string(&*m).expect("json").into())
                    }
                    Outgoing::Close => {
                        let _ = sink.send(Message::Close(None)).await;
                        let _ = sink.close().await;
                        break;
                    }
                };
                if sink.send(frame).await.is_err() {
                    break;
                }
            }
        });

        // Incoming messages are decrypted on a separate task, because decrypting may need a
        // `keys` request whose reply arrives through the reader below.
        let (msg_tx, mut msg_rx) = mpsc::channel::<ServerMsg>(1024);
        let client = Client {
            inner: inner.clone(),
        };
        let processor = client.clone();
        tokio::spawn(async move {
            while let Some(m) = msg_rx.recv().await {
                processor.process_incoming(m).await;
            }
        });
        tokio::spawn(async move {
            let reason = loop {
                match stream.next().await {
                    Some(Ok(Message::Text(t))) => {
                        let Ok(m) = serde_json::from_str::<ServerMsg>(t.as_str()) else {
                            continue;
                        };
                        if let Some(rid) = rid_of(&m) {
                            if let Some(tx) = inner.pending.lock().expect("lock").remove(&rid) {
                                let _ = tx.send(m);
                                continue;
                            }
                        }
                        match m {
                            ServerMsg::Msg { .. } => {
                                let _ = msg_tx.send(m).await;
                            }
                            ServerMsg::Presence { uuid, online } => {
                                let _ = inner.events.send(Event::Presence { uuid, online }).await;
                            }
                            ServerMsg::Error { code, msg, .. } => {
                                let _ = inner
                                    .events
                                    .send(Event::Notice(format!("relay: {code:?}: {msg}")))
                                    .await;
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Close(f))) => {
                        break f
                            .map(|f| f.reason.to_string())
                            .unwrap_or_else(|| "closed by relay".into())
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => break e.to_string(),
                    None => break "connection ended".into(),
                }
            };
            inner.pending.lock().expect("lock").clear();
            let _ = inner.events.send(Event::Disconnected(reason)).await;
        });

        Ok((client, ev_rx))
    }

    pub fn uuid(&self) -> String {
        format_uuid(&self.inner.uuid)
    }
    pub fn username(&self) -> &str {
        &self.inner.username
    }
    pub fn device_id(&self) -> String {
        b64(&self.inner.keys.device)
    }
    /// Whether the relay considers this device Mojang-verified.
    pub fn verified(&self) -> bool {
        self.inner.verified
    }
    pub fn pins(&self) -> Pins {
        self.inner.pins.lock().expect("lock").clone()
    }

    async fn request(&self, build: impl FnOnce(String) -> ClientMsg) -> Result<ServerMsg> {
        let rid = self
            .inner
            .next_rid
            .fetch_add(1, Ordering::Relaxed)
            .to_string();
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending
            .lock()
            .expect("lock")
            .insert(rid.clone(), tx);
        self.inner
            .out
            .send(Outgoing::Msg(Box::new(build(rid.clone()))))
            .await
            .map_err(|_| ClientError::Closed)?;
        match tokio::time::timeout(REQUEST_TIMEOUT, rx).await {
            Ok(Ok(ServerMsg::Error { code, msg, .. })) => Err(ClientError::Relay { code, msg }),
            Ok(Ok(m)) => Ok(m),
            Ok(Err(_)) => Err(ClientError::Closed),
            Err(_) => {
                self.inner.pending.lock().expect("lock").remove(&rid);
                Err(ClientError::Net("request timed out".into()))
            }
        }
    }

    fn save_pins(&self) {
        if let Some(path) = &self.inner.pins_path {
            let json =
                serde_json::to_vec_pretty(&*self.inner.pins.lock().expect("lock")).expect("json");
            let tmp = path.with_extension("tmp");
            if write_private(&tmp, &json)
                .and_then(|_| std::fs::rename(&tmp, path))
                .is_err()
            {
                tracing::warn!("could not save pins to {}", path.display());
            }
        }
    }

    /// Resolves a name to a uuid without trusting the relay: pinned names first, then Mojang.
    async fn resolve_name(&self, name: &str) -> Result<Uuid> {
        if let Some(u) = self
            .inner
            .pins
            .lock()
            .expect("lock")
            .names
            .get(&name.to_ascii_lowercase())
        {
            if let Ok(u) = parse_uuid(u) {
                return Ok(u);
            }
        }
        let url = format!(
            "{}/minecraft/profile/lookup/name/{}",
            self.inner.endpoints.services_url, name
        );
        let resp = self.inner.http.get(url).send().await.map_err(net)?;
        if resp.status().as_u16() == 404 {
            return Err(ClientError::Relay {
                code: ErrorCode::NotFound,
                msg: format!("no Minecraft account is called {name}"),
            });
        }
        let p: ProfileResponse = resp
            .error_for_status()
            .map_err(|e| ClientError::Mojang(format!("name lookup failed: {}", e.without_url())))?
            .json()
            .await
            .map_err(net)?;
        let uuid = parse_uuid(&p.id).map_err(|_| ClientError::Mojang("bad uuid".into()))?;
        self.inner
            .pins
            .lock()
            .expect("lock")
            .note_name(&p.name, &uuid);
        self.save_pins();
        Ok(uuid)
    }

    /// The display name for an account: from our pins, else Mojang. Never the relay's word.
    async fn display_name(&self, uuid: &Uuid) -> String {
        let key = format_uuid(uuid);
        if let Some(n) = self.inner.pins.lock().expect("lock").name_of(&key) {
            return n;
        }
        let url = format!(
            "{}/session/minecraft/profile/{}",
            self.inner.endpoints.session_url,
            format_uuid_plain(uuid)
        );
        let fetched = async {
            let p: ProfileResponse = self
                .inner
                .http
                .get(url)
                .send()
                .await
                .ok()?
                .error_for_status()
                .ok()?
                .json()
                .await
                .ok()?;
            (parse_uuid(&p.id).ok()? == *uuid).then_some(p.name)
        }
        .await;
        match fetched {
            Some(name) => {
                self.inner.pins.lock().expect("lock").note_name(&name, uuid);
                self.save_pins();
                name
            }
            None => key,
        }
    }

    /// Fetches a player's devices (by name or uuid) and applies our pins. The uuid is decided by
    /// us (pins or Mojang); the relay's answer must be for exactly that account.
    pub async fn lookup(&self, user: &str) -> Result<Peer> {
        let uuid = match parse_uuid(user) {
            Ok(u) => u,
            Err(_) if relay_protocol::is_valid_username(user) => self.resolve_name(user).await?,
            Err(_) => {
                return Err(ClientError::Protocol(format!(
                    "{user:?} is not a name or uuid"
                )))
            }
        };
        let reply = self
            .request(|rid| ClientMsg::Keys {
                rid: Some(rid),
                user: format_uuid(&uuid),
            })
            .await?;
        let ServerMsg::Keys {
            uuid: reply_uuid,
            devices,
            ..
        } = reply
        else {
            return Err(ClientError::Protocol("expected keys".into()));
        };
        if parse_uuid(&reply_uuid).ok() != Some(uuid) {
            return Err(ClientError::Protocol(
                "the relay answered with keys for a different account; refusing".into(),
            ));
        }
        let bundles: Vec<Bundle> = devices.into_iter().map(|d| d.bundle).collect();
        let decisions = self.inner.pins.lock().expect("lock").evaluate(
            &uuid,
            &bundles,
            &self.inner.mojang_keys,
            now_ms(),
        );
        self.save_pins();
        let username = self.display_name(&uuid).await;
        let notes = decisions
            .iter()
            .filter_map(|d| {
                d.note
                    .as_ref()
                    .map(|n| format!("{username} device {}: {n}", short(&d.bundle.device)))
            })
            .collect();
        Ok(Peer {
            uuid,
            username,
            devices: decisions,
            bundles,
            notes,
        })
    }

    /// Accepts every current device of a player.
    pub async fn trust(&self, user: &str) -> Result<Peer> {
        let peer = self.lookup(user).await?;
        self.inner.pins.lock().expect("lock").trust_all(
            &peer.uuid,
            &peer.bundles,
            &self.inner.mojang_keys,
            now_ms(),
        );
        self.save_pins();
        self.lookup(user).await
    }

    pub async fn safety_number(&self, user: &str) -> Result<String> {
        let peer = self.lookup(user).await?;
        let theirs: Vec<[u8; 32]> = peer
            .devices
            .iter()
            .filter(|d| d.accepted)
            .map(|d| d.bundle.ik_sig)
            .collect();
        let me = self.lookup(&self.uuid()).await?;
        let mine: Vec<[u8; 32]> = me
            .devices
            .iter()
            .filter(|d| d.accepted)
            .map(|d| d.bundle.ik_sig)
            .collect();
        Ok(safety_number(&mine, &theirs))
    }

    /// Encrypts and sends a text message to a player (name or uuid).
    pub async fn send_text(&self, user: &str, text: &str) -> Result<SendReport> {
        let peer = self.lookup(user).await?;
        let mut notes = peer.notes.clone();
        let mut recipients: Vec<Party> = peer
            .devices
            .iter()
            .filter(|d| d.accepted)
            .map(|d| Party {
                uuid: peer.uuid,
                device: d.bundle.device,
                ik_dh: d.bundle.ik_dh,
            })
            .collect();
        if recipients.is_empty() {
            return Err(ClientError::NoTrustedDevices(peer.username));
        }
        if peer.uuid != self.inner.uuid {
            // Also encrypt to our own other devices so they show the sent message.
            if let Ok(me) = self.lookup(&self.uuid()).await {
                notes.extend(me.notes);
                recipients.extend(
                    me.devices
                        .iter()
                        .filter(|d| d.accepted && d.bundle.device != self.inner.keys.device)
                        .map(|d| Party {
                            uuid: me.uuid,
                            device: d.bundle.device,
                            ik_dh: d.bundle.ik_dh,
                        }),
                );
            }
        }
        let id: MessageId = random_bytes();
        let pt = Plaintext {
            timestamp_ms: now_ms(),
            message_id: id,
            to: peer.uuid,
            text: text.to_string(),
        }
        .encode()
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
        let env = seal(&self.inner.keys, &self.inner.uuid, &recipients, &id, &pt)
            .map_err(|e| ClientError::Protocol(e.to_string()))?;
        let to = format_uuid(&peer.uuid);
        let env_b64 = b64(&env.encode());
        let reply = self
            .request(|rid| ClientMsg::Send {
                rid: Some(rid),
                to,
                id: b64(&id),
                env: env_b64,
            })
            .await?;
        match reply {
            ServerMsg::Sent { id, online, .. } => Ok(SendReport {
                id,
                online,
                devices: recipients.len(),
                notes,
            }),
            _ => Err(ClientError::Protocol("expected sent".into())),
        }
    }

    /// Closes the connection. Background tasks end once the relay confirms.
    pub async fn close(&self) {
        let _ = self.inner.out.send(Outgoing::Close).await;
    }

    /// Subscribes to online/offline updates (replaces the previous list).
    pub async fn watch(&self, uuids: Vec<String>) -> Result<()> {
        self.inner
            .out
            .send(Outgoing::Msg(Box::new(ClientMsg::Watch { users: uuids })))
            .await
            .map_err(|_| ClientError::Closed)
    }

    async fn process_incoming(&self, m: ServerMsg) {
        let ServerMsg::Msg {
            id,
            from,
            from_device,
            env,
            ..
        } = m
        else {
            return;
        };
        let result = self.decrypt_incoming(&id, &from, &from_device, &env).await;
        // Network trouble while fetching keys: leave it queued so it is re-delivered next login.
        // Anything else (bad crypto, replay, untrusted sender) will never get better: drop it.
        let transient = matches!(
            result,
            Err(ClientError::Net(_) | ClientError::Closed | ClientError::Mojang(_))
        );
        if !transient {
            let _ = self
                .inner
                .out
                .send(Outgoing::Msg(Box::new(ClientMsg::Ack {
                    ids: vec![id.clone()],
                })))
                .await;
        }
        let event = match result {
            Ok(None) => return, // duplicate
            Ok(Some(m)) => m,
            Err(e) => Event::Notice(format!("dropped a message ({e})")),
        };
        let _ = self.inner.events.send(event).await;
    }

    async fn decrypt_incoming(
        &self,
        id: &str,
        from: &str,
        from_device: &str,
        env: &str,
    ) -> Result<Option<Event>> {
        let bad = |s: &str| ClientError::Protocol(s.to_string());
        let message_id: MessageId = unb64_fixed(id, "id").map_err(|_| bad("bad id"))?;
        let device = unb64_fixed::<16>(from_device, "device").map_err(|_| bad("bad device"))?;
        let from_uuid = parse_uuid(from).map_err(|_| bad("bad sender uuid"))?;
        let envelope = Envelope::parse(&unb64(env).map_err(|_| bad("bad envelope"))?)
            .map_err(|e| bad(&e.to_string()))?;
        let peer = self.lookup(&format_uuid(&from_uuid)).await?;
        let decision = peer
            .devices
            .iter()
            .find(|d| d.bundle.device == device)
            .ok_or_else(|| bad("sender device unknown"))?;
        if !decision.accepted {
            return Err(bad(&format!(
                "blocked a message from {}: {} (after checking with them, /trust {} and ask them to resend)",
                peer.username,
                decision.note.as_deref().unwrap_or("device not trusted"),
                peer.username
            )));
        }
        let sender = Party {
            uuid: peer.uuid,
            device,
            ik_dh: decision.bundle.ik_dh,
        };
        let raw = open(
            &envelope,
            &self.inner.keys,
            &self.inner.uuid,
            &sender,
            &message_id,
        )
        .map_err(|e| bad(&e.to_string()))?;
        let pt = Plaintext::decode(&raw).map_err(|e| bad(&e.to_string()))?;
        if pt.message_id != message_id {
            return Err(bad("inner and outer message id differ"));
        }
        let from_self = from_uuid == self.inner.uuid;
        if !from_self && pt.to != self.inner.uuid {
            return Err(bad("message was addressed to someone else"));
        }
        let now = now_ms();
        if now - pt.timestamp_ms > MAX_AGE_MS || pt.timestamp_ms - now > MAX_FUTURE_MS {
            return Err(bad("timestamp outside the allowed window"));
        }
        let fresh = self
            .inner
            .seen
            .lock()
            .expect("lock")
            .insert(&message_id, pt.timestamp_ms, now);
        match fresh {
            seen::Insert::New => self.save_seen(),
            seen::Insert::Duplicate => return Ok(None),
            seen::Insert::TooOld => return Err(bad("older than our replay window")),
        }
        let warning = (decision.trust == Trust::Unverified)
            .then(|| "sender device is not Mojang-verified (trusted on first use)".to_string());
        Ok(Some(Event::Message {
            id: id.to_string(),
            from_uuid: format_uuid(&from_uuid),
            from_name: peer.username,
            to_uuid: format_uuid(&pt.to),
            text: pt.text,
            sent_ms: pt.timestamp_ms,
            from_self,
            warning,
        }))
    }

    fn save_seen(&self) {
        if let Some(path) = &self.inner.seen_path {
            let json = self.inner.seen.lock().expect("lock").to_json();
            let tmp = path.with_extension("tmp");
            if write_private(&tmp, &json)
                .and_then(|_| std::fs::rename(&tmp, path))
                .is_err()
            {
                tracing::warn!("could not save {}", path.display());
            }
        }
    }
}

/// Writes a file readable only by the current user (pins and seen ids reveal who you talk to).
fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(data)
}

fn short(device: &[u8; 16]) -> String {
    b64(&device[..4])
}

fn rid_of(m: &ServerMsg) -> Option<String> {
    match m {
        ServerMsg::Keys { rid, .. }
        | ServerMsg::Sent { rid, .. }
        | ServerMsg::Error { rid, .. } => rid.clone(),
        _ => None,
    }
}

async fn fetch_text(
    http: &reqwest::Client,
    url: &str,
    bearer: Option<&str>,
) -> std::result::Result<String, String> {
    let mut req = http.get(url);
    if let Some(b) = bearer {
        req = req.header("authorization", b);
    }
    req.send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| e.without_url().to_string())?
        .text()
        .await
        .map_err(|e| e.to_string())
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn read_server_msg(ws: &mut Ws) -> Result<ServerMsg> {
    loop {
        match tokio::time::timeout(REQUEST_TIMEOUT, ws.next()).await {
            Err(_) => return Err(ClientError::Net("timed out waiting for the relay".into())),
            Ok(Some(Ok(Message::Text(t)))) => {
                return serde_json::from_str(t.as_str())
                    .map_err(|e| ClientError::Protocol(e.to_string()))
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => return Err(ClientError::Closed),
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(e))) => return Err(net(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_from_url() {
        assert_eq!(
            Endpoints::mojang("wss://Relay.Example.com/ws")
                .host()
                .unwrap(),
            "relay.example.com"
        );
        assert_eq!(
            Endpoints::mojang("ws://127.0.0.1:8080/ws").host().unwrap(),
            "127.0.0.1"
        );
        assert_eq!(
            Endpoints::mojang("ws://[::1]:8080/ws").host().unwrap(),
            "::1"
        );
        assert!(Endpoints::mojang("https://x/ws").host().is_err());
        // User info would make the proof name one host while connecting to another.
        assert!(Endpoints::mojang("wss://relay.b.com:1@evil.com/ws")
            .host()
            .is_err());
        assert!(Endpoints::mojang("wss://relay.b.com@evil.com/ws")
            .host()
            .is_err());
        assert_eq!(
            Endpoints::dev("ws://127.0.0.1:8080/ws").session_url,
            "http://127.0.0.1:8080/fake-mojang"
        );
    }
}
