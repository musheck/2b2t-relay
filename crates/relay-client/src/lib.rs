//! 2B2T Relay client: logs in with a Minecraft account, keeps key pins, and sends and receives
//! end-to-end encrypted messages. Used by `2b2t-relay-cli` and the tests; bots can embed it.

mod seen;
pub mod trust;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use relay_protocol::auth::{device_fingerprint, server_id};
use relay_protocol::bundle::{Bundle, Trust};
use relay_protocol::device::DeviceKeys;
use relay_protocol::envelope::{open, seal, Envelope, Party, Plaintext};
use relay_protocol::messages::{ClientMsg, ErrorCode, ServerMsg};
use relay_protocol::mojang::{MojangKeys, PlayerCertificate};
use relay_protocol::{
    b64, clean_text, format_uuid, format_uuid_plain, parse_uuid, random_bytes, unb64, unb64_fixed,
    MessageId, Uuid,
};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

pub use trust::{safety_number, Pins, TrustError};

/// Messages are for the moment: one that took longer than this to arrive is discarded, so a
/// device that comes back after a while is not flooded, and a bot does not act on old commands.
pub const MAX_AGE_MS: i64 = 15 * 60_000;
const MAX_FUTURE_MS: i64 = 5 * 60_000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// How often to ask Mojang for its signing keys again while they are unavailable.
const MOJANG_RETRY: Duration = Duration::from_secs(30);
/// How often messages that could not be checked yet are tried again.
const DEFERRED_RETRY: Duration = Duration::from_secs(20);
const DEFERRED_MAX: usize = 2000;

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
    #[error("{0} has no Mojang-verified device on this relay (see /keys and /trust)")]
    NoTrustedDevices(String),
    #[error("{0}")]
    Trust(#[from] trust::TrustError),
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
        let host = host.to_ascii_lowercase();
        // Without TLS anyone on the network path is "the relay". Only for local testing.
        if self.relay_url.starts_with("ws://")
            && !matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1")
        {
            return Err(ClientError::Protocol(
                "ws:// (no encryption) is only allowed for localhost; use wss://".into(),
            ));
        }
        Ok(host)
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
    /// What pins.json holds now, to skip writes that change nothing.
    pins_saved: Mutex<Vec<u8>>,
    /// Mojang's signing keys, and when we last tried to fetch them.
    mojang_keys: Mutex<(MojangKeys, Instant)>,
    seen: Mutex<seen::SeenCache>,
    seen_path: Option<PathBuf>,
    /// Senders whose expired messages were already mentioned (once is enough).
    expired_noted: Mutex<std::collections::HashSet<Uuid>>,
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
    /// True when `keys` were generated just now. A new device has no old messages, so a missing
    /// replay history is normal. For an existing device a missing or unreadable history makes
    /// the client refuse everything sent before now, because it could be a replay.
    pub new_device: bool,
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
            Ok(t) => MojangKeys::from_publickeys_json(&t).map_err(|e| e.to_string()),
            Err(e) => Err(e),
        }
        .unwrap_or_else(|e| {
            notices.push(format!(
                "could not fetch Mojang's signing keys ({e}); messages wait until they are available"
            ));
            MojangKeys::default()
        });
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
            uuid,
            username: profile.name.clone(),
            verified,
            pins: Mutex::new({
                let mut p = opts.pins;
                notices.extend(p.note_name(&profile.name, &uuid));
                p.pin_own(&uuid, &opts.keys.device, &opts.keys.ik_sig_public());
                p
            }),
            pins_path: opts.pins_path,
            pins_saved: Mutex::new(Vec::new()),
            mojang_keys: Mutex::new((mojang_keys, Instant::now())),
            seen: Mutex::new(match opts.seen_path.as_deref() {
                Some(path) => {
                    let (cache, problem) = seen::SeenCache::load(path, opts.new_device, now_ms());
                    notices.extend(problem);
                    cache
                }
                None => seen::SeenCache::default(),
            }),
            seen_path: opts.seen_path,
            expired_noted: Mutex::new(Default::default()),
            keys: opts.keys,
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
            // Messages that could not be checked yet (Mojang or the relay had a temporary
            // problem) are kept here and tried again; they also stay queued on the relay.
            let mut deferred: std::collections::VecDeque<ServerMsg> = Default::default();
            let mut retry = tokio::time::interval(DEFERRED_RETRY);
            loop {
                tokio::select! {
                    m = msg_rx.recv() => {
                        let Some(m) = m else { break };
                        if let Some(m) = processor.process_incoming(m, deferred.is_empty()).await {
                            if deferred.len() < DEFERRED_MAX {
                                deferred.push_back(m);
                            }
                        }
                    }
                    _ = retry.tick(), if !deferred.is_empty() => {
                        while let Some(m) = deferred.pop_front() {
                            if let Some(m) = processor.process_incoming(m, false).await {
                                deferred.push_front(m);
                                break;
                            }
                        }
                    }
                }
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

    /// Tells the user something from code that cannot wait for the event channel.
    fn notice(&self, text: String) {
        let _ = self.inner.events.try_send(Event::Notice(text));
    }

    /// Mojang's signing keys. Without them no device can be verified, so nothing is sent or
    /// accepted until they are available: this returns a temporary error then.
    async fn mojang_keys(&self) -> Result<MojangKeys> {
        {
            let mut g = self.inner.mojang_keys.lock().expect("lock");
            if !g.0.is_empty() {
                return Ok(g.0.clone());
            }
            if g.1.elapsed() < MOJANG_RETRY {
                return Err(ClientError::Mojang(
                    "Mojang's signing keys are not available yet".into(),
                ));
            }
            g.1 = Instant::now();
        }
        let url = format!("{}/publickeys", self.inner.endpoints.services_url);
        let keys = fetch_text(&self.inner.http, &url, None)
            .await
            .and_then(|t| MojangKeys::from_publickeys_json(&t).map_err(|e| e.to_string()))
            .map_err(|e| {
                ClientError::Mojang(format!("could not fetch Mojang's signing keys ({e})"))
            })?;
        self.inner.mojang_keys.lock().expect("lock").0 = keys.clone();
        Ok(keys)
    }

    fn save_pins(&self) {
        if let Some(path) = &self.inner.pins_path {
            // The lock is held while writing, so saves never overlap or go backwards.
            let pins = self.inner.pins.lock().expect("lock");
            let json = serde_json::to_vec_pretty(&*pins).expect("json");
            let mut saved = self.inner.pins_saved.lock().expect("lock");
            if *saved == json {
                return;
            }
            if let Err(e) = write_atomic(path, &json) {
                self.notice(format!(
                    "could not save {} ({e}); trust changes are lost at restart",
                    path.display()
                ));
            } else {
                *saved = json;
            }
        }
    }

    /// Records a Mojang-confirmed name and warns the user if it changed hands.
    fn note_name(&self, name: &str, uuid: &Uuid) {
        let warning = self.inner.pins.lock().expect("lock").note_name(name, uuid);
        if let Some(w) = warning {
            self.notice(w);
        }
        self.save_pins();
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
        if !relay_protocol::is_valid_username(&p.name) {
            return Err(ClientError::Mojang(
                "unusable name in Mojang's reply".into(),
            ));
        }
        self.note_name(&p.name, &uuid);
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
            (parse_uuid(&p.id).ok()? == *uuid && relay_protocol::is_valid_username(&p.name))
                .then_some(p.name)
        }
        .await;
        match fetched {
            Some(name) => {
                self.note_name(&name, uuid);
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
        let mojang_keys = self.mojang_keys().await?;
        let decisions =
            self.inner
                .pins
                .lock()
                .expect("lock")
                .evaluate(&uuid, &bundles, &mojang_keys, now_ms());
        self.save_pins();
        let username = self.display_name(&uuid).await;
        let notes = decisions
            .iter()
            .filter(|d| d.fresh)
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

    /// Trusts one device of a player by hand. `device` is its id, or the start of it, exactly
    /// as `lookup` lists it: the user approves a device they were shown, never "whatever the
    /// relay lists right now". Meant for devices that are not Mojang-verified, after comparing
    /// safety numbers. Returns the player and the full id of the trusted device.
    pub async fn trust(&self, user: &str, device: &str) -> Result<(Peer, String)> {
        let peer = self.lookup(user).await?;
        let id = self.inner.pins.lock().expect("lock").trust_device(
            &peer.uuid,
            &peer.bundles,
            device,
            now_ms(),
        )?;
        self.save_pins();
        Ok((self.lookup(user).await?, id))
    }

    /// Takes back every trust given by hand for a player. Returns how many devices that was.
    pub async fn untrust(&self, user: &str) -> Result<usize> {
        let peer = self.lookup(user).await?;
        let n = self.inner.pins.lock().expect("lock").untrust(&peer.uuid);
        self.save_pins();
        Ok(n)
    }

    /// The safety number to compare with a player over another channel. It covers this device
    /// and every device the relay lists for both accounts, used or not, so both players get
    /// the same number only if they see the same devices.
    pub async fn safety_number(&self, user: &str) -> Result<String> {
        let peer = self.lookup(user).await?;
        if peer.uuid == self.inner.uuid {
            return Err(ClientError::Protocol(
                "a safety number is between you and another player".into(),
            ));
        }
        let theirs: Vec<[u8; 32]> = peer.devices.iter().map(|d| d.bundle.ik_sig).collect();
        let me = self.lookup(&self.uuid()).await?;
        let mut mine: Vec<[u8; 32]> = me.devices.iter().map(|d| d.bundle.ik_sig).collect();
        // Our own key comes from this device, never from the relay's list.
        mine.push(self.inner.keys.ik_sig_public());
        safety_number(&self.inner.uuid, &mine, &peer.uuid, &theirs).ok_or_else(|| {
            ClientError::Protocol(format!(
                "{} has no devices on this relay, so there is nothing to compare",
                peer.username
            ))
        })
    }

    /// Encrypts and sends a text message to a player (name or uuid).
    pub async fn send_text(&self, user: &str, text: &str) -> Result<SendReport> {
        let text = clean_text(text);
        if text.trim().is_empty() {
            return Err(ClientError::Protocol("nothing to send".into()));
        }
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
            text,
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

    /// Handles one delivered message. Returns it back if it could not be checked yet because
    /// of a temporary problem: it is then neither confirmed nor shown, and tried again later.
    async fn process_incoming(&self, m: ServerMsg, announce: bool) -> Option<ServerMsg> {
        let ServerMsg::Msg {
            id,
            from,
            from_device,
            env,
            ..
        } = &m
        else {
            return None;
        };
        let result = self.decrypt_incoming(id, from, from_device, env).await;
        // Temporary trouble (network, Mojang, the relay's storage) must not cost a message:
        // only confirm, which deletes it on the relay, once the outcome is final.
        // Bad crypto, a replay or an untrusted sender will never get better: drop those.
        if let Err(e) = &result {
            if is_temporary(e) {
                if announce {
                    self.notice(format!("a message is waiting: {e}"));
                }
                return Some(m);
            }
        }
        let _ = self
            .inner
            .out
            .send(Outgoing::Msg(Box::new(ClientMsg::Ack {
                ids: vec![id.clone()],
            })))
            .await;
        let event = match result {
            Ok(None) => return None, // duplicate
            Ok(Some(m)) => m,
            Err(e) => Event::Notice(format!("dropped a message ({e})")),
        };
        let _ = self.inner.events.send(event).await;
        None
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
        // Compared without subtracting the sender's value: an extreme timestamp must not overflow.
        if pt.timestamp_ms > now + MAX_FUTURE_MS {
            return Err(bad("timestamp is in the future"));
        }
        if pt.timestamp_ms < now - MAX_AGE_MS {
            // Discarded without showing it; mentioned once per sender, not once per message.
            if self
                .inner
                .expired_noted
                .lock()
                .expect("lock")
                .insert(from_uuid)
            {
                self.notice(format!(
                    "discarded messages from {} that were more than {} minutes old",
                    peer.username,
                    MAX_AGE_MS / 60_000
                ));
            }
            return Ok(None);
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
        // A new device of the sender was accepted while receiving: say so, never silently.
        for n in &peer.notes {
            self.notice(n.clone());
        }
        let warning = (decision.trust == Trust::Unverified)
            .then(|| "sender device is not Mojang-verified (you trusted it by hand)".to_string());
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
            let seen = self.inner.seen.lock().expect("lock");
            if let Err(e) = write_atomic(path, &seen.to_json()) {
                self.notice(format!(
                    "could not save {} ({e}); old messages could be replayed after a restart",
                    path.display()
                ));
            }
        }
    }
}

fn is_temporary(e: &ClientError) -> bool {
    matches!(
        e,
        ClientError::Net(_)
            | ClientError::Closed
            | ClientError::Mojang(_)
            | ClientError::Relay {
                code: ErrorCode::Internal | ErrorCode::RateLimited,
                ..
            }
    )
}

/// Replaces a file in one step with contents readable only by the current user (pins and seen
/// ids reveal who you talk to). Each call uses its own temporary file, so two saves can never
/// mix, and a crash leaves either the old or the new file.
pub fn write_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    static N: AtomicU64 = AtomicU64::new(0);
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let tmp = path.with_file_name(name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let result = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Reads saved pins. A file that exists but cannot be read is moved aside (never overwritten)
/// and reported; the client then starts without saved trust, which is the safe direction:
/// nothing is trusted that was not verified.
pub fn load_pins(path: &std::path::Path) -> (Pins, Option<String>) {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Pins::default(), None),
        Err(e) => {
            return (
                Pins::default(),
                Some(format!(
                    "could not read {} ({e}); starting without saved trust",
                    path.display()
                )),
            )
        }
    };
    match serde_json::from_slice(&bytes) {
        Ok(p) => (p, None),
        Err(e) => {
            let mut aside = path.as_os_str().to_os_string();
            aside.push(format!(".corrupt-{}", now_ms()));
            let _ = std::fs::rename(path, &aside);
            (
                Pins::default(),
                Some(format!(
                    "{} was damaged ({e}) and has been moved aside; devices you trusted by hand must be trusted again",
                    path.display()
                )),
            )
        }
    }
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
        // No TLS is for local testing only.
        assert!(Endpoints::mojang("ws://relay.example.com/ws")
            .host()
            .is_err());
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
