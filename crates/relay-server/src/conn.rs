//! One WebSocket connection: login, then requests (PROTOCOL.md sections 3 and 5).
// Replies are small enum values sent straight to the socket; boxing them gains nothing here.
#![allow(clippy::result_large_err)]

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use relay_protocol::auth::{device_fingerprint, server_id};
use relay_protocol::bundle::Trust;
use relay_protocol::envelope::{Envelope, MAX_ENVELOPE_BYTES};
use relay_protocol::messages::{ClientMsg, DeviceInfo, ErrorCode, ServerMsg};
use relay_protocol::{
    b64, format_uuid, is_valid_username, parse_uuid, random_bytes, unb64, unb64_fixed, DeviceId,
    MessageId, Uuid, PROTO,
};
use tokio::sync::{mpsc, Notify};

use crate::hub::{ConnId, SessionHandle};
use crate::limits::Bucket;
use crate::store::{devkey, DevKey, QueueLimits, QueuedMsg, StoreError};
use crate::{now_ms, ttls, AppState};

const AUTH_TIMEOUT: Duration = Duration::from_secs(60);
const PING_EVERY: Duration = Duration::from_secs(30);
const IDLE_LIMIT: Duration = Duration::from_secs(90);
const BUNDLE_CLOCK_SKEW_MS: i64 = 10 * 60 * 1000;
const OUTBOX: usize = 512;
/// A client that does not take a frame within this time is disconnected. Without a limit, one
/// that stops reading keeps its connection (and a revoked device its session) forever.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// Queued messages are delivered in pages of this size, the next one once the client has
/// confirmed half a page, so a full queue is never loaded into memory at once.
const BACKLOG_PAGE: usize = 100;
/// Frames a client may send on top of its normal rate for every message delivered to it: one
/// key lookup for the sender and one confirmation. Without this, a client working through a
/// backlog (or a busy bot) runs into the rate limit just by receiving.
const CREDIT_PER_MESSAGE: u32 = 2;
/// Unused credit is capped, so it cannot be saved up for a large burst later.
const CREDIT_MAX: u32 = 4 * CREDIT_PER_MESSAGE * BACKLOG_PAGE as u32;

struct Session {
    uuid: Uuid,
    username: String,
    device: DeviceId,
    /// Queue position of the last backlog message sent, while more are waiting.
    backlog: Option<u64>,
    /// Messages confirmed since the last backlog page.
    acked: usize,
}

/// Outcome of handling one frame.
enum Flow {
    Continue,
    Close,
}

struct Conn {
    st: Arc<AppState>,
    ip: IpAddr,
    id: ConnId,
    nonce: [u8; 32],
    session: Option<Session>,
    tx: mpsc::Sender<ServerMsg>,
    kill: Arc<Notify>,
    bucket: Bucket,
    /// Extra frames earned by receiving messages, see [`CREDIT_PER_MESSAGE`].
    credit: u32,
}

pub async fn run(mut socket: WebSocket, st: Arc<AppState>, ip: IpAddr) {
    let (tx, mut rx) = mpsc::channel::<ServerMsg>(OUTBOX);
    let kill = Arc::new(Notify::new());
    let limits = st.config.limits.clone();
    let mut c = Conn {
        id: st.hub.next_conn_id(),
        st,
        ip,
        nonce: random_bytes(),
        session: None,
        tx,
        kill: kill.clone(),
        bucket: Bucket::new(limits.request_burst, limits.requests_per_second as f64),
        credit: 0,
    };

    let hello = ServerMsg::Hello {
        proto: PROTO.into(),
        host: c.st.config.public_host.clone(),
        nonce: b64(&c.nonce),
        expires_in: AUTH_TIMEOUT.as_secs(),
    };
    if send(&mut socket, &hello).await.is_err() {
        return;
    }

    let auth_deadline = tokio::time::sleep(AUTH_TIMEOUT);
    tokio::pin!(auth_deadline);
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.tick().await;
    let mut last_rx = tokio::time::Instant::now();

    loop {
        tokio::select! {
            frame = socket.recv() => {
                let Some(Ok(frame)) = frame else { break };
                last_rx = tokio::time::Instant::now();
                match frame {
                    Message::Text(text) => {
                        let (replies, flow) = match c.handle(text.as_str()).await {
                            Ok(done) => done,
                            Err(e) => (vec![e], Flow::Continue),
                        };
                        c.delivering(&replies);
                        if send_all(&mut socket, &replies, &kill).await.is_err() { break; }
                        if matches!(flow, Flow::Close) { break; }
                    }
                    Message::Binary(_) => {
                        let _ = send(&mut socket, &err(None, ErrorCode::BadRequest, "text frames only")).await;
                        break;
                    }
                    Message::Close(_) => break,
                    Message::Ping(_) | Message::Pong(_) => {}
                }
            }
            Some(out) = rx.recv() => {
                c.delivering(std::slice::from_ref(&out));
                if send(&mut socket, &out).await.is_err() { break; }
            }
            _ = ping.tick() => {
                if last_rx.elapsed() > IDLE_LIMIT { break; }
                if frame(&mut socket, Message::Ping(Vec::new().into())).await.is_err() { break; }
            }
            _ = &mut auth_deadline, if c.session.is_none() => {
                let _ = send(&mut socket, &err(None, ErrorCode::AuthFailed, "login timed out")).await;
                break;
            }
            _ = kill.notified() => break,
        }
    }
    if c.session.is_some() {
        c.st.hub.unregister(c.id);
    }
    let _ = frame(&mut socket, Message::Close(None)).await;
}

/// Sends one frame, giving up if the client does not take it in time.
async fn frame(socket: &mut WebSocket, m: Message) -> Result<(), ()> {
    match tokio::time::timeout(SEND_TIMEOUT, socket.send(m)).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

async fn send(socket: &mut WebSocket, msg: &ServerMsg) -> Result<(), ()> {
    let text = serde_json::to_string(msg).expect("serializable");
    frame(socket, Message::Text(text.into())).await
}

/// Sends several replies, stopping at once when the connection is to be closed (a revoked
/// device must not keep receiving while a long backlog is written out).
async fn send_all(socket: &mut WebSocket, msgs: &[ServerMsg], kill: &Notify) -> Result<(), ()> {
    for m in msgs {
        tokio::select! {
            biased;
            _ = kill.notified() => return Err(()),
            r = send(socket, m) => r?,
        }
    }
    Ok(())
}

/// The request id of a frame that is refused before it is parsed, so the client can match the
/// refusal to its request instead of waiting for an answer that never comes.
fn rid_of(text: &str) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Rid {
        rid: Option<String>,
    }
    serde_json::from_str::<Rid>(text)
        .ok()?
        .rid
        .filter(|r| r.len() <= 64)
}

fn err(rid: Option<String>, code: ErrorCode, msg: &str) -> ServerMsg {
    ServerMsg::Error {
        rid,
        code,
        msg: msg.to_string(),
    }
}

type Handled = Result<(Vec<ServerMsg>, Flow), ServerMsg>;

impl Conn {
    /// Grants the frames a client needs to handle the messages about to be sent to it.
    fn delivering(&mut self, out: &[ServerMsg]) {
        let n = out
            .iter()
            .filter(|m| matches!(m, ServerMsg::Msg { .. }))
            .count() as u32;
        self.credit = self
            .credit
            .saturating_add(n.saturating_mul(CREDIT_PER_MESSAGE))
            .min(CREDIT_MAX);
    }

    /// Whether this connection may send another frame now.
    fn allowed(&mut self) -> bool {
        if self.bucket.take() {
            return true;
        }
        if self.credit > 0 {
            self.credit -= 1;
            return true;
        }
        false
    }

    async fn handle(&mut self, text: &str) -> Handled {
        if !self.allowed() {
            return Err(err(rid_of(text), ErrorCode::RateLimited, "slow down"));
        }
        let msg: ClientMsg = serde_json::from_str(text)
            .map_err(|_| err(None, ErrorCode::BadRequest, "malformed message"))?;
        if self.session.is_none() {
            return match msg {
                ClientMsg::Auth {
                    username,
                    bundle,
                    revoke,
                } => self.auth(username, bundle, revoke).await,
                _ => Ok((
                    vec![err(None, ErrorCode::NotAuthenticated, "log in first")],
                    Flow::Continue,
                )),
            };
        }
        let one = |m: ServerMsg| Ok((vec![m], Flow::Continue));
        match msg {
            ClientMsg::Auth { .. } => one(err(None, ErrorCode::BadRequest, "already logged in")),
            ClientMsg::Keys { rid, user } => one(self.keys(rid, &user).await),
            ClientMsg::Send { rid, to, id, env } => one(self.send(rid, &to, &id, &env).await),
            ClientMsg::Ack { ids } => Ok((self.ack(&ids).await?, Flow::Continue)),
            ClientMsg::Watch { users } => Ok((self.watch(&users)?, Flow::Continue)),
        }
    }

    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&crate::store::Store) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let store = self.st.store.clone();
        tokio::task::spawn_blocking(move || f(&store))
            .await
            .map_err(|e| StoreError::Db(e.to_string()))?
    }

    async fn auth(
        &mut self,
        username: String,
        bundle: relay_protocol::bundle::Bundle,
        revoke: Vec<String>,
    ) -> Handled {
        let fail = |m: &str| Ok((vec![err(None, ErrorCode::AuthFailed, m)], Flow::Close));
        if !self.st.login_limiter.take(self.ip) {
            return Ok((
                vec![err(
                    None,
                    ErrorCode::RateLimited,
                    "too many logins from this address",
                )],
                Flow::Close,
            ));
        }
        if let Some(prefix) = crate::limits::prefix_key(self.ip) {
            if !self.st.prefix_limiter.take(prefix) {
                return Ok((
                    vec![err(
                        None,
                        ErrorCode::RateLimited,
                        "too many logins from this network",
                    )],
                    Flow::Close,
                ));
            }
        }
        if !is_valid_username(&username) {
            return fail("invalid username");
        }
        let parsed = match bundle.parse() {
            Ok(p) => p,
            Err(e) => return fail(&format!("invalid bundle: {e}")),
        };
        let now = now_ms();
        if (parsed.created - now).abs() > BUNDLE_CLOCK_SKEW_MS {
            return fail("bundle timestamp is too far from the server clock");
        }
        let revoke: Vec<DeviceId> = match revoke
            .iter()
            .map(|r| unb64_fixed::<16>(r, "revoke"))
            .collect()
        {
            Ok(v) => v,
            Err(_) => return fail("invalid revoke list"),
        };

        // The login proof is bound to our nonce, our hostname and this device's signing key.
        let sid = server_id(
            &self.st.config.public_host,
            &self.nonce,
            &device_fingerprint(&parsed.ik_sig),
        );
        self.nonce = random_bytes(); // single use
                                     // Every login attempt costs a request to Mojang; cap them globally so floods cannot get
                                     // this relay rate-limited by Mojang (which would lock everyone out).
        let name = username.clone();
        let known = self
            .blocking(move |s| s.uuid_for_name(&name))
            .await
            .is_ok_and(|u| u.is_some());
        let Some(_permit) = self.st.mojang_gate.enter(known) else {
            return Ok((
                vec![err(
                    None,
                    ErrorCode::RateLimited,
                    "relay is busy, try again shortly",
                )],
                Flow::Close,
            ));
        };
        let profile = match self.st.mojang.has_joined(&username, &sid).await {
            Ok(Some(p)) => p,
            Ok(None) => return fail("Mojang did not confirm this login"),
            Err(e) => {
                tracing::warn!("{e}");
                return Ok((
                    vec![err(
                        None,
                        ErrorCode::Internal,
                        "could not reach Mojang, try again",
                    )],
                    Flow::Close,
                ));
            }
        };
        if profile.uuid != parsed.uuid {
            return fail("bundle is for a different account");
        }
        let keys = self.st.mojang.keys();
        let verified = match parsed.trust(&keys) {
            Ok(Trust::Verified) => true,
            Ok(Trust::Unverified) => false,
            // Without Mojang's keys (fetch failed) we cannot check; clients verify themselves anyway.
            Err(_) if keys.is_empty() && parsed.has_mojang() => false,
            Err(e) => return fail(&format!("bundle rejected: {e}")),
        };

        let (uuid, device, name) = (parsed.uuid, parsed.device, profile.name.clone());
        let limits = self.st.config.limits.clone();
        let (_, device_ttl) = ttls(&self.st.config);
        let stored_bundle = bundle.clone();
        let outcome = self
            .blocking(move |s| {
                s.login(
                    &uuid,
                    &name,
                    &stored_bundle,
                    &device,
                    verified,
                    &revoke,
                    now,
                    device_ttl,
                    limits.devices_per_account as usize,
                )
            })
            .await;
        let outcome = match outcome {
            Ok(o) => o,
            Err(StoreError::DeviceTaken) => {
                return fail("this device id belongs to another account; generate new device keys")
            }
            Err(StoreError::TooManyDevices) => {
                return Ok((
                    vec![err(
                        None,
                        ErrorCode::TooManyDevices,
                        "too many devices; revoke one when logging in",
                    )],
                    Flow::Close,
                ))
            }
            Err(e) => {
                tracing::error!("login store: {e}");
                return Ok((
                    vec![err(None, ErrorCode::Internal, "storage error")],
                    Flow::Close,
                ));
            }
        };
        for d in &outcome.removed {
            self.st.hub.kick_device(&devkey(&uuid, d));
        }
        let handle = SessionHandle {
            tx: self.tx.clone(),
            kill: self.kill.clone(),
        };
        if !self.st.hub.register(
            self.id,
            uuid,
            device,
            handle,
            limits.connections_per_account,
        ) {
            return Ok((
                vec![err(
                    None,
                    ErrorCode::RateLimited,
                    "too many connections for this account",
                )],
                Flow::Close,
            ));
        }
        // A login that revokes this device may have finished between our storing it and our
        // registering above; its kick would then have found nobody. Check again now that the
        // connection can be found.
        match self
            .blocking(move |s| s.device_exists(&uuid, &device))
            .await
        {
            Ok(true) => {}
            other => {
                if let Err(e) = other {
                    tracing::error!("login check: {e}");
                }
                self.st.hub.unregister(self.id);
                return fail("this device was just removed from the account");
            }
        }
        self.session = Some(Session {
            uuid,
            username: profile.name.clone(),
            device,
            backlog: None,
            acked: 0,
        });

        let mut out = vec![ServerMsg::Ready {
            uuid: format_uuid(&uuid),
            username: profile.name,
            device: b64(&device),
            verified,
        }];
        out.extend(self.backlog_page(0).await);
        Ok((out, Flow::Continue))
    }

    /// The next page of queued messages after queue position `after`. Remembers where to
    /// continue if the page was full.
    async fn backlog_page(&mut self, after: u64) -> Vec<ServerMsg> {
        let Some(s) = self.session.as_ref() else {
            return vec![];
        };
        let dk = devkey(&s.uuid, &s.device);
        let not_before = now_ms() - crate::ttls(&self.st.config).0;
        let page = self
            .blocking(move |s| s.pending(&dk, after, BACKLOG_PAGE, not_before))
            .await
            .unwrap_or_else(|e| {
                tracing::error!("pending: {e}");
                vec![]
            });
        if let Some(s) = self.session.as_mut() {
            s.acked = 0;
            s.backlog = (page.len() == BACKLOG_PAGE).then(|| page[page.len() - 1].0);
        }
        page.into_iter().map(|(_, m)| queued_to_msg(m)).collect()
    }

    async fn resolve(
        &self,
        user: &str,
    ) -> Result<Option<(Uuid, crate::store::Account)>, StoreError> {
        let user = user.to_string();
        self.blocking(move |s| {
            let uuid = match parse_uuid(&user) {
                Ok(u) => Some(u),
                Err(_) if is_valid_username(&user) => s.uuid_for_name(&user)?,
                Err(_) => None,
            };
            Ok(match uuid {
                Some(u) => s.account(&u)?.map(|a| (u, a)),
                None => None,
            })
        })
        .await
    }

    async fn keys(&self, rid: Option<String>, user: &str) -> ServerMsg {
        let (_, device_ttl) = ttls(&self.st.config);
        match self.resolve(user).await {
            Ok(Some((uuid, account))) => {
                let now = now_ms();
                let devices: Vec<DeviceInfo> = account
                    .active_devices(now, device_ttl)
                    .map(|(_, d)| DeviceInfo {
                        bundle: d.bundle.clone(),
                        verified: d.verified,
                    })
                    .collect();
                if devices.is_empty() {
                    return err(rid, ErrorCode::NotFound, "no active devices");
                }
                ServerMsg::Keys {
                    rid,
                    uuid: format_uuid(&uuid),
                    username: account.username,
                    devices,
                }
            }
            Ok(None) => err(rid, ErrorCode::NotFound, "unknown player"),
            Err(e) => {
                tracing::error!("keys: {e}");
                err(rid, ErrorCode::Internal, "storage error")
            }
        }
    }

    async fn send(&self, rid: Option<String>, to: &str, id: &str, env_b64: &str) -> ServerMsg {
        let s = self.session.as_ref().expect("authenticated");
        let bad = |m: &str| err(rid.clone(), ErrorCode::BadRequest, m);
        if !self.st.send_limiter.take(s.uuid) {
            return err(rid, ErrorCode::RateLimited, "sending too fast");
        }
        let Ok(to_uuid) = parse_uuid(to) else {
            return bad("`to` must be a uuid");
        };
        let Ok(message_id) = unb64_fixed::<16>(id, "id") else {
            return bad("invalid message id");
        };
        if env_b64.len() > MAX_ENVELOPE_BYTES * 4 / 3 + 4 {
            return err(rid, ErrorCode::TooLarge, "envelope too large");
        }
        let Ok(raw) = unb64(env_b64) else {
            return bad("invalid envelope encoding");
        };
        let env = match Envelope::parse(&raw) {
            Ok(e) => e,
            Err(e) => return bad(&e.to_string()),
        };
        if env.sender_device != s.device {
            return bad("envelope sender device is not this connection's device");
        }

        let now = now_ms();
        let (_, device_ttl) = ttls(&self.st.config);
        let (to_acc, me_acc) = match (
            self.resolve(&format_uuid(&to_uuid)).await,
            self.resolve(&format_uuid(&s.uuid)).await,
        ) {
            (Ok(Some((_, t))), Ok(Some((_, m)))) => (t, m),
            (Ok(None), _) => return err(rid, ErrorCode::NotFound, "unknown recipient"),
            (Err(e), _) | (_, Err(e)) => {
                tracing::error!("send lookup: {e}");
                return err(rid, ErrorCode::Internal, "storage error");
            }
            _ => return err(rid, ErrorCode::Internal, "own account missing"),
        };
        let to_devices: HashSet<String> = to_acc
            .active_devices(now, device_ttl)
            .map(|(k, _)| k.clone())
            .collect();
        let my_devices: HashSet<String> = me_acc
            .active_devices(now, device_ttl)
            .map(|(k, _)| k.clone())
            .collect();
        let me = b64(&s.device);
        let mut targets: Vec<DevKey> = Vec::with_capacity(env.entries.len());
        let mut to_targets: Vec<DevKey> = Vec::new();
        for e in &env.entries {
            let d = b64(&e.recipient_device);
            if to_devices.contains(&d) {
                let dk = devkey(&to_uuid, &e.recipient_device);
                to_targets.push(dk);
                targets.push(dk);
            } else if my_devices.contains(&d) && d != me {
                targets.push(devkey(&s.uuid, &e.recipient_device));
            } else {
                return bad("envelope addresses a device that is not the recipient's or your own");
            }
        }
        if to_targets.is_empty() {
            return bad("envelope has no entry for the recipient");
        }

        let queued = QueuedMsg {
            id: b64(&message_id),
            from: format_uuid(&s.uuid),
            from_name: s.username.clone(),
            from_device: me,
            to: format_uuid(&to_uuid),
            ts: now,
            env: env_b64.to_string(),
        };
        let l = &self.st.config.limits;
        let limits = QueueLimits {
            per_device: l.queue_per_device as u64,
            per_sender: l.queue_per_sender as u64,
            sender_bytes: l.queue_sender_mb as u64 * 1024 * 1024,
            total_bytes: l.queue_total_mb as u64 * 1024 * 1024,
        };
        let (q, t, sender) = (queued.clone(), targets.clone(), s.uuid);
        let held = match self
            .blocking(move |st| st.enqueue(&t, &q, &message_id, &sender, limits))
            .await
        {
            Ok(held) => held,
            Err(StoreError::SenderFull) => {
                return err(
                    rid,
                    ErrorCode::QueueFull,
                    "you have too many undelivered messages waiting on this relay",
                )
            }
            Err(StoreError::StorageFull) => {
                tracing::warn!("message storage is full (limits.queue_total_mb); refusing sends");
                return err(
                    rid,
                    ErrorCode::QueueFull,
                    "the relay's message storage is full, try again later",
                );
            }
            Err(e) => {
                tracing::error!("enqueue: {e}");
                return err(rid, ErrorCode::Internal, "storage error");
            }
        };
        // Only fail when none of the recipient's devices took it (they were all removed while
        // this message was on its way).
        let to_targets: Vec<DevKey> = to_targets
            .into_iter()
            .filter(|d| held.contains(d))
            .collect();
        if to_targets.is_empty() {
            return err(rid, ErrorCode::NotFound, "no active devices");
        }
        let targets = held;
        let msg = queued_to_msg(queued);
        for d in &targets {
            self.st.hub.deliver(d, &msg);
        }
        let online = to_targets
            .iter()
            .filter(|d| self.st.hub.device_online(d))
            .count() as u32;
        ServerMsg::Sent {
            rid,
            id: b64(&message_id),
            online,
        }
    }

    /// Confirms delivered messages (which deletes them) and returns the next backlog page
    /// when the client has worked through enough of the previous one.
    async fn ack(&mut self, ids: &[String]) -> Result<Vec<ServerMsg>, ServerMsg> {
        if ids.len() > 1000 {
            return Err(err(None, ErrorCode::TooLarge, "at most 1000 ids per ack"));
        }
        let ids: Vec<MessageId> = ids
            .iter()
            .map(|i| unb64_fixed::<16>(i, "id"))
            .collect::<Result<_, _>>()
            .map_err(|_| err(None, ErrorCode::BadRequest, "invalid id in ack"))?;
        let n = ids.len();
        let session = self.session.as_mut().expect("authenticated");
        session.acked += n;
        let next = session
            .backlog
            .filter(|_| session.acked >= BACKLOG_PAGE / 2);
        let dk = devkey(&session.uuid, &session.device);
        self.blocking(move |s| s.ack(&dk, &ids))
            .await
            .map_err(|e| {
                tracing::error!("ack: {e}");
                err(None, ErrorCode::Internal, "storage error")
            })?;
        Ok(match next {
            Some(after) => self.backlog_page(after).await,
            None => vec![],
        })
    }

    fn watch(&self, users: &[String]) -> Result<Vec<ServerMsg>, ServerMsg> {
        if users.len() > self.st.config.limits.watch_max as usize {
            return Err(err(None, ErrorCode::TooLarge, "watch list too long"));
        }
        let set: HashSet<Uuid> = users
            .iter()
            .map(|u| parse_uuid(u))
            .collect::<Result<_, _>>()
            .map_err(|_| err(None, ErrorCode::BadRequest, "watch takes uuids"))?;
        let states = self
            .st
            .hub
            .watch(self.id, self.tx.clone(), self.kill.clone(), set);
        Ok(states
            .into_iter()
            .map(|(u, online)| ServerMsg::Presence {
                uuid: format_uuid(&u),
                online,
            })
            .collect())
    }
}

fn queued_to_msg(q: QueuedMsg) -> ServerMsg {
    ServerMsg::Msg {
        id: q.id,
        from: q.from,
        from_name: q.from_name,
        from_device: q.from_device,
        to: q.to,
        ts: q.ts,
        env: q.env,
    }
}
