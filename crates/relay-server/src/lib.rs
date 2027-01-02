//! 2B2T Relay server library. `main.rs` is a thin CLI around [`serve`].

pub mod config;
pub mod conn;
pub mod hub;
pub mod limits;
pub mod mojang;
pub mod store;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, State, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};

use crate::config::{ClientIpHeader, Config};
use crate::hub::Hub;
use crate::limits::{limit_key, Bucket, PerIp, PerKey};
use crate::mojang::Mojang;
use crate::store::devkey;
use crate::store::Store;

pub const MAX_FRAME_BYTES: usize = 64 * 1024;

pub struct AppState {
    pub config: Config,
    pub store: Arc<Store>,
    pub hub: Arc<Hub>,
    pub mojang: Mojang,
    pub login_limiter: PerIp,
    /// Logins per IPv6 /48.
    pub prefix_limiter: PerIp,
    pub send_limiter: PerKey<relay_protocol::Uuid>,
    pub mojang_gate: MojangGate,
}

/// Global limit on concurrent and per-second login checks against Mojang.
///
/// Half of the rate is reserved for names that have logged in to this relay before: logins
/// with other names may use only the other half, so made-up logins cannot use up the budget
/// that returning players need.
pub struct MojangGate {
    in_flight: Arc<tokio::sync::Semaphore>,
    rate: std::sync::Mutex<Bucket>,
    newcomers: std::sync::Mutex<Bucket>,
}

impl MojangGate {
    pub fn new(per_second: u32, in_flight: u32) -> Self {
        let per_second = per_second.max(2);
        let half = per_second / 2;
        Self {
            in_flight: Arc::new(tokio::sync::Semaphore::new(in_flight.max(1) as usize)),
            rate: std::sync::Mutex::new(Bucket::new(per_second, per_second as f64)),
            newcomers: std::sync::Mutex::new(Bucket::new(half, half as f64)),
        }
    }

    /// A permit to make one Mojang call, or None if the relay is at its limit. `known`: the
    /// name has logged in here before.
    pub fn enter(&self, known: bool) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let permit = self.in_flight.clone().try_acquire_owned().ok()?;
        if !known && !self.newcomers.lock().expect("lock").take() {
            return None;
        }
        self.rate.lock().expect("lock").take().then_some(permit)
    }
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after 1970")
        .as_millis() as i64
}

/// Opens storage and builds the shared state.
pub fn build_state(config: Config) -> Result<Arc<AppState>, store::StoreError> {
    std::fs::create_dir_all(&config.data_dir)
        .map_err(|e| store::StoreError::Db(format!("{}: {e}", config.data_dir.display())))?;
    let store = Arc::new(Store::open(&config.data_dir.join("relay.redb"))?);
    let mojang = Mojang::new(&config.mojang.session_url, &config.mojang.services_url);
    let login_limiter = PerIp::per_minute(config.limits.logins_per_ip_per_minute);
    let prefix_limiter = PerIp::per_minute(config.limits.logins_per_prefix_per_minute);
    let send_limiter = PerKey::per_minute(config.limits.sends_per_account_per_minute);
    let mojang_gate = MojangGate::new(
        config.limits.mojang_checks_per_second,
        config.limits.mojang_checks_in_flight,
    );
    Ok(Arc::new(AppState {
        config,
        store,
        hub: Hub::new(),
        mojang,
        login_limiter,
        prefix_limiter,
        send_limiter,
        mojang_gate,
    }))
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/ws", get(ws_upgrade))
        .route("/.well-known/2b2t-relay", get(well_known))
        .route("/health", get(|| async { "ok" }))
        .with_state(state)
}

/// Starts background jobs (Mojang key refresh, expiry sweeps).
pub fn spawn_background(state: &Arc<AppState>) {
    state.mojang.spawn_key_refresh();
    let st = state.clone();
    tokio::spawn(async move {
        // Every minute: queued messages only live for minutes (limits.message_ttl_minutes).
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            st.login_limiter.cleanup();
            st.prefix_limiter.cleanup();
            st.send_limiter.cleanup();
            let (msg_ttl, dev_ttl) = ttls(&st.config);
            let store = st.store.clone();
            // A device that stays connected for weeks is in use: mark it as seen before
            // expiring anything, or it would be deleted while still shown as online.
            let online = st.hub.online_devices();
            let swept = tokio::task::spawn_blocking(move || {
                let now = now_ms();
                store.touch(&online, now)?;
                store.sweep(now, msg_ttl, dev_ttl)
            })
            .await;
            match swept {
                Ok(Ok((m, dead))) => {
                    for (uuid, device) in &dead {
                        st.hub.kick_device(&devkey(uuid, device));
                    }
                    if !dead.is_empty() {
                        tracing::info!("expired {m} queued messages and {} devices", dead.len())
                    } else if m > 0 {
                        tracing::debug!("expired {m} queued messages")
                    }
                }
                Ok(Err(e)) => tracing::error!("sweep failed: {e}"),
                Err(e) => tracing::error!("sweep task: {e}"),
            }
            let (conns, users) = st.hub.counts();
            tracing::debug!("{conns} connections, {users} users online");
        }
    });
}

pub fn ttls(c: &Config) -> (i64, i64) {
    (
        c.limits.message_ttl_minutes as i64 * 60_000,
        c.limits.device_ttl_days as i64 * 86_400_000,
    )
}

/// Binds and serves until the process is stopped.
pub async fn serve(state: Arc<AppState>, extra: Option<Router>) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(state.config.listen).await?;
    serve_on(listener, state, extra).await
}

pub async fn serve_on(
    listener: tokio::net::TcpListener,
    state: Arc<AppState>,
    extra: Option<Router>,
) -> std::io::Result<()> {
    spawn_background(&state);
    let mut app = router(state);
    if let Some(extra) = extra {
        app = app.merge(extra);
    }
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

async fn well_known(State(st): State<Arc<AppState>>) -> Response {
    let scheme = if st.config.listen.ip().is_loopback()
        && st.config.client_ip_header == ClientIpHeader::None
    {
        "ws"
    } else {
        "wss"
    };
    Json(serde_json::json!({
        "proto": relay_protocol::PROTO,
        "ws": format!("{scheme}://{}/ws", st.config.public_host),
    }))
    .into_response()
}

/// The client's real IP. Proxy headers are only trusted from loopback peers (our own Caddy or
/// cloudflared), so nobody can spoof them from outside.
pub fn client_ip(peer: SocketAddr, headers: &HeaderMap, mode: ClientIpHeader) -> IpAddr {
    if !peer.ip().is_loopback() {
        return peer.ip();
    }
    let header = match mode {
        ClientIpHeader::None => return peer.ip(),
        ClientIpHeader::XForwardedFor => headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next()),
        ClientIpHeader::CfConnectingIp => headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok()),
    };
    header
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(peer.ip())
}

async fn ws_upgrade(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    // Browsers always send Origin; Minecraft clients and bots do not. Refusing it stops web
    // pages from opening relay connections in a visitor's browser.
    if headers.contains_key("origin") {
        return (StatusCode::FORBIDDEN, "browser connections are not allowed").into_response();
    }
    // Limits apply per IPv4 address or per IPv6 /64.
    let ip = limit_key(client_ip(peer, &headers, st.config.client_ip_header));
    let limits = &st.config.limits;
    let Some(slot) = st
        .hub
        .ip_acquire(ip, limits.connections_per_ip, limits.max_connections)
    else {
        return (StatusCode::TOO_MANY_REQUESTS, "too many connections").into_response();
    };
    // The slot lives inside the connection's future. If the handshake never completes, the
    // connection is reset, or the handler panics, the future is dropped and the slot with it.
    ws.max_message_size(MAX_FRAME_BYTES)
        .max_frame_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| async move {
            let _slot = slot;
            conn::run(socket, st, ip).await;
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_headers_only_from_loopback() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "9.9.9.9, 1.2.3.4".parse().unwrap());
        h.insert("cf-connecting-ip", "5.6.7.8".parse().unwrap());
        let local: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let remote: SocketAddr = "8.8.8.8:5000".parse().unwrap();
        assert_eq!(
            client_ip(local, &h, ClientIpHeader::XForwardedFor),
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_ip(local, &h, ClientIpHeader::CfConnectingIp),
            "5.6.7.8".parse::<IpAddr>().unwrap()
        );
        assert_eq!(client_ip(local, &h, ClientIpHeader::None), local.ip());
        assert_eq!(
            client_ip(remote, &h, ClientIpHeader::XForwardedFor),
            remote.ip()
        );
    }
}
