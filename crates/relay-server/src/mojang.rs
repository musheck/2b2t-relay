//! Talking to Mojang: `hasJoined` for logins and the public keys that sign player certificates.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use relay_protocol::mojang::MojangKeys;
use relay_protocol::{parse_uuid, Uuid};
use serde::Deserialize;

#[derive(Clone)]
pub struct Mojang {
    http: reqwest::Client,
    session_url: String,
    services_url: String,
    keys: Arc<RwLock<MojangKeys>>,
}

#[derive(Debug, Clone)]
pub struct Profile {
    pub uuid: Uuid,
    pub name: String,
}

#[derive(Debug, thiserror::Error)]
pub enum MojangError {
    #[error("Mojang request failed: {0}")]
    Http(String),
}

#[derive(Deserialize)]
struct HasJoinedResponse {
    id: String,
    name: String,
}

impl Mojang {
    pub fn new(session_url: &str, services_url: &str) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .user_agent(concat!("2b2t-relay/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("HTTP client");
        Self {
            http,
            session_url: session_url.trim_end_matches('/').to_string(),
            services_url: services_url.trim_end_matches('/').to_string(),
            keys: Arc::new(RwLock::new(MojangKeys::default())),
        }
    }

    /// `Ok(None)` means Mojang does not know this login (wrong serverId, expired, fake).
    pub async fn has_joined(
        &self,
        username: &str,
        server_id: &str,
    ) -> Result<Option<Profile>, MojangError> {
        let resp = self
            .http
            .get(format!("{}/session/minecraft/hasJoined", self.session_url))
            .query(&[("username", username), ("serverId", server_id)])
            .send()
            .await
            .map_err(|e| MojangError::Http(e.without_url().to_string()))?;
        match resp.status().as_u16() {
            200 => {
                let p: HasJoinedResponse = resp
                    .json()
                    .await
                    .map_err(|e| MojangError::Http(e.to_string()))?;
                let uuid = parse_uuid(&p.id)
                    .map_err(|_| MojangError::Http("bad uuid from Mojang".into()))?;
                Ok(Some(Profile { uuid, name: p.name }))
            }
            204 | 403 | 404 => Ok(None),
            s => Err(MojangError::Http(format!("HTTP {s}"))),
        }
    }

    pub fn keys(&self) -> MojangKeys {
        self.keys.read().expect("lock").clone()
    }

    pub async fn refresh_keys(&self) -> Result<(), MojangError> {
        let text = self
            .http
            .get(format!("{}/publickeys", self.services_url))
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| MojangError::Http(e.without_url().to_string()))?
            .text()
            .await
            .map_err(|e| MojangError::Http(e.to_string()))?;
        let keys = MojangKeys::from_publickeys_json(&text)
            .map_err(|e| MojangError::Http(e.to_string()))?;
        *self.keys.write().expect("lock") = keys;
        Ok(())
    }

    /// Keeps Mojang's keys fresh: every 12 hours, or every minute while we have none.
    pub fn spawn_key_refresh(&self) {
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                let wait = match this.refresh_keys().await {
                    Ok(()) => Duration::from_secs(12 * 3600),
                    Err(e) => {
                        tracing::warn!("could not fetch Mojang public keys: {e}");
                        if this.keys().is_empty() {
                            Duration::from_secs(60)
                        } else {
                            Duration::from_secs(15 * 60)
                        }
                    }
                };
                tokio::time::sleep(wait).await;
            }
        });
    }
}

/// A stand-in for Mojang's session and services APIs, for `2b2t-relay dev` and tests only.
/// Any username can log in with the access token `dev:<username>`.
pub mod fake {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use axum::extract::{Path, Query, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use relay_protocol::{format_uuid_plain, is_valid_username, parse_uuid, Uuid};
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use rsa::signature::{RandomizedSigner, SignatureEncoding};
    use rsa::RsaPrivateKey;
    use serde::Deserialize;
    use sha2::{Digest, Sha256};

    pub struct FakeMojang {
        signing_key: RsaPrivateKey,
        joins: Mutex<HashMap<(String, String), (Uuid, Instant)>>,
        /// Names with the casing they were first used with, by uuid.
        names: Mutex<HashMap<Uuid, String>>,
        /// One profile key per player, like Mojang (which rotates it every ~48 hours).
        profile_keys: Mutex<HashMap<String, RsaPrivateKey>>,
    }

    pub fn dev_uuid(name: &str) -> Uuid {
        let h = Sha256::digest(format!("2b2t-relay dev:{}", name.to_ascii_lowercase()));
        let mut u: Uuid = h[..16].try_into().expect("16 bytes");
        u[6] = (u[6] & 0x0f) | 0x30; // looks like a v3 UUID, never collides with real (v4) accounts
        u[8] = (u[8] & 0x3f) | 0x80;
        u
    }

    impl FakeMojang {
        pub fn new() -> Arc<Self> {
            let signing_key = RsaPrivateKey::new(&mut rand_core::OsRng, 2048).expect("RSA key");
            Arc::new(Self {
                signing_key,
                joins: Mutex::new(HashMap::new()),
                names: Mutex::new(HashMap::new()),
                profile_keys: Mutex::new(HashMap::new()),
            })
        }

        pub fn router(self: &Arc<Self>) -> Router {
            Router::new()
                .route("/session/minecraft/join", post(join))
                .route("/session/minecraft/hasJoined", get(has_joined))
                .route("/publickeys", get(public_keys))
                .route("/player/certificates", post(certificates))
                .route("/minecraft/profile", get(profile))
                .route("/minecraft/profile/lookup/name/{name}", get(lookup_name))
                .route("/session/minecraft/profile/{uuid}", get(session_profile))
                .with_state(self.clone())
        }
    }

    impl FakeMojang {
        /// Records a name the first time it is used and returns its canonical casing.
        fn canonical(&self, name: &str) -> String {
            self.names
                .lock()
                .expect("lock")
                .entry(dev_uuid(name))
                .or_insert_with(|| name.to_string())
                .clone()
        }
    }

    async fn lookup_name(State(f): State<Arc<FakeMojang>>, Path(name): Path<String>) -> Response {
        if !is_valid_username(&name) {
            return StatusCode::NOT_FOUND.into_response();
        }
        let canonical = f.canonical(&name);
        Json(serde_json::json!({"id": format_uuid_plain(&dev_uuid(&name)), "name": canonical}))
            .into_response()
    }

    async fn session_profile(
        State(f): State<Arc<FakeMojang>>,
        Path(uuid): Path<String>,
    ) -> Response {
        let Ok(uuid) = parse_uuid(&uuid) else {
            return StatusCode::NO_CONTENT.into_response();
        };
        let name = f.names.lock().expect("lock").get(&uuid).cloned();
        match name {
            Some(name) => Json(
                serde_json::json!({"id": format_uuid_plain(&uuid), "name": name, "properties": []}),
            )
            .into_response(),
            None => StatusCode::NO_CONTENT.into_response(),
        }
    }

    fn token_user(headers: &HeaderMap) -> Option<String> {
        let v = headers.get("authorization")?.to_str().ok()?;
        let name = v.strip_prefix("Bearer dev:")?;
        is_valid_username(name).then(|| name.to_string())
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct JoinBody {
        access_token: String,
        selected_profile: String,
        server_id: String,
    }

    async fn join(State(f): State<Arc<FakeMojang>>, Json(b): Json<JoinBody>) -> StatusCode {
        let Some(name) = b
            .access_token
            .strip_prefix("dev:")
            .filter(|n| is_valid_username(n))
        else {
            return StatusCode::FORBIDDEN;
        };
        let uuid = dev_uuid(name);
        if parse_uuid(&b.selected_profile).ok() != Some(uuid) {
            return StatusCode::FORBIDDEN;
        }
        let mut joins = f.joins.lock().expect("lock");
        joins.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(30));
        joins.insert(
            (name.to_ascii_lowercase(), b.server_id),
            (uuid, Instant::now()),
        );
        StatusCode::NO_CONTENT
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct HasJoinedQuery {
        username: String,
        server_id: String,
    }

    async fn has_joined(
        State(f): State<Arc<FakeMojang>>,
        Query(q): Query<HasJoinedQuery>,
    ) -> Response {
        let joins = f.joins.lock().expect("lock");
        match joins.get(&(q.username.to_ascii_lowercase(), q.server_id)) {
            Some((uuid, t)) if t.elapsed() < Duration::from_secs(30) => {
                Json(serde_json::json!({"id": format_uuid_plain(uuid), "name": q.username, "properties": []})).into_response()
            }
            _ => StatusCode::NO_CONTENT.into_response(),
        }
    }

    async fn public_keys(State(f): State<Arc<FakeMojang>>) -> Response {
        let der = f
            .signing_key
            .to_public_key()
            .to_public_key_der()
            .expect("DER");
        let entry = serde_json::json!({"publicKey": STANDARD.encode(der.as_bytes())});
        Json(serde_json::json!({"profilePropertyKeys": [entry.clone()], "playerCertificateKeys": [entry]})).into_response()
    }

    async fn profile(State(f): State<Arc<FakeMojang>>, headers: HeaderMap) -> Response {
        match token_user(&headers) {
            Some(name) => {
                let name = f.canonical(&name);
                Json(serde_json::json!({"id": format_uuid_plain(&dev_uuid(&name)), "name": name}))
                    .into_response()
            }
            None => StatusCode::UNAUTHORIZED.into_response(),
        }
    }

    /// Issues a player certificate the same shape as Mojang's.
    async fn certificates(State(f): State<Arc<FakeMojang>>, headers: HeaderMap) -> Response {
        let Some(name) = token_user(&headers) else {
            return StatusCode::UNAUTHORIZED.into_response();
        };
        let uuid = dev_uuid(&name);
        let existing = f
            .profile_keys
            .lock()
            .expect("lock")
            .get(&name.to_ascii_lowercase())
            .cloned();
        let key = match existing {
            Some(k) => k,
            None => {
                let k = tokio::task::spawn_blocking(|| {
                    RsaPrivateKey::new(&mut rand_core::OsRng, 2048).expect("RSA key")
                })
                .await
                .expect("keygen task");
                f.profile_keys
                    .lock()
                    .expect("lock")
                    .insert(name.to_ascii_lowercase(), k.clone());
                k
            }
        };
        let pub_der = key.to_public_key().to_public_key_der().expect("DER");
        let expires_ms = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis() as i64)
            + 48 * 3600 * 1000;
        let mut data = Vec::new();
        data.extend_from_slice(&uuid);
        data.extend_from_slice(&expires_ms.to_be_bytes());
        data.extend_from_slice(pub_der.as_bytes());
        let sig = rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new(f.signing_key.clone())
            .sign_with_rng(&mut rand_core::OsRng, &data)
            .to_vec();
        let priv_pem = key
            .to_pkcs8_pem(LineEnding::LF)
            .expect("PEM")
            .to_string()
            .replace("PRIVATE KEY", "RSA PRIVATE KEY");
        let pub_pem = pub_der
            .to_pem("RSA PUBLIC KEY", LineEnding::LF)
            .expect("PEM");
        Json(serde_json::json!({
            "keyPair": {"privateKey": priv_pem, "publicKey": pub_pem},
            "publicKeySignature": STANDARD.encode(&sig),
            "publicKeySignatureV2": STANDARD.encode(&sig),
            "expiresAt": rfc3339(expires_ms),
            "refreshedAfter": rfc3339(expires_ms - 8 * 3600 * 1000),
        }))
        .into_response()
    }

    fn rfc3339(ms: i64) -> String {
        let secs = ms.div_euclid(1000);
        let days = secs.div_euclid(86400);
        let rem = secs.rem_euclid(86400);
        // Civil date from days (Howard Hinnant's algorithm).
        let z = days + 719468;
        let era = z.div_euclid(146097);
        let doe = z - era * 146097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
            rem / 3600,
            rem % 3600 / 60,
            rem % 60,
            ms.rem_euclid(1000)
        )
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn rfc3339_roundtrip() {
            for ms in [0, 951825600500, 1797539266123] {
                assert_eq!(
                    relay_protocol::mojang::parse_rfc3339_ms(&super::rfc3339(ms)),
                    Some(ms)
                );
            }
        }
    }
}
