use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

/// `/etc/2b2t-relay/config.toml`. Every field except `public_host` has a default.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The hostname clients connect to, e.g. `relay.example.com`. Part of every login proof.
    pub public_host: String,
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Where the real client IP comes from. Only honoured for connections from loopback
    /// (the local reverse proxy or tunnel).
    #[serde(default)]
    pub client_ip_header: ClientIpHeader,
    #[serde(default)]
    pub mojang: MojangConfig,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ClientIpHeader {
    /// Use the TCP peer address (no proxy in front).
    #[default]
    None,
    /// Caddy or another reverse proxy that overwrites `X-Forwarded-For`.
    XForwardedFor,
    /// Cloudflare Tunnel.
    CfConnectingIp,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MojangConfig {
    #[serde(default = "default_session_url")]
    pub session_url: String,
    #[serde(default = "default_services_url")]
    pub services_url: String,
}

impl Default for MojangConfig {
    fn default() -> Self {
        Self {
            session_url: default_session_url(),
            services_url: default_services_url(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Connections from one IPv4 address or one IPv6 /64.
    pub connections_per_ip: u32,
    /// Connections in total. Each costs memory, so this bounds what a flood can use.
    pub max_connections: u32,
    pub logins_per_ip_per_minute: u32,
    /// Logins from one IPv6 /48. Whoever holds such a block has 65,536 /64s to rotate through.
    pub logins_per_prefix_per_minute: u32,
    pub connections_per_account: u32,
    pub requests_per_second: u32,
    pub request_burst: u32,
    pub queue_per_device: u32,
    /// How many undelivered messages one sender may have waiting for one device.
    pub queue_per_sender: u32,
    /// Megabytes of undelivered messages one sender may have waiting across all recipients.
    pub queue_sender_mb: u32,
    /// Megabytes of undelivered messages the relay stores in total. Size this to your disk.
    pub queue_total_mb: u32,
    pub sends_per_account_per_minute: u32,
    /// Global cap on login checks sent to Mojang. Half of it is reserved for players who have
    /// logged in to this relay before, so a flood of made-up names cannot lock them out.
    pub mojang_checks_per_second: u32,
    pub mojang_checks_in_flight: u32,
    /// Minutes an undelivered message waits for its device. Clients discard messages older
    /// than 15 minutes themselves, so a larger value only stores what nobody will read.
    pub message_ttl_minutes: u32,
    /// Replaced by `message_ttl_minutes` and ignored. Still accepted so that config files
    /// written by older installers load.
    pub message_ttl_days: Option<u32>,
    pub device_ttl_days: u32,
    pub devices_per_account: u32,
    pub watch_max: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections_per_ip: 16,
            max_connections: 4096,
            logins_per_ip_per_minute: 10,
            logins_per_prefix_per_minute: 60,
            connections_per_account: 16,
            requests_per_second: 10,
            request_burst: 20,
            queue_per_device: 1000,
            queue_per_sender: 10,
            queue_sender_mb: 32,
            queue_total_mb: 512,
            sends_per_account_per_minute: 120,
            mojang_checks_per_second: 20,
            mojang_checks_in_flight: 32,
            message_ttl_minutes: 15,
            message_ttl_days: None,
            device_ttl_days: 30,
            devices_per_account: 8,
            watch_max: 200,
        }
    }
}

fn default_listen() -> SocketAddr {
    "127.0.0.1:8080".parse().expect("valid default")
}
fn default_data_dir() -> PathBuf {
    "/var/lib/2b2t-relay".into()
}
fn default_session_url() -> String {
    "https://sessionserver.mojang.com".into()
}
fn default_services_url() -> String {
    "https://api.minecraftservices.com".into()
}

impl Config {
    pub fn load(path: &std::path::Path) -> anyhow_lite::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow_lite::err(format!("reading {}: {e}", path.display())))?;
        let cfg: Config = toml::from_str(&text)
            .map_err(|e| anyhow_lite::err(format!("{}: {e}", path.display())))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow_lite::Result<()> {
        let h = &self.public_host;
        let ok = !h.is_empty()
            && h.len() <= 253
            && h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
            && h == &h.to_ascii_lowercase();
        if !ok {
            return Err(anyhow_lite::err(format!(
                "public_host {h:?} must be a lower-case hostname"
            )));
        }
        Ok(())
    }

    /// Settings that load but no longer do what the file says.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.limits.message_ttl_days.is_some() {
            out.push(format!(
                "limits.message_ttl_days is no longer used: undelivered messages are kept for \
                 limits.message_ttl_minutes ({} minutes). Remove the old line from the config.",
                self.limits.message_ttl_minutes
            ));
        }
        out
    }
}

/// Minimal string error type for startup errors (keeps the dependency list short).
pub mod anyhow_lite {
    #[derive(Debug)]
    pub struct Error(pub String);
    impl std::fmt::Display for Error {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }
    impl std::error::Error for Error {}
    pub type Result<T> = std::result::Result<T, Error>;
    pub fn err(s: impl Into<String>) -> Error {
        Error(s.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_config() {
        let c: Config = toml::from_str(r#"public_host = "relay.example.com""#).unwrap();
        c.validate().unwrap();
        assert_eq!(c.client_ip_header, ClientIpHeader::None);
        assert_eq!(c.limits.devices_per_account, 8);
        let c: Config =
            toml::from_str("public_host = \"x.y\"\nclient_ip_header = \"cf-connecting-ip\"")
                .unwrap();
        assert_eq!(c.client_ip_header, ClientIpHeader::CfConnectingIp);
        assert!(toml::from_str::<Config>("public_host = \"a\"\ntypo = 1").is_err());
        let c: Config = toml::from_str(r#"public_host = "Relay.Example.com""#).unwrap();
        assert!(c.validate().is_err());
    }
}
