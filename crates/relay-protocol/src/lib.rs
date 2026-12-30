//! 2B2T Relay protocol, version 1. See `PROTOCOL.md` in the repository root.
//!
//! This crate holds everything that both the relay server and clients need to agree on
//! byte for byte: the login proof (`serverId`), device key bundles, the end-to-end encrypted
//! envelope, and the JSON messages exchanged over the WebSocket.

pub mod auth;
pub mod bundle;
pub mod device;
pub mod envelope;
pub mod messages;
pub mod mojang;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

/// Protocol identifier, also used as a domain-separation prefix in every signed or derived value.
pub const PROTO: &str = "2b2t-relay/1";

pub const DEVICE_ID_LEN: usize = 16;
pub const MESSAGE_ID_LEN: usize = 16;
pub const NONCE_LEN: usize = 32;

/// Device id: 16 random bytes.
pub type DeviceId = [u8; DEVICE_ID_LEN];
/// Message id: 16 random bytes.
pub type MessageId = [u8; MESSAGE_ID_LEN];
/// Minecraft account UUID as raw bytes.
pub type Uuid = [u8; 16];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("invalid base64")]
    Base64,
    #[error("invalid length for {0}")]
    Length(&'static str),
    #[error("invalid uuid")]
    Uuid,
    #[error("invalid username")]
    Username,
    #[error("bad signature: {0}")]
    Signature(&'static str),
    #[error("invalid bundle: {0}")]
    Bundle(&'static str),
    #[error("invalid envelope: {0}")]
    Envelope(&'static str),
    #[error("decryption failed")]
    Decrypt,
    #[error("invalid plaintext: {0}")]
    Plaintext(&'static str),
    #[error("invalid key: {0}")]
    Key(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

/// base64url without padding, the encoding for every binary value in the JSON protocol.
pub fn b64(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn unb64(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| Error::Base64)
}

/// Decodes base64url into a fixed-size array.
pub fn unb64_fixed<const N: usize>(s: &str, what: &'static str) -> Result<[u8; N]> {
    let v = unb64(s)?;
    v.try_into().map_err(|_| Error::Length(what))
}

/// Parses a UUID with or without dashes.
pub fn parse_uuid(s: &str) -> Result<Uuid> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    // ASCII hex only: anything else must fail here, not while slicing below.
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Uuid);
    }
    if s.contains('-') {
        // Only the canonical 8-4-4-4-12 grouping is accepted.
        let groups: Vec<usize> = s.split('-').map(str::len).collect();
        if groups != [8, 4, 4, 4, 12] {
            return Err(Error::Uuid);
        }
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| Error::Uuid)?;
    }
    Ok(out)
}

/// Formats a UUID lower-case with dashes.
pub fn format_uuid(u: &Uuid) -> String {
    let h: String = u.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Formats a UUID without dashes, as Mojang's session API expects.
pub fn format_uuid_plain(u: &Uuid) -> String {
    u.iter().map(|b| format!("{b:02x}")).collect()
}

/// Minecraft usernames: 3–16 characters, letters, digits and underscore.
pub fn is_valid_username(name: &str) -> bool {
    (3..=16).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Makes message text safe to show in a chat line or terminal (PROTOCOL.md 6.3): line breaks and
/// tabs become spaces; other control characters, Minecraft's `§` formatting marker, Unicode line
/// separators and bidirectional overrides are removed. Without this a sender could fake extra
/// chat lines or recolour text. Clients apply it to every received message and before sending.
pub fn clean_text(text: &str) -> String {
    text.chars()
        .filter_map(|c| match c {
            '\n' | '\r' | '\t' => Some(' '),
            c if c.is_control() => None,
            '\u{a7}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => None,
            c => Some(c),
        })
        .collect()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

/// Fills a buffer from the operating system's secure random generator.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    use rand_core::RngCore;
    let mut out = [0u8; N];
    rand_core::OsRng.fill_bytes(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_roundtrip() {
        let s = "069a79f4-44e9-4726-a5be-fca90e38aaf5";
        let u = parse_uuid(s).unwrap();
        assert_eq!(format_uuid(&u), s);
        assert_eq!(parse_uuid("069a79f444e94726a5befca90e38aaf5").unwrap(), u);
        assert_eq!(format_uuid_plain(&u), "069a79f444e94726a5befca90e38aaf5");
        assert!(parse_uuid("069a79f4-44e94726-a5be-fca90e38aaf5").is_err());
        assert!(parse_uuid("zz9a79f444e94726a5befca90e38aaf5").is_err());
        // 32 bytes that are not 32 characters used to panic while slicing.
        assert!(parse_uuid("\u{e9}69a79f444e94726a5befca90e38aaf").is_err());
        assert!(parse_uuid("+69a79f444e94726a5befca90e38aaf5").is_err());
    }

    #[test]
    fn text_is_cleaned() {
        assert_eq!(clean_text("pearl me pls \u{2709}"), "pearl me pls \u{2709}");
        assert_eq!(
            clean_text("hi\n<Notch> \u{a7}cfake\u{1b}[2J\u{202e}\u{2028}x\ty"),
            "hi <Notch> cfake[2Jx y"
        );
    }

    #[test]
    fn usernames() {
        assert!(is_valid_username("Notch"));
        assert!(is_valid_username("2b2t_fan"));
        assert!(!is_valid_username("ab"));
        assert!(!is_valid_username("has space"));
        assert!(!is_valid_username("seventeen_chars__"));
    }

    #[test]
    fn b64_is_unpadded_and_strict() {
        assert_eq!(b64(b"a"), "YQ");
        assert!(unb64("YQ==").is_err());
        assert!(unb64("+/").is_err());
    }
}
