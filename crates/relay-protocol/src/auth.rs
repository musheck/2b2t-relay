//! Login proof: the `serverId` a client passes to Mojang's session server (PROTOCOL.md 3.1).

use sha1::{Digest, Sha1};
use sha2::Sha256;

use crate::PROTO;

/// Java's `new BigInteger(digest).toString(16)`, which Minecraft uses for server ids.
pub fn mc_hex_digest(digest: &[u8; 20]) -> String {
    let negative = digest[0] & 0x80 != 0;
    let mut bytes = *digest;
    if negative {
        // Two's complement negation to get the magnitude.
        let mut carry = true;
        for b in bytes.iter_mut().rev() {
            *b = !*b;
            if carry {
                let (v, overflow) = b.overflowing_add(1);
                *b = v;
                carry = overflow;
            }
        }
    }
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let trimmed = hex.trim_start_matches('0');
    let trimmed = if trimmed.is_empty() { "0" } else { trimmed };
    if negative {
        format!("-{trimmed}")
    } else {
        trimmed.to_string()
    }
}

/// SHA-256 of a device's Ed25519 public key.
pub fn device_fingerprint(ik_sig_public: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(ik_sig_public).into()
}

/// `serverId = mcHexDigest(SHA-1(PROTO || 0 || "auth" || 0 || host || 0 || nonce || fp))`.
///
/// `host` must be the hostname the client connected to. It is lower-cased here so both sides
/// agree regardless of how the user typed it.
pub fn server_id(host: &str, nonce: &[u8; 32], fingerprint: &[u8; 32]) -> String {
    let mut h = Sha1::new();
    h.update(PROTO.as_bytes());
    h.update([0u8]);
    h.update(b"auth");
    h.update([0u8]);
    h.update(host.to_ascii_lowercase().as_bytes());
    h.update([0u8]);
    h.update(nonce);
    h.update(fingerprint);
    mc_hex_digest(&h.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha1(s: &str) -> [u8; 20] {
        Sha1::digest(s.as_bytes()).into()
    }

    #[test]
    fn known_minecraft_vectors() {
        // Well-known test vectors for Minecraft's hex digest.
        assert_eq!(
            mc_hex_digest(&sha1("Notch")),
            "4ed1f46bbe04bc756bcb17c0c7ce3e4632f06a48"
        );
        assert_eq!(
            mc_hex_digest(&sha1("jeb_")),
            "-7c9d5b0044c130109a5d7b5fb5c317c02b4e28c1"
        );
        assert_eq!(
            mc_hex_digest(&sha1("simon")),
            "88e16a1019277b15d58faf0541e11910eb756f6"
        );
    }

    #[test]
    fn server_id_depends_on_every_input() {
        let n = [1u8; 32];
        let f = [2u8; 32];
        let base = server_id("relay.example.com", &n, &f);
        assert_eq!(base, server_id("Relay.Example.COM", &n, &f));
        assert_ne!(base, server_id("other.example.com", &n, &f));
        assert_ne!(base, server_id("relay.example.com", &[3u8; 32], &f));
        assert_ne!(base, server_id("relay.example.com", &n, &[3u8; 32]));
    }
}
