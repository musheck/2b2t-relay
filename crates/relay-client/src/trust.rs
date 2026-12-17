//! Key pinning (PROTOCOL.md 6.4): decides which of a player's devices we will encrypt to and
//! how much to trust a message's sender.

use std::collections::BTreeMap;

use relay_protocol::bundle::{Bundle, ParsedBundle, Trust};
use relay_protocol::mojang::MojangKeys;
use relay_protocol::{b64, format_uuid};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Pins {
    /// uuid → pinned account
    pub accounts: BTreeMap<String, PinnedAccount>,
    /// lower-case name → uuid it belonged to when we last saw it
    pub names: BTreeMap<String, String>,
}

/// Bundles older than this are ignored: an active device re-signs its bundle at every login,
/// so an old one means a device that was revoked or abandoned (a relay could keep serving it).
pub const MAX_BUNDLE_AGE_MS: i64 = 31 * 86_400_000;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PinnedAccount {
    /// Last name Mojang confirmed for this account.
    #[serde(default)]
    pub name: String,
    /// Ever seen a Mojang-verified device for this account.
    pub ever_verified: bool,
    /// b64(device) → b64(ik_sig) of devices the user trusts.
    pub devices: BTreeMap<String, String>,
}

/// Result of checking one device of a player.
#[derive(Clone, Debug)]
pub struct DeviceDecision {
    pub bundle: ParsedBundle,
    pub trust: Trust,
    /// Use this device (encrypt to it / accept its messages without a warning).
    pub accepted: bool,
    /// Why a device was not accepted, or a notice about a newly accepted one.
    pub note: Option<String>,
}

impl Pins {
    /// Evaluates a player's devices as returned by the relay.
    ///
    /// - Devices with a broken Mojang block are dropped.
    /// - A verified device is accepted and pinned.
    /// - An unverified device is accepted only if already pinned, or on first contact with an
    ///   account that has never shown a verified device (trust on first use).
    /// - A pinned device whose signing key changed is rejected.
    pub fn evaluate(
        &mut self,
        uuid: &[u8; 16],
        bundles: &[Bundle],
        mojang: &MojangKeys,
        now_ms: i64,
    ) -> Vec<DeviceDecision> {
        let key = format_uuid(uuid);
        let first_contact = self.accounts.get(&key).is_none_or(|a| a.devices.is_empty());
        let parsed: Vec<(ParsedBundle, Trust)> = bundles
            .iter()
            .filter_map(|b| b.parse().ok())
            .filter(|p| &p.uuid == uuid)
            .filter(|p| now_ms - p.created <= MAX_BUNDLE_AGE_MS)
            .filter_map(|p| p.trust(mojang).ok().map(|t| (p, t)))
            .collect();
        let acc = self.accounts.entry(key).or_default();
        if parsed.iter().any(|(_, t)| *t == Trust::Verified) {
            acc.ever_verified = true;
        }
        let tofu = first_contact && !acc.ever_verified;
        parsed
            .into_iter()
            .map(|(bundle, trust)| {
                let dev = b64(&bundle.device);
                let sig = b64(&bundle.ik_sig);
                let (accepted, note) = match (acc.devices.get(&dev), trust) {
                    (Some(pinned), _) if *pinned != sig => {
                        (false, Some("device key changed".to_string()))
                    }
                    (Some(_), _) => (true, None),
                    (None, Trust::Verified) => (
                        true,
                        (!first_contact).then(|| "new verified device".to_string()),
                    ),
                    (None, Trust::Unverified) if tofu => (
                        true,
                        Some("unverified device (trusted on first use)".to_string()),
                    ),
                    (None, Trust::Unverified) => (
                        false,
                        Some("new unverified device: run /trust to accept it".to_string()),
                    ),
                };
                if accepted {
                    acc.devices.insert(dev, sig);
                }
                DeviceDecision {
                    bundle,
                    trust,
                    accepted,
                    note,
                }
            })
            .collect()
    }

    /// Explicitly trusts every current device of a player (after the user compared safety numbers).
    pub fn trust_all(
        &mut self,
        uuid: &[u8; 16],
        bundles: &[Bundle],
        mojang: &MojangKeys,
        now_ms: i64,
    ) {
        let acc = self.accounts.entry(format_uuid(uuid)).or_default();
        for p in bundles
            .iter()
            .filter_map(|b| b.parse().ok())
            .filter(|p| &p.uuid == uuid && now_ms - p.created <= MAX_BUNDLE_AGE_MS)
            .filter(|p| p.trust(mojang).is_ok())
        {
            acc.devices.insert(b64(&p.device), b64(&p.ik_sig));
        }
    }

    /// Records a name → uuid mapping. Returns a warning if the name used to belong to someone else.
    /// The Mojang-confirmed name we last saw for an account.
    pub fn name_of(&self, uuid: &str) -> Option<String> {
        self.accounts
            .get(uuid)
            .map(|a| a.name.clone())
            .filter(|n| !n.is_empty())
    }

    /// Records a Mojang-confirmed name → uuid mapping. Returns a warning if the name used to
    /// belong to someone else.
    pub fn note_name(&mut self, name: &str, uuid: &[u8; 16]) -> Option<String> {
        let u = format_uuid(uuid);
        self.accounts.entry(u.clone()).or_default().name = name.to_string();
        match self.names.insert(name.to_ascii_lowercase(), u.clone()) {
            Some(old) if old != u => Some(format!(
                "the name {name} now belongs to a different account ({u}, was {old})"
            )),
            _ => None,
        }
    }
}

/// Safety number for `/verify`: SHA-256 over both accounts' sorted signing keys.
pub fn safety_number(mine: &[[u8; 32]], theirs: &[[u8; 32]]) -> String {
    use relay_protocol::sha256;
    let mut all: Vec<[u8; 32]> = mine.iter().chain(theirs.iter()).copied().collect();
    all.sort();
    let mut data = Vec::new();
    for k in all {
        data.extend_from_slice(&k);
    }
    let h = sha256(&data);
    h[..20]
        .chunks(4)
        .map(|c| c.iter().map(|b| format!("{b:02x}")).collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use relay_protocol::device::DeviceKeys;

    #[test]
    fn tofu_then_pin() {
        let uuid = [5u8; 16];
        let k1 = DeviceKeys::generate();
        let b1 = Bundle::create(&k1, &uuid, 0, None).unwrap();
        let mut pins = Pins::default();
        let mk = MojangKeys::default();

        // First contact, never verified: trusted on first use.
        let d = pins.evaluate(&uuid, std::slice::from_ref(&b1), &mk, 0);
        assert!(d[0].accepted);

        // A second unverified device appearing later is held back (could be injected by the relay).
        let k2 = DeviceKeys::generate();
        let b2 = Bundle::create(&k2, &uuid, 0, None).unwrap();
        let d = pins.evaluate(&uuid, &[b1.clone(), b2.clone()], &mk, 0);
        assert!(d[0].accepted && !d[1].accepted);

        // After explicit trust it is accepted.
        pins.trust_all(&uuid, &[b1.clone(), b2.clone()], &mk, 0);
        assert!(pins
            .evaluate(&uuid, &[b1.clone(), b2], &mk, 0)
            .iter()
            .all(|d| d.accepted));

        // Same device id with a different signing key is rejected.
        let mut forged_keys = DeviceKeys::generate();
        forged_keys.device = k1.device;
        let forged = Bundle::create(&forged_keys, &uuid, 0, None).unwrap();
        assert!(!pins.evaluate(&uuid, &[forged], &mk, 0)[0].accepted);
    }

    #[test]
    fn stale_bundles_are_ignored() {
        let uuid = [5u8; 16];
        let k = DeviceKeys::generate();
        let b = Bundle::create(&k, &uuid, 0, None).unwrap();
        let mut pins = Pins::default();
        let mk = MojangKeys::default();
        assert_eq!(
            pins.evaluate(&uuid, std::slice::from_ref(&b), &mk, 1).len(),
            1
        );
        assert!(pins
            .evaluate(&uuid, std::slice::from_ref(&b), &mk, MAX_BUNDLE_AGE_MS + 1)
            .is_empty());
    }

    #[test]
    fn name_reuse_warns() {
        let mut p = Pins::default();
        assert!(p.note_name("Steve", &[1; 16]).is_none());
        assert!(p.note_name("steve", &[1; 16]).is_none());
        assert!(p.note_name("STEVE", &[2; 16]).is_some());
    }

    #[test]
    fn safety_number_is_symmetric() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(safety_number(&[a], &[b]), safety_number(&[b], &[a]));
        assert_eq!(safety_number(&[a], &[b]).split(' ').count(), 5);
    }
}
