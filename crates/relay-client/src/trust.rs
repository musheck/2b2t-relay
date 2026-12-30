//! Key pinning (PROTOCOL.md 6.4): decides which of a player's devices we will encrypt to and
//! accept messages from.
//!
//! The relay is not trusted here. It can invent devices for any account, but it cannot forge a
//! Mojang-verified one, so only verified devices are used automatically. An unverified device
//! is used only after the user trusted that exact device by hand.

use std::collections::{BTreeMap, BTreeSet};

use relay_protocol::bundle::{Bundle, ParsedBundle, Trust};
use relay_protocol::mojang::MojangKeys;
use relay_protocol::{b64, format_uuid, sha256};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Pins {
    /// File format version (2). Version 1 files are read and upgraded.
    #[serde(default)]
    pub v: u32,
    /// uuid → pinned account
    #[serde(default)]
    pub accounts: BTreeMap<String, PinnedAccount>,
    /// lower-case name → uuid it belonged to when we last saw it
    #[serde(default)]
    pub names: BTreeMap<String, String>,
    /// Devices we already told the user about in this session, so notes are not repeated.
    #[serde(skip)]
    noted: BTreeSet<String>,
}

/// Bundles older than this are ignored: an active device re-signs its bundle at every login,
/// so an old one means a device that was revoked or abandoned (a relay could keep serving it).
pub const MAX_BUNDLE_AGE_MS: i64 = 31 * 86_400_000;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedAccount {
    /// Last name Mojang confirmed for this account.
    #[serde(default)]
    pub name: String,
    /// b64(device) → what we know about it.
    #[serde(default)]
    pub devices: BTreeMap<String, PinnedDevice>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "PinRepr")]
pub struct PinnedDevice {
    /// b64(ik_sig): the device's signing key when we first saw it.
    pub sig: String,
    /// The user trusted this device by hand (or it is this very device). Only this makes an
    /// unverified device usable.
    pub manual: bool,
}

/// Version 1 stored just the signing key. Those pins were given automatically ("trust on first
/// use"), so they are read as not manual: an unverified device has to be trusted again.
#[derive(Deserialize)]
#[serde(untagged)]
enum PinRepr {
    V1(String),
    V2 {
        sig: String,
        #[serde(default)]
        manual: bool,
    },
}

impl From<PinRepr> for PinnedDevice {
    fn from(r: PinRepr) -> Self {
        match r {
            PinRepr::V1(sig) => Self { sig, manual: false },
            PinRepr::V2 { sig, manual } => Self { sig, manual },
        }
    }
}

/// Result of checking one device of a player.
#[derive(Clone, Debug)]
pub struct DeviceDecision {
    pub bundle: ParsedBundle,
    pub trust: Trust,
    /// Use this device (encrypt to it / accept its messages).
    pub accepted: bool,
    /// Why a device is not used, or that it is new.
    pub note: Option<String>,
    /// The note has not been shown in this session yet (so it is shown once, not per message).
    pub fresh: bool,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TrustError {
    #[error("no device starts with {0:?}")]
    NoMatch(String),
    #[error("{0:?} matches more than one device; give more characters")]
    Ambiguous(String),
}

fn valid_bundles(uuid: &[u8; 16], bundles: &[Bundle], now_ms: i64) -> Vec<ParsedBundle> {
    bundles
        .iter()
        .filter_map(|b| b.parse().ok())
        .filter(|p| &p.uuid == uuid)
        .filter(|p| now_ms.saturating_sub(p.created) <= MAX_BUNDLE_AGE_MS)
        .collect()
}

impl Pins {
    /// Records this client's own device, so it never needs approval on its own account.
    pub fn pin_own(&mut self, uuid: &[u8; 16], device: &[u8; 16], ik_sig: &[u8; 32]) {
        self.v = 2;
        self.accounts
            .entry(format_uuid(uuid))
            .or_default()
            .devices
            .insert(
                b64(device),
                PinnedDevice {
                    sig: b64(ik_sig),
                    manual: true,
                },
            );
    }

    /// Evaluates a player's devices as returned by the relay. `mojang` must hold Mojang's real
    /// keys; without them nothing can be verified, so callers must not call this at all.
    ///
    /// - Devices with a broken self-signature or Mojang block, or a stale bundle, are dropped.
    /// - A pinned device whose signing key changed is rejected.
    /// - A Mojang-verified device is accepted and remembered.
    /// - An unverified device is accepted only if the user trusted that device by hand.
    ///
    /// There is no trust on first use: the relay can make up an unverified device for anyone,
    /// including for our own account.
    pub fn evaluate(
        &mut self,
        uuid: &[u8; 16],
        bundles: &[Bundle],
        mojang: &MojangKeys,
        now_ms: i64,
    ) -> Vec<DeviceDecision> {
        self.v = 2;
        let key = format_uuid(uuid);
        let parsed: Vec<(ParsedBundle, Trust)> = valid_bundles(uuid, bundles, now_ms)
            .into_iter()
            .filter_map(|p| p.trust(mojang).ok().map(|t| (p, t)))
            .collect();
        let acc = self.accounts.entry(key.clone()).or_default();
        let known_before = !acc.devices.is_empty();
        let mut out = Vec::with_capacity(parsed.len());
        for (bundle, trust) in parsed {
            let dev = b64(&bundle.device);
            let sig = b64(&bundle.ik_sig);
            let pinned = acc.devices.get(&dev).cloned();
            let (accepted, note) = match (&pinned, trust) {
                (Some(p), _) if p.sig != sig => (false, Some("device key changed".to_string())),
                (Some(_), Trust::Verified) => (true, None),
                (None, Trust::Verified) => {
                    acc.devices
                        .insert(dev.clone(), PinnedDevice { sig, manual: false });
                    (
                        true,
                        known_before.then(|| "new verified device".to_string()),
                    )
                }
                (Some(p), Trust::Unverified) if p.manual => (true, None),
                (_, Trust::Unverified) => (
                    false,
                    Some("not Mojang-verified, so it is not used (see /trust)".to_string()),
                ),
            };
            let fresh = note.is_some() && self.noted.insert(format!("{key}/{dev}"));
            out.push(DeviceDecision {
                bundle,
                trust,
                accepted,
                note,
                fresh,
            });
        }
        out
    }

    /// Trusts one specific device of a player by hand (after the user compared safety numbers).
    /// `device` is the device id or the start of it, as shown in the device list. Returns the
    /// full id of the device that is now trusted.
    pub fn trust_device(
        &mut self,
        uuid: &[u8; 16],
        bundles: &[Bundle],
        device: &str,
        now_ms: i64,
    ) -> Result<String, TrustError> {
        let mut matches: Vec<ParsedBundle> = valid_bundles(uuid, bundles, now_ms)
            .into_iter()
            .filter(|p| !device.is_empty() && b64(&p.device).starts_with(device))
            .collect();
        match matches.len() {
            0 => return Err(TrustError::NoMatch(device.to_string())),
            1 => {}
            _ => return Err(TrustError::Ambiguous(device.to_string())),
        }
        let p = matches.remove(0);
        let dev = b64(&p.device);
        self.accounts
            .entry(format_uuid(uuid))
            .or_default()
            .devices
            .insert(
                dev.clone(),
                PinnedDevice {
                    sig: b64(&p.ik_sig),
                    manual: true,
                },
            );
        Ok(dev)
    }

    /// Takes back every trust the user gave by hand for this account. Returns how many.
    pub fn untrust(&mut self, uuid: &[u8; 16]) -> usize {
        let Some(acc) = self.accounts.get_mut(&format_uuid(uuid)) else {
            return 0;
        };
        let before = acc.devices.len();
        acc.devices.retain(|_, d| !d.manual);
        before - acc.devices.len()
    }

    /// The Mojang-confirmed name we last saw for an account.
    pub fn name_of(&self, uuid: &str) -> Option<String> {
        self.accounts
            .get(uuid)
            .map(|a| a.name.clone())
            .filter(|n| !n.is_empty())
    }

    /// Records a Mojang-confirmed name → uuid mapping. Returns a warning for the user if the
    /// name used to belong to another account: their next message to that name would otherwise
    /// silently go to someone new.
    pub fn note_name(&mut self, name: &str, uuid: &[u8; 16]) -> Option<String> {
        let u = format_uuid(uuid);
        self.accounts.entry(u.clone()).or_default().name = name.to_string();
        match self.names.insert(name.to_ascii_lowercase(), u.clone()) {
            Some(old) if old != u => {
                // The old account has another name now; forget the stale one.
                if let Some(a) = self.accounts.get_mut(&old) {
                    a.name.clear();
                }
                Some(format!(
                    "the name {name} now belongs to a different Minecraft account than before \
                     ({u}, was {old}). Messages to {name} go to the new owner."
                ))
            }
            _ => None,
        }
    }
}

/// Safety number for `/verify`. Each side is hashed separately together with its account, so a
/// relay cannot make two different views look the same by putting one key on both sides.
/// Returns None when either side has no keys: there is nothing to compare then.
///
/// `mine` and `theirs` are signing keys (`ik_sig`) in any order; duplicates are ignored. Both
/// players get the same number when they see the same devices for both accounts.
pub fn safety_number(
    my_uuid: &[u8; 16],
    mine: &[[u8; 32]],
    their_uuid: &[u8; 16],
    theirs: &[[u8; 32]],
) -> Option<String> {
    if mine.is_empty() || theirs.is_empty() {
        return None;
    }
    let side = |uuid: &[u8; 16], keys: &[[u8; 32]]| {
        let set: BTreeSet<[u8; 32]> = keys.iter().copied().collect();
        let mut data = b"2b2t-relay/1 safety number".to_vec();
        data.extend_from_slice(uuid);
        for k in set {
            data.extend_from_slice(&k);
        }
        sha256(&data)
    };
    let (a, b) = (side(my_uuid, mine), side(their_uuid, theirs));
    let (lo, hi) = if my_uuid <= their_uuid {
        (a, b)
    } else {
        (b, a)
    };
    let h = sha256(&[lo, hi].concat());
    Some(
        h[..20]
            .chunks(4)
            .map(|c| c.iter().map(|b| format!("{b:02x}")).collect::<String>())
            .collect::<Vec<_>>()
            .join(" "),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use relay_protocol::bundle::testing::fake_mojang_and_cert;
    use relay_protocol::device::DeviceKeys;

    const FAR: i64 = 4_000_000_000_000;

    #[test]
    fn unverified_devices_are_never_trusted_automatically() {
        let uuid = [5u8; 16];
        let (mk, cert) = fake_mojang_and_cert(&uuid, FAR);
        let k1 = DeviceKeys::generate();
        let b1 = Bundle::create(&k1, &uuid, 0, None).unwrap();
        let mut pins = Pins::default();

        // First contact with an unverified device: not used, and the user is told once.
        let d = pins.evaluate(&uuid, std::slice::from_ref(&b1), &mk, 0);
        assert!(!d[0].accepted && d[0].note.is_some() && d[0].fresh);
        let d = pins.evaluate(&uuid, std::slice::from_ref(&b1), &mk, 0);
        assert!(!d[0].accepted && !d[0].fresh, "told only once");

        // After the user trusts that exact device it is used.
        let id = b64(&k1.device);
        assert_eq!(
            pins.trust_device(&uuid, std::slice::from_ref(&b1), &id[..6], 0),
            Ok(id.clone())
        );
        assert!(pins.evaluate(&uuid, std::slice::from_ref(&b1), &mk, 0)[0].accepted);

        // A second unverified device (could be the relay's) is still held back.
        let k2 = DeviceKeys::generate();
        let b2 = Bundle::create(&k2, &uuid, 0, None).unwrap();
        let d = pins.evaluate(&uuid, &[b1.clone(), b2], &mk, 0);
        assert!(d[0].accepted && !d[1].accepted);

        // Same device id with a different signing key is rejected, verified or not.
        let mut forged_keys = DeviceKeys::generate();
        forged_keys.device = k1.device;
        let forged = Bundle::create(&forged_keys, &uuid, 0, Some(&cert)).unwrap();
        assert!(!pins.evaluate(&uuid, &[forged], &mk, 0)[0].accepted);

        // Taking trust back.
        assert_eq!(pins.untrust(&uuid), 1);
        assert!(!pins.evaluate(&uuid, &[b1], &mk, 0)[0].accepted);
    }

    #[test]
    fn verified_devices_are_used_and_remembered() {
        let uuid = [5u8; 16];
        let (mk, cert) = fake_mojang_and_cert(&uuid, FAR);
        let (k1, k2) = (DeviceKeys::generate(), DeviceKeys::generate());
        let b1 = Bundle::create(&k1, &uuid, 0, Some(&cert)).unwrap();
        let b2 = Bundle::create(&k2, &uuid, 0, Some(&cert)).unwrap();
        let mut pins = Pins::default();
        let d = pins.evaluate(&uuid, std::slice::from_ref(&b1), &mk, 0);
        assert!(d[0].accepted && d[0].note.is_none());
        let d = pins.evaluate(&uuid, &[b1, b2], &mk, 0);
        assert!(d.iter().all(|d| d.accepted));
        assert_eq!(d[1].note.as_deref(), Some("new verified device"));
        assert!(!pins.accounts[&format_uuid(&uuid)].devices[&b64(&k2.device)].manual);

        // A certificate from someone who is not Mojang does not count.
        let (_, other_cert) = fake_mojang_and_cert(&uuid, FAR);
        let k3 = DeviceKeys::generate();
        let b3 = Bundle::create(&k3, &uuid, 0, Some(&other_cert)).unwrap();
        assert!(pins.evaluate(&uuid, &[b3], &mk, 0).is_empty());
    }

    #[test]
    fn own_device_is_pinned_and_trust_needs_one_exact_device() {
        let uuid = [5u8; 16];
        let (mk, _) = fake_mojang_and_cert(&uuid, FAR);
        let me = DeviceKeys::generate();
        let mine = Bundle::create(&me, &uuid, 0, None).unwrap();
        let fake = Bundle::create(&DeviceKeys::generate(), &uuid, 0, None).unwrap();
        let mut pins = Pins::default();
        pins.pin_own(&uuid, &me.device, &me.ik_sig_public());
        // The relay lists a made-up "other device" of our own account next to the real one.
        let d = pins.evaluate(&uuid, &[mine.clone(), fake.clone()], &mk, 0);
        assert!(d[0].accepted && d[0].note.is_none());
        assert!(!d[1].accepted);

        assert_eq!(
            pins.trust_device(&uuid, &[mine.clone(), fake.clone()], "", 0),
            Err(TrustError::NoMatch(String::new()))
        );
        assert!(pins.trust_device(&uuid, &[mine, fake], "!", 0).is_err());
    }

    #[test]
    fn version_1_pins_lose_automatic_trust() {
        let uuid = [5u8; 16];
        let (mk, _) = fake_mojang_and_cert(&uuid, FAR);
        let k = DeviceKeys::generate();
        let b = Bundle::create(&k, &uuid, 0, None).unwrap();
        let v1 = serde_json::json!({
            "accounts": { format_uuid(&uuid): {
                "name": "Steve", "ever_verified": false,
                "devices": { b64(&k.device): b64(&k.ik_sig_public()) } } },
            "names": { "steve": format_uuid(&uuid) }
        });
        let mut pins: Pins = serde_json::from_value(v1).unwrap();
        assert!(!pins.evaluate(&uuid, &[b], &mk, 0)[0].accepted);
        // Written back in the new format, and readable again.
        let again: Pins = serde_json::from_slice(&serde_json::to_vec(&pins).unwrap()).unwrap();
        assert_eq!(again.v, 2);
        assert_eq!(again.accounts, pins.accounts);
    }

    #[test]
    fn stale_bundles_are_ignored() {
        let uuid = [5u8; 16];
        let (mk, cert) = fake_mojang_and_cert(&uuid, FAR);
        let k = DeviceKeys::generate();
        let b = Bundle::create(&k, &uuid, 0, Some(&cert)).unwrap();
        let mut pins = Pins::default();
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
        assert_eq!(p.name_of(&format_uuid(&[1; 16])), None);
        assert_eq!(p.name_of(&format_uuid(&[2; 16])).as_deref(), Some("STEVE"));
    }

    #[test]
    fn safety_number_binds_keys_to_accounts() {
        let (alice, bob) = ([1u8; 16], [2u8; 16]);
        let (a, b, x) = ([1u8; 32], [2u8; 32], [9u8; 32]);
        let n = safety_number(&alice, &[a], &bob, &[b]).unwrap();
        // Both players compute the same number, in any key order.
        assert_eq!(safety_number(&bob, &[b], &alice, &[a]).unwrap(), n);
        assert_eq!(
            safety_number(&alice, &[a, x], &bob, &[b]),
            safety_number(&alice, &[x, a, a], &bob, &[b])
        );
        assert_eq!(n.split(' ').count(), 5);
        // A relay in the middle shows each player its own key X as the other one's device.
        // The old number hashed all keys in one list, so both sides matched.
        assert_ne!(
            safety_number(&alice, &[a], &bob, &[x]),
            safety_number(&bob, &[b], &alice, &[x])
        );
        // The same key moved to the other account gives a different number.
        assert_ne!(
            safety_number(&alice, &[a, x], &bob, &[b]),
            safety_number(&alice, &[a], &bob, &[b, x])
        );
        // Nothing to compare: no number (this used to be the hash of nothing, on both sides).
        assert_eq!(safety_number(&alice, &[], &bob, &[]), None);
        assert_eq!(safety_number(&alice, &[a], &bob, &[]), None);
    }
}

#[cfg(test)]
mod vector {
    /// The Java clients must compute the same number (PinsTest.safetyNumberVector).
    #[test]
    fn safety_number_vector() {
        let n = super::safety_number(&[1; 16], &[[1; 32], [3; 32]], &[2; 16], &[[2; 32]]).unwrap();
        assert_eq!(n, "6ec36040 a19bd84d 77d011a9 51676594 67f6afa1");
    }
}
