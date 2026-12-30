//! End-to-end encrypted envelopes (PROTOCOL.md section 6).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::device::DeviceKeys;
use crate::{random_bytes, DeviceId, Error, MessageId, Result, Uuid, PROTO};

pub const ENVELOPE_VERSION: u8 = 1;
pub const MAX_ENTRIES: usize = 32;
pub const MAX_ENVELOPE_BYTES: usize = 16 * 1024;
pub const MAX_TEXT_BYTES: usize = 1024;
pub const PLAINTEXT_VERSION: u8 = 1;
pub const TYPE_TEXT: u8 = 1;
const TAG_LEN: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub recipient_device: DeviceId,
    pub eph: [u8; 32],
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub sender_device: DeviceId,
    pub entries: Vec<Entry>,
}

impl Envelope {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![ENVELOPE_VERSION];
        out.extend_from_slice(&self.sender_device);
        out.push(self.entries.len() as u8);
        for e in &self.entries {
            out.extend_from_slice(&e.recipient_device);
            out.extend_from_slice(&e.eph);
            out.extend_from_slice(&(e.ciphertext.len() as u16).to_be_bytes());
            out.extend_from_slice(&e.ciphertext);
        }
        out
    }

    /// Parses an envelope strictly: no trailing bytes, no duplicate recipients.
    /// The relay server uses this to learn which devices to deliver to.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_ENVELOPE_BYTES {
            return Err(Error::Envelope("too large"));
        }
        let mut r = Reader { data, pos: 0 };
        if r.u8()? != ENVELOPE_VERSION {
            return Err(Error::Envelope("unsupported version"));
        }
        let sender_device: DeviceId = r.array()?;
        let n = r.u8()? as usize;
        if n == 0 || n > MAX_ENTRIES {
            return Err(Error::Envelope("entry count"));
        }
        let mut entries: Vec<Entry> = Vec::with_capacity(n);
        for _ in 0..n {
            let recipient_device: DeviceId = r.array()?;
            let eph: [u8; 32] = r.array()?;
            let len = u16::from_be_bytes(r.array()?) as usize;
            if len < TAG_LEN {
                return Err(Error::Envelope("ciphertext too short"));
            }
            let ciphertext = r.take(len)?.to_vec();
            if entries
                .iter()
                .any(|e| e.recipient_device == recipient_device)
            {
                return Err(Error::Envelope("duplicate recipient"));
            }
            entries.push(Entry {
                recipient_device,
                eph,
                ciphertext,
            });
        }
        if r.pos != data.len() {
            return Err(Error::Envelope("trailing bytes"));
        }
        Ok(Self {
            sender_device,
            entries,
        })
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(Error::Envelope("truncated"))?;
        let s = self
            .data
            .get(self.pos..end)
            .ok_or(Error::Envelope("truncated"))?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }
}

/// Who is on each end of one entry.
#[derive(Clone, Copy, Debug)]
pub struct Party {
    pub uuid: Uuid,
    pub device: DeviceId,
    pub ik_dh: [u8; 32],
}

fn entry_key(
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    eph: &[u8; 32],
    sender: &Party,
    recipient: &Party,
) -> Key {
    let mut salt = Vec::with_capacity(96);
    salt.extend_from_slice(eph);
    salt.extend_from_slice(&sender.ik_dh);
    salt.extend_from_slice(&recipient.ik_dh);
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(dh1);
    ikm[32..].copy_from_slice(dh2);
    let mut info = Vec::with_capacity(PROTO.len() + 5 + 64);
    info.extend_from_slice(PROTO.as_bytes());
    info.push(0);
    info.extend_from_slice(b"msg");
    info.push(0);
    info.extend_from_slice(&sender.uuid);
    info.extend_from_slice(&sender.device);
    info.extend_from_slice(&recipient.uuid);
    info.extend_from_slice(&recipient.device);
    let mut okm = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), &ikm)
        .expand(&info, &mut okm)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    Key::from(okm)
}

fn dh(secret: &StaticSecret, public: &[u8; 32]) -> Result<[u8; 32]> {
    let shared = secret.diffie_hellman(&PublicKey::from(*public));
    if !shared.was_contributory() {
        return Err(Error::Key("non-contributory X25519 result"));
    }
    Ok(shared.to_bytes())
}

/// Encrypts `plaintext` once per recipient device.
pub fn seal(
    sender_keys: &DeviceKeys,
    sender_uuid: &Uuid,
    recipients: &[Party],
    message_id: &MessageId,
    plaintext: &[u8],
) -> Result<Envelope> {
    if recipients.is_empty() || recipients.len() > MAX_ENTRIES {
        return Err(Error::Envelope("entry count"));
    }
    let sender = Party {
        uuid: *sender_uuid,
        device: sender_keys.device,
        ik_dh: sender_keys.ik_dh_public(),
    };
    let mut entries = Vec::with_capacity(recipients.len());
    for r in recipients {
        let eph_secret = StaticSecret::from(random_bytes::<32>());
        let eph = PublicKey::from(&eph_secret).to_bytes();
        let dh1 = dh(&eph_secret, &r.ik_dh)?;
        let dh2 = dh(&sender_keys.dh, &r.ik_dh)?;
        let key = entry_key(&dh1, &dh2, &eph, &sender, r);
        let ciphertext = ChaCha20Poly1305::new(&key)
            .encrypt(
                &Nonce::default(),
                Payload {
                    msg: plaintext,
                    aad: message_id,
                },
            )
            .map_err(|_| Error::Envelope("encrypt"))?;
        entries.push(Entry {
            recipient_device: r.device,
            eph,
            ciphertext,
        });
    }
    let env = Envelope {
        sender_device: sender_keys.device,
        entries,
    };
    if env.encode().len() > MAX_ENVELOPE_BYTES {
        return Err(Error::Envelope("too large"));
    }
    Ok(env)
}

/// Finds this device's entry and decrypts it. `sender` must come from the sender's bundle,
/// looked up by the uuid and device the relay reported.
pub fn open(
    env: &Envelope,
    my_keys: &DeviceKeys,
    my_uuid: &Uuid,
    sender: &Party,
    message_id: &MessageId,
) -> Result<Vec<u8>> {
    if env.sender_device != sender.device {
        return Err(Error::Envelope("sender device mismatch"));
    }
    let entry = env
        .entries
        .iter()
        .find(|e| e.recipient_device == my_keys.device)
        .ok_or(Error::Envelope("no entry for this device"))?;
    let me = Party {
        uuid: *my_uuid,
        device: my_keys.device,
        ik_dh: my_keys.ik_dh_public(),
    };
    let dh1 = dh(&my_keys.dh, &entry.eph)?;
    let dh2 = dh(&my_keys.dh, &sender.ik_dh)?;
    let key = entry_key(&dh1, &dh2, &entry.eph, sender, &me);
    ChaCha20Poly1305::new(&key)
        .decrypt(
            &Nonce::default(),
            Payload {
                msg: &entry.ciphertext,
                aad: message_id,
            },
        )
        .map_err(|_| Error::Decrypt)
}

/// Decrypted message contents (PROTOCOL.md 6.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plaintext {
    pub timestamp_ms: i64,
    pub message_id: MessageId,
    /// The account the message is for. Lets the sender's other devices know who it went to
    /// without trusting the relay's `to` field.
    pub to: Uuid,
    pub text: String,
}

const PLAINTEXT_HEADER: usize = 1 + 1 + 8 + 16 + 16;

impl Plaintext {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.text.len() > MAX_TEXT_BYTES {
            return Err(Error::Plaintext("text too long"));
        }
        let mut out = vec![PLAINTEXT_VERSION, TYPE_TEXT];
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out.extend_from_slice(&self.message_id);
        out.extend_from_slice(&self.to);
        out.extend_from_slice(self.text.as_bytes());
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < PLAINTEXT_HEADER {
            return Err(Error::Plaintext("too short"));
        }
        if data[0] != PLAINTEXT_VERSION {
            return Err(Error::Plaintext("unsupported version"));
        }
        if data[1] != TYPE_TEXT {
            return Err(Error::Plaintext("unsupported type"));
        }
        let timestamp_ms = i64::from_be_bytes(data[2..10].try_into().expect("8 bytes"));
        let message_id: MessageId = data[10..26].try_into().expect("16 bytes");
        let to: Uuid = data[26..42].try_into().expect("16 bytes");
        let text_bytes = &data[PLAINTEXT_HEADER..];
        if text_bytes.len() > MAX_TEXT_BYTES {
            return Err(Error::Plaintext("text too long"));
        }
        let text = crate::clean_text(
            std::str::from_utf8(text_bytes).map_err(|_| Error::Plaintext("not UTF-8"))?,
        );
        Ok(Self {
            timestamp_ms,
            message_id,
            to,
            text,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn party(keys: &DeviceKeys, uuid: Uuid) -> Party {
        Party {
            uuid,
            device: keys.device,
            ik_dh: keys.ik_dh_public(),
        }
    }

    #[test]
    fn seal_open_roundtrip_multi_device() {
        let (alice, alice2, bob1, bob2) = (
            DeviceKeys::generate(),
            DeviceKeys::generate(),
            DeviceKeys::generate(),
            DeviceKeys::generate(),
        );
        let (ua, ub) = ([1u8; 16], [2u8; 16]);
        let id: MessageId = random_bytes();
        let pt = Plaintext {
            timestamp_ms: 42,
            message_id: id,
            to: ub,
            text: "pearl me pls".into(),
        }
        .encode()
        .unwrap();
        let env = seal(
            &alice,
            &ua,
            &[party(&bob1, ub), party(&bob2, ub), party(&alice2, ua)],
            &id,
            &pt,
        )
        .unwrap();
        let wire = env.encode();
        let parsed = Envelope::parse(&wire).unwrap();
        assert_eq!(parsed, env);
        let sender = party(&alice, ua);
        for (k, u) in [(&bob1, ub), (&bob2, ub), (&alice2, ua)] {
            let out = open(&parsed, k, &u, &sender, &id).unwrap();
            assert_eq!(Plaintext::decode(&out).unwrap().text, "pearl me pls");
        }
    }

    #[test]
    fn open_rejects_wrong_sender_id_or_tamper() {
        let (alice, bob, mallory) = (
            DeviceKeys::generate(),
            DeviceKeys::generate(),
            DeviceKeys::generate(),
        );
        let (ua, ub) = ([1u8; 16], [2u8; 16]);
        let id: MessageId = random_bytes();
        let env = seal(&alice, &ua, &[party(&bob, ub)], &id, b"hi").unwrap();

        // Claimed sender with a different key (relay lying about who sent it).
        let fake_sender = Party {
            uuid: ua,
            device: alice.device,
            ik_dh: mallory.ik_dh_public(),
        };
        assert_eq!(
            open(&env, &bob, &ub, &fake_sender, &id).unwrap_err(),
            Error::Decrypt
        );
        // Claimed sender uuid differs (keys bound to uuids through HKDF info).
        let wrong_uuid = Party {
            uuid: [3u8; 16],
            ..party(&alice, ua)
        };
        assert_eq!(
            open(&env, &bob, &ub, &wrong_uuid, &id).unwrap_err(),
            Error::Decrypt
        );
        // Message id swapped by the relay.
        assert_eq!(
            open(&env, &bob, &ub, &party(&alice, ua), &random_bytes()).unwrap_err(),
            Error::Decrypt
        );
        // Flipped ciphertext bit.
        let mut t = env.clone();
        t.entries[0].ciphertext[0] ^= 1;
        assert_eq!(
            open(&t, &bob, &ub, &party(&alice, ua), &id).unwrap_err(),
            Error::Decrypt
        );
        // Not a recipient.
        assert!(open(&env, &mallory, &ub, &party(&alice, ua), &id).is_err());
    }

    #[test]
    fn parse_is_strict() {
        let (alice, bob) = (DeviceKeys::generate(), DeviceKeys::generate());
        let id: MessageId = random_bytes();
        let wire = seal(&alice, &[1; 16], &[party(&bob, [2; 16])], &id, b"x")
            .unwrap()
            .encode();
        let mut trailing = wire.clone();
        trailing.push(0);
        assert!(Envelope::parse(&trailing).is_err());
        assert!(Envelope::parse(&wire[..wire.len() - 1]).is_err());
        let mut dup = wire.clone();
        dup[17] = 2; // claim two entries
        dup.extend_from_slice(&wire[18..]);
        assert_eq!(
            Envelope::parse(&dup).unwrap_err(),
            Error::Envelope("duplicate recipient")
        );
        assert!(Envelope::parse(&[2]).is_err());
    }

    #[test]
    fn low_order_point_rejected() {
        let alice = DeviceKeys::generate();
        let bad = Party {
            uuid: [2; 16],
            device: [0; 16],
            ik_dh: [0u8; 32],
        };
        assert!(seal(&alice, &[1; 16], &[bad], &random_bytes(), b"x").is_err());
    }

    #[test]
    fn plaintext_limits() {
        let long = Plaintext {
            timestamp_ms: 0,
            message_id: [0; 16],
            to: [0; 16],
            text: "a".repeat(MAX_TEXT_BYTES + 1),
        };
        assert!(long.encode().is_err());
        assert!(Plaintext::decode(&[1, 1, 0]).is_err());
        let mut bad_utf8 = Plaintext {
            timestamp_ms: 0,
            message_id: [0; 16],
            to: [0; 16],
            text: String::new(),
        }
        .encode()
        .unwrap();
        bad_utf8.push(0xff);
        assert!(Plaintext::decode(&bad_utf8).is_err());
    }
}
