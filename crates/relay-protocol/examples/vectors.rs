//! Prints cross-language test vectors as JSON: `cargo run -p relay-protocol --example vectors`.
//! Other implementations (the Java client) must reproduce or open these exactly.

use relay_protocol::auth::{device_fingerprint, mc_hex_digest, server_id};
use relay_protocol::bundle::Bundle;
use relay_protocol::device::{DeviceKeys, StoredDeviceKeys};
use relay_protocol::envelope::{seal, Party, Plaintext};
use relay_protocol::mojang::PlayerCertificate;
use relay_protocol::{b64, format_uuid};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::RsaPrivateKey;
use serde_json::json;
use sha1::{Digest, Sha1};

fn keys(seed: u8) -> DeviceKeys {
    DeviceKeys::from_stored(&StoredDeviceKeys {
        v: 1,
        device: b64(&[seed; 16]),
        sig_secret: b64(&[seed.wrapping_add(1); 32]),
        dh_secret: b64(&[seed.wrapping_add(2); 32]),
    })
    .unwrap()
}

fn device_json(k: &DeviceKeys) -> serde_json::Value {
    let s = k.to_stored();
    json!({"device": s.device, "sig_secret": s.sig_secret, "dh_secret": s.dh_secret,
           "ik_sig": b64(&k.ik_sig_public()), "ik_dh": b64(&k.ik_dh_public())})
}

fn main() {
    let mut rng = rand_core::OsRng;
    let sender_uuid = [0x11u8; 16];
    let recipient_uuid = [0x22u8; 16];
    let (sender, recipient) = (keys(1), keys(50));

    // Login proofs.
    let nonce = [7u8; 32];
    let fp = device_fingerprint(&sender.ik_sig_public());
    let hex: Vec<_> = ["Notch", "jeb_", "simon"]
        .iter()
        .map(|s| json!({"input": s, "expected": mc_hex_digest(&Sha1::digest(s.as_bytes()).into())}))
        .collect();

    // A fake Mojang key and a player certificate it issued for the sender.
    let mojang = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let profile = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let profile_der = profile
        .to_public_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec();
    let expires: i64 = 1_800_000_000_000;
    let mut signed = Vec::new();
    signed.extend_from_slice(&sender_uuid);
    signed.extend_from_slice(&expires.to_be_bytes());
    signed.extend_from_slice(&profile_der);
    let cert_sig = rsa::pkcs1v15::SigningKey::<Sha1>::new(mojang.clone())
        .sign_with_rng(&mut rng, &signed)
        .to_vec();
    let cert = PlayerCertificate {
        private_key: profile.clone(),
        public_key_der: profile_der.clone(),
        expires_ms: expires,
        signature_v2: cert_sig.clone(),
    };
    let created: i64 = 1_766_000_000_000;
    let unverified = Bundle::create(&sender, &sender_uuid, created, None).unwrap();
    let verified = Bundle::create(&sender, &sender_uuid, created, Some(&cert)).unwrap();

    // An envelope from sender to recipient.
    let id = [9u8; 16];
    let text = "pearl me pls \u{2709}";
    let pt = Plaintext {
        timestamp_ms: created,
        message_id: id,
        to: recipient_uuid,
        text: text.into(),
    }
    .encode()
    .unwrap();
    let party = Party {
        uuid: recipient_uuid,
        device: recipient.device,
        ik_dh: recipient.ik_dh_public(),
    };
    let env = seal(&sender, &sender_uuid, &[party], &id, &pt).unwrap();

    let out = json!({
        "mc_hex": hex,
        "server_id": {"host": "Relay.MUSHECK.dev", "nonce": b64(&nonce), "fingerprint": b64(&fp),
                      "expected": server_id("relay.musheck.dev", &nonce, &fp)},
        "sender_uuid": format_uuid(&sender_uuid),
        "recipient_uuid": format_uuid(&recipient_uuid),
        "sender": device_json(&sender),
        "recipient": device_json(&recipient),
        "mojang_public_key": b64(mojang.to_public_key().to_public_key_der().unwrap().as_bytes()),
        "profile_private_key": b64(profile.to_pkcs8_der().unwrap().as_bytes()),
        "profile_public_key": b64(&profile_der),
        "cert_expires": expires,
        "cert_signature": b64(&cert_sig),
        "created": created,
        "bundle_unverified": unverified,
        "bundle_verified": verified,
        "message_id": b64(&id),
        "plaintext": b64(&pt),
        "text": text,
        "envelope": b64(&env.encode()),
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
