//! Device key bundles (PROTOCOL.md section 4).

use ed25519_dalek::{Signature, Signer, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding, Verifier};
use rsa::RsaPublicKey;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::device::DeviceKeys;
use crate::mojang::{MojangKeys, PlayerCertificate};
use crate::{
    b64, format_uuid, parse_uuid, unb64, unb64_fixed, DeviceId, Error, Result, Uuid, PROTO,
};

/// Bundle as it appears in JSON.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Bundle {
    pub v: u8,
    pub uuid: String,
    pub device: String,
    pub ik_sig: String,
    pub ik_dh: String,
    pub created: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mojang: Option<MojangBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<String>,
    #[serde(rename = "self")]
    pub self_sig: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MojangBlock {
    pub key: String,
    pub expires: i64,
    pub sig: String,
}

/// Decoded Mojang block: (profile key DER, expires, Mojang signature, binding signature).
type MojangParts = (Vec<u8>, i64, Vec<u8>, Vec<u8>);

/// A bundle whose fields have been decoded and whose self-signature has been checked.
#[derive(Clone, Debug)]
pub struct ParsedBundle {
    pub uuid: Uuid,
    pub device: DeviceId,
    pub ik_sig: [u8; 32],
    pub ik_dh: [u8; 32],
    pub created: i64,
    mojang: Option<MojangParts>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// Signed with the account's Mojang profile key, which Mojang certified.
    Verified,
    /// No Mojang block. Usable, but only trust-on-first-use applies.
    Unverified,
}

/// `PROTO || 0 || "bundle" || 0 || uuid || device || ik_sig || ik_dh || created`.
pub fn binding_bytes(
    uuid: &Uuid,
    device: &DeviceId,
    ik_sig: &[u8; 32],
    ik_dh: &[u8; 32],
    created: i64,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(PROTO.len() + 8 + 16 + 16 + 64 + 8);
    v.extend_from_slice(PROTO.as_bytes());
    v.push(0);
    v.extend_from_slice(b"bundle");
    v.push(0);
    v.extend_from_slice(uuid);
    v.extend_from_slice(device);
    v.extend_from_slice(ik_sig);
    v.extend_from_slice(ik_dh);
    v.extend_from_slice(&created.to_be_bytes());
    v
}

impl Bundle {
    /// Builds and signs a fresh bundle. Pass the player certificate when available so the bundle
    /// is Mojang-verified.
    pub fn create(
        keys: &DeviceKeys,
        uuid: &Uuid,
        created_ms: i64,
        cert: Option<&PlayerCertificate>,
    ) -> Result<Self> {
        let ik_sig = keys.ik_sig_public();
        let ik_dh = keys.ik_dh_public();
        let data = binding_bytes(uuid, &keys.device, &ik_sig, &ik_dh, created_ms);
        let self_sig = keys.sig.sign(&data).to_bytes();
        let (mojang, binding) = match cert {
            Some(c) => {
                let signer = rsa::pkcs1v15::SigningKey::<Sha256>::new(c.private_key.clone());
                // Randomized signing applies RSA blinding against timing attacks.
                let sig = signer
                    .try_sign_with_rng(&mut rand_core::OsRng, &data)
                    .map_err(|_| Error::Key("binding sign"))?;
                (
                    Some(MojangBlock {
                        key: b64(&c.public_key_der),
                        expires: c.expires_ms,
                        sig: b64(&c.signature_v2),
                    }),
                    Some(b64(&sig.to_vec())),
                )
            }
            None => (None, None),
        };
        Ok(Self {
            v: 1,
            uuid: format_uuid(uuid),
            device: b64(&keys.device),
            ik_sig: b64(&ik_sig),
            ik_dh: b64(&ik_dh),
            created: created_ms,
            mojang,
            binding,
            self_sig: b64(&self_sig),
        })
    }

    /// Decodes all fields and checks the Ed25519 self-signature. Does not check the Mojang part.
    pub fn parse(&self) -> Result<ParsedBundle> {
        if self.v != 1 {
            return Err(Error::Bundle("unsupported version"));
        }
        let uuid = parse_uuid(&self.uuid)?;
        let device: DeviceId = unb64_fixed(&self.device, "device")?;
        let ik_sig: [u8; 32] = unb64_fixed(&self.ik_sig, "ik_sig")?;
        let ik_dh: [u8; 32] = unb64_fixed(&self.ik_dh, "ik_dh")?;
        let self_sig: [u8; 64] = unb64_fixed(&self.self_sig, "self")?;
        let data = binding_bytes(&uuid, &device, &ik_sig, &ik_dh, self.created);
        let vk = VerifyingKey::from_bytes(&ik_sig).map_err(|_| Error::Key("ik_sig"))?;
        vk.verify_strict(&data, &Signature::from_bytes(&self_sig))
            .map_err(|_| Error::Signature("self"))?;
        // Reject low-order / all-zero X25519 keys up front.
        if ik_dh == [0u8; 32] {
            return Err(Error::Key("ik_dh"));
        }
        let mojang = match (&self.mojang, &self.binding) {
            (None, None) => None,
            (Some(m), Some(b)) => Some((unb64(&m.key)?, m.expires, unb64(&m.sig)?, unb64(b)?)),
            _ => return Err(Error::Bundle("mojang and binding must be present together")),
        };
        Ok(ParsedBundle {
            uuid,
            device,
            ik_sig,
            ik_dh,
            created: self.created,
            mojang,
        })
    }
}

impl ParsedBundle {
    /// Full verification (PROTOCOL.md 4.3). Returns `Unverified` for bundles without a Mojang
    /// block, and an error for a Mojang block that does not check out.
    pub fn trust(&self, mojang_keys: &MojangKeys) -> Result<Trust> {
        let Some((key_der, expires, mojang_sig, binding)) = &self.mojang else {
            return Ok(Trust::Unverified);
        };
        if !mojang_keys.verify_certificate(&self.uuid, *expires, key_der, mojang_sig) {
            return Err(Error::Signature("mojang certificate"));
        }
        if self.created > *expires {
            return Err(Error::Bundle("created after certificate expiry"));
        }
        let profile_key =
            RsaPublicKey::from_public_key_der(key_der).map_err(|_| Error::Key("profile key"))?;
        let sig = rsa::pkcs1v15::Signature::try_from(binding.as_slice())
            .map_err(|_| Error::Signature("binding"))?;
        let data = binding_bytes(
            &self.uuid,
            &self.device,
            &self.ik_sig,
            &self.ik_dh,
            self.created,
        );
        rsa::pkcs1v15::VerifyingKey::<Sha256>::new(profile_key)
            .verify(&data, &sig)
            .map_err(|_| Error::Signature("binding"))?;
        Ok(Trust::Verified)
    }

    pub fn has_mojang(&self) -> bool {
        self.mojang.is_some()
    }
}

/// Helpers for tests in this and other crates (feature `test-util`).
#[cfg(any(test, feature = "test-util"))]
pub mod testing {
    use super::*;
    use rsa::pkcs8::EncodePublicKey;
    use rsa::signature::RandomizedSigner;
    use rsa::signature::SignatureEncoding;
    use rsa::RsaPrivateKey;

    /// A fake "Mojang" and a player certificate it issued, for tests.
    pub fn fake_mojang_and_cert(uuid: &Uuid, expires_ms: i64) -> (MojangKeys, PlayerCertificate) {
        let mut rng = rand_core::OsRng;
        let mojang_priv = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let profile_priv = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let profile_der = profile_priv
            .to_public_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes()
            .to_vec();
        let mut data = Vec::new();
        data.extend_from_slice(uuid);
        data.extend_from_slice(&expires_ms.to_be_bytes());
        data.extend_from_slice(&profile_der);
        let signer = rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new(mojang_priv.clone());
        let sig = signer.sign_with_rng(&mut rng, &data).to_vec();
        (
            MojangKeys::from_keys(vec![mojang_priv.to_public_key()]),
            PlayerCertificate {
                private_key: profile_priv,
                public_key_der: profile_der,
                expires_ms,
                signature_v2: sig,
            },
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    pub use super::testing::fake_mojang_and_cert;
    use super::*;

    #[test]
    fn unverified_bundle_roundtrip() {
        let keys = DeviceKeys::generate();
        let uuid = [7u8; 16];
        let b = Bundle::create(&keys, &uuid, 1_000, None).unwrap();
        let json = serde_json::to_string(&b).unwrap();
        let back: Bundle = serde_json::from_str(&json).unwrap();
        let p = back.parse().unwrap();
        assert_eq!(p.trust(&MojangKeys::default()).unwrap(), Trust::Unverified);
        assert_eq!(p.ik_dh, keys.ik_dh_public());
    }

    #[test]
    fn tampered_bundle_rejected() {
        let keys = DeviceKeys::generate();
        let mut b = Bundle::create(&keys, &[7u8; 16], 1_000, None).unwrap();
        b.ik_dh = b64(&DeviceKeys::generate().ik_dh_public());
        assert_eq!(b.parse().unwrap_err(), Error::Signature("self"));
        let mut b = Bundle::create(&keys, &[7u8; 16], 1_000, None).unwrap();
        b.uuid = format_uuid(&[8u8; 16]);
        assert!(b.parse().is_err());
    }

    #[test]
    fn mojang_verified_bundle() {
        let uuid = [9u8; 16];
        let (mk, cert) = fake_mojang_and_cert(&uuid, 10_000);
        let keys = DeviceKeys::generate();
        let b = Bundle::create(&keys, &uuid, 5_000, Some(&cert)).unwrap();
        assert_eq!(b.parse().unwrap().trust(&mk).unwrap(), Trust::Verified);

        // Certificate for another account cannot vouch for this one.
        let b2 = Bundle::create(&keys, &[1u8; 16], 5_000, Some(&cert)).unwrap();
        assert!(b2.parse().unwrap().trust(&mk).is_err());

        // Created after the certificate expired.
        let b3 = Bundle::create(&keys, &uuid, 20_000, Some(&cert)).unwrap();
        assert!(b3.parse().unwrap().trust(&mk).is_err());

        // Unknown Mojang key.
        let (other_mk, _) = fake_mojang_and_cert(&uuid, 10_000);
        assert!(b.parse().unwrap().trust(&other_mk).is_err());

        // Mojang block stripped: still valid, but only unverified.
        let mut b4 = b.clone();
        b4.mojang = None;
        b4.binding = None;
        assert_eq!(b4.parse().unwrap().trust(&mk).unwrap(), Trust::Unverified);
    }
}
