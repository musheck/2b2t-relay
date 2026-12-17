//! A client's own device keys (PROTOCOL.md section 4). Never sent anywhere except the public halves.

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use x25519_dalek::StaticSecret;

use crate::{b64, random_bytes, unb64_fixed, DeviceId, Result};

pub struct DeviceKeys {
    pub device: DeviceId,
    pub sig: SigningKey,
    pub dh: StaticSecret,
}

/// On-disk form. Clients must store this file readable only by the user.
#[derive(Serialize, Deserialize)]
pub struct StoredDeviceKeys {
    pub v: u8,
    pub device: String,
    pub sig_secret: String,
    pub dh_secret: String,
}

impl DeviceKeys {
    pub fn generate() -> Self {
        Self {
            device: random_bytes(),
            sig: SigningKey::from_bytes(&random_bytes()),
            dh: StaticSecret::from(random_bytes::<32>()),
        }
    }

    pub fn ik_sig_public(&self) -> [u8; 32] {
        self.sig.verifying_key().to_bytes()
    }

    pub fn ik_dh_public(&self) -> [u8; 32] {
        x25519_dalek::PublicKey::from(&self.dh).to_bytes()
    }

    pub fn to_stored(&self) -> StoredDeviceKeys {
        StoredDeviceKeys {
            v: 1,
            device: b64(&self.device),
            sig_secret: b64(&self.sig.to_bytes()),
            dh_secret: b64(&self.dh.to_bytes()),
        }
    }

    pub fn from_stored(s: &StoredDeviceKeys) -> Result<Self> {
        Ok(Self {
            device: unb64_fixed(&s.device, "device")?,
            sig: SigningKey::from_bytes(&unb64_fixed(&s.sig_secret, "sig_secret")?),
            dh: StaticSecret::from(unb64_fixed::<32>(&s.dh_secret, "dh_secret")?),
        })
    }
}
