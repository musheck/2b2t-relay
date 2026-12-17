//! Mojang player certificates (profile keys) and their verification (PROTOCOL.md 4.2).

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::signature::Verifier;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::Deserialize;
use sha1::Sha1;

use crate::{Error, Result, Uuid};

/// Mojang's keys that sign player certificates (`playerCertificateKeys`).
#[derive(Clone, Default)]
pub struct MojangKeys {
    keys: Vec<RsaPublicKey>,
}

#[derive(Deserialize)]
struct PublicKeysResponse {
    #[serde(rename = "playerCertificateKeys", default)]
    player_certificate_keys: Vec<PublicKeyEntry>,
}

#[derive(Deserialize)]
struct PublicKeyEntry {
    #[serde(rename = "publicKey")]
    public_key: String,
}

impl MojangKeys {
    pub fn from_keys(keys: Vec<RsaPublicKey>) -> Self {
        Self { keys }
    }

    /// Parses the JSON from `GET https://api.minecraftservices.com/publickeys`.
    pub fn from_publickeys_json(json: &str) -> Result<Self> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let parsed: PublicKeysResponse =
            serde_json::from_str(json).map_err(|_| Error::Key("publickeys json"))?;
        let mut keys = Vec::new();
        for entry in parsed.player_certificate_keys {
            let der = STANDARD
                .decode(entry.public_key.trim())
                .map_err(|_| Error::Base64)?;
            keys.push(
                RsaPublicKey::from_public_key_der(&der).map_err(|_| Error::Key("mojang key"))?,
            );
        }
        if keys.is_empty() {
            return Err(Error::Key("no playerCertificateKeys"));
        }
        Ok(Self { keys })
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Checks Mojang's `publicKeySignatureV2` over `uuid || expires || profile key DER`.
    pub fn verify_certificate(
        &self,
        uuid: &Uuid,
        expires_ms: i64,
        profile_key_der: &[u8],
        sig: &[u8],
    ) -> bool {
        let mut data = Vec::with_capacity(24 + profile_key_der.len());
        data.extend_from_slice(uuid);
        data.extend_from_slice(&expires_ms.to_be_bytes());
        data.extend_from_slice(profile_key_der);
        let Ok(signature) = rsa::pkcs1v15::Signature::try_from(sig) else {
            return false;
        };
        self.keys.iter().any(|k| {
            rsa::pkcs1v15::VerifyingKey::<Sha1>::new(k.clone())
                .verify(&data, &signature)
                .is_ok()
        })
    }
}

/// A player certificate as returned by `POST https://api.minecraftservices.com/player/certificates`,
/// already decoded. Only clients hold one (it contains the profile private key).
pub struct PlayerCertificate {
    pub private_key: RsaPrivateKey,
    /// DER SubjectPublicKeyInfo of the profile public key.
    pub public_key_der: Vec<u8>,
    pub expires_ms: i64,
    pub signature_v2: Vec<u8>,
}

#[derive(Deserialize)]
struct CertificatesResponse {
    #[serde(rename = "keyPair")]
    key_pair: KeyPair,
    #[serde(rename = "publicKeySignatureV2")]
    public_key_signature_v2: String,
    #[serde(rename = "expiresAt")]
    expires_at: String,
}

#[derive(Deserialize)]
struct KeyPair {
    #[serde(rename = "privateKey")]
    private_key: String,
    #[serde(rename = "publicKey")]
    public_key: String,
}

impl PlayerCertificate {
    /// Parses Mojang's certificates response. Mojang labels the PEM blocks "RSA PRIVATE KEY" /
    /// "RSA PUBLIC KEY" but the contents are PKCS#8 / SubjectPublicKeyInfo, so the labels are ignored.
    pub fn from_certificates_json(json: &str) -> Result<Self> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let r: CertificatesResponse =
            serde_json::from_str(json).map_err(|_| Error::Key("certificates json"))?;
        let priv_der = pem_body(&r.key_pair.private_key)?;
        let private_key = RsaPrivateKey::from_pkcs8_der(&priv_der)
            .or_else(|_| RsaPrivateKey::from_pkcs1_der(&priv_der))
            .map_err(|_| Error::Key("profile private key"))?;
        let public_key_der = pem_body(&r.key_pair.public_key)?;
        RsaPublicKey::from_public_key_der(&public_key_der)
            .map_err(|_| Error::Key("profile public key"))?;
        let signature_v2 = STANDARD
            .decode(r.public_key_signature_v2.trim())
            .map_err(|_| Error::Base64)?;
        let expires_ms = parse_rfc3339_ms(&r.expires_at).ok_or(Error::Key("expiresAt"))?;
        Ok(Self {
            private_key,
            public_key_der,
            expires_ms,
            signature_v2,
        })
    }
}

fn pem_body(pem: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("-----"))
        .collect();
    STANDARD.decode(body).map_err(|_| Error::Base64)
}

/// Parses `YYYY-MM-DDTHH:MM:SS[.fraction]Z` (UTC only, as Mojang returns it) to Unix milliseconds,
/// truncating to whole milliseconds like Java's `Instant.toEpochMilli()`.
pub fn parse_rfc3339_ms(s: &str) -> Option<i64> {
    let s = s.strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-');
    let (y, mo, da): (i64, i64, i64) = (
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
    );
    if d.next().is_some() || !(1..=12).contains(&mo) || !(1..=31).contains(&da) {
        return None;
    }
    let (hms, frac) = match time.split_once('.') {
        Some((a, b)) => (a, b),
        None => (time, ""),
    };
    let mut t = hms.split(':');
    let (h, mi, se): (i64, i64, i64) = (
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
    );
    if t.next().is_some() || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ms: i64 = format!("{:0<3}", &frac[..frac.len().min(3)]).parse().ok()?;
    // Days from civil date (Howard Hinnant's algorithm).
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + da - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(((days * 86400 + h * 3600 + mi * 60 + se) * 1000) + ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339() {
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_ms("2026-12-17T20:27:46.123456Z"),
            Some(1797539266123)
        );
        assert_eq!(
            parse_rfc3339_ms("2000-02-29T12:00:00.5Z"),
            Some(951825600500)
        );
        assert_eq!(parse_rfc3339_ms("2026-12-17T20:27:46+01:00"), None);
    }
}
