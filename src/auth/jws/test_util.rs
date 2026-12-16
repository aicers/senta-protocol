//! Signing helpers for tests that build JWS documents.
//!
//! These helpers are public with both `auth` and `test-util` enabled.
//! Elsewhere, under `auth` alone, the crate signs only with an endpoint's
//! own identity key: its certificate, which
//! [`endpoint_certificate`](crate::auth::tls::endpoint_certificate)
//! self-signs with the endpoint's Ed25519 key and
//! [`endpoint_ml_dsa_87_certificate`](crate::auth::tls::endpoint_ml_dsa_87_certificate)
//! with its ML-DSA-87 key, and its `senta-evidence` statements, which
//! [`sign_evidence`](crate::auth::evidence::sign_evidence) signs with the
//! same key. Keys come from a fixed seed, so the same seed always gives the
//! same key; there is no random key.
//!
//! The ML-DSA-87 signer uses the FIPS 204 deterministic variant of
//! pure ML-DSA with an empty context.

use std::fmt;

use ed25519_dalek::{Signer, SigningKey};

#[cfg(feature = "test-util")]
use super::jwk::ML_DSA_87_PUBLIC_KEY_LEN;
use super::{Algorithm, Jwk, PublicKey, Typ, b64};

/// An Ed25519 signing key for tests, made from a 32-byte seed.
pub struct TestKey {
    signing_key: SigningKey,
}

impl TestKey {
    /// Makes the key for `seed`; the same seed always makes the same key.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(seed),
        }
    }

    /// Returns the public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_verifying_key(self.signing_key.verifying_key())
    }

    /// Returns the 32 raw bytes of the public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Returns the public key as a JWK.
    #[must_use]
    pub fn jwk(&self) -> Jwk {
        Jwk::from(self.public_key())
    }

    /// Signs `payload` as a compact JWS with the header
    /// `{"alg":"EdDSA","typ":<typ>,"kid":<kid>}`.
    #[must_use]
    pub fn sign(&self, typ: Typ, kid: &str, payload: &[u8]) -> String {
        let header = header(Algorithm::EdDsa, typ, kid);
        self.sign_raw(header.as_bytes(), payload)
    }

    /// Signs a compact JWS made of `header` and `payload` exactly as given,
    /// whatever they hold, for building documents that must be rejected.
    #[must_use]
    pub fn sign_raw(&self, header: &[u8], payload: &[u8]) -> String {
        let signing_input = signing_input(header, payload);
        let signature = self.signing_key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", b64::encode(&signature.to_bytes()))
    }
}

impl fmt::Debug for TestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestKey")
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

/// A deterministic ML-DSA-87 signing key for tests.
#[cfg(feature = "test-util")]
pub struct MlDsa87TestKey {
    signing_key: ml_dsa::SigningKey<ml_dsa::MlDsa87>,
    public_key: PublicKey,
}

#[cfg(feature = "test-util")]
impl MlDsa87TestKey {
    /// Creates the same key every time from a secret 32-byte seed.
    ///
    /// # Panics
    ///
    /// Panics if AWS-LC cannot import the generated public key.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signing_key = ml_dsa::SigningKey::from_seed(seed.into());
        let bytes: [u8; ML_DSA_87_PUBLIC_KEY_LEN] = signing_key.as_ref().encode().into();
        let public_key = PublicKey::from_ml_dsa_87_bytes(&bytes)
            .expect("the generated ML-DSA-87 public key has a valid encoding");
        Self {
            signing_key,
            public_key,
        }
    }

    /// Returns the public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.public_key.clone()
    }

    /// Returns the public key as an AKP JWK.
    #[must_use]
    pub fn jwk(&self) -> Jwk {
        Jwk::from(self.public_key())
    }

    /// Signs the payload as a compact JWS with the `ML-DSA-87` algorithm.
    #[must_use]
    pub fn sign(&self, typ: Typ, kid: &str, payload: &[u8]) -> String {
        let header = header(Algorithm::MlDsa87, typ, kid);
        self.sign_raw(header.as_bytes(), payload)
    }

    /// Signs a compact JWS using the exact header and payload bytes.
    #[must_use]
    pub fn sign_raw(&self, header: &[u8], payload: &[u8]) -> String {
        let signing_input = signing_input(header, payload);
        let signature = self.signing_key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", b64::encode(&signature.encode()))
    }
}

#[cfg(feature = "test-util")]
impl fmt::Debug for MlDsa87TestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa87TestKey").finish_non_exhaustive()
    }
}

fn header(algorithm: Algorithm, typ: Typ, kid: &str) -> String {
    format!(
        r#"{{"alg":"{}","typ":{},"kid":{}}}"#,
        algorithm.as_str(),
        json_string(typ.as_str()),
        json_string(kid),
    )
}

fn signing_input(header: &[u8], payload: &[u8]) -> String {
    format!("{}.{}", b64::encode(header), b64::encode(payload))
}

fn json_string(text: &str) -> String {
    serde_json::to_string(text).expect("serializing a string to JSON cannot fail")
}
