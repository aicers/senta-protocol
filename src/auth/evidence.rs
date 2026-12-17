//! Signing evidence, shell handshake and shell closure documents with
//! the endpoint's own identity key.
//!
//! An endpoint states what evidence it collected — its size, its hashes,
//! how it was collected — in a `senta-evidence` document signed with the
//! key of its TLS certificate, so that whoever holds the endpoint's
//! SubjectPublicKeyInfo hash can check the statement with
//! [`verify_evidence`](super::documents::verify_evidence). The same key also
//! signs shell handshake and closure documents.
//!
//! [`EndpointKey`] is that key, derived from the same 32-byte seed and in
//! the same way as the certificate's: Ed25519 by `ed25519-dalek`, ML-DSA-87
//! by FIPS 204 from the seed through `aws-lc-rs`. So a statement signed
//! with the key of a seed verifies against the SPKI hash of the certificate
//! of that seed.

use std::fmt;

use aws_lc_rs::signature::{KeyPair as _, ML_DSA_87_SIGNING, PqdsaKeyPair};
use ed25519_dalek::{Signer as _, SigningKey};

use super::documents::{EvidenceContent, ShellCloseContent, ShellOpenContent};
use super::jws::{Algorithm, PublicKey, Typ, b64};

/// The prefix of the kid an evidence statement is signed under, before the
/// endpoint id.
const AGENT_KID_PREFIX: &str = "agent-";
/// The version of the kid an evidence statement is signed under.
const AGENT_KID_SUFFIX: &str = ":1";

/// An endpoint's own identity signing key, the key of its TLS certificate.
///
/// It holds the private key, so its `Debug` shows nothing of it.
pub struct EndpointKey(Inner);

enum Inner {
    Ed25519(SigningKey),
    MlDsa87 {
        key: PqdsaKeyPair,
        public_key: PublicKey,
    },
}

/// The ML-DSA-87 key could not be derived from the seed.
///
/// It carries nothing of the seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("deriving the ML-DSA-87 endpoint key from its seed")]
pub struct EndpointKeyError;

impl EndpointKey {
    /// Returns the Ed25519 key of `seed`, the key
    /// [`endpoint_certificate`](super::tls::endpoint_certificate) certifies
    /// for the same seed.
    #[must_use]
    pub fn ed25519(seed: &[u8; 32]) -> Self {
        Self(Inner::Ed25519(SigningKey::from_bytes(seed)))
    }

    /// Returns the ML-DSA-87 key FIPS 204 derives from `seed`, the key
    /// [`endpoint_ml_dsa_87_certificate`](super::tls::endpoint_ml_dsa_87_certificate)
    /// certifies for the same seed.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointKeyError`] if `aws-lc-rs` cannot derive the key or
    /// its public key does not read back.
    pub fn ml_dsa_87(seed: &[u8; 32]) -> Result<Self, EndpointKeyError> {
        let key =
            PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed).map_err(|_| EndpointKeyError)?;
        let bytes = key
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| EndpointKeyError)?;
        let public_key = PublicKey::from_ml_dsa_87_bytes(bytes).map_err(|_| EndpointKeyError)?;
        Ok(Self(Inner::MlDsa87 { key, public_key }))
    }

    /// Returns the public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        match &self.0 {
            Inner::Ed25519(key) => PublicKey::from_verifying_key(key.verifying_key()),
            Inner::MlDsa87 { public_key, .. } => public_key.clone(),
        }
    }

    /// Returns the JWS algorithm the key signs with: `EdDSA` or
    /// `ML-DSA-87`.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        match &self.0 {
            Inner::Ed25519(_) => Algorithm::EdDsa,
            Inner::MlDsa87 { .. } => Algorithm::MlDsa87,
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignEvidenceError> {
        match &self.0 {
            Inner::Ed25519(key) => Ok(key.sign(message).to_bytes().to_vec()),
            Inner::MlDsa87 { key, .. } => {
                let mut signature = vec![0; ML_DSA_87_SIGNING.signature_len()];
                let len = key
                    .sign(message, &mut signature)
                    .map_err(|_| SignEvidenceError::Signing)?;
                signature.truncate(len);
                Ok(signature)
            }
        }
    }
}

impl fmt::Debug for EndpointKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EndpointKey(<redacted>)")
    }
}

/// Why signing an endpoint key document failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SignEvidenceError {
    /// The content's `endpoint_key` is not the signing key's public key.
    #[error("the statement's endpoint_key is not the signing key")]
    KeyMismatch,
    /// The ML-DSA-87 signature could not be made.
    #[error("signing the endpoint key document with ML-DSA-87")]
    Signing,
}

/// Signs `content` as a `senta-evidence` compact JWS with `key`.
///
/// The header is `{"alg":<alg>,"typ":"senta-evidence","kid":"agent-<endpoint
/// id>:1"}`, in that order and with no whitespace, where `<alg>` is `EdDSA`
/// or `ML-DSA-87` as `key` is and `<endpoint id>` is the content's
/// `endpoint_id`. The payload is the content's JSON serialization. An
/// ML-DSA-87 signature is hedged: `aws-lc-rs` mixes fresh randomness into
/// it, so the same content signs to different bytes on every call, all of
/// which verify.
///
/// # Errors
///
/// Returns [`SignEvidenceError::KeyMismatch`], signing nothing, if the
/// content's `endpoint_key` is not `key`'s public key, and
/// [`SignEvidenceError::Signing`] if the ML-DSA-87 signature fails.
pub fn sign_evidence(
    key: &EndpointKey,
    content: &EvidenceContent,
) -> Result<String, SignEvidenceError> {
    sign_document(
        key,
        &content.endpoint_key().public_key(),
        content.endpoint_id().get(),
        Typ::Evidence,
        content,
    )
}

/// Signs a `senta-shell-open` document with the endpoint identity key.
///
/// Header order and algorithms are those of [`sign_evidence`].
///
/// # Errors
///
/// Returns [`SignEvidenceError::KeyMismatch`] for a different body key,
/// or [`SignEvidenceError::Signing`] if signing fails.
pub fn sign_shell_open(
    key: &EndpointKey,
    content: &ShellOpenContent,
) -> Result<String, SignEvidenceError> {
    sign_document(
        key,
        &content.endpoint_key.public_key(),
        content.endpoint_id.get(),
        Typ::ShellOpen,
        content,
    )
}

/// Signs a `senta-shell-close` document with the endpoint identity key.
///
/// Header order and algorithms are those of [`sign_evidence`].
///
/// # Errors
///
/// Returns [`SignEvidenceError::KeyMismatch`] for a different body key,
/// or [`SignEvidenceError::Signing`] if signing fails.
pub fn sign_shell_close(
    key: &EndpointKey,
    content: &ShellCloseContent,
) -> Result<String, SignEvidenceError> {
    sign_document(
        key,
        &content.endpoint_key.public_key(),
        content.endpoint_id.get(),
        Typ::ShellClose,
        content,
    )
}

fn sign_document<T: serde::Serialize>(
    key: &EndpointKey,
    public_key: &PublicKey,
    endpoint_id: uuid::Uuid,
    typ: Typ,
    content: &T,
) -> Result<String, SignEvidenceError> {
    if *public_key != key.public_key() {
        return Err(SignEvidenceError::KeyMismatch);
    }
    let header = format!(
        r#"{{"alg":"{}","typ":"{}","kid":"{AGENT_KID_PREFIX}{}{AGENT_KID_SUFFIX}"}}"#,
        key.algorithm().as_str(),
        typ.as_str(),
        endpoint_id.hyphenated(),
    );
    let payload = serde_json::to_vec(content)
        .expect("endpoint key documents hold only strings, numbers and objects with string keys");
    let signing_input = format!(
        "{}.{}",
        b64::encode(header.as_bytes()),
        b64::encode(&payload)
    );
    let signature = key.sign(signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", b64::encode(&signature)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [0x5a; 32];

    #[test]
    fn endpoint_key_debug_is_redacted() {
        let seed_bytes = format!("{:?}", SEED.as_slice());
        let seed_hex: String = SEED.iter().map(|b| format!("{b:02x}")).collect();
        for key in [
            EndpointKey::ed25519(&SEED),
            EndpointKey::ml_dsa_87(&SEED).unwrap(),
        ] {
            let debug = format!("{key:?}");
            assert_eq!(debug, "EndpointKey(<redacted>)");
            assert!(!debug.contains(&seed_bytes));
            assert!(!debug.contains(&seed_hex));
        }
        for text in [
            format!("{EndpointKeyError:?}"),
            EndpointKeyError.to_string(),
        ] {
            assert!(!text.contains(&seed_bytes), "{text}");
            assert!(!text.contains(&seed_hex), "{text}");
            assert!(!text.contains("90"), "{text}");
        }
    }

    #[test]
    fn the_keys_are_those_of_the_certificates() {
        let now = "2026-12-16T00:00:00Z".parse().unwrap();
        let ed25519 = EndpointKey::ed25519(&SEED);
        let certificate = super::super::tls::endpoint_certificate(&SEED, now).unwrap();
        assert_eq!(
            super::super::tls::spki_hash_from_certificate(&certificate).unwrap(),
            super::super::tls::spki_hash_from_ed25519_public_key(
                &ed25519.public_key().to_bytes().unwrap()
            )
        );
        assert_eq!(ed25519.algorithm(), Algorithm::EdDsa);

        let ml_dsa = EndpointKey::ml_dsa_87(&SEED).unwrap();
        let certificate = super::super::tls::endpoint_ml_dsa_87_certificate(&SEED, now).unwrap();
        assert_eq!(
            super::super::tls::spki_hash_from_certificate(&certificate).unwrap(),
            super::super::tls::spki_hash_from_ml_dsa_87_public_key(
                ml_dsa.public_key().as_ml_dsa_87_bytes().unwrap()
            )
        );
        assert_eq!(ml_dsa.algorithm(), Algorithm::MlDsa87);
    }
}
