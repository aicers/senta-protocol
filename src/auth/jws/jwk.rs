//! Ed25519 and ML-DSA-87 public keys and their JWK forms.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use aws_lc_rs::signature::{ML_DSA_87, ParsedPublicKey};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{ALG_ML_DSA_87, Algorithm, b64};

const JWK_NAME: &str = "Jwk";
const KTY: &str = "kty";
const CRV: &str = "crv";
const X: &str = "x";
const ALG: &str = "alg";
const PUB: &str = "pub";
const JWK_FIELDS: &[&str] = &[KTY, CRV, X, ALG, PUB];
const KTY_OKP: &str = "OKP";
const KTY_AKP: &str = "AKP";
const CRV_ED25519: &str = "Ed25519";
const ED25519_PUBLIC_KEY_LEN: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;
pub(super) const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;

/// A validated Ed25519 or ML-DSA-87 public key.
#[derive(Clone)]
pub struct PublicKey(Arc<Key>);

enum Key {
    Ed25519(VerifyingKey),
    MlDsa87(ParsedPublicKey),
}

/// Bytes rejected by the requested public-key algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid public key encoding")]
pub struct InvalidPublicKey;

impl PublicKey {
    /// Reads an Ed25519 public key from its 32-byte compressed form.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPublicKey`] when `bytes` is not the encoding of a
    /// curve point.
    pub fn from_bytes(bytes: &[u8; ED25519_PUBLIC_KEY_LEN]) -> Result<Self, InvalidPublicKey> {
        VerifyingKey::from_bytes(bytes)
            .map(|key| Self(Arc::new(Key::Ed25519(key))))
            .map_err(|_| InvalidPublicKey)
    }

    /// Returns the 32-byte compressed form of an Ed25519 key.
    ///
    /// # Panics
    ///
    /// Panics for ML-DSA-87 keys. Check [`Self::algorithm`] when the key
    /// algorithm is unknown.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        match self.0.as_ref() {
            Key::Ed25519(key) => key.to_bytes(),
            Key::MlDsa87(_) => panic!("use as_ml_dsa_87_bytes for an ML-DSA-87 key"),
        }
    }

    /// Reads an ML-DSA-87 public key from its 2592-byte raw encoding.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPublicKey`] if AWS-LC rejects the key.
    pub fn from_ml_dsa_87_bytes(
        bytes: &[u8; ML_DSA_87_PUBLIC_KEY_LEN],
    ) -> Result<Self, InvalidPublicKey> {
        let key = ParsedPublicKey::new(&ML_DSA_87, bytes).map_err(|_| InvalidPublicKey)?;
        Ok(Self(Arc::new(Key::MlDsa87(key))))
    }

    /// Returns the raw public key bytes for ML-DSA-87 keys.
    #[must_use]
    pub fn as_ml_dsa_87_bytes(&self) -> Option<&[u8; ML_DSA_87_PUBLIC_KEY_LEN]> {
        match self.0.as_ref() {
            Key::Ed25519(_) => None,
            Key::MlDsa87(key) => Some(
                key.as_ref()
                    .try_into()
                    .expect("the parsed key retains the original 2592-byte encoding"),
            ),
        }
    }

    /// Returns the JWS algorithm this key verifies.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        match self.0.as_ref() {
            Key::Ed25519(_) => Algorithm::EdDsa,
            Key::MlDsa87(_) => Algorithm::MlDsa87,
        }
    }

    fn encoded_bytes(&self) -> &[u8] {
        match self.0.as_ref() {
            Key::Ed25519(key) => key.as_bytes(),
            Key::MlDsa87(key) => key.as_ref(),
        }
    }

    pub(super) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match self.0.as_ref() {
            Key::Ed25519(key) => Signature::from_slice(signature)
                .is_ok_and(|signature| key.verify_strict(message, &signature).is_ok()),
            Key::MlDsa87(key) => key.verify_sig(message, signature).is_ok(),
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(super) fn from_verifying_key(key: VerifyingKey) -> Self {
        Self(Arc::new(Key::Ed25519(key)))
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm() == other.algorithm() && self.encoded_bytes() == other.encoded_bytes()
    }
}

impl Eq for PublicKey {}

impl Hash for PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.algorithm().hash(state);
        self.encoded_bytes().hash(state);
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut key = f.debug_tuple("PublicKey");
        match self.algorithm() {
            Algorithm::EdDsa => key.field(&b64::encode(self.encoded_bytes())),
            Algorithm::MlDsa87 => key.field(&Algorithm::MlDsa87),
        };
        key.finish()
    }
}

/// A public key as an OKP or AKP JWK.
///
/// Ed25519 uses `{"kty":"OKP","crv":"Ed25519","x":<base64url>}` with
/// a 32-byte compressed point. ML-DSA-87 uses
/// `{"kty":"AKP","alg":"ML-DSA-87","pub":<base64url>}` with a 2592-byte
/// raw public key. Both use canonical unpadded base64url. Each form
/// requires exactly its three members, with no duplicates, in any order.
/// Serialization uses the order shown above.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Jwk(PublicKey);

impl Jwk {
    /// Returns the public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.0.clone()
    }
}

impl From<PublicKey> for Jwk {
    fn from(key: PublicKey) -> Self {
        Self(key)
    }
}

impl From<Jwk> for PublicKey {
    fn from(jwk: Jwk) -> Self {
        jwk.0
    }
}

impl Serialize for Jwk {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut jwk = serializer.serialize_struct(JWK_NAME, 3)?;
        let key = b64::encode(self.0.encoded_bytes());
        match self.0.algorithm() {
            Algorithm::EdDsa => {
                jwk.serialize_field(KTY, KTY_OKP)?;
                jwk.serialize_field(CRV, CRV_ED25519)?;
                jwk.serialize_field(X, &key)?;
            }
            Algorithm::MlDsa87 => {
                jwk.serialize_field(KTY, KTY_AKP)?;
                jwk.serialize_field(ALG, ALG_ML_DSA_87)?;
                jwk.serialize_field(PUB, &key)?;
            }
        }
        jwk.end()
    }
}

impl<'de> Deserialize<'de> for Jwk {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_struct(JWK_NAME, JWK_FIELDS, JwkVisitor)
    }
}

struct JwkVisitor;

impl<'de> Visitor<'de> for JwkVisitor {
    type Value = Jwk;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an Ed25519 OKP or ML-DSA-87 AKP JWK")
    }

    // Only visit_map, so arrays are rejected.
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Jwk, A::Error> {
        let (mut kty, mut crv, mut x, mut alg, mut public) = (None, None, None, None, None);
        while let Some(key) = map.next_key::<String>()? {
            let slot = match key.as_str() {
                KTY => &mut kty,
                CRV => &mut crv,
                X => &mut x,
                ALG => &mut alg,
                PUB => &mut public,
                _ => return Err(de::Error::unknown_field(&key, JWK_FIELDS)),
            };
            if slot.is_some() {
                return Err(de::Error::custom(format_args!(
                    "duplicate JWK member `{key}`"
                )));
            }
            *slot = Some(map.next_value::<String>()?);
        }

        let key = match (kty.as_deref(), crv.as_deref(), x, alg.as_deref(), public) {
            (Some(KTY_OKP), Some(CRV_ED25519), Some(x), None, None) => {
                PublicKey::from_bytes(&decode_key::<ED25519_PUBLIC_KEY_LEN, A::Error>(X, &x)?)
            }
            (Some(KTY_AKP), None, None, Some(ALG_ML_DSA_87), Some(public)) => {
                PublicKey::from_ml_dsa_87_bytes(&decode_key::<ML_DSA_87_PUBLIC_KEY_LEN, A::Error>(
                    PUB, &public,
                )?)
            }
            _ => {
                return Err(de::Error::custom(
                    "expected an Ed25519 OKP or ML-DSA-87 AKP JWK",
                ));
            }
        };
        key.map(Jwk).map_err(de::Error::custom)
    }
}

fn decode_key<const N: usize, E: de::Error>(field: &str, value: &str) -> Result<[u8; N], E> {
    b64::decode_array(value).ok_or_else(|| {
        E::custom(format_args!(
            "{field} must be canonical unpadded base64url of exactly {N} bytes"
        ))
    })
}
