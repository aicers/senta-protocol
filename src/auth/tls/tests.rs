//! Tests of the private signers behind the endpoint certificates.

use super::*;

/// A seed whose bytes stand out in any formatting of it.
const SEED: [u8; 32] = [0x9d; 32];

/// Whether `debug` shows a byte of [`SEED`], as `Debug` prints one in
/// decimal, or as hex.
fn shows_seed(debug: &str) -> bool {
    debug.contains("157") || debug.to_lowercase().contains("9d")
}

#[test]
fn ml_dsa_87_signer_debug_is_redacted() {
    let signer = MlDsa87Signer::new(&SEED).expect("the seed is 32 bytes");
    let debug = format!("{signer:?}");
    assert_eq!(debug, "MlDsa87Signer(<redacted>)");
    assert!(!shows_seed(&debug), "{debug}");
    assert_eq!(format!("{signer:#?}"), debug);
}

#[test]
fn ed25519_signer_debug_is_redacted() {
    let signer = Ed25519Signer::new(&SEED);
    let debug = format!("{signer:?}");
    assert_eq!(debug, "Ed25519Signer(<redacted>)");
    assert!(!shows_seed(&debug), "{debug}");
}

#[test]
fn ml_dsa_87_signer_signs_for_its_public_key() {
    use aws_lc_rs::signature::{ML_DSA_87, UnparsedPublicKey};
    use rcgen::SigningKey as _;

    let signer = MlDsa87Signer::new(&SEED).expect("the seed is 32 bytes");
    let message = b"senta";
    let signature = signer.sign(message).expect("signing succeeds");
    assert_eq!(signature.len(), ML_DSA_87_SIGNING.signature_len());
    UnparsedPublicKey::new(&ML_DSA_87, signer.public_key.as_slice())
        .verify(message, &signature)
        .expect("the signature verifies");
}

#[test]
fn spki_prefixes_encode_their_lengths() {
    // SEQUENCE of the AlgorithmIdentifier and the BIT STRING.
    assert_eq!(
        usize::from(u16::from_be_bytes([0x0a, 0x32])) + 4,
        ML_DSA_87_SPKI_LEN
    );
    // BIT STRING: the unused-bits octet and the key.
    assert_eq!(
        usize::from(u16::from_be_bytes([0x0a, 0x21])),
        1 + ML_DSA_87_PUBLIC_KEY_LEN
    );
    assert_eq!(ML_DSA_87_SPKI_LEN, 2614);
    assert_eq!(ED25519_SPKI_LEN, 44);
}
