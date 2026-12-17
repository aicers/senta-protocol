//! Hybrid end-to-end shell handshakes and ordered AES-256-GCM frames.
//!
//! The relay needs only `control`; this module requires `shell`. A receive
//! failure poisons that direction. The caller must close the session with
//! `ShellCloseReason::Error` after any rejected frame. Timers, acknowledgements,
//! and the flow-control window are the caller's responsibility.

use std::fmt;

use aws_lc_rs::{aead, agreement, constant_time, hkdf, kem};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::auth::documents::{CommandAction, CommandContent, EvidenceError, verify_shell_open};
use crate::connection::cbor;
use crate::control::{ClientFrame, OpenShellOutput, ServerFrame, ShellData, ShellDirection};
use crate::investigation::{
    CLIENT_SHARE_BYTES, MAX_SHELL_PLAINTEXT_BYTES, SERVER_SHARE_BYTES, ShellKem,
};

const CLASSICAL_BYTES: usize = 32;
const KEM_PUBLIC_BYTES: usize = CLIENT_SHARE_BYTES - CLASSICAL_BYTES;
const KEM_CIPHERTEXT_BYTES: usize = SERVER_SHARE_BYTES - CLASSICAL_BYTES;
const INFO_PREFIX: &[u8] = b"senta-shell/1 ";

/// Why a shell handshake or protected frame was rejected. No secret is included.
#[derive(Debug, thiserror::Error)]
pub enum ShellError {
    /// The endpoint document failed verification.
    #[error(transparent)]
    Document(#[from] EvidenceError),
    /// The handshake does not bind the requested command and actual shares.
    #[error("shell handshake does not match the signed command or received shares")]
    Binding,
    /// The share length or cryptographic operation was invalid.
    #[error("shell hybrid key exchange failed")]
    KeyExchange,
    /// A frame's sequence, direction, session, authentication or plaintext failed.
    #[error("shell frame rejected; close the session with reason error")]
    Frame,
    /// No further frame may be sealed with this direction's key.
    #[error("shell frame sequence exhausted")]
    Exhausted,
}

/// The client's single-use ephemeral handshake state. `Debug` redacts all key material.
pub struct ClientHandshake {
    group: ShellKem,
    kem: kem::DecapsulationKey,
    classical: agreement::PrivateKey,
    share: [u8; CLIENT_SHARE_BYTES],
}
impl fmt::Debug for ClientHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientHandshake(<redacted>)")
    }
}
impl ClientHandshake {
    /// Generates fresh hybrid ephemeral keys from AWS-LC's cryptographic RNG.
    ///
    /// # Errors
    ///
    /// Returns [`ShellError::KeyExchange`] if key generation fails.
    pub fn generate(group: ShellKem) -> Result<Self, ShellError> {
        let kem =
            kem::DecapsulationKey::generate(group.kem()).map_err(|_| ShellError::KeyExchange)?;
        let classical = agreement::PrivateKey::generate(group.agreement())
            .map_err(|_| ShellError::KeyExchange)?;
        Self::from_keys(group, kem, classical)
    }
    fn from_keys(
        group: ShellKem,
        kem: kem::DecapsulationKey,
        classical: agreement::PrivateKey,
    ) -> Result<Self, ShellError> {
        let ek = kem
            .encapsulation_key()
            .map_err(|_| ShellError::KeyExchange)?;
        let ek = ek.key_bytes().map_err(|_| ShellError::KeyExchange)?;
        Self::from_parts(group, kem, classical, ek.as_ref())
    }
    fn from_parts(
        group: ShellKem,
        kem: kem::DecapsulationKey,
        classical: agreement::PrivateKey,
        ek: &[u8],
    ) -> Result<Self, ShellError> {
        if ek.len() != KEM_PUBLIC_BYTES {
            return Err(ShellError::KeyExchange);
        }
        let public = classical
            .compute_public_key()
            .map_err(|_| ShellError::KeyExchange)?;
        let mut share = [0; CLIENT_SHARE_BYTES];
        let (kem_bytes, classical_bytes) = share.split_at_mut(KEM_PUBLIC_BYTES);
        kem_bytes.copy_from_slice(ek);
        classical_bytes.copy_from_slice(public.as_ref());
        Ok(Self {
            group,
            kem,
            classical,
            share,
        })
    }
    /// Returns the share to place in the signed `open_shell` command.
    #[must_use]
    pub fn client_share(&self) -> &[u8; CLIENT_SHARE_BYTES] {
        &self.share
    }

    /// Verifies the endpoint's transcript, then derives keys from the actual response.
    ///
    /// The document is verified first. Its session, command, endpoint and group
    /// must match `command`, followed by the client hash and then the actual server
    /// hash. No key is returned on a mismatch. The state's share must also be the
    /// share signed in `command`, and the output's session must match.
    ///
    /// # Errors
    ///
    /// Returns [`ShellError::Document`] for document verification failure,
    /// [`ShellError::Binding`] for any mismatch, or [`ShellError::KeyExchange`]
    /// for invalid shares, including an all-zero classical shared secret.
    pub fn finish(
        self,
        command: &CommandContent,
        output: &OpenShellOutput,
        expected_spki_sha256: &[u8; 32],
    ) -> Result<ClientSession, ShellError> {
        let verified = verify_shell_open(&output.handshake_jws, expected_spki_sha256)?;
        let content = verified.content();
        let CommandAction::OpenShell(args) = command.action() else {
            return Err(ShellError::Binding);
        };
        if content.session_id != args.session_id
            || content.command_id != command.command_id()
            || content.endpoint_id != command.endpoint_id()
            || content.kem != args.kem
            || self.group != args.kem
            || output.session_id.get() != args.session_id.get()
        {
            return Err(ShellError::Binding);
        }
        if !equal(&self.share, args.client_share.get())
            || !equal(
                &Sha256::digest(self.share),
                content.client_share_sha256.get(),
            )
        {
            return Err(ShellError::Binding);
        }
        if !equal(
            &Sha256::digest(&output.server_share),
            content.server_share_sha256.get(),
        ) {
            return Err(ShellError::Binding);
        }
        let keys = self.complete(args.session_id.get(), &output.server_share)?;
        Ok(keys.client())
    }
    fn complete(self, session_id: Uuid, server_share: &[u8]) -> Result<Keys, ShellError> {
        if server_share.len() != SERVER_SHARE_BYTES {
            return Err(ShellError::KeyExchange);
        }
        let (ct, classical) = server_share.split_at(KEM_CIPHERTEXT_BYTES);
        let secret = self
            .kem
            .decapsulate(kem::Ciphertext::from(ct))
            .map_err(|_| ShellError::KeyExchange)?;
        exchange(&self.classical, self.group, classical, |classical_secret| {
            derive(
                session_id,
                &self.share,
                server_share,
                secret.as_ref(),
                classical_secret,
            )
        })
    }
}

/// Accepts a client share, generating a fresh hybrid server share and session keys.
///
/// Pass the session, group and share from a verified `open_shell` command.
/// The caller signs both share hashes in `senta-shell-open` and sends that JWS
/// with the returned share. The client must finish verification before using keys.
///
/// # Errors
///
/// Returns [`ShellError::KeyExchange`] for invalid shares, RNG failure or an
/// all-zero classical shared secret.
pub fn accept(
    session_id: Uuid,
    group: ShellKem,
    client_share: &[u8],
) -> Result<(Vec<u8>, ServerSession), ShellError> {
    if client_share.len() != CLIENT_SHARE_BYTES {
        return Err(ShellError::KeyExchange);
    }
    let (kem_bytes, classical_bytes) = client_share.split_at(KEM_PUBLIC_BYTES);
    let ek =
        kem::EncapsulationKey::new(group.kem(), kem_bytes).map_err(|_| ShellError::KeyExchange)?;
    let (ct, secret) = ek.encapsulate().map_err(|_| ShellError::KeyExchange)?;
    let private =
        agreement::PrivateKey::generate(group.agreement()).map_err(|_| ShellError::KeyExchange)?;
    let public = private
        .compute_public_key()
        .map_err(|_| ShellError::KeyExchange)?;
    let mut share = Vec::with_capacity(SERVER_SHARE_BYTES);
    share.extend_from_slice(ct.as_ref());
    share.extend_from_slice(public.as_ref());
    let keys = exchange(&private, group, classical_bytes, |classical_secret| {
        derive(
            session_id,
            client_share,
            &share,
            secret.as_ref(),
            classical_secret,
        )
    })?;
    Ok((share, keys.server()))
}

fn equal(a: &[u8], b: &[u8]) -> bool {
    constant_time::verify_slices_are_equal(a, b).is_ok()
}
fn exchange<T>(
    private: &agreement::PrivateKey,
    group: ShellKem,
    peer: &[u8],
    f: impl FnOnce(&[u8]) -> Result<T, ShellError>,
) -> Result<T, ShellError> {
    agreement::agree(
        private,
        agreement::UnparsedPublicKey::new(group.agreement(), peer),
        ShellError::KeyExchange,
        |secret| {
            if equal(secret, &[0; CLASSICAL_BYTES]) {
                return Err(ShellError::KeyExchange);
            }
            f(secret)
        },
    )
}
struct Keys {
    session_id: Uuid,
    c2s: aead::LessSafeKey,
    s2c: aead::LessSafeKey,
}
impl Keys {
    fn client(self) -> ClientSession {
        ClientSession {
            send: DirectionState::new(self.session_id, ShellDirection::C2s, self.c2s),
            receive: DirectionState::new(self.session_id, ShellDirection::S2c, self.s2c),
        }
    }
    fn server(self) -> ServerSession {
        ServerSession {
            send: DirectionState::new(self.session_id, ShellDirection::S2c, self.s2c),
            receive: DirectionState::new(self.session_id, ShellDirection::C2s, self.c2s),
        }
    }
}
fn transcript(client_share: &[u8], server_share: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(client_share);
    hash.update(server_share);
    hash.finalize().into()
}
fn derive(
    session_id: Uuid,
    client_share: &[u8],
    server_share: &[u8],
    kem_secret: &[u8],
    classical_secret: &[u8],
) -> Result<Keys, ShellError> {
    let mut ss = [0; 64];
    let (kem_part, classical_part) = ss.split_at_mut(32);
    kem_part.copy_from_slice(kem_secret);
    classical_part.copy_from_slice(classical_secret);
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, session_id.as_bytes()).extract(&ss);
    let th = transcript(client_share, server_share);
    Ok(Keys {
        session_id,
        c2s: derive_key(&prk, &th, ShellDirection::C2s)?,
        s2c: derive_key(&prk, &th, ShellDirection::S2c)?,
    })
}
fn derive_key(
    prk: &hkdf::Prk,
    th: &[u8; 32],
    dir: ShellDirection,
) -> Result<aead::LessSafeKey, ShellError> {
    let info = [INFO_PREFIX, dir.as_str().as_bytes(), th];
    let okm = prk
        .expand(&info, &aead::AES_256_GCM)
        .map_err(|_| ShellError::KeyExchange)?;
    let key = aead::UnboundKey::from(okm);
    Ok(aead::LessSafeKey::new(key))
}

struct DirectionState {
    session_id: Uuid,
    dir: ShellDirection,
    key: aead::LessSafeKey,
    next: Option<u64>,
}
impl DirectionState {
    fn new(session_id: Uuid, dir: ShellDirection, key: aead::LessSafeKey) -> Self {
        Self {
            session_id,
            dir,
            key,
            next: Some(0),
        }
    }
    fn aad(&self, seq: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(27);
        aad.extend_from_slice(self.session_id.as_bytes());
        aad.extend_from_slice(self.dir.as_str().as_bytes());
        aad.extend_from_slice(&seq.to_be_bytes());
        aad
    }
    fn nonce(seq: u64) -> aead::Nonce {
        let mut nonce = [0; 12];
        // The sequence occupies the final eight bytes of the fixed-size nonce.
        nonce[4..].copy_from_slice(&seq.to_be_bytes());
        aead::Nonce::assume_unique_for_key(nonce)
    }
    fn seal<T: Serialize>(&mut self, frame: &T) -> Result<ShellData, ShellError> {
        let seq = self.next.ok_or(ShellError::Exhausted)?;
        // Reserve the maximum counter value: never risk wrapping and reusing a nonce.
        if seq == u64::MAX {
            self.next = None;
            return Err(ShellError::Exhausted);
        }
        let mut ct = cbor::to_vec(frame).map_err(|_| ShellError::Frame)?;
        if ct.len() > MAX_SHELL_PLAINTEXT_BYTES {
            return Err(ShellError::Frame);
        }
        self.key
            .seal_in_place_append_tag(Self::nonce(seq), aead::Aad::from(self.aad(seq)), &mut ct)
            .map_err(|_| ShellError::Frame)?;
        self.next = seq.checked_add(1);
        Ok(ShellData {
            session_id: self.session_id,
            dir: self.dir,
            seq,
            ct,
        })
    }
    fn open<T: DeserializeOwned>(&mut self, frame: &ShellData) -> Result<T, ShellError> {
        let expected = self.next.take();
        if expected != Some(frame.seq)
            || frame.session_id != self.session_id
            || frame.dir != self.dir
            || frame.ct.len() > MAX_SHELL_PLAINTEXT_BYTES + aead::MAX_TAG_LEN
        {
            return Err(ShellError::Frame);
        }
        let mut ct = frame.ct.clone();
        let plaintext = self
            .key
            .open_in_place(
                Self::nonce(frame.seq),
                aead::Aad::from(self.aad(frame.seq)),
                &mut ct,
            )
            .map_err(|_| ShellError::Frame)?;
        let decoded = cbor::from_slice(plaintext).map_err(|_| ShellError::Frame)?;
        self.next = frame.seq.checked_add(1);
        Ok(decoded)
    }
}

/// A client's independent sending and receiving sequences, with redacted keys.
pub struct ClientSession {
    send: DirectionState,
    receive: DirectionState,
}
/// An endpoint's independent sending and receiving sequences, with redacted keys.
pub struct ServerSession {
    send: DirectionState,
    receive: DirectionState,
}
macro_rules! session {
    ($ty:ident, $send:ty, $receive:ty) => {
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($ty), "(<redacted>)"))
            }
        }
        impl $ty {
            /// Seals the next frame, advancing the sending sequence only on success.
            ///
            /// # Errors
            ///
            /// Returns [`ShellError::Frame`] for invalid or oversized plaintext,
            /// or [`ShellError::Exhausted`] once the sequence reaches `u64::MAX`.
            pub fn seal(&mut self, frame: &$send) -> Result<ShellData, ShellError> {
                self.send.seal(frame)
            }
            /// Opens exactly the next frame of this direction and session.
            ///
            /// # Errors
            ///
            /// Returns [`ShellError::Frame`] for any invalid frame, poisoning the
            /// receiving direction. The caller must close the session with reason `error`.
            pub fn open(&mut self, frame: &ShellData) -> Result<$receive, ShellError> {
                self.receive.open(frame)
            }
        }
    };
}
session!(ClientSession, ClientFrame, ServerFrame);
session!(ServerSession, ServerFrame, ClientFrame);

/// Deterministic fixed-input helpers for cross-language test vectors only.
#[cfg(feature = "test-util")]
pub mod test_util {
    use aws_lc_rs::{aead, agreement, hkdf, kem};
    use uuid::Uuid;

    use super::{
        ClientHandshake, ClientSession, INFO_PREFIX, Keys, ServerSession, ShellError, ShellKem,
        exchange, transcript,
    };
    use crate::control::ShellDirection;

    /// Reproduced vector material. All private inputs are public test fixtures;
    /// `Debug` still redacts derived secrets, as production session types do.
    pub struct Fixture {
        /// The client share derived from the fixed private inputs.
        pub client_share: Vec<u8>,
        /// The concatenated KEM and classical shared secrets, for test vectors only.
        pub shared_secret: Vec<u8>,
        /// The transcript SHA-256.
        pub transcript_hash: [u8; 32],
        /// The c2s key bytes, for test vectors only.
        pub c2s: [u8; 32],
        /// The s2c key bytes, for test vectors only.
        pub s2c: [u8; 32],
        /// The reproduced client session.
        pub client: ClientSession,
        /// The reproduced endpoint session.
        pub server: ServerSession,
    }
    impl std::fmt::Debug for Fixture {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Fixture(<redacted>)")
        }
    }

    /// Restores a client handshake from fixed private keys for a test vector.
    ///
    /// # Errors
    ///
    /// Returns [`ShellError::KeyExchange`] if either key is invalid.
    pub fn client_from_private_keys(
        group: ShellKem,
        kem_private: &[u8],
        kem_public: &[u8],
        classical_private: &[u8; 32],
    ) -> Result<ClientHandshake, ShellError> {
        let kem = kem::DecapsulationKey::new(group.kem(), kem_private)
            .map_err(|_| ShellError::KeyExchange)?;
        let classical =
            agreement::PrivateKey::from_private_key(group.agreement(), classical_private)
                .map_err(|_| ShellError::KeyExchange)?;
        kem::EncapsulationKey::new(group.kem(), kem_public).map_err(|_| ShellError::KeyExchange)?;
        ClientHandshake::from_parts(group, kem, classical, kem_public)
    }

    /// Reproduces a deterministic handshake by decapsulating the fixed server ciphertext.
    ///
    /// # Errors
    ///
    /// Returns [`ShellError::KeyExchange`] if any fixed input is invalid.
    pub fn fixture(
        session_id: Uuid,
        group: ShellKem,
        kem_private: &[u8],
        kem_public: &[u8],
        client_private: &[u8; 32],
        server_share: &[u8],
    ) -> Result<Fixture, ShellError> {
        let client = client_from_private_keys(group, kem_private, kem_public, client_private)?;
        if server_share.len() != super::SERVER_SHARE_BYTES {
            return Err(ShellError::KeyExchange);
        }
        let share = client.share.to_vec();
        let (ct, peer) = server_share.split_at(super::KEM_CIPHERTEXT_BYTES);
        let kem_secret = client
            .kem
            .decapsulate(kem::Ciphertext::from(ct))
            .map_err(|_| ShellError::KeyExchange)?;
        let shared_secret = exchange(&client.classical, group, peer, |ss| {
            let mut joined = kem_secret.as_ref().to_vec();
            joined.extend_from_slice(ss);
            Ok(joined)
        })?;
        let th = transcript(&share, server_share);
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, session_id.as_bytes()).extract(&shared_secret);
        let bytes = |dir: ShellDirection| -> Result<[u8; 32], ShellError> {
            let info = [INFO_PREFIX, dir.as_str().as_bytes(), th.as_slice()];
            let mut out = [0; 32];
            prk.expand(&info, &aead::AES_256_GCM)
                .map_err(|_| ShellError::KeyExchange)?
                .fill(&mut out)
                .map_err(|_| ShellError::KeyExchange)?;
            Ok(out)
        };
        let c2s = bytes(ShellDirection::C2s)?;
        let s2c = bytes(ShellDirection::S2c)?;
        let server_keys = Keys {
            session_id,
            c2s: aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::AES_256_GCM, &c2s)
                    .map_err(|_| ShellError::KeyExchange)?,
            ),
            s2c: aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::AES_256_GCM, &s2c)
                    .map_err(|_| ShellError::KeyExchange)?,
            ),
        };
        Ok(Fixture {
            client_share: share,
            shared_secret,
            transcript_hash: th,
            c2s,
            s2c,
            client: client.complete(session_id, server_share)?.client(),
            server: server_keys.server(),
        })
    }
}

#[cfg(test)]
mod tests;
