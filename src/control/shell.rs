//! Shell relay messages and direction-specific CBOR plaintexts.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::connection::cbor;
use crate::evidence::closed_string_enum;
use crate::investigation::ShellCloseReason;

/// The direction of an encrypted shell frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShellDirection {
    /// Client to endpoint.
    C2s,
    /// Endpoint to client.
    S2c,
}
closed_string_enum!(ShellDirection, "a shell direction", { C2s => "c2s", S2c => "s2c" });

/// An opaque end-to-end authenticated frame. Relays forward its CBOR body
/// without the envelope or length prefix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellData {
    /// The session UUID, encoded as 16 bytes without a version restriction.
    #[serde(with = "cbor::uuid")]
    pub session_id: Uuid,
    /// The direction, authenticated by frame protection.
    pub dir: ShellDirection,
    /// The sequence number, starting at zero in each direction.
    pub seq: u64,
    /// Ciphertext including the 16-byte GCM tag, at most plaintext limit + 16.
    #[serde(with = "ciphertext")]
    pub ct: Vec<u8>,
}
mod ciphertext {
    use serde::{Deserializer, Serializer, de};

    use crate::connection::cbor;
    use crate::investigation::MAX_SHELL_PLAINTEXT_BYTES;
    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        if bytes.len() > MAX_SHELL_PLAINTEXT_BYTES + 16 {
            return Err(serde::ser::Error::custom("shell ciphertext exceeds limit"));
        }
        s.serialize_bytes(bytes)
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let bytes: Vec<u8> = cbor::bytes::deserialize(d)?;
        if bytes.len() > MAX_SHELL_PLAINTEXT_BYTES + 16 {
            return Err(de::Error::custom("shell ciphertext exceeds limit"));
        }
        Ok(bytes)
    }
}

/// The endpoint's shell closure notice to REview.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellClosed {
    /// The session UUID, encoded as 16 bytes.
    #[serde(with = "cbor::uuid")]
    pub session_id: Uuid,
    /// An unauthenticated copy: receivers use the verified statement's reason.
    pub reason: ShellCloseReason,
    /// The endpoint-signed `senta-shell-close` document.
    pub statement_jws: String,
}

/// REview's acknowledgement of a shell closure statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellClosedAck {
    /// The session UUID, encoded as 16 bytes.
    #[serde(with = "cbor::uuid")]
    pub session_id: Uuid,
}

/// Client-to-endpoint shell plaintext. Encoding is an externally tagged CBOR
/// enum: unit variants are text, others are one-entry maps of maps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientFrame {
    /// Bytes to pass to the shell.
    Input {
        /// Input bytes, encoded as a byte string.
        #[serde(with = "cbor::bytes")]
        bytes: Vec<u8>,
    },
    /// Resize the terminal; both dimensions must be from 1 through 1,000.
    Resize {
        /// Terminal columns.
        #[serde(with = "dimension")]
        cols: u16,
        /// Terminal rows.
        #[serde(with = "dimension")]
        rows: u16,
    },
    /// Acknowledge the last received s2c frame.
    Ack {
        /// Last received sequence number.
        seq: u64,
    },
    /// Request session closure.
    Close,
    /// Keep the client connection alive.
    KeepAlive,
}

/// Endpoint-to-client shell plaintext, with the same tagging as [`ClientFrame`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerFrame {
    /// Bytes read from the shell.
    Output {
        /// Output bytes, encoded as a byte string.
        #[serde(with = "cbor::bytes")]
        bytes: Vec<u8>,
    },
    /// Acknowledge the last received c2s frame.
    Ack {
        /// Last received sequence number.
        seq: u64,
    },
    /// Report the shell process exit code.
    Exit {
        /// Exit code, following the `run_script` convention.
        code: u32,
    },
}
mod dimension {
    use serde::{Deserialize, Deserializer, Serializer, de};

    use crate::investigation::MAX_SHELL_TERMINAL_SIZE;
    fn valid(value: u16) -> bool {
        (1..=MAX_SHELL_TERMINAL_SIZE).contains(&value)
    }
    pub(super) fn serialize<S: Serializer>(value: &u16, s: S) -> Result<S::Ok, S::Error> {
        if !valid(*value) {
            return Err(serde::ser::Error::custom(
                "terminal dimension outside 1..=1000",
            ));
        }
        s.serialize_u16(*value)
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
        let value = u16::deserialize(d)?;
        if !valid(value) {
            return Err(de::Error::custom("terminal dimension outside 1..=1000"));
        }
        Ok(value)
    }
}
