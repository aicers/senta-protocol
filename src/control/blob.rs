//! Opaque rule-pack byte transport over the control connection.

use serde::{Deserialize, Serialize};

use crate::connection::cbor;

/// The largest blob chunk's byte payload: 1 MiB.
pub const MAX_BLOB_CHUNK_BYTES: usize = 1_048_576;

/// An endpoint's request to REview for bytes identified by their SHA-256.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRequest {
    /// The SHA-256 of the requested blob, encoded as 32 bytes.
    #[serde(with = "cbor::bytes")]
    pub sha256: [u8; 32],
}

/// REview's answer that the requested blob is unavailable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobMissing {
    /// The SHA-256 of the unavailable blob, encoded as 32 bytes.
    #[serde(with = "cbor::bytes")]
    pub sha256: [u8; 32],
}

/// A chunk of blob bytes sent by REview to an endpoint.
///
/// The sender sends a pack's chunks in order from offset zero, without gaps
/// or overlaps. Every chunk except the last contains exactly
/// [`MAX_BLOB_CHUNK_BYTES`] bytes. This is a transport contract, not enforced
/// across messages by this crate. The receiver assembles and verifies the
/// blob; decoding checks types only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobChunk {
    #[serde(with = "cbor::bytes")]
    sha256: [u8; 32],
    offset: u64,
    total: u64,
    #[serde(with = "cbor::bytes")]
    bytes: Vec<u8>,
}

impl BlobChunk {
    /// Builds a nonempty chunk of at most 1 MiB within the blob's bounds.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidBlobChunk`] for an empty or oversized chunk, an
    /// overflowing end offset, or an end beyond `total`.
    pub fn new(
        sha256: [u8; 32],
        offset: u64,
        total: u64,
        bytes: Vec<u8>,
    ) -> Result<Self, InvalidBlobChunk> {
        let len = u64::try_from(bytes.len()).map_err(|_| InvalidBlobChunk)?;
        if bytes.is_empty()
            || bytes.len() > MAX_BLOB_CHUNK_BYTES
            || offset.checked_add(len).is_none_or(|end| end > total)
        {
            return Err(InvalidBlobChunk);
        }
        Ok(Self {
            sha256,
            offset,
            total,
            bytes,
        })
    }

    /// Returns the complete blob's SHA-256.
    #[must_use]
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
    /// Returns the chunk's starting byte offset.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.offset
    }
    /// Returns the complete blob's size.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.total
    }
    /// Returns the chunk's bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// A chunk violates the sender's size or offset constraints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidBlobChunk;

impl std::fmt::Display for InvalidBlobChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("blob chunk is empty, exceeds 1 MiB, or extends beyond total")
    }
}
impl std::error::Error for InvalidBlobChunk {}
