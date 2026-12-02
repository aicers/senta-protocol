//! AMSI scan bodies (kind 1001), under the common CBOR rules.
//!
//! Optional fields are omitted when absent; unknown keys are ignored and
//! duplicate keys fail through [`RecordBody::decode`]. Decoding checks only
//! types, not sender rules. Senders use [`AmsiScanBody::to_body`] to check
//! the five known states and the 128 KiB content limit. General serde
//! serialization preserves received values without those checks. Unknown
//! family and state text is kept.
//!
//! Content collection, transcoding, truncation, hashing and deduplication
//! belong to the endpoint; this module holds the resulting contract.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::RecordBody;
use crate::connection::{DecodeError, EncodeError, cbor};

const MAX_CONTENT_LEN: usize = 131_072;
const MAX_RATE_LIMITED_TEXT_LEN: usize = 4_096;

/// An AMSI scan body, kind 1001, at schema version 1.
///
/// Known states are `full`, `repeat`, `rate_limited`, `omitted` and
/// `suppressed`; known families are `powershell`, `vbscript`, `jscript`,
/// `office_vba`, `office_xlm`, `dotnet`, `wmi` and `other`. Both sets may
/// grow, so their values are open text.
///
/// Senders must use [`Self::to_body`] to enforce state and content size
/// rules. General serde serialization and [`RecordBody::encode`] do not
/// enforce them, so receivers can serialize bodies that violate sender
/// rules for display or storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmsiScanBody {
    /// The AMSI application name as received.
    pub app_name: String,
    /// The application family; unknown text is preserved.
    pub app_family: String,
    /// The script path or URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_name: Option<String>,
    /// The AMSI session identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<u64>,
    /// The calling process ID; zero is a real process, not absence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u32>,
    /// The calling process start time in integer Unix nanoseconds.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "cbor::timestamp::option"
    )]
    pub process_start_time: Option<Timestamp>,
    /// The executable path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_image: Option<String>,
    /// The process token user SID, without syntax validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    /// The content state; unknown text is preserved.
    pub content_state: String,
    /// The stored UTF-8 text prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_text: Option<String>,
    /// The stored binary prefix.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "cbor::bytes::option"
    )]
    pub content_bytes: Option<Vec<u8>>,
    /// The original AMSI content size in bytes.
    pub original_size: u64,
    /// Whether characters or bytes were removed, excluding transcoding alone.
    pub truncated: bool,
    /// The SHA-256 of the complete original AMSI bytes (UTF-16LE for text).
    #[serde(with = "cbor::bytes")]
    pub content_sha256: [u8; 32],
    /// The SHA-256 of 0x74 followed by UTF-8 text, or 0x62 followed by bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "cbor::bytes::option"
    )]
    pub stored_sha256: Option<[u8; 32]>,
    /// The represented occurrence count, including this occurrence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed_count: Option<u64>,
    /// The provider drop count preceding this message.
    pub provider_dropped: u64,
}

impl AmsiScanBody {
    /// Decodes a scan body, checking field types and hash lengths only.
    ///
    /// # Errors
    ///
    /// Returns the error of [`RecordBody::decode`] for malformed CBOR,
    /// duplicate keys, missing required fields or incorrect field types.
    pub fn decode(body: &RecordBody) -> Result<Self, DecodeError> {
        body.decode()
    }

    /// Encodes a scan body after checking sender rules.
    ///
    /// `full` carries exactly one content field and a stored hash;
    /// `repeat` carries only the stored hash. Neither carries a suppressed
    /// count. `rate_limited` is truncated, has no bytes, hash or count,
    /// and at most 4,096 UTF-8 text bytes. `omitted` carries no content,
    /// hash or count. `suppressed` carries no content or stored hash and a
    /// positive count. All content fields are at most 131,072 bytes.
    /// Unknown states are subject only to that content size limit.
    ///
    /// # Errors
    ///
    /// Returns an error when a sender rule above is broken or a timestamp
    /// is outside the range of an `i64` count of nanoseconds.
    pub fn to_body(&self) -> Result<RecordBody, EncodeError> {
        self.check_sender().map_err(EncodeError::new)?;
        RecordBody::encode(self)
    }

    fn check_sender(&self) -> Result<(), &'static str> {
        let text_len = self.content_text.as_ref().map_or(0, String::len);
        let bytes_len = self.content_bytes.as_ref().map_or(0, Vec::len);
        if text_len > MAX_CONTENT_LEN || bytes_len > MAX_CONTENT_LEN {
            return Err("AMSI content exceeds 131072 bytes");
        }
        let text = self.content_text.is_some();
        let bytes = self.content_bytes.is_some();
        let stored = self.stored_sha256.is_some();
        let count = self.suppressed_count.is_some();
        let valid = match self.content_state.as_str() {
            "full" => (text != bytes) && stored && !count,
            "repeat" => !text && !bytes && stored && !count,
            "rate_limited" => {
                !bytes
                    && !stored
                    && !count
                    && self.truncated
                    && text_len <= MAX_RATE_LIMITED_TEXT_LEN
            }
            "omitted" => !text && !bytes && !stored && !count,
            "suppressed" => {
                !text && !bytes && !stored && self.suppressed_count.is_some_and(|count| count >= 1)
            }
            _ => true,
        };
        if valid {
            Ok(())
        } else {
            Err("AMSI fields violate the content_state sender rules")
        }
    }
}
