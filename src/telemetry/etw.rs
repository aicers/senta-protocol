//! Windows ETW bodies (kind 1002), under the common CBOR rules.
//!
//! Unknown keys are ignored, duplicate map keys fail, and absent optional
//! fields are omitted. Property lists keep order and repeated names;
//! their values use [`super::logs::LogValue`] text or byte strings.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{RecordBody, logs::LogField};
use crate::connection::{DecodeError, EncodeError, cbor};

/// A Windows ETW event body, kind 1002, at schema version 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsEtwBody {
    /// The provider name.
    pub provider: String,
    /// The provider UUID as a 16-byte string.
    #[serde(with = "cbor::uuid")]
    pub provider_guid: Uuid,
    /// The event identifier.
    pub event_id: u16,
    /// The event version.
    pub version: u8,
    /// The event level.
    pub level: u8,
    /// The event opcode.
    pub opcode: u8,
    /// The event task.
    pub task: u16,
    /// The keyword mask.
    pub keywords: u64,
    /// The process identifier.
    pub process_id: u32,
    /// The thread identifier.
    pub thread_id: u32,
    /// The process start time in integer Unix nanoseconds.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "cbor::timestamp::option"
    )]
    pub process_start_time: Option<Timestamp>,
    /// The executable path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_image: Option<String>,
    /// The ordered properties; repeated names and an empty list are preserved.
    pub properties: Vec<LogField>,
}

impl WindowsEtwBody {
    /// Decodes an ETW event body.
    ///
    /// # Errors
    ///
    /// Returns the error of [`RecordBody::decode`] for malformed CBOR,
    /// duplicate keys, missing required fields or incorrect field types.
    pub fn decode(body: &RecordBody) -> Result<Self, DecodeError> {
        body.decode()
    }

    /// Encodes an ETW event body.
    ///
    /// # Errors
    ///
    /// Returns an error when a timestamp is outside the range of an `i64`
    /// count of nanoseconds.
    pub fn to_body(&self) -> Result<RecordBody, EncodeError> {
        RecordBody::encode(self)
    }
}
