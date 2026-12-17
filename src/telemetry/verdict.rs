//! Endpoint verdicts and one-minute summaries (kind 1400, schema 1).
//!
//! Senders use [`EndpointVerdictBody::to_body`] to enforce shape and size
//! rules. Receivers check types only and preserve unknown source, reason
//! and action strings; unknown map keys are ignored. A verdict inherits
//! its evidence record's event time and optional process key. A summary
//! has no process key and uses `minute` as its header's event time.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{RecordBody, kind};
use crate::connection::{DecodeError, EncodeError, cbor};

/// Maximum CBOR size of the entire embedded `{schema, body}` map: 64 KiB.
pub const VERDICT_RECORD_LIMIT: usize = 65_536;
/// Maximum number of rule counters in a summary.
///
/// This must equal the rule-pack `MAX_RULE_COUNT` limit, defined separately
/// because the `auth` and `telemetry` features are independent.
pub const VERDICT_DROPPED_LIMIT: usize = 4_000;

/// The Sigma level of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// An informational match.
    Informational,
    /// A low severity match.
    Low,
    /// A medium severity match.
    Medium,
    /// A high severity match.
    High,
    /// A critical match.
    Critical,
}

/// Shared rule metadata, also used by rule packs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHeader {
    /// Rule source; unknown source names are preserved.
    pub source: String,
    /// Identifier in the source repository.
    pub source_rule_id: String,
    /// Revision of the source repository.
    pub source_version: String,
    /// Rule title.
    pub title: String,
    /// Sigma severity level.
    pub severity: Severity,
    /// Rule author.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Rule license.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// MITRE ATT&CK technique names.
    pub techniques: Vec<String>,
    /// MITRE ATT&CK tactic names.
    pub tactics: Vec<String>,
}

/// An evidence record body, nested directly as a map rather than bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerdictRecord {
    /// Schema version of `matched_kind`.
    pub schema: u16,
    /// Open map decoded using the body type of `matched_kind`.
    pub body: RecordBody,
}

/// A positive counter for a rule whose verdicts were summarized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DroppedVerdicts {
    /// Rule source; unknown source names are preserved.
    pub source: String,
    /// Source rule identifier.
    pub source_rule_id: String,
    /// Number of dropped verdicts, positive for senders.
    pub count: u64,
}

/// A verdict or summary with sender rules checked by [`Self::to_body`].
///
/// `reason` is `not_sent`, `fields_excluded`, `fields_changed` or `summary`.
/// General serialization and decoding retain unknown reasons and actions
/// without applying sender rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EndpointVerdictBody {
    /// Unique verdict identifier.
    #[serde(with = "cbor::uuid")]
    pub verdict_id: Uuid,
    /// Matching rule metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<RuleHeader>,
    /// SHA-256 of the active rule pack.
    #[serde(with = "cbor::bytes")]
    pub pack_sha256: [u8; 32],
    /// Version of the signed rule-pack document.
    pub pack_version: u64,
    /// Hog revision used to build the pack.
    pub hog_revision: u64,
    /// Evidence kind; verdict kinds cannot match themselves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_kind: Option<u16>,
    /// Nonempty list of matched Giganto field names, without values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_fields: Option<Vec<String>>,
    /// Whether a compared value was truncated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_truncated: Option<bool>,
    /// Nonempty endpoint-defined deduplication key.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "cbor::bytes::option"
    )]
    pub dedup_key: Option<Vec<u8>>,
    /// Sysmon process GUID.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "cbor::uuid::option"
    )]
    pub process_guid: Option<Uuid>,
    /// Sysmon parent process GUID.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "cbor::uuid::option"
    )]
    pub parent_process_guid: Option<Uuid>,
    /// Executable image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Target filename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_filename: Option<String>,
    /// Evidence SHA-256 from Hashes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "cbor::bytes::option"
    )]
    pub sha256: Option<[u8; 32]>,
    /// Event-log record identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_record_id: Option<u64>,
    /// Why the evidence could not be evaluated on the server; unknown text is kept.
    pub reason: String,
    /// Whether evidence was truncated; required exactly when record is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_truncated: Option<bool>,
    /// Sender action, currently none; unknown text is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Start of the summarized minute in Unix nanoseconds.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "cbor::timestamp::option"
    )]
    pub minute: Option<Timestamp>,
    /// One to 4,000 positive counters in a summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped: Option<Vec<DroppedVerdicts>>,
    /// Evidence, permitted only for not_sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<VerdictRecord>,
}

impl EndpointVerdictBody {
    /// Decodes field types without imposing sender rules.
    ///
    /// # Errors
    /// Returns an error for missing required fields or malformed field types.
    pub fn decode(body: &RecordBody) -> Result<Self, DecodeError> {
        body.decode()
    }

    /// Encodes a verdict after checking the sender's shape and size rules.
    ///
    /// # Errors
    /// Returns an error for inconsistent fields, empty matches or counters,
    /// recursive verdict kinds, unsupported actions or oversized evidence.
    pub fn to_body(&self) -> Result<RecordBody, EncodeError> {
        self.check_sender().map_err(EncodeError::new)?;
        if self.record.is_none() {
            return RecordBody::encode(self);
        }
        self.clone().encode_owned()
    }

    fn encode_owned(mut self) -> Result<RecordBody, EncodeError> {
        let Some(record) = self.record.take() else {
            return RecordBody::encode(&self);
        };
        // Move the cloned evidence into the result instead of cloning its map
        // again. The borrowed API needs one owned copy for the returned body.
        let embedded = RecordBody::verdict_record(record.schema, record.body);
        if embedded.encoded_len()? > VERDICT_RECORD_LIMIT {
            return Err(EncodeError::new("verdict evidence exceeds 65536 bytes"));
        }
        // Encode the remaining fields separately so evidence keeps every CBOR
        // value, including undefined, which serde cannot represent.
        let mut body = RecordBody::encode(&self)?;
        body.insert_record(embedded);
        Ok(body)
    }

    fn check_sender(&self) -> Result<(), &'static str> {
        if !matches!(
            self.reason.as_str(),
            "not_sent" | "fields_excluded" | "fields_changed" | "summary"
        ) {
            return Err("unknown verdict sender reason");
        }
        let valid_source = |source: &str| matches!(source, "sigma_hq" | "sigma_hq_emerging");
        if self
            .rule
            .as_ref()
            .is_some_and(|rule| !valid_source(&rule.source))
            || self
                .dropped
                .as_ref()
                .is_some_and(|items| items.iter().any(|item| !valid_source(&item.source)))
        {
            return Err("unsupported rule source for sender");
        }
        let summary = self.reason == "summary";
        if summary {
            if self.rule.is_some()
                || self.matched_kind.is_some()
                || self.matched_fields.is_some()
                || self.value_truncated.is_some()
                || self.dedup_key.is_some()
                || self.process_guid.is_some()
                || self.parent_process_guid.is_some()
                || self.image.is_some()
                || self.target_filename.is_some()
                || self.sha256.is_some()
                || self.event_record_id.is_some()
                || self.record.is_some()
                || self.record_truncated.is_some()
                || self.action.is_some()
                || self.minute.is_none()
                || !self.dropped.as_ref().is_some_and(|d| {
                    !d.is_empty()
                        && d.len() <= VERDICT_DROPPED_LIMIT
                        && d.iter().all(|v| v.count > 0)
                })
            {
                return Err("verdict summary fields violate sender rules");
            }
        } else if self.rule.is_none()
            || self.matched_kind.is_none()
            || !self.matched_fields.as_ref().is_some_and(|v| !v.is_empty())
            || self.value_truncated.is_none()
            || !self.dedup_key.as_ref().is_some_and(|v| !v.is_empty())
            || self.action.as_deref() != Some("none")
            || self.dropped.is_some()
            || self.minute.is_some()
            || self
                .matched_kind
                .is_some_and(|value| kind::family(value) == Some(kind::KindFamily::Verdict))
            || (self.record.is_some() && self.reason != "not_sent")
            || (self.record_truncated.is_some() != self.record.is_some())
        {
            return Err("verdict fields violate sender rules");
        }
        Ok(())
    }
}
