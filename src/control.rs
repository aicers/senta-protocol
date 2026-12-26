//! The control channel: the messages senta and REview exchange over a
//! control connection (ALPN `senta-control/1`), on top of the framing,
//! envelope, version negotiation and liveness of [`crate::connection`].
//!
//! The endpoint enrolls ([`EnrollRequest`], [`EnrollResultPoll`],
//! [`EnrollResult`]) and unenrolls ([`Unenroll`]), reports its state
//! ([`StatusReport`], sent when [`should_send_status_report`] says so),
//! receives signed documents ([`Documents`]) and acknowledges each
//! ([`DocumentAck`]), receives signed commands ([`Command`]) and answers
//! them ([`CommandResult`]), and is told when it is suspended
//! ([`SuspendNotice`]). [`ControlMessage`] holds any one of them:
//! [`ControlMessage::decode`] reads one from a received envelope's `t` and
//! body, and [`ControlMessage::to_frame`] encodes one. [`MESSAGE_KINDS`]
//! lists their `t`s, for the connection helper's known kinds.
//!
//! An active endpoint requests rule-pack bytes with [`BlobRequest`]; REview
//! answers with [`BlobChunk`] messages or [`BlobMissing`]. Endpoints that
//! support local verdict evaluation include [`RulePackStatus`] in their
//! status reports and report paused kinds with [`Problem::VerdictPaused`].
//!
//! A macOS endpoint lists the response commands it can carry out now in
//! [`ResponseStatus::commands`], each a [`CommandAvailability`], since they
//! depend on what the user approved on that Mac.
//!
//! Signed documents travel as JWS strings, carried exactly as received:
//! nothing here checks their compact form, header or signature. Taking a
//! chain, processing documents and judging commands belong to the state
//! machines of `auth`, which work on those strings.
//!
//! [`machine_id_hash`] computes the hardware identifier hash that
//! [`Hardware`] carries.
//!
//! # CBOR shape
//!
//! Every body, and every struct inside one, is a map with its field names
//! as text keys, decoded by [`crate::connection::cbor::from_slice`]: a map
//! holding a key twice at any depth fails to decode, a field the receiver
//! does not know is ignored at any depth, and a missing or mistyped
//! required field fails to decode. An optional field with no value is not
//! sent, and a missing key and a null both read as no value. A UUID is a
//! byte string of 16 bytes, a point in time integer nanoseconds since the
//! Unix epoch, a byte value a byte string, a JWS a text string, and an
//! integer an unsigned integer unless its type says otherwise.
//!
//! Command output maps have their own text representation for times, hashes
//! and quarantine ids; see [`OutputTimestamp`], [`OutputHash`] and
//! [`QuarantineId`]. [`StatusReport::addresses`] and [`PinnedIngress::ip`]
//! are IP address text. An output is embedded as a map, never a byte string.
//!
//! Result and status enums use snake_case text tags decoded by the rules of
//! [`crate::results`]: a variant without content is its tag as text, and
//! one with content the one-entry map `{tag: content}`. A tag this crate
//! does not know becomes `Other(tag)`, whether it comes as text or as a
//! one-entry map whose content is discarded; a known tag without content
//! that comes as a map is its variant; a known tag that needs content but
//! comes as text, a map with no entry or more than one, a map key that is
//! not text, and any value that is neither text nor a map are errors. A
//! field the receiver does not know is ignored in a content's field map
//! too. `Other(s)` encodes as the text `s`, so it survives a round trip
//! only when `s` is not one of the enum's tags.
//!
//! Shell directions, close reasons and query column types are closed text
//! enums and reject unknown tags. [`ClientFrame`] and [`ServerFrame`] use
//! external tagging with text for unit variants and one-entry maps for
//! variants with fields; unknown variants are rejected.
//!
//! ```
//! use senta_protocol::connection::Envelope;
//! use senta_protocol::control::{ControlMessage, SuspendNotice};
//! use senta_protocol::standing::SuspendReason;
//!
//! let frame = ControlMessage::from(SuspendNotice {
//!     reason: SuspendReason::Operator,
//! })
//! .to_frame()?;
//! let envelope = Envelope::parse(frame.payload())?;
//! let ControlMessage::SuspendNotice(notice) =
//!     ControlMessage::decode(envelope.t(), envelope.body())?
//! else {
//!     panic!("expected a suspend_notice");
//! };
//! assert_eq!(notice.reason, SuspendReason::Operator);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod blob;
pub use self::blob::{BlobChunk, BlobMissing, BlobRequest, InvalidBlobChunk, MAX_BLOB_CHUNK_BYTES};
mod hardware;
mod messages;
mod output;
mod shell;
pub use self::shell::{
    ClientFrame, ServerFrame, ShellClosed, ShellClosedAck, ShellData, ShellDirection,
};
mod status;
mod tags;
#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize, Serializer, ser::SerializeMap};

pub use self::hardware::{Hardware, InvalidMachineId, MachineId, machine_id_hash};
pub use self::messages::{
    BUNDLE_LIMIT, Bundle, BundleTooLarge, Command, CommandResult, ControlDecodeError,
    ControlMessage, DocumentAck, Documents, EnrollRequest, EnrollResult, EnrollResultPoll,
    EnrollToken, MESSAGE_KINDS, SuspendNotice, Unenroll, UninstallToken,
};
pub use self::output::{
    CancelEvidenceOutput, CommandOutput, EvidenceId, EvidenceMemoryOutput, EvidenceOutput,
    EvidenceStateBefore, IsolateOutput, KillProcessOutput, KilledProcess, ListProcessesOutput,
    OUTPUT_LIMIT, OpenShellOutput, OutputHash, OutputTimestamp, PinnedIngress, ProcessRow,
    QuarantineFileOutput, QuarantineId, QueryColumn, QueryColumnType, QueryValue,
    ReleaseIsolationOutput, RestoreFileOutput, RunQueryOutput, RunScriptOutput, ScriptStream,
    ShellSessionId, SkippedProcess, UploadEvidenceOutput, UploadedPart,
};
pub use self::status::{
    ClockStatus, CollectionStatus, CommandAvailability, DocumentSlot, EndpointStatus, EntryStatus,
    InUseDocument, MacosCollectionStatus, ResponseStatus, RulePackStatus, STATUS_REPORT_INTERVAL,
    StatusReport, SysmonStatus, TransportStatus, should_send_status_report,
};
pub use self::tags::{
    AuditPolicyState, CommandReadiness, DocumentSlotState, DocumentTarget, EnrollOutcome,
    EnrollRejectReason, IsolationState, KeyStorage, MacosApproval, MissingRequirement,
    PendingReason, Problem, ResponderFullDiskAccess, SysmonState,
};
pub use crate::evidence::{
    EvidenceFormat, MAX_COLLECT_FILE_BYTES, MAX_COLLECT_MEMORY_BYTES, MAX_COLLECT_TRIAGE_BYTES,
    MAX_EVIDENCE_SIZE, MAX_PART_SIZE, MAX_UPLOAD_PARTS, MIN_PART_SIZE, part_count, part_size,
};
pub use crate::investigation::{
    CLIENT_SHARE_BYTES, DEFAULT_QUERY_MAX_ROWS, DEFAULT_QUERY_TIMEOUT_SECS, MAX_QUERY_ROWS,
    MAX_QUERY_SQL_BYTES, MAX_QUERY_TIMEOUT_SECS, MAX_SHELL_PLAINTEXT_BYTES,
    MAX_SHELL_REQUESTER_CHARS, MAX_SHELL_TERMINAL_SIZE, SERVER_SHARE_BYTES,
    SHELL_FLOW_WINDOW_BYTES, SHELL_IDLE_SECS, SHELL_MAX_DURATION_SECS, ShellCloseReason, ShellKem,
};
pub use crate::response::{AllowEntry, AllowProtocol, Cidr};
pub use crate::script::{
    MAX_SCRIPT_BODY_BYTES, MAX_SCRIPT_PARAM_NAME_LEN, MAX_SCRIPT_PARAM_VALUE_BYTES,
    MAX_SCRIPT_PARAMS, MAX_SCRIPT_STREAM_BYTES, MAX_SCRIPT_TIMEOUT_SECS, MIN_SCRIPT_TIMEOUT_SECS,
};

/// A position in the key set's history: a recovery epoch and the key set
/// version within it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeysetPosition {
    /// The recovery epoch.
    pub recovery_epoch: u64,
    /// The key set version within the epoch.
    pub keyset_version: u64,
}

/// Serializes a variant with content as the one-entry map `{tag: content}`.
fn serialize_entry<S: Serializer, V: Serialize + ?Sized>(
    serializer: S,
    tag: &str,
    content: &V,
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(Some(1))?;
    map.serialize_entry(tag, content)?;
    map.end()
}
