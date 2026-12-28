//! The `control_cbor` and `active_list` vector files: control message
//! bodies and active list updates, each as its CBOR bytes and the JSON
//! view of those bytes.
//!
//! The JSON view follows the CBOR data model, with the fields a [`Schema`]
//! names written as UUID strings, RFC 3339 times or standard base64; the
//! README lays it out. [`view`] writes it from the bytes, and [`rebuild`]
//! turns it back into the CBOR data model to encode.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ciborium::Value;
use jiff::{SignedDuration, Timestamp};
use senta_protocol::auth::active_list::{EntryState, ListEntry, ListUpdate};
use senta_protocol::auth::jws::Typ;
use senta_protocol::connection::{ClockOffset, cbor};
use senta_protocol::control::{
    AllowEntry, AllowProtocol, AuditPolicyState, CancelEvidenceOutput, Cidr, ClockStatus,
    CollectionStatus, CommandAvailability, CommandOutput, CommandReadiness, CommandResult,
    DocumentSlot, DocumentSlotState, DocumentTarget, EndpointStatus, EnrollRequest, EnrollToken,
    EntryStatus, EvidenceFormat, EvidenceId, EvidenceMemoryOutput, EvidenceOutput,
    EvidenceStateBefore, Hardware, InUseDocument, IsolateOutput, IsolationState, KeyStorage,
    KeysetPosition, KillProcessOutput, KilledProcess, ListProcessesOutput, MachineId,
    MacosApproval, MacosCollectionStatus, MissingRequirement, OpenShellOutput, OutputHash,
    OutputTimestamp, PinnedIngress, Problem, ProcessRow, QuarantineFileOutput, QuarantineId,
    QueryColumn, QueryColumnType, QueryValue, ReleaseIsolationOutput, ResponderFullDiskAccess,
    ResponseStatus, RestoreFileOutput, RunQueryOutput, RunScriptOutput, ScriptStream,
    ShellCloseReason, ShellClosed, ShellClosedAck, ShellData, ShellDirection, ShellSessionId,
    SkippedProcess, StatusReport, SysmonState, SysmonStatus, TransportStatus, UploadEvidenceOutput,
    UploadedPart, machine_id_hash,
};
use senta_protocol::host::{CollectionMode, OsFamily, OsInfo};
use senta_protocol::results::{CommandResultKind, DocumentResult};
use senta_protocol::standing::SuspendReason;
use serde::Serialize;
use uuid::Uuid;

use crate::fixtures::{
    self, ATTEMPT, CUSTOMER, ENDPOINT, ENTRY, EVIDENCE, EvidenceSpec, GROUP, INSTALL_ID, KeyRing,
    MIB, OTHER_CUSTOMER, OTHER_ENDPOINT, SENTA_VERSION, agent_kid, bytes32, customer_kid, hw_salt,
    now,
};
use crate::json::J;
use crate::model::{
    ActiveListCase, Category, ControlCborCase, ControlMessageType, FORMAT_VERSION, VectorFile,
};

/// The enrollment token the enrollment requests carry: a fixed test value
/// in the form of a compact JWS, which nothing here verifies. Its segments
/// decode to `{"test":true}`, `{"token_id":"test"}` and `test-signature`.
pub const TEST_ENROLL_TOKEN: &str =
    "eyJ0ZXN0Ijp0cnVlfQ.eyJ0b2tlbl9pZCI6InRlc3QifQ.dGVzdC1zaWduYXR1cmU";

/// The Windows MachineGuid the hardware identities hash.
const MACHINE_GUID: &str = "{6F9619FF-8B86-D011-B42D-00C04FC964FF}";
/// The Linux machine-id the hardware identities hash.
const MACHINE_ID: &str = "0123456789abcdef0123456789abcdef";
/// The macOS IOPlatformUUID the hardware identities hash.
const PLATFORM_UUID: &str = "564D9A6C-2B1F-4E0A-9C3D-7A8B5E6F0123";

// --- the JSON view ------------------------------------------------------------------

/// Where a JSON view differs from the plain CBOR data model: the fields
/// that are UUIDs, points in time, and other byte strings, each a path of
/// member names, `[]` standing for every element of an array.
pub struct Schema {
    pub uuids: &'static [&'static [&'static str]],
    pub times: &'static [&'static [&'static str]],
    pub bytes: &'static [&'static [&'static str]],
}

pub const ENROLL_REQUEST: Schema = Schema {
    uuids: &[&["attempt_id"]],
    times: &[],
    bytes: &[&["hardware", "machine_id_hash"]],
};

pub const STATUS_REPORT: Schema = Schema {
    uuids: &[
        &["response", "isolation", "isolated", "command_id"],
        &["documents", "[]", "target", "group"],
        &["documents", "[]", "target", "endpoint"],
        &["documents", "[]", "target", "customer"],
        &["transport", "entries", "[]", "entry_id"],
        &[
            "problems",
            "[]",
            "quarantine_recovery_pending",
            "command_id",
        ],
    ],
    times: &[
        &["response", "isolation", "isolated", "since"],
        &["response", "isolation", "released_locally", "at"],
        &["transport", "entries", "[]", "last_success_at"],
        &["clock", "offset", "measured_at"],
        &["problems", "[]", "maintenance_mode", "until"],
        &["problems", "[]", "verdict_paused", "from"],
        &["problems", "[]", "verdict_paused", "to"],
    ],
    bytes: &[
        &["hardware", "machine_id_hash"],
        &["rule_pack", "pack_sha256"],
    ],
};

pub const COMMAND_RESULT: Schema = Schema {
    uuids: &[&["command_id"]],
    times: &[],
    bytes: &[
        &["output", "processes", "[]", "process_key"],
        &["output", "server_share"],
    ],
};

pub const SHELL_MESSAGE: Schema = Schema {
    uuids: &[&["session_id"]],
    times: &[],
    bytes: &[&["ct"]],
};

pub const BLOB_MESSAGE: Schema = Schema {
    uuids: &[],
    times: &[],
    bytes: &[&["sha256"], &["bytes"]],
};

pub const LIST_UPDATE: Schema = Schema {
    uuids: &[
        &["full", "entries", "[]", "endpoint_id"],
        &["full", "entries", "[]", "customer_endpoint_id"],
        &["diff", "upserts", "[]", "endpoint_id"],
        &["diff", "upserts", "[]", "customer_endpoint_id"],
        &["diff", "removals", "[]"],
    ],
    times: &[],
    bytes: &[
        &["full", "entries", "[]", "spki_sha256"],
        &["diff", "upserts", "[]", "spki_sha256"],
    ],
};

pub fn schema_of(message_type: ControlMessageType) -> &'static Schema {
    match message_type {
        ControlMessageType::BlobRequest
        | ControlMessageType::BlobChunk
        | ControlMessageType::BlobMissing => &BLOB_MESSAGE,
        ControlMessageType::CommandResult => &COMMAND_RESULT,
        ControlMessageType::EnrollRequest => &ENROLL_REQUEST,
        ControlMessageType::StatusReport => &STATUS_REPORT,
        ControlMessageType::ShellData
        | ControlMessageType::ShellClosed
        | ControlMessageType::ShellClosedAck => &SHELL_MESSAGE,
    }
}

/// One step into a value: a map's member, or an array's element.
#[derive(Clone)]
enum Step {
    Key(String),
    Index,
}

/// What the field at a path is, by the schema.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Uuid,
    Time,
    Bytes,
    Plain,
}

impl Schema {
    fn kind_at(&self, path: &[Step]) -> Kind {
        let matches = |pattern: &[&str]| {
            pattern.len() == path.len()
                && pattern.iter().zip(path).all(|(want, step)| match step {
                    Step::Key(key) => key == want,
                    Step::Index => *want == "[]",
                })
        };
        if self.uuids.iter().any(|pattern| matches(pattern)) {
            Kind::Uuid
        } else if self.times.iter().any(|pattern| matches(pattern)) {
            Kind::Time
        } else if self.bytes.iter().any(|pattern| matches(pattern)) {
            Kind::Bytes
        } else {
            Kind::Plain
        }
    }
}

fn at(path: &[Step]) -> String {
    let mut text = String::from("$");
    for step in path {
        match step {
            Step::Key(key) => {
                text.push('.');
                text.push_str(key);
            }
            Step::Index => text.push_str("[]"),
        }
    }
    text
}

/// Writes the JSON view of CBOR bytes, by `schema`.
pub fn view(bytes: &[u8], schema: &Schema) -> Result<J, String> {
    let value: Value = ciborium::from_reader(bytes).map_err(|error| format!("CBOR: {error}"))?;
    let mut path = Vec::new();
    view_value(&value, schema, &mut path)
}

fn view_value(value: &Value, schema: &Schema, path: &mut Vec<Step>) -> Result<J, String> {
    let kind = schema.kind_at(path);
    if query_value_path(path) {
        match value {
            Value::Bytes(bytes) => return Ok(J::obj([("$bytes", J::str(STANDARD.encode(bytes)))])),
            Value::Float(value) => {
                return Ok(J::obj([(
                    "$float64",
                    J::str(format!("{:016x}", value.to_bits())),
                )]));
            }
            _ => {}
        }
    }
    match (value, kind) {
        (Value::Bytes(bytes), Kind::Uuid) => {
            let bytes: [u8; 16] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| format!("{}: a UUID of {} bytes", at(path), bytes.len()))?;
            Ok(J::str(Uuid::from_bytes(bytes).hyphenated().to_string()))
        }
        (Value::Bytes(bytes), Kind::Bytes) => Ok(J::str(STANDARD.encode(bytes))),
        (Value::Integer(nanos), Kind::Time) => {
            let at_time = Timestamp::from_nanosecond(i128::from(*nanos))
                .map_err(|error| format!("{}: {error}", at(path)))?;
            Ok(J::str(at_time.to_string()))
        }
        (_, Kind::Uuid | Kind::Time | Kind::Bytes) => {
            Err(format!("{}: {value:?} is not of its kind", at(path)))
        }
        (Value::Bytes(_), Kind::Plain) => Err(format!(
            "{}: a byte string the schema does not name",
            at(path)
        )),
        (Value::Integer(integer), Kind::Plain) => {
            let integer = i128::from(*integer);
            match (u64::try_from(integer), i64::try_from(integer)) {
                (Ok(value), _) => Ok(J::Int(value)),
                (Err(_), Ok(value)) => Ok(J::Neg(value)),
                _ => Err(format!("{}: {integer} is out of range", at(path))),
            }
        }
        (Value::Text(text), Kind::Plain) => Ok(J::str(text)),
        (Value::Bool(value), Kind::Plain) => Ok(J::Bool(*value)),
        (Value::Null, Kind::Plain) => Ok(J::Null),
        (Value::Array(items), Kind::Plain) => {
            let mut out = Vec::new();
            for item in items {
                path.push(Step::Index);
                out.push(view_value(item, schema, path)?);
                path.pop();
            }
            Ok(J::Arr(out))
        }
        (Value::Map(members), Kind::Plain) => {
            let mut out = Vec::new();
            for (key, member) in members {
                let Value::Text(key) = key else {
                    return Err(format!("{}: a map key that is not text", at(path)));
                };
                path.push(Step::Key(key.clone()));
                out.push((key.clone(), view_value(member, schema, path)?));
                path.pop();
            }
            Ok(J::Obj(out))
        }
        (other, Kind::Plain) => Err(format!("{}: {other:?} has no JSON view", at(path))),
    }
}

/// Turns a JSON view back into the CBOR data model, by `schema`.
pub fn rebuild(view: &J, schema: &Schema) -> Result<Value, String> {
    let mut path = Vec::new();
    rebuild_value(view, schema, &mut path)
}

fn query_value_path(path: &[Step]) -> bool {
    matches!(path, [Step::Key(output), Step::Key(rows), Step::Index, Step::Index] if output == "output" && rows == "rows")
}
fn rebuild_value(view: &J, schema: &Schema, path: &mut Vec<Step>) -> Result<Value, String> {
    if query_value_path(path) {
        if let Some(J::Str(text)) = view.get("$bytes") {
            return STANDARD
                .decode(text)
                .map(Value::Bytes)
                .map_err(|e| e.to_string());
        }
        if let Some(J::Str(text)) = view.get("$float64") {
            return u64::from_str_radix(text, 16)
                .map(|bits| Value::Float(f64::from_bits(bits)))
                .map_err(|e| e.to_string());
        }
    }
    let kind = schema.kind_at(path);
    match (view, kind) {
        (J::Str(text), Kind::Uuid) => {
            let id = Uuid::try_parse(text).map_err(|error| format!("{}: {error}", at(path)))?;
            if id.hyphenated().to_string() != *text {
                return Err(format!("{}: {text} is not a lowercase UUID", at(path)));
            }
            Ok(Value::Bytes(id.as_bytes().to_vec()))
        }
        (J::Str(text), Kind::Bytes) => STANDARD
            .decode(text)
            .map(Value::Bytes)
            .map_err(|error| format!("{}: {error}", at(path))),
        (J::Str(text), Kind::Time) => {
            let time: Timestamp = text
                .parse()
                .map_err(|error| format!("{}: {error}", at(path)))?;
            let nanos = i64::try_from(time.as_nanosecond())
                .map_err(|_| format!("{}: {text} is out of range", at(path)))?;
            Ok(Value::Integer(nanos.into()))
        }
        (_, Kind::Uuid | Kind::Time | Kind::Bytes) => {
            Err(format!("{}: {view} is not a string", at(path)))
        }
        (J::Null, Kind::Plain) => Ok(Value::Null),
        (J::Bool(value), Kind::Plain) => Ok(Value::Bool(*value)),
        (J::Int(value), Kind::Plain) => Ok(Value::Integer((*value).into())),
        (J::Neg(value), Kind::Plain) => Ok(Value::Integer((*value).into())),
        (J::Str(text), Kind::Plain) => Ok(Value::Text(text.clone())),
        (J::Arr(items), Kind::Plain) => {
            let mut out = Vec::new();
            for item in items {
                path.push(Step::Index);
                out.push(rebuild_value(item, schema, path)?);
                path.pop();
            }
            Ok(Value::Array(out))
        }
        (J::Obj(members), Kind::Plain) => {
            let mut out = Vec::new();
            for (key, member) in members {
                path.push(Step::Key(key.clone()));
                out.push((
                    Value::Text(key.clone()),
                    rebuild_value(member, schema, path)?,
                ));
                path.pop();
            }
            Ok(Value::Map(out))
        }
        (J::Raw(_), Kind::Plain) => Err(format!("{}: raw JSON text", at(path))),
    }
}

pub fn b64_standard(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn b64_standard_decode(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text).ok()
}

fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    cbor::to_vec(value).expect("every case value encodes")
}

// --- the values -----------------------------------------------------------------------

fn uuid(text: &str) -> Uuid {
    Uuid::try_parse(text).expect("a fixed UUID")
}

/// The id of the active list entry numbered `n`.
fn list_endpoint(n: u8) -> Uuid {
    uuid(&format!("e0eebc99-9c0b-4ef8-bb6d-6bb9bd380a{n:02x}"))
}

/// A point in time with a fraction, to show nanoseconds in the view.
fn fractional_time() -> Timestamp {
    now() - SignedDuration::new(90, 123_456_789)
}

fn windows_hardware() -> Hardware {
    Hardware {
        machine_id_hash: machine_id_hash(MachineId::Windows(MACHINE_GUID), &hw_salt())
            .expect("a fixed MachineGuid"),
        smbios_uuid: Some("4c4c4544-0042-3510-8051-b4c04f4a4d32".to_owned()),
        smbios_serial: Some("5XQ8VD2".to_owned()),
    }
}

fn linux_hardware() -> Hardware {
    Hardware {
        machine_id_hash: machine_id_hash(MachineId::Linux(MACHINE_ID), &hw_salt())
            .expect("a fixed machine-id"),
        smbios_uuid: None,
        smbios_serial: None,
    }
}

fn macos_hardware() -> Hardware {
    Hardware {
        machine_id_hash: machine_id_hash(MachineId::Macos(PLATFORM_UUID), &hw_salt())
            .expect("a fixed IOPlatformUUID"),
        smbios_uuid: None,
        smbios_serial: Some("C02XK0ABJGH5".to_owned()),
    }
}

fn windows_os() -> OsInfo {
    OsInfo {
        family: OsFamily::Windows,
        version: "10.0.22631".to_owned(),
    }
}

fn linux_os() -> OsInfo {
    OsInfo {
        family: OsFamily::Linux,
        version: "6.8.0-45-generic".to_owned(),
    }
}

fn macos_os() -> OsInfo {
    OsInfo {
        family: OsFamily::Macos,
        version: "15.5".to_owned(),
    }
}

/// An enrollment request case: its name, description and value.
pub struct EnrollRequestCase {
    pub variant: &'static str,
    pub description: &'static str,
    pub value: EnrollRequest,
}

pub fn enroll_requests() -> Vec<EnrollRequestCase> {
    vec![
        EnrollRequestCase {
            variant: "with_smbios",
            description: "A Windows endpoint's request whose hardware carries both SMBIOS fields.",
            value: EnrollRequest {
                attempt_id: uuid(ATTEMPT),
                trusted_keyset: KeysetPosition {
                    recovery_epoch: 1,
                    keyset_version: 1,
                },
                trusted_recovery_key_version: 1,
                enroll_token: EnrollToken::new(TEST_ENROLL_TOKEN.to_owned()),
                hardware: windows_hardware(),
                hostname: "ws-0042.acme.example".to_owned(),
                os: windows_os(),
                senta_version: SENTA_VERSION.to_owned(),
                key_storage: KeyStorage::Tpm,
                vdi_mode: false,
            },
        },
        EnrollRequestCase {
            variant: "without_smbios",
            description: "A Linux endpoint's request in VDI mode whose hardware carries neither SMBIOS field.",
            value: EnrollRequest {
                attempt_id: uuid(ATTEMPT),
                trusted_keyset: KeysetPosition {
                    recovery_epoch: 2,
                    keyset_version: 7,
                },
                trusted_recovery_key_version: 3,
                enroll_token: EnrollToken::new(TEST_ENROLL_TOKEN.to_owned()),
                hardware: linux_hardware(),
                hostname: "vdi-pool-17".to_owned(),
                os: linux_os(),
                senta_version: "1.2.0-rc.1".to_owned(),
                key_storage: KeyStorage::File,
                vdi_mode: true,
            },
        },
    ]
}

fn endpoint_status(os: OsInfo, key_storage: KeyStorage) -> EndpointStatus {
    EndpointStatus {
        senta_version: SENTA_VERSION.to_owned(),
        os,
        key_storage,
        keyset: KeysetPosition {
            recovery_epoch: 1,
            keyset_version: 2,
        },
        recovery_key_version: 1,
    }
}

/// A slot of `typ` with every optional field left out.
fn bare_slot(typ: &str, state: DocumentSlotState) -> DocumentSlot {
    DocumentSlot {
        typ: typ.to_owned(),
        target: None,
        verified_version: None,
        applied_version: None,
        state,
        in_use: None,
        untrusted: false,
    }
}

fn quiet_transport(entries: Vec<EntryStatus>) -> TransportStatus {
    TransportStatus {
        entries,
        buffered_records: 0,
        buffered_bytes: 0,
        dropped_ranges: 0,
        unsupported_dropped: 0,
    }
}

fn no_clock() -> ClockStatus {
    ClockStatus {
        offset: None,
        exceeds_tolerance: false,
    }
}

/// Every value of `Problem`, in the order the crate declares them, with
/// `signature_rejected` both with and without its optional fields.
fn every_problem() -> Vec<Problem> {
    vec![
        Problem::SignatureRejected {
            typ: Some("senta-policy".to_owned()),
            kid: Some(customer_kid(2)),
            result: DocumentResult::BadSignature,
        },
        Problem::SignatureRejected {
            typ: None,
            kid: None,
            result: DocumentResult::KeysetGap {
                have_epoch: 1,
                have_version: 2,
            },
        },
        Problem::UnknownKid {
            kid: customer_kid(9),
        },
        Problem::KeysetGap,
        Problem::UpdateFailed,
        Problem::UpdateRolledBack,
        Problem::SourceUnreachable,
        Problem::PriorEpochState,
        Problem::SysmonMissing,
        Problem::ClockSkew,
        Problem::InstallConfigInvalid,
        Problem::SysmonStopped,
        Problem::SysmonConfigChanged,
        Problem::UnexpectedRestart,
        Problem::Other("disk_full".to_owned()),
    ]
}

/// A status report case: its name, description and value.
pub struct StatusReportCase {
    pub variant: &'static str,
    pub description: &'static str,
    pub value: StatusReport,
}

#[allow(clippy::too_many_lines)] // Each case written out in full, field by field.
pub fn status_reports() -> Vec<StatusReportCase> {
    let mut reports = vec![
        StatusReportCase {
            variant: "optional_fields_absent",
            description: "Every optional field left out: a slot with no target, versions or in_use, a Sysmon with no version, an entry with no last_success_at, no clock offset, no SMBIOS fields, and no problem.",
            value: StatusReport {
                rule_pack: None,
                response: None,
                addresses: Vec::new(),
                endpoint: endpoint_status(linux_os(), KeyStorage::File),
                documents: vec![bare_slot("senta-addresses", DocumentSlotState::Current)],
                collection: CollectionStatus {
                    collection_mode: CollectionMode::Essential,
                    sysmon: SysmonStatus {
                        state: SysmonState::Absent,
                        version: None,
                    },
                    audit_policy: AuditPolicyState::Off,
                    macos: None,
                },
                transport: quiet_transport(vec![EntryStatus {
                    entry_id: uuid(ENTRY),
                    last_success_at: None,
                }]),
                clock: no_clock(),
                hardware: linux_hardware(),
                problems: Vec::new(),
            },
        },
        StatusReportCase {
            variant: "empty_lists",
            description: "No document slot, no telemetry entry and no problem.",
            value: StatusReport {
                rule_pack: None,
                response: None,
                addresses: Vec::new(),
                endpoint: endpoint_status(linux_os(), KeyStorage::File),
                documents: Vec::new(),
                collection: CollectionStatus {
                    collection_mode: CollectionMode::Essential,
                    sysmon: SysmonStatus {
                        state: SysmonState::Builtin,
                        version: None,
                    },
                    audit_policy: AuditPolicyState::Applied,
                    macos: None,
                },
                transport: quiet_transport(Vec::new()),
                clock: no_clock(),
                hardware: linux_hardware(),
                problems: Vec::new(),
            },
        },
        StatusReportCase {
            variant: "optional_fields_present",
            description: "Every optional field present: slots with each target and slot state, versions and a document in use from a prior epoch, a Sysmon version, a last success with nanoseconds, a negative clock offset and both SMBIOS fields.",
            value: StatusReport {
                rule_pack: None,
                response: None,
                addresses: Vec::new(),
                endpoint: endpoint_status(windows_os(), KeyStorage::Dpapi),
                documents: vec![
                    DocumentSlot {
                        typ: "senta-policy".to_owned(),
                        target: Some(DocumentTarget::Group(uuid(GROUP))),
                        verified_version: Some(1_767_225_600_000),
                        applied_version: Some(1_767_225_600_000),
                        state: DocumentSlotState::Current,
                        in_use: None,
                        untrusted: false,
                    },
                    DocumentSlot {
                        typ: "senta-assign".to_owned(),
                        target: Some(DocumentTarget::Endpoint(uuid(ENDPOINT))),
                        verified_version: Some(1_767_225_660_000),
                        applied_version: None,
                        state: DocumentSlotState::Halted {
                            reason: "group not found".to_owned(),
                        },
                        in_use: Some(InUseDocument {
                            recovery_epoch: 1,
                            version: 1_767_139_200_000,
                        }),
                        untrusted: true,
                    },
                    DocumentSlot {
                        typ: "senta-update".to_owned(),
                        target: Some(DocumentTarget::Group(uuid(GROUP))),
                        verified_version: Some(1_767_225_720_000),
                        applied_version: Some(1_767_225_600_000),
                        state: DocumentSlotState::Pending,
                        in_use: None,
                        untrusted: false,
                    },
                    DocumentSlot {
                        typ: "senta-update".to_owned(),
                        target: Some(DocumentTarget::Endpoint(uuid(ENDPOINT))),
                        verified_version: Some(1_767_225_780_000),
                        applied_version: None,
                        state: DocumentSlotState::PendingOffTarget,
                        in_use: None,
                        untrusted: false,
                    },
                    DocumentSlot {
                        typ: "senta-keyset".to_owned(),
                        target: Some(DocumentTarget::Customer(uuid(CUSTOMER))),
                        verified_version: Some(2),
                        applied_version: Some(2),
                        state: DocumentSlotState::Current,
                        in_use: None,
                        untrusted: false,
                    },
                    DocumentSlot {
                        typ: "senta-install-config".to_owned(),
                        target: Some(DocumentTarget::Install(INSTALL_ID.to_owned())),
                        verified_version: None,
                        applied_version: None,
                        state: DocumentSlotState::Current,
                        in_use: None,
                        untrusted: false,
                    },
                ],
                collection: CollectionStatus {
                    collection_mode: CollectionMode::Extended,
                    sysmon: SysmonStatus {
                        state: SysmonState::Standalone,
                        version: Some("15.15".to_owned()),
                    },
                    audit_policy: AuditPolicyState::GpoManaged,
                    macos: None,
                },
                transport: TransportStatus {
                    entries: vec![EntryStatus {
                        entry_id: uuid(ENTRY),
                        last_success_at: Some(fractional_time()),
                    }],
                    buffered_records: 1_024,
                    buffered_bytes: 1_048_576,
                    dropped_ranges: 2,
                    unsupported_dropped: 7,
                },
                clock: ClockStatus {
                    offset: Some(ClockOffset {
                        offset_ms: -1_500,
                        uncertainty_ms: 20,
                        measured_at: now(),
                    }),
                    exceeds_tolerance: false,
                },
                hardware: windows_hardware(),
                problems: vec![Problem::SourceUnreachable],
            },
        },
        StatusReportCase {
            variant: "every_problem",
            description: "Every Problem value, the three tampering signs and an unknown tag among them, with a clock offset beyond one hour.",
            value: StatusReport {
                rule_pack: None,
                response: None,
                addresses: Vec::new(),
                endpoint: endpoint_status(windows_os(), KeyStorage::Tpm),
                documents: vec![bare_slot("senta-addresses", DocumentSlotState::Current)],
                collection: CollectionStatus {
                    collection_mode: CollectionMode::Extended,
                    sysmon: SysmonStatus {
                        state: SysmonState::Standalone,
                        version: Some("15.15".to_owned()),
                    },
                    audit_policy: AuditPolicyState::Applied,
                    macos: None,
                },
                transport: quiet_transport(vec![EntryStatus {
                    entry_id: uuid(ENTRY),
                    last_success_at: Some(now()),
                }]),
                clock: ClockStatus {
                    offset: Some(ClockOffset {
                        offset_ms: 3_600_001,
                        uncertainty_ms: 5,
                        measured_at: now(),
                    }),
                    exceeds_tolerance: true,
                },
                hardware: windows_hardware(),
                problems: every_problem(),
            },
        },
        StatusReportCase {
            variant: "unknown_tags",
            description: "A tag this crate does not know in each field that takes one, read as Other.",
            value: StatusReport {
                rule_pack: None,
                response: None,
                addresses: Vec::new(),
                endpoint: endpoint_status(
                    OsInfo {
                        family: OsFamily::Other("freebsd".to_owned()),
                        version: "14.1".to_owned(),
                    },
                    KeyStorage::Other("hsm".to_owned()),
                ),
                documents: vec![DocumentSlot {
                    typ: "senta-future".to_owned(),
                    target: Some(DocumentTarget::Other("fleet".to_owned())),
                    verified_version: None,
                    applied_version: None,
                    state: DocumentSlotState::Other("frozen".to_owned()),
                    in_use: None,
                    untrusted: false,
                }],
                collection: CollectionStatus {
                    collection_mode: CollectionMode::Other("forensic".to_owned()),
                    sysmon: SysmonStatus {
                        state: SysmonState::Other("embedded".to_owned()),
                        version: None,
                    },
                    audit_policy: AuditPolicyState::Other("partial".to_owned()),
                    macos: None,
                },
                transport: quiet_transport(Vec::new()),
                clock: no_clock(),
                hardware: linux_hardware(),
                problems: vec![Problem::Other("disk_full".to_owned())],
            },
        },
    ];
    let mut value = reports.first().unwrap().value.clone();
    value.problems = vec![
        Problem::TamperRepaired {
            target: "sysmon_service".into(),
        },
        Problem::TamperRepaired {
            target: "future_target".into(),
        },
        Problem::MaintenanceMode {
            until: now() + SignedDuration::from_hours(1),
        },
    ];
    reports.push(StatusReportCase {
        variant: "collection_depth_problems",
        description: "Restored targets (known and unknown) and the maintenance mode end time.",
        value,
    });
    for (variant, isolation) in [
        ("response_none", IsolationState::None),
        (
            "response_isolated",
            IsolationState::Isolated {
                since: now(),
                command_id: uuid(ENDPOINT),
            },
        ),
        (
            "response_released_locally",
            IsolationState::ReleasedLocally { at: now() },
        ),
        (
            "response_unknown",
            IsolationState::Unknown {
                last_error: "firewall unavailable".into(),
            },
        ),
    ] {
        let mut value = reports.first().unwrap().value.clone();
        value.response = Some(ResponseStatus {
            isolation,
            applied: false,
            last_error: Some("application failed".into()),
            quarantined_files: 3,
            commands: None,
        });
        value.addresses = vec!["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        reports.push(StatusReportCase {
            variant,
            description: "Response state and IPv4/IPv6 host addresses as text.",
            value,
        });
    }
    let mut value = reports.first().unwrap().value.clone();
    value.problems = vec![Problem::QuarantineStagingLost {
        path: "/tmp/example".into(),
        device: 42,
        inode: 12345,
    }];
    reports.push(StatusReportCase {
        variant: "quarantine_staging_lost",
        description: "A missing quarantine staging directory.",
        value,
    });
    let mut value = reports.first().unwrap().value.clone();
    value.problems = vec![Problem::QuarantineRecoveryPending {
        command_id: uuid(&fixtures::command_id(1)),
    }];
    reports.push(StatusReportCase {
        variant: "quarantine_recovery_pending",
        description: "A quarantine command whose recovery has not finished, by its command id.",
        value,
    });
    let mut value = reports.first().unwrap().value.clone();
    value.rule_pack = Some(senta_protocol::control::RulePackStatus {
        verified_version: Some(3),
        applied_version: Some(2),
        pack_sha256: Some([7; 32]),
        rule_count: 4000,
        compile_error: Some("invalid rule".into()),
        summarized_verdicts: 123,
        undetermined_records: 4,
        paused_kinds: vec![1, 1001],
    });
    value.problems = vec![Problem::VerdictPaused {
        kind: 1,
        from: now(),
        to: now() + SignedDuration::from_mins(1),
    }];
    reports.push(StatusReportCase {
        variant: "rule_pack",
        description: "Rule-pack state and cumulative verdict counters with a paused kind.",
        value,
    });
    reports.extend(macos_reports());
    reports
}

/// The status reports of a macOS endpoint.
fn macos_reports() -> Vec<StatusReportCase> {
    let report = |macos, problems| StatusReport {
        rule_pack: None,
        response: None,
        addresses: Vec::new(),
        endpoint: endpoint_status(macos_os(), KeyStorage::SecureEnclave),
        documents: Vec::new(),
        collection: CollectionStatus {
            collection_mode: CollectionMode::Extended,
            sysmon: SysmonStatus {
                state: SysmonState::Absent,
                version: None,
            },
            audit_policy: AuditPolicyState::Off,
            macos: Some(macos),
        },
        transport: quiet_transport(Vec::new()),
        clock: no_clock(),
        hardware: macos_hardware(),
        problems,
    };
    let with_versions = MacosCollectionStatus {
        es_extension: MacosApproval::Approved,
        full_disk_access: MacosApproval::Approved,
        content_filter: MacosApproval::Approved,
        es_extension_version: Some(SENTA_VERSION.to_owned()),
        content_filter_version: Some("7".to_owned()),
        es_dropped: 12,
        link_dropped: 3,
        responder_full_disk_access: None,
    };
    let without_versions = MacosCollectionStatus {
        es_extension: MacosApproval::Pending,
        full_disk_access: MacosApproval::Revoked,
        content_filter: MacosApproval::Approved,
        es_extension_version: None,
        content_filter_version: None,
        es_dropped: 0,
        link_dropped: 0,
        responder_full_disk_access: None,
    };
    let unknown_approval = MacosCollectionStatus {
        content_filter: MacosApproval::Other("deferred".to_owned()),
        ..with_versions.clone()
    };
    let with_engine_access = |access| MacosCollectionStatus {
        responder_full_disk_access: Some(access),
        ..with_versions.clone()
    };
    let with_commands = |commands| StatusReport {
        response: Some(ResponseStatus {
            isolation: IsolationState::None,
            applied: true,
            last_error: None,
            quarantined_files: 0,
            commands: Some(commands),
        }),
        ..report(with_versions.clone(), Vec::new())
    };
    let missing = |target: &str| Problem::MacosApprovalMissing {
        target: target.to_owned(),
    };
    let outdated = |target: &str| Problem::MacosExtensionOutdated {
        target: target.to_owned(),
    };
    vec![
        StatusReportCase {
            variant: "macos_with_versions",
            description: "A macOS endpoint with every approval and both extension versions; sysmon is none, audit_policy off, and the hardware has a serial number but no smbios_uuid.",
            value: report(with_versions.clone(), Vec::new()),
        },
        StatusReportCase {
            variant: "macos_without_versions",
            description: "A macOS endpoint with a pending and a revoked approval and neither extension version.",
            value: report(without_versions, Vec::new()),
        },
        StatusReportCase {
            variant: "macos_unknown_approval",
            description: "A macOS approval tag this crate does not know, read as Other.",
            value: report(unknown_approval, Vec::new()),
        },
        StatusReportCase {
            variant: "macos_problems",
            description: "macos_approval_missing and macos_extension_outdated with each known target and an unknown one.",
            value: report(
                with_versions.clone(),
                vec![
                    missing("es_extension"),
                    missing("full_disk_access"),
                    missing("content_filter"),
                    missing("future_target"),
                    outdated("es_extension"),
                    outdated("content_filter"),
                    outdated("future_target"),
                ],
            ),
        },
        StatusReportCase {
            variant: "macos_commands",
            description: "The response commands with every state and every missing requirement, put together to cover them, not as one Mac would report them.",
            value: with_commands(every_command_readiness()),
        },
        StatusReportCase {
            variant: "macos_commands_empty",
            description: "An empty commands list: a version that knows the field and has no response command yet, unlike a report without the field.",
            value: with_commands(Vec::new()),
        },
        StatusReportCase {
            variant: "macos_commands_unknown_values",
            description: "A command kind, a state and a missing requirement this crate does not know, each kept as it is.",
            value: with_commands(vec![
                command("future_command", CommandReadiness::Ready, &[]),
                command(
                    "isolate",
                    CommandReadiness::Other("degraded".to_owned()),
                    &[
                        MissingRequirement::ContentFilter,
                        MissingRequirement::Other("future_requirement".to_owned()),
                    ],
                ),
            ]),
        },
        StatusReportCase {
            variant: "macos_responder_full_disk_access_pending",
            description: "The engine's full disk access never approved, while that of the ES extension is; no problem is raised.",
            value: report(
                with_engine_access(ResponderFullDiskAccess::Pending),
                Vec::new(),
            ),
        },
        StatusReportCase {
            variant: "macos_responder_full_disk_access_approved",
            description: "The engine's full disk access approved.",
            value: report(
                with_engine_access(ResponderFullDiskAccess::Approved),
                Vec::new(),
            ),
        },
        StatusReportCase {
            variant: "macos_responder_full_disk_access_partial",
            description: "The engine can open only some of the folders checked.",
            value: report(
                with_engine_access(ResponderFullDiskAccess::Partial),
                Vec::new(),
            ),
        },
        StatusReportCase {
            variant: "macos_responder_full_disk_access_revoked",
            description: "The engine's full disk access withdrawn after it was approved.",
            value: report(
                with_engine_access(ResponderFullDiskAccess::Revoked),
                Vec::new(),
            ),
        },
        StatusReportCase {
            variant: "macos_responder_full_disk_access_unknown",
            description: "An engine full disk access tag this crate does not know, read as Other.",
            value: report(
                with_engine_access(ResponderFullDiskAccess::Other("deferred".to_owned())),
                Vec::new(),
            ),
        },
        StatusReportCase {
            variant: "quarantine_recovery_blocked",
            description: "The cleanup after an interrupted quarantine that macOS prevents, by the original file path.",
            value: report(
                with_engine_access(ResponderFullDiskAccess::Revoked),
                vec![Problem::QuarantineRecoveryBlocked {
                    path: "/Users/kim/Library/Mail/example.dmg".to_owned(),
                }],
            ),
        },
    ]
}

fn command(
    kind: &str,
    state: CommandReadiness,
    missing: &[MissingRequirement],
) -> CommandAvailability {
    CommandAvailability {
        kind: kind.to_owned(),
        state,
        missing: missing.to_vec(),
    }
}

/// Command entries with every known readiness and missing requirement.
fn every_command_readiness() -> Vec<CommandAvailability> {
    vec![
        command(
            "isolate",
            CommandReadiness::Blocked,
            &[
                MissingRequirement::ContentFilter,
                MissingRequirement::FilterOutdated,
            ],
        ),
        command("release_isolation", CommandReadiness::Ready, &[]),
        command(
            "list_processes",
            CommandReadiness::Blocked,
            &[MissingRequirement::Responder],
        ),
        command(
            "kill_process",
            CommandReadiness::Limited,
            &[MissingRequirement::Es],
        ),
        command(
            "run_script",
            CommandReadiness::Limited,
            &[
                MissingRequirement::ResponderFullDiskAccess,
                MissingRequirement::Es,
            ],
        ),
    ]
}

/// An active list update case: its name, description and value.
pub struct ListUpdateCase {
    pub variant: &'static str,
    pub description: &'static str,
    pub value: ListUpdate,
}

/// One entry in each of the five forms of state.
fn every_state_entries() -> Vec<ListEntry> {
    let states = [
        EntryState::Active,
        EntryState::LicensePending,
        EntryState::Suspended {
            reason: SuspendReason::Revoked,
        },
        EntryState::Suspended {
            reason: SuspendReason::Operator,
        },
        EntryState::Suspended {
            reason: SuspendReason::License,
        },
    ];
    states
        .into_iter()
        .zip(1_u8..)
        .map(|(state, n)| ListEntry {
            endpoint_id: list_endpoint(n),
            spki_sha256: bytes32(&format!("active list spki {n}")),
            customer_endpoint_id: uuid(if n % 2 == 1 { CUSTOMER } else { OTHER_CUSTOMER }),
            state,
        })
        .collect()
}

pub fn list_updates() -> Vec<ListUpdateCase> {
    vec![
        ListUpdateCase {
            variant: "full_every_state",
            description: "A whole list of five entries, one in each form of state.",
            value: ListUpdate::Full {
                version: 1_767_225_600_000,
                entries: every_state_entries(),
            },
        },
        ListUpdateCase {
            variant: "full_empty",
            description: "A whole list with no entry.",
            value: ListUpdate::Full {
                version: 1,
                entries: Vec::new(),
            },
        },
        ListUpdateCase {
            variant: "diff_every_state",
            description: "A change upserting five entries, one in each form of state, and removing two endpoints.",
            value: ListUpdate::Diff {
                base_version: 1_767_225_600_000,
                version: 1_767_225_600_001,
                upserts: every_state_entries(),
                removals: vec![uuid(ENDPOINT), uuid(OTHER_ENDPOINT)],
            },
        },
        ListUpdateCase {
            variant: "diff_removals_only",
            description: "A change that only removes one endpoint.",
            value: ListUpdate::Diff {
                base_version: 7,
                version: 8,
                upserts: Vec::new(),
                removals: vec![list_endpoint(3)],
            },
        },
    ]
}

// --- the files ------------------------------------------------------------------------

fn control_case<T: Serialize>(
    message_type: ControlMessageType,
    variant: &str,
    description: &str,
    value: &T,
) -> ControlCborCase {
    let bytes = encode(value);
    let prefix = match message_type {
        ControlMessageType::BlobRequest => "blob_request",
        ControlMessageType::BlobChunk => "blob_chunk",
        ControlMessageType::BlobMissing => "blob_missing",
        ControlMessageType::CommandResult => "command_result",
        ControlMessageType::EnrollRequest => "enroll_request",
        ControlMessageType::StatusReport => "status_report",
        ControlMessageType::ShellData => "shell_data",
        ControlMessageType::ShellClosed => "shell_closed",
        ControlMessageType::ShellClosedAck => "shell_closed_ack",
    };
    ControlCborCase {
        name: format!("{prefix}:{variant}"),
        description: description.to_owned(),
        message_type,
        value: view(&bytes, schema_of(message_type)).expect("every case has a view"),
        cbor: b64_standard(&bytes),
    }
}

pub fn control_file() -> VectorFile<ControlCborCase> {
    let mut cases = Vec::new();
    for case in enroll_requests() {
        cases.push(control_case(
            ControlMessageType::EnrollRequest,
            case.variant,
            case.description,
            &case.value,
        ));
    }
    for case in status_reports() {
        cases.push(control_case(
            ControlMessageType::StatusReport,
            case.variant,
            case.description,
            &case.value,
        ));
    }
    for case in command_results() {
        cases.push(control_case(
            ControlMessageType::CommandResult,
            case.variant,
            "A kind-specific output map embedded directly in the command result.",
            &case.value,
        ));
    }
    cases.push(control_case(
        ControlMessageType::BlobRequest,
        "request",
        "Request pack bytes.",
        &senta_protocol::control::BlobRequest { sha256: [7; 32] },
    ));
    cases.push(control_case(
        ControlMessageType::BlobMissing,
        "missing",
        "Pack bytes unavailable.",
        &senta_protocol::control::BlobMissing { sha256: [7; 32] },
    ));
    cases.push(control_case(
        ControlMessageType::BlobChunk,
        "final",
        "A final blob chunk.",
        &senta_protocol::control::BlobChunk::new([7; 32], 0, 3, vec![1, 2, 3]).unwrap(),
    ));
    let id = uuid(EVIDENCE);
    cases.push(control_case(
        ControlMessageType::ShellData,
        "s2c",
        "Opaque relay body, without envelope or length prefix.",
        &ShellData {
            session_id: id,
            dir: ShellDirection::S2c,
            seq: 0,
            ct: vec![7; 24],
        },
    ));
    cases.push(control_case(
        ControlMessageType::ShellClosed,
        "exited",
        "The copied reason is unauthenticated.",
        &ShellClosed {
            session_id: id,
            reason: ShellCloseReason::Exited,
            statement_jws: shell_statement(false),
        },
    ));
    cases.push(control_case(
        ControlMessageType::ShellClosedAck,
        "ack",
        "REview acknowledges the closure.",
        &ShellClosedAck { session_id: id },
    ));
    VectorFile {
        format_version: FORMAT_VERSION,
        category: Category::ControlCbor,
        keys: Vec::new(),
        cases,
    }
}

pub fn active_list_file() -> VectorFile<ActiveListCase> {
    let cases = list_updates()
        .into_iter()
        .map(|case| {
            let bytes = case.value.encode().expect("every case value encodes");
            ActiveListCase {
                name: format!("list_update:{}", case.variant),
                description: case.description.to_owned(),
                value: view(&bytes, &LIST_UPDATE).expect("every case has a view"),
                cbor: b64_standard(&bytes),
            }
        })
        .collect();
    VectorFile {
        format_version: FORMAT_VERSION,
        category: Category::ActiveList,
        keys: Vec::new(),
        cases,
    }
}

pub struct CommandResultCase {
    pub variant: &'static str,
    pub value: CommandResult,
}
pub fn command_results() -> Vec<CommandResultCase> {
    fn result<T: Serialize>(variant: &'static str, output: &T) -> CommandResultCase {
        CommandResultCase {
            variant,
            value: CommandResult {
                command_id: uuid(ENDPOINT),
                result: CommandResultKind::Done,
                bundle: None,
                output: Some(CommandOutput::encode(output).unwrap()),
            },
        }
    }
    let at = OutputTimestamp::new(now()).unwrap();
    let mut cases = vec![
        result(
            "open_shell",
            &OpenShellOutput {
                session_id: ShellSessionId::new(uuid(EVIDENCE)),
                server_share: vec![8; 1120],
                handshake_jws: shell_statement(true),
                started_at: at,
            },
        ),
        result(
            "run_query",
            &RunQueryOutput {
                columns: [
                    QueryColumnType::Null,
                    QueryColumnType::Integer,
                    QueryColumnType::Real,
                    QueryColumnType::Text,
                    QueryColumnType::Blob,
                ]
                .into_iter()
                .enumerate()
                .map(|(i, ty)| QueryColumn {
                    name: format!("c{i}"),
                    r#type: ty,
                })
                .collect(),
                rows: vec![vec![
                    QueryValue::Null,
                    QueryValue::Integer(-42),
                    QueryValue::Real(1.5),
                    QueryValue::Text("hello".into()),
                    QueryValue::Blob(vec![0, 255]),
                ]],
                row_count: 1,
                truncated: true,
                duration_ms: 12,
                warnings: vec!["row limit".into()],
            },
        ),
        result(
            "isolate",
            &IsolateOutput {
                pinned: vec![PinnedIngress {
                    ip: "192.0.2.10".parse().unwrap(),
                    port: 443,
                }],
                allow: vec![
                    AllowEntry::new(
                        Cidr::parse("192.0.2.0/24").unwrap(),
                        Some(AllowProtocol::Tcp),
                        std::num::NonZeroU16::new(443),
                    )
                    .unwrap(),
                    AllowEntry::new(Cidr::parse("2001:db8::/32").unwrap(), None, None).unwrap(),
                ],
                store_unpinned: false,
            },
        ),
        result(
            "release_isolation",
            &ReleaseIsolationOutput {
                released_at: at,
                already: false,
            },
        ),
        result(
            "list_processes",
            &ListProcessesOutput {
                processes: vec![ProcessRow {
                    pid: 42,
                    ppid: 1,
                    process_key: Some(vec![1, 2, 3, 4]),
                    start_time: at,
                    image_path: "/bin/example".into(),
                    user: "root".into(),
                    command_line: Some("example --serve".into()),
                    session_id: Some(1),
                }],
                truncated: false,
            },
        ),
        result(
            "kill_process",
            &KillProcessOutput {
                killed: vec![KilledProcess {
                    pid: 42,
                    image_path: "/bin/example".into(),
                }],
                skipped: vec![SkippedProcess {
                    pid: 1,
                    image_path: "/sbin/init".into(),
                    reason: "protected_process".into(),
                }],
                already: false,
                respawned: None,
            },
        ),
        result(
            "quarantine_file",
            &QuarantineFileOutput {
                quarantine_id: QuarantineId::new(uuid(ENDPOINT)),
                path: "/tmp/example".into(),
                size: 123,
                sha256: OutputHash::new([7; 32]),
            },
        ),
        result(
            "restore_file",
            &RestoreFileOutput {
                path: "/tmp/example".into(),
                dropped_attributes: None,
            },
        ),
    ];
    let mut failed = result(
        "failed_with_output",
        &KillProcessOutput {
            killed: Vec::new(),
            skipped: vec![SkippedProcess {
                pid: 1,
                image_path: "/sbin/init".into(),
                reason: "future_reason".into(),
            }],
            already: false,
            respawned: None,
        },
    );
    failed.value.result = CommandResultKind::Failed {
        reason: "protected target".into(),
    };
    cases.push(failed);
    cases.extend(evidence_results());
    let output = RunScriptOutput {
        exit_code: Some(0),
        stdout: ScriptStream::new("안녕하세요 🌍\n".into()).unwrap(),
        stderr: ScriptStream::new(String::new()).unwrap(),
        stdout_truncated: false,
        stderr_truncated: false,
        started_at: at,
        finished_at: at,
        duration_ms: 10,
        left_running: None,
    };
    cases.push(result("run_script", &output));
    let mut timeout = result(
        "run_script_timeout",
        &RunScriptOutput {
            exit_code: None,
            stdout: ScriptStream::new("started\n".into()).unwrap(),
            duration_ms: 60_000,
            ..output.clone()
        },
    );
    timeout.value.result = CommandResultKind::Failed {
        reason: "timeout".into(),
    };
    cases.push(timeout);
    cases.extend([
        result(
            "kill_process_respawned",
            &KillProcessOutput {
                killed: vec![KilledProcess {
                    pid: 501,
                    image_path: "/usr/local/bin/example-agent".into(),
                }],
                skipped: Vec::new(),
                already: false,
                respawned: Some(true),
            },
        ),
        result(
            "restore_file_dropped_attributes",
            &RestoreFileOutput {
                path: "/Users/kim/Downloads/example.dmg".into(),
                dropped_attributes: Some(vec!["com.apple.macl".into(), "UF_COMPRESSED".into()]),
            },
        ),
        result(
            "run_script_left_running",
            &RunScriptOutput {
                left_running: Some(2),
                ..output
            },
        ),
    ]);
    cases
}

/// The outputs of the evidence commands: a collection's staged evidence
/// with its statement, the parts an upload carried, and where a
/// cancellation found the evidence.
fn evidence_results() -> Vec<CommandResultCase> {
    fn result<T: Serialize>(
        variant: &'static str,
        result: CommandResultKind,
        output: &T,
    ) -> CommandResultCase {
        CommandResultCase {
            variant,
            value: CommandResult {
                command_id: uuid(ENDPOINT),
                result,
                bundle: None,
                output: Some(CommandOutput::encode(output).unwrap()),
            },
        }
    }
    let mut ring = KeyRing::default();
    let kid = agent_kid(ENDPOINT);
    let spec = EvidenceSpec {
        endpoint_id: ENDPOINT,
        endpoint_key: ring.jwk(&kid),
    };
    let triage_statement = ring.sign(Typ::Evidence, &kid, &fixtures::evidence(&spec));
    let memory_statement = ring.sign(Typ::Evidence, &kid, &fixtures::memory_evidence(&spec));
    let evidence_id = EvidenceId::new(uuid(EVIDENCE));
    let part_hashes = |count: u8| -> Vec<OutputHash> {
        fixtures::evidence_part_hashes(count)
            .into_iter()
            .map(OutputHash::new)
            .collect()
    };
    let part = |number: u16| UploadedPart {
        number,
        etag: format!("\"{}\"", hex(&bytes32(&format!("etag {number}"))[..16])),
    };
    let failed = |reason: &str| CommandResultKind::Failed {
        reason: reason.into(),
    };
    vec![
        result(
            "collect_triage",
            CommandResultKind::Done,
            &EvidenceOutput {
                evidence_id,
                format: EvidenceFormat::Zip,
                size: 200 * 64 * MIB + 1,
                part_size: 65 * MIB,
                sha256: OutputHash::new(bytes32("evidence sha256")),
                parts_sha256: part_hashes(197),
                statement: triage_statement,
                skipped_count: Some(3),
                memory: None,
            },
        ),
        result(
            "collect_memory",
            CommandResultKind::Done,
            &EvidenceOutput {
                evidence_id,
                format: EvidenceFormat::LimeAvml,
                size: 200 * 328 * MIB,
                part_size: 328 * MIB,
                sha256: OutputHash::new(bytes32("evidence sha256")),
                parts_sha256: part_hashes(200),
                statement: memory_statement,
                skipped_count: None,
                memory: Some(EvidenceMemoryOutput {
                    mem_total: (64 << 30) - 4096,
                    kernel: "6.8.0-45-generic".into(),
                    avml_version: "0.14.0".into(),
                }),
            },
        ),
        result(
            "upload_evidence",
            CommandResultKind::Done,
            &UploadEvidenceOutput {
                evidence_id,
                parts: vec![part(3), part(5), part(6)],
            },
        ),
        result(
            "upload_evidence_failed",
            failed("store_rejected: 403"),
            &UploadEvidenceOutput {
                evidence_id,
                parts: vec![part(3)],
            },
        ),
        result(
            "upload_evidence_failed_before_any_part",
            failed("url_expired"),
            &UploadEvidenceOutput {
                evidence_id,
                parts: Vec::new(),
            },
        ),
        result(
            "cancel_evidence",
            CommandResultKind::Done,
            &CancelEvidenceOutput {
                state_before: EvidenceStateBefore::Uploading,
            },
        ),
    ]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn shell_statement(open: bool) -> String {
    let mut ring = KeyRing::default();
    let content = fixtures::shell_document(&mut ring, open, ENDPOINT);
    ring.sign(
        if open {
            Typ::ShellOpen
        } else {
            Typ::ShellClose
        },
        &agent_kid(ENDPOINT),
        &content,
    )
}
