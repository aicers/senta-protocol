//! The CBOR contract of the control messages and their enums, the hardware
//! identifier hash, and the status report send decision, checked against
//! hand-made CBOR.

use std::fmt::Debug;
use std::time::Duration;

use ciborium::Value;
use jiff::Timestamp;
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

use super::*;
use crate::connection::{
    ClockOffset, DecodeErrorKind, EndpointAction, EndpointChannel, EndpointConfig,
    EndpointConnection, Envelope, Frame, Message, SERVER_ACTIVE_RECEIVE_LIMIT, ServerAction,
    ServerChannel, ServerConfig, ServerConnection, cbor,
};
use crate::host::{CollectionMode, OsFamily, OsInfo};
use crate::results::{CommandResultKind, DocumentResult};
use crate::standing::SuspendReason;

const SALT: [u8; 32] = [
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
];

/// HMAC-SHA256 keyed with the bytes 0x01..=0x10, over `clumit-endpoint`
/// followed by [`SALT`], computed apart from this crate with Python:
///
/// ```text
/// import hmac, hashlib
/// key = bytes(range(1, 17))
/// salt = bytes(range(0x20, 0x40))
/// hmac.new(key, b"clumit-endpoint" + salt, hashlib.sha256).hexdigest()
/// ```
const EXPECTED_HASH: &str = "72204bd1da374a7ec58ce7a55c3a7b70ef0f789962d9a1e520ceb8e39649b665";

/// The same for the key `8f3a2b1c4d5e6f708192a3b4c5d6e7f8` and a salt of 32
/// bytes 0xa5:
///
/// ```text
/// key = bytes.fromhex("8f3a2b1c4d5e6f708192a3b4c5d6e7f8")
/// hmac.new(key, b"clumit-endpoint" + bytes([0xa5] * 32), hashlib.sha256).hexdigest()
/// ```
const EXPECTED_HASH_2: &str = "2e46a13e6541cb667b0755a789cc583967225f3ebdad7e2b2fcb9ce9f764a76b";

const MIB: usize = 1024 * 1024;

// --- helpers -------------------------------------------------------------

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn uuid_value(id: Uuid) -> Value {
    Value::Bytes(id.as_bytes().to_vec())
}

fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (text(k), v)).collect())
}

fn value_of<T: Serialize + ?Sized>(value: &T) -> Value {
    ciborium::from_reader(cbor::to_vec(value).unwrap().as_slice()).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap(), 16).unwrap())
        .collect()
}

/// Decodes `body` as the body of an envelope named `t`.
fn decode_body(t: &str, body: &Value) -> Result<ControlMessage, ControlDecodeError> {
    let frame = Frame::new(t, body).unwrap();
    let envelope = Envelope::parse(frame.payload()).unwrap();
    ControlMessage::decode(envelope.t(), envelope.body())
}

/// Returns the kind of the body error decoding `body` under `t` fails with.
fn body_error(t: &str, body: &Value) -> DecodeErrorKind {
    match decode_body(t, body) {
        Err(ControlDecodeError::Body { t: got, error }) => {
            assert_eq!(got, t);
            error.kind()
        }
        other => panic!("expected a body error for {t}, got {other:?}"),
    }
}

/// Returns the body a message encodes to, checking the envelope's `t`.
fn body_of(message: &ControlMessage) -> Value {
    let frame = message.to_frame().unwrap();
    let envelope = Envelope::parse(frame.payload()).unwrap();
    assert_eq!(envelope.t(), message.t());
    ciborium::from_reader(envelope.body().as_bytes()).unwrap()
}

/// Encodes a message, decodes it back, and checks that the result encodes
/// to the same bytes. Returns the decoded message and the body.
fn round_trip(message: &ControlMessage) -> (ControlMessage, Value) {
    let frame = message.to_frame().unwrap();
    let envelope = Envelope::parse(frame.payload()).unwrap();
    let decoded = ControlMessage::decode(envelope.t(), envelope.body()).unwrap();
    assert_eq!(decoded.t(), message.t());
    assert_eq!(decoded.to_frame().unwrap().as_bytes(), frame.as_bytes());
    (decoded, body_of(message))
}

/// Encodes a typed message, decodes it back through [`ControlMessage`],
/// and checks it equals the original. Returns the body.
fn typed_round_trip<M>(message: &M, get: fn(ControlMessage) -> Option<M>) -> Value
where
    M: Message + Clone + PartialEq + Debug + Into<ControlMessage>,
{
    let (decoded, body) = round_trip(&message.clone().into());
    assert_eq!(decoded.t(), M::T);
    assert_eq!(&get(decoded).unwrap(), message);
    body
}

fn entries(value: &mut Value) -> &mut Vec<(Value, Value)> {
    match value {
        Value::Map(entries) => entries,
        other => panic!("expected a map, got {other:?}"),
    }
}

/// Returns the value at `path`: map keys, or indices into arrays.
fn at<'a>(value: &'a mut Value, path: &[&str]) -> &'a mut Value {
    let mut current = value;
    for step in path {
        current = match current {
            Value::Map(entries) => entries
                .iter_mut()
                .find(|(key, _)| key.as_text() == Some(step))
                .map(|(_, value)| value)
                .unwrap_or_else(|| panic!("no key {step}")),
            Value::Array(items) => items.get_mut(step.parse::<usize>().unwrap()).unwrap(),
            other => panic!("cannot step into {other:?}"),
        };
    }
    current
}

fn keys(value: &Value) -> Vec<String> {
    match value {
        Value::Map(entries) => entries
            .iter()
            .map(|(key, _)| key.as_text().unwrap().to_owned())
            .collect(),
        other => panic!("expected a map, got {other:?}"),
    }
}

fn has_key(value: &Value, key: &str) -> bool {
    keys(value).iter().any(|k| k == key)
}

fn remove_key(value: &mut Value, key: &str) {
    let entries = entries(value);
    let before = entries.len();
    entries.retain(|(k, _)| k.as_text() != Some(key));
    assert_eq!(entries.len() + 1, before, "no key {key} to remove");
}

fn set_key(value: &mut Value, key: &str, new: Value) {
    let entries = entries(value);
    match entries.iter_mut().find(|(k, _)| k.as_text() == Some(key)) {
        Some((_, old)) => *old = new,
        None => entries.push((text(key), new)),
    }
}

/// The tags whose one-entry maps are an enum's, not a struct's.
const CONTENT_TAGS: [&str; 14] = [
    "halted",
    "group",
    "endpoint",
    "customer",
    "install",
    "signature_rejected",
    "unknown_kid",
    "approved",
    "pending",
    "rejected",
    "keyset_gap",
    "recovery_key_gap",
    "apply_failed",
    "failed",
];

fn is_enum_map(entries: &[(Value, Value)]) -> bool {
    matches!(entries, [(key, _)] if key.as_text().is_some_and(|key| CONTENT_TAGS.contains(&key)))
}

/// Adds a field no version knows to every struct's map, at every depth,
/// and returns how many were added.
fn add_unknown_fields(value: &mut Value) -> usize {
    match value {
        Value::Map(entries) => {
            let enum_map = is_enum_map(entries);
            let mut added: usize = entries
                .iter_mut()
                .map(|(_, value)| add_unknown_fields(value))
                .sum();
            if !enum_map {
                entries.push((
                    text("zz_from_a_newer_version"),
                    map(vec![(
                        "nested",
                        Value::Array(vec![Value::from(1), Value::Null]),
                    )]),
                ));
                added += 1;
            }
            added
        }
        Value::Array(items) => items.iter_mut().map(add_unknown_fields).sum(),
        _ => 0,
    }
}

fn decode<T: DeserializeOwned>(value: &Value) -> Result<T, DecodeErrorKind> {
    cbor::from_slice(&cbor::to_vec(value).unwrap()).map_err(|error| error.kind())
}

// --- samples -------------------------------------------------------------

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn at_second(second: i64) -> Timestamp {
    Timestamp::from_second(second).unwrap()
}

fn hardware() -> Hardware {
    Hardware {
        machine_id_hash: [0x5a; 32],
        smbios_uuid: Some("4c4c4544-0042-3510-8058-b7c04f4e3332".to_owned()),
        smbios_serial: Some("7B5XQ32".to_owned()),
    }
}

fn os() -> OsInfo {
    OsInfo {
        family: OsFamily::Windows,
        version: "10.0.22631".to_owned(),
    }
}

fn enroll_request() -> EnrollRequest {
    EnrollRequest {
        attempt_id: id(1),
        trusted_keyset: KeysetPosition {
            recovery_epoch: 2,
            keyset_version: 5,
        },
        trusted_recovery_key_version: 3,
        enroll_token: EnrollToken::new("eyJ.enroll.token".to_owned()),
        hardware: hardware(),
        hostname: "host-1".to_owned(),
        os: os(),
        senta_version: "1.4.0".to_owned(),
        key_storage: KeyStorage::Tpm,
        vdi_mode: true,
    }
}

fn approved(chain: &[&str]) -> EnrollResult {
    EnrollResult {
        outcome: EnrollOutcome::Approved {
            enroll_result: "eyJ.enroll-result.sig".to_owned(),
            chain: chain.iter().map(|&s| s.to_owned()).collect(),
        },
    }
}

fn every_problem() -> Vec<Problem> {
    vec![
        Problem::SignatureRejected {
            typ: Some("senta-command".to_owned()),
            kid: Some("customer:install-1:3".to_owned()),
            result: DocumentResult::BadSignature,
        },
        Problem::UnknownKid {
            kid: "customer:install-1:9".to_owned(),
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

fn slot(state: DocumentSlotState) -> DocumentSlot {
    DocumentSlot {
        typ: "senta-policy".to_owned(),
        target: Some(DocumentTarget::Group(id(7))),
        verified_version: Some(4),
        applied_version: Some(3),
        state,
        in_use: Some(InUseDocument {
            recovery_epoch: 1,
            version: 9,
        }),
        untrusted: true,
    }
}

/// A status report with every field filled, every [`Problem`] and every
/// [`DocumentSlotState`].
fn full_report() -> StatusReport {
    StatusReport {
        rule_pack: None,
        response: None,
        addresses: Vec::new(),
        endpoint: EndpointStatus {
            senta_version: "1.4.0".to_owned(),
            os: os(),
            key_storage: KeyStorage::Dpapi,
            keyset: KeysetPosition {
                recovery_epoch: 2,
                keyset_version: 6,
            },
            recovery_key_version: 3,
        },
        documents: vec![
            slot(DocumentSlotState::Halted {
                reason: "disk full".to_owned(),
            }),
            slot(DocumentSlotState::Current),
            slot(DocumentSlotState::Pending),
            slot(DocumentSlotState::PendingOffTarget),
            slot(DocumentSlotState::Other("paused".to_owned())),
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
            entries: vec![
                EntryStatus {
                    entry_id: id(11),
                    last_success_at: Some(at_second(1_700_000_000)),
                },
                EntryStatus {
                    entry_id: id(12),
                    last_success_at: Some(at_second(1_700_000_100)),
                },
            ],
            buffered_records: 120,
            buffered_bytes: 65_536,
            dropped_ranges: 2,
            unsupported_dropped: 7,
        },
        clock: ClockStatus {
            offset: Some(ClockOffset {
                offset_ms: 1_250,
                uncertainty_ms: 12,
                measured_at: at_second(1_700_000_050),
            }),
            exceeds_tolerance: false,
        },
        hardware: hardware(),
        problems: every_problem(),
    }
}

/// A status report with every optional field empty.
fn empty_report() -> StatusReport {
    StatusReport {
        rule_pack: None,
        response: None,
        addresses: Vec::new(),
        endpoint: EndpointStatus {
            senta_version: "1.4.0".to_owned(),
            os: OsInfo {
                family: OsFamily::Linux,
                version: "6.8".to_owned(),
            },
            key_storage: KeyStorage::File,
            keyset: KeysetPosition {
                recovery_epoch: 0,
                keyset_version: 1,
            },
            recovery_key_version: 1,
        },
        documents: vec![DocumentSlot {
            typ: "senta-addresses".to_owned(),
            target: None,
            verified_version: None,
            applied_version: None,
            state: DocumentSlotState::Current,
            in_use: None,
            untrusted: false,
        }],
        collection: CollectionStatus {
            collection_mode: CollectionMode::Essential,
            sysmon: SysmonStatus {
                state: SysmonState::Absent,
                version: None,
            },
            audit_policy: AuditPolicyState::Off,
            macos: None,
        },
        transport: TransportStatus {
            entries: vec![EntryStatus {
                entry_id: id(11),
                last_success_at: None,
            }],
            buffered_records: 0,
            buffered_bytes: 0,
            dropped_ranges: 0,
            unsupported_dropped: 0,
        },
        clock: ClockStatus {
            offset: None,
            exceeds_tolerance: false,
        },
        hardware: Hardware {
            machine_id_hash: [1; 32],
            smbios_uuid: None,
            smbios_serial: None,
        },
        problems: vec![],
    }
}

fn full_ack() -> DocumentAck {
    DocumentAck {
        typ: Some("senta-keyset".to_owned()),
        target: Some(DocumentTarget::Customer(id(3))),
        recovery_epoch: Some(2),
        version: Some(6),
        result: DocumentResult::KeysetGap {
            have_epoch: 2,
            have_version: 4,
        },
    }
}

fn command_result(bundle: Option<Vec<u8>>) -> CommandResult {
    CommandResult {
        output: None,
        command_id: id(21),
        result: CommandResultKind::Failed {
            reason: "timeout".to_owned(),
        },
        bundle: bundle.map(|bytes| Bundle::try_from(bytes).unwrap()),
    }
}

/// One of each message, with every optional field filled.
fn every_message() -> Vec<ControlMessage> {
    vec![
        enroll_request().into(),
        EnrollResultPoll { attempt_id: id(1) }.into(),
        Unenroll {
            uninstall_token: UninstallToken::new("correct horse".to_owned()),
        }
        .into(),
        approved(&["eyJ.keyset.1", "eyJ.recovery.2"]).into(),
        full_report().into(),
        Documents {
            documents: vec!["eyJ.a.1".to_owned(), "eyJ.b.2".to_owned()],
        }
        .into(),
        full_ack().into(),
        Command {
            command: "eyJ.command.sig".to_owned(),
        }
        .into(),
        command_result(Some(vec![1, 2, 3])).into(),
        SuspendNotice {
            reason: SuspendReason::License,
        }
        .into(),
        ShellData {
            session_id: Uuid::nil(),
            dir: ShellDirection::C2s,
            seq: 0,
            ct: vec![7; 16],
        }
        .into(),
        ShellClosed {
            session_id: Uuid::nil(),
            reason: ShellCloseReason::Exited,
            statement_jws: "jws".into(),
        }
        .into(),
        ShellClosedAck {
            session_id: Uuid::nil(),
        }
        .into(),
        BlobRequest { sha256: [7; 32] }.into(),
        BlobChunk::new([7; 32], 0, 1, vec![1]).unwrap().into(),
        BlobMissing { sha256: [7; 32] }.into(),
    ]
}

macro_rules! getter {
    ($variant:ident) => {
        |message| match message {
            ControlMessage::$variant(inner) => Some(inner),
            _ => None,
        }
    };
}

// --- message kinds and the envelope --------------------------------------

#[test]
fn message_kinds_are_the_table() {
    assert_eq!(
        MESSAGE_KINDS,
        [
            "enroll_request",
            "enroll_result_poll",
            "unenroll",
            "enroll_result",
            "status_report",
            "documents",
            "document_ack",
            "command",
            "command_result",
            "suspend_notice",
            "shell_data",
            "shell_closed",
            "shell_closed_ack",
            "blob_request",
            "blob_chunk",
            "blob_missing",
        ]
    );
    let kinds: Vec<&str> = every_message().iter().map(ControlMessage::t).collect();
    assert_eq!(kinds, MESSAGE_KINDS);
}

#[test]
fn unknown_kinds_and_broken_bodies_are_told_apart() {
    for t in ["hello", "ping", "unsupported", "status", ""] {
        assert_eq!(
            decode_body(t, &map(vec![])).unwrap_err(),
            ControlDecodeError::UnknownKind { t: t.to_owned() }
        );
    }
    for t in MESSAGE_KINDS {
        assert_eq!(body_error(t, &Value::from(1)), DecodeErrorKind::Invalid);
        assert_eq!(body_error(t, &map(vec![])), DecodeErrorKind::Invalid);
    }
    assert_eq!(
        body_error("documents", &map(vec![("documents", Value::from(1))])),
        DecodeErrorKind::Invalid
    );
}

#[test]
fn the_connection_helper_delivers_known_kinds() {
    let wall = at_second(1_700_000_000);
    let mut server = ServerConnection::new(
        ServerConfig::new(ServerChannel::Control, SERVER_ACTIVE_RECEIVE_LIMIT)
            .with_known_kinds(MESSAGE_KINDS),
        Duration::ZERO,
    );
    let (mut endpoint, hello) = EndpointConnection::new(
        EndpointConfig::new(EndpointChannel::Control, "0.1.0").with_known_kinds(MESSAGE_KINDS),
        wall,
        Duration::ZERO,
    )
    .unwrap();
    let actions = server.receive(hello.as_bytes(), wall, Duration::from_millis(5));
    let Some(ServerAction::Send(ack)) = actions.first() else {
        panic!("expected a hello_ack, got {actions:?}");
    };
    let actions = endpoint.receive(ack.as_bytes(), wall, Duration::from_millis(10));
    assert!(matches!(
        actions.first(),
        Some(EndpointAction::Handshake(_))
    ));

    let poll = EnrollResultPoll { attempt_id: id(4) };
    let frame = ControlMessage::from(poll).to_frame().unwrap();
    let actions = server.receive(frame.as_bytes(), wall, Duration::from_millis(20));
    let Some(ServerAction::Deliver(envelope)) = actions.first() else {
        panic!("expected a delivery, got {actions:?}");
    };
    let ControlMessage::EnrollResultPoll(received) =
        ControlMessage::decode(envelope.t(), envelope.body()).unwrap()
    else {
        panic!("expected an enroll_result_poll");
    };
    assert_eq!(received, poll);

    let notice = ControlMessage::from(SuspendNotice {
        reason: SuspendReason::Operator,
    })
    .to_frame()
    .unwrap();
    let actions = endpoint.receive(notice.as_bytes(), wall, Duration::from_millis(30));
    let Some(EndpointAction::Deliver(envelope)) = actions.first() else {
        panic!("expected a delivery, got {actions:?}");
    };
    assert!(matches!(
        ControlMessage::decode(envelope.t(), envelope.body()).unwrap(),
        ControlMessage::SuspendNotice(SuspendNotice {
            reason: SuspendReason::Operator
        })
    ));
}

#[test]
fn every_message_round_trips_under_its_field_names() {
    let expected: [&[&str]; 13] = [
        &[
            "attempt_id",
            "trusted_keyset",
            "trusted_recovery_key_version",
            "enroll_token",
            "hardware",
            "hostname",
            "os",
            "senta_version",
            "key_storage",
            "vdi_mode",
        ],
        &["attempt_id"],
        &["uninstall_token"],
        &["outcome"],
        &[
            "endpoint",
            "documents",
            "collection",
            "transport",
            "clock",
            "hardware",
            "problems",
        ],
        &["documents"],
        &["typ", "target", "recovery_epoch", "version", "result"],
        &["command"],
        &["command_id", "result", "bundle"],
        &["reason"],
        &["session_id", "dir", "seq", "ct"],
        &["session_id", "reason", "statement_jws"],
        &["session_id"],
    ];
    for (message, expected) in every_message().iter().zip(expected) {
        let (_, body) = round_trip(message);
        let mut got = keys(&body);
        let mut expected: Vec<String> = expected.iter().map(|&k| k.to_owned()).collect();
        got.sort_unstable();
        expected.sort_unstable();
        assert_eq!(got, expected, "{}", message.t());
    }

    assert_enroll_request_round_trips(&enroll_request());
    typed_round_trip(
        &EnrollResultPoll { attempt_id: id(1) },
        getter!(EnrollResultPoll),
    );
    typed_round_trip(&full_report(), getter!(StatusReport));
    typed_round_trip(&full_ack(), getter!(DocumentAck));
    typed_round_trip(&command_result(Some(vec![9; 10])), getter!(CommandResult));
    typed_round_trip(
        &SuspendNotice {
            reason: SuspendReason::Revoked,
        },
        getter!(SuspendNotice),
    );
}

#[test]
fn enroll_request_body_has_the_documented_shape() {
    let body = assert_enroll_request_round_trips(&enroll_request());
    let expected = map(vec![
        ("attempt_id", uuid_value(id(1))),
        (
            "trusted_keyset",
            map(vec![
                ("recovery_epoch", Value::from(2)),
                ("keyset_version", Value::from(5)),
            ]),
        ),
        ("trusted_recovery_key_version", Value::from(3)),
        ("enroll_token", text("eyJ.enroll.token")),
        (
            "hardware",
            map(vec![
                ("machine_id_hash", Value::Bytes(vec![0x5a; 32])),
                ("smbios_uuid", text("4c4c4544-0042-3510-8058-b7c04f4e3332")),
                ("smbios_serial", text("7B5XQ32")),
            ]),
        ),
        ("hostname", text("host-1")),
        (
            "os",
            map(vec![
                ("family", text("windows")),
                ("version", text("10.0.22631")),
            ]),
        ),
        ("senta_version", text("1.4.0")),
        ("key_storage", text("tpm")),
        ("vdi_mode", Value::Bool(true)),
    ]);
    assert_eq!(body, expected);
}

/// Round-trips an enrollment request, which has no equality, and checks
/// that each field decodes as it was. Returns the body.
fn assert_enroll_request_round_trips(request: &EnrollRequest) -> Value {
    let (decoded, body) = round_trip(&request.clone().into());
    let ControlMessage::EnrollRequest(decoded) = decoded else {
        panic!("expected an enroll_request");
    };
    assert_eq!(decoded.attempt_id, request.attempt_id);
    assert_eq!(decoded.trusted_keyset, request.trusted_keyset);
    assert_eq!(
        decoded.trusted_recovery_key_version,
        request.trusted_recovery_key_version
    );
    assert_eq!(decoded.enroll_token.expose(), request.enroll_token.expose());
    assert_eq!(decoded.hardware, request.hardware);
    assert_eq!(decoded.hostname, request.hostname);
    assert_eq!(decoded.os, request.os);
    assert_eq!(decoded.senta_version, request.senta_version);
    assert_eq!(decoded.key_storage, request.key_storage);
    assert_eq!(decoded.vdi_mode, request.vdi_mode);
    body
}

#[test]
fn enroll_request_redacts_its_token() {
    let request = enroll_request();
    for debug in [
        format!("{request:?}"),
        format!("{:?}", ControlMessage::from(request.clone())),
        format!("{:?}", request.enroll_token),
    ] {
        assert!(!debug.contains("eyJ.enroll.token"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
    }
}

#[test]
fn unenroll_round_trips_and_redacts_its_token() {
    let message = Unenroll {
        uninstall_token: UninstallToken::new("correct horse".to_owned()),
    };
    let (decoded, body) = round_trip(&message.clone().into());
    assert_eq!(body, map(vec![("uninstall_token", text("correct horse"))]));
    let ControlMessage::Unenroll(decoded) = decoded else {
        panic!("expected an unenroll");
    };
    assert_eq!(decoded.uninstall_token.expose(), "correct horse");
    for debug in [
        format!("{message:?}"),
        format!("{:?}", ControlMessage::from(message)),
    ] {
        assert!(!debug.contains("correct horse"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
    }
}

// --- compatibility -------------------------------------------------------

#[test]
fn unknown_fields_are_ignored_at_every_depth() {
    for message in every_message() {
        let mut body = body_of(&message);
        let added = add_unknown_fields(&mut body);
        assert!(added >= 1, "{}", message.t());
        let decoded = decode_body(message.t(), &body).unwrap();
        assert_eq!(
            decoded.to_frame().unwrap().as_bytes(),
            message.to_frame().unwrap().as_bytes(),
            "{}",
            message.t()
        );
    }
    // Every struct of the two largest bodies took one: in the report, the
    // body, `endpoint` with its `os` and `keyset`, five slots with their
    // `in_use` and one `halted` field map, `collection` with its `sysmon`,
    // `transport` with two entries, `clock` with its `offset`, `hardware`,
    // and the field maps of `signature_rejected` and `unknown_kid`.
    let mut body = body_of(&full_report().into());
    assert_eq!(add_unknown_fields(&mut body), 25);
    let mut body = body_of(&enroll_request().into());
    assert_eq!(add_unknown_fields(&mut body), 4);
}

#[test]
fn missing_required_fields_fail() {
    let optional: &[(&str, &[&str])] = &[
        (
            "document_ack",
            &["typ", "target", "recovery_epoch", "version"],
        ),
        ("command_result", &["bundle"]),
    ];
    for message in every_message() {
        let body = body_of(&message);
        let skip = optional
            .iter()
            .find(|(t, _)| *t == message.t())
            .map_or(&[][..], |(_, keys)| *keys);
        for key in keys(&body) {
            if skip.contains(&key.as_str()) {
                continue;
            }
            let mut broken = body.clone();
            remove_key(&mut broken, &key);
            assert_eq!(
                body_error(message.t(), &broken),
                DecodeErrorKind::Invalid,
                "{} without {key}",
                message.t()
            );
        }
    }

    let nested: &[(&str, ControlMessage, &[&str], &[&str])] = &[
        (
            "enroll_request",
            enroll_request().into(),
            &["trusted_keyset"],
            &["recovery_epoch", "keyset_version"],
        ),
        (
            "enroll_request",
            enroll_request().into(),
            &["hardware"],
            &["machine_id_hash"],
        ),
        (
            "enroll_request",
            enroll_request().into(),
            &["os"],
            &["family", "version"],
        ),
        (
            "enroll_result",
            approved(&["a"]).into(),
            &["outcome", "approved"],
            &["enroll_result", "chain"],
        ),
        (
            "document_ack",
            full_ack().into(),
            &["result", "keyset_gap"],
            &["have_epoch"],
        ),
        (
            "status_report",
            full_report().into(),
            &["endpoint"],
            &[
                "senta_version",
                "os",
                "key_storage",
                "keyset",
                "recovery_key_version",
            ],
        ),
        (
            "status_report",
            full_report().into(),
            &["endpoint", "keyset"],
            &["keyset_version"],
        ),
        (
            "status_report",
            full_report().into(),
            &["documents", "0"],
            &["typ", "state", "untrusted"],
        ),
        (
            "status_report",
            full_report().into(),
            &["documents", "0", "in_use"],
            &["recovery_epoch", "version"],
        ),
        (
            "status_report",
            full_report().into(),
            &["documents", "0", "state", "halted"],
            &["reason"],
        ),
        (
            "status_report",
            full_report().into(),
            &["collection"],
            &["collection_mode", "sysmon", "audit_policy"],
        ),
        (
            "status_report",
            full_report().into(),
            &["collection", "sysmon"],
            &["state"],
        ),
        (
            "status_report",
            full_report().into(),
            &["transport"],
            &[
                "entries",
                "buffered_records",
                "buffered_bytes",
                "dropped_ranges",
                "unsupported_dropped",
            ],
        ),
        (
            "status_report",
            full_report().into(),
            &["transport", "entries", "1"],
            &["entry_id"],
        ),
        (
            "status_report",
            full_report().into(),
            &["clock"],
            &["exceeds_tolerance"],
        ),
        (
            "status_report",
            full_report().into(),
            &["clock", "offset"],
            &["offset_ms", "uncertainty_ms", "measured_at"],
        ),
        (
            "status_report",
            full_report().into(),
            &["problems", "0", "signature_rejected"],
            &["result"],
        ),
        (
            "status_report",
            full_report().into(),
            &["problems", "1", "unknown_kid"],
            &["kid"],
        ),
    ];
    for (t, message, path, required) in nested {
        let body = body_of(message);
        for key in *required {
            let mut broken = body.clone();
            remove_key(at(&mut broken, path), key);
            assert_eq!(
                body_error(t, &broken),
                DecodeErrorKind::Invalid,
                "{t} without {path:?}.{key}"
            );
        }
    }
}

#[test]
fn mistyped_fields_fail() {
    let cases: Vec<(ControlMessage, &[&str], &str, Value)> = vec![
        (
            enroll_request().into(),
            &[],
            "attempt_id",
            text("not a uuid"),
        ),
        (
            enroll_request().into(),
            &[],
            "attempt_id",
            Value::Bytes(vec![0; 15]),
        ),
        (enroll_request().into(), &[], "vdi_mode", Value::from(1)),
        (
            enroll_request().into(),
            &[],
            "enroll_token",
            Value::Bytes(b"jws".to_vec()),
        ),
        (
            enroll_request().into(),
            &[],
            "trusted_recovery_key_version",
            Value::from(-1),
        ),
        (
            enroll_request().into(),
            &[],
            "hardware",
            Value::Array(vec![]),
        ),
        (enroll_request().into(), &[], "key_storage", Value::from(2)),
        (
            enroll_request().into(),
            &["hardware"],
            "smbios_uuid",
            Value::Bytes(vec![1; 16]),
        ),
        (
            Documents {
                documents: vec!["a".to_owned()],
            }
            .into(),
            &[],
            "documents",
            Value::Array(vec![Value::from(1)]),
        ),
        (full_ack().into(), &[], "typ", Value::from(1)),
        (full_ack().into(), &[], "version", text("6")),
        (full_ack().into(), &[], "target", text("group")),
        (command_result(None).into(), &[], "bundle", text("bytes")),
        (
            command_result(None).into(),
            &[],
            "bundle",
            Value::Array(vec![Value::from(1)]),
        ),
        (
            full_report().into(),
            &["transport"],
            "buffered_records",
            Value::from(-5),
        ),
        (
            full_report().into(),
            &["clock", "offset"],
            "offset_ms",
            text("12"),
        ),
        (
            full_report().into(),
            &["clock"],
            "exceeds_tolerance",
            Value::Null,
        ),
        (
            full_report().into(),
            &["transport", "entries", "0"],
            "last_success_at",
            text("yesterday"),
        ),
        (
            full_report().into(),
            &["documents", "0"],
            "untrusted",
            text("yes"),
        ),
        (full_report().into(), &[], "problems", map(vec![])),
    ];
    for (message, path, key, value) in cases {
        let mut body = body_of(&message);
        set_key(at(&mut body, path), key, value);
        assert_eq!(
            body_error(message.t(), &body),
            DecodeErrorKind::Invalid,
            "{} {path:?}.{key}",
            message.t()
        );
    }
}

#[test]
fn duplicate_keys_fail_at_any_depth() {
    let cases: Vec<(ControlMessage, &[&str], &str)> = vec![
        (
            Documents {
                documents: vec!["a".to_owned()],
            }
            .into(),
            &[],
            "documents",
        ),
        (enroll_request().into(), &[], "hostname"),
        (enroll_request().into(), &["os"], "family"),
        (enroll_request().into(), &["hardware"], "machine_id_hash"),
        (
            full_report().into(),
            &["endpoint", "keyset"],
            "keyset_version",
        ),
        (
            full_report().into(),
            &["documents", "0", "state", "halted"],
            "reason",
        ),
        (full_report().into(), &["clock", "offset"], "offset_ms"),
        (approved(&["x"]).into(), &["outcome", "approved"], "chain"),
    ];
    for (message, path, key) in cases {
        let mut body = body_of(&message);
        let target = at(&mut body, path);
        let value = at(target, &[key]).clone();
        entries(target).push((text(key), value));
        assert_eq!(
            body_error(message.t(), &body),
            DecodeErrorKind::DuplicateKey,
            "{} {path:?}.{key}",
            message.t()
        );
    }
}

// --- optional fields -----------------------------------------------------

#[test]
fn optional_fields_are_left_out_and_read_null_as_none() {
    let ack = DocumentAck {
        typ: None,
        target: None,
        recovery_epoch: None,
        version: None,
        result: DocumentResult::Applied,
    };
    let body = typed_round_trip(&ack, getter!(DocumentAck));
    assert_eq!(body, map(vec![("result", text("applied"))]));
    let nulls = map(vec![
        ("typ", Value::Null),
        ("target", Value::Null),
        ("recovery_epoch", Value::Null),
        ("version", Value::Null),
        ("result", text("applied")),
    ]);
    let ControlMessage::DocumentAck(decoded) = decode_body("document_ack", &nulls).unwrap() else {
        panic!("expected a document_ack");
    };
    assert_eq!(decoded, ack);

    let report = empty_report();
    let mut body = typed_round_trip(&report, getter!(StatusReport));
    for (path, key) in [
        (&["documents", "0"][..], "target"),
        (&["documents", "0"], "verified_version"),
        (&["documents", "0"], "applied_version"),
        (&["documents", "0"], "in_use"),
        (&["collection", "sysmon"], "version"),
        (&["transport", "entries", "0"], "last_success_at"),
        (&["clock"], "offset"),
        (&["hardware"], "smbios_uuid"),
        (&["hardware"], "smbios_serial"),
    ] {
        assert!(!has_key(at(&mut body, path), key), "{path:?}.{key}");
        set_key(at(&mut body, path), key, Value::Null);
    }
    let ControlMessage::StatusReport(decoded) = decode_body("status_report", &body).unwrap() else {
        panic!("expected a status_report");
    };
    assert_eq!(decoded, report);

    let result = command_result(None);
    let body = typed_round_trip(&result, getter!(CommandResult));
    assert!(!has_key(&body, "bundle"));
    let mut with_null = body;
    set_key(&mut with_null, "bundle", Value::Null);
    let ControlMessage::CommandResult(decoded) = decode_body("command_result", &with_null).unwrap()
    else {
        panic!("expected a command_result");
    };
    assert_eq!(decoded, result);
}

// --- hardware ------------------------------------------------------------

#[test]
fn hardware_hash_must_be_32_bytes() {
    let mut value = value_of(&hardware());
    for len in [0, 31, 33, 64] {
        set_key(&mut value, "machine_id_hash", Value::Bytes(vec![7; len]));
        assert_eq!(
            decode::<Hardware>(&value).unwrap_err(),
            DecodeErrorKind::Invalid,
            "{len}"
        );
        let mut body = body_of(&enroll_request().into());
        set_key(
            at(&mut body, &["hardware"]),
            "machine_id_hash",
            Value::Bytes(vec![7; len]),
        );
        assert_eq!(
            body_error("enroll_request", &body),
            DecodeErrorKind::Invalid
        );
    }
    set_key(&mut value, "machine_id_hash", Value::Bytes(vec![7; 32]));
    assert_eq!(decode::<Hardware>(&value).unwrap().machine_id_hash, [7; 32]);

    let bare = map(vec![("machine_id_hash", Value::Bytes(vec![9; 32]))]);
    assert_eq!(
        decode::<Hardware>(&bare).unwrap(),
        Hardware {
            machine_id_hash: [9; 32],
            smbios_uuid: None,
            smbios_serial: None,
        }
    );
    // The SMBIOS strings are not checked.
    let loose = map(vec![
        ("machine_id_hash", Value::Bytes(vec![9; 32])),
        ("smbios_uuid", text("NOT-A-UUID")),
        ("smbios_serial", text("  padded  ")),
    ]);
    let decoded = decode::<Hardware>(&loose).unwrap();
    assert_eq!(decoded.smbios_uuid.as_deref(), Some("NOT-A-UUID"));
    assert_eq!(decoded.smbios_serial.as_deref(), Some("  padded  "));
}

#[test]
fn machine_id_hash_matches_an_independent_hmac() {
    assert_eq!(
        machine_id_hash(MachineId::Linux("0102030405060708090a0b0c0d0e0f10"), &SALT)
            .unwrap()
            .to_vec(),
        hex(EXPECTED_HASH)
    );
    assert_eq!(
        machine_id_hash(
            MachineId::Linux("8f3a2b1c4d5e6f708192a3b4c5d6e7f8"),
            &[0xa5; 32]
        )
        .unwrap()
        .to_vec(),
        hex(EXPECTED_HASH_2)
    );
    assert_eq!(
        machine_id_hash(
            MachineId::Windows("8F3A2B1C-4D5E-6F70-8192-A3B4C5D6E7F8"),
            &[0xa5; 32]
        )
        .unwrap()
        .to_vec(),
        hex(EXPECTED_HASH_2)
    );
}

#[test]
fn spellings_of_the_same_bytes_hash_the_same() {
    let expected = hex(EXPECTED_HASH);
    for machine_id in [
        MachineId::Linux("0102030405060708090a0b0c0d0e0f10"),
        MachineId::Linux("0102030405060708090A0B0C0D0E0F10"),
        MachineId::Windows("{01020304-0506-0708-090A-0B0C0D0E0F10}"),
        MachineId::Windows("{01020304-0506-0708-090a-0b0c0d0e0f10}"),
        MachineId::Windows("01020304-0506-0708-090A-0B0C0D0E0F10"),
        MachineId::Windows("01020304-0506-0708-090a-0b0c0d0e0f10"),
        MachineId::Macos("01020304-0506-0708-090A-0B0C0D0E0F10"),
        MachineId::Macos("01020304-0506-0708-090a-0b0c0d0e0f10"),
        MachineId::Macos("01020304-0506-0708-090a-0B0C0D0E0F10"),
    ] {
        assert_eq!(
            machine_id_hash(machine_id, &SALT).unwrap().to_vec(),
            expected,
            "{machine_id:?}"
        );
    }
    assert_ne!(
        machine_id_hash(
            MachineId::Linux("0102030405060708090a0b0c0d0e0f10"),
            &[0; 32]
        )
        .unwrap(),
        machine_id_hash(MachineId::Linux("0102030405060708090a0b0c0d0e0f10"), &SALT).unwrap()
    );
}

#[test]
fn malformed_machine_ids_are_refused() {
    for linux in [
        "0102030405060708090a0b0c0d0e0f1",
        "0102030405060708090a0b0c0d0e0f100",
        "0102030405060708090a0b0c0d0e0fzz",
        "0102030405060708090a0b0c0d0e0f+1",
        "0102030405060708090a0b0c0d0e0f10\n",
        " 0102030405060708090a0b0c0d0e0f10",
        "01020304-0506-0708-090a-0b0c0d0e0f10",
        "",
    ] {
        assert_eq!(
            machine_id_hash(MachineId::Linux(linux), &SALT).unwrap_err(),
            InvalidMachineId::Linux,
            "{linux:?}"
        );
    }
    for windows in [
        "{01020304-0506-0708-090A-0B0C0D0E0F10",
        "01020304-0506-0708-090A-0B0C0D0E0F10}",
        "0102030405060708090A0B0C0D0E0F10",
        "010203040-506-0708-090A-0B0C0D0E0F10",
        "01020304-0506-0708-090A0-B0C0D0E0F10",
        "01020304-0506-0708-090A-0B0C0D0E0F1",
        "01020304-0506-0708-090A-0B0C0D0E0F100",
        "01020304-0506-0708-090A-0B0C0D0E0F1G",
        "01020304-0506-0708-090A-0B0C-0D0E0F10",
        "{{01020304-0506-0708-090A-0B0C0D0E0F10}}",
        "(01020304-0506-0708-090A-0B0C0D0E0F10)",
        " 01020304-0506-0708-090A-0B0C0D0E0F10",
        "{}",
        "",
    ] {
        assert_eq!(
            machine_id_hash(MachineId::Windows(windows), &SALT).unwrap_err(),
            InvalidMachineId::Windows,
            "{windows:?}"
        );
    }
    for macos in [
        "{01020304-0506-0708-090A-0B0C0D0E0F10}",
        "{01020304-0506-0708-090A-0B0C0D0E0F10",
        "01020304-0506-0708-090A-0B0C0D0E0F10}",
        "0102030405060708090A0B0C0D0E0F10",
        "010203040-506-0708-090A-0B0C0D0E0F10",
        "01020304-0506-0708-090A-0B0C0D0E0F1",
        "01020304-0506-0708-090A-0B0C0D0E0F100",
        "01020304-0506-0708-090A-0B0C0D0E0F1G",
        "01020304-0506-0708-090A-0B0C-0D0E0F10",
        "01020304-0506-0708-090A-0B0C0D0E0F10-",
        "01020304-0506-0708-090A-0B0C0D0E0F10\n",
        " 01020304-0506-0708-090A-0B0C0D0E0F10",
        "",
    ] {
        assert_eq!(
            machine_id_hash(MachineId::Macos(macos), &SALT).unwrap_err(),
            InvalidMachineId::Macos,
            "{macos:?}"
        );
    }
    assert_eq!(
        InvalidMachineId::Macos.to_string(),
        "the macOS IOPlatformUUID is not in the 8-4-4-4-12 form"
    );
}

// --- enums ---------------------------------------------------------------

/// Checks that each value encodes to its expected CBOR and decodes back.
fn assert_shapes<T>(cases: Vec<(T, Value)>)
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    for (value, expected) in cases {
        assert_eq!(value_of(&value), expected, "{value:?}");
        assert_eq!(decode::<T>(&expected).unwrap(), value);
    }
}

/// Checks the rules for tags `T` does not know, and for shapes no tag has.
fn assert_tag_rules<T>(other: fn(String) -> T, unit_tag: Option<(&str, T)>, content_tags: &[&str])
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let unknown = other("from_a_newer_version".to_owned());
    assert_eq!(decode::<T>(&text("from_a_newer_version")).unwrap(), unknown);
    for content in [
        Value::Null,
        Value::from(1),
        map(vec![("anything", Value::Array(vec![Value::Bool(true)]))]),
        Value::Bytes(vec![1, 2]),
    ] {
        let mapped = Value::Map(vec![(text("from_a_newer_version"), content)]);
        assert_eq!(decode::<T>(&mapped).unwrap(), unknown);
    }
    assert_eq!(value_of(&unknown), text("from_a_newer_version"));

    if let Some((tag, variant)) = unit_tag {
        let mapped = Value::Map(vec![(text(tag), map(vec![("ignored", Value::from(1))]))]);
        assert_eq!(decode::<T>(&mapped).unwrap(), variant, "{tag}");
        assert_eq!(
            decode::<T>(&Value::Map(vec![(text(tag), Value::Null)])).unwrap(),
            variant
        );
        // A registered tag never leaks into `Other`.
        let decoded = decode::<T>(&text(tag)).unwrap();
        assert_ne!(decoded, other(tag.to_owned()));
        assert_eq!(
            decode::<T>(&value_of(&other(tag.to_owned()))).unwrap(),
            variant
        );
    }
    for tag in content_tags {
        assert_eq!(
            decode::<T>(&text(tag)).unwrap_err(),
            DecodeErrorKind::Invalid,
            "{tag} as text"
        );
    }
    for bad in [
        Value::Map(vec![]),
        Value::Map(vec![
            (text("from_a_newer_version"), Value::Null),
            (text("another"), Value::Null),
        ]),
        Value::Map(vec![(Value::from(1), Value::Null)]),
        Value::Map(vec![(Value::Bytes(b"tag".to_vec()), Value::Null)]),
        Value::from(1),
        Value::Bool(true),
        Value::Bytes(b"tag".to_vec()),
        Value::Array(vec![text("tag")]),
        Value::Null,
    ] {
        assert_eq!(
            decode::<T>(&bad).unwrap_err(),
            DecodeErrorKind::Invalid,
            "{bad:?}"
        );
    }
}

#[test]
fn unit_enums_round_trip_by_their_tags() {
    assert_shapes(vec![
        (SuspendReason::Revoked, text("revoked")),
        (SuspendReason::Operator, text("operator")),
        (SuspendReason::License, text("license")),
    ]);
    assert_shapes(vec![
        (EnrollRejectReason::BadToken, text("bad_token")),
        (EnrollRejectReason::TokenRevoked, text("token_revoked")),
        (EnrollRejectReason::TokenExpired, text("token_expired")),
        (EnrollRejectReason::RateLimited, text("rate_limited")),
        (EnrollRejectReason::Denied, text("denied")),
    ]);
    assert_shapes(vec![
        (PendingReason::AwaitingApproval, text("awaiting_approval")),
        (PendingReason::LicensePending, text("license_pending")),
    ]);
    assert_shapes(vec![
        (KeyStorage::File, text("file")),
        (KeyStorage::Dpapi, text("dpapi")),
        (KeyStorage::Tpm, text("tpm")),
        (KeyStorage::SecureEnclave, text("secure_enclave")),
    ]);
    assert_shapes(vec![
        (SysmonState::Builtin, text("builtin")),
        (SysmonState::Standalone, text("standalone")),
        (SysmonState::Absent, text("none")),
    ]);
    assert_shapes(vec![
        (AuditPolicyState::Applied, text("applied")),
        (AuditPolicyState::GpoManaged, text("gpo_managed")),
        (AuditPolicyState::Off, text("off")),
    ]);
    assert_shapes(vec![
        (MacosApproval::Pending, text("pending")),
        (MacosApproval::Approved, text("approved")),
        (MacosApproval::Revoked, text("revoked")),
    ]);
    assert_shapes(vec![
        (ResponderFullDiskAccess::Pending, text("pending")),
        (ResponderFullDiskAccess::Approved, text("approved")),
        (ResponderFullDiskAccess::Partial, text("partial")),
        (ResponderFullDiskAccess::Revoked, text("revoked")),
    ]);
    assert_shapes(vec![
        (CommandReadiness::Ready, text("ready")),
        (CommandReadiness::Limited, text("limited")),
        (CommandReadiness::Blocked, text("blocked")),
    ]);
    assert_shapes(vec![
        (MissingRequirement::ContentFilter, text("content_filter")),
        (MissingRequirement::FilterOutdated, text("filter_outdated")),
        (
            MissingRequirement::ResponderFullDiskAccess,
            text("responder_full_disk_access"),
        ),
        (MissingRequirement::Es, text("es")),
        (MissingRequirement::Responder, text("responder")),
    ]);
}

#[test]
fn content_enums_round_trip_in_their_shapes() {
    assert_shapes(vec![
        (DocumentSlotState::Current, text("current")),
        (DocumentSlotState::Pending, text("pending")),
        (
            DocumentSlotState::PendingOffTarget,
            text("pending_off_target"),
        ),
        (
            DocumentSlotState::Halted {
                reason: "disk full".to_owned(),
            },
            map(vec![("halted", map(vec![("reason", text("disk full"))]))]),
        ),
    ]);
    assert_shapes(vec![
        (
            DocumentTarget::Group(id(5)),
            map(vec![("group", uuid_value(id(5)))]),
        ),
        (
            DocumentTarget::Endpoint(id(5)),
            map(vec![("endpoint", uuid_value(id(5)))]),
        ),
        (
            DocumentTarget::Customer(id(6)),
            map(vec![("customer", uuid_value(id(6)))]),
        ),
        (
            DocumentTarget::Install("install-1".to_owned()),
            map(vec![("install", text("install-1"))]),
        ),
    ]);
    assert_shapes(vec![
        (
            Problem::SignatureRejected {
                typ: Some("senta-command".to_owned()),
                kid: Some("customer:i:1".to_owned()),
                result: DocumentResult::ApplyFailed {
                    reason: "x".to_owned(),
                },
            },
            map(vec![(
                "signature_rejected",
                map(vec![
                    ("typ", text("senta-command")),
                    ("kid", text("customer:i:1")),
                    (
                        "result",
                        map(vec![("apply_failed", map(vec![("reason", text("x"))]))]),
                    ),
                ]),
            )]),
        ),
        (
            Problem::SignatureRejected {
                typ: Some("senta-command".to_owned()),
                kid: None,
                result: DocumentResult::SchemaError,
            },
            map(vec![(
                "signature_rejected",
                map(vec![
                    ("typ", text("senta-command")),
                    ("result", text("schema_error")),
                ]),
            )]),
        ),
        (
            Problem::SignatureRejected {
                typ: None,
                kid: None,
                result: DocumentResult::BadSignature,
            },
            map(vec![(
                "signature_rejected",
                map(vec![("result", text("bad_signature"))]),
            )]),
        ),
        (
            Problem::UnknownKid {
                kid: "customer:i:9".to_owned(),
            },
            map(vec![(
                "unknown_kid",
                map(vec![("kid", text("customer:i:9"))]),
            )]),
        ),
        (Problem::KeysetGap, text("keyset_gap")),
        (Problem::UpdateFailed, text("update_failed")),
        (Problem::UpdateRolledBack, text("update_rolled_back")),
        (Problem::SourceUnreachable, text("source_unreachable")),
        (Problem::PriorEpochState, text("prior_epoch_state")),
        (Problem::SysmonMissing, text("sysmon_missing")),
        (Problem::ClockSkew, text("clock_skew")),
        (
            Problem::InstallConfigInvalid,
            text("install_config_invalid"),
        ),
        (Problem::SysmonStopped, text("sysmon_stopped")),
        (Problem::SysmonConfigChanged, text("sysmon_config_changed")),
        (Problem::UnexpectedRestart, text("unexpected_restart")),
        (
            Problem::TamperRepaired {
                target: "sysmon_service".into(),
            },
            map(vec![(
                "tamper_repaired",
                map(vec![("target", text("sysmon_service"))]),
            )]),
        ),
        (
            Problem::TamperRepaired {
                target: "future_target".into(),
            },
            map(vec![(
                "tamper_repaired",
                map(vec![("target", text("future_target"))]),
            )]),
        ),
        (
            Problem::MaintenanceMode {
                until: Timestamp::UNIX_EPOCH,
            },
            map(vec![(
                "maintenance_mode",
                map(vec![("until", Value::Integer(0.into()))]),
            )]),
        ),
    ]);
    assert_shapes(vec![
        (
            EnrollOutcome::Approved {
                enroll_result: "r".to_owned(),
                chain: vec!["k".to_owned(), "rk".to_owned()],
            },
            map(vec![(
                "approved",
                map(vec![
                    ("enroll_result", text("r")),
                    ("chain", Value::Array(vec![text("k"), text("rk")])),
                ]),
            )]),
        ),
        (
            EnrollOutcome::Pending {
                reason: PendingReason::LicensePending,
            },
            map(vec![(
                "pending",
                map(vec![("reason", text("license_pending"))]),
            )]),
        ),
        (
            EnrollOutcome::Rejected {
                reason: EnrollRejectReason::RateLimited,
            },
            map(vec![(
                "rejected",
                map(vec![("reason", text("rate_limited"))]),
            )]),
        ),
    ]);
}

#[test]
fn tag_rules_hold_for_every_enum() {
    assert_tag_rules(
        SuspendReason::Other,
        Some(("operator", SuspendReason::Operator)),
        &[],
    );
    assert_tag_rules(
        EnrollRejectReason::Other,
        Some(("token_expired", EnrollRejectReason::TokenExpired)),
        &[],
    );
    assert_tag_rules(
        PendingReason::Other,
        Some(("awaiting_approval", PendingReason::AwaitingApproval)),
        &[],
    );
    assert_tag_rules(KeyStorage::Other, Some(("tpm", KeyStorage::Tpm)), &[]);
    assert_tag_rules(SysmonState::Other, Some(("none", SysmonState::Absent)), &[]);
    assert_tag_rules(
        AuditPolicyState::Other,
        Some(("gpo_managed", AuditPolicyState::GpoManaged)),
        &[],
    );
    assert_tag_rules(
        MacosApproval::Other,
        Some(("revoked", MacosApproval::Revoked)),
        &[],
    );
    assert_tag_rules(
        ResponderFullDiskAccess::Other,
        Some(("partial", ResponderFullDiskAccess::Partial)),
        &[],
    );
    assert_tag_rules(
        CommandReadiness::Other,
        Some(("limited", CommandReadiness::Limited)),
        &[],
    );
    assert_tag_rules(
        MissingRequirement::Other,
        Some(("es", MissingRequirement::Es)),
        &[],
    );
    assert_tag_rules(
        DocumentSlotState::Other,
        Some(("pending_off_target", DocumentSlotState::PendingOffTarget)),
        &["halted"],
    );
    assert_tag_rules(
        DocumentTarget::Other,
        None,
        &["group", "endpoint", "customer", "install"],
    );
    assert_tag_rules(
        Problem::Other,
        Some(("keyset_gap", Problem::KeysetGap)),
        &[
            "signature_rejected",
            "unknown_kid",
            "tamper_repaired",
            "maintenance_mode",
            "quarantine_recovery_blocked",
            "quarantine_recovery_pending",
            "macos_approval_missing",
            "macos_extension_outdated",
        ],
    );
    assert_tag_rules(
        EnrollOutcome::Other,
        None,
        &["approved", "pending", "rejected"],
    );
}

#[test]
fn tamper_problem_tags_are_read_as_their_variants_not_other() {
    for (tag, variant) in [
        ("sysmon_stopped", Problem::SysmonStopped),
        ("sysmon_config_changed", Problem::SysmonConfigChanged),
        ("unexpected_restart", Problem::UnexpectedRestart),
    ] {
        assert_eq!(decode::<Problem>(&text(tag)).unwrap(), variant, "{tag}");
        assert_eq!(
            decode::<Problem>(&value_of(&Problem::Other(tag.to_owned()))).unwrap(),
            variant,
            "{tag}"
        );
    }
}

#[test]
fn collection_depth_problem_fields_are_required_and_typed() {
    for (tag, key, value, expected) in [
        (
            "tamper_repaired",
            "target",
            text("future_target"),
            Problem::TamperRepaired {
                target: "future_target".into(),
            },
        ),
        (
            "macos_approval_missing",
            "target",
            text("future_target"),
            Problem::MacosApprovalMissing {
                target: "future_target".into(),
            },
        ),
        (
            "macos_extension_outdated",
            "target",
            text("future_target"),
            Problem::MacosExtensionOutdated {
                target: "future_target".into(),
            },
        ),
        (
            "quarantine_recovery_blocked",
            "path",
            text("/Users/kim/Library/Mail/example"),
            Problem::QuarantineRecoveryBlocked {
                path: "/Users/kim/Library/Mail/example".into(),
            },
        ),
        (
            "quarantine_recovery_pending",
            "command_id",
            uuid_value(id(21)),
            Problem::QuarantineRecoveryPending { command_id: id(21) },
        ),
        (
            "maintenance_mode",
            "until",
            Value::Integer((-1).into()),
            Problem::MaintenanceMode {
                until: Timestamp::from_nanosecond(-1).unwrap(),
            },
        ),
    ] {
        let fields = map(vec![(key, value.clone()), ("future", Value::Bool(true))]);
        assert_eq!(
            decode::<Problem>(&map(vec![(tag, fields)])).unwrap(),
            expected
        );
        for invalid in [
            map(vec![]),
            map(vec![(key, Value::Null)]),
            map(vec![(key, Value::Bool(false))]),
        ] {
            assert_eq!(
                decode::<Problem>(&map(vec![(tag, invalid)])).unwrap_err(),
                DecodeErrorKind::Invalid
            );
        }
        let duplicates = map(vec![(key, value.clone()), (key, value)]);
        assert_eq!(
            decode::<Problem>(&map(vec![(tag, duplicates)])).unwrap_err(),
            DecodeErrorKind::DuplicateKey
        );
    }
    for time in [Timestamp::MIN, Timestamp::MAX] {
        assert!(cbor::to_vec(&Problem::MaintenanceMode { until: time }).is_err());
    }
}

#[test]
fn content_field_maps_ignore_unknown_fields_and_need_their_own() {
    let halted = map(vec![(
        "halted",
        map(vec![("reason", text("r")), ("attempts", Value::from(3))]),
    )]);
    assert_eq!(
        decode::<DocumentSlotState>(&halted).unwrap(),
        DocumentSlotState::Halted {
            reason: "r".to_owned()
        }
    );
    for bad in [
        map(vec![("halted", map(vec![]))]),
        map(vec![("halted", text("r"))]),
        map(vec![("halted", map(vec![("reason", Value::from(1))]))]),
    ] {
        assert_eq!(
            decode::<DocumentSlotState>(&bad).unwrap_err(),
            DecodeErrorKind::Invalid
        );
    }
    for bad in [
        map(vec![("group", Value::Bytes(vec![0; 15]))]),
        map(vec![(
            "group",
            text("00000000-0000-0000-0000-000000000005"),
        )]),
        map(vec![("group", map(vec![("id", uuid_value(id(5)))]))]),
        map(vec![("install", Value::from(1))]),
    ] {
        assert_eq!(
            decode::<DocumentTarget>(&bad).unwrap_err(),
            DecodeErrorKind::Invalid,
            "{bad:?}"
        );
    }
    let rejected = map(vec![(
        "signature_rejected",
        map(vec![
            ("result", text("unknown_kid")),
            ("kid", Value::Null),
            ("typ", Value::Null),
            ("detail", text("x")),
        ]),
    )]);
    assert_eq!(
        decode::<Problem>(&rejected).unwrap(),
        Problem::SignatureRejected {
            typ: None,
            kid: None,
            result: DocumentResult::UnknownKid,
        }
    );
    assert_eq!(
        decode::<Problem>(&map(vec![("signature_rejected", map(vec![]))])).unwrap_err(),
        DecodeErrorKind::Invalid
    );
    let approved = map(vec![(
        "approved",
        map(vec![
            ("enroll_result", text("r")),
            ("chain", Value::Array(vec![])),
            ("note", text("x")),
        ]),
    )]);
    assert_eq!(
        decode::<EnrollOutcome>(&approved).unwrap(),
        EnrollOutcome::Approved {
            enroll_result: "r".to_owned(),
            chain: vec![],
        }
    );
    assert_eq!(
        decode::<EnrollOutcome>(&map(vec![("pending", map(vec![]))])).unwrap_err(),
        DecodeErrorKind::Invalid
    );
}

// --- enrollment ----------------------------------------------------------

#[test]
fn enroll_results_round_trip() {
    for result in [
        approved(&[
            "eyJ.keyset.5",
            "eyJ.recovery.2",
            "eyJ.keyset.6",
            "eyJ.keyset.7",
        ]),
        approved(&["eyJ.recovery.2", "eyJ.keyset.1"]),
        approved(&[]),
        EnrollResult {
            outcome: EnrollOutcome::Pending {
                reason: PendingReason::AwaitingApproval,
            },
        },
        EnrollResult {
            outcome: EnrollOutcome::Rejected {
                reason: EnrollRejectReason::Denied,
            },
        },
    ] {
        typed_round_trip(&result, getter!(EnrollResult));
    }

    let result = approved(&["eyJ.keyset.5", "eyJ.recovery.2", "eyJ.keyset.6"]);
    let body = typed_round_trip(&result, getter!(EnrollResult));
    let ControlMessage::EnrollResult(decoded) = decode_body("enroll_result", &body).unwrap() else {
        panic!("expected an enroll_result");
    };
    let (enroll_result, chain) = decoded.approved().unwrap();
    assert_eq!(enroll_result, "eyJ.enroll-result.sig");
    assert_eq!(chain, ["eyJ.keyset.5", "eyJ.recovery.2", "eyJ.keyset.6"]);

    let empty = approved(&[]);
    let body = typed_round_trip(&empty, getter!(EnrollResult));
    assert_eq!(
        body,
        map(vec![(
            "outcome",
            map(vec![(
                "approved",
                map(vec![
                    ("enroll_result", text("eyJ.enroll-result.sig")),
                    ("chain", Value::Array(vec![])),
                ]),
            )]),
        )])
    );
    assert_eq!(empty.approved().unwrap().1, [] as [String; 0]);
    assert!(
        EnrollResult {
            outcome: EnrollOutcome::Other("deferred".to_owned()),
        }
        .approved()
        .is_none()
    );
}

#[test]
fn documents_keep_their_order() {
    let documents = Documents {
        documents: ["eyJ.z.3", "eyJ.a.1", "eyJ.m.2", "eyJ.a.1"]
            .map(str::to_owned)
            .to_vec(),
    };
    let body = typed_round_trip(&documents, getter!(Documents));
    assert_eq!(
        body,
        map(vec![(
            "documents",
            Value::Array(
                ["eyJ.z.3", "eyJ.a.1", "eyJ.m.2", "eyJ.a.1"]
                    .map(text)
                    .to_vec()
            ),
        )])
    );
    typed_round_trip(&Documents { documents: vec![] }, getter!(Documents));
}

#[test]
fn malformed_jws_passes_through_unchanged() {
    let odd = ["not-a-jws", "", "a.b", "  spaces  ", "{\"json\":1}"];
    for jws in odd {
        let command = Command {
            command: jws.to_owned(),
        };
        assert_eq!(
            typed_round_trip(&command, getter!(Command)),
            map(vec![("command", text(jws))])
        );
    }
    let documents = Documents {
        documents: odd.map(str::to_owned).to_vec(),
    };
    typed_round_trip(&documents, getter!(Documents));
    let result = EnrollResult {
        outcome: EnrollOutcome::Approved {
            enroll_result: "not-a-jws".to_owned(),
            chain: odd.map(str::to_owned).to_vec(),
        },
    };
    typed_round_trip(&result, getter!(EnrollResult));
    let body = map(vec![("command", text("not-a-jws"))]);
    let ControlMessage::Command(decoded) = decode_body("command", &body).unwrap() else {
        panic!("expected a command");
    };
    assert_eq!(decoded.command, "not-a-jws");
}

// --- acknowledgements and command results -------------------------------

#[test]
fn document_acks_round_trip() {
    let body = typed_round_trip(&full_ack(), getter!(DocumentAck));
    assert_eq!(
        body,
        map(vec![
            ("typ", text("senta-keyset")),
            ("target", map(vec![("customer", uuid_value(id(3)))])),
            ("recovery_epoch", Value::from(2)),
            ("version", Value::from(6)),
            (
                "result",
                map(vec![(
                    "keyset_gap",
                    map(vec![
                        ("have_epoch", Value::from(2)),
                        ("have_version", Value::from(4)),
                    ]),
                )]),
            ),
        ])
    );
    let bare = DocumentAck {
        typ: None,
        target: None,
        recovery_epoch: None,
        version: None,
        result: DocumentResult::Stale,
    };
    assert_eq!(
        typed_round_trip(&bare, getter!(DocumentAck)),
        map(vec![("result", text("stale"))])
    );

    let update = |target| DocumentAck {
        typ: Some("senta-update".to_owned()),
        target: Some(target),
        recovery_epoch: None,
        version: Some(3),
        result: DocumentResult::Applied,
    };
    let group = update(DocumentTarget::Group(id(42)));
    let endpoint = update(DocumentTarget::Endpoint(id(42)));
    let group_body = typed_round_trip(&group, getter!(DocumentAck));
    let endpoint_body = typed_round_trip(&endpoint, getter!(DocumentAck));
    assert_ne!(group_body, endpoint_body);
    assert_ne!(group, endpoint);
}

#[test]
fn bundles_are_capped_at_one_mib() {
    assert_eq!(BUNDLE_LIMIT, MIB);
    let exact = command_result(Some(vec![0xab; MIB]));
    let body = typed_round_trip(&exact, getter!(CommandResult));
    assert_eq!(
        *at(&mut body.clone(), &["bundle"]),
        Value::Bytes(vec![0xab; MIB])
    );
    assert_eq!(exact.bundle.as_ref().unwrap().as_bytes().len(), MIB);

    let error = Bundle::try_from(vec![0; MIB + 1]).unwrap_err();
    assert_eq!(error.size(), MIB + 1);

    let mut over = body;
    set_key(&mut over, "bundle", Value::Bytes(vec![0; MIB + 1]));
    assert_eq!(
        body_error("command_result", &over),
        DecodeErrorKind::Invalid
    );

    let none = command_result(None);
    let body = typed_round_trip(&none, getter!(CommandResult));
    assert_eq!(keys(&body), ["command_id", "result"]);
    assert_eq!(Bundle::try_from(vec![1, 2]).unwrap().into_bytes(), [1, 2]);
}

#[test]
fn command_results_round_trip_every_kind() {
    for result in [
        CommandResultKind::Done,
        CommandResultKind::AlreadyDone,
        CommandResultKind::Failed {
            reason: "exit 1".to_owned(),
        },
        CommandResultKind::Rejected(DocumentResult::Expired),
    ] {
        typed_round_trip(
            &CommandResult {
                output: None,
                command_id: id(9),
                result,
                bundle: None,
            },
            getter!(CommandResult),
        );
    }
}

// --- status report -------------------------------------------------------

#[test]
fn status_reports_round_trip_full_and_empty() {
    let full = typed_round_trip(&full_report(), getter!(StatusReport));
    let mut full = full;
    let problems = at(&mut full, &["problems"]).clone();
    assert_eq!(problems, value_of(&every_problem()));
    typed_round_trip(&empty_report(), getter!(StatusReport));
}

#[test]
fn a_halted_slot_reports_the_failure_and_versions() {
    let mut report = empty_report();
    report.documents = vec![DocumentSlot {
        typ: "senta-policy".to_owned(),
        target: Some(DocumentTarget::Group(id(7))),
        verified_version: Some(5),
        applied_version: Some(4),
        state: DocumentSlotState::Halted {
            reason: "collector refused the policy".to_owned(),
        },
        in_use: None,
        untrusted: false,
    }];
    let mut body = typed_round_trip(&report, getter!(StatusReport));
    let slot = at(&mut body, &["documents", "0"]).clone();
    assert_eq!(
        slot,
        map(vec![
            ("typ", text("senta-policy")),
            ("target", map(vec![("group", uuid_value(id(7)))])),
            ("verified_version", Value::from(5)),
            ("applied_version", Value::from(4)),
            (
                "state",
                map(vec![(
                    "halted",
                    map(vec![("reason", text("collector refused the policy"))]),
                )]),
            ),
            ("untrusted", Value::Bool(false)),
        ])
    );
}

#[test]
fn a_new_epoch_halting_at_its_first_document_round_trips() {
    let mut report = empty_report();
    let halted = DocumentSlot {
        typ: "senta-policy".to_owned(),
        target: Some(DocumentTarget::Group(id(7))),
        verified_version: Some(1),
        applied_version: None,
        state: DocumentSlotState::Halted {
            reason: "bad rule".to_owned(),
        },
        in_use: Some(InUseDocument {
            recovery_epoch: 1,
            version: 12,
        }),
        untrusted: true,
    };
    report.documents = vec![halted.clone()];
    let mut body = typed_round_trip(&report, getter!(StatusReport));
    let slot = at(&mut body, &["documents", "0"]);
    assert!(!has_key(slot, "applied_version"));
    assert_eq!(
        *at(slot, &["in_use"]),
        map(vec![
            ("recovery_epoch", Value::from(1)),
            ("version", Value::from(12)),
        ])
    );
    assert_eq!(*at(slot, &["untrusted"]), Value::Bool(true));
    assert_eq!(*at(slot, &["verified_version"]), Value::from(1));
    let ControlMessage::StatusReport(decoded) = decode_body("status_report", &body).unwrap() else {
        panic!("expected a status_report");
    };
    assert_eq!(decoded.documents, [halted]);
}

#[test]
fn a_negative_clock_offset_round_trips() {
    let mut report = empty_report();
    report.clock = ClockStatus {
        offset: Some(ClockOffset {
            offset_ms: -4_000_123,
            uncertainty_ms: 40,
            measured_at: at_second(1_700_000_000),
        }),
        exceeds_tolerance: true,
    };
    let mut body = typed_round_trip(&report, getter!(StatusReport));
    assert_eq!(
        *at(&mut body, &["clock", "offset", "offset_ms"]),
        Value::from(-4_000_123)
    );
}

#[test]
fn signature_rejected_round_trips_with_and_without_kid() {
    for kid in [Some("customer:install-1:3".to_owned()), None] {
        let mut report = empty_report();
        report.problems = vec![Problem::SignatureRejected {
            typ: Some("senta-command".to_owned()),
            kid: kid.clone(),
            result: DocumentResult::RevokedKid,
        }];
        let mut body = typed_round_trip(&report, getter!(StatusReport));
        let fields = at(&mut body, &["problems", "0", "signature_rejected"]);
        assert_eq!(has_key(fields, "kid"), kid.is_some());
    }
}

// --- send decision -------------------------------------------------------

#[test]
fn a_report_is_sent_first_and_then_every_five_minutes() {
    let report = full_report();
    let sent_at = Duration::from_secs(1_000);
    assert!(should_send_status_report(None, sent_at, &report));
    let last = Some((sent_at, &report));
    assert!(!should_send_status_report(last, sent_at, &report));
    assert!(!should_send_status_report(
        last,
        sent_at + STATUS_REPORT_INTERVAL - Duration::from_nanos(1),
        &report
    ));
    assert!(should_send_status_report(
        last,
        sent_at + Duration::from_secs(300),
        &report
    ));
    assert!(should_send_status_report(
        last,
        sent_at + Duration::from_secs(301),
        &report
    ));
    // The monotonic clock behind the last send counts as no time passed.
    assert!(!should_send_status_report(
        last,
        Duration::from_secs(10),
        &report
    ));
    assert!(!should_send_status_report(last, Duration::ZERO, &report));
}

#[test]
fn a_change_in_any_field_sends_at_once() {
    type Change = fn(&mut StatusReport);
    let changes: [(&str, Change); 13] = [
        ("last_success_at", |r| {
            r.transport.entries[0].last_success_at = Some(at_second(1_700_000_001));
        }),
        ("measured_at", |r| {
            r.clock.offset.as_mut().unwrap().measured_at = at_second(1_700_000_051);
        }),
        ("buffered_records", |r| r.transport.buffered_records += 1),
        ("buffered_bytes", |r| r.transport.buffered_bytes += 1),
        ("dropped_ranges", |r| r.transport.dropped_ranges += 1),
        ("unsupported_dropped", |r| {
            r.transport.unsupported_dropped += 1
        }),
        ("offset_ms", |r| {
            r.clock.offset.as_mut().unwrap().offset_ms -= 1
        }),
        ("exceeds_tolerance", |r| r.clock.exceeds_tolerance = true),
        ("problems", |r| {
            r.problems.pop();
        }),
        ("documents", |r| {
            r.documents[1].state = DocumentSlotState::Pending
        }),
        ("documents order", |r| r.documents.swap(0, 1)),
        ("hardware", |r| r.hardware.smbios_serial = None),
        ("senta_version", |r| r.endpoint.senta_version.push('1')),
    ];
    let sent = full_report();
    let sent_at = Duration::from_secs(1_000);
    for (name, change) in changes {
        let mut current = full_report();
        change(&mut current);
        assert_ne!(current, sent, "{name}");
        assert!(
            should_send_status_report(Some((sent_at, &sent)), sent_at, &current),
            "{name}"
        );
        assert!(
            should_send_status_report(
                Some((sent_at, &sent)),
                sent_at + Duration::from_secs(299),
                &current
            ),
            "{name}"
        );
        assert!(
            should_send_status_report(Some((sent_at, &sent)), Duration::ZERO, &current),
            "{name}"
        );
    }
}

#[test]
fn command_results_without_output_keep_the_legacy_bytes() {
    let message = CommandResult {
        command_id: id(21),
        result: CommandResultKind::Done,
        bundle: None,
        output: None,
    };
    // The 0.4.0 map: command_id as sixteen bytes, then result as text.
    let mut legacy = vec![0xa2, 0x6a];
    legacy.extend_from_slice(b"command_id");
    legacy.push(0x50);
    legacy.extend_from_slice(id(21).as_bytes());
    legacy.push(0x66);
    legacy.extend_from_slice(b"result");
    legacy.push(0x64);
    legacy.extend_from_slice(b"done");
    assert_eq!(cbor::to_vec(&message).unwrap(), legacy);
    assert_eq!(cbor::from_slice::<CommandResult>(&legacy).unwrap(), message);

    // A diagnostic bundle keeps the same third field when present.
    let mut with_bundle = message;
    with_bundle.bundle = Some(Bundle::try_from(vec![1, 2, 3]).unwrap());
    *legacy.first_mut().unwrap() = 0xa3;
    legacy.push(0x66);
    legacy.extend_from_slice(b"bundle");
    legacy.extend_from_slice(&[0x43, 1, 2, 3]);
    assert_eq!(cbor::to_vec(&with_bundle).unwrap(), legacy);
    assert_eq!(
        cbor::from_slice::<CommandResult>(&legacy).unwrap(),
        with_bundle
    );
}

#[test]
fn command_results_accept_exactly_one_mib_of_output_and_reject_oversized_wire_maps() {
    // map(1), text(1) + x, bytes(32-bit length): eight bytes overhead.
    let output = map(vec![("x", Value::Bytes(vec![0; OUTPUT_LIMIT - 8]))]);
    let output = CommandOutput::encode(&output).unwrap();
    assert_eq!(output.as_bytes().len(), OUTPUT_LIMIT);
    let message = CommandResult {
        command_id: id(21),
        result: CommandResultKind::Done,
        bundle: None,
        output: Some(output),
    };
    let mut wire = cbor::to_vec(&message).unwrap();
    assert_eq!(cbor::from_slice::<CommandResult>(&wire).unwrap(), message);
    let offset = wire.len() - OUTPUT_LIMIT;
    assert_eq!(wire.get(offset), Some(&0xa1));
    // The same one-entry map with a wider header is one byte over the
    // limit, although normalizing its encoding would fit exactly.
    wire.splice(offset..offset + 1, [0xb8, 0x01]);
    assert!(cbor::from_slice::<CommandResult>(&wire).is_err());
}

#[test]
fn command_output_is_an_embedded_map_on_done_and_failed_and_bounded_on_decode() {
    let output = CommandOutput::encode(&RestoreFileOutput {
        path: "/tmp/example".into(),
        dropped_attributes: None,
    })
    .unwrap();
    for result in [
        CommandResultKind::Done,
        CommandResultKind::Failed {
            reason: "failed".into(),
        },
    ] {
        let message = CommandResult {
            command_id: id(21),
            result,
            bundle: None,
            output: Some(output.clone()),
        };
        let bytes = cbor::to_vec(&message).unwrap();
        assert_eq!(cbor::from_slice::<CommandResult>(&bytes).unwrap(), message);
        let value: Value = cbor::from_slice(&bytes).unwrap();
        let Value::Map(entries) = value else {
            panic!("map");
        };
        assert!(
            entries
                .iter()
                .any(|(k, v)| k == &Value::Text("output".into()) && matches!(v, Value::Map(_)))
        );
    }
    let oversized = Value::Map(vec![
        (
            Value::Text("command_id".into()),
            Value::Bytes(id(21).as_bytes().to_vec()),
        ),
        (Value::Text("result".into()), Value::Text("done".into())),
        (
            Value::Text("output".into()),
            Value::Map(vec![(
                Value::Text("x".into()),
                Value::Bytes(vec![0; OUTPUT_LIMIT]),
            )]),
        ),
    ]);
    assert!(cbor::from_slice::<CommandResult>(&cbor::to_vec(&oversized).unwrap()).is_err());
}

#[test]
fn response_status_and_addresses_round_trip_with_forward_compatible_isolation() {
    for isolation in [
        IsolationState::None,
        IsolationState::Isolated {
            since: Timestamp::UNIX_EPOCH,
            command_id: id(21),
        },
        IsolationState::ReleasedLocally {
            at: Timestamp::UNIX_EPOCH,
        },
        IsolationState::Unknown {
            last_error: "unknown".into(),
        },
    ] {
        let mut report = empty_report();
        report.response = Some(ResponseStatus {
            isolation,
            applied: false,
            last_error: Some("apply failed".into()),
            quarantined_files: u64::MAX,
            commands: None,
        });
        report.addresses = vec![
            "192.0.2.1".parse().unwrap(),
            "::ffff:192.0.2.1".parse().unwrap(),
        ];
        report.problems = vec![Problem::QuarantineStagingLost {
            path: "/tmp/example".into(),
            device: u64::MAX,
            inode: 0,
        }];
        let bytes = cbor::to_vec(&report).unwrap();
        assert_eq!(cbor::from_slice::<StatusReport>(&bytes).unwrap(), report);
    }
    for unknown in [
        Value::Text("future".into()),
        Value::Map(vec![(Value::Text("future".into()), Value::Bool(true))]),
    ] {
        let state: IsolationState = cbor::from_slice(&cbor::to_vec(&unknown).unwrap()).unwrap();
        assert_eq!(state, IsolationState::Other("future".into()));
        let response = Value::Map(vec![
            (Value::Text("isolation".into()), unknown),
            (Value::Text("applied".into()), Value::Bool(false)),
            (
                Value::Text("quarantined_files".into()),
                Value::Integer(0.into()),
            ),
        ]);
        let mut value: Value = cbor::from_slice(&cbor::to_vec(&empty_report()).unwrap()).unwrap();
        let Value::Map(entries) = &mut value else {
            panic!("report map");
        };
        entries.push((Value::Text("response".into()), response));
        assert_eq!(
            cbor::from_slice::<StatusReport>(&cbor::to_vec(&value).unwrap())
                .unwrap()
                .response
                .unwrap()
                .isolation,
            state
        );
    }
    let report = empty_report();
    let bytes = cbor::to_vec(&report).unwrap();
    let old: StatusReport = cbor::from_slice(&bytes).unwrap();
    assert_eq!(old.response, None);
    assert!(old.addresses.is_empty());
}

// --- evidence outputs ----------------------------------------------------

fn evidence_id() -> EvidenceId {
    EvidenceId::new(id(0xe1))
}

/// Encodes `value` as a command output and decodes it back.
fn output_round_trip<T: Serialize + DeserializeOwned + PartialEq + Debug>(value: &T) -> Value {
    let output = CommandOutput::encode(value).unwrap();
    assert_eq!(&output.decode::<T>().unwrap(), value);
    let wire = cbor::to_vec(&output).unwrap();
    assert_eq!(
        &cbor::from_slice::<CommandOutput>(&wire)
            .unwrap()
            .decode::<T>()
            .unwrap(),
        value
    );
    ciborium::from_reader(output.as_bytes()).unwrap()
}

/// The largest evidence output: 200 parts, a memory image with `memory`
/// and `skipped_count` both filled, and `statement` as given.
fn largest_evidence_output(statement: String) -> EvidenceOutput {
    EvidenceOutput {
        evidence_id: evidence_id(),
        format: EvidenceFormat::LimeAvml,
        size: u64::MAX,
        part_size: u64::MAX,
        sha256: OutputHash::new([0xff; 32]),
        parts_sha256: vec![OutputHash::new([0xab; 32]); usize::from(MAX_UPLOAD_PARTS)],
        statement,
        skipped_count: Some(u64::MAX),
        memory: Some(EvidenceMemoryOutput {
            mem_total: u64::MAX,
            // Linux caps a release at 64 bytes; four times that.
            kernel: "k".repeat(256),
            avml_version: "v".repeat(256),
        }),
    }
}

#[test]
fn evidence_outputs_round_trip() {
    let triage = EvidenceOutput {
        evidence_id: evidence_id(),
        format: EvidenceFormat::Zip,
        size: 200 * 64 * 1024 * 1024 + 1,
        part_size: 65 * 1024 * 1024,
        sha256: OutputHash::new([1; 32]),
        parts_sha256: vec![OutputHash::new([2; 32]), OutputHash::new([3; 32])],
        statement: "header.payload.signature".into(),
        skipped_count: Some(4),
        memory: None,
    };
    let value = output_round_trip(&triage);
    assert_eq!(
        keys(&value),
        [
            "evidence_id",
            "format",
            "size",
            "part_size",
            "sha256",
            "parts_sha256",
            "statement",
            "skipped_count",
        ]
    );
    let mut text_value = value.clone();
    assert_eq!(
        at(&mut text_value, &["evidence_id"]),
        &text("00000000-0000-0000-0000-0000000000e1")
    );
    assert_eq!(at(&mut text_value, &["format"]), &text("zip"));
    let memory = largest_evidence_output("a.b.c".into());
    let value = output_round_trip(&memory);
    assert!(has_key(&value, "memory") && has_key(&value, "skipped_count"));
    let file = EvidenceOutput {
        format: EvidenceFormat::ZipAes,
        skipped_count: None,
        memory: None,
        ..triage.clone()
    };
    let value = output_round_trip(&file);
    assert!(!has_key(&value, "memory") && !has_key(&value, "skipped_count"));

    let upload = UploadEvidenceOutput {
        evidence_id: evidence_id(),
        parts: vec![UploadedPart {
            number: 1,
            etag: "\"9b2cf535f27731c974343645a3985328\"".into(),
        }],
    };
    output_round_trip(&upload);
    for state in [
        (EvidenceStateBefore::None, "none"),
        (EvidenceStateBefore::Queued, "queued"),
        (EvidenceStateBefore::Running, "running"),
        (EvidenceStateBefore::Staged, "staged"),
        (EvidenceStateBefore::Uploading, "uploading"),
    ] {
        let value = output_round_trip(&CancelEvidenceOutput {
            state_before: state.0,
        });
        assert_eq!(value, map(vec![("state_before", text(state.1))]));
    }
    let isolate = IsolateOutput {
        pinned: vec![],
        allow: vec![],
        store_unpinned: true,
    };
    let value = output_round_trip(&isolate);
    assert_eq!(
        value,
        map(vec![
            ("pinned", Value::Array(vec![])),
            ("allow", Value::Array(vec![])),
            ("store_unpinned", Value::Bool(true)),
        ])
    );

    // `store_unpinned` is required; an unknown `state_before`, `format` or
    // a non-lowercase evidence id is refused.
    let decode_output = |value: &Value| CommandOutput::encode(value).unwrap();
    let mut without = value;
    remove_key(&mut without, "store_unpinned");
    assert!(decode_output(&without).decode::<IsolateOutput>().is_err());
    for bad in [
        text("done"),
        text("Queued"),
        text(""),
        Value::Integer(0.into()),
    ] {
        let output = decode_output(&map(vec![("state_before", bad.clone())]));
        assert!(output.decode::<CancelEvidenceOutput>().is_err(), "{bad:?}");
    }
    let mut triage_value = value_of(&triage);
    set_key(&mut triage_value, "format", text("tar"));
    assert!(
        decode_output(&triage_value)
            .decode::<EvidenceOutput>()
            .is_err()
    );
    let mut triage_value = value_of(&triage);
    set_key(
        &mut triage_value,
        "evidence_id",
        text("00000000-0000-0000-0000-0000000000E1"),
    );
    assert!(
        decode_output(&triage_value)
            .decode::<EvidenceOutput>()
            .is_err()
    );
    let mut triage_value = value_of(&triage);
    set_key(&mut triage_value, "evidence_id", uuid_value(id(0xe1)));
    assert!(
        decode_output(&triage_value)
            .decode::<EvidenceOutput>()
            .is_err()
    );
    for required in ["evidence_id", "format", "statement", "parts_sha256"] {
        let mut triage_value = value_of(&triage);
        remove_key(&mut triage_value, required);
        assert!(
            decode_output(&triage_value)
                .decode::<EvidenceOutput>()
                .is_err(),
            "{required}"
        );
    }
}

/// A statement as large as an ML-DSA-87 one can be: a 4627-byte signature
/// and an AKP key of 2592 bytes in the payload, with room to spare.
fn ml_dsa_87_sized_statement() -> String {
    let header = "h".repeat(128);
    let payload = "p".repeat((2592 + 2048) * 4 / 3 + 4);
    let signature = "s".repeat(4627_usize.div_ceil(3) * 4);
    format!("{header}.{payload}.{signature}")
}

#[test]
fn a_200_part_evidence_output_fits_the_output_limit() {
    #[cfg(feature = "auth")]
    let statements = [ml_dsa_87_sized_statement(), signed_ml_dsa_87_statement()];
    #[cfg(not(feature = "auth"))]
    let statements = [ml_dsa_87_sized_statement()];
    for statement in statements {
        let output = CommandOutput::encode(&largest_evidence_output(statement)).unwrap();
        assert!(output.as_bytes().len() <= OUTPUT_LIMIT);
        let message = CommandResult {
            command_id: id(21),
            result: CommandResultKind::Done,
            bundle: None,
            output: Some(output),
        };
        let wire = cbor::to_vec(&message).unwrap();
        assert_eq!(cbor::from_slice::<CommandResult>(&wire).unwrap(), message);
    }
}

/// A real ML-DSA-87 `senta-evidence` statement of a 200-part memory image,
/// which must be no larger than [`ml_dsa_87_sized_statement`].
#[cfg(feature = "auth")]
fn signed_ml_dsa_87_statement() -> String {
    use crate::auth::documents::{
        EvidenceContent, EvidenceFields, EvidenceKind, EvidenceMemory, NonEmptyString,
        PositiveInteger, SemVer,
    };
    use crate::auth::evidence::{EndpointKey, sign_evidence};
    use crate::auth::jws::strict::{LowerUuid, UtcTimestamp};

    let key = EndpointKey::ml_dsa_87(&[7; 32]).unwrap();
    let uuid = LowerUuid::from(id(0xe1));
    let at = UtcTimestamp::from(at_second(1_800_000_000));
    let content = EvidenceContent::new(EvidenceFields {
        evidence_id: uuid,
        command_id: uuid,
        endpoint_id: uuid,
        endpoint_key: key.public_key().into(),
        kind: EvidenceKind::CollectMemory,
        started_at: at,
        finished_at: at,
        format: EvidenceFormat::LimeAvml,
        size: PositiveInteger::new(MAX_EVIDENCE_SIZE).unwrap(),
        part_size: PositiveInteger::new(MAX_PART_SIZE).unwrap(),
        sha256: [0xff; 32].into(),
        parts_sha256_digest: [0xff; 32].into(),
        manifest_sha256: None,
        memory: Some(EvidenceMemory {
            mem_total: PositiveInteger::new(MAX_EVIDENCE_SIZE).unwrap(),
            kernel: NonEmptyString::new("k".repeat(64)).unwrap(),
            avml_version: NonEmptyString::new("0.14.0").unwrap(),
        }),
        senta_version: SemVer::parse("0.6.0").unwrap(),
    })
    .unwrap();
    let statement = sign_evidence(&key, &content).unwrap();
    assert!(statement.len() <= ml_dsa_87_sized_statement().len());
    statement
}

#[test]
fn upload_evidence_output_covers_only_the_commands_parts() {
    // A command carrying parts 3, 5 and 6 only.
    let part = |number| UploadedPart {
        number,
        etag: format!("\"etag-{number}\""),
    };
    let cases = [
        (CommandResultKind::Done, vec![part(3), part(5), part(6)]),
        (
            CommandResultKind::Failed {
                reason: "store_rejected: 403".into(),
            },
            vec![part(3)],
        ),
        (
            CommandResultKind::Failed {
                reason: "url_expired".into(),
            },
            vec![],
        ),
    ];
    for (result, parts) in cases {
        let output = UploadEvidenceOutput {
            evidence_id: evidence_id(),
            parts,
        };
        let message = CommandResult {
            command_id: id(22),
            result,
            bundle: None,
            output: Some(CommandOutput::encode(&output).unwrap()),
        };
        let wire = cbor::to_vec(&message).unwrap();
        let decoded = cbor::from_slice::<CommandResult>(&wire).unwrap();
        assert_eq!(decoded, message);
        assert_eq!(
            decoded
                .output
                .unwrap()
                .decode::<UploadEvidenceOutput>()
                .unwrap(),
            output
        );
    }
}

#[test]
fn failed_collection_and_cancel_results_carry_no_output() {
    for reason in [
        "insufficient_space",
        "memory_unavailable: avml: no memory source found",
        "cancelled",
        "interrupted",
    ] {
        let message = CommandResult {
            command_id: id(23),
            result: CommandResultKind::Failed {
                reason: reason.into(),
            },
            bundle: None,
            output: None,
        };
        let wire = cbor::to_vec(&message).unwrap();
        assert_eq!(cbor::from_slice::<CommandResult>(&wire).unwrap(), message);
        let value: Value = cbor::from_slice(&wire).unwrap();
        assert!(!has_key(&value, "output"), "{reason}");
    }
}

#[test]
fn blob_sender_bounds_and_frame_limit() {
    for size in [1, MAX_BLOB_CHUNK_BYTES] {
        let total = u64::try_from(size).unwrap();
        let chunk = BlobChunk::new([7; 32], 0, total, vec![1; size]).unwrap();
        let bytes = cbor::to_vec(&chunk).unwrap();
        assert_eq!(cbor::from_slice::<BlobChunk>(&bytes).unwrap(), chunk);
        assert!(Frame::from_message(&chunk).unwrap().payload().len() < 4 * 1024 * 1024);
    }
    assert!(BlobChunk::new([0; 32], 0, 1, vec![]).is_err());
    assert!(BlobChunk::new([0; 32], 0, u64::MAX, vec![0; MAX_BLOB_CHUNK_BYTES + 1]).is_err());
    assert!(BlobChunk::new([0; 32], 1, 1, vec![1]).is_err());
    assert!(BlobChunk::new([0; 32], u64::MAX, u64::MAX, vec![1]).is_err());
    // Receivers check the types alone, leaving bounds and assembly to senta.
    let decoded: BlobChunk = cbor::from_slice(
        &cbor::to_vec(&map(vec![
            ("sha256", Value::Bytes(vec![0; 32])),
            ("offset", Value::Integer(1.into())),
            ("total", Value::Integer(1.into())),
            ("bytes", Value::Bytes(vec![])),
        ]))
        .unwrap(),
    )
    .unwrap();
    assert!(decoded.bytes().is_empty());
}

#[test]
fn rule_pack_status_and_paused_problem_round_trip() {
    let mut report = empty_report();
    let without = cbor::to_vec(&report).unwrap();
    assert_eq!(cbor::from_slice::<StatusReport>(&without).unwrap(), report);
    let wire: Value = cbor::from_slice(&without).unwrap();
    let Value::Map(fields) = wire else {
        panic!("status map")
    };
    assert!(
        !fields
            .iter()
            .any(|(key, _)| key == &Value::Text("rule_pack".into()))
    );
    report.rule_pack = Some(RulePackStatus {
        verified_version: Some(3),
        applied_version: Some(2),
        pack_sha256: Some([7; 32]),
        rule_count: 4000,
        compile_error: Some("invalid rule".into()),
        summarized_verdicts: 15,
        undetermined_records: 2,
        paused_kinds: vec![1],
    });
    report.problems = vec![Problem::VerdictPaused {
        kind: 1,
        from: Timestamp::UNIX_EPOCH,
        to: Timestamp::from_second(60).unwrap(),
    }];
    assert_eq!(
        cbor::from_slice::<StatusReport>(&cbor::to_vec(&report).unwrap()).unwrap(),
        report
    );
}

fn macos_collection() -> MacosCollectionStatus {
    MacosCollectionStatus {
        es_extension: MacosApproval::Approved,
        full_disk_access: MacosApproval::Revoked,
        content_filter: MacosApproval::Pending,
        es_extension_version: Some("1.4.0".to_owned()),
        content_filter_version: Some("7".to_owned()),
        es_dropped: u64::MAX,
        link_dropped: 3,
        responder_full_disk_access: None,
    }
}

#[test]
fn macos_collection_status_round_trips_and_is_left_out_when_absent() {
    let mut report = empty_report();
    // Without the field, the collection map is the one of the release
    // before it, and that map reads as having none.
    let mut without = typed_round_trip(&report, getter!(StatusReport));
    assert_eq!(
        *at(&mut without, &["collection"]),
        map(vec![
            ("collection_mode", text("essential")),
            ("sysmon", map(vec![("state", text("none"))])),
            ("audit_policy", text("off")),
        ])
    );
    set_key(at(&mut without, &["collection"]), "macos", Value::Null);
    let ControlMessage::StatusReport(null) = decode_body("status_report", &without).unwrap() else {
        panic!("expected a status_report");
    };
    assert_eq!(null, report);

    report.collection.macos = Some(macos_collection());
    let mut with = typed_round_trip(&report, getter!(StatusReport));
    assert_eq!(
        *at(&mut with, &["collection", "macos"]),
        map(vec![
            ("es_extension", text("approved")),
            ("full_disk_access", text("revoked")),
            ("content_filter", text("pending")),
            ("es_extension_version", text("1.4.0")),
            ("content_filter_version", text("7")),
            ("es_dropped", Value::from(u64::MAX)),
            ("link_dropped", Value::from(3)),
        ])
    );
    for key in [
        "es_extension",
        "full_disk_access",
        "content_filter",
        "es_dropped",
        "link_dropped",
    ] {
        let mut broken = with.clone();
        remove_key(at(&mut broken, &["collection", "macos"]), key);
        assert_eq!(
            body_error("status_report", &broken),
            DecodeErrorKind::Invalid,
            "{key}"
        );
    }

    let macos = report.collection.macos.as_mut().unwrap();
    macos.es_extension_version = None;
    macos.content_filter_version = None;
    macos.content_filter = MacosApproval::Other("deferred".to_owned());
    let mut bare = typed_round_trip(&report, getter!(StatusReport));
    assert_eq!(
        keys(at(&mut bare, &["collection", "macos"])),
        [
            "es_extension",
            "full_disk_access",
            "content_filter",
            "es_dropped",
            "link_dropped",
        ]
    );
    assert_eq!(
        *at(&mut bare, &["collection", "macos", "content_filter"]),
        text("deferred")
    );
}

#[test]
fn macos_problems_round_trip_with_known_and_unknown_targets() {
    for target in [
        "es_extension",
        "full_disk_access",
        "content_filter",
        "future_target",
    ] {
        let fields = map(vec![("target", text(target))]);
        assert_shapes(vec![
            (
                Problem::MacosApprovalMissing {
                    target: target.to_owned(),
                },
                map(vec![("macos_approval_missing", fields.clone())]),
            ),
            (
                Problem::MacosExtensionOutdated {
                    target: target.to_owned(),
                },
                map(vec![("macos_extension_outdated", fields)]),
            ),
        ]);
    }
}

#[test]
fn quarantine_recovery_blocked_round_trips_with_its_path() {
    let path = "/Users/kim/Library/Mail/첨부.dmg";
    assert_shapes(vec![(
        Problem::QuarantineRecoveryBlocked {
            path: path.to_owned(),
        },
        map(vec![(
            "quarantine_recovery_blocked",
            map(vec![("path", text(path))]),
        )]),
    )]);
}

/// The CBOR of a `quarantine_recovery_pending` problem under `tag`.
fn recovery_pending(tag: &str, command_id: Value) -> Value {
    map(vec![(tag, map(vec![("command_id", command_id)]))])
}

#[test]
fn quarantine_recovery_pending_round_trips_with_its_command_id() {
    let problem = Problem::QuarantineRecoveryPending { command_id: id(21) };
    let encoded = recovery_pending("quarantine_recovery_pending", uuid_value(id(21)));
    assert_shapes(vec![(problem.clone(), encoded.clone())]);

    let mut report = empty_report();
    report.problems = vec![
        problem,
        Problem::QuarantineRecoveryPending { command_id: id(22) },
    ];
    let mut body = typed_round_trip(&report, getter!(StatusReport));
    assert_eq!(*at(&mut body, &["problems", "0"]), encoded);
}

#[test]
fn quarantine_recovery_pending_refuses_a_command_id_that_is_not_a_uuid() {
    for command_id in [
        Value::Bytes(vec![]),
        Value::Bytes(vec![0; 15]),
        Value::Bytes(vec![0; 17]),
        text("00000000-0000-0000-0000-000000000015"),
        Value::from(21),
    ] {
        let problem = recovery_pending("quarantine_recovery_pending", command_id.clone());
        assert_eq!(
            decode::<Problem>(&problem).unwrap_err(),
            DecodeErrorKind::Invalid,
            "{command_id:?}"
        );
        let mut body = body_of(&empty_report().into());
        set_key(&mut body, "problems", Value::Array(vec![problem]));
        assert_eq!(
            body_error("status_report", &body),
            DecodeErrorKind::Invalid,
            "{command_id:?}"
        );
    }
}

#[test]
fn a_reader_without_quarantine_recovery_pending_keeps_its_tag_alone() {
    // An enum that has no such tag reads it as a version of `Problem`
    // without it does: both decode through the same visitor.
    let tag = "quarantine_recovery_pending";
    assert_eq!(
        decode::<DocumentSlotState>(&recovery_pending(tag, uuid_value(id(21)))).unwrap(),
        DocumentSlotState::Other(tag.to_owned())
    );

    // A problem of the same shape under a tag `Problem` does not know
    // leaves the rest of the report readable.
    let mut expected = empty_report();
    expected.problems = vec![
        Problem::Other("from_a_newer_version".to_owned()),
        Problem::KeysetGap,
    ];
    let mut body = body_of(&expected.clone().into());
    *at(&mut body, &["problems", "0"]) =
        recovery_pending("from_a_newer_version", uuid_value(id(21)));
    let ControlMessage::StatusReport(report) = decode_body("status_report", &body).unwrap() else {
        panic!("expected a status_report");
    };
    assert_eq!(report, expected);
}

#[test]
fn quarantine_recovery_pending_sends_at_once_when_it_appears_changes_or_clears() {
    let with =
        |command_ids: &[u8]| {
            let mut report = full_report();
            report.problems.extend(command_ids.iter().map(|&n| {
                Problem::QuarantineRecoveryPending {
                    command_id: Uuid::from_bytes([n; 16]),
                }
            }));
            report
        };
    let sent_at = Duration::from_secs(1_000);
    let due = |sent: &StatusReport, current: &StatusReport| {
        should_send_status_report(Some((sent_at, sent)), sent_at, current)
    };
    assert!(due(&with(&[]), &with(&[1])));
    assert!(due(&with(&[1]), &with(&[1, 2])));
    assert!(due(&with(&[1]), &with(&[2])));
    assert!(due(&with(&[1]), &with(&[])));
    assert!(!due(&with(&[1]), &with(&[1])));
}

#[test]
fn responder_full_disk_access_round_trips_and_is_left_out_when_absent() {
    let mut report = empty_report();
    report.collection.macos = Some(macos_collection());
    // The map without the field is pinned by
    // `macos_collection_status_round_trips_and_is_left_out_when_absent`.
    let mut without = typed_round_trip(&report, getter!(StatusReport));
    let path = ["collection", "macos"];
    let key = "responder_full_disk_access";
    assert!(!has_key(at(&mut without, &path), key));
    set_key(at(&mut without, &path), key, Value::Null);
    let ControlMessage::StatusReport(null) = decode_body("status_report", &without).unwrap() else {
        panic!("expected a status_report");
    };
    assert_eq!(null, report);

    for (value, tag) in [
        (ResponderFullDiskAccess::Pending, "pending"),
        (ResponderFullDiskAccess::Approved, "approved"),
        (ResponderFullDiskAccess::Partial, "partial"),
        (ResponderFullDiskAccess::Revoked, "revoked"),
        (
            ResponderFullDiskAccess::Other("deferred".to_owned()),
            "deferred",
        ),
    ] {
        let macos = report.collection.macos.as_mut().unwrap();
        macos.responder_full_disk_access = Some(value);
        let mut with = typed_round_trip(&report, getter!(StatusReport));
        let macos = at(&mut with, &path);
        assert_eq!(*at(macos, &[key]), text(tag));
        // The ES extension's approval stays a field of its own.
        assert_eq!(*at(macos, &["full_disk_access"]), text("revoked"));
    }
}

// --- the commands a macOS endpoint can carry out ---------------------------

fn available(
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

/// A report whose response subsystem lists `commands`.
fn report_with_commands(commands: Option<Vec<CommandAvailability>>) -> StatusReport {
    let mut report = empty_report();
    report.response = Some(ResponseStatus {
        isolation: IsolationState::None,
        applied: true,
        last_error: None,
        quarantined_files: 0,
        commands,
    });
    report
}

/// The CBOR of a `commands` entry.
fn command_entry(kind: &str, state: &str, missing: &[&str]) -> Value {
    map(vec![
        ("kind", text(kind)),
        ("state", text(state)),
        (
            "missing",
            Value::Array(missing.iter().copied().map(text).collect()),
        ),
    ])
}

/// The CBOR of a report whose `commands` is `commands`.
fn body_with_commands(commands: Value) -> Value {
    let mut body = body_of(&report_with_commands(None).into());
    set_key(at(&mut body, &["response"]), "commands", commands);
    body
}

fn decoded_commands(body: &Value) -> Option<Vec<CommandAvailability>> {
    let ControlMessage::StatusReport(report) = decode_body("status_report", body).unwrap() else {
        panic!("expected a status_report");
    };
    report.response.unwrap().commands
}

#[test]
fn a_response_status_without_commands_keeps_its_bytes() {
    let mut body = typed_round_trip(&report_with_commands(None), getter!(StatusReport));
    assert_eq!(
        *at(&mut body, &["response"]),
        map(vec![
            ("isolation", text("none")),
            ("applied", Value::Bool(true)),
            ("quarantined_files", Value::from(0)),
        ])
    );
    assert_eq!(decoded_commands(&body), None);
    assert_eq!(decoded_commands(&body_with_commands(Value::Null)), None);
}

#[test]
fn no_commands_and_an_empty_list_stay_apart() {
    let empty = report_with_commands(Some(Vec::new()));
    assert_ne!(empty, report_with_commands(None));
    let mut body = typed_round_trip(&empty, getter!(StatusReport));
    assert_eq!(
        *at(&mut body, &["response", "commands"]),
        Value::Array(Vec::new())
    );
    assert_eq!(decoded_commands(&body), Some(Vec::new()));
}

#[test]
fn commands_round_trip_with_known_and_unknown_values() {
    let report = report_with_commands(Some(vec![
        available(
            "isolate",
            CommandReadiness::Blocked,
            &[
                MissingRequirement::ContentFilter,
                MissingRequirement::FilterOutdated,
            ],
        ),
        available("release_isolation", CommandReadiness::Ready, &[]),
        available(
            "run_script",
            CommandReadiness::Limited,
            &[
                MissingRequirement::ResponderFullDiskAccess,
                MissingRequirement::Es,
                MissingRequirement::Responder,
            ],
        ),
        available(
            "future_command",
            CommandReadiness::Other("degraded".to_owned()),
            &[
                MissingRequirement::Es,
                MissingRequirement::Other("location".to_owned()),
            ],
        ),
    ]));
    let mut body = typed_round_trip(&report, getter!(StatusReport));
    assert_eq!(
        *at(&mut body, &["response", "commands"]),
        Value::Array(vec![
            command_entry("isolate", "blocked", &["content_filter", "filter_outdated"]),
            command_entry("release_isolation", "ready", &[]),
            command_entry(
                "run_script",
                "limited",
                &["responder_full_disk_access", "es", "responder"]
            ),
            command_entry("future_command", "degraded", &["es", "location"]),
        ])
    );
}

#[test]
fn commands_that_depart_from_the_senders_rules_are_not_refused() {
    // `state` against `missing`, one kind twice, the kinds never listed,
    // and one requirement twice.
    let commands = vec![
        available(
            "isolate",
            CommandReadiness::Ready,
            &[MissingRequirement::Es],
        ),
        available("isolate", CommandReadiness::Blocked, &[]),
        available("collect_memory", CommandReadiness::Ready, &[]),
        available("diagnose", CommandReadiness::Limited, &[]),
        available(
            "",
            CommandReadiness::Limited,
            &[MissingRequirement::Es, MissingRequirement::Es],
        ),
    ];
    typed_round_trip(&report_with_commands(Some(commands)), getter!(StatusReport));
    // A Windows endpoint's report that carries the field reads too.
    let mut report = report_with_commands(Some(Vec::new()));
    report.endpoint.os = os();
    typed_round_trip(&report, getter!(StatusReport));
}

#[test]
fn a_commands_entry_needs_its_three_fields() {
    let entry = command_entry("isolate", "blocked", &["content_filter"]);
    let body = |entry: Value| body_with_commands(Value::Array(vec![entry]));
    let expected = available(
        "isolate",
        CommandReadiness::Blocked,
        &[MissingRequirement::ContentFilter],
    );
    let mut extended = entry.clone();
    set_key(&mut extended, "future", Value::Bool(true));
    for good in [entry.clone(), extended] {
        assert_eq!(decoded_commands(&body(good)), Some(vec![expected.clone()]));
    }
    for key in ["kind", "state", "missing"] {
        let mut without = entry.clone();
        remove_key(&mut without, key);
        assert_eq!(
            body_error("status_report", &body(without)),
            DecodeErrorKind::Invalid,
            "without {key}"
        );
        for bad in [Value::Null, Value::from(1)] {
            let mut mistyped = entry.clone();
            set_key(&mut mistyped, key, bad);
            assert_eq!(
                body_error("status_report", &body(mistyped)),
                DecodeErrorKind::Invalid,
                "mistyped {key}"
            );
        }
    }
}

#[test]
fn a_change_in_a_commands_state_alone_sends_at_once() {
    let report = |state| {
        report_with_commands(Some(vec![
            available("isolate", state, &[MissingRequirement::ContentFilter]),
            available("release_isolation", CommandReadiness::Ready, &[]),
        ]))
    };
    let sent = report(CommandReadiness::Limited);
    let sent_at = Duration::from_secs(1_000);
    let now = sent_at + Duration::from_secs(1);
    let last = Some((sent_at, &sent));
    assert!(!should_send_status_report(last, now, &sent));
    assert!(should_send_status_report(
        last,
        now,
        &report(CommandReadiness::Blocked)
    ));
}
