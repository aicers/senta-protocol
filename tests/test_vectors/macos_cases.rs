//! The `macos` vector file: a record of each macOS kind with every optional
//! field it uses and one with none, and macOS process keys.
//!
//! The process keys are laid out here byte by byte rather than by the
//! crate's function.

use ciborium::Value;
use jiff::SignedDuration;
use senta_protocol::connection::{ClockOffset, cbor};
use senta_protocol::host::{CollectionMode, OsFamily, OsInfo};
use senta_protocol::telemetry::macos::{
    MacosEventBody, MacosExecBody, MacosExitBody, MacosField, MacosFileBody, MacosNetworkBody,
    MacosProcess, macos_process_key, read_macos_process_key,
};
use senta_protocol::telemetry::{
    NetStateSource, ProcessKey, Record, RecordBody, RecordHeader, kind,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cbor_cases::{Schema, b64_standard, b64_standard_decode, rebuild, view};
use crate::fixtures;
use crate::json::J;
use crate::model::{Category, FORMAT_VERSION, VectorFile};

const RECORD: Schema = Schema {
    uuids: &[
        &["header", "endpoint_id"],
        &["header", "stream"],
        &["body", "flow_id"],
    ],
    times: &[
        &["header", "event_time"],
        &["header", "collected_at"],
        &["header", "clock_offset", "measured_at"],
        &["body", "ended_at"],
    ],
    bytes: &[
        &["header", "ips", "[]"],
        &["header", "default_route_ip"],
        &["header", "process_key", "value"],
        &["body", "previous_process_key"],
        &["body", "parent_process_key"],
        &["body", "responsible_process_key"],
        &["body", "local_ip"],
        &["body", "remote_ip"],
    ],
};

/// The boot session UUID of every process key but the boundary cases.
const BOOT_UUID: &str = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";
const STREAM: &str = "c56a4180-65aa-42ec-a945-5fd21dec0538";
const FLOW: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
const TERMINAL: &str = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal";

/// What a case holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseType {
    Record,
    ProcessKey,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Case {
    pub name: String,
    pub description: String,
    #[serde(rename = "type")]
    pub case_type: CaseType,
    /// A record's JSON view, or what a process key is made of.
    pub value: J,
    /// The whole record's bytes, in standard base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cbor: Option<String>,
    /// The key's 24 bytes, in standard base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_key: Option<String>,
}

fn uuid(text: &str) -> Uuid {
    Uuid::try_parse(text).expect("a fixed UUID")
}

/// The bytes of a process key: the UUID as written, then the pid and the
/// pidversion, each from its most significant byte on.
fn key_bytes(boot: &Uuid, pid: u32, pidversion: u32) -> Vec<u8> {
    let mut bytes: Vec<u8> = boot.as_bytes().to_vec();
    for number in [pid, pidversion] {
        for shift in [24, 16, 8, 0] {
            bytes.push(u8::try_from((number >> shift) & 0xff).unwrap());
        }
    }
    bytes
}

fn key(pid: u32, pidversion: u32) -> Vec<u8> {
    key_bytes(&uuid(BOOT_UUID), pid, pidversion)
}

fn owned(text: &str) -> Option<String> {
    Some(text.to_owned())
}

/// The header of a case: with every optional field, `process_key` where the
/// kind has one, or with none.
fn header(full: bool, process_key: Option<Vec<u8>>) -> RecordHeader {
    RecordHeader {
        endpoint_id: uuid(fixtures::ENDPOINT),
        stream: uuid(STREAM),
        seq: 1,
        event_time: fixtures::now(),
        collected_at: fixtures::now() + SignedDuration::from_millis(250),
        clock_offset: full.then(|| ClockOffset {
            offset_ms: -1_500,
            uncertainty_ms: 20,
            measured_at: fixtures::now() - SignedDuration::from_mins(1),
        }),
        hostname: "mac-0042.acme.example".to_owned(),
        ips: vec!["192.0.2.10".parse().unwrap()],
        default_route_ip: full.then(|| "192.0.2.1".parse().unwrap()),
        net_state_source: NetStateSource::Observed,
        os: OsInfo {
            family: OsFamily::Macos,
            version: "15.5".to_owned(),
        },
        collection_mode: CollectionMode::Extended,
        process_key: process_key.map(|value| ProcessKey {
            os: OsFamily::Macos,
            value,
        }),
    }
}

fn record_case(name: String, description: String, record: &Record) -> Case {
    let bytes = record.to_bytes().expect("every record keeps to its rules");
    Case {
        name,
        description,
        case_type: CaseType::Record,
        value: view(&bytes, &RECORD).expect("every record has a view"),
        cbor: Some(b64_standard(&bytes)),
        process_key: None,
    }
}

/// The pair of cases of one body type: `full`, and the same body with its
/// optional fields taken out.
fn pair(number: u16, what: &str, note: &str, full: RecordBody, bare: RecordBody) -> [Case; 2] {
    let process_key = (number != kind::MACOS_UNIFIED_LOG).then(|| key(501, 1_234));
    [
        record_case(
            format!("{number}:{what}:full"),
            format!("Kind {number}, {what}, with every optional field it uses{note}."),
            &Record {
                header: header(true, process_key),
                kind: number,
                schema: 1,
                body: full,
            },
        ),
        record_case(
            format!("{number}:{what}:bare"),
            format!("Kind {number}, {what}, with no optional field in the header or the body."),
            &Record {
                header: header(false, None),
                kind: number,
                schema: 1,
                body: bare,
            },
        ),
    ]
}

/// A body with the required fields alone, from its CBOR value.
fn bare(entries: &[(&str, Value)]) -> RecordBody {
    let entries = entries
        .iter()
        .map(|(key, value)| (Value::Text((*key).to_owned()), value.clone()))
        .collect();
    RecordBody::encode(&Value::Map(entries)).unwrap()
}

fn text(text: &str) -> Value {
    Value::Text(text.to_owned())
}

/// The principal process of the event cases.
fn process() -> MacosProcess {
    MacosProcess {
        process_id: Some(501),
        image: owned("/usr/local/bin/tool"),
        signing_id: owned("com.example.tool"),
        team_id: owned("ABCDE12345"),
        platform_binary: Some(false),
        user_id: Some(501),
        user: owned("kim"),
    }
}

/// One `event` of a kind whose body is a `MacosEventBody`.
struct Event {
    kind: u16,
    event: &'static str,
    note: &'static str,
    process: MacosProcess,
    submitter: Option<&'static str>,
    fields: &'static [(&'static str, &'static str)],
}

const NO_SUBMITTER: &str = "; the event has no submitter_image, since the process of its ES message is the principal process";

fn events() -> Vec<Event> {
    vec![
        Event {
            kind: kind::MACOS_MOUNT,
            event: "mount",
            note: NO_SUBMITTER,
            process: process(),
            submitter: None,
            fields: &[
                ("mount_point", "/Volumes/Tools"),
                ("mount_from", "/dev/disk4s1"),
                ("fs_type", "apfs"),
            ],
        },
        Event {
            kind: kind::MACOS_LOGIN,
            event: "openssh_login",
            note: NO_SUBMITTER,
            process: process(),
            submitter: None,
            fields: &[
                ("username", "kim"),
                ("uid", "501"),
                ("source_address", "2001:db8::7"),
                ("success", "false"),
                ("result_type", "auth_fail_passwd"),
            ],
        },
        Event {
            kind: kind::MACOS_ACCOUNT,
            event: "od_group_set",
            note: ", with member_name once per member: two names and a UUID",
            process: process(),
            submitter: Some("/usr/libexec/opendirectoryd"),
            fields: &[
                ("group_name", "admin"),
                ("member_name", "root"),
                ("member_name", "kim"),
                ("member_name", "FFFFEEEE-DDDD-CCCC-BBBB-AAAA000001F5"),
                ("node_name", "/Local/Default"),
                ("error_code", "0"),
            ],
        },
        Event {
            kind: kind::MACOS_LAUNCH_ITEM,
            event: "btm_launch_item_add",
            note: "",
            process: process(),
            submitter: Some(
                "/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Resources/backgroundtaskmanagementd",
            ),
            fields: &[
                ("item_type", "daemon"),
                ("legacy", "true"),
                ("managed", "false"),
                ("uid", "0"),
                (
                    "item_url",
                    "file:///Library/LaunchDaemons/com.example.tool.plist",
                ),
                ("app_url", "file:///Applications/Tool.app/"),
                ("executable_path", "/usr/local/bin/tool"),
            ],
        },
        Event {
            kind: kind::MACOS_INJECTION,
            event: "get_task",
            note: NO_SUBMITTER,
            process: process(),
            submitter: None,
            fields: &[
                ("target_process_id", "777"),
                (
                    "target_image",
                    "/Applications/Notes Plus.app/Contents/MacOS/Notes Plus",
                ),
                ("target_signing_id", "com.example.notes"),
                ("target_team_id", "FGHIJ67890"),
            ],
        },
        Event {
            kind: kind::MACOS_LIBRARY,
            event: "mmap",
            note: NO_SUBMITTER,
            process: process(),
            submitter: None,
            fields: &[("path", "/private/tmp/libtool.dylib"), ("protection", "5")],
        },
        Event {
            kind: kind::MACOS_SECURITY,
            event: "tcc_modify",
            note: ", an update_type the ES headers do not name written as a number",
            process: process(),
            submitter: Some("/System/Library/PrivateFrameworks/TCC.framework/Support/tccd"),
            fields: &[
                ("service", "kTCCServiceSystemPolicyAllFiles"),
                ("identity", "com.example.tool"),
                ("identity_type", "bundle_id"),
                ("update_type", "99"),
                ("right", "allowed"),
                ("reason", "user_set"),
            ],
        },
        Event {
            kind: kind::MACOS_UNIFIED_LOG,
            event: "application_firewall",
            note: ": the process has only the fields a log line gives, and the header has no process_key",
            process: MacosProcess {
                process_id: Some(212),
                image: owned("/usr/libexec/ApplicationFirewall/socketfilterfw"),
                ..MacosProcess::default()
            },
            submitter: None,
            fields: &[
                ("subsystem", "com.apple.alf"),
                ("category", "socketfilterfw"),
                (
                    "message",
                    "Deny <private> connecting from 198.51.100.7:52111",
                ),
            ],
        },
    ]
}

#[allow(clippy::too_many_lines)] // Each body written out in full, field by field.
fn records() -> Vec<Case> {
    let MacosProcess {
        process_id,
        image,
        signing_id,
        team_id,
        platform_binary,
        user_id,
        user,
    } = process();
    let exec = MacosExecBody {
        action: "exec".to_owned(),
        process_id,
        image: image.clone(),
        signing_id: signing_id.clone(),
        team_id: team_id.clone(),
        platform_binary,
        user_id,
        user: user.clone(),
        command_line: owned("tool --name 안녕"),
        args: Some(vec![
            "tool".to_owned(),
            "--name".to_owned(),
            "안녕".to_owned(),
        ]),
        args_truncated: Some(false),
        current_directory: owned("/private/tmp"),
        script_path: owned("/usr/local/bin/run-tool.sh"),
        tty: owned("/dev/ttys001"),
        cdhash: owned("0123456789abcdef0123456789abcdef01234567"),
        sha256: owned("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"),
        quarantined: Some(true),
        previous_process_key: Some(key(501, 1_233)),
        parent_process_key: Some(key(480, 1_190)),
        parent_process_id: Some(480),
        parent_image: owned("/bin/zsh"),
        parent_command_line: owned("-zsh"),
        responsible_process_key: Some(key(470, 1_100)),
        responsible_image: owned(TERMINAL),
    };
    let exit = MacosExitBody {
        action: "exit".to_owned(),
        process_id,
        image: image.clone(),
        signing_id: signing_id.clone(),
        team_id: team_id.clone(),
        platform_binary,
        user_id,
        user: user.clone(),
        exit_code: Some(-1),
        signal: Some(9),
    };
    let file = MacosFileBody {
        action: "rename".to_owned(),
        process_id,
        image: image.clone(),
        signing_id: signing_id.clone(),
        team_id: team_id.clone(),
        platform_binary,
        user_id,
        user: user.clone(),
        target_filename: owned("/private/tmp/new.txt"),
        previous_filename: owned("/private/tmp/old.txt"),
    };
    let network = MacosNetworkBody {
        action: "connect".to_owned(),
        flow_id: uuid(FLOW),
        process_id,
        image,
        signing_id,
        team_id,
        platform_binary,
        user_id,
        user,
        via_process_id: Some(301),
        via_image: owned("/usr/sbin/mDNSResponder"),
        protocol: Some(17),
        initiated: Some(true),
        local_ip: Some("192.0.2.10".parse().unwrap()),
        local_port: Some(52_100),
        remote_ip: Some("2001:db8::53".parse().unwrap()),
        remote_port: Some(53),
        remote_hostname: owned("resolver.example"),
        dns_query: owned("www.example.com"),
        dns_count: Some(2),
        ended_at: Some(fixtures::now() + SignedDuration::new(1, 123_456_789)),
        bytes_in: Some(5_000_000_000),
        bytes_out: Some(128),
    };
    let mut cases = Vec::new();
    cases.extend(pair(
        kind::MACOS_PROCESS_EXEC,
        "exec",
        "; its process keys are those of three other processes of the same boot",
        exec.to_body().unwrap(),
        bare(&[("action", text("exec"))]),
    ));
    cases.extend(pair(
        kind::MACOS_PROCESS_EXIT,
        "exit",
        ", with a negative exit_code",
        exit.to_body().unwrap(),
        bare(&[("action", text("exit"))]),
    ));
    cases.extend(pair(
        kind::MACOS_FILE,
        "rename",
        "",
        file.to_body().unwrap(),
        bare(&[("action", text("rename"))]),
    ));
    cases.extend(pair(
        kind::MACOS_NETWORK,
        "connect",
        ". To show each field, it carries remote_hostname beside dns_query, and ended_at with a fraction",
        network.to_body().unwrap(),
        bare(&[
            ("action", text("connect")),
            ("flow_id", Value::Bytes(uuid(FLOW).as_bytes().to_vec())),
        ]),
    ));
    for event in events() {
        let full = MacosEventBody {
            event: event.event.to_owned(),
            process: Some(event.process),
            submitter_image: event.submitter.map(str::to_owned),
            fields: Some(
                event
                    .fields
                    .iter()
                    .map(|(name, value)| MacosField {
                        name: (*name).to_owned(),
                        value: (*value).to_owned(),
                    })
                    .collect(),
            ),
        };
        cases.extend(pair(
            event.kind,
            event.event,
            event.note,
            full.to_body().unwrap(),
            bare(&[("event", text(event.event))]),
        ));
    }
    cases
}

fn key_case(name: &str, description: &str, boot: Uuid, pid: u32, pidversion: u32) -> Case {
    Case {
        name: format!("process_key:{name}"),
        description: description.to_owned(),
        case_type: CaseType::ProcessKey,
        value: J::obj([
            ("boot_uuid", J::str(boot.hyphenated().to_string())),
            ("pid", J::Int(pid.into())),
            ("pidversion", J::Int(pidversion.into())),
        ]),
        cbor: None,
        process_key: Some(b64_standard(&key_bytes(&boot, pid, pidversion))),
    }
}

pub fn file() -> VectorFile<Case> {
    let mut cases = records();
    cases.extend([
        key_case(
            "ordinary",
            "The process key the headers of the full records carry.",
            uuid(BOOT_UUID),
            501,
            1_234,
        ),
        key_case(
            "byte_order",
            "Every byte of the key different, to show the order of each part.",
            uuid("00112233-4455-6677-8899-aabbccddeeff"),
            0x0102_0304,
            0xa0b0_c0d0,
        ),
        key_case(
            "zero",
            "A pid and a pidversion of 0.",
            uuid(BOOT_UUID),
            0,
            0,
        ),
        key_case(
            "largest",
            "The largest pid and pidversion, 4294967295.",
            uuid(BOOT_UUID),
            u32::MAX,
            u32::MAX,
        ),
    ]);
    VectorFile {
        format_version: FORMAT_VERSION,
        category: Category::Macos,
        keys: vec![],
        cases,
    }
}

pub fn check(file: &VectorFile<Case>) -> Vec<String> {
    let mut errors = Vec::new();
    for case in &file.cases {
        let result = match case.case_type {
            CaseType::Record => check_record(case),
            CaseType::ProcessKey => check_key(case),
        };
        if let Err(error) = result {
            errors.push(format!("{}: {error}", case.name));
        }
    }
    errors
}

/// Decodes a body as its kind's type and encodes it again.
fn body_again(number: u16, body: &RecordBody) -> Result<RecordBody, String> {
    macro_rules! again {
        ($ty:ty) => {
            <$ty>::decode(body)
                .map_err(|error| error.to_string())?
                .to_body()
                .map_err(|error| error.to_string())
        };
    }
    match number {
        kind::MACOS_PROCESS_EXEC => again!(MacosExecBody),
        kind::MACOS_PROCESS_EXIT => again!(MacosExitBody),
        kind::MACOS_FILE => again!(MacosFileBody),
        kind::MACOS_NETWORK => again!(MacosNetworkBody),
        kind::MACOS_MOUNT..=kind::MACOS_UNIFIED_LOG => again!(MacosEventBody),
        other => Err(format!("{other} is not a macOS kind")),
    }
}

fn check_record(case: &Case) -> Result<(), String> {
    let cbor = case.cbor.as_deref().ok_or("a record without cbor")?;
    let bytes = b64_standard_decode(cbor).ok_or("invalid base64")?;
    if view(&bytes, &RECORD)? != case.value {
        return Err("readable value differs".into());
    }
    let rebuilt = rebuild(&case.value, &RECORD)?;
    if cbor::to_vec(&rebuilt).map_err(|error| error.to_string())? != bytes {
        return Err("value does not encode to cbor".into());
    }
    let mut record = Record::from_bytes(&bytes).map_err(|error| error.to_string())?;
    if !case.name.starts_with(&format!("{}:", record.kind)) {
        return Err("the name does not start with the record's kind".into());
    }
    if record.schema != 1 {
        return Err("the schema version is not 1".into());
    }
    record.body = body_again(record.kind, &record.body)?;
    if record.to_bytes().map_err(|error| error.to_string())? != bytes {
        return Err("the decoded record encodes to other bytes".into());
    }
    Ok(())
}

fn check_key(case: &Case) -> Result<(), String> {
    let (Some(J::Str(boot)), Some(J::Int(pid)), Some(J::Int(pidversion))) = (
        case.value.get("boot_uuid"),
        case.value.get("pid"),
        case.value.get("pidversion"),
    ) else {
        return Err("the value is not a boot_uuid, a pid and a pidversion".into());
    };
    let boot = Uuid::try_parse(boot).map_err(|error| error.to_string())?;
    let pid = u32::try_from(*pid).map_err(|error| error.to_string())?;
    let pidversion = u32::try_from(*pidversion).map_err(|error| error.to_string())?;
    let expected = case
        .process_key
        .as_deref()
        .and_then(b64_standard_decode)
        .ok_or("no process_key in base64")?;
    let key = macos_process_key(boot, pid, pidversion);
    if key.os != OsFamily::Macos || key.value != expected {
        return Err("the crate makes another key".into());
    }
    let read = read_macos_process_key(&key).ok_or("the crate does not read the key")?;
    if (read.boot_uuid, read.pid, read.pidversion) != (boot, pid, pidversion) {
        return Err("the crate reads other values from the key".into());
    }
    Ok(())
}
