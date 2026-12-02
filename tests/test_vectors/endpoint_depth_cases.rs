//! Collection-depth bodies, conversion inputs and reproducible hash preimages.
use ciborium::Value;
use jiff::Timestamp;
use senta_protocol::connection::cbor;
use senta_protocol::host::{CollectionMode, OsFamily, OsInfo};
use senta_protocol::telemetry::amsi::AmsiScanBody;
use senta_protocol::telemetry::etw::WindowsEtwBody;
use senta_protocol::telemetry::logs::{LogField, LogValue};
use senta_protocol::telemetry::{NetStateSource, Record, RecordBody, RecordHeader, kind, sysmon};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cbor_cases::{Schema, b64_standard, b64_standard_decode, rebuild, view};
use crate::fixtures;
use crate::json::J;
use crate::model::{Category, FORMAT_VERSION, VectorFile};

const SCHEMA: Schema = Schema {
    uuids: &[&["provider_guid"]],
    times: &[&["process_start_time"]],
    bytes: &[
        &["content_bytes"],
        &["content_sha256"],
        &["stored_sha256"],
        &["properties", "[]", "value", "bytes"],
    ],
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Case {
    pub name: String,
    pub description: String,
    pub kind: u16,
    pub os: String,
    pub value: J,
    pub cbor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<J>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_time: Option<String>,
    /// The complete original AMSI bytes, in standard base64.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_bytes: Option<String>,
    /// The stored hash input, including 0x74 or 0x62, in standard base64.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_hash_input: Option<String>,
    pub decodes: bool,
}

// LogValue is open between text and bytes. Its readable view uses a
// one-entry tag so both variants can be rebuilt without guessing.
fn properties(raw: &mut Value, wrap: bool) {
    let Value::Map(entries) = raw else { return };
    let Some(Value::Array(fields)) = entries
        .iter_mut()
        .find(|(key, _)| key.as_text() == Some("properties"))
        .map(|(_, value)| value)
    else {
        return;
    };
    for field in fields {
        let Value::Map(members) = field else { continue };
        let Some(value) = members
            .iter_mut()
            .find(|(key, _)| key.as_text() == Some("value"))
            .map(|(_, value)| value)
        else {
            continue;
        };
        if wrap {
            let tag = if matches!(value, Value::Bytes(_)) {
                "bytes"
            } else {
                "text"
            };
            *value = Value::Map(vec![(Value::Text(tag.into()), value.clone())]);
        } else if let Value::Map(tagged) = value {
            *value = tagged.first().unwrap().1.clone();
        }
    }
}

fn readable(bytes: &[u8]) -> Result<J, String> {
    let mut raw: Value = cbor::from_slice(bytes).map_err(|e| e.to_string())?;
    properties(&mut raw, true);
    view(&cbor::to_vec(&raw).unwrap(), &SCHEMA)
}

fn rebuild_body(value: &J) -> Result<Vec<u8>, String> {
    let mut raw = rebuild(value, &SCHEMA)?;
    properties(&mut raw, false);
    cbor::to_vec(&raw).map_err(|e| e.to_string())
}

fn body_bytes(body: &RecordBody) -> Vec<u8> {
    cbor::to_vec(&body.decode::<Value>().unwrap()).unwrap()
}

fn case(name: &str, description: &str, kind: u16, os: &str, body: &RecordBody) -> Case {
    let bytes = body_bytes(body);
    Case {
        name: name.into(),
        description: description.into(),
        kind,
        os: os.into(),
        value: readable(&bytes).unwrap(),
        cbor: b64_standard(&bytes),
        input: None,
        event_time: None,
        original_bytes: None,
        stored_hash_input: None,
        decodes: true,
    }
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn stored_input(text: bool, bytes: &[u8]) -> Vec<u8> {
    let mut input = vec![if text { 0x74 } else { 0x62 }];
    input.extend_from_slice(bytes);
    input
}

fn scan(original: &[u8], text: Option<&str>, binary: Option<&[u8]>) -> AmsiScanBody {
    let input = stored_input(text.is_some(), text.map(str::as_bytes).or(binary).unwrap());
    AmsiScanBody {
        app_name: "PowerShell".into(),
        app_family: "powershell".into(),
        content_name: Some("script.ps1".into()),
        session: Some(42),
        process_id: Some(0),
        process_start_time: Some(fixtures::now()),
        process_image: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into()),
        user_sid: Some("S-1-5-18".into()),
        content_state: "full".into(),
        content_text: text.map(str::to_owned),
        content_bytes: binary.map(<[u8]>::to_vec),
        original_size: u64::try_from(original.len()).unwrap(),
        truncated: false,
        content_sha256: fixtures::sha256(original),
        stored_sha256: Some(fixtures::sha256(&input)),
        suppressed_count: None,
        provider_dropped: 2,
    }
}

fn scan_case(
    name: &str,
    description: &str,
    body: &AmsiScanBody,
    original: &[u8],
    stored: Option<&[u8]>,
) -> Case {
    let mut case = case(
        name,
        description,
        kind::AMSI_SCAN,
        "windows",
        &body.to_body().unwrap(),
    );
    case.original_bytes = Some(b64_standard(original));
    case.stored_hash_input = stored.map(b64_standard);
    case
}

pub fn file() -> VectorFile<Case> {
    let mut cases = Vec::new();
    for os in ["windows", "linux"] {
        for kind in [4, 16, 255] {
            let fields = match kind {
                4 => vec![
                    ("State", "Started"),
                    ("Version", if os == "windows" { "15.15" } else { "1.3.3" }),
                    ("SchemaVersion", "4.90"),
                ],
                16 => vec![
                    (
                        "Configuration",
                        if os == "windows" {
                            r"C:\senta\sysmon.xml"
                        } else {
                            "/etc/sysmon/config.xml"
                        },
                    ),
                    ("ConfigurationFileHash", "SHA256=0123456789ABCDEF"),
                ],
                255 => vec![
                    ("ID", "DriverCommunication"),
                    ("Description", "Failed to communicate with the driver"),
                ],
                _ => unreachable!(),
            };
            let mut input = vec![("UtcTime", "2026-01-02 00:00:00.000")];
            input.extend(fields);
            let converted = sysmon::convert(kind, &input).unwrap();
            let description = match kind {
                4 => "service start with version and schema version",
                16 => "configuration path and file hash",
                255 => "driver communication error ID and description",
                _ => unreachable!(),
            };
            let mut case = case(
                &format!("sysmon:{kind}:{os}"),
                &format!(
                    "{os} Sysmon {description}; UtcTime becomes event_time, with no process key."
                ),
                kind,
                os,
                &converted.body.to_record_body().unwrap(),
            );
            case.input = Some(J::obj(input.into_iter().map(|(k, v)| (k, J::str(v)))));
            case.event_time = converted.event_time.map(|time| time.to_string());
            cases.push(case);
        }
    }
    let text = "Write-Output '안녕'";
    let original = utf16le(text);
    let stored = stored_input(true, text.as_bytes());
    let full = scan(&original, Some(text), None);
    cases.push(scan_case(
        "amsi:full_text",
        "Full PowerShell text without truncation: content_sha256 hashes UTF-16LE without a BOM; stored_sha256 hashes 0x74 followed by UTF-8 text. PID 0 is present.",
        &full,
        &original,
        Some(&stored),
    ));
    let binary = [0, 255, 0x74, 0x62];
    let stored_binary = stored_input(false, &binary);
    let mut bytes = scan(&binary, None, Some(&binary));
    bytes.app_name = "dotnet".into();
    bytes.app_family = "dotnet".into();
    cases.push(scan_case(
        "amsi:full_bytes",
        "Full dotnet binary content: content_sha256 hashes the original bytes; stored_sha256 hashes 0x62 followed by those bytes.",
        &bytes,
        &binary,
        Some(&stored_binary),
    ));
    let mut repeat = full.clone();
    repeat.content_state = "repeat".into();
    repeat.content_text = None;
    cases.push(scan_case(
        "amsi:repeat",
        "Repeat of full_text without content fields: stored_sha256 retains the hash of 0x74 followed by the same UTF-8 text; content_sha256 hashes the same UTF-16LE original.",
        &repeat,
        &original,
        Some(&stored),
    ));
    let prefix = "Write-Output";
    let prefix_input = stored_input(true, prefix.as_bytes());
    let mut truncated = scan(&original, Some(prefix), None);
    truncated.truncated = true;
    cases.push(scan_case(
        "amsi:truncated_full",
        "Truncated full text: original_size exceeds the stored prefix length; content_sha256 hashes the complete UTF-16LE original, while stored_sha256 hashes 0x74 followed by only the UTF-8 prefix.",
        &truncated,
        &original,
        Some(&prefix_input),
    ));
    let mut suppressed = full.clone();
    suppressed.content_state = "suppressed".into();
    suppressed.content_text = None;
    suppressed.stored_sha256 = None;
    suppressed.suppressed_count = Some(7);
    suppressed.process_id = None;
    suppressed.process_start_time = None;
    suppressed.process_image = None;
    suppressed.user_sid = None;
    cases.push(scan_case(
        "amsi:suppressed",
        "Seven suppressed occurrences with no process fields, content or stored_sha256; content_sha256 hashes the complete UTF-16LE original from full_text.",
        &suppressed,
        &original,
        None,
    ));
    let etw = WindowsEtwBody {
        provider: "Microsoft-Windows-DotNETRuntime".into(),
        provider_guid: Uuid::from_u128(0xe13c0d23_ccbc_4e12_931b_d9cc2eee27e4),
        event_id: 1,
        version: 2,
        level: 4,
        opcode: 1,
        task: 1,
        keywords: 1,
        process_id: 42,
        thread_id: 43,
        process_start_time: Some(fixtures::now()),
        process_image: Some(r"C:\dotnet\dotnet.exe".into()),
        properties: vec![
            LogField {
                name: "payload".into(),
                value: LogValue::Text("hello".into()),
            },
            LogField {
                name: "payload".into(),
                value: LogValue::Bytes(vec![0, 255]),
            },
        ],
    };
    cases.push(case(
        "etw:mixed_properties",
        "DotNETRuntime event with ordered text and binary properties sharing the same name; both entries are preserved.",
        kind::WINDOWS_ETW,
        "windows",
        &etw.to_body().unwrap(),
    ));
    let mut invalid = full.to_body().unwrap().decode::<Value>().unwrap();
    let Value::Map(entries) = &mut invalid else {
        panic!()
    };
    *entries
        .iter_mut()
        .find(|(k, _)| k.as_text() == Some("content_sha256"))
        .map(|(_, v)| v)
        .unwrap() = Value::Bytes(vec![0; 31]);
    let mut invalid = case(
        "invalid:amsi_hash_length",
        "AMSI decode failure: content_sha256 is a 31-byte byte string instead of the required 32 bytes.",
        kind::AMSI_SCAN,
        "windows",
        &RecordBody::encode(&invalid).unwrap(),
    );
    invalid.decodes = false;
    cases.push(invalid);
    VectorFile {
        format_version: FORMAT_VERSION,
        category: Category::EndpointDepth,
        keys: vec![],
        cases,
    }
}

fn record(body: RecordBody, case: &Case) -> Record {
    Record {
        header: RecordHeader {
            endpoint_id: Uuid::from_u128(1),
            stream: Uuid::from_u128(2),
            seq: 1,
            event_time: fixtures::now(),
            collected_at: fixtures::now(),
            clock_offset: None,
            hostname: "host".into(),
            ips: vec![],
            default_route_ip: None,
            net_state_source: NetStateSource::Unknown,
            os: OsInfo {
                family: if case.os == "linux" {
                    OsFamily::Linux
                } else {
                    OsFamily::Windows
                },
                version: "1".into(),
            },
            collection_mode: CollectionMode::Extended,
            process_key: None,
        },
        kind: case.kind,
        schema: 1,
        body,
    }
}

pub fn check(file: &VectorFile<Case>) -> Vec<String> {
    let mut errors = Vec::new();
    for case in &file.cases {
        if let Err(error) = check_case(case) {
            errors.push(format!("{}: {error}", case.name));
        }
    }
    let full = file.cases.iter().find(|case| case.name == "amsi:full_text");
    let repeat = file.cases.iter().find(|case| case.name == "amsi:repeat");
    if full.and_then(|c| c.value.get("stored_sha256"))
        != repeat.and_then(|c| c.value.get("stored_sha256"))
    {
        errors.push("repeat does not refer to the full text stored hash".into());
    }
    errors
}

fn check_case(case: &Case) -> Result<(), String> {
    let bytes = b64_standard_decode(&case.cbor).ok_or("invalid base64")?;
    if readable(&bytes)? != case.value {
        return Err("readable value differs".into());
    }
    if rebuild_body(&case.value)? != bytes {
        return Err("view does not rebuild bytes".into());
    }
    let raw: Value = cbor::from_slice(&bytes).map_err(|e| e.to_string())?;
    let body = RecordBody::encode(&raw).unwrap();
    let decoded: Result<RecordBody, String> = match case.kind {
        kind::AMSI_SCAN => AmsiScanBody::decode(&body)
            .map_err(|e| e.to_string())
            .and_then(|scan| {
                if let Some(original) = &case.original_bytes {
                    let original = b64_standard_decode(original).ok_or("invalid original bytes")?;
                    if fixtures::sha256(&original) != scan.content_sha256
                        || u64::try_from(original.len()).unwrap() != scan.original_size
                    {
                        return Err("original hash or size mismatch".into());
                    }
                }
                if let Some(input) = &case.stored_hash_input {
                    let input = b64_standard_decode(input).ok_or("invalid stored hash input")?;
                    if Some(fixtures::sha256(&input)) != scan.stored_sha256 {
                        return Err("stored hash mismatch".into());
                    }
                    if let Some(text) = &scan.content_text
                        && input != stored_input(true, text.as_bytes())
                    {
                        return Err("text hash preimage mismatch".into());
                    }
                    if let Some(bytes) = &scan.content_bytes
                        && input != stored_input(false, bytes)
                    {
                        return Err("binary hash preimage mismatch".into());
                    }
                }
                scan.to_body().map_err(|e| e.to_string())
            }),
        kind::WINDOWS_ETW => WindowsEtwBody::decode(&body)
            .map_err(|e| e.to_string())
            .and_then(|body| body.to_body().map_err(|e| e.to_string())),
        number => sysmon::Body::from_record_body(number, &body)
            .map_err(|e| e.to_string())
            .and_then(|body| {
                if let Some(J::Obj(input)) = &case.input {
                    let fields: Vec<_> = input
                        .iter()
                        .map(|(key, value)| match value {
                            J::Str(text) => (key.as_str(), text.as_str()),
                            _ => panic!("string input"),
                        })
                        .collect();
                    let converted = sysmon::convert(number, &fields).map_err(|e| e.to_string())?;
                    let expected = case
                        .event_time
                        .as_deref()
                        .map(str::parse::<Timestamp>)
                        .transpose()
                        .map_err(|e| e.to_string())?;
                    if converted.event_time != expected || converted.body != body {
                        return Err("Sysmon conversion mismatch".into());
                    }
                    if body.process_key(&OsFamily::Windows).is_some()
                        || body.process_key(&OsFamily::Linux).is_some()
                    {
                        return Err("unexpected process key".into());
                    }
                }
                body.to_record_body().map_err(|e| e.to_string())
            }),
    };
    match decoded {
        Ok(decoded) if case.decodes => {
            if body_bytes(&decoded) != bytes {
                return Err("body round trip differs".into());
            }
            let record = record(decoded, case);
            let record_bytes = record.to_bytes().unwrap();
            let mut tail = b"\x64body".to_vec();
            tail.extend_from_slice(&bytes);
            if !record_bytes.ends_with(&tail) {
                return Err("record body bytes differ".into());
            }
            if Record::from_bytes(&record_bytes).unwrap() != record {
                return Err("record round trip differs".into());
            }
        }
        Err(_) if !case.decodes => {}
        other => return Err(format!("unexpected decode result {other:?}")),
    }
    Ok(())
}
