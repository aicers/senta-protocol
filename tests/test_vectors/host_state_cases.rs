//! Host-state bodies with explicit hash exclusions and readable CBOR views.
use std::collections::BTreeMap;

use ciborium::Value as CborValue;
use senta_protocol::connection::cbor;
use senta_protocol::host::{CollectionMode, OsFamily, OsInfo};
use senta_protocol::telemetry::host_state::{
    CollectionError, ErrorCode, FieldType, FillingOs, HostStateBody, Row, Scalar, State, Value,
    content_hash, fields,
};
use senta_protocol::telemetry::{NetStateSource, Record, RecordHeader, kind};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cbor_cases::{Schema, b64_standard, b64_standard_decode, view};
use crate::fixtures;
use crate::json::J;
use crate::model::{Category, FORMAT_VERSION, VectorFile};

const SCHEMA: Schema = Schema {
    uuids: &[],
    times: &[],
    bytes: &[],
};
const BYTES_SCHEMA: Schema = Schema {
    uuids: &[],
    times: &[],
    bytes: &[&["rows", "[]", "bad"]],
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
    pub content_hash: Option<String>,
    /// One list per row, in the envelope's row order.
    pub excluded_fields: Vec<Vec<String>>,
    pub decodes: bool,
}

fn excluded(kind: u16, row: &Row, name: &str) -> bool {
    matches!(
        (kind, name),
        (kind::HOST_OS, "last_boot")
            | (kind::HOST_LISTENING_PORT, "pid")
            | (kind::HOST_SERVICE, "state" | "pid")
            | (kind::HOST_USER, "last_logon")
            | (kind::HOST_GROUP, "member_names")
            | (kind::HOST_FIREWALL, "handle")
    ) || (kind == kind::HOST_SECURITY_FEATURE
        && name == "detail"
        && row.get("feature")
            == Some(&Value::Scalar(Scalar::Text(
                "defender_signature_age".into(),
            ))))
}
fn sample(kind: u16, windows: bool) -> Row {
    fields(kind)
        .unwrap()
        .iter()
        .filter(|f| {
            f.os == FillingOs::Both
                || f.os
                    == if windows {
                        FillingOs::Windows
                    } else {
                        FillingOs::Linux
                    }
        })
        .map(|f| {
            (
                f.name.into(),
                match f.value_type {
                    FieldType::Text => Value::Scalar(Scalar::Text(format!("sample_{}", f.name))),
                    FieldType::Time => Value::Scalar(Scalar::Text("2026-01-02T03:04:05Z".into())),
                    FieldType::Integer => Value::Scalar(Scalar::Integer(42)),
                    FieldType::Bool => Value::Scalar(Scalar::Bool(true)),
                    FieldType::TextList => {
                        Value::List(vec![Scalar::Text("one".into()), Scalar::Text("two".into())])
                    }
                    FieldType::Map => Value::Map(BTreeMap::from([(
                        "source".into(),
                        Scalar::Text("sample".into()),
                    )])),
                    other => panic!("no vector sample for field type {other:?}"),
                },
            )
        })
        .collect()
}
fn full(snapshot: u64, kind: u16, rows: Vec<Row>) -> HostStateBody {
    let (hash, rows) = content_hash(rows, |row, name| excluded(kind, row, name));
    HostStateBody {
        snapshot,
        state: State::Full,
        part: 1,
        parts: 1,
        content_hash: Some(hash),
        same_as: None,
        partial: None,
        error: None,
        rows: Some(rows),
    }
}
fn case(name: &str, kind: u16, os: &str, body: &HostStateBody) -> Case {
    let bytes = cbor::to_vec(body).unwrap();
    Case {
        name: name.into(),
        description: format!("{name}; excluded_fields lists the omitted hash keys for each row."),
        kind,
        os: os.into(),
        value: view(&bytes, &SCHEMA).unwrap(),
        cbor: b64_standard(&bytes),
        content_hash: body.content_hash.clone(),
        excluded_fields: body
            .rows
            .iter()
            .flatten()
            .map(|row| {
                row.keys()
                    .filter(|name| excluded(kind, row, name))
                    .cloned()
                    .collect()
            })
            .collect(),
        decodes: true,
    }
}
pub fn file() -> VectorFile<Case> {
    let mut cases = Vec::new();
    let mut snapshot = 1;
    for kind in kind::HOST_OS..=kind::HOST_PATCH {
        for windows in [true, false] {
            let mut rows = vec![sample(kind, windows)];
            if kind == kind::HOST_SECURITY_FEATURE {
                let mut age = rows[0].clone();
                age.insert(
                    "feature".into(),
                    Value::Scalar(Scalar::Text("defender_signature_age".into())),
                );
                rows.push(age);
            }
            let body = full(snapshot, kind, rows);
            let os = if windows { "windows" } else { "linux" };
            cases.push(case(&format!("{kind}:{os}"), kind, os, &body));
            snapshot += 1;
        }
    }
    let mut second_group = sample(kind::HOST_GROUP, true);
    second_group.insert(
        "name".into(),
        Value::Scalar(Scalar::Text("second_group".into())),
    );
    let mut rows = vec![sample(kind::HOST_GROUP, true), second_group];
    rows[0].insert("truncated".into(), Value::Scalar(Scalar::Bool(true)));
    let mut split = full(100, kind::HOST_GROUP, rows);
    split.parts = 2;
    split.partial = Some(true);
    split.error = Some(CollectionError {
        code: ErrorCode::Truncated,
        message: "source exceeded collection limit".into(),
    });
    let rows = split.rows.take().unwrap();
    for (i, row) in rows.into_iter().enumerate() {
        split.part = u16::try_from(i + 1).unwrap();
        split.rows = Some(vec![row]);
        cases.push(case(
            &format!("split_partial:{}", i + 1),
            kind::HOST_GROUP,
            "windows",
            &split,
        ));
    }
    let mut partial = full(101, kind::HOST_OS, vec![sample(kind::HOST_OS, true)]);
    partial.partial = Some(true);
    partial.error = split.error.clone();
    cases.push(case("partial", kind::HOST_OS, "windows", &partial));
    let unchanged = HostStateBody {
        snapshot: 102,
        state: State::Unchanged,
        part: 1,
        parts: 1,
        content_hash: cases[0].content_hash.clone(),
        same_as: Some(1),
        partial: None,
        error: None,
        rows: None,
    };
    cases.push(case("unchanged", kind::HOST_OS, "windows", &unchanged));
    let failed = HostStateBody {
        snapshot: 103,
        state: State::Failed,
        part: 1,
        parts: 1,
        content_hash: None,
        same_as: None,
        partial: None,
        error: Some(CollectionError {
            code: ErrorCode::NotApplicable,
            message: "not applicable to this host".into(),
        }),
        rows: None,
    };
    cases.push(case("failed", kind::HOST_PATCH, "linux", &failed));
    for (name, value) in [
        ("nested", CborValue::Array(vec![CborValue::Array(vec![])])),
        ("bytes", CborValue::Bytes(vec![0xff])),
        ("null", CborValue::Null),
    ] {
        let body = full(104, kind::HOST_OS, vec![]);
        let mut raw = ciborium::Value::serialized(&body).unwrap();
        let CborValue::Map(entries) = &mut raw else {
            panic!()
        };
        *entries
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some("rows"))
            .map(|(_, v)| v)
            .unwrap() = CborValue::Array(vec![CborValue::Map(vec![(
            CborValue::Text("bad".into()),
            value,
        )])]);
        let bytes = cbor::to_vec(&raw).unwrap();
        let mut bad = case(&format!("invalid:{name}"), kind::HOST_OS, "windows", &body);
        bad.value = view(
            &bytes,
            if name == "bytes" {
                &BYTES_SCHEMA
            } else {
                &SCHEMA
            },
        )
        .unwrap();
        bad.cbor = b64_standard(&bytes);
        bad.decodes = false;
        cases.push(bad);
    }
    VectorFile {
        format_version: FORMAT_VERSION,
        category: Category::HostState,
        keys: vec![],
        cases,
    }
}

/// Returns the bytes of a record carrying `body` as a host-state record of
/// `kind` from an `os` host, as a sender writes them.
fn record_bytes(kind: u16, os: &str, body: &HostStateBody) -> Vec<u8> {
    let family = if os == "windows" {
        OsFamily::Windows
    } else {
        OsFamily::Linux
    };
    let record = Record {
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
                family,
                version: "1".into(),
            },
            collection_mode: CollectionMode::Extended,
            process_key: None,
        },
        kind,
        schema: kind::info(kind).unwrap().schema(),
        body: body.to_body().unwrap(),
    };
    record.to_bytes().unwrap()
}

pub fn check(file: &VectorFile<Case>) -> Vec<String> {
    let mut errors = Vec::new();
    let mut multipart: BTreeMap<(u16, u64), Vec<HostStateBody>> = BTreeMap::new();
    for case in &file.cases {
        let bytes = b64_standard_decode(&case.cbor).unwrap();
        if view(
            &bytes,
            if case.name == "invalid:bytes" {
                &BYTES_SCHEMA
            } else {
                &SCHEMA
            },
        )
        .unwrap()
            != case.value
        {
            errors.push(format!("{}: readable value mismatch", case.name));
        }
        match cbor::from_slice::<HostStateBody>(&bytes) {
            Ok(body) => {
                if !case.decodes {
                    errors.push(format!("{}: unexpectedly decoded", case.name));
                    continue;
                }
                if body.content_hash != case.content_hash {
                    errors.push(format!("{}: hash metadata mismatch", case.name));
                }
                if cbor::to_vec(&body).unwrap() != bytes {
                    errors.push(format!("{}: encoding mismatch", case.name));
                }
                // The body is the record's last entry, after its `body` key,
                // so a record carrying it ends with those exact bytes.
                let mut tail = b"\x64body".to_vec();
                tail.extend_from_slice(&bytes);
                if !record_bytes(case.kind, &case.os, &body).ends_with(&tail) {
                    errors.push(format!("{}: record body bytes mismatch", case.name));
                }
                let exclusions: Vec<Vec<String>> = body
                    .rows
                    .iter()
                    .flatten()
                    .map(|row| {
                        row.keys()
                            .filter(|k| excluded(case.kind, row, k))
                            .cloned()
                            .collect()
                    })
                    .collect();
                if exclusions != case.excluded_fields {
                    errors.push(format!("{}: exclusions mismatch", case.name));
                }
                if body.state == State::Full {
                    if body.parts > 1 {
                        multipart
                            .entry((case.kind, body.snapshot))
                            .or_default()
                            .push(body);
                    } else if content_hash(body.rows.unwrap(), |row, k| excluded(case.kind, row, k))
                        .0
                        != case.content_hash.clone().unwrap()
                    {
                        errors.push(format!("{}: content hash mismatch", case.name));
                    }
                }
            }
            Err(_) if case.decodes => errors.push(format!("{}: failed decoding", case.name)),
            Err(_) => {}
        }
    }
    for ((kind, _), bodies) in multipart {
        let first = bodies.first().unwrap();
        if bodies.len() != usize::from(first.parts)
            || bodies.iter().any(|b| {
                b.snapshot != first.snapshot
                    || b.content_hash != first.content_hash
                    || b.partial != first.partial
                    || b.error != first.error
            })
        {
            errors.push("multipart envelope mismatch".into());
        }
        let rows = bodies
            .iter()
            .flat_map(|b| b.rows.clone().unwrap())
            .collect();
        if content_hash(rows, |row, k| excluded(kind, row, k)).0
            != first.content_hash.clone().unwrap()
        {
            errors.push("multipart content hash mismatch".into());
        }
    }
    errors
}

#[test]
fn exclusions_preserve_hashes_only_for_the_specified_fields() {
    for kind in kind::HOST_OS..=kind::HOST_PATCH {
        let mut rows = vec![sample(kind, true), sample(kind, false)];
        if kind == kind::HOST_SECURITY_FEATURE {
            let mut age = sample(kind, true);
            age.insert(
                "feature".into(),
                Value::Scalar(Scalar::Text("defender_signature_age".into())),
            );
            rows.push(age);
        }
        for row in rows {
            let expected = content_hash(vec![row.clone()], |r, k| excluded(kind, r, k)).0;
            for key in row.keys() {
                let mut changed = row.clone();
                changed.insert(key.clone(), Value::Scalar(Scalar::Text("changed".into())));
                let actual = content_hash(vec![changed], |r, k| excluded(kind, r, k)).0;
                assert_eq!(
                    actual == expected,
                    excluded(kind, &row, key),
                    "{kind}:{key}"
                );
            }
        }
    }
}
