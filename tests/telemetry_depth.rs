//! Collection-depth body contracts, including sender-only checks.
#![cfg(feature = "telemetry")]

use ciborium::Value;
use jiff::Timestamp;
use senta_protocol::connection::{DecodeErrorKind, cbor};
use senta_protocol::telemetry::RecordBody;
use senta_protocol::telemetry::amsi::AmsiScanBody;
use senta_protocol::telemetry::etw::WindowsEtwBody;
use senta_protocol::telemetry::logs::{LogField, LogValue};
use uuid::Uuid;

fn scan() -> AmsiScanBody {
    AmsiScanBody {
        app_name: "PowerShell".into(),
        app_family: "powershell".into(),
        content_name: Some("script.ps1".into()),
        session: Some(u64::MAX),
        process_id: Some(0),
        process_start_time: Some(Timestamp::UNIX_EPOCH),
        process_image: Some("powershell.exe".into()),
        user_sid: Some("S-1-5-18".into()),
        content_state: "full".into(),
        content_text: Some("한글".into()),
        content_bytes: None,
        original_size: 4,
        truncated: false,
        content_sha256: [1; 32],
        stored_sha256: Some([2; 32]),
        suppressed_count: None,
        provider_dropped: u64::MAX,
    }
}

fn etw() -> WindowsEtwBody {
    WindowsEtwBody {
        provider: "Microsoft-Windows-DotNETRuntime".into(),
        provider_guid: Uuid::from_u128(1),
        event_id: u16::MAX,
        version: u8::MAX,
        level: u8::MAX,
        opcode: u8::MAX,
        task: u16::MAX,
        keywords: u64::MAX,
        process_id: 0,
        thread_id: u32::MAX,
        process_start_time: Some(Timestamp::from_nanosecond(-1).unwrap()),
        process_image: Some("dotnet.exe".into()),
        properties: vec![
            LogField {
                name: "same".into(),
                value: LogValue::Text("text".into()),
            },
            LogField {
                name: "same".into(),
                value: LogValue::Bytes(vec![0, 255]),
            },
        ],
    }
}

fn tree<T: serde::Serialize>(value: &T) -> Value {
    cbor::from_slice(&cbor::to_vec(value).unwrap()).unwrap()
}

fn edit(value: &mut Value, key: &str, replacement: Option<Value>) {
    let Value::Map(entries) = value else {
        panic!("map required")
    };
    entries.retain(|(name, _)| name.as_text() != Some(key));
    if let Some(value) = replacement {
        entries.push((Value::Text(key.into()), value));
    }
}

fn decode_scan(value: &Value) -> Result<AmsiScanBody, senta_protocol::connection::DecodeError> {
    AmsiScanBody::decode(&RecordBody::encode(value).unwrap())
}

#[test]
fn known_states_round_trip_and_omit_absent_fields() {
    for state in ["full", "repeat", "rate_limited", "omitted", "suppressed"] {
        let mut body = scan();
        body.content_state = state.into();
        if state != "full" {
            body.content_text = None;
        }
        if !["full", "repeat"].contains(&state) {
            body.stored_sha256 = None;
        }
        if state == "rate_limited" {
            body.truncated = true;
        }
        if state == "suppressed" {
            body.suppressed_count = Some(1);
            body.process_id = None;
        }
        assert_eq!(
            AmsiScanBody::decode(&body.to_body().unwrap()).unwrap(),
            body
        );
        let Value::Map(entries) = tree(&body) else {
            panic!()
        };
        assert!(!entries.iter().any(|(_, v)| *v == Value::Null));
    }
    let mut binary = scan();
    binary.content_text = None;
    binary.content_bytes = Some(vec![0, 255]);
    assert_eq!(
        AmsiScanBody::decode(&binary.to_body().unwrap()).unwrap(),
        binary
    );
    let mut limited = scan();
    limited.content_state = "rate_limited".into();
    limited.stored_sha256 = None;
    limited.truncated = true;
    assert_eq!(
        AmsiScanBody::decode(&limited.to_body().unwrap()).unwrap(),
        limited
    );
}

#[test]
fn optional_null_fields_decode_as_absent_and_are_omitted_on_send() {
    let mut raw = tree(&scan());
    edit(
        &mut raw,
        "content_state",
        Some(Value::Text("omitted".into())),
    );
    let mut expected = scan();
    expected.content_state = "omitted".into();
    expected.content_name = None;
    expected.session = None;
    expected.process_id = None;
    expected.process_start_time = None;
    expected.process_image = None;
    expected.user_sid = None;
    expected.content_text = None;
    expected.content_bytes = None;
    expected.stored_sha256 = None;
    expected.suppressed_count = None;
    for key in [
        "content_name",
        "session",
        "process_id",
        "process_start_time",
        "process_image",
        "user_sid",
        "content_text",
        "content_bytes",
        "stored_sha256",
        "suppressed_count",
    ] {
        edit(&mut raw, key, Some(Value::Null));
    }
    let decoded = decode_scan(&raw).unwrap();
    assert_eq!(decoded, expected);
    let Value::Map(entries) = decoded.to_body().unwrap().decode::<Value>().unwrap() else {
        panic!("map required")
    };
    assert_eq!(entries.len(), 7);
    assert!(!entries.iter().any(|(_, value)| *value == Value::Null));

    let mut raw = tree(&etw());
    for key in ["process_start_time", "process_image"] {
        edit(&mut raw, key, Some(Value::Null));
    }
    let mut expected = etw();
    expected.process_start_time = None;
    expected.process_image = None;
    let decoded = WindowsEtwBody::decode(&RecordBody::encode(&raw).unwrap()).unwrap();
    assert_eq!(decoded, expected);
    let Value::Map(entries) = decoded.to_body().unwrap().decode::<Value>().unwrap() else {
        panic!("map required")
    };
    assert_eq!(entries.len(), 11);
    assert!(!entries.iter().any(|(_, value)| *value == Value::Null));
}

#[test]
fn sender_rules_do_not_constrain_decoding_or_serialization() {
    let base = tree(&scan());
    let changes = [
        ("full", vec![("content_bytes", Some(Value::Bytes(vec![])))]),
        ("full", vec![("content_text", None)]),
        ("full", vec![("stored_sha256", None)]),
        (
            "full",
            vec![("suppressed_count", Some(Value::Integer(1.into())))],
        ),
        ("repeat", vec![]),
        (
            "repeat",
            vec![("content_text", None), ("stored_sha256", None)],
        ),
        ("rate_limited", vec![]),
        (
            "rate_limited",
            vec![("content_bytes", Some(Value::Bytes(vec![])))],
        ),
        ("omitted", vec![]),
        ("suppressed", vec![]),
    ];
    for (state, changes) in changes {
        let mut raw = base.clone();
        edit(&mut raw, "content_state", Some(Value::Text(state.into())));
        for (key, value) in changes {
            edit(&mut raw, key, value);
        }
        let decoded = decode_scan(&raw).unwrap();
        assert!(decoded.to_body().is_err(), "{decoded:?}");
        let encoded = RecordBody::encode(&decoded).unwrap();
        assert_eq!(AmsiScanBody::decode(&encoded).unwrap(), decoded);
    }
    // Each no-content state rejects every forbidden field individually.
    for state in ["repeat", "rate_limited", "omitted", "suppressed"] {
        let mut body = scan();
        body.content_state = state.into();
        body.content_text = None;
        body.content_bytes = None;
        body.stored_sha256 = if state == "repeat" {
            Some([2; 32])
        } else {
            None
        };
        body.suppressed_count = if state == "suppressed" { Some(1) } else { None };
        body.truncated = state == "rate_limited";
        assert!(body.to_body().is_ok());
        for key in [
            "content_text",
            "content_bytes",
            "stored_sha256",
            "suppressed_count",
            "truncated",
        ] {
            let invalid = match key {
                "content_text" if state != "rate_limited" => Some(Value::Text("x".into())),
                "content_bytes" => Some(Value::Bytes(vec![])),
                "stored_sha256" if state != "repeat" => Some(Value::Bytes(vec![2; 32])),
                "suppressed_count" if state != "suppressed" => Some(Value::Integer(1.into())),
                "truncated" if state == "rate_limited" => Some(Value::Bool(false)),
                _ => continue,
            };
            let mut raw = tree(&body);
            edit(&mut raw, key, invalid);
            assert!(
                decode_scan(&raw).unwrap().to_body().is_err(),
                "{state}:{key}"
            );
        }
        if state == "suppressed" {
            for count in [None, Some(Value::Integer(0.into()))] {
                let mut raw = tree(&body);
                edit(&mut raw, "suppressed_count", count);
                assert!(decode_scan(&raw).unwrap().to_body().is_err());
            }
        }
    }
}

#[cfg(feature = "auth")]
#[test]
fn received_sender_violations_serialize_to_json_directly_and_nested() {
    #[derive(serde::Serialize)]
    struct Received<'a> {
        body: &'a AmsiScanBody,
    }

    let mut raw = tree(&scan());
    edit(&mut raw, "content_bytes", Some(Value::Bytes(vec![0, 255])));
    let decoded = decode_scan(&raw).unwrap();
    assert!(decoded.to_body().is_err());

    let direct = serde_json::to_value(&decoded).unwrap();
    assert_eq!(direct["content_state"], "full");
    assert_eq!(direct["content_text"], "한글");
    assert_eq!(direct["content_bytes"], serde_json::json!([0, 255]));
    let nested = serde_json::to_value(Received { body: &decoded }).unwrap();
    assert_eq!(nested["body"], direct);
}

#[test]
fn limits_count_utf8_bytes_and_allow_the_boundary() {
    let mut body = scan();
    for bytes in [false, true] {
        body.content_text = if bytes {
            None
        } else {
            Some("é".repeat(65_536))
        };
        body.content_bytes = if bytes { Some(vec![0; 131_072]) } else { None };
        assert!(body.to_body().is_ok());
        let mut raw = tree(&body);
        edit(
            &mut raw,
            if bytes {
                "content_bytes"
            } else {
                "content_text"
            },
            Some(if bytes {
                Value::Bytes(vec![0; 131_073])
            } else {
                Value::Text("é".repeat(65_537))
            }),
        );
        assert!(decode_scan(&raw).unwrap().to_body().is_err());
    }
    body = scan();
    body.content_state = "rate_limited".into();
    body.stored_sha256 = None;
    body.truncated = true;
    body.content_text = Some("é".repeat(2048));
    assert!(body.to_body().is_ok());
    let mut raw = tree(&body);
    edit(
        &mut raw,
        "content_text",
        Some(Value::Text("é".repeat(2049))),
    );
    assert!(decode_scan(&raw).unwrap().to_body().is_err());
}

#[test]
fn open_values_unknown_keys_and_duplicate_keys() {
    let mut body = scan();
    body.app_family = "future_family".into();
    body.content_state = "future_state".into();
    assert_eq!(
        AmsiScanBody::decode(&body.to_body().unwrap()).unwrap(),
        body
    );
    let mut raw = tree(&body);
    edit(&mut raw, "future", Some(Value::Bool(true)));
    assert_eq!(decode_scan(&raw).unwrap(), body);
    let Value::Map(entries) = &mut raw else {
        panic!()
    };
    entries.push((Value::Text("future".into()), Value::Bool(false)));
    assert_eq!(
        cbor::from_slice::<AmsiScanBody>(&cbor::to_vec(&raw).unwrap())
            .unwrap_err()
            .kind(),
        DecodeErrorKind::DuplicateKey
    );
    let body = etw();
    let mut raw = tree(&body);
    edit(&mut raw, "future", Some(Value::Bool(true)));
    assert_eq!(
        WindowsEtwBody::decode(&RecordBody::encode(&raw).unwrap()).unwrap(),
        body
    );
    let Value::Map(entries) = &mut raw else {
        panic!()
    };
    entries.push((Value::Text("future".into()), Value::Bool(false)));
    assert_eq!(
        cbor::from_slice::<WindowsEtwBody>(&cbor::to_vec(&raw).unwrap())
            .unwrap_err()
            .kind(),
        DecodeErrorKind::DuplicateKey
    );
}

#[test]
fn required_fields_and_hash_shapes_are_checked() {
    for key in [
        "app_name",
        "app_family",
        "content_state",
        "original_size",
        "truncated",
        "content_sha256",
        "provider_dropped",
    ] {
        for invalid in [None, Some(Value::Null)] {
            let mut raw = tree(&scan());
            edit(&mut raw, key, invalid);
            assert!(decode_scan(&raw).is_err(), "{key}");
        }
    }
    for key in ["content_sha256", "stored_sha256"] {
        for invalid in [
            Value::Bytes(vec![]),
            Value::Bytes(vec![0; 31]),
            Value::Bytes(vec![0; 33]),
            Value::Array(vec![]),
            Value::Text("00".into()),
        ] {
            let mut raw = tree(&scan());
            edit(&mut raw, key, Some(invalid));
            assert!(decode_scan(&raw).is_err(), "{key}");
        }
    }
    for key in [
        "provider",
        "provider_guid",
        "event_id",
        "version",
        "level",
        "opcode",
        "task",
        "keywords",
        "process_id",
        "thread_id",
        "properties",
    ] {
        for invalid in [None, Some(Value::Null)] {
            let mut raw = tree(&etw());
            edit(&mut raw, key, invalid);
            assert!(
                WindowsEtwBody::decode(&RecordBody::encode(&raw).unwrap()).is_err(),
                "{key}"
            );
        }
    }
}

#[test]
fn etw_keeps_property_types_order_and_duplicate_names() {
    let mut body = etw();
    assert_eq!(
        WindowsEtwBody::decode(&body.to_body().unwrap()).unwrap(),
        body
    );
    body.properties.clear();
    body.process_start_time = None;
    body.process_image = None;
    assert_eq!(
        WindowsEtwBody::decode(&body.to_body().unwrap()).unwrap(),
        body
    );
}

#[test]
fn integer_fields_reject_negative_overflow_and_noninteger_values() {
    for (source, fields, amsi) in [
        (
            tree(&scan()),
            vec![
                ("session", u64::MAX),
                ("process_id", u64::from(u32::MAX)),
                ("original_size", u64::MAX),
                ("suppressed_count", u64::MAX),
                ("provider_dropped", u64::MAX),
            ],
            true,
        ),
        (
            tree(&etw()),
            vec![
                ("event_id", u64::from(u16::MAX)),
                ("version", u64::from(u8::MAX)),
                ("level", u64::from(u8::MAX)),
                ("opcode", u64::from(u8::MAX)),
                ("task", u64::from(u16::MAX)),
                ("keywords", u64::MAX),
                ("process_id", u64::from(u32::MAX)),
                ("thread_id", u64::from(u32::MAX)),
            ],
            false,
        ),
    ] {
        for (key, max) in fields {
            let overflow = max.checked_add(1).map_or_else(
                || {
                    Value::Tag(
                        2,
                        Box::new(Value::Bytes((u128::from(max) + 1).to_be_bytes().to_vec())),
                    )
                },
                |value| Value::Integer(value.into()),
            );
            for invalid in [
                Value::Integer((-1).into()),
                overflow,
                Value::Float(1.0),
                Value::Text("1".into()),
                Value::Bool(true),
            ] {
                let mut raw = source.clone();
                edit(&mut raw, key, Some(invalid));
                let body = RecordBody::encode(&raw).unwrap();
                let rejected = if amsi {
                    AmsiScanBody::decode(&body).is_err()
                } else {
                    WindowsEtwBody::decode(&body).is_err()
                };
                assert!(rejected, "{key}: {raw:?}");
            }
        }
    }
}

#[test]
fn uuid_and_timestamp_fields_use_the_wire_shapes_and_ranges() {
    for invalid in [
        Value::Bytes(vec![0; 15]),
        Value::Bytes(vec![0; 17]),
        Value::Text(Uuid::nil().to_string()),
        Value::Array(vec![Value::Integer(0.into()); 16]),
        Value::Null,
    ] {
        let mut raw = tree(&etw());
        edit(&mut raw, "provider_guid", Some(invalid));
        assert!(WindowsEtwBody::decode(&RecordBody::encode(&raw).unwrap()).is_err());
    }
    for time in [Timestamp::MIN, Timestamp::MAX] {
        let mut scan = scan();
        scan.process_start_time = Some(time);
        assert!(scan.to_body().is_err());
        let mut etw = etw();
        etw.process_start_time = Some(time);
        assert!(etw.to_body().is_err());
    }
    for invalid in [
        Value::Text("2026-01-02T00:00:00Z".into()),
        Value::Float(0.0),
        Value::Integer((i128::from(i64::MAX) + 1).try_into().unwrap()),
        Value::Integer((i128::from(i64::MIN) - 1).try_into().unwrap()),
    ] {
        let mut raw = tree(&scan());
        edit(&mut raw, "process_start_time", Some(invalid.clone()));
        assert!(decode_scan(&raw).is_err());
        let mut raw = tree(&etw());
        edit(&mut raw, "process_start_time", Some(invalid));
        assert!(WindowsEtwBody::decode(&RecordBody::encode(&raw).unwrap()).is_err());
    }
}

#[test]
fn body_member_order_is_the_contract_order() {
    let keys = |value: Value| {
        let Value::Map(entries) = value else { panic!() };
        entries
            .into_iter()
            .map(|(key, _)| key.into_text().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        keys(tree(&scan())),
        [
            "app_name",
            "app_family",
            "content_name",
            "session",
            "process_id",
            "process_start_time",
            "process_image",
            "user_sid",
            "content_state",
            "content_text",
            "original_size",
            "truncated",
            "content_sha256",
            "stored_sha256",
            "provider_dropped"
        ]
    );
    assert_eq!(
        keys(tree(&etw())),
        [
            "provider",
            "provider_guid",
            "event_id",
            "version",
            "level",
            "opcode",
            "task",
            "keywords",
            "process_id",
            "thread_id",
            "process_start_time",
            "process_image",
            "properties"
        ]
    );
}
