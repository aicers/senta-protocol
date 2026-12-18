#![cfg(feature = "telemetry")]
#[path = "common/fields.rs"]
mod fixtures;
use senta_protocol::{
    connection::cbor,
    telemetry::{
        RecordBody,
        amsi::AmsiScanBody,
        fields::{Data, Event, FieldView, agent, guid, hashes, logon_ids},
        logs::{
            AuditRecord, AuditdBody, EventData, JournaldBody, LogField, LogValue,
            WindowsEventLogBody,
        },
        sysmon::{self, HashEntry},
    },
};
use uuid::Uuid;
fn texts(v: &FieldView, field: &str) -> Vec<Vec<u8>> {
    v.values(field)
        .iter()
        .map(|v| v.data.bytes().to_vec())
        .collect()
}
fn view(kind: u16, fields: &[(&str, &str)]) -> FieldView {
    let body = sysmon::convert(kind, fields)
        .unwrap()
        .body
        .to_record_body()
        .unwrap();
    FieldView::new(&fixtures::record(kind, body), 4096).unwrap()
}
#[test]
fn every_sysmon_kind_has_handwritten_field_expectations() {
    for (kind, source, field, value) in [
        (1, "Image", "image", "cmd.exe"),
        (2, "TargetFilename", "target_filename", "file"),
        (3, "Protocol", "protocol", "tcp"),
        (4, "State", "state", "Started"),
        (5, "User", "user", "alice"),
        (6, "ImageLoaded", "image_loaded", "driver.sys"),
        (7, "ImageLoaded", "image_loaded", "lib.dll"),
        (8, "StartFunction", "start_function", "run"),
        (9, "Device", "device", "disk"),
        (10, "CallTrace", "call_trace", "trace"),
        (11, "TargetFilename", "target_filename", "file"),
        (12, "EventType", "event_type", "CreateKey"),
        (13, "Details", "details", "value"),
        (14, "NewName", "new_name", "new"),
        (15, "Contents", "contents", "stream"),
        (16, "Configuration", "configuration", "config"),
        (17, "PipeName", "pipe_name", "pipe"),
        (22, "QueryName", "query_name", "example.org"),
        (23, "TargetFilename", "target_filename", "deleted"),
        (25, "Type", "tamper_type", "hollow"),
        (26, "TargetFilename", "target_filename", "detected"),
        (255, "ID", "id", "error"),
    ] {
        let v = view(kind, &[(source, value), ("RuleName", "excluded")]);
        assert_eq!(texts(&v, field), vec![value.as_bytes()], "kind {kind}");
        assert_eq!(v.values("event_id")[0].data, Data::Integer(i64::from(kind)));
        assert_eq!(texts(&v, "agent_name"), vec![b"host"]);
        assert_eq!(
            texts(&v, "agent_id"),
            vec![b"abcdef01-2345-6789-0123-456789abcdef"]
        );
        assert!(v.values("rule_name").is_empty());
    }
    for (kind, title) in [
        (4, "Sysmon service state changed"),
        (16, "Sysmon config state changed"),
        (255, "Error report"),
    ] {
        assert_eq!(
            texts(&view(kind, &[]), "event_title"),
            vec![title.as_bytes()]
        );
    }
    let v = view(1, &[]);
    assert_eq!(texts(&v, "image"), vec![b""]);
    assert_eq!(texts(&v, "process_guid"), vec![b""]);
    assert_eq!(v.values("process_id")[0].data, Data::Integer(0));
    assert!(v.values("hashes").is_empty());
    assert!(v.values("logon_id_full").is_empty());
    assert!(view(25, &[("Type", "hollow")]).values("type").is_empty());
}
#[test]
fn conversions_defaults_and_special_values() {
    let id = Uuid::parse_str("abcdef01-2345-6789-abcd-ef0123456789").unwrap();
    assert_eq!(guid(Some(id)), "{ABCDEF01-2345-6789-ABCD-EF0123456789}");
    assert_eq!(guid(None), "");
    assert_eq!(
        hashes(Some(&[HashEntry {
            algo: "SHA256".into(),
            value: vec![0xab, 0xcd]
        }])),
        vec!["SHA256=ABCD"]
    );
    assert!(hashes(None).is_empty());
    assert_eq!(logon_ids(None), (0, None));
    assert_eq!(
        logon_ids(Some(0x1_0000_0000)),
        (u32::MAX, Some(0x1_0000_0000))
    );
    let v = view(
        1,
        &[
            ("ProcessGuid", "{ABCDEF01-2345-6789-ABCD-EF0123456789}"),
            ("LogonId", "0x100000000"),
            ("Hashes", "SHA256=ABCD"),
        ],
    );
    assert_eq!(
        texts(&v, "process_guid"),
        vec![b"{ABCDEF01-2345-6789-ABCD-EF0123456789}"]
    );
    assert_eq!(v.values("logon_id")[0].data, Data::Integer(4294967295));
    assert_eq!(v.values("logon_id_full")[0].data, Data::Integer(4294967296));
    assert_eq!(texts(&v, "hashes"), vec![b"SHA256=ABCD"]);
    for (raw, expected) in [
        (Some("9003"), 9003),
        (Some("abc"), 0),
        (Some(""), 0),
        (None, 0),
        (Some("+1"), 0),
        (Some("4294967296"), 0),
    ] {
        let fields = raw.map(|v| vec![("QueryStatus", v)]).unwrap_or_default();
        assert_eq!(
            view(22, &fields).values("query_status")[0].data,
            Data::Integer(expected)
        );
    }
    assert_eq!(
        texts(&view(22, &[("QueryResults", "a;;b")]), "query_results"),
        vec![b"a".to_vec(), vec![], b"b".to_vec()]
    );
    assert!(view(22, &[]).values("query_results").is_empty());
    let v = view(3, &[]);
    assert_eq!(
        v.values("source_ip")[0].data,
        Data::Ip("0.0.0.0".parse().unwrap())
    );
    assert_eq!(texts(&v, "source_is_ipv6"), vec![b"false"]);
    assert_eq!(
        texts(&view(3, &[("SourceIsIpv6", "true")]), "source_is_ipv6"),
        vec![b"false"]
    );
    for kind in [6, 7] {
        for (raw, result) in [("TRUE", "true"), ("yes", "false")] {
            assert_eq!(
                texts(&view(kind, &[("Signed", raw)]), "signed"),
                vec![result.as_bytes()]
            );
        }
    }
    assert_eq!(
        texts(&view(23, &[("Archived", "TRUE")]), "archived"),
        vec![b"true"]
    );
    assert!(view(15, &[("Hash", "")]).values("hash").is_empty());
    assert_eq!(
        texts(&view(15, &[("Hash", "SHA256=abc")]), "hash"),
        vec![b"SHA256=abc"]
    );
    let r = fixtures::record(1, RecordBody::default());
    assert_eq!(
        agent(&r.header),
        ("host".into(), "abcdef01-2345-6789-0123-456789abcdef".into())
    );
    let timestamp = view(2, &[("CreationUtcTime", "2024-01-01 00:00:00.000")]);
    assert_eq!(
        timestamp.values("creation_utc_time")[0].data,
        Data::Integer(1704067200000000000)
    );
    let raw = ciborium::Value::Map(vec![(
        "creation_utc_time".into(),
        ciborium::Value::from(9_223_372_036_854_775_808_u64),
    )]);
    let v = FieldView::new(
        &fixtures::record(2, RecordBody::encode(&raw).unwrap()),
        4096,
    )
    .unwrap();
    assert!(v.values("creation_utc_time").is_empty());
}
#[test]
fn logs_and_amsi_normalization() {
    let body = WindowsEventLogBody {
        keywords: Some(u64::MAX),
        event_data: Some(vec![
            EventData {
                name: Some("Name".into()),
                value: "first".into(),
            },
            EventData {
                name: Some("Name".into()),
                value: "second".into(),
            },
        ]),
        user_data_xml: Some("xml".into()),
        ..Default::default()
    };
    let v = FieldView::new(
        &fixtures::record(1000, RecordBody::encode(&body).unwrap()),
        4096,
    )
    .unwrap();
    assert_eq!(
        texts(&v, "event_data.Name"),
        vec![b"first".to_vec(), b"second".to_vec()]
    );
    assert_eq!(texts(&v, "keywords"), vec![b"18446744073709551615"]);
    assert!(v.values("channel").is_empty());
    assert!(v.values("user_data_xml").is_empty());
    assert!(v.values("event_data.name").is_empty());
    let fields = vec![
        LogField {
            name: "MESSAGE".into(),
            value: LogValue::Text("text".into()),
        },
        LogField {
            name: "MESSAGE".into(),
            value: LogValue::Bytes(vec![255, 0]),
        },
    ];
    let v = FieldView::new(
        &fixtures::record(
            1100,
            RecordBody::encode(&JournaldBody {
                fields: Some(fields.clone()),
            })
            .unwrap(),
        ),
        4096,
    )
    .unwrap();
    assert_eq!(
        texts(&v, "fields.MESSAGE"),
        vec![b"text".to_vec(), vec![255, 0]]
    );
    let b = AuditdBody {
        serial: Some(42),
        records: Some(vec![
            AuditRecord {
                record_type: "SYSCALL".into(),
                fields: fields.clone(),
            },
            AuditRecord {
                record_type: "PATH".into(),
                fields,
            },
        ]),
    };
    let v = FieldView::new(
        &fixtures::record(1101, RecordBody::encode(&b).unwrap()),
        4096,
    )
    .unwrap();
    assert_eq!(v.values("serial")[0].data, Data::Integer(42));
    assert_eq!(
        texts(&v, "record_type"),
        vec![b"SYSCALL".to_vec(), b"PATH".to_vec()]
    );
    assert_eq!(v.values("fields.MESSAGE").len(), 4);
    let raw = ciborium::Value::Map(vec![
        ("app_name".into(), "PowerShell".into()),
        ("app_family".into(), "powershell".into()),
        ("content_state".into(), "full".into()),
        ("original_size".into(), 8.into()),
        ("truncated".into(), false.into()),
        ("provider_dropped".into(), 0.into()),
        (
            "content_sha256".into(),
            ciborium::Value::Bytes(vec![0xab; 32]),
        ),
        ("content_bytes".into(), ciborium::Value::Bytes(vec![255, 0])),
        (
            "stored_sha256".into(),
            ciborium::Value::Bytes(vec![0xcd; 32]),
        ),
    ]);
    let body: AmsiScanBody = cbor::from_slice(&cbor::to_vec(&raw).unwrap()).unwrap();
    let v = FieldView::new(
        &fixtures::record(1001, RecordBody::encode(&body).unwrap()),
        4096,
    )
    .unwrap();
    for (field, expected) in [
        ("app_name", "PowerShell"),
        ("app_family", "powershell"),
        ("content_state", "full"),
        ("truncated", "false"),
    ] {
        assert_eq!(texts(&v, field), vec![expected.as_bytes()]);
    }
    assert_eq!(
        texts(&v, "content_sha256"),
        vec!["ab".repeat(32).into_bytes()]
    );
    assert_eq!(
        texts(&v, "stored_sha256"),
        vec!["cd".repeat(32).into_bytes()]
    );
    assert_eq!(texts(&v, "content_bytes"), vec![vec![255, 0]]);
    assert!(v.values("session").is_empty());
}
#[test]
fn view_prefix_and_decode_errors() {
    let r = fixtures::record(
        1,
        sysmon::convert(1, &[("Image", &"x".repeat(5000))])
            .unwrap()
            .body
            .to_record_body()
            .unwrap(),
    );
    assert!(FieldView::new(&r, 4095).is_err());
    let v = FieldView::new(&r, 4096).unwrap();
    assert_eq!(v.values("image")[0].original_len, 5000);
    assert_eq!(v.values("image")[0].data.bytes().len(), 4096);
    let bad = RecordBody::encode(&ciborium::Value::Map(vec![(
        "process_id".into(),
        "oops".into(),
    )]))
    .unwrap();
    assert!(FieldView::new(&fixtures::record(1, bad), 4096).is_err());
    assert!(FieldView::new(&fixtures::record(1001, RecordBody::default()), 4096).is_err());
    assert!(
        FieldView::new(&fixtures::record(1002, RecordBody::default()), 4096)
            .unwrap()
            .field_names()
            .is_empty()
    );
}

#[test]
fn unknown_undefined_survives_and_malformed_times_fail() {
    let body: RecordBody =
        cbor::from_slice(&[0xa1, 0x66, b'f', b'u', b't', b'u', b'r', b'e', 0xf7]).unwrap();
    let v = FieldView::new(&fixtures::record(1, body), 4096).unwrap();
    assert_eq!(texts(&v, "image"), vec![b""]);
    let raw = ciborium::Value::Map(vec![(
        "creation_utc_time".into(),
        ciborium::Value::Tag(2, Box::new(ciborium::Value::Text("malformed".into()))),
    )]);
    assert!(
        FieldView::new(
            &fixtures::record(2, RecordBody::encode(&raw).unwrap()),
            4096
        )
        .is_err()
    );
}

#[test]
fn all_sysmon_default_fields_match_storage_shapes() {
    for (kind, shape) in [
        (
            1,
            "process_guid process_id=0 image file_version description product company original_file_name command_line current_directory user logon_guid logon_id=0 terminal_session_id=0 integrity_level parent_process_guid parent_process_id=0 parent_image parent_command_line parent_user",
        ),
        (
            2,
            "process_guid process_id=0 image target_filename creation_utc_time=0 previous_creation_utc_time=0 user",
        ),
        (
            3,
            "process_guid process_id=0 image user protocol initiated=false source_is_ipv6=false source_ip=0.0.0.0 source_hostname source_port=0 source_port_name destination_is_ipv6=false destination_ip=0.0.0.0 destination_hostname destination_port=0 destination_port_name",
        ),
        (
            4,
            "state version schema_version event_title=Sysmon_service_state_changed",
        ),
        (5, "process_guid process_id=0 image user"),
        (6, "image_loaded signed=false signature signature_status"),
        (
            7,
            "process_guid process_id=0 image image_loaded file_version description product company original_file_name signed=false signature signature_status user",
        ),
        (
            8,
            "source_process_guid source_process_id=0 source_image target_process_guid target_process_id=0 target_image new_thread_id=0 start_address start_module start_function source_user target_user",
        ),
        (9, "process_guid process_id=0 image device user"),
        (
            10,
            "source_process_guid source_process_id=0 source_thread_id=0 source_image target_process_guid target_process_id=0 target_image granted_access=0 call_trace source_user target_user",
        ),
        (
            11,
            "process_guid process_id=0 image target_filename creation_utc_time=0 user",
        ),
        (
            12,
            "event_type process_guid process_id=0 image target_object user",
        ),
        (
            13,
            "event_type process_guid process_id=0 image target_object details user",
        ),
        (
            14,
            "event_type process_guid process_id=0 image target_object new_name user",
        ),
        (
            15,
            "process_guid process_id=0 image target_filename creation_utc_time=0 contents user",
        ),
        (
            16,
            "configuration configuration_file_hash event_title=Sysmon_config_state_changed",
        ),
        (
            17,
            "event_type process_guid process_id=0 pipe_name image user",
        ),
        (
            22,
            "process_guid process_id=0 query_name query_status=0 image user",
        ),
        (
            23,
            "process_guid process_id=0 user image target_filename is_executable=false archived=false",
        ),
        (25, "process_guid process_id=0 image tamper_type user"),
        (
            26,
            "process_guid process_id=0 user image target_filename is_executable=false",
        ),
        (255, "id description event_title=Error_report"),
    ] {
        let v = view(kind, &[]);
        let mut expected = std::collections::BTreeMap::from([
            ("agent_name".to_owned(), b"host".to_vec()),
            (
                "agent_id".to_owned(),
                b"abcdef01-2345-6789-0123-456789abcdef".to_vec(),
            ),
            ("event_id".to_owned(), kind.to_string().into_bytes()),
        ]);
        for entry in shape.split_whitespace() {
            let (name, value) = entry.split_once('=').unwrap_or((entry, ""));
            expected.insert(name.to_owned(), value.replace('_', " ").into_bytes());
        }
        let actual: std::collections::BTreeMap<_, _> = v
            .field_names()
            .into_iter()
            .map(|f| {
                assert_eq!(v.values(f).len(), 1);
                (f.to_owned(), texts(&v, f).remove(0))
            })
            .collect();
        assert_eq!(actual, expected, "kind {kind}");
    }
}

#[test]
fn overflowing_bignum_timestamps_are_omitted() {
    for tag in [2, 3] {
        let value = ciborium::Value::Tag(tag, Box::new(ciborium::Value::Bytes(vec![0xff; 9])));
        let raw = ciborium::Value::Map(vec![("creation_utc_time".into(), value)]);
        let v = FieldView::new(
            &fixtures::record(2, RecordBody::encode(&raw).unwrap()),
            4096,
        )
        .unwrap();
        assert!(v.values("creation_utc_time").is_empty());
    }
}

fn tagged(value: ciborium::Value, tags: &[u64]) -> ciborium::Value {
    tags.iter().rfold(value, |value, &tag| {
        ciborium::Value::Tag(tag, Box::new(value))
    })
}

fn timestamp_body(value: ciborium::Value) -> RecordBody {
    RecordBody::encode(&ciborium::Value::Map(vec![
        ("creation_utc_time".into(), value),
        ("previous_creation_utc_time".into(), 42.into()),
        ("image".into(), "cmd.exe".into()),
    ]))
    .unwrap()
}

#[test]
fn overflowing_tagged_timestamps_preserve_other_fields() {
    let mut values = vec![
        ciborium::Value::from(9_223_372_036_854_775_808_u64),
        ciborium::Value::Integer((-9_223_372_036_854_775_809_i128).try_into().unwrap()),
    ];
    for tag in [2, 3] {
        for bytes in [
            9_223_372_036_854_775_808_u64.to_be_bytes().to_vec(),
            vec![0xff; 9],
            vec![0xff; 17],
        ] {
            values.push(tagged(ciborium::Value::Bytes(bytes), &[tag]));
        }
    }
    for value in values {
        for tags in [&[100][..], &[100, 101, 102], &[2], &[3], &[100, 2, 101, 3]] {
            let record = fixtures::record(2, timestamp_body(tagged(value.clone(), tags)));
            let v = FieldView::new(&record, 4096).unwrap();
            assert!(v.values("creation_utc_time").is_empty());
            assert_eq!(texts(&v, "image"), vec![b"cmd.exe"]);
            assert_eq!(
                v.values("previous_creation_utc_time").first().unwrap().data,
                Data::Integer(42)
            );
        }
    }
}

#[test]
fn tagged_timestamp_omission_covers_every_time_field() {
    for (kind, field) in [
        (2, "creation_utc_time"),
        (2, "previous_creation_utc_time"),
        (11, "creation_utc_time"),
        (15, "creation_utc_time"),
        (1001, "process_start_time"),
    ] {
        for value in [42_u64, 9_223_372_036_854_775_808] {
            let mut entries = vec![(field.into(), tagged(value.into(), &[100, 2, 101]))];
            let preserved_field = if kind == 1001 {
                entries.extend([
                    ("app_name".into(), "powershell".into()),
                    ("app_family".into(), "powershell".into()),
                    ("content_state".into(), "omitted".into()),
                    ("original_size".into(), 0.into()),
                    ("truncated".into(), false.into()),
                    ("content_sha256".into(), ciborium::Value::Bytes(vec![0; 32])),
                    ("provider_dropped".into(), 0.into()),
                ]);
                "app_name"
            } else {
                entries.push(("image".into(), "powershell".into()));
                "image"
            };
            let body = RecordBody::encode(&ciborium::Value::Map(entries)).unwrap();
            let record = fixtures::record(kind, body.clone());
            let v = FieldView::new(&record, 4096).unwrap();
            if value == 42 {
                assert_eq!(v.values(field).first().unwrap().data, Data::Integer(42));
            } else {
                assert!(v.values(field).is_empty(), "kind {kind}, field {field}");
            }
            assert_eq!(texts(&v, preserved_field), vec![b"powershell"]);
            // Sanitizing the evaluation view must leave the received body intact.
            assert_eq!(record.body, body);
        }
    }
}

#[test]
fn tagged_overflow_in_non_time_fields_remains_a_decode_error() {
    let body = RecordBody::encode(&ciborium::Value::Map(vec![(
        "process_id".into(),
        tagged(9_223_372_036_854_775_808_u64.into(), &[100]),
    )]))
    .unwrap();
    assert!(FieldView::new(&fixtures::record(2, body), 4096).is_err());
}

#[test]
fn representable_tagged_and_untagged_timestamps_keep_their_values() {
    for expected in [i64::MIN, -42, -1, 0, 42, i64::MAX] {
        let magnitude = if expected < 0 {
            u64::try_from(-1_i128 - i128::from(expected)).unwrap()
        } else {
            u64::try_from(expected).unwrap()
        };
        let mut bytes = vec![0; 17];
        bytes.extend_from_slice(&magnitude.to_be_bytes());
        let bignum = tagged(
            ciborium::Value::Bytes(bytes),
            &[if expected < 0 { 3 } else { 2 }],
        );
        for value in [ciborium::Value::from(expected), bignum] {
            for tags in [&[][..], &[100], &[100, 101, 102], &[2, 100, 3]] {
                let record = fixtures::record(2, timestamp_body(tagged(value.clone(), tags)));
                let v = FieldView::new(&record, 4096).unwrap();
                assert_eq!(
                    v.values("creation_utc_time").first().unwrap().data,
                    Data::Integer(expected)
                );
            }
        }
    }
}

#[test]
fn tagged_non_integer_timestamps_remain_decode_errors() {
    for value in [
        ciborium::Value::Text("time".into()),
        ciborium::Value::Float(42.0),
        ciborium::Value::Bool(true),
        ciborium::Value::Bytes(vec![0xff; 17]),
    ] {
        // The bignum tags are not directly above bytes, so they are transparent.
        let record = fixtures::record(2, timestamp_body(tagged(value, &[2, 3, 100])));
        assert!(FieldView::new(&record, 4096).is_err());
    }
}

#[cfg(feature = "rules")]
#[test]
fn rules_match_other_fields_when_a_tagged_timestamp_overflows() {
    use std::collections::BTreeMap;

    use senta_protocol::{
        rule_pack::{
            Case, Detection, EndpointRule, EndpointRulePack, Expression, Op, Predicate, RuleOs,
            Value,
        },
        rules::{Engine, Match},
        telemetry::verdict::{RuleHeader, Severity},
    };

    let record = fixtures::record(
        2,
        timestamp_body(tagged(
            ciborium::Value::from(9_223_372_036_854_775_808_u64),
            &[100],
        )),
    );
    let v = FieldView::new(&record, 4096).unwrap();
    assert!(v.values("creation_utc_time").is_empty());
    let engine = Engine::compile(EndpointRulePack {
        format: 1,
        sources: vec![],
        rules: vec![EndpointRule {
            header: RuleHeader {
                source: "sigma_hq".into(),
                source_rule_id: "image-match".into(),
                source_version: "v".into(),
                title: "Match the preserved image".into(),
                severity: Severity::High,
                author: None,
                license: None,
                techniques: vec![],
                tactics: vec![],
            },
            os: RuleOs::Windows,
            kind: 2,
            detection: Detection {
                selections: BTreeMap::from([(
                    "image".into(),
                    vec![vec![Predicate {
                        field: "image".into(),
                        op: Op::Equals,
                        values: vec![Value::Text("cmd.exe".into())],
                        case: Case::Sensitive,
                        right_context: None,
                    }]],
                )]),
                condition: Expression::Selection("image".into()),
            },
        }],
    })
    .unwrap();
    assert_eq!(
        engine.evaluate(&v, None).unwrap(),
        vec![Match {
            rule_index: 0,
            matched_fields: vec!["image".into()],
            truncated: false,
        }]
    );
}
