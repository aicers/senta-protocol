use ciborium::Value as CborValue;

use super::*;
use crate::connection::DecodeErrorKind;
use crate::host::OsFamily;
use crate::telemetry::kind;

fn full() -> HostStateBody {
    HostStateBody {
        snapshot: 1,
        state: State::Full,
        part: 1,
        parts: 1,
        content_hash: Some(content_hash(vec![], |_, _| false).0),
        same_as: None,
        partial: None,
        error: None,
        rows: Some(vec![]),
    }
}
fn error() -> CollectionError {
    CollectionError {
        code: ErrorCode::NotApplicable,
        message: "no source".into(),
    }
}
fn raw(body: &HostStateBody, edits: &[(&str, Option<CborValue>)]) -> Vec<u8> {
    let mut value: CborValue =
        ciborium::from_reader(cbor::to_vec(body).unwrap().as_slice()).unwrap();
    let CborValue::Map(entries) = &mut value else {
        panic!()
    };
    for (key, value) in edits {
        entries.retain(|(k, _)| k != &CborValue::Text((*key).into()));
        if let Some(value) = value {
            entries.push((CborValue::Text((*key).into()), value.clone()));
        }
    }
    cbor::to_vec(&value).unwrap()
}
#[test]
fn registry_and_constants() {
    let kinds = [
        kind::HOST_OS,
        kind::HOST_HARDWARE,
        kind::HOST_INTERFACE,
        kind::HOST_LISTENING_PORT,
        kind::HOST_SERVICE,
        kind::HOST_SOFTWARE,
        kind::HOST_USER,
        kind::HOST_GROUP,
        kind::HOST_STARTUP_ITEM,
        kind::HOST_KERNEL_MODULE,
        kind::HOST_ROOT_CERTIFICATE,
        kind::HOST_SECURITY_FEATURE,
        kind::HOST_FIREWALL,
        kind::HOST_PATCH,
    ];
    for (n, k) in (1300..=1313).zip(kinds) {
        assert_eq!(n, k);
        let info = kind::info(k).unwrap();
        assert_eq!(info.os(), &[OsFamily::Windows, OsFamily::Linux]);
        assert_eq!(info.schema(), 1);
    }
    for k in 1314..=1399 {
        assert!(kind::info(k).is_none());
        assert!(fields(k).is_none());
    }
}
#[test]
fn envelopes_round_trip_and_omit_optional_fields() {
    let mut bodies = vec![full()];
    for part in 1..=2 {
        bodies.push(HostStateBody {
            part,
            parts: 2,
            partial: Some(true),
            error: Some(error()),
            ..full()
        });
    }
    bodies.push(HostStateBody {
        state: State::Unchanged,
        same_as: Some(1),
        rows: None,
        ..full()
    });
    bodies.push(HostStateBody {
        state: State::Failed,
        content_hash: None,
        error: Some(error()),
        rows: None,
        ..full()
    });
    for body in bodies {
        assert_eq!(
            HostStateBody::decode(&body.to_body().unwrap()).unwrap(),
            body
        );
        let bytes = cbor::to_vec(&body).unwrap();
        let map: CborValue = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert!(
            !map.as_map()
                .unwrap()
                .iter()
                .any(|(_, v)| v == &CborValue::Null)
        );
    }
}
#[test]
fn sender_rules_do_not_constrain_decoding() {
    let cases = [
        ("snapshot", Some(CborValue::Integer(0.into()))),
        ("part", Some(CborValue::Integer(0.into()))),
        ("part", Some(CborValue::Integer(2.into()))),
        ("rows", None),
        ("content_hash", None),
        ("same_as", Some(CborValue::Integer(1.into()))),
        ("partial", Some(CborValue::Bool(false))),
        ("partial", Some(CborValue::Bool(true))),
        (
            "error",
            Some(ciborium::Value::serialized(&error()).unwrap()),
        ),
        ("state", Some(CborValue::Text("unchanged".into()))),
        ("state", Some(CborValue::Text("failed".into()))),
    ];
    for edit in cases {
        let decoded: HostStateBody = cbor::from_slice(&raw(&full(), &[edit])).unwrap();
        assert!(cbor::to_vec(&decoded).is_err(), "{decoded:?}");
    }
    let bad = raw(
        &full(),
        &[("state", Some(CborValue::Text("future".into())))],
    );
    assert!(cbor::from_slice::<HostStateBody>(&bad).is_err());
    for h in ["A".repeat(64), "0".repeat(63), "g".repeat(64)] {
        let bad = raw(&full(), &[("content_hash", Some(CborValue::Text(h)))]);
        let decoded: HostStateBody = cbor::from_slice(&bad).unwrap();
        assert!(decoded.to_body().is_err());
    }
}

#[test]
fn unchanged_and_failed_enforce_their_own_sender_rules() {
    let unchanged = HostStateBody {
        state: State::Unchanged,
        same_as: Some(1),
        rows: None,
        ..full()
    };
    let failed = HostStateBody {
        state: State::Failed,
        content_hash: None,
        error: Some(error()),
        rows: None,
        ..full()
    };
    let error_value = CborValue::serialized(&error()).unwrap();
    for (body, edits) in [
        (
            unchanged,
            vec![
                ("same_as", None),
                ("content_hash", None),
                ("rows", Some(CborValue::Array(vec![]))),
                ("partial", Some(CborValue::Bool(true))),
                ("error", Some(error_value)),
                ("parts", Some(CborValue::Integer(2.into()))),
            ],
        ),
        (
            failed,
            vec![
                ("error", None),
                ("content_hash", Some(CborValue::Text("0".repeat(64)))),
                ("same_as", Some(CborValue::Integer(1.into()))),
                ("rows", Some(CborValue::Array(vec![]))),
                ("partial", Some(CborValue::Bool(true))),
                ("parts", Some(CborValue::Integer(2.into()))),
            ],
        ),
    ] {
        for edit in edits {
            let decoded: HostStateBody = cbor::from_slice(&raw(&body, &[edit])).unwrap();
            assert!(decoded.to_body().is_err(), "{decoded:?}");
        }
    }
}

#[test]
fn envelope_requires_typed_common_fields_and_collection_errors() {
    for field in ["snapshot", "state", "part", "parts"] {
        for value in [None, Some(CborValue::Null), Some(CborValue::Bool(true))] {
            let bytes = raw(&full(), &[(field, value)]);
            assert!(
                cbor::from_slice::<HostStateBody>(&bytes).is_err(),
                "{field}"
            );
        }
    }
    for entries in [
        vec![],
        vec![(
            CborValue::Text("code".into()),
            CborValue::Text("timeout".into()),
        )],
        vec![(
            CborValue::Text("message".into()),
            CborValue::Text("failed".into()),
        )],
        vec![
            (CborValue::Text("code".into()), CborValue::Integer(1.into())),
            (
                CborValue::Text("message".into()),
                CborValue::Text("failed".into()),
            ),
        ],
    ] {
        let bytes = raw(&full(), &[("error", Some(CborValue::Map(entries)))]);
        assert!(cbor::from_slice::<HostStateBody>(&bytes).is_err());
    }
}
#[test]
fn row_keys_reject_tags_and_collisions() {
    let key = CborValue::Text("future".into());
    let tagged = CborValue::Tag(6, Box::new(key.clone()));
    for entries in [
        vec![(tagged.clone(), CborValue::Integer(1.into()))],
        vec![
            (tagged.clone(), CborValue::Integer(1.into())),
            (key.clone(), CborValue::Integer(2.into())),
        ],
        vec![
            (key, CborValue::Integer(1.into())),
            (tagged, CborValue::Integer(2.into())),
        ],
    ] {
        for row in [
            CborValue::Map(entries.clone()),
            CborValue::Map(vec![(
                CborValue::Text("detail".into()),
                CborValue::Map(entries),
            )]),
        ] {
            let bytes = raw(&full(), &[("rows", Some(CborValue::Array(vec![row])))]);
            assert!(cbor::from_slice::<HostStateBody>(&bytes).is_err());
            let body: RecordBody = cbor::from_slice(&bytes).unwrap();
            assert!(HostStateBody::decode(&body).is_err());
        }
    }
}

#[test]
fn row_values_are_strict_and_forward_compatible() {
    let bad = [
        CborValue::Bytes(vec![]),
        CborValue::Null,
        CborValue::Float(1.0),
        CborValue::Tag(0, Box::new(CborValue::Text("x".into()))),
        CborValue::Integer(u64::MAX.into()),
        CborValue::Integer((i128::from(i64::MIN) - 1).try_into().unwrap()),
        CborValue::Tag(2, Box::new(CborValue::Bytes(vec![1]))),
        CborValue::Array(vec![CborValue::Tag(0, Box::new(CborValue::Bool(true)))]),
        CborValue::Map(vec![(
            CborValue::Text("tagged".into()),
            CborValue::Tag(0, Box::new(CborValue::Bool(true))),
        )]),
        CborValue::Array(vec![CborValue::Array(vec![])]),
        CborValue::Array(vec![CborValue::Map(vec![])]),
        CborValue::Map(vec![(
            CborValue::Text("x".into()),
            CborValue::Array(vec![]),
        )]),
        CborValue::Map(vec![(CborValue::Text("x".into()), CborValue::Map(vec![]))]),
        CborValue::Map(vec![(CborValue::Integer(1.into()), CborValue::Bool(true))]),
    ];
    for value in bad {
        let rows = CborValue::Array(vec![CborValue::Map(vec![(
            CborValue::Text("future".into()),
            value,
        )])]);
        let bytes = raw(&full(), &[("rows", Some(rows))]);
        assert!(cbor::from_slice::<HostStateBody>(&bytes).is_err());
        let body: RecordBody = cbor::from_slice(&bytes).unwrap();
        assert!(HostStateBody::decode(&body).is_err());
    }
    let row = Row::from([
        (
            "future".into(),
            Value::List(vec![
                Scalar::Text("x".into()),
                Scalar::Integer(i64::MIN),
                Scalar::Integer(i64::MAX),
                Scalar::Bool(true),
            ]),
        ),
        (
            "map".into(),
            Value::Map(BTreeMap::from([("a".into(), Scalar::Bool(false))])),
        ),
    ]);
    let body = HostStateBody {
        rows: Some(vec![row]),
        ..full()
    };
    assert_eq!(
        HostStateBody::decode(&body.to_body().unwrap()).unwrap(),
        body
    );
    let body = HostStateBody {
        state: State::Failed,
        content_hash: None,
        rows: None,
        error: Some(CollectionError {
            code: ErrorCode::Other("new_error".into()),
            message: "future".into(),
        }),
        ..full()
    };
    assert_eq!(
        HostStateBody::decode(&body.to_body().unwrap()).unwrap(),
        body
    );
    let bytes = raw(&full(), &[("future", Some(CborValue::Bool(true)))]);
    assert_eq!(cbor::from_slice::<HostStateBody>(&bytes).unwrap(), full());
    // A duplicate key even inside an unknown field is rejected.
    let duplicate = CborValue::Map(vec![
        (CborValue::Text("x".into()), CborValue::Bool(true));
        2
    ]);
    assert_eq!(
        cbor::from_slice::<HostStateBody>(&raw(&full(), &[("future", Some(duplicate))]))
            .unwrap_err()
            .kind(),
        DecodeErrorKind::DuplicateKey
    );
}
#[test]
fn deterministic_bytes_and_content_hash() {
    let row = Row::from([
        ("aa".into(), Value::Scalar(Scalar::Integer(24))),
        ("z".into(), Value::Scalar(Scalar::Integer(-25))),
    ]);
    assert_eq!(
        deterministic_row(&row),
        [0xa2, 0x61, b'z', 0x38, 24, 0x62, b'a', b'a', 0x18, 24]
    );
    let reverse: Row = row
        .iter()
        .rev()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    assert_eq!(deterministic_row(&reverse), deterministic_row(&row));
    let row2 = Row::from([("a".into(), Value::Scalar(Scalar::Bool(true)))]);
    let exclude = |_: &Row, k: &str| k == "volatile";
    let (hash, sorted) = content_hash(vec![row.clone(), row2.clone()], exclude);
    assert_eq!(
        content_hash(vec![row2.clone(), row.clone()], exclude),
        (hash.clone(), sorted)
    );
    let mut changed = row.clone();
    changed.insert("volatile".into(), Value::Scalar(Scalar::Integer(7)));
    let (same, original) = content_hash(vec![changed.clone(), row2.clone()], exclude);
    assert_eq!(same, hash);
    assert!(original.contains(&changed));
    changed.insert("aa".into(), Value::Scalar(Scalar::Integer(25)));
    assert_ne!(content_hash(vec![changed, row2], exclude).0, hash);
    assert_eq!(
        content_hash(vec![], exclude).0,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        deterministic_value(&Value::Scalar(Scalar::Integer(23))),
        vec![23]
    );
}

#[test]
fn catalog_matches_the_contract() {
    // Independent contract notation: :i integer, :b boolean, :t time,
    // :a text list, :m map; /w and /l restrict the populating OS.
    let contract = r"os|name version build edition install_time:t last_boot:t timezone domain domain_role/w kernel_release/l
hardware|vendor model bios_vendor bios_version bios_date:t cpu_model cpu_cores:i memory_bytes:i virtual:b hypervisor
interface|name alias index:i type mac up:b address prefix_len:i dhcp:b gateway:a dns_servers:a default_route:b
listening_port|protocol address port:i pid:i process_image service/w
service|name display_name type state start_type image_path account pid:i description
software|name version publisher install_time:t source arch scope user_sid/w
user|name sid/w uid:i/l gid:i/l full_name enabled:b locked:b password_last_set:t last_logon:t home shell/l privileged:b
group|name sid/w gid:i/l members:a member_names:m/w privileged:b
startup_item|location name command image_path user enabled:b trigger
kernel_module|name path sha256 signer signed:b loaded:b size:i taint/l
root_certificate|store subject issuer sha256 not_before:t not_after:t source/l user_sid/w
security_feature|feature scope state detail:m
firewall|row_type name enabled:b default_inbound/w default_outbound/w backend/l hook/l priority:i/l policy/l devices:a/l direction action protocol local_ports:a remote_ports:a local_addresses:a remote_addresses:a program service profiles:a group family/l table/l chain/l position:i/l handle/l expr/l rule_hash
patch|id title installed_at:t result source";
    for (kind, line) in (1300..=1313).zip(contract.lines()) {
        let (_, definitions) = line.split_once('|').unwrap();
        let expected: Vec<_> = definitions
            .split_whitespace()
            .map(|field| {
                let (field, os) = field.split_once('/').unwrap_or((field, ""));
                let (name, ty) = field.split_once(':').unwrap_or((field, ""));
                let value_type = match ty {
                    "i" => FieldType::Integer,
                    "b" => FieldType::Bool,
                    "t" => FieldType::Time,
                    "a" => FieldType::TextList,
                    "m" => FieldType::Map,
                    _ => FieldType::Text,
                };
                let os = match os {
                    "w" => FillingOs::Windows,
                    "l" => FillingOs::Linux,
                    _ => FillingOs::Both,
                };
                FieldDefinition {
                    name,
                    value_type,
                    os,
                }
            })
            .collect();
        assert_eq!(fields(kind).unwrap(), expected, "kind {kind}");
    }
}

#[test]
fn deterministic_values_use_shortest_encodings_and_keep_list_order() {
    for (number, bytes) in [
        (0, vec![0]),
        (23, vec![23]),
        (24, vec![0x18, 24]),
        (255, vec![0x18, 255]),
        (256, vec![0x19, 1, 0]),
        (-1, vec![0x20]),
        (-24, vec![0x37]),
        (-25, vec![0x38, 24]),
        (
            i64::MAX,
            vec![0x1b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
        (
            i64::MIN,
            vec![0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ] {
        assert_eq!(
            deterministic_value(&Value::Scalar(Scalar::Integer(number))),
            bytes
        );
    }
    let map = Value::Map(BTreeMap::from([
        ("aa".into(), Scalar::Bool(true)),
        ("z".into(), Scalar::Bool(false)),
    ]));
    assert_eq!(
        deterministic_value(&map),
        vec![0xa2, 0x61, b'z', 0xf4, 0x62, b'a', b'a', 0xf5]
    );
    let list = Value::List(vec![
        Scalar::Bool(true),
        Scalar::Text("x".into()),
        Scalar::Integer(1),
    ]);
    assert_eq!(deterministic_value(&list), vec![0x83, 0xf5, 0x61, b'x', 1]);
}

#[test]
fn truncated_is_sent_only_as_true_but_received_without_semantic_checks() {
    for scalar in [Scalar::Bool(false), Scalar::Text("true".into())] {
        let row = Row::from([("truncated".into(), Value::Scalar(scalar.clone()))]);
        let body = HostStateBody {
            rows: Some(vec![row]),
            ..full()
        };
        assert!(body.to_body().is_err());
        let raw_rows = CborValue::Array(vec![CborValue::Map(vec![(
            CborValue::Text("truncated".into()),
            CborValue::serialized(&scalar).unwrap(),
        )])]);
        let decoded: HostStateBody =
            cbor::from_slice(&raw(&full(), &[("rows", Some(raw_rows))])).unwrap();
        assert_eq!(decoded, body);
    }
    let body = HostStateBody {
        rows: Some(vec![Row::from([(
            "truncated".into(),
            Value::Scalar(Scalar::Bool(true)),
        )])]),
        ..full()
    };
    assert_eq!(
        HostStateBody::decode(&body.to_body().unwrap()).unwrap(),
        body
    );
}

#[test]
fn content_hash_matches_an_independent_sha256_vector() {
    // SHA-256 of the deterministic CBOR a1 61 61 01, without an array wrapper.
    let row = Row::from([("a".into(), Value::Scalar(Scalar::Integer(1)))]);
    assert_eq!(
        content_hash(vec![row], |_, _| false).0,
        "eb989b4a620fd259ae02181bdab4fc3eb6dc6b45eb7322999bb1416bce318926"
    );
}

#[test]
fn envelopes_encode_with_definite_lengths_and_indefinite_ones_still_decode() {
    for body in [
        full(),
        HostStateBody {
            partial: Some(true),
            error: Some(error()),
            ..full()
        },
        HostStateBody {
            state: State::Unchanged,
            same_as: Some(1),
            rows: None,
            ..full()
        },
        HostStateBody {
            state: State::Failed,
            content_hash: None,
            error: Some(error()),
            rows: None,
            ..full()
        },
    ] {
        let bytes = cbor::to_vec(&body).unwrap();
        // `raw` re-encodes through `ciborium::Value`, which writes every
        // length, so the envelope's own bytes must equal its output.
        assert_eq!(bytes, raw(&body, &[]));
        // A map head with its entry count in the low five bits (under 24).
        let (&head, entries) = bytes.split_first().unwrap();
        assert!((0xa0..0xb8).contains(&head), "{head:#04x}");

        // The same entries in an indefinite-length map still decode.
        let mut indefinite = vec![0xbf];
        indefinite.extend_from_slice(entries);
        indefinite.push(0xff);
        let decoded: HostStateBody = cbor::from_slice(&indefinite).unwrap();
        assert_eq!(decoded, body);
        assert_eq!(cbor::to_vec(&decoded).unwrap(), bytes);
    }
}
