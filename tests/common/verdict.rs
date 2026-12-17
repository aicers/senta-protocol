use jiff::Timestamp;
use senta_protocol::telemetry::verdict::{
    DroppedVerdicts, EndpointVerdictBody, RuleHeader, Severity, VerdictRecord,
};
use senta_protocol::telemetry::{RecordBody, sysmon::ProcessCreate};
use uuid::Uuid;

pub fn sample() -> EndpointVerdictBody {
    EndpointVerdictBody {
        verdict_id: Uuid::from_u128(7),
        rule: Some(RuleHeader {
            source: "sigma_hq".into(),
            source_rule_id: "rule-1".into(),
            source_version: "v1".into(),
            title: "Example".into(),
            severity: Severity::High,
            author: None,
            license: None,
            techniques: vec!["T1059".into()],
            tactics: vec!["execution".into()],
        }),
        pack_sha256: [1; 32],
        pack_version: 3,
        hog_revision: 4,
        matched_kind: Some(1),
        matched_fields: Some(vec!["image".into()]),
        value_truncated: Some(false),
        dedup_key: Some(vec![1]),
        process_guid: Some(Uuid::from_u128(9)),
        parent_process_guid: None,
        image: Some("cmd.exe".into()),
        target_filename: None,
        sha256: None,
        event_record_id: Some(12),
        reason: "not_sent".into(),
        record: Some(VerdictRecord {
            schema: 1,
            body: RecordBody::encode(&ProcessCreate {
                image: Some("cmd.exe".into()),
                ..ProcessCreate::default()
            })
            .unwrap(),
        }),
        record_truncated: Some(false),
        action: Some("none".into()),
        minute: None,
        dropped: None,
    }
}

pub fn summary() -> EndpointVerdictBody {
    EndpointVerdictBody {
        rule: None,
        matched_kind: None,
        matched_fields: None,
        value_truncated: None,
        dedup_key: None,
        process_guid: None,
        image: None,
        event_record_id: None,
        reason: "summary".into(),
        record: None,
        record_truncated: None,
        action: None,
        minute: Some(Timestamp::UNIX_EPOCH),
        dropped: Some(vec![DroppedVerdicts {
            source: "sigma_hq".into(),
            source_rule_id: "rule-1".into(),
            count: 1,
        }]),
        ..sample()
    }
}

pub fn cases() -> Vec<(String, EndpointVerdictBody, bool)> {
    let mut cases = vec![
        ("not_sent".into(), sample(), true),
        ("summary".into(), summary(), true),
    ];
    for reason in ["fields_excluded", "fields_changed"] {
        cases.push((
            reason.into(),
            EndpointVerdictBody {
                reason: reason.into(),
                record: None,
                record_truncated: None,
                ..sample()
            },
            true,
        ));
    }
    let mut add = |name: &str, body| cases.push((name.into(), body, false));
    add(
        "record_wrong_reason",
        EndpointVerdictBody {
            reason: "fields_changed".into(),
            ..sample()
        },
    );
    add(
        "summary_with_rule",
        EndpointVerdictBody {
            rule: sample().rule,
            ..summary()
        },
    );
    add(
        "verdict_with_dropped",
        EndpointVerdictBody {
            dropped: summary().dropped,
            ..sample()
        },
    );
    add(
        "empty_matches",
        EndpointVerdictBody {
            matched_fields: Some(vec![]),
            ..sample()
        },
    );
    add(
        "recursive_kind",
        EndpointVerdictBody {
            matched_kind: Some(1400),
            ..sample()
        },
    );
    add(
        "empty_dedup",
        EndpointVerdictBody {
            dedup_key: Some(vec![]),
            ..sample()
        },
    );
    add(
        "zero_counter",
        EndpointVerdictBody {
            dropped: Some(vec![DroppedVerdicts {
                count: 0,
                ..summary().dropped.unwrap().remove(0)
            }]),
            ..summary()
        },
    );
    add(
        "unknown_sender_reason",
        EndpointVerdictBody {
            reason: "future_reason".into(),
            record: None,
            record_truncated: None,
            ..sample()
        },
    );
    let mut unknown_source = sample();
    unknown_source.rule.as_mut().unwrap().source = "future_source".into();
    add("unknown_sender_source", unknown_source);
    // Check each required verdict field independently so one missing field
    // cannot hide another missing validation branch.
    macro_rules! invalid_field {
        ($name:literal, $base:expr, $field:ident, $value:expr) => {
            add(
                $name,
                EndpointVerdictBody {
                    $field: $value,
                    ..$base
                },
            );
        };
    }
    invalid_field!("record_without_truncated", sample(), record_truncated, None);
    invalid_field!("missing_rule", sample(), rule, None);
    invalid_field!("missing_kind", sample(), matched_kind, None);
    invalid_field!("missing_matches", sample(), matched_fields, None);
    invalid_field!("missing_value_truncated", sample(), value_truncated, None);
    invalid_field!("missing_dedup", sample(), dedup_key, None);
    invalid_field!("missing_action", sample(), action, None);
    invalid_field!("unsupported_action", sample(), action, Some("block".into()));
    invalid_field!("verdict_with_minute", sample(), minute, summary().minute);
    invalid_field!("summary_missing_minute", summary(), minute, None);
    invalid_field!("summary_missing_dropped", summary(), dropped, None);
    invalid_field!("summary_with_kind", summary(), matched_kind, Some(1));
    invalid_field!(
        "summary_with_matches",
        summary(),
        matched_fields,
        sample().matched_fields
    );
    invalid_field!(
        "summary_with_value_truncated",
        summary(),
        value_truncated,
        Some(false)
    );
    invalid_field!(
        "summary_with_dedup",
        summary(),
        dedup_key,
        sample().dedup_key
    );
    invalid_field!(
        "summary_with_process_guid",
        summary(),
        process_guid,
        sample().process_guid
    );
    invalid_field!(
        "summary_with_parent_guid",
        summary(),
        parent_process_guid,
        sample().process_guid
    );
    invalid_field!(
        "summary_with_image",
        summary(),
        image,
        Some("cmd.exe".into())
    );
    invalid_field!(
        "summary_with_target",
        summary(),
        target_filename,
        Some("file".into())
    );
    invalid_field!("summary_with_sha256", summary(), sha256, Some([0; 32]));
    invalid_field!("summary_with_event_id", summary(), event_record_id, Some(1));
    invalid_field!("summary_with_record", summary(), record, sample().record);
    invalid_field!(
        "summary_with_record_truncated",
        summary(),
        record_truncated,
        Some(false)
    );
    invalid_field!(
        "summary_with_action",
        summary(),
        action,
        Some("none".into())
    );
    add(
        "orphan_record_truncated",
        EndpointVerdictBody {
            record: None,
            ..sample()
        },
    );
    let mut unknown_summary_source = summary();
    unknown_summary_source
        .dropped
        .as_mut()
        .unwrap()
        .first_mut()
        .unwrap()
        .source = "future_source".into();
    add("unknown_summary_source", unknown_summary_source);
    for count in [0, 4_000, 4_001] {
        cases.push((
            format!("summary_counters_{count}"),
            EndpointVerdictBody {
                dropped: Some(vec![
                    DroppedVerdicts {
                        source: "sigma_hq".into(),
                        source_rule_id: "rule-1".into(),
                        count: 1,
                    };
                    count
                ]),
                ..summary()
            },
            count == 4_000,
        ));
    }
    for size in [65_536, 65_537] {
        let mut b = sample();
        // {schema:1,body:{x:<text>}} occupies 20 bytes outside the text.
        b.record = Some(VerdictRecord {
            schema: 1,
            body: RecordBody::encode(&std::collections::BTreeMap::from([(
                "x",
                "x".repeat(size - 20),
            )]))
            .unwrap(),
        });
        assert_eq!(
            senta_protocol::connection::cbor::to_vec(b.record.as_ref().unwrap())
                .unwrap()
                .len(),
            size
        );
        cases.push((format!("record_size_{size}"), b, size == 65_536));
    }
    cases
}

pub fn record(body: &EndpointVerdictBody) -> senta_protocol::telemetry::Record {
    use senta_protocol::host::{CollectionMode, OsFamily, OsInfo};
    use senta_protocol::telemetry::{NetStateSource, ProcessKey, Record, RecordHeader};
    Record {
        header: RecordHeader {
            endpoint_id: Uuid::from_u128(1),
            stream: Uuid::from_u128(2),
            seq: 0,
            event_time: body.minute.unwrap_or(Timestamp::UNIX_EPOCH),
            collected_at: Timestamp::UNIX_EPOCH,
            clock_offset: None,
            hostname: "endpoint".into(),
            ips: vec![],
            default_route_ip: None,
            net_state_source: NetStateSource::Unknown,
            os: OsInfo {
                family: OsFamily::Windows,
                version: "1".into(),
            },
            collection_mode: CollectionMode::Essential,
            process_key: (body.reason != "summary").then_some(ProcessKey {
                os: OsFamily::Windows,
                value: vec![42; 16],
            }),
        },
        kind: 1400,
        schema: 1,
        body: RecordBody::encode(body).unwrap(),
    }
}
