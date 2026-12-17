#![cfg(feature = "telemetry")]
#[path = "common/verdict.rs"]
mod fixtures;

use senta_protocol::connection::cbor;
use senta_protocol::telemetry::{
    RecordBody, kind, sysmon::ProcessCreate, verdict::EndpointVerdictBody,
};

#[test]
fn sender_shapes_and_exact_evidence_boundaries() {
    for (name, body, valid) in fixtures::cases() {
        let sender = body.to_body();
        assert_eq!(sender.is_ok(), valid, "{name}");
        if let Ok(sender) = sender {
            assert_eq!(cbor::to_vec(&sender).unwrap(), cbor::to_vec(&body).unwrap());
        }
        // Receiver validation checks types only, even for invalid senders.
        let encoded = RecordBody::encode(&body).unwrap();
        assert_eq!(EndpointVerdictBody::decode(&encoded).unwrap(), body);
    }
}

#[test]
fn evidence_is_a_nested_typed_map() {
    let body = fixtures::sample();
    let decoded = EndpointVerdictBody::decode(&body.to_body().unwrap()).unwrap();
    assert_eq!(
        decoded
            .record
            .unwrap()
            .body
            .decode::<ProcessCreate>()
            .unwrap(),
        ProcessCreate {
            image: Some("cmd.exe".into()),
            ..ProcessCreate::default()
        }
    );
    let raw: ciborium::Value = cbor::from_slice(&cbor::to_vec(&body).unwrap()).unwrap();
    let record = raw
        .as_map()
        .unwrap()
        .iter()
        .find(|(k, _)| k.as_text() == Some("record"))
        .unwrap();
    assert!(record.1.is_map());
}

#[test]
fn unknown_values_and_keys_are_received() {
    let mut body = fixtures::sample();
    body.reason = "future_reason".into();
    body.action = Some("future_action".into());
    body.rule.as_mut().unwrap().source = "future_source".into();
    let mut value: ciborium::Value = cbor::from_slice(&cbor::to_vec(&body).unwrap()).unwrap();
    value
        .as_map_mut()
        .unwrap()
        .push(("future_key".into(), 42.into()));
    let received: EndpointVerdictBody = cbor::from_slice(&cbor::to_vec(&value).unwrap()).unwrap();
    assert_eq!(received, body);
}

#[test]
fn registry_includes_the_verdict_family() {
    assert_eq!(kind::ENDPOINT_VERDICT, 1400);
    for k in 1400..=1499 {
        assert_eq!(kind::family(k), Some(kind::KindFamily::Verdict));
    }
    let info = kind::info(1400).unwrap();
    assert_eq!(info.schema(), 1);
    assert_eq!(
        info.os(),
        &[
            senta_protocol::host::OsFamily::Windows,
            senta_protocol::host::OsFamily::Linux
        ]
    );
}

#[test]
fn verdict_and_summary_record_headers_roundtrip() {
    use senta_protocol::telemetry::Record;
    for body in [fixtures::sample(), fixtures::summary()] {
        let record = fixtures::record(&body);
        let bytes = record.to_bytes().unwrap();
        assert_eq!(Record::from_bytes(&bytes).unwrap(), record);
    }
}

#[test]
fn evidence_preserves_undefined_through_the_record_writer() {
    use senta_protocol::telemetry::verdict::VerdictRecord;
    let mut body = fixtures::sample();
    let evidence: RecordBody = cbor::from_slice(&[0xa1, 0x61, b'x', 0xf7]).unwrap();
    body.record = Some(VerdictRecord {
        schema: 1,
        body: evidence,
    });
    let open = body.to_body().unwrap();
    assert_eq!(EndpointVerdictBody::decode(&open).unwrap(), body);
    let mut record = fixtures::record(&fixtures::sample());
    record.body = open;
    let bytes = record.to_bytes().unwrap();
    assert_eq!(
        senta_protocol::telemetry::Record::from_bytes(&bytes).unwrap(),
        record
    );
}

#[cfg(feature = "auth")]
#[test]
fn summary_and_pack_rule_limits_agree() {
    assert_eq!(
        u64::try_from(senta_protocol::telemetry::verdict::VERDICT_DROPPED_LIMIT).unwrap(),
        senta_protocol::auth::documents::MAX_RULE_COUNT
    );
}
