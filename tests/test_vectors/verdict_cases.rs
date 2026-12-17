//! Endpoint verdict and summary bodies, including sender rejection boundaries.
#[path = "../common/verdict.rs"]
mod fixtures;
use senta_protocol::connection::cbor;
use senta_protocol::telemetry::{RecordBody, verdict::EndpointVerdictBody};
use serde::{Deserialize, Serialize};

use crate::cbor_cases::{Schema, b64_standard, b64_standard_decode, view};
use crate::json::J;
use crate::model::{Category, FORMAT_VERSION, VectorFile};

const SCHEMA: Schema = Schema {
    uuids: &[&["verdict_id"], &["process_guid"], &["parent_process_guid"]],
    times: &[&["minute"]],
    bytes: &[&["pack_sha256"], &["sha256"], &["dedup_key"]],
};
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Case {
    pub name: String,
    pub value: J,
    pub cbor: String,
    pub sender_accepts: bool,
    pub record_cbor: String,
}
pub fn file() -> VectorFile<Case> {
    let mut cases = fixtures::cases()
        .into_iter()
        .map(|(name, body, sender_accepts)| {
            let mut record = fixtures::record(&body);
            if sender_accepts {
                record.body = body.to_body().unwrap();
            }
            let bytes = cbor::to_vec(&record.body).unwrap();
            Case {
                name,
                value: view(&bytes, &SCHEMA).unwrap(),
                cbor: b64_standard(&bytes),
                sender_accepts,
                record_cbor: b64_standard(&record.to_bytes().unwrap()),
            }
        })
        .collect::<Vec<_>>();
    let mut future = fixtures::sample();
    future.reason = "future_reason".into();
    future.action = Some("future_action".into());
    future.rule.as_mut().unwrap().source = "future_source".into();
    let mut raw: ciborium::Value = cbor::from_slice(&cbor::to_vec(&future).unwrap()).unwrap();
    raw.as_map_mut()
        .unwrap()
        .push(("future_key".into(), 42.into()));
    let bytes = cbor::to_vec(&raw).unwrap();
    cases.push(Case {
        name: "unknown_values_and_key".into(),
        value: view(&bytes, &SCHEMA).unwrap(),
        cbor: b64_standard(&bytes),
        sender_accepts: false,
        record_cbor: b64_standard(&fixtures::record(&future).to_bytes().unwrap()),
    });
    VectorFile {
        format_version: FORMAT_VERSION,
        category: Category::Verdict,
        keys: vec![],
        cases,
    }
}
pub fn check(file: &VectorFile<Case>) -> Vec<String> {
    let mut errors = vec![];
    for case in &file.cases {
        let result = (|| -> Result<(), String> {
            let bytes = b64_standard_decode(&case.cbor).ok_or("invalid base64")?;
            if view(&bytes, &SCHEMA)? != case.value {
                return Err("CBOR view differs".into());
            }
            let record_bytes =
                b64_standard_decode(&case.record_cbor).ok_or("invalid record base64")?;
            let record = senta_protocol::telemetry::Record::from_bytes(&record_bytes)
                .map_err(|e| e.to_string())?;
            if record.kind != 1400 || record.schema != 1 {
                return Err("record kind/schema differs".into());
            }
            let body: EndpointVerdictBody = cbor::from_slice(&bytes).map_err(|e| e.to_string())?;
            let sender = body.to_body();
            let mut expected_record = fixtures::record(&body);
            if case.sender_accepts {
                expected_record.body = sender.as_ref().map_err(|e| e.to_string())?.clone();
                if cbor::to_vec(&expected_record.body).map_err(|e| e.to_string())? != bytes
                    || expected_record.to_bytes().map_err(|e| e.to_string())? != record_bytes
                {
                    return Err("sender bytes differ".into());
                }
            }
            if record != expected_record {
                return Err("record header/body differs".into());
            }
            if sender.is_ok() != case.sender_accepts {
                return Err("sender outcome differs".into());
            }
            let open = RecordBody::encode(&body).map_err(|e| e.to_string())?;
            if EndpointVerdictBody::decode(&open).map_err(|e| e.to_string())? != body {
                return Err("roundtrip differs".into());
            }
            Ok(())
        })();
        if let Err(e) = result {
            errors.push(format!("{}: {e}", case.name));
        }
    }
    errors
}
