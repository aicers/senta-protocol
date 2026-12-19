//! Endpoint evaluation cases: hand-authored ones, whose expected matches are
//! never computed, and the committed ones `tools/rulec-vectors` made with
//! rulec, whose expected matches are the Hog matcher's.
#[path = "../common/fields.rs"]
mod fixtures;
use senta_protocol::{connection::cbor, telemetry::sysmon};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    cbor_cases::{b64_standard, b64_standard_decode},
    model::{Category, FORMAT_VERSION, VectorFile},
};

/// The cases made with rulec, as its generator wrote them.
const RULEC_CASES: &str = include_str!("rulec_cases.json");

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Expected {
    pub rule_index: usize,
    pub matched_fields: Vec<String>,
    pub truncated: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Case {
    pub name: String,
    pub description: String,
    pub record_cbor: String,
    pub pack_cbor: String,
    pub prefix_bytes: usize,
    pub expected: Vec<Expected>,
}
pub fn file() -> VectorFile<Case> {
    let mut cases = Vec::new();
    for (name, description, op, value, image, expected, truncated, right) in [
        (
            "literal",
            "A contains operand found within a complete image proves a match.",
            "contains",
            json!(["evil"]),
            "evil.exe".to_owned(),
            true,
            false,
            None,
        ),
        (
            "empty_is_present",
            "An empty image is still one value, so exists true matches.",
            "exists",
            json!([true]),
            String::new(),
            true,
            false,
            None,
        ),
        (
            "truncated_contains",
            "A contains match within the retained prefix proves truth and reports truncation.",
            "contains",
            json!(["evil"]),
            format!("evil{}", "x".repeat(5000)),
            true,
            true,
            None,
        ),
        (
            "truncated_suffix",
            "A truncated prefix cannot prove endswith, even when its last byte matches.",
            "endswith",
            json!(["x"]),
            "x".repeat(5000),
            false,
            false,
            None,
        ),
        (
            "right_context_boundary",
            "A right-context regex ending at the cutoff is unknown and yields no match.",
            "regex",
            json!(["evil\\b"]),
            format!("{}evil hidden", "x".repeat(4092)),
            false,
            false,
            Some(true),
        ),
        (
            "right_context_before_boundary",
            "A right-context regex ending before the cutoff proves truth and reports truncation.",
            "regex",
            json!(["evil\\b"]),
            format!("evil {}", "x".repeat(5000)),
            true,
            true,
            Some(true),
        ),
    ] {
        let mut pred = json!({"field":"image","op":op,"values":value,"case":"sensitive"});
        if let Some(right) = right {
            pred.as_object_mut()
                .unwrap()
                .insert("right_context".into(), json!(right));
        }
        let pack = json!({"format":1,"sources":[],"rules":[{"header":{"source":"sigma_hq","source_rule_id":"manual","source_version":"test","title":"Manual endpoint vector","severity":"high","techniques":[],"tactics":[]},"os":"windows","kind":1,"detection":{"selections":{"s":[[pred]]},"condition":{"selection":"s"}}}]});
        let body = sysmon::convert(1, &[("Image", &image)])
            .unwrap()
            .body
            .to_record_body()
            .unwrap();
        let record = fixtures::record(1, body);
        cases.push(Case {
            name: name.into(),
            description: description.into(),
            record_cbor: b64_standard(&record.to_bytes().unwrap()),
            pack_cbor: b64_standard(&cbor::to_vec(&pack).unwrap()),
            prefix_bytes: 4096,
            expected: if expected {
                vec![Expected {
                    rule_index: 0,
                    matched_fields: vec!["image".into()],
                    truncated,
                }]
            } else {
                vec![]
            },
        });
    }
    cases.extend(
        serde_json::from_str::<Vec<Case>>(RULEC_CASES).expect("the generator wrote these cases"),
    );
    VectorFile {
        format_version: FORMAT_VERSION,
        category: Category::RuleEvaluation,
        keys: vec![],
        cases,
    }
}
pub fn check(file: &VectorFile<Case>) -> Vec<String> {
    let mut errors = Vec::new();
    if file.format_version != FORMAT_VERSION {
        errors.push("unsupported vector format_version".into());
    }
    for case in &file.cases {
        let record = senta_protocol::telemetry::Record::from_bytes(
            &b64_standard_decode(&case.record_cbor).unwrap(),
        )
        .unwrap();
        let view =
            senta_protocol::telemetry::fields::FieldView::new(&record, case.prefix_bytes).unwrap();
        let bytes = b64_standard_decode(&case.pack_cbor).unwrap();
        #[cfg(feature = "rules")]
        {
            let pack = senta_protocol::rule_pack::EndpointRulePack::from_bytes(&bytes).unwrap();
            let hits = senta_protocol::rules::Engine::compile(pack)
                .unwrap()
                .evaluate(&view, None)
                .unwrap();
            let actual: Vec<_> = hits
                .iter()
                .map(|h| (h.rule_index, h.matched_fields.clone(), h.truncated))
                .collect();
            let expected: Vec<_> = case
                .expected
                .iter()
                .map(|h| (h.rule_index, h.matched_fields.clone(), h.truncated))
                .collect();
            if actual != expected {
                errors.push(format!("{}: evaluation differs", case.name));
            }
        }
        #[cfg(not(feature = "rules"))]
        {
            let _: ciborium::Value = cbor::from_slice(&bytes).unwrap();
            let _ = view;
        }
    }
    errors
}
