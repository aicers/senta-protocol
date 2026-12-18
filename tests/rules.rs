#![cfg(feature = "rules")]
use std::{collections::BTreeMap, time::Instant};

use senta_protocol::{
    host::OsFamily,
    rule_pack::{
        Case, Detection, EndpointRule, EndpointRulePack, Expression, MAX_CONDITIONS,
        MAX_REGEX_BYTES, MAX_VALUE_BYTES, Op, Predicate, RuleOs, Value,
    },
    rules::{Engine, EvaluationError},
    telemetry::{
        fields::{Data, Event, FieldValue},
        verdict::{RuleHeader, Severity},
    },
};

fn predicate(op: Op, values: Vec<Value>) -> Predicate {
    Predicate {
        field: "a".into(),
        op,
        values,
        case: Case::Sensitive,
        right_context: None,
    }
}
fn text(s: &str) -> Value {
    Value::Text(s.into())
}
fn pack(p: Predicate) -> EndpointRulePack {
    EndpointRulePack {
        format: 1,
        sources: vec![],
        rules: vec![EndpointRule {
            header: RuleHeader {
                source: "sigma_hq".into(),
                source_rule_id: "id".into(),
                source_version: "v".into(),
                title: "title".into(),
                severity: Severity::High,
                author: None,
                license: None,
                techniques: vec![],
                tactics: vec![],
            },
            os: RuleOs::Windows,
            kind: 1,
            detection: Detection {
                selections: BTreeMap::from([("s".into(), vec![vec![p]])]),
                condition: Expression::Selection("s".into()),
            },
        }],
    }
}
struct Input {
    kind: u16,
    os: OsFamily,
    fields: BTreeMap<String, Vec<FieldValue>>,
}
impl Event for Input {
    fn kind(&self) -> u16 {
        self.kind
    }
    fn os(&self) -> &OsFamily {
        &self.os
    }
    fn values(&self, field: &str) -> &[FieldValue] {
        self.fields.get(field).map_or(&[], Vec::as_slice)
    }
    fn field_names(&self) -> Vec<&str> {
        self.fields.keys().map(String::as_str).collect()
    }
}
fn input(values: &[&str]) -> Input {
    Input {
        kind: 1,
        os: OsFamily::Windows,
        fields: BTreeMap::from([(
            "a".into(),
            values
                .iter()
                .map(|s| FieldValue {
                    data: Data::Bytes(s.as_bytes().to_vec()),
                    original_len: s.len(),
                })
                .collect(),
        )]),
    }
}
fn matched(p: Predicate, event: &Input) -> bool {
    !Engine::compile(pack(p))
        .unwrap()
        .evaluate(event, None)
        .unwrap()
        .is_empty()
}
#[test]
fn all_operations_and_ascii_case() {
    for (op, operand, yes, no) in [
        (Op::Equals, text("abc"), "abc", "ab"),
        (Op::Neq, text("abc"), "abd", "abc"),
        (Op::Contains, text("bc"), "abcd", "ac"),
        (Op::Startswith, text("ab"), "abc", "cab"),
        (Op::Endswith, text("bc"), "abc", "bca"),
        (Op::Regex, text("a.c"), "zabc", "ac"),
        (Op::Cidr, text("10.0.0.0/8"), "10.2.3.4", "11.2.3.4"),
        (Op::Lt, Value::Integer(3), "2", "3"),
        (Op::Le, Value::Integer(3), "3", "4"),
        (Op::Gt, Value::Integer(3), "4", "3"),
        (Op::Ge, Value::Integer(3), "3", "2"),
        (Op::LenEq, Value::Integer(3), "abc", "ab"),
        (Op::LenLt, Value::Integer(3), "ab", "abc"),
        (Op::LenLe, Value::Integer(3), "abc", "abcd"),
        (Op::LenGt, Value::Integer(3), "abcd", "abc"),
        (Op::LenGe, Value::Integer(3), "abc", "ab"),
    ] {
        let p = predicate(op, vec![operand]);
        assert!(matched(p.clone(), &input(&[yes])), "{op:?}");
        assert!(!matched(p, &input(&[no])), "{op:?}");
    }
    for op in [
        Op::Equals,
        Op::Contains,
        Op::Startswith,
        Op::Endswith,
        Op::Regex,
    ] {
        let mut p = predicate(op, vec![text("abc")]);
        p.case = Case::Insensitive;
        assert!(matched(p.clone(), &input(&["ABC"])));
        p.values = vec![text("É")];
        assert!(!matched(p, &input(&["é"])));
    }
    assert!(!matched(predicate(Op::Never, vec![]), &input(&["a"])));
    let mut e = input(&["abc"]);
    e.fields
        .insert("b".into(), input(&["abc"]).fields.remove("a").unwrap());
    assert!(matched(predicate(Op::Fieldref, vec![text("b")]), &e));
    assert!(!matched(predicate(Op::Fieldref, vec![text("missing")]), &e));
}
#[test]
fn neq_and_exists_multivalues() {
    for (values, expected) in [
        (vec!["POST"], false),
        (vec!["PUT"], true),
        (vec!["POST", "PUT"], true),
        (vec![], false),
        (vec!["post"], false),
    ] {
        let mut p = predicate(Op::Neq, vec![text("GET"), text("POST")]);
        p.case = Case::Insensitive;
        assert_eq!(matched(p, &input(&values)), expected);
    }
    for values in [vec![], vec![""], vec!["a", "b"]] {
        for b in [true, false] {
            assert_eq!(
                matched(predicate(Op::Exists, vec![Value::Bool(b)]), &input(&values)),
                b != values.is_empty()
            );
        }
    }
}
#[test]
fn truncation_table_and_untrusted_input() {
    let mut e = input(&[&format!("evil {}", "a".repeat(4091))]);
    e.fields.get_mut("a").unwrap()[0].original_len = 9000;
    for (op, val, yes) in [
        (Op::Equals, text("evil"), false),
        (Op::Neq, text("evil"), true),
        (Op::Contains, text("evil"), true),
        (Op::Contains, text("hidden"), false),
        (Op::Startswith, text("evil"), true),
        (Op::Startswith, text("hidden"), false),
        (Op::Endswith, text("a"), false),
        (Op::Cidr, text("10.0.0.0/8"), false),
        (Op::Lt, Value::Integer(10), false),
        (Op::Le, Value::Integer(10), false),
        (Op::Gt, Value::Integer(10), false),
        (Op::Ge, Value::Integer(10), false),
        (Op::LenEq, Value::Integer(9000), true),
        (Op::LenLt, Value::Integer(9001), true),
        (Op::LenLe, Value::Integer(9000), true),
        (Op::LenGt, Value::Integer(8999), true),
        (Op::LenGe, Value::Integer(9000), true),
        (Op::Exists, Value::Bool(true), true),
        (Op::Fieldref, text("b"), false),
    ] {
        assert_eq!(matched(predicate(op, vec![val]), &e), yes, "{op:?}");
    }
    for (s, right, yes) in [
        ("evil\\b", true, true),
        ("a+$", true, false),
        ("a+$", false, true),
        ("hidden", false, false),
    ] {
        let mut p = predicate(Op::Regex, vec![text(s)]);
        p.right_context = Some(right);
        assert_eq!(matched(p, &e), yes);
    }
    let engine = Engine::compile(pack(predicate(Op::Neq, vec![text("AB")]))).unwrap();
    for (prefix, original) in [("A".into(), 2), ("a".repeat(4095), 5000), ("AA".into(), 1)] {
        let mut bad = input(&[&prefix]);
        bad.fields.get_mut("a").unwrap()[0].original_len = original;
        assert!(matches!(
            engine.evaluate(&bad, None),
            Err(EvaluationError::Input(_))
        ));
    }
    let mut valid = input(&[&"a".repeat(4096)]);
    valid.fields.get_mut("a").unwrap()[0].original_len = 4097;
    assert_eq!(engine.evaluate(&valid, None).unwrap().len(), 1);
}
#[test]
fn truncated_lengths_are_definitively_false() {
    let mut e = input(&[&"a".repeat(4096)]);
    e.fields.get_mut("a").unwrap()[0].original_len = 9000;
    for (op, length) in [
        (Op::LenEq, 4096),
        (Op::LenEq, 8999),
        (Op::LenLt, 9000),
        (Op::LenLt, 5000),
        (Op::LenLe, 8999),
        (Op::LenGt, 9000),
        (Op::LenGe, 9001),
    ] {
        let mut p = pack(predicate(op, vec![Value::Integer(length)]));
        assert!(
            Engine::compile(p.clone())
                .unwrap()
                .evaluate(&e, None)
                .unwrap()
                .is_empty(),
            "{op:?} {length} must be false for original length 9000"
        );
        p.rules.first_mut().unwrap().detection.condition =
            Expression::Not(Box::new(Expression::Selection("s".into())));
        assert_eq!(
            Engine::compile(p)
                .unwrap()
                .evaluate(&e, None)
                .unwrap()
                .len(),
            1,
            "{op:?} {length} must be true under negation"
        );
    }
}

#[test]
fn truncated_equals_is_definitively_false() {
    let mut e = input(&[&format!("evil{}", "a".repeat(4092))]);
    e.fields
        .get_mut("a")
        .unwrap()
        .first_mut()
        .unwrap()
        .original_len = 9000;
    let mut p = pack(predicate(Op::Equals, vec![text("evil")]));
    assert!(
        Engine::compile(p.clone())
            .unwrap()
            .evaluate(&e, None)
            .unwrap()
            .is_empty()
    );
    p.rules.first_mut().unwrap().detection.condition =
        Expression::Not(Box::new(Expression::Selection("s".into())));
    assert_eq!(
        Engine::compile(p)
            .unwrap()
            .evaluate(&e, None)
            .unwrap()
            .len(),
        1,
        "truncated equals must be false, not unknown"
    );
}

#[test]
fn right_context_boundary_match_remains_unknown_under_negation() {
    let mut e = input(&[&format!("{}a", "x".repeat(4095))]);
    e.fields
        .get_mut("a")
        .unwrap()
        .first_mut()
        .unwrap()
        .original_len = 9000;
    for right_context in [None, Some(false), Some(true)] {
        let mut pred = predicate(Op::Regex, vec![text("a$")]);
        pred.right_context = right_context;
        let mut p = pack(pred);
        assert_eq!(
            Engine::compile(p.clone())
                .unwrap()
                .evaluate(&e, None)
                .unwrap()
                .len(),
            usize::from(right_context != Some(true)),
            "boundary match with right_context={right_context:?}"
        );
        p.rules.first_mut().unwrap().detection.condition =
            Expression::Not(Box::new(Expression::Selection("s".into())));
        assert!(
            Engine::compile(p)
                .unwrap()
                .evaluate(&e, None)
                .unwrap()
                .is_empty(),
            "boundary match must never be false: right_context={right_context:?}"
        );
    }
}

#[test]
fn linux_rule_requires_a_linux_record() {
    let mut p = pack(predicate(Op::Equals, vec![text("yes")]));
    p.rules.first_mut().unwrap().os = RuleOs::Linux;
    let engine = Engine::compile(p).unwrap();
    let mut e = input(&["yes"]);
    assert!(engine.evaluate(&e, None).unwrap().is_empty());
    e.os = OsFamily::Linux;
    assert_eq!(engine.evaluate(&e, None).unwrap().len(), 1);
}

#[test]
fn fieldref_with_truncated_target_or_both_values_is_unknown() {
    for source_truncated in [false, true] {
        let mut e = input(&[&"a".repeat(4096)]);
        let mut target = e.fields.get("a").unwrap().clone();
        target.first_mut().unwrap().original_len = 9000;
        e.fields.insert("b".into(), target);
        if source_truncated {
            e.fields
                .get_mut("a")
                .unwrap()
                .first_mut()
                .unwrap()
                .original_len = 9000;
        }
        for negated in [false, true] {
            let mut p = pack(predicate(Op::Fieldref, vec![text("b")]));
            if negated {
                p.rules.first_mut().unwrap().detection.condition =
                    Expression::Not(Box::new(Expression::Selection("s".into())));
            }
            assert!(
                Engine::compile(p)
                    .unwrap()
                    .evaluate(&e, None)
                    .unwrap()
                    .is_empty(),
                "fieldref must remain unknown: source_truncated={source_truncated}, negated={negated}"
            );
        }
    }
}

#[test]
fn proofs_os_deadline_and_unknown_logic() {
    let mut p = pack(predicate(Op::Equals, vec![text("yes")]));
    let r = p.rules.first_mut().unwrap();
    for name in ["b", "c"] {
        let mut pred = predicate(Op::Equals, vec![text("yes")]);
        pred.field = name.into();
        r.detection.selections.insert(name.into(), vec![vec![pred]]);
    }
    let a = Expression::Selection("s".into());
    let b = Expression::Selection("b".into());
    let c = Expression::Selection("c".into());
    let mut e = input(&["yes"]);
    e.fields
        .insert("b".into(), input(&["yes"]).fields.remove("a").unwrap());
    e.fields
        .insert("c".into(), input(&["no"]).fields.remove("a").unwrap());
    for (expr, expected) in [
        (
            Expression::Or(vec![a.clone(), Expression::And(vec![b.clone(), c.clone()])]),
            vec!["a"],
        ),
        (
            Expression::Not(Box::new(Expression::And(vec![b.clone(), c.clone()]))),
            vec!["a", "b", "c"],
        ),
        (
            Expression::Not(Box::new(Expression::Not(Box::new(a.clone())))),
            vec!["a"],
        ),
        (Expression::Not(Box::new(c.clone())), vec!["a", "b", "c"]),
        (Expression::OneOf(vec!["s".into(), "c".into()]), vec!["a"]),
        (
            Expression::AllOf(vec!["s".into(), "b".into()]),
            vec!["a", "b"],
        ),
    ] {
        p.rules[0].detection.condition = expr;
        let hits = Engine::compile(p.clone())
            .unwrap()
            .evaluate(&e, None)
            .unwrap();
        assert_eq!(hits[0].matched_fields, expected);
    }
    p.rules[0].detection.condition = a;
    let engine = Engine::compile(p.clone()).unwrap();
    assert_eq!(
        engine.evaluate(&e, Some(Instant::now())),
        Err(EvaluationError::Deadline)
    );
    e.kind = 2;
    assert!(engine.evaluate(&e, None).unwrap().is_empty());
    e.kind = 1;
    for os in [
        OsFamily::Linux,
        OsFamily::Macos,
        OsFamily::Other("unknown".into()),
    ] {
        e.os = os;
        assert!(engine.evaluate(&e, None).unwrap().is_empty());
    }
    e.os = OsFamily::Windows;
    let long = FieldValue {
        data: Data::Bytes(vec![b'x'; 4096]),
        original_len: 9000,
    };
    e.fields.insert("c".into(), vec![long.clone()]);
    assert!(!engine.evaluate(&e, None).unwrap()[0].truncated);
    e.fields.insert("a".into(), vec![long]);
    p.rules[0].detection.selections.get_mut("s").unwrap()[0][0] =
        predicate(Op::Contains, vec![text("x")]);
    assert!(
        Engine::compile(p.clone())
            .unwrap()
            .evaluate(&e, None)
            .unwrap()[0]
            .truncated
    );
    p.rules[0].detection.selections.get_mut("c").unwrap()[0][0].op = Op::Contains;
    p.rules[0].detection.condition = Expression::And(vec![
        Expression::Selection("s".into()),
        Expression::Not(Box::new(c)),
    ]);
    assert!(
        Engine::compile(p)
            .unwrap()
            .evaluate(&e, None)
            .unwrap()
            .is_empty()
    );
}
#[test]
fn validation_roundtrip_bounds_and_compilation() {
    let p = pack(predicate(Op::Equals, vec![text("abc")]));
    let bytes = p.to_bytes().unwrap();
    assert_eq!(bytes, p.to_bytes().unwrap());
    assert_eq!(EndpointRulePack::from_bytes(&bytes).unwrap(), p);
    // Invalid CBOR must be rejected by the byte bound before attempting decoding.
    let error = EndpointRulePack::from_bytes(&vec![0; 8_388_609]).unwrap_err();
    assert_eq!(error.rule, None);
    assert_eq!(error.reason, "MAX_RULE_PACK_BYTES exceeded");
    let mut bad = p.clone();
    bad.format = 2;
    let error =
        EndpointRulePack::from_bytes(&senta_protocol::connection::cbor::to_vec(&bad).unwrap())
            .unwrap_err();
    assert_eq!(error.rule, None);
    assert_eq!(error.reason, "unsupported format");
    for kind in [1002, 1400] {
        let mut bad = p.clone();
        bad.rules[0].kind = kind;
        assert!(bad.validate().is_err());
    }
    let mut many = p.clone();
    many.rules.clear();
    assert!(many.validate().is_ok());
    for i in 0..4000 {
        let mut r = p.rules[0].clone();
        r.header.source_rule_id = format!("{i:04}");
        many.rules.push(r);
    }
    assert!(many.to_bytes().is_ok());
    many.rules.push(p.rules[0].clone());
    let error =
        EndpointRulePack::from_bytes(&senta_protocol::connection::cbor::to_vec(&many).unwrap())
            .unwrap_err();
    assert_eq!(error.rule, None);
    assert_eq!(error.reason, "MAX_RULE_COUNT exceeded");
    let mut ordered = p.clone();
    let mut second = ordered.rules[0].clone();
    second.kind = 2;
    ordered.rules.push(second);
    assert!(ordered.validate().is_ok());
    ordered.rules.reverse();
    assert!(ordered.validate().is_err());
    ordered.rules[1] = ordered.rules[0].clone();
    assert!(ordered.validate().is_err());
    for (op, limit) in [(Op::Equals, MAX_VALUE_BYTES), (Op::Regex, MAX_REGEX_BYTES)] {
        for n in [limit, limit + 1] {
            assert_eq!(
                pack(predicate(op, vec![text(&"a".repeat(n))]))
                    .validate()
                    .is_ok(),
                n == limit
            );
        }
    }
    for n in [MAX_CONDITIONS, MAX_CONDITIONS + 1] {
        let mut p = p.clone();
        p.rules[0]
            .detection
            .selections
            .insert("s".into(), vec![vec![predicate(Op::Never, vec![]); n]]);
        assert_eq!(p.validate().is_ok(), n == MAX_CONDITIONS);
    }
    let mut bad = p.clone();
    bad.rules[0].detection.condition = Expression::Selection("missing".into());
    assert!(bad.validate().is_err());
    let mut pred = predicate(Op::Equals, vec![text("a")]);
    pred.right_context = Some(false);
    assert!(pack(pred).validate().is_err());
    for (op, values) in [
        (Op::Exists, vec![text("true")]),
        (Op::Exists, vec![Value::Bool(true), Value::Bool(false)]),
        (Op::Never, vec![text("x")]),
        (Op::Lt, vec![text("1")]),
        (Op::LenEq, vec![Value::Integer(-1)]),
        (Op::Cidr, vec![text("10.0.0.0/33")]),
        (Op::Equals, vec![]),
    ] {
        assert!(pack(predicate(op, values)).validate().is_err());
    }
    assert_eq!(
        Engine::compile(pack(predicate(Op::Regex, vec![text("(")])))
            .err()
            .unwrap()
            .rule,
        Some(0)
    );
    assert_eq!(
        Engine::compile(pack(predicate(
            Op::Regex,
            vec![text("(?:a{10000}){10000}")]
        )))
        .err()
        .unwrap()
        .rule,
        Some(0)
    );
    let one = pack(predicate(Op::Regex, vec![text("abc")]));
    let small = Engine::compile(one.clone())
        .unwrap()
        .estimated_memory_bytes();
    let mut thousand = one;
    thousand.rules.clear();
    for i in 0..1000 {
        let mut r = p.rules[0].clone();
        r.header.source_rule_id = format!("{i:04}");
        r.detection.selections.get_mut("s").unwrap()[0][0] =
            predicate(Op::Regex, vec![text(&format!("pattern{i}"))]);
        thousand.rules.push(r);
    }
    assert!(Engine::compile(thousand).unwrap().estimated_memory_bytes() > small);
}
#[test]
fn unknown_wire_tags_are_rejected() {
    let p = pack(predicate(Op::Equals, vec![text("hello")]));
    let bytes = p.to_bytes().unwrap();
    for (old, new) in [
        ("equals", "bogus!"),
        ("windows", "unknown"),
        ("sensitive", "boguscase"),
        ("sigma_hq", "unknown!"),
    ] {
        let mut bad = bytes.clone();
        let pos = bad
            .windows(old.len())
            .position(|w| w == old.as_bytes())
            .unwrap();
        bad[pos..pos + old.len()].copy_from_slice(new.as_bytes());
        assert_eq!(
            EndpointRulePack::from_bytes(&bad).unwrap_err().rule,
            Some(0),
            "{old}"
        );
    }
}

#[test]
fn truncated_unknown_is_not_false_and_fieldref_proof() {
    let mut e = input(&[&"a".repeat(4096)]);
    e.fields.get_mut("a").unwrap()[0].original_len = 9000;
    e.fields
        .insert("b".into(), input(&["hello"]).fields.remove("a").unwrap());
    for (op, value) in [
        (Op::Contains, text("hidden")),
        (Op::Startswith, text("hidden")),
        (Op::Endswith, text("a")),
        (Op::Regex, text("hidden")),
        (Op::Cidr, text("10.0.0.0/8")),
        (Op::Lt, Value::Integer(4)),
        (Op::Le, Value::Integer(4)),
        (Op::Gt, Value::Integer(4)),
        (Op::Ge, Value::Integer(4)),
        (Op::Fieldref, text("b")),
    ] {
        let mut p = pack(predicate(op, vec![value]));
        p.rules[0].detection.condition =
            Expression::Not(Box::new(Expression::Selection("s".into())));
        assert!(
            Engine::compile(p)
                .unwrap()
                .evaluate(&e, None)
                .unwrap()
                .is_empty(),
            "{op:?} must remain unknown under negation"
        );
    }
    let mut e = input(&["hello"]);
    e.fields
        .insert("b".into(), input(&["hello"]).fields.remove("a").unwrap());
    let hits = Engine::compile(pack(predicate(Op::Fieldref, vec![text("b")])))
        .unwrap()
        .evaluate(&e, None)
        .unwrap();
    assert_eq!(hits[0].matched_fields, vec!["a", "b"]);
    for pattern in [
        "(?ui:É)",
        "(?u)foo",
        "(?x)( ?u:É)",
        "(?x)# [\n(?u:É)",
        "(?x)[](?-x)]( ?u:.)$",
    ] {
        assert!(Engine::compile(pack(predicate(Op::Regex, vec![text(pattern)]))).is_err());
    }
    let mut p = pack(predicate(Op::Never, vec![]));
    p.rules[0]
        .detection
        .selections
        .insert("s".into(), vec![vec![]]);
    assert!(p.validate().is_err());
    let mut raw: ciborium::Value = senta_protocol::connection::cbor::from_slice(
        &pack(predicate(Op::Equals, vec![text("a")]))
            .to_bytes()
            .unwrap(),
    )
    .unwrap();
    fn null_context(v: &mut ciborium::Value) {
        match v {
            ciborium::Value::Map(entries) => {
                if entries.iter().any(|(k, _)| k.as_text() == Some("op")) {
                    entries.push(("right_context".into(), ciborium::Value::Null));
                } else {
                    for (_, v) in entries {
                        null_context(v);
                    }
                }
            }
            ciborium::Value::Array(vs) => {
                for v in vs {
                    null_context(v);
                }
            }
            _ => {}
        }
    }
    null_context(&mut raw);
    assert!(
        EndpointRulePack::from_bytes(&senta_protocol::connection::cbor::to_vec(&raw).unwrap())
            .is_err()
    );
}

#[test]
fn evaluates_every_committed_vector_with_rules_alone() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let file: serde_json::Value =
        serde_json::from_str(include_str!("vectors/rule_evaluation.json")).unwrap();
    for case in file["cases"].as_array().unwrap() {
        let record = senta_protocol::telemetry::Record::from_bytes(
            &STANDARD
                .decode(case["record_cbor"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        let pack = EndpointRulePack::from_bytes(
            &STANDARD
                .decode(case["pack_cbor"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        let prefix = usize::try_from(case["prefix_bytes"].as_u64().unwrap()).unwrap();
        let view = senta_protocol::telemetry::fields::FieldView::new(&record, prefix).unwrap();
        let matches = Engine::compile(pack)
            .unwrap()
            .evaluate(&view, None)
            .unwrap();
        let actual: Vec<_> = matches.iter().map(|m| serde_json::json!({"rule_index":m.rule_index,"matched_fields":m.matched_fields,"truncated":m.truncated})).collect();
        assert_eq!(
            serde_json::json!(actual),
            case["expected"],
            "{}",
            case["name"]
        );
    }
}

#[test]
fn verbose_patterns_with_trailing_comments_compile_in_sets() {
    let mut p = predicate(Op::Regex, vec![text("(?x)a # trailing comment")]);
    p.case = Case::Insensitive;
    assert!(matched(p, &input(&["A"])));
}

#[test]
fn right_context_accepts_a_match_before_the_boundary_despite_greediness() {
    let mut event = input(&[&format!("evil {}", "x".repeat(4091))]);
    event.fields.get_mut("a").unwrap()[0].original_len = 9000;
    // A greedy preferred match reaches the cutoff, but the same regex also
    // matches "evil " before it, establishing a confirmed match.
    let mut p = predicate(Op::Regex, vec![text("evil .*\\b")]);
    p.right_context = Some(true);
    assert!(matched(p, &event));
}

#[test]
fn pack_roundtrips_shared_source_provenance() {
    let mut p = pack(predicate(Op::Equals, vec![text("hello")]));
    p.sources.push(
        serde_json::from_value(serde_json::json!({
            "source": "sigma_hq",
            "source_version": "upstream-revision",
            "converter_version": "converter-revision",
            "applied_at": "2026-01-01T00:00:00.123Z"
        }))
        .unwrap(),
    );
    let encoded = p.to_bytes().unwrap();
    assert_eq!(p.to_bytes().unwrap(), encoded);
    assert_eq!(EndpointRulePack::from_bytes(&encoded).unwrap(), p);
    // The first source spelling belongs to provenance, before the rule header.
    let mut invalid = encoded;
    let offset = invalid.windows(8).position(|w| w == b"sigma_hq").unwrap();
    invalid[offset..offset + 8].copy_from_slice(b"unknown!");
    assert!(EndpointRulePack::from_bytes(&invalid).is_err());
}

// Many operands sharing a field must preserve their compiled indices, including
// duplicates and case variants, without searching the pattern lists at runtime.
#[test]
fn shared_operand_indices() {
    let mut p = pack(predicate(Op::Contains, vec![text("unused")]));
    p.rules.clear();
    for i in 0..4000 {
        let mut r = pack(predicate(
            Op::Contains,
            (0..20)
                .map(|j| text(&format!("needle-{i:04}-{j}!")))
                .collect(),
        ))
        .rules
        .remove(0);
        r.header.source_rule_id = format!("{i:04}");
        p.rules.push(r);
    }
    let event = input(&["needle-3999-19!"]);
    let start = Instant::now();
    let engine = Engine::compile(p).unwrap();
    let compiled_in = start.elapsed();
    let start = Instant::now();
    let hits = engine.evaluate(&event, None).unwrap();
    eprintln!(
        "4,000 rules x 20 literals: compile {compiled_in:?}, evaluate {:?}",
        start.elapsed()
    );
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_index, 3999);

    let mut p = pack(predicate(Op::Regex, vec![text("abc"), text("abc")]));
    let mut insensitive = predicate(Op::Regex, vec![text("abc")]);
    insensitive.case = Case::Insensitive;
    p.rules[0]
        .detection
        .selections
        .insert("s".into(), vec![vec![insensitive]]);
    let mut r = pack(predicate(Op::Regex, vec![text("abc"), text("abc")]))
        .rules
        .remove(0);
    r.header.source_rule_id = "second".into();
    p.rules.push(r);
    let hits = Engine::compile(p)
        .unwrap()
        .evaluate(&input(&["ABC"]), None)
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_index, 0);
}
