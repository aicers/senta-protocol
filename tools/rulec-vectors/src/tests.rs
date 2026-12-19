use std::collections::BTreeSet;

use rulec::endpoint::Reason;
use senta_protocol::{
    host::OsFamily,
    rule_pack::{EndpointRulePack, RuleOs},
    telemetry::{
        Record,
        fields::{Data, Event as _, FieldValue, FieldView, supported_kind},
        sysmon,
    },
};

use super::*;
use crate::{
    inputs::{Group, RecordInput, RuleInput},
    judge::{CASE_PREFIX, Case, Difference, Error, Mismatch, PREFIX_BYTES},
};

fn committed() -> (Vec<Group>, Vec<Case>) {
    let groups = inputs::load(&inputs::dir()).unwrap();
    let cases = judge::cases(&groups).unwrap();
    (groups, cases)
}

fn decode(base64: &str) -> Vec<u8> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    STANDARD.decode(base64).unwrap()
}

#[test]
fn output_is_the_same_every_time() {
    let root = output::root();
    let files = || {
        let (groups, cases) = committed();
        output::files(&root, &groups, &cases).unwrap()
    };
    assert_eq!(files(), files());
}

/// The types passed from rulec to the evaluator already have to be of one
/// crate for this one to compile. The lock file says that it is the only one
/// and, having no source, the one the manifest names by path.
#[test]
fn senta_protocol_is_this_checkout_alone() {
    let lock = include_str!("../Cargo.lock");
    let packages: Vec<_> = lock
        .split("[[package]]")
        .filter(|package| package.contains("\nname = \"senta-protocol\"\n"))
        .collect();
    let [package] = packages.as_slice() else {
        panic!("not one senta-protocol: {packages:?}");
    };
    assert!(!package.contains("\nsource = "), "{package}");
    assert!(!lock.contains("[[patch.unused]]"));
    let manifest = include_str!("../Cargo.toml");
    assert!(manifest.contains("\nsenta-protocol = { path = \"../..\", features = [\"rules\"] }\n"));
}

// --- coverage ---------------------------------------------------------------

/// Every rule matches a record and does not match another of its own kind and
/// OS, so whatever a rule is there to show is shown both ways.
#[test]
fn every_rule_has_a_matching_and_another_record() {
    let mut seen = BTreeSet::new();
    let mut matched = BTreeSet::new();
    let mut unmatched = BTreeSet::new();
    for case in committed().1 {
        let record = Record::from_bytes(&decode(&case.record_cbor)).unwrap();
        let pack = EndpointRulePack::from_bytes(&decode(&case.pack_cbor)).unwrap();
        for (index, rule) in pack.rules.iter().enumerate() {
            let key = (rule.header.source_rule_id.clone(), rule.kind);
            seen.insert(key.clone());
            let os = match rule.os {
                RuleOs::Windows => OsFamily::Windows,
                RuleOs::Linux => OsFamily::Linux,
            };
            if case.expected.iter().any(|e| e.rule_index == index) {
                matched.insert(key);
            } else if rule.kind == record.kind && record.header.os.family == os {
                unmatched.insert(key);
            }
        }
    }
    assert_eq!(matched, seen);
    assert_eq!(unmatched, seen);
}

#[test]
fn every_evaluated_kind_has_a_matching_and_another_record() {
    let mut matched = BTreeSet::new();
    let mut unmatched = BTreeSet::new();
    for case in committed().1 {
        let record = Record::from_bytes(&decode(&case.record_cbor)).unwrap();
        if case.expected.is_empty() {
            unmatched.insert(record.kind);
        } else {
            matched.insert(record.kind);
        }
    }
    let kinds: BTreeSet<_> = (0..=u16::MAX)
        .filter(|&kind| supported_kind(kind))
        .collect();
    assert_eq!(kinds.len(), 26);
    assert_eq!(matched, kinds);
    assert_eq!(unmatched, kinds);
}

/// Each form the vectors have to cover is written in some rule; that rule's
/// records are covered by [`every_rule_has_a_matching_and_another_record`].
#[test]
fn every_condition_form_is_in_a_rule() {
    let (groups, _) = committed();
    for form in [
        "terminal_session_id: 2\n",
        "|endswith: ",
        "|contains: ",
        "|startswith: ",
        "|cased: ",
        "|re|i: ",
        "|wide|base64offset|contains: ",
        "|windash|contains: ",
        "|wide|contains: ",
        "|contains|all:\n",
        ": null\n",
        "|exists: true\n",
        "|exists: false\n",
        "|len: ",
        "|len|gt: ",
        "|len|gte: ",
        "|len|lt: ",
        "|len|lte: ",
        "|fieldref: ",
        "|fieldref|cased: ",
        "|cidr:",
        "_port|gt: ",
        "_port|gte: ",
        "_port|lt: ",
        "_port|lte: ",
        "|neq:",
        r"'*\Temp\\*.exe'",
        "|re: 'foo$'\n",
        "condition: 1 of sel_*\n",
        "condition: all of sel_*\n",
        "condition: selection and not filter\n",
    ] {
        assert!(
            groups
                .iter()
                .flat_map(|group| &group.rules)
                .any(|rule| rule.text.contains(form)),
            "no rule has {form:?}"
        );
    }
}

#[test]
fn special_cases_are_there() {
    let (_, cases) = committed();
    let case = |name: &str| {
        cases
            .iter()
            .find(|case| case.name == format!("{CASE_PREFIX}{name}"))
            .unwrap_or_else(|| panic!("no case {name}"))
    };
    let record = |name: &str| Record::from_bytes(&decode(&case(name).record_cbor)).unwrap();
    let command_line = |name: &str| match sysmon::Body::from_record_body(1, &record(name).body) {
        Ok(sysmon::Body::ProcessCreate(body)) => body.command_line.unwrap(),
        other => panic!("{other:?}"),
    };

    assert_eq!(command_line("regex_dollar_match"), "abcfoo\n");
    assert_eq!(case("regex_dollar_match").expected.len(), 1);
    assert_eq!(command_line("regex_dollar_no_match"), "foo\nx");
    assert!(case("regex_dollar_no_match").expected.is_empty());

    // One kind on both systems, and a rule of the other system.
    for (name, os, matches) in [
        ("os_process_create_windows", OsFamily::Windows, 1),
        ("os_process_create_linux", OsFamily::Linux, 1),
        ("os_other_windows", OsFamily::Windows, 1),
        ("os_other_linux", OsFamily::Linux, 0),
    ] {
        assert_eq!(record(name).header.os.family, os, "{name}");
        assert_eq!(case(name).expected.len(), matches, "{name}");
    }

    // One source rule as the rules of two kinds, each matching its own.
    let pack =
        EndpointRulePack::from_bytes(&decode(&case("ps_script_amsi_match").pack_cbor)).unwrap();
    let rules: Vec<_> = pack
        .rules
        .iter()
        .map(|rule| (rule.header.source_rule_id.as_str(), rule.kind))
        .collect();
    assert_eq!(rules, [("ps-script", 1000), ("ps-script", 1001)]);
    for (name, index) in [
        ("ps_script_event_log_match", 0),
        ("ps_script_amsi_match", 1),
    ] {
        let found: Vec<_> = case(name).expected.iter().map(|e| e.rule_index).collect();
        assert_eq!(found, [index], "{name}");
    }

    assert_eq!(case("several_rules_all_match").expected.len(), 3);
    assert!(case("several_rules_none_match").expected.is_empty());
    for case in &cases {
        assert!(case.name.starts_with(CASE_PREFIX));
        assert_eq!(case.prefix_bytes, PREFIX_BYTES);
        assert!(case.expected.iter().all(|e| !e.truncated));
        let record = Record::from_bytes(&decode(&case.record_cbor)).unwrap();
        let view = FieldView::new(&record, PREFIX_BYTES).unwrap();
        for field in view.field_names() {
            assert!(view.values(field).iter().all(|value| !value.truncated()));
        }
    }
}

// --- failures ---------------------------------------------------------------

/// A process creation rule of the given detection.
fn rule(detection: &str) -> RuleInput {
    RuleInput {
        name: "wrong".to_owned(),
        text: format!(
            "title: wrong\nsource: sigma_hq\nsource_rule_id: wrong-id\nmodel: SigmaSignature\n\
             severity: low\nos: windows\nlogsource:\n  category: process_create\n\
             detection:\n{detection}"
        ),
    }
}

/// A group of one rule and one process creation.
fn group(detection: &str, image: &str, command_line: &str) -> Group {
    let mut groups = inputs::load(&inputs::dir()).unwrap();
    let mut record = groups
        .iter_mut()
        .find(|group| group.name == "sysmon_process_create")
        .unwrap()
        .records
        .remove(0)
        .record;
    record.body = sysmon::convert(1, &[("Image", image), ("CommandLine", command_line)])
        .unwrap()
        .body
        .to_record_body()
        .unwrap();
    Group {
        name: "wrong".to_owned(),
        rules: vec![rule(detection)],
        records: vec![RecordInput {
            name: "record".to_owned(),
            description: String::new(),
            record,
        }],
    }
}

fn mismatches(group: Group) -> (Vec<Mismatch>, String) {
    let error = judge::cases(&[group]).unwrap_err();
    let message = error.to_string();
    let Error::Mismatch(mismatches) = error else {
        panic!("{message}");
    };
    (mismatches, message)
}

/// A mismatch on the only rule and record of [`group`].
fn mismatch(what: Difference) -> Mismatch {
    Mismatch {
        case: "rulec_wrong_record".to_owned(),
        rules: vec!["wrong-id".to_owned()],
        what,
    }
}

/// A value longer than the prefix limit. Hog reads all of it and the
/// evaluator only its start, so this input makes the two disagree.
fn too_long(end: &str) -> String {
    "x".repeat(PREFIX_BYTES) + end
}

#[test]
fn a_matched_rule_that_differs_fails() {
    let (found, message) = mismatches(group(
        "  s:\n    image|endswith: .exe\n  condition: s\n",
        &too_long(".exe"),
        "a",
    ));
    assert!(found.contains(&mismatch(Difference::Match {
        hog: true,
        evaluator: false,
    })));
    assert!(
        message.contains(
            "record rulec_wrong_record, rule wrong-id: \
             Hog matches it: true; the evaluator matches it: false"
        ),
        "{message}"
    );
}

#[test]
fn a_matched_field_the_evaluator_lacks_fails() {
    let (found, message) = mismatches(group(
        "  a:\n    image|endswith: .exe\n  b:\n    command_line: a\n  condition: a or b\n",
        &too_long(".exe"),
        "a",
    ));
    assert!(found.contains(&mismatch(Difference::MatchedFields {
        hog: vec!["command_line".to_owned(), "image".to_owned()],
        evaluator: vec!["command_line".to_owned()],
    })));
    // The rule itself matches on both sides.
    assert!(
        !found
            .iter()
            .any(|m| matches!(m.what, Difference::Match { .. }))
    );
    assert!(
        message.contains(r#"Hog matched the fields ["command_line", "image"]"#),
        "{message}"
    );
}

#[test]
fn a_field_value_that_differs_fails() {
    let value = too_long("y");
    let (found, message) = mismatches(group(
        "  s:\n    image|contains: none\n  condition: s\n",
        &value,
        "a",
    ));
    let bytes = |len: usize| FieldValue {
        data: Data::Bytes(value.as_bytes()[..len].to_vec()),
        original_len: value.len(),
    };
    assert_eq!(
        found,
        [mismatch(Difference::Values {
            field: "image".to_owned(),
            hog: vec![bytes(value.len())],
            evaluator: vec![bytes(PREFIX_BYTES)],
        })]
    );
    assert!(
        message.contains("field image is") && message.contains("(65536 of 65537 bytes)"),
        "{message}"
    );
}

#[test]
fn a_match_on_a_cut_value_fails() {
    let (found, message) = mismatches(group(
        "  s:\n    image|contains: xx\n  condition: s\n",
        &too_long("y"),
        "a",
    ));
    assert!(found.contains(&mismatch(Difference::Truncated)));
    assert!(
        message.contains("rests on a value that was cut"),
        "{message}"
    );
}

#[test]
fn a_dropped_rule_fails() {
    let mut event_id = group("  s:\n    event_id: 4688\n  condition: s\n", "a", "a");
    let text = &mut event_id.rules[0].text;
    *text = text.replace("process_create", "endpoint_windows_event_log");
    for (group, reason) in [
        (event_id, Reason::NoKind),
        (
            group("  s:\n    image|re: '(?=a)'\n  condition: s\n", "a", "a"),
            Reason::Regex,
        ),
    ] {
        let error = judge::cases(&[group]).unwrap_err();
        let message = error.to_string();
        let Error::Dropped(dropped) = error else {
            panic!("{message}");
        };
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].0, reason);
        assert!(message.contains("rule wrong-id"), "{message}");
    }
}
