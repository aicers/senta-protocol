//! The judging of records by the Hog matcher and by the endpoint evaluator,
//! and the comparison of the two.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use anyhow::{Context, anyhow};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rulec::{
    Rule, Source, SourceVersion,
    endpoint::{self, DroppedRule, Reason},
};
use senta_protocol::{
    auth::documents::RULE_PACK_FORMAT,
    rule_pack::{EndpointRule, EndpointRulePack, Op, Value},
    rules::Engine,
    telemetry::{
        Record,
        fields::{Data, Event, FieldValue, FieldView},
    },
};
use serde::{Deserialize, Serialize};

use crate::{
    giganto,
    inputs::{Group, RecordInput, RuleInput},
};

/// The prefix limit of every case, the 64 KiB senta evaluates with.
pub const PREFIX_BYTES: usize = 65_536;

/// What every case name starts with; no hand-authored case does.
pub const CASE_PREFIX: &str = "rulec_";

/// The version the rules' headers carry.
const SOURCE_VERSION: &str = "test-vectors";

/// The most bytes of one value a mismatch shows.
const SHOWN_BYTES: usize = 80;

/// One evaluation case, in the form of `tests/vectors/rule_evaluation.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Case {
    /// The unique name.
    pub name: String,
    /// What the case is made of.
    pub description: String,
    /// The record's bytes, in standard base64.
    pub record_cbor: String,
    /// The pack's bytes, in standard base64.
    pub pack_cbor: String,
    /// The length values are cut at.
    pub prefix_bytes: usize,
    /// The confirmed matches, by position in the pack.
    pub expected: Vec<Expected>,
}

/// One expected match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expected {
    /// The position of the rule in the pack.
    pub rule_index: usize,
    /// The sorted fields that prove the match.
    pub matched_fields: Vec<String>,
    /// Whether a matched field's value was cut.
    pub truncated: bool,
}

/// Why no cases were made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The endpoint target did not keep every rule.
    #[error("rulec dropped input rules:{}", lines(.0.iter().map(|(reason, rule)| {
        format!("rule {} ({}): {reason}", rule.source_rule_id, rule.kind)
    })))]
    Dropped(Vec<(Reason, DroppedRule)>),
    /// The two sides disagree.
    #[error("the Hog matcher and the endpoint evaluator disagree:{}", lines(.0))]
    Mismatch(Vec<Mismatch>),
    /// An input is not usable.
    #[error(transparent)]
    Input(#[from] anyhow::Error),
}

/// One disagreement on one record.
#[derive(Debug, PartialEq, Eq)]
pub struct Mismatch {
    /// The case the record is of.
    pub case: String,
    /// The rules concerned, by source id.
    pub rules: Vec<String>,
    /// What the sides disagree on.
    pub what: Difference,
}

/// What the two sides disagree on.
#[derive(Debug, PartialEq, Eq)]
pub enum Difference {
    /// Only one side matched the rule.
    Match {
        /// Whether the Hog matcher matched it.
        hog: bool,
        /// Whether the evaluator matched it.
        evaluator: bool,
    },
    /// The Hog matcher names a field the evaluator does not.
    MatchedFields {
        /// The fields of the Hog match.
        hog: Vec<String>,
        /// The fields of the evaluator's match.
        evaluator: Vec<String>,
    },
    /// A field a rule reads has other values.
    Values {
        /// The field.
        field: String,
        /// The values read from the giganto-client record.
        hog: Vec<FieldValue>,
        /// The values read from the senta record.
        evaluator: Vec<FieldValue>,
    },
    /// The evaluator's match rests on a value that was cut.
    Truncated,
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "record {}, rule {}: ", self.case, self.rules.join(", "))?;
        match &self.what {
            Difference::Match { hog, evaluator } => {
                write!(
                    f,
                    "Hog matches it: {hog}; the evaluator matches it: {evaluator}"
                )
            }
            Difference::MatchedFields { hog, evaluator } => write!(
                f,
                "Hog matched the fields {hog:?}, which are not all among the evaluator's {evaluator:?}"
            ),
            Difference::Values {
                field,
                hog,
                evaluator,
            } => write!(
                f,
                "field {field} is {} in the giganto-client record and {} in the senta record",
                show(hog),
                show(evaluator)
            ),
            Difference::Truncated => f.write_str("the match rests on a value that was cut"),
        }
    }
}

/// Lists items one to a line, each after a line break.
fn lines<T: fmt::Display>(items: impl IntoIterator<Item = T>) -> String {
    items
        .into_iter()
        .map(|item| format!("\n- {item}"))
        .collect()
}

/// Shows field values with their type, long ones shortened.
fn show(values: &[FieldValue]) -> String {
    let shown: Vec<_> = values
        .iter()
        .map(|value| match &value.data {
            Data::Integer(n) => format!("integer {n}"),
            Data::Ip(ip) => format!("address {ip}"),
            Data::Bytes(bytes) => {
                let head = bytes.get(..SHOWN_BYTES).unwrap_or(bytes);
                let mut text = format!("\"{}\"", head.escape_ascii());
                if head.len() < bytes.len() || value.truncated() {
                    text.push_str(&format!(
                        " ({} of {} bytes)",
                        bytes.len(),
                        value.original_len
                    ));
                }
                text
            }
        })
        .collect();
    format!("[{}]", shown.join(", "))
}

/// The rules of a group, compiled for both sides.
struct Judge {
    hog: rulec::CompiledRules,
    engine: Engine,
    pack_cbor: String,
    /// Every field a pack rule reads, with the rules that read it.
    fields: BTreeMap<String, BTreeSet<String>>,
}

/// Judges the records of every group and returns their cases in order.
///
/// # Errors
///
/// Returns [`Error::Dropped`] when the endpoint target drops a rule,
/// [`Error::Mismatch`] with every disagreement found, and [`Error::Input`]
/// when an input is not usable.
pub fn cases(groups: &[Group]) -> Result<Vec<Case>, Error> {
    let mut cases = Vec::new();
    let mut mismatches = Vec::new();
    for group in groups {
        let judge = Judge::new(&group.rules)?;
        for record in &group.records {
            let name = format!("{CASE_PREFIX}{}_{}", group.name, record.name);
            let description = describe(group, record);
            cases.push(judge.case(name, description, &record.record, &mut mismatches)?);
        }
    }
    if mismatches.is_empty() {
        Ok(cases)
    } else {
        Err(Error::Mismatch(mismatches))
    }
}

fn describe(group: &Group, record: &RecordInput) -> String {
    let names: Vec<_> = group.rules.iter().map(|rule| rule.name.as_str()).collect();
    format!(
        "Made with rulec from the rule{} {} and the {:?} record {} of kind {}. {}",
        if names.len() == 1 { "" } else { "s" },
        names.join(", "),
        record.record.header.os.family,
        record.name,
        record.record.kind,
        record.description
    )
}

/// The version the rules are converted as; only its display string reaches the
/// pack.
fn source_version() -> SourceVersion {
    SourceVersion {
        version: SOURCE_VERSION.to_owned(),
        release_name: None,
        order_key: rulec::OrderKey {
            date: jiff::civil::date(2026, 1, 1),
            number: None,
        },
        content_digest: String::new(),
    }
}

impl Judge {
    fn new(inputs: &[RuleInput]) -> Result<Self, Error> {
        let mut rules = Vec::new();
        for (input, read) in inputs.iter().zip(rulec::read_rules(
            inputs.iter().map(|rule| rule.text.as_str()),
        )) {
            let rule = read.with_context(|| format!("reading rule {}", input.name))?;
            let unknown = rulec::unknown_fields(&rule)
                .with_context(|| format!("rule {} has no field catalog", input.name))?;
            if !unknown.is_empty() {
                return Err(anyhow!(
                    "rule {} reads fields its kind does not have: {unknown:?}",
                    input.name
                )
                .into());
            }
            rules.push(rule);
        }
        let (endpoint_rules, summary) =
            endpoint::convert(Source::SigmaHq, &source_version(), &rules)
                .context("converting the rules")?;
        if !summary.dropped.is_empty() {
            return Err(Error::Dropped(
                summary
                    .dropped
                    .into_iter()
                    .flat_map(|(reason, rules)| rules.into_iter().map(move |rule| (reason, rule)))
                    .collect(),
            ));
        }
        let hog = rulec::compile(rules).context("compiling the rules for the Hog matcher")?;
        if !hog.stats().excluded().is_empty() {
            return Err(anyhow!(
                "the Hog matcher left out rules: {:?}",
                hog.stats().excluded()
            )
            .into());
        }
        let bytes = EndpointRulePack {
            format: RULE_PACK_FORMAT,
            sources: Vec::new(),
            rules: endpoint_rules,
        }
        .to_bytes()
        .context("encoding the pack")?;
        // The pack is judged as a reader of the case gets it.
        let pack = EndpointRulePack::from_bytes(&bytes).context("reading the pack back")?;
        let fields = fields_read(&pack.rules);
        Ok(Self {
            hog,
            engine: Engine::compile(pack).context("compiling the pack")?,
            pack_cbor: STANDARD.encode(bytes),
            fields,
        })
    }

    fn case(
        &self,
        name: String,
        description: String,
        record: &Record,
        mismatches: &mut Vec<Mismatch>,
    ) -> Result<Case, Error> {
        let context = || format!("record {name}");
        let bytes = record.to_bytes().with_context(context)?;
        let record = Record::from_bytes(&bytes).with_context(context)?;
        let stored = giganto::convert(&record).with_context(context)?;
        let view = FieldView::new(&record, PREFIX_BYTES).with_context(context)?;
        let mut differ = |rules: Vec<String>, what| {
            mismatches.push(Mismatch {
                case: name.clone(),
                rules,
                what,
            });
        };

        for (field, rules) in &self.fields {
            let hog: Vec<_> = stored.field(field).into_iter().map(field_value).collect();
            let evaluator = view.values(field);
            if hog != evaluator {
                differ(
                    rules.iter().cloned().collect(),
                    Difference::Values {
                        field: field.clone(),
                        hog,
                        evaluator: evaluator.to_vec(),
                    },
                );
            }
        }

        let hog: BTreeMap<usize, Vec<String>> = self
            .hog
            .matcher()
            .matches(stored.as_ref(), &[])
            .with_context(context)?
            .iter()
            .map(|found| {
                let index = self.index(found.rule(), record.kind)?;
                let fields = found.fields().iter().map(|&f| f.to_owned()).collect();
                anyhow::Ok((index, fields))
            })
            .collect::<anyhow::Result<_>>()
            .with_context(context)?;
        let evaluator: BTreeMap<usize, _> = self
            .engine
            .evaluate(&view, None)
            .with_context(context)?
            .into_iter()
            .map(|found| (found.rule_index, found))
            .collect();

        let mut expected = Vec::new();
        for (index, rule) in self.engine.pack().rules.iter().enumerate() {
            let id = || vec![rule.header.source_rule_id.clone()];
            match (hog.get(&index), evaluator.get(&index)) {
                (None, None) => {}
                (Some(fields), Some(found)) => {
                    if !fields.iter().all(|f| found.matched_fields.contains(f)) {
                        differ(
                            id(),
                            Difference::MatchedFields {
                                hog: fields.clone(),
                                evaluator: found.matched_fields.clone(),
                            },
                        );
                    }
                    if found.truncated {
                        differ(id(), Difference::Truncated);
                    }
                    expected.push(Expected {
                        rule_index: index,
                        matched_fields: found.matched_fields.clone(),
                        truncated: false,
                    });
                }
                (hog, evaluator) => differ(
                    id(),
                    Difference::Match {
                        hog: hog.is_some(),
                        evaluator: evaluator.is_some(),
                    },
                ),
            }
        }
        Ok(Case {
            name,
            description,
            record_cbor: STANDARD.encode(bytes),
            pack_cbor: self.pack_cbor.clone(),
            prefix_bytes: PREFIX_BYTES,
            expected,
        })
    }

    /// Returns the position in the pack of the rule a Hog match is of. The
    /// rules of one id are told apart by kind, which is the record's.
    fn index(&self, rule: &Rule, kind: u16) -> anyhow::Result<usize> {
        self.engine
            .pack()
            .rules
            .iter()
            .position(|r| r.header.source_rule_id == rule.source_rule_id() && r.kind == kind)
            .with_context(|| format!("no pack rule {} of kind {kind}", rule.source_rule_id()))
    }
}

/// Returns every field the rules read, `fieldref` targets included, with the
/// ids of the rules that read it.
fn fields_read(rules: &[EndpointRule]) -> BTreeMap<String, BTreeSet<String>> {
    let mut fields: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for rule in rules {
        for predicate in rule.detection.selections.values().flatten().flatten() {
            let targets = predicate.values.iter().filter_map(|value| match value {
                Value::Text(name) if predicate.op == Op::Fieldref => Some(name),
                _ => None,
            });
            for field in targets.chain([&predicate.field]) {
                fields
                    .entry(field.clone())
                    .or_default()
                    .insert(rule.header.source_rule_id.clone());
            }
        }
    }
    fields
}

/// Returns a value rulec read in the form the field view gives, uncut.
fn field_value(value: rulec::FieldValue<'_>) -> FieldValue {
    let data = match value {
        rulec::FieldValue::Bytes(bytes) => Data::Bytes(bytes.into_owned()),
        rulec::FieldValue::Addr(ip) => Data::Ip(ip),
        rulec::FieldValue::Int(n) => Data::Integer(n),
    };
    let original_len = data.bytes().len();
    FieldValue { data, original_len }
}
