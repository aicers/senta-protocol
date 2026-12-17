//! Deterministically encoded endpoint rule packs, independent of matching libraries.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::auth::documents::{
    MAX_RULE_COUNT, MAX_RULE_PACK_BYTES, RULE_PACK_FORMAT, RulePackSource, RuleSource,
};
use crate::connection::cbor;
use crate::telemetry::verdict::RuleHeader;

/// Maximum conditions across all selections of one rule.
pub const MAX_CONDITIONS: usize = 256;
/// Maximum bytes in one comparison value and minimum truncated input prefix.
pub const MAX_VALUE_BYTES: usize = 4096;
/// Maximum bytes in one regular expression.
pub const MAX_REGEX_BYTES: usize = 1024;
/// Maximum expression nesting, bounding validation and evaluation stacks.
pub const MAX_EXPRESSION_DEPTH: usize = 64;

/// A closed endpoint operating-system tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleOs {
    /// Windows.
    Windows,
    /// Linux.
    Linux,
}
/// ASCII case comparison policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Case {
    /// Exact bytes.
    Sensitive,
    /// ASCII letters only.
    Insensitive,
}
/// A comparison operation.
///
/// Equals, neq, contains, startswith and endswith take one or more text values;
/// regex takes one or more text patterns; cidr takes one or more valid IP/prefix
/// strings. Numeric comparisons and len_* take one or more i64 integers (lengths
/// must be nonnegative). Fieldref takes one or more nonempty field names.
/// Exists takes exactly one boolean; never takes no values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// The `Equals` comparison.
    Equals,
    /// The `Neq` comparison.
    Neq,
    /// The `Contains` comparison.
    Contains,
    /// The `Startswith` comparison.
    Startswith,
    /// The `Endswith` comparison.
    Endswith,
    /// The `Regex` comparison.
    Regex,
    /// The `Cidr` comparison.
    Cidr,
    /// The `Lt` comparison.
    Lt,
    /// The `Le` comparison.
    Le,
    /// The `Gt` comparison.
    Gt,
    /// The `Ge` comparison.
    Ge,
    /// The `LenEq` comparison.
    LenEq,
    /// The `LenLt` comparison.
    LenLt,
    /// The `LenLe` comparison.
    LenLe,
    /// The `LenGt` comparison.
    LenGt,
    /// The `LenGe` comparison.
    LenGe,
    /// The `Fieldref` comparison.
    Fieldref,
    /// The `Exists` comparison.
    Exists,
    /// The `Never` comparison.
    Never,
}
/// A typed comparison operand, encoded as a CBOR scalar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Value {
    /// UTF-8 bytes for string operations.
    Text(String),
    /// Signed numeric operand.
    Integer(i64),
    /// Field existence.
    Bool(bool),
}
/// One predicate over a Giganto field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Predicate {
    /// Giganto field name.
    pub field: String,
    /// Comparison operation.
    pub op: Op,
    /// Operands, following [`Op`]'s contract.
    pub values: Vec<Value>,
    /// ASCII case policy.
    pub case: Case,
    /// Whether a regex needs bytes after its match to establish truth.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_bool"
    )]
    pub right_context: Option<bool>,
}
/// A selection: OR of groups, each an AND of predicates.
pub type Selection = Vec<Vec<Predicate>>;
/// A condition AST; wildcard expansion belongs to the converter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expression {
    /// Named selection.
    Selection(String),
    /// Conjunction.
    And(Vec<Expression>),
    /// Disjunction.
    Or(Vec<Expression>),
    /// Negation.
    Not(Box<Expression>),
    /// Explicit disjunction of selection names.
    OneOf(Vec<String>),
    /// Explicit conjunction of selection names.
    AllOf(Vec<String>),
}
/// Named selections and their expression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Detection {
    /// Selections in byte-sorted name order.
    pub selections: BTreeMap<String, Selection>,
    /// Boolean expression.
    pub condition: Expression,
}
/// One endpoint rule, using the shared verdict metadata unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointRule {
    /// Shared metadata.
    pub header: RuleHeader,
    /// Applicable OS.
    pub os: RuleOs,
    /// Applicable telemetry kind.
    pub kind: u16,
    /// Detection logic.
    pub detection: Detection,
}
/// An unsigned CBOR endpoint pack; member order is declaration order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointRulePack {
    /// Format version, currently 1.
    pub format: u64,
    /// Source provenance.
    pub sources: Vec<RulePackSource>,
    /// Strictly increasing (source, source_rule_id, kind) order.
    pub rules: Vec<EndpointRule>,
}
/// A pack validation or encoding failure with rule context where available.
#[derive(Debug, thiserror::Error)]
pub struct PackError {
    /// Zero-based rule index, or none for envelope errors.
    pub rule: Option<usize>,
    /// Failed constraint.
    pub reason: String,
}
impl std::fmt::Display for PackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.rule {
            Some(rule) => write!(f, "endpoint pack rule {rule}: {}", self.reason),
            None => write!(f, "endpoint pack: {}", self.reason),
        }
    }
}
impl PackError {
    pub(crate) fn new(rule: Option<usize>, reason: impl Into<String>) -> Self {
        Self {
            rule,
            reason: reason.into(),
        }
    }
}
impl EndpointRulePack {
    /// Reads and validates a bounded CBOR pack.
    /// # Errors
    /// Rejects oversized bytes before decoding, invalid CBOR and contract violations.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PackError> {
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_RULE_PACK_BYTES {
            return Err(PackError::new(None, "MAX_RULE_PACK_BYTES exceeded"));
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Envelope {
            format: u64,
            sources: Vec<RulePackSource>,
            rules: Vec<ciborium::Value>,
        }
        let envelope: Envelope =
            cbor::from_slice(bytes).map_err(|e| PackError::new(None, e.to_string()))?;
        if envelope.format != RULE_PACK_FORMAT {
            return Err(PackError::new(None, "unsupported format"));
        }
        if u64::try_from(envelope.rules.len()).unwrap_or(u64::MAX) > MAX_RULE_COUNT {
            return Err(PackError::new(None, "MAX_RULE_COUNT exceeded"));
        }
        let rules = envelope
            .rules
            .into_iter()
            .enumerate()
            .map(|(index, value)| {
                let bytes =
                    cbor::to_vec(&value).map_err(|e| PackError::new(Some(index), e.to_string()))?;
                cbor::from_slice(&bytes).map_err(|e| PackError::new(Some(index), e.to_string()))
            })
            .collect::<Result<_, _>>()?;
        let pack = Self {
            format: envelope.format,
            sources: envelope.sources,
            rules,
        };
        pack.validate()?;
        Ok(pack)
    }
    /// Encodes a validated pack with fixed map ordering.
    /// # Errors
    /// Rejects invalid packs and encoded bytes exceeding MAX_RULE_PACK_BYTES.
    pub fn to_bytes(&self) -> Result<Vec<u8>, PackError> {
        self.validate()?;
        let bytes = cbor::to_vec(self).map_err(|e| PackError::new(None, e.to_string()))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_RULE_PACK_BYTES {
            return Err(PackError::new(None, "MAX_RULE_PACK_BYTES exceeded"));
        }
        Ok(bytes)
    }
    /// Checks all structural and operand constraints without compiling patterns.
    ///
    /// Selections, groups, Boolean argument lists and field names must be nonempty;
    /// expression depth must not exceed [`MAX_EXPRESSION_DEPTH`].
    /// # Errors
    /// Returns the rule index and failed constraint.
    pub fn validate(&self) -> Result<(), PackError> {
        if self.format != RULE_PACK_FORMAT {
            return Err(PackError::new(None, "unsupported format"));
        }
        if u64::try_from(self.rules.len()).unwrap_or(u64::MAX) > MAX_RULE_COUNT {
            return Err(PackError::new(None, "MAX_RULE_COUNT exceeded"));
        }
        let mut previous = None;
        for (index, rule) in self.rules.iter().enumerate() {
            let fail = |reason| PackError::new(Some(index), reason);
            let key = (&rule.header.source, &rule.header.source_rule_id, rule.kind);
            if previous.is_some_and(|p| p >= key) {
                return Err(fail("rules not strictly ordered"));
            }
            previous = Some(key);
            if RuleSource::deserialize(
                serde::de::value::StrDeserializer::<serde::de::value::Error>::new(
                    &rule.header.source,
                ),
            )
            .is_err()
            {
                return Err(fail("unknown source"));
            }
            if !crate::telemetry::fields::supported_kind(rule.kind) {
                return Err(fail("unsupported kind"));
            }
            if rule.detection.selections.is_empty()
                || rule
                    .detection
                    .selections
                    .values()
                    .any(|groups| groups.is_empty() || groups.iter().any(Vec::is_empty))
            {
                return Err(fail("empty selection or group"));
            }
            let count: usize = rule
                .detection
                .selections
                .values()
                .flatten()
                .map(Vec::len)
                .sum();
            if count > MAX_CONDITIONS {
                return Err(fail("MAX_CONDITIONS exceeded"));
            }
            for p in rule.detection.selections.values().flatten().flatten() {
                validate_predicate(p).map_err(|e| PackError::new(Some(index), e))?;
            }
            validate_expression(&rule.detection.condition, &rule.detection.selections, 0)
                .map_err(|e| PackError::new(Some(index), e))?;
        }
        Ok(())
    }
}
fn validate_expression(
    e: &Expression,
    selections: &BTreeMap<String, Selection>,
    depth: usize,
) -> Result<(), &'static str> {
    if depth > MAX_EXPRESSION_DEPTH {
        return Err("MAX_EXPRESSION_DEPTH exceeded");
    }
    match e {
        Expression::Selection(s) => {
            if !selections.contains_key(s) {
                return Err("unknown selection");
            }
        }
        Expression::OneOf(ss) | Expression::AllOf(ss) => {
            if ss.is_empty() {
                return Err("empty expression");
            }
            for s in ss {
                if !selections.contains_key(s) {
                    return Err("unknown selection");
                }
            }
        }
        Expression::And(es) | Expression::Or(es) => {
            if es.is_empty() {
                return Err("empty expression");
            }
            for e in es {
                validate_expression(e, selections, depth + 1)?;
            }
        }
        Expression::Not(e) => validate_expression(e, selections, depth + 1)?,
    }
    Ok(())
}
fn validate_predicate(p: &Predicate) -> Result<(), &'static str> {
    if p.field.is_empty() {
        return Err("empty field");
    }
    if p.right_context.is_some() && p.op != Op::Regex {
        return Err("right_context requires regex");
    }
    if p.op == Op::Never {
        return if p.values.is_empty() {
            Ok(())
        } else {
            Err("never requires no values")
        };
    }
    if p.values.is_empty() {
        return Err("empty values");
    }
    if p.op == Op::Exists && p.values.len() != 1 {
        return Err("exists requires one boolean");
    }
    for v in &p.values {
        if let Value::Text(s) = v {
            if s.len() > MAX_VALUE_BYTES {
                return Err("MAX_VALUE_BYTES exceeded");
            }
            if p.op == Op::Regex && s.len() > MAX_REGEX_BYTES {
                return Err("MAX_REGEX_BYTES exceeded");
            }
        }
        let valid = match p.op {
            Op::Exists => matches!(v, Value::Bool(_)),
            Op::Lt | Op::Le | Op::Gt | Op::Ge => matches!(v, Value::Integer(_)),
            Op::LenEq | Op::LenLt | Op::LenLe | Op::LenGt | Op::LenGe => {
                matches!(v, Value::Integer(n) if *n >= 0)
            }
            Op::Cidr => matches!(v, Value::Text(s) if parse_cidr(s).is_some()),
            Op::Fieldref => matches!(v, Value::Text(s) if !s.is_empty()),
            _ => matches!(v, Value::Text(_)),
        };
        if !valid {
            return Err("operand type does not match op");
        }
    }
    Ok(())
}
pub(crate) fn parse_cidr(s: &str) -> Option<(std::net::IpAddr, u8)> {
    let (ip, bits) = s.split_once('/')?;
    let ip: std::net::IpAddr = ip.parse().ok()?;
    let bits: u8 = bits.parse().ok()?;
    (bits <= if ip.is_ipv4() { 32 } else { 128 }).then_some((ip, bits))
}

fn present_bool<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(d).map(Some)
}
