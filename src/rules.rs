//! Byte-oriented endpoint evaluation with conservative truncation semantics.
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    time::Instant,
};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::bytes::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

use crate::{
    host::OsFamily,
    rule_pack::{
        Case, EndpointRulePack, Expression, Op, PackError, Predicate, RuleOs, Value, parse_cidr,
    },
    telemetry::fields::{Event, FieldValue, MIN_PREFIX_BYTES},
};

/// Regex NFA compilation size limit (32 MiB).
pub const REGEX_SIZE_LIMIT: usize = 32 * 1024 * 1024;
/// Regex DFA cache limit (16 MiB).
pub const REGEX_DFA_SIZE_LIMIT: usize = 16 * 1024 * 1024;
/// An evaluation failure; no partial results are returned.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EvaluationError {
    /// The record deadline expired.
    #[error("record evaluation deadline exceeded")]
    Deadline,
    /// A caller violated the prefix/original-length contract.
    #[error("invalid input field {0}: inconsistent or too short prefix")]
    Input(String),
}
/// One confirmed match with sorted, unique evidence fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    /// Position of the rule in the pack.
    pub rule_index: usize,
    /// Fields proving truth, or all fields when the proof is empty.
    pub matched_fields: Vec<String>,
    /// Whether any value in a matched field was truncated.
    pub truncated: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Truth {
    False,
    Unknown,
    True,
}
impl Truth {
    fn not(self) -> Self {
        match self {
            Self::False => Self::True,
            Self::True => Self::False,
            Self::Unknown => Self::Unknown,
        }
    }
    fn and(self, b: Self) -> Self {
        if self == Self::False || b == Self::False {
            Self::False
        } else if self == Self::Unknown || b == Self::Unknown {
            Self::Unknown
        } else {
            Self::True
        }
    }
    fn or(self, b: Self) -> Self {
        self.not().and(b.not()).not()
    }
}
#[derive(Clone)]
struct Proof {
    truth: Truth,
    fields: BTreeSet<String>,
}
fn combine(
    items: Vec<Proof>,
    and: bool,
    deadline: Option<Instant>,
) -> Result<Proof, EvaluationError> {
    let mut truth = if and { Truth::True } else { Truth::False };
    for p in &items {
        check(deadline)?;
        truth = if and {
            truth.and(p.truth)
        } else {
            truth.or(p.truth)
        };
    }
    let mut fields = BTreeSet::new();
    for p in items {
        check(deadline)?;
        if p.truth == truth {
            for field in p.fields {
                check(deadline)?;
                fields.insert(field);
            }
        }
    }
    Ok(Proof { truth, fields })
}
struct Scanned {
    literals: Vec<[[bool; 4]; 2]>,
    regexes: Vec<(bool, bool)>,
}
type ScanCache = BTreeMap<(String, usize), Scanned>;
struct Search {
    literals: Vec<String>,
    ac: Option<AhoCorasick>,
    patterns: Vec<(String, Case)>,
    set: Option<RegexSet>,
    regexes: Vec<Regex>,
}
/// A compiled, immutable pack indexed by kind and field.
pub struct Engine {
    pack: EndpointRulePack,
    kinds: BTreeMap<u16, Vec<usize>>,
    searches: BTreeMap<(u16, String), Search>,
    memory: usize,
    fields: BTreeSet<String>,
}
impl Engine {
    /// Validates and compiles every pattern, failing the entire pack on error.
    /// # Errors
    /// Returns validation errors or a pattern compilation error naming its rule.
    pub fn compile(pack: EndpointRulePack) -> Result<Self, PackError> {
        pack.validate()?;
        let mut fields = BTreeSet::new();
        let mut kinds: BTreeMap<u16, Vec<usize>> = BTreeMap::new();
        let mut searches: BTreeMap<(u16, String), Search> = BTreeMap::new();
        let mut owners = BTreeMap::new();
        for (i, r) in pack.rules.iter().enumerate() {
            kinds.entry(r.kind).or_default().push(i);
            for p in r.detection.selections.values().flatten().flatten() {
                fields.insert(p.field.clone());
                if p.op == Op::Fieldref {
                    for v in &p.values {
                        if let Value::Text(s) = v {
                            fields.insert(s.clone());
                        }
                    }
                }
                let key = (r.kind, p.field.clone());

                let s = searches.entry(key).or_insert_with(|| Search {
                    literals: Vec::new(),
                    ac: None,
                    patterns: Vec::new(),
                    set: None,
                    regexes: Vec::new(),
                });
                for v in &p.values {
                    let Value::Text(v) = v else { continue };
                    if p.op == Op::Regex {
                        owners.insert((r.kind, p.field.clone()), i);
                        if enables_unicode(v) {
                            return Err(PackError::new(Some(i), "regex must not enable Unicode"));
                        }
                        let regex = RegexBuilder::new(v)
                            .unicode(false)
                            .case_insensitive(p.case == Case::Insensitive)
                            .size_limit(REGEX_SIZE_LIMIT)
                            .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                            .build()
                            .map_err(|e| PackError::new(Some(i), format!("regex {v:?}: {e}")))?;
                        if !s.patterns.contains(&(v.clone(), p.case)) {
                            s.patterns.push((v.clone(), p.case));
                            s.regexes.push(regex);
                        }
                    } else if matches!(
                        p.op,
                        Op::Equals | Op::Neq | Op::Contains | Op::Startswith | Op::Endswith
                    ) && !s.literals.contains(v)
                    {
                        s.literals.push(v.clone());
                    }
                }
            }
        }
        let mut memory = pack.to_bytes()?.len() + std::mem::size_of::<Self>();
        for (key, s) in &mut searches {
            let owner = owners.get(key).copied();
            if !s.literals.is_empty() {
                let ac = AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(&s.literals)
                    .map_err(|e| PackError::new(owner, e.to_string()))?;
                memory += ac.memory_usage();
                s.ac = Some(ac);
            }
            if !s.patterns.is_empty() {
                let patterns: Vec<_> = s
                    .patterns
                    .iter()
                    .map(|(s, c)| {
                        format!("(?{}){s}", if *c == Case::Insensitive { "i" } else { "-i" })
                    })
                    .collect();
                s.set = Some(
                    RegexSetBuilder::new(&patterns)
                        .unicode(false)
                        .size_limit(REGEX_SIZE_LIMIT)
                        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                        .build()
                        .map_err(|e| {
                            PackError::new(owner, format!("field {} regex set: {e}", key.1))
                        })?,
                );
                // Regex exposes no allocation counter. Approximate compiled instructions
                // and cached transitions from pattern complexity, capped by configured limits.
                memory += patterns
                    .iter()
                    .map(|p| (p.len() * 256 + 4096).min(REGEX_SIZE_LIMIT + REGEX_DFA_SIZE_LIMIT))
                    .sum::<usize>()
                    * 2;
            }
        }
        Ok(Self {
            pack,
            kinds,
            searches,
            memory,
            fields,
        })
    }
    /// Returns an approximate memory footprint; regex allocations are estimated from patterns.
    #[must_use]
    pub fn estimated_memory_bytes(&self) -> usize {
        self.memory
    }
    /// Returns the validated pack used by this engine.
    #[must_use]
    pub fn pack(&self) -> &EndpointRulePack {
        &self.pack
    }
    /// Evaluates a record atomically against the matching kind and OS.
    /// # Errors
    /// Returns an input error for invalid lengths or Deadline without partial matches.
    pub fn evaluate(
        &self,
        event: &impl Event,
        deadline: Option<Instant>,
    ) -> Result<Vec<Match>, EvaluationError> {
        check(deadline)?;
        let mut names = BTreeSet::new();
        for name in event.field_names() {
            check(deadline)?;
            names.insert(name.to_owned());
        }
        // Also validate every field the engine reads, even if an implementation omits its name.
        for field in &self.fields {
            check(deadline)?;
            names.insert(field.clone());
        }
        for name in names {
            for v in event.values(&name) {
                check(deadline)?;
                let len = v.data.bytes().len();
                if v.original_len < len || (v.original_len > len && len < MIN_PREFIX_BYTES) {
                    return Err(EvaluationError::Input(name));
                }
            }
        }
        let os = match event.os() {
            OsFamily::Windows => RuleOs::Windows,
            OsFamily::Linux => RuleOs::Linux,
            _ => return Ok(Vec::new()),
        };
        let mut matches = Vec::new();
        let mut cache = ScanCache::new();
        for &i in self.kinds.get(&event.kind()).into_iter().flatten() {
            check(deadline)?;
            let r = self
                .pack
                .rules
                .get(i)
                .expect("kind index is constructed from pack positions");
            if r.os != os {
                continue;
            }
            let mut selections = BTreeMap::new();
            let mut all_fields = BTreeSet::new();
            for (name, groups) in &r.detection.selections {
                let mut proofs = Vec::new();
                for group in groups {
                    let mut predicates = Vec::new();
                    for p in group {
                        check(deadline)?;
                        all_fields.insert(p.field.clone());
                        if p.op == Op::Fieldref {
                            for v in &p.values {
                                if let Value::Text(s) = v {
                                    all_fields.insert(s.clone());
                                }
                            }
                        }
                        let truth = self.predicate(event, p, deadline, &mut cache)?;
                        let mut fields = BTreeSet::new();
                        if truth == Truth::True {
                            fields.insert(p.field.clone());
                            if p.op == Op::Fieldref {
                                for v in &p.values {
                                    if let Value::Text(s) = v {
                                        fields.insert(s.clone());
                                    }
                                }
                            }
                        }
                        predicates.push(Proof { truth, fields });
                    }
                    proofs.push(combine(predicates, true, deadline)?);
                }
                selections.insert(name, combine(proofs, false, deadline)?);
            }
            let proof = expression(&r.detection.condition, &selections, deadline)?;
            if proof.truth == Truth::True {
                let fields = if proof.fields.is_empty() {
                    all_fields
                } else {
                    proof.fields
                };
                let mut truncated = false;
                for field in &fields {
                    for value in event.values(field) {
                        check(deadline)?;
                        truncated |= value.truncated();
                    }
                }
                matches.push(Match {
                    rule_index: i,
                    matched_fields: fields.into_iter().collect(),
                    truncated,
                });
            }
        }
        check(deadline)?;
        Ok(matches)
    }
    fn predicate(
        &self,
        event: &impl Event,
        p: &Predicate,
        deadline: Option<Instant>,
        cache: &mut ScanCache,
    ) -> Result<Truth, EvaluationError> {
        let values = event.values(&p.field);
        if p.op == Op::Never {
            return Ok(Truth::False);
        }
        if p.op == Op::Exists {
            return Ok(truth(
                matches!(p.values.first(), Some(Value::Bool(b)) if *b != values.is_empty()),
            ));
        }
        let mut result = Truth::False;
        for (index, a) in values.iter().enumerate() {
            let key = (p.field.clone(), index);
            if matches!(
                p.op,
                Op::Equals | Op::Neq | Op::Contains | Op::Startswith | Op::Endswith | Op::Regex
            ) && !cache.contains_key(&key)
            {
                let search = self
                    .searches
                    .get(&(event.kind(), p.field.clone()))
                    .expect("field search compiled from predicates");
                cache.insert(key.clone(), search.scan(a, deadline)?);
            }
            let mut value_result = if p.op == Op::Neq {
                Truth::True
            } else {
                Truth::False
            };
            for b in &p.values {
                check(deadline)?;
                let pair = self.pair(event, p, a, b, deadline, cache.get(&key))?;
                value_result = if p.op == Op::Neq {
                    value_result.and(pair.not())
                } else {
                    value_result.or(pair)
                };
            }
            result = result.or(value_result);
        }
        Ok(result)
    }
    fn pair(
        &self,
        event: &impl Event,
        p: &Predicate,
        a: &FieldValue,
        b: &Value,
        deadline: Option<Instant>,
        scanned: Option<&Scanned>,
    ) -> Result<Truth, EvaluationError> {
        let bytes = a.data.bytes();
        let truncated = a.truncated();
        if matches!(
            p.op,
            Op::LenEq | Op::LenLt | Op::LenLe | Op::LenGt | Op::LenGe
        ) {
            return Ok(truth(
                matches!(b, Value::Integer(n) if compare(p.op, i128::try_from(a.original_len).unwrap_or(i128::MAX), i128::from(*n))),
            ));
        }
        if p.op == Op::Fieldref {
            let Value::Text(field) = b else {
                return Ok(Truth::False);
            };
            let mut t = Truth::False;
            for other in event.values(field) {
                check(deadline)?;
                t = t.or(if truncated || other.truncated() {
                    Truth::Unknown
                } else {
                    truth(equal(&bytes, &other.data.bytes(), p.case))
                });
            }
            return Ok(t);
        }
        if truncated && matches!(p.op, Op::Equals | Op::Neq) {
            return Ok(Truth::False);
        }
        if truncated && !matches!(p.op, Op::Contains | Op::Startswith | Op::Regex) {
            return Ok(Truth::Unknown);
        }
        let matched = match (p.op, b) {
            (
                Op::Equals | Op::Neq | Op::Contains | Op::Startswith | Op::Endswith,
                Value::Text(s),
            ) => {
                let search = self
                    .searches
                    .get(&(event.kind(), p.field.clone()))
                    .expect("predicates have a compiled field search");
                let index = search
                    .literals
                    .iter()
                    .position(|v| v == s)
                    .expect("literal compiled from operand");
                let case_index = usize::from(p.case == Case::Insensitive);
                let op_index = match p.op {
                    Op::Startswith => 1,
                    Op::Endswith => 2,
                    Op::Equals | Op::Neq => 3,
                    _ => 0,
                };
                scanned
                    .and_then(|s| s.literals.get(index))
                    .is_some_and(|flags| {
                        flags
                            .get(case_index)
                            .and_then(|f| f.get(op_index))
                            .copied()
                            .unwrap_or(false)
                    })
            }
            (Op::Regex, Value::Text(s)) => {
                let search = self
                    .searches
                    .get(&(event.kind(), p.field.clone()))
                    .expect("regex field compiled");
                let index = search
                    .patterns
                    .iter()
                    .position(|(pattern, case)| pattern == s && *case == p.case)
                    .expect("regex compiled from operand");
                scanned
                    .and_then(|s| s.regexes.get(index))
                    .is_some_and(|&(matched, before_end)| {
                        if truncated && p.right_context == Some(true) {
                            before_end
                        } else {
                            matched
                        }
                    })
            }
            (Op::Cidr, Value::Text(s)) => std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .zip(parse_cidr(s))
                .is_some_and(|(ip, (network, bits))| cidr(ip, network, bits)),
            (Op::Lt | Op::Le | Op::Gt | Op::Ge, Value::Integer(n)) => std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
                .is_some_and(|a| compare(p.op, i128::from(a), i128::from(*n))),
            _ => false,
        };
        Ok(if matched {
            Truth::True
        } else if truncated {
            Truth::Unknown
        } else {
            Truth::False
        })
    }
}
fn check(deadline: Option<Instant>) -> Result<(), EvaluationError> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        Err(EvaluationError::Deadline)
    } else {
        Ok(())
    }
}
fn truth(b: bool) -> Truth {
    if b { Truth::True } else { Truth::False }
}
fn equal(a: &[u8], b: &[u8], case: Case) -> bool {
    if case == Case::Insensitive {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}
fn compare(op: Op, a: i128, b: i128) -> bool {
    match op {
        Op::LenEq => a == b,
        Op::Lt | Op::LenLt => a < b,
        Op::Le | Op::LenLe => a <= b,
        Op::Gt | Op::LenGt => a > b,
        Op::Ge | Op::LenGe => a >= b,
        _ => false,
    }
}
fn cidr(ip: IpAddr, network: IpAddr, bits: u8) -> bool {
    match (ip, network) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            bits == 0 || (u32::from(a) >> (32 - bits)) == (u32::from(b) >> (32 - bits))
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            bits == 0 || (u128::from(a) >> (128 - bits)) == (u128::from(b) >> (128 - bits))
        }
        _ => false,
    }
}
fn expression(
    e: &Expression,
    selections: &BTreeMap<&String, Proof>,
    deadline: Option<Instant>,
) -> Result<Proof, EvaluationError> {
    check(deadline)?;
    Ok(match e {
        Expression::Selection(s) => selections
            .get(s)
            .expect("selection references validated before compilation")
            .clone(),
        Expression::Not(e) => {
            let mut p = expression(e, selections, deadline)?;
            p.truth = p.truth.not();
            p
        }
        Expression::And(es) | Expression::Or(es) => {
            let proofs: Result<Vec<_>, _> = es
                .iter()
                .map(|e| expression(e, selections, deadline))
                .collect();
            combine(proofs?, matches!(e, Expression::And(_)), deadline)?
        }
        Expression::OneOf(ss) | Expression::AllOf(ss) => {
            let mut proofs = Vec::new();
            for s in ss {
                check(deadline)?;
                proofs.push(
                    selections
                        .get(s)
                        .expect("selection references validated before compilation")
                        .clone(),
                );
            }
            combine(proofs, matches!(e, Expression::AllOf(_)), deadline)?
        }
    })
}
impl Search {
    fn scan(
        &self,
        value: &FieldValue,
        deadline: Option<Instant>,
    ) -> Result<Scanned, EvaluationError> {
        let bytes = value.data.bytes();
        let mut literals = vec![[[false; 4]; 2]; self.literals.len()];
        if let Some(ac) = &self.ac {
            for m in ac.find_overlapping_iter(&bytes) {
                check(deadline)?;
                if let (Some(pattern), Some(flags)) = (
                    self.literals.get(m.pattern().as_usize()),
                    literals.get_mut(m.pattern().as_usize()),
                ) {
                    let sensitive = bytes.get(m.start()..m.end()) == Some(pattern.as_bytes());
                    for (i, flags) in flags.iter_mut().enumerate() {
                        if i == 1 || sensitive {
                            flags[0] = true;
                            flags[1] |= m.start() == 0;
                            flags[2] |= m.end() == bytes.len();
                            flags[3] |= m.start() == 0 && m.end() == bytes.len();
                        }
                    }
                }
            }
            check(deadline)?;
        }
        let mut regexes = vec![(false, false); self.patterns.len()];
        if let Some(set) = &self.set {
            let hits = set.matches(&bytes);
            check(deadline)?;
            for index in hits.iter() {
                if let Some(flags) = regexes.get_mut(index) {
                    flags.0 = true;
                    if value.truncated() {
                        // Any match ending before the cutoff proves truth, even
                        // when a greedy preferred match consumes the whole prefix.
                        flags.1 = self.regexes.get(index).is_some_and(|r| {
                            r.shortest_match(&bytes)
                                .is_some_and(|end| end < bytes.len())
                        });
                        check(deadline)?;
                    }
                }
            }
        }
        Ok(Scanned { literals, regexes })
    }
}
#[derive(PartialEq)]
enum ClassState {
    Initial,
    Negated,
    Body,
}
// Recognize flag groups rather than rejecting escaped text or character classes.
fn enables_unicode(pattern: &str) -> bool {
    let mut chars = pattern.chars().peekable();
    let mut extended = false;
    let mut stack = Vec::new();
    let mut classes = Vec::<ClassState>::new();
    while let Some(c) = next_regex_char(&mut chars, extended) {
        if let Some(state) = classes.last_mut() {
            match c {
                '\\' => {
                    chars.next();
                    *state = ClassState::Body;
                }
                '[' => {
                    *state = ClassState::Body;
                    classes.push(ClassState::Initial);
                }
                ']' if *state != ClassState::Body => *state = ClassState::Body,
                ']' => {
                    classes.pop();
                }
                '^' if *state == ClassState::Initial => *state = ClassState::Negated,
                _ => *state = ClassState::Body,
            }
            continue;
        }
        match c {
            '\\' => {
                chars.next();
            }
            '[' => classes.push(ClassState::Initial),
            ')' => {
                extended = stack.pop().unwrap_or(false);
            }
            '(' => {
                let previous = extended;
                let mut probe = chars.clone();
                if next_regex_char(&mut probe, extended) != Some('?') {
                    stack.push(previous);
                    continue;
                }
                chars = probe;
                let mut enabled = true;
                loop {
                    match next_regex_char(&mut chars, extended) {
                        Some('-') => enabled = false,
                        Some('u') if enabled => return true,
                        Some('x') => extended = enabled,
                        Some(c) if "imsRUu".contains(c) => {}
                        Some(')') => break,
                        Some(':') => {
                            stack.push(previous);
                            break;
                        }
                        _ => {
                            stack.push(previous);
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    false
}
fn next_regex_char(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    extended: bool,
) -> Option<char> {
    loop {
        let c = chars.next()?;
        if extended && c.is_whitespace() {
            continue;
        }
        if extended && c == '#' {
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
            continue;
        }
        return Some(c);
    }
}
