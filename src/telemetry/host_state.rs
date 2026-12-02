//! Host-state snapshot envelopes, open rows, field definitions and content hashes.
//!
//! Decoding checks types and duplicate map keys, but deliberately
//! leaves sender invariants to serialization. Row names are open for future
//! schemas. No field exclusions, list sorting or row truncation are applied here.

use std::collections::BTreeMap;
use std::fmt::{self, Write};

use ciborium::tag::Captured;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};
use sha2::{Digest, Sha256};

use super::RecordBody;
use crate::connection::{DecodeError, EncodeError, cbor};

mod catalog;
pub use catalog::{FieldDefinition, FieldType, FillingOs, fields};

/// A scalar cell or an element of a list or map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Scalar {
    /// Text, including timestamps represented as text.
    Text(String),
    /// A signed 64-bit integer.
    Integer(i64),
    /// A boolean.
    Bool(bool),
}

impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let Captured(tag, RawValue(value)) = Captured::<RawValue<false>>::deserialize(d)?;
        if tag.is_some() {
            return Err(de::Error::custom("tagged scalar"));
        }
        match value {
            Value::Scalar(value) => Ok(value),
            _ => Err(de::Error::custom("expected scalar")),
        }
    }
}

/// A host-state value, allowing exactly one collection layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Value {
    /// A scalar value.
    Scalar(Scalar),
    /// An ordered list of scalar values.
    List(Vec<Scalar>),
    /// A text-keyed map of scalar values.
    Map(BTreeMap<String, Scalar>),
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let Captured(tag, RawValue(value)) = Captured::<RawValue<true>>::deserialize(d)?;
        if tag.is_some() {
            return Err(de::Error::custom("tagged value"));
        }
        Ok(value)
    }
}

struct RawValue<const COLLECTIONS: bool>(Value);
impl<'de, const COLLECTIONS: bool> Deserialize<'de> for RawValue<COLLECTIONS> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(ValueVisitor::<COLLECTIONS>).map(Self)
    }
}
struct ValueVisitor<const COLLECTIONS: bool>;
impl<'de, const COLLECTIONS: bool> de::Visitor<'de> for ValueVisitor<COLLECTIONS> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("untagged text, i64, boolean or a single collection layer")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::Scalar(Scalar::Text(v.into())))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::Scalar(Scalar::Text(v)))
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Scalar(Scalar::Bool(v)))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Scalar(Scalar::Integer(v)))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        i64::try_from(v)
            .map(|v| Value::Scalar(Scalar::Integer(v)))
            .map_err(de::Error::custom)
    }
    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        if !COLLECTIONS {
            return Err(de::Error::custom("nested collection"));
        }
        let mut values = Vec::new();
        while let Some(value) = seq.next_element::<Scalar>()? {
            values.push(value);
        }
        Ok(Value::List(values))
    }
    fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Value, A::Error> {
        if !COLLECTIONS {
            return Err(de::Error::custom("nested collection"));
        }
        read_text_map(map).map(Value::Map)
    }
}

fn read_text_map<'de, V: Deserialize<'de>, A: de::MapAccess<'de>>(
    mut map: A,
) -> Result<BTreeMap<String, V>, A::Error> {
    let mut values = BTreeMap::new();
    while let Some(Captured(tag, key)) = map.next_key::<Captured<String>>()? {
        if tag.is_some() {
            return Err(de::Error::custom("tagged map key"));
        }
        let value = map.next_value::<V>()?;
        if values.insert(key, value).is_some() {
            return Err(de::Error::custom("duplicate map key"));
        }
    }
    Ok(values)
}

/// An open map of field names to values; missing values omit their keys.
pub type Row = BTreeMap<String, Value>;

struct DecodedRow(Row);

impl<'de> Deserialize<'de> for DecodedRow {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct RowVisitor;
        impl<'de> de::Visitor<'de> for RowVisitor {
            type Value = DecodedRow;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a row with untagged text keys")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<DecodedRow, A::Error> {
                read_text_map(map).map(DecodedRow)
            }
        }
        d.deserialize_map(RowVisitor)
    }
}

fn deserialize_rows<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<Row>>, D::Error> {
    Option::<Vec<DecodedRow>>::deserialize(d)
        .map(|rows| rows.map(|rows| rows.into_iter().map(|DecodedRow(row)| row).collect()))
}

/// The result of reading a host-state table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// New table contents, possibly split across records.
    Full,
    /// Contents identical to the last full snapshot.
    Unchanged,
    /// Collection failed without contents.
    Failed,
}

impl Serialize for State {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(match self {
            Self::Full => "full",
            Self::Unchanged => "unchanged",
            Self::Failed => "failed",
        })
    }
}
impl<'de> Deserialize<'de> for State {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match String::deserialize(d)?.as_str() {
            "full" => Ok(Self::Full),
            "unchanged" => Ok(Self::Unchanged),
            "failed" => Ok(Self::Failed),
            _ => Err(de::Error::custom("unknown host-state state")),
        }
    }
}

/// A collection failure code, preserving future codes verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorCode {
    /// Collection timed out.
    Timeout,
    /// Access was denied.
    AccessDenied,
    /// The collector is unsupported.
    NotSupported,
    /// The table is inapplicable.
    NotApplicable,
    /// The underlying source failed.
    SourceError,
    /// Collection was truncated.
    Truncated,
    /// A future error code.
    Other(String),
}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(match self {
            Self::Timeout => "timeout",
            Self::AccessDenied => "access_denied",
            Self::NotSupported => "not_supported",
            Self::NotApplicable => "not_applicable",
            Self::SourceError => "source_error",
            Self::Truncated => "truncated",
            Self::Other(v) => v,
        })
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let code = String::deserialize(d)?;
        Ok(match code.as_str() {
            "timeout" => Self::Timeout,
            "access_denied" => Self::AccessDenied,
            "not_supported" => Self::NotSupported,
            "not_applicable" => Self::NotApplicable,
            "source_error" => Self::SourceError,
            "truncated" => Self::Truncated,
            _ => Self::Other(code),
        })
    }
}

/// A collection error with human-readable source details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionError {
    /// The machine-readable reason.
    pub code: ErrorCode,
    /// The source's diagnostic message.
    pub message: String,
}

/// A host-state envelope shared by kinds 1300–1313.
///
/// Serialization rejects zero snapshot/part numbers, invalid part ranges,
/// noncanonical hashes, forbidden fields, missing state-specific fields and
/// a row whose `truncated` field is anything other than true.
/// Decoding checks only field types, leaving hash spelling and those
/// state-specific rules and numeric ranges unchecked, as `Record::validate` does.
/// A decoded envelope may therefore fail serialization; for example, explicit
/// `partial: false` or `truncated: false` is accepted only when decoding.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HostStateBody {
    /// The per-table snapshot number, starting at one.
    pub snapshot: u64,
    /// The collection result.
    pub state: State,
    /// The one-based part number.
    pub part: u16,
    /// The total number of parts.
    pub parts: u16,
    /// The lowercase hexadecimal SHA-256 for full or unchanged contents.
    pub content_hash: Option<String>,
    /// The snapshot of the last full contents, for an unchanged result.
    pub same_as: Option<u64>,
    /// True only for a partial full snapshot; absent means false.
    pub partial: Option<bool>,
    /// Required for failure or a partial full snapshot.
    pub error: Option<CollectionError>,
    /// The rows of a full snapshot, including an empty result.
    #[serde(default, deserialize_with = "deserialize_rows")]
    pub rows: Option<Vec<Row>>,
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Serialize for HostStateBody {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let full = self.state == State::Full;
        let unchanged = self.state == State::Unchanged;
        let partial = self.partial == Some(true);
        if self.snapshot == 0
            || self.part == 0
            || self.part > self.parts
            || (!full && (self.part != 1 || self.parts != 1))
            || (full || unchanged) != self.content_hash.is_some()
            || self.content_hash.as_deref().is_some_and(|h| !valid_hash(h))
            || unchanged != self.same_as.is_some()
            || (self.partial.is_some() && (!full || !partial))
            || (self.state == State::Failed || (full && partial)) != self.error.is_some()
            || full != self.rows.is_some()
            || self.rows.iter().flatten().any(|row| {
                row.get("truncated")
                    .is_some_and(|v| v != &Value::Scalar(Scalar::Bool(true)))
            })
        {
            return Err(ser::Error::custom("invalid host-state sender envelope"));
        }
        // A definite length, as `Record::to_bytes` writes the body inside a
        // record: the four required keys plus each optional one present.
        let len = 4
            + usize::from(self.content_hash.is_some())
            + usize::from(self.same_as.is_some())
            + usize::from(partial)
            + usize::from(self.error.is_some())
            + usize::from(self.rows.is_some());
        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry("snapshot", &self.snapshot)?;
        map.serialize_entry("state", &self.state)?;
        map.serialize_entry("part", &self.part)?;
        map.serialize_entry("parts", &self.parts)?;
        if let Some(v) = &self.content_hash {
            map.serialize_entry("content_hash", v)?;
        }
        if let Some(v) = self.same_as {
            map.serialize_entry("same_as", &v)?;
        }
        if partial {
            map.serialize_entry("partial", &true)?;
        }
        if let Some(v) = &self.error {
            map.serialize_entry("error", v)?;
        }
        if let Some(v) = &self.rows {
            map.serialize_entry("rows", v)?;
        }
        map.end()
    }
}

impl HostStateBody {
    /// Encodes the envelope, enforcing sender invariants.
    ///
    /// # Errors
    /// Returns an error for a forbidden or missing field or an invalid range/hash.
    pub fn to_body(&self) -> Result<RecordBody, EncodeError> {
        RecordBody::encode(self)
    }

    /// Decodes an envelope without enforcing sender invariants.
    ///
    /// # Errors
    /// Returns an error for malformed CBOR, repeated keys or invalid field types.
    pub fn decode(body: &RecordBody) -> Result<Self, DecodeError> {
        body.decode()
    }
}

fn head(bytes: &mut Vec<u8>, major: u8, length: usize) {
    cbor::put_head(
        bytes,
        major,
        u64::try_from(length).expect("in-memory length fits u64"),
    );
}
fn text(bytes: &mut Vec<u8>, value: &str) {
    head(bytes, 3, value.len());
    bytes.extend_from_slice(value.as_bytes());
}
fn scalar(bytes: &mut Vec<u8>, value: &Scalar) {
    match value {
        Scalar::Text(v) => text(bytes, v),
        Scalar::Bool(v) => bytes.push(if *v { 0xf5 } else { 0xf4 }),
        Scalar::Integer(v) => {
            let (major, magnitude) = if *v >= 0 { (0, *v) } else { (1, -1 - *v) };
            cbor::put_head(
                bytes,
                major,
                u64::try_from(magnitude).expect("CBOR integer magnitude is nonnegative"),
            );
        }
    }
}
fn map<'a, V: 'a>(
    bytes: &mut Vec<u8>,
    entries: impl Iterator<Item = (&'a String, &'a V)>,
    encode: impl Fn(&mut Vec<u8>, &V),
) {
    let mut entries: Vec<_> = entries
        .map(|(k, v)| {
            let mut key = Vec::new();
            text(&mut key, k);
            (key, v)
        })
        .collect();
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    head(bytes, 5, entries.len());
    for (key, value) in entries {
        bytes.extend_from_slice(&key);
        encode(bytes, value);
    }
}
fn value(bytes: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Scalar(v) => scalar(bytes, v),
        Value::List(v) => {
            head(bytes, 4, v.len());
            for v in v {
                scalar(bytes, v);
            }
        }
        Value::Map(v) => map(bytes, v.iter(), scalar),
    }
}

/// Encodes a value using RFC 8949 section 4.2.1 core deterministic encoding.
#[must_use]
pub fn deterministic_value(v: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    value(&mut bytes, v);
    bytes
}

/// Encodes a row using shortest lengths and lexicographic encoded-key order.
#[must_use]
pub fn deterministic_row(row: &Row) -> Vec<u8> {
    let mut bytes = Vec::new();
    map(&mut bytes, row.iter(), value);
    bytes
}

/// Computes a lowercase SHA-256 content hash and returns the original rows in hash order.
///
/// `exclude(row, name)` selects fields to omit only from that row's hash copy.
/// Rows sort by their deterministic bytes after exclusion; their returned values
/// retain every original field. Equal hash copies may appear in either order.
#[must_use]
pub fn content_hash(
    rows: Vec<Row>,
    mut exclude: impl FnMut(&Row, &str) -> bool,
) -> (String, Vec<Row>) {
    let mut keyed: Vec<_> = rows
        .into_iter()
        .map(|row| {
            let mut bytes = Vec::new();
            map(
                &mut bytes,
                row.iter().filter(|(k, _)| !exclude(&row, k)),
                value,
            );
            (bytes, row)
        })
        .collect();
    keyed.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut digest = Sha256::new();
    for (bytes, _) in &keyed {
        digest.update(bytes);
    }
    let mut hash = String::with_capacity(64);
    for byte in digest.finalize() {
        write!(hash, "{byte:02x}").expect("writing to a String is infallible");
    }
    (hash, keyed.into_iter().map(|(_, row)| row).collect())
}

#[cfg(test)]
mod tests;
