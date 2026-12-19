//! The committed inputs: Clumit Sigma rules, and the records they are judged
//! on.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use ciborium::Value;
use senta_protocol::{
    host::{CollectionMode, OsFamily, OsInfo},
    telemetry::{
        NetStateSource, Record, RecordBody, RecordHeader, amsi::AmsiScanBody, kind, logs, sysmon,
    },
};
use serde::Deserialize;
use uuid::Uuid;

/// The member that writes a byte string in a JSON record body, as hexadecimal
/// digits: `{"$hex": "00ff"}`.
const HEX_MEMBER: &str = "$hex";

/// The time every record carries, for its event and its collection.
const RECORD_TIME: &str = "2026-01-01T00:00:00Z";

/// Rules, and the records judged against the pack made of them.
#[derive(Debug)]
pub struct Group {
    /// The name every case of the group starts with.
    pub name: String,
    /// The rules, in the order the group lists them.
    pub rules: Vec<RuleInput>,
    /// The records, each of which becomes one case.
    pub records: Vec<RecordInput>,
}

/// The text of one Clumit Sigma rule.
#[derive(Clone, Debug)]
pub struct RuleInput {
    /// The file name without `.yml`.
    pub name: String,
    /// The YAML text.
    pub text: String,
}

/// One senta record.
#[derive(Clone, Debug)]
pub struct RecordInput {
    /// The name, unique in its group.
    pub name: String,
    /// What the record shows.
    pub description: String,
    /// The record.
    pub record: Record,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupFile {
    name: String,
    rules: Vec<String>,
    records: Vec<RecordFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordFile {
    name: String,
    description: String,
    os: OsFamily,
    kind: u16,
    /// A Sysmon record: the fields of the event in Windows notation.
    fields: Option<BTreeMap<String, String>>,
    /// Any other record: the body, with [`HEX_MEMBER`] for byte strings.
    body: Option<serde_json::Value>,
}

/// Returns the directory of the committed inputs.
#[must_use]
pub fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("inputs")
}

/// Reads every group under `dir`, in the byte order of the file names and then
/// in the order of each file.
///
/// # Errors
///
/// Returns an error when an input does not read, a record names a field its
/// kind does not have, or a rule file belongs to no group.
pub fn load(dir: &Path) -> Result<Vec<Group>> {
    let rules: BTreeMap<String, String> = files(&dir.join("rules"), "yml")?;
    let mut used = BTreeSet::new();
    let mut groups = Vec::new();
    for (file, text) in files(&dir.join("cases"), "json")? {
        let parsed: Vec<GroupFile> =
            serde_json::from_str(&text).with_context(|| format!("reading cases/{file}.json"))?;
        for group in parsed {
            let context = || format!("group {} of cases/{file}.json", group.name);
            let mut group_rules = Vec::new();
            for name in &group.rules {
                let text = rules
                    .get(name)
                    .with_context(|| format!("no rules/{name}.yml"))
                    .with_context(context)?;
                used.insert(name.clone());
                group_rules.push(RuleInput {
                    name: name.clone(),
                    text: text.clone(),
                });
            }
            let records = group
                .records
                .iter()
                .map(|record| {
                    record_input(record).with_context(|| format!("record {}", record.name))
                })
                .collect::<Result<_>>()
                .with_context(context)?;
            groups.push(Group {
                name: group.name,
                rules: group_rules,
                records,
            });
        }
    }
    let unused: Vec<_> = rules.keys().filter(|name| !used.contains(*name)).collect();
    ensure!(unused.is_empty(), "rules no group uses: {unused:?}");
    Ok(groups)
}

/// Reads the files of `dir` with the extension `extension`, by file stem.
fn files(dir: &Path, extension: &str) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(dir).with_context(|| format!("listing {}", dir.display()))? {
        let path = entry
            .with_context(|| format!("listing {}", dir.display()))?
            .path();
        let stem = path.file_stem().and_then(|stem| stem.to_str());
        match stem {
            Some(stem) if path.extension().is_some_and(|e| e == extension) => {
                let text = fs::read_to_string(&path)
                    .with_context(|| format!("reading {}", path.display()))?;
                out.insert(stem.to_owned(), text);
            }
            _ => bail!("{} is not a .{extension} file", path.display()),
        }
    }
    Ok(out)
}

fn record_input(input: &RecordFile) -> Result<RecordInput> {
    let info = kind::info(input.kind).context("the kind is not defined")?;
    ensure!(
        info.os().contains(&input.os),
        "no endpoint of this OS sends kind {}",
        input.kind
    );
    let (body, process_key) = match (&input.fields, &input.body) {
        (Some(fields), None) => {
            let pairs: Vec<_> = fields
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            let body = sysmon::convert(input.kind, &pairs)?.body;
            (body.to_record_body()?, body.process_key(&input.os))
        }
        (None, Some(body)) => (log_body(input.kind, body)?, None),
        _ => bail!("a record has either `fields` or `body`"),
    };
    // Names the kind does not have are passed over above, which would hide a
    // misspelt one.
    let named = match (&input.fields, &input.body) {
        (Some(fields), _) => fields.len(),
        (_, Some(body)) => body.as_object().map_or(0, serde_json::Map::len),
        _ => 0,
    };
    let kept = body.decode::<BTreeMap<String, Value>>()?.len();
    ensure!(
        kept == named,
        "{named} fields are given, but the body has {kept}"
    );
    let time = RECORD_TIME.parse().context("the fixed time")?;
    Ok(RecordInput {
        name: input.name.clone(),
        description: input.description.clone(),
        record: Record {
            header: RecordHeader {
                endpoint_id: Uuid::from_u128(0x0100_0000_0000_4000_8000_0000_0000_0001),
                stream: Uuid::from_u128(0x0200_0000_0000_4000_8000_0000_0000_0001),
                seq: 0,
                event_time: time,
                collected_at: time,
                clock_offset: None,
                hostname: "vector-host".to_owned(),
                ips: Vec::new(),
                default_route_ip: None,
                net_state_source: NetStateSource::Unknown,
                os: OsInfo {
                    family: input.os.clone(),
                    version: "test".to_owned(),
                },
                collection_mode: CollectionMode::Extended,
                process_key,
            },
            kind: input.kind,
            schema: info.schema(),
            body,
        },
    })
}

/// Makes a log or AMSI body, through the kind's body type so that it has the
/// form and keeps the rules of a sender.
fn log_body(kind: u16, body: &serde_json::Value) -> Result<RecordBody> {
    let raw = RecordBody::encode(&cbor_value(body)?)?;
    Ok(if kind == kind::AMSI_SCAN {
        AmsiScanBody::decode(&raw)?.to_body()?
    } else {
        logs::LogBody::decode(kind, &raw)?.to_body()?
    })
}

fn cbor_value(value: &serde_json::Value) -> Result<Value> {
    Ok(match value {
        serde_json::Value::Object(members) => {
            if let (1, Some(hex)) = (members.len(), members.get(HEX_MEMBER)) {
                return Ok(Value::Bytes(unhex(hex.as_str().context("not text")?)?));
            }
            Value::Map(
                members
                    .iter()
                    .map(|(key, value)| Ok((Value::Text(key.clone()), cbor_value(value)?)))
                    .collect::<Result<_>>()?,
            )
        }
        serde_json::Value::Array(items) => {
            Value::Array(items.iter().map(cbor_value).collect::<Result<_>>()?)
        }
        other => Value::serialized(other)?,
    })
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            ensure!(pair.len() == 2, "an odd number of hexadecimal digits");
            u8::from_str_radix(std::str::from_utf8(pair)?, 16)
                .with_context(|| format!("hexadecimal {text:?}"))
        })
        .collect()
}
