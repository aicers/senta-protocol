//! Customer-signed rule pack references and shared source metadata.

use serde::{Deserialize, Deserializer, Serialize};

use super::{Hash32, Integer, NonEmptyString};
use crate::auth::jws::strict::LowerUuid;

/// Maximum rule pack length, in bytes (8 MiB).
pub const MAX_RULE_PACK_BYTES: u64 = 8_388_608;
/// Maximum number of rules in a pack or entries in a verdict summary.
pub const MAX_RULE_COUNT: u64 = 4_000;
/// Supported rule pack format.
pub const RULE_PACK_FORMAT: u64 = 1;

/// A supported upstream rule source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSource {
    /// Sigma HQ rules.
    SigmaHq,
    /// Sigma HQ emerging rules.
    SigmaHqEmerging,
}

impl RuleSource {
    /// Returns the source's wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SigmaHq => "sigma_hq",
            Self::SigmaHqEmerging => "sigma_hq_emerging",
        }
    }
}

/// Source provenance shared by a signed reference and its CBOR rule pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePackSource {
    /// The upstream source.
    pub source: RuleSource,
    /// The upstream revision.
    pub source_version: NonEmptyString,
    /// The converter revision.
    pub converter_version: NonEmptyString,
    /// When the source revision was applied; UTC JSON or telemetry CBOR time.
    #[serde(with = "source_time")]
    pub applied_at: jiff::Timestamp,
}

mod source_time {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::auth::jws::strict::UtcTimestamp;
    pub(super) fn serialize<S: Serializer>(
        time: &jiff::Timestamp,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            UtcTimestamp::from(*time).serialize(s)
        } else {
            crate::connection::cbor::timestamp::serialize(time, s)
        }
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<jiff::Timestamp, D::Error> {
        if d.is_human_readable() {
            UtcTimestamp::deserialize(d).map(UtcTimestamp::get)
        } else {
            crate::connection::cbor::timestamp::deserialize(d)
        }
    }
}

/// The seven fields describing a present rule pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePack {
    /// SHA-256 of the pack bytes.
    pub pack_sha256: Hash32,
    /// Length of the pack in bytes.
    pub pack_size: Integer,
    /// Pack format, currently one.
    pub format: Integer,
    /// Number of rules.
    pub rule_count: Integer,
    /// Source provenance.
    pub sources: Vec<RulePackSource>,
    /// Hog revision used to build the pack.
    pub hog_revision: Integer,
    /// Whether verdicts may contain underlying record bodies.
    pub record_bodies: bool,
}

/// A rule pack reference, or an empty document that pauses verdicts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Raw", into = "Raw")]
pub struct RulePackContent {
    /// The recovery epoch.
    pub recovery_epoch: Integer,
    /// The assigned group.
    pub group_id: LowerUuid,
    /// Version within the group's slot.
    pub version: Integer,
    pack: Option<RulePack>,
}

/// Invalid rule pack bounds or a partial set of pack fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("rule pack fields must be complete and within supported bounds")]
pub struct RulePackError;

impl RulePackContent {
    /// Constructs a reference, validating format, length and rule count.
    ///
    /// # Errors
    /// Returns [`RulePackError`] for unsupported format or out-of-range bounds.
    pub fn new(
        recovery_epoch: Integer,
        group_id: LowerUuid,
        version: Integer,
        pack: Option<RulePack>,
    ) -> Result<Self, RulePackError> {
        if let Some(p) = &pack
            && (!(1..=MAX_RULE_PACK_BYTES).contains(&p.pack_size.get())
                || p.format.get() != RULE_PACK_FORMAT
                || p.rule_count.get() > MAX_RULE_COUNT)
        {
            return Err(RulePackError);
        }
        Ok(Self {
            recovery_epoch,
            group_id,
            version,
            pack,
        })
    }
    /// Returns the present pack, or none when verdicts are paused.
    #[must_use]
    pub fn pack(&self) -> Option<&RulePack> {
        self.pack.as_ref()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Raw {
    recovery_epoch: Integer,
    group_id: LowerUuid,
    version: Integer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pack_sha256: Option<Hash32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pack_size: Option<Integer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    format: Option<Integer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rule_count: Option<Integer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sources: Option<Vec<RulePackSource>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hog_revision: Option<Integer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    record_bodies: Option<bool>,
}
impl TryFrom<Raw> for RulePackContent {
    type Error = RulePackError;
    fn try_from(r: Raw) -> Result<Self, Self::Error> {
        let pack = match (
            r.pack_sha256,
            r.pack_size,
            r.format,
            r.rule_count,
            r.sources,
            r.hog_revision,
            r.record_bodies,
        ) {
            (None, None, None, None, None, None, None) => None,
            (
                Some(pack_sha256),
                Some(pack_size),
                Some(format),
                Some(rule_count),
                Some(sources),
                Some(hog_revision),
                Some(record_bodies),
            ) => Some(RulePack {
                pack_sha256,
                pack_size,
                format,
                rule_count,
                sources,
                hog_revision,
                record_bodies,
            }),
            _ => return Err(RulePackError),
        };
        Self::new(r.recovery_epoch, r.group_id, r.version, pack)
    }
}
impl From<RulePackContent> for Raw {
    fn from(c: RulePackContent) -> Self {
        let mut r = Self {
            recovery_epoch: c.recovery_epoch,
            group_id: c.group_id,
            version: c.version,
            pack_sha256: None,
            pack_size: None,
            format: None,
            rule_count: None,
            sources: None,
            hog_revision: None,
            record_bodies: None,
        };
        if let Some(p) = c.pack {
            r.pack_sha256 = Some(p.pack_sha256);
            r.pack_size = Some(p.pack_size);
            r.format = Some(p.format);
            r.rule_count = Some(p.rule_count);
            r.sources = Some(p.sources);
            r.hog_revision = Some(p.hog_revision);
            r.record_bodies = Some(p.record_bodies);
        }
        r
    }
}

impl<'de> Deserialize<'de> for RuleSource {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        match text.as_str() {
            "sigma_hq" => Ok(Self::SigmaHq),
            "sigma_hq_emerging" => Ok(Self::SigmaHqEmerging),
            _ => Err(serde::de::Error::custom("unknown rule source")),
        }
    }
}
