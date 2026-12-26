//! The content types of the fifteen signed document `typ`s.
//!
//! A content type whose fields stand alone has public fields. One with a
//! rule across fields, or a list that may not be empty, keeps them private
//! behind a constructor that checks the rule, and reads through a private
//! raw type, with `#[serde(try_from)]`, that is checked by the same rule;
//! so a value made outside the crate always serializes to JSON that parses
//! back to it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroU64;

use jiff::Timestamp;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};

use super::forms::{
    AbsoluteUrl, Address, CertificatePem, CustomerKeyName, CustomerKid, DnsName, EvidenceStoreHost,
    HttpsUrl, InstallId, Integer, JwsText, KindNumber, NonEmptyString, PositiveInteger, SemVer,
};
use super::{
    MAX_QUERY_ROWS, MAX_QUERY_SQL_BYTES, MAX_QUERY_TIMEOUT_SECS, MAX_SHELL_REQUESTER_CHARS,
    MAX_SHELL_TERMINAL_SIZE, ShellCloseReason, ShellKem,
};
use crate::auth::jws::strict::{Base64UrlArray, Base64UrlBytes, LowerUuid, Nullable, UtcTimestamp};
use crate::auth::jws::{Jwk, KeyKind, Kid};
use crate::evidence::{
    EvidenceFormat, MAX_COLLECT_FILE_BYTES, MAX_COLLECT_MEMORY_BYTES, MAX_COLLECT_TRIAGE_BYTES,
    MAX_EVIDENCE_SIZE, MAX_UPLOAD_PARTS, is_upload_part_size, part_size,
};
use crate::script::{
    MAX_SCRIPT_BODY_BYTES, MAX_SCRIPT_PARAM_NAME_LEN, MAX_SCRIPT_PARAM_VALUE_BYTES,
    MAX_SCRIPT_PARAMS, MAX_SCRIPT_TIMEOUT_SECS, MIN_SCRIPT_TIMEOUT_SECS,
};

/// Implements `as_str`, `Display`, `Serialize` and `Deserialize` for a
/// closed enum written as one of a fixed set of JSON strings.
///
/// `Deserialize` reads through `deserialize_str`, so only a JSON string of
/// the set is accepted. A derived `Deserialize` would go through
/// `deserialize_enum`, which also takes the externally tagged object form
/// (`{"extended": null}`) that a signed document must not carry.
macro_rules! string_enum {
    ($ty:ident, $expecting:literal, { $($variant:ident => $text:literal),+ $(,)? }) => {
        impl $ty {
            /// Returns the string the value is written as.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                const VARIANTS: &[&str] = &[$($text),+];

                struct StrVisitor;

                impl Visitor<'_> for StrVisitor {
                    type Value = $ty;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str($expecting)
                    }

                    fn visit_str<E: de::Error>(self, text: &str) -> Result<$ty, E> {
                        match text {
                            $($text => Ok($ty::$variant),)+
                            _ => Err(E::unknown_variant(text, VARIANTS)),
                        }
                    }
                }

                deserializer.deserialize_str(StrVisitor)
            }
        }
    };
}

/// A SHA-256 hash, or any other 32 bytes, as unpadded base64url.
pub type Hash32 = Base64UrlArray<32>;

/// A rule across the fields of a content that a value breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ContentError {
    /// `install_signing_kid` is not an install signing key's kid.
    #[error("install_signing_kid is not an install signing key kid")]
    InstallSigningKidKind,
    /// `install_signing_kid` names another install id than `install_id`.
    #[error("install_signing_kid names an install id other than install_id")]
    InstallSigningKidInstallId,
    /// `keys` is empty.
    #[error("keys is empty")]
    EmptyKeys,
    /// Two entries of `keys` have the same kid.
    #[error("keys repeats a kid")]
    DuplicateKid,
    /// `current_kid` is none of the kids in `keys`.
    #[error("current_kid is not a kid in keys")]
    CurrentKidNotInKeys,
    /// A kid in `revoked_kids` is also in `keys`.
    #[error("a kid in revoked_kids is also in keys")]
    RevokedKidInKeys,
    /// `trust_roots` is empty.
    #[error("trust_roots is empty")]
    EmptyTrustRoots,
    /// Two telemetry entries have the same `entry_id`.
    #[error("telemetry_entries repeats an entry_id")]
    DuplicateEntryId,
    /// `expires_at` is before `issued_at`.
    #[error("expires_at is before issued_at")]
    ExpiresBeforeIssued,
    /// A response command lives longer than fifteen minutes.
    #[error("response command lifetime exceeds fifteen minutes")]
    ResponseCommandLifetime,
    /// A command's arguments do not match its kind or target shape.
    #[error("command args do not match kind or target shape")]
    CommandArgs,
    /// An update names both or neither of `group_id` and `endpoint_id`.
    #[error("an update names exactly one of group_id and endpoint_id")]
    UpdateTarget,
    /// An update with a `target_version` has no `packages`.
    #[error("an update with a target_version has packages")]
    MissingPackages,
    /// An update whose `target_version` is `null` has `packages`.
    #[error("an update whose target_version is null has no packages")]
    UnexpectedPackages,
    /// An update's `packages` is empty.
    #[error("packages is empty")]
    EmptyPackages,
    /// Two entries of an update's `packages` have the same `platform`.
    #[error("packages repeats a platform")]
    DuplicatePlatform,
    /// The `sources` of an entry of an update's `packages` is empty.
    #[error("the sources of a packages entry is empty")]
    EmptyPackageSources,
    /// Two entries of a policy's `sysmon_configs` have the same `os`.
    #[error("sysmon_configs repeats an os")]
    DuplicateSysmonOs,
    /// The `sources` of an entry of a policy's `sysmon_configs` is empty.
    #[error("the sources of a sysmon_configs entry is empty")]
    EmptySysmonConfigSources,
    /// The `sources` of a policy's `windows_sysmon_package` is empty.
    #[error("the sources of windows_sysmon_package is empty")]
    EmptyWindowsSysmonPackageSources,
    /// The ETW provider names are not strictly increasing in byte order.
    #[error("etw_disabled must be sorted and contain no duplicate provider")]
    UnsortedEtwDisabled,
    /// An update to a group has a `null` `target_version`, which only an
    /// update to an endpoint may have.
    #[error("only an update to an endpoint may have a null target_version")]
    NullTargetVersionForGroup,
    /// The `entries` of an address document's `evidence_store` is empty.
    #[error("the entries of evidence_store is empty")]
    EmptyEvidenceStoreEntries,
    /// An evidence statement breaks a rule across its fields: its `kind`
    /// and `format` do not pair, `manifest_sha256` or `memory` is present
    /// or `null` against its `format`, `size` is above the largest evidence
    /// size, `part_size` is not the one the part size rule gives for
    /// `size`, or `finished_at` is before `started_at`.
    #[error("the evidence statement breaks a rule across its fields")]
    EvidenceStatement,
}

fn check_window(issued_at: UtcTimestamp, expires_at: UtcTimestamp) -> Result<(), ContentError> {
    if expires_at < issued_at {
        Err(ContentError::ExpiresBeforeIssued)
    } else {
        Ok(())
    }
}

// --- senta-deployment-cert ---------------------------------------------

/// The content of a `senta-deployment-cert` document, signed by the vendor
/// key.
///
/// `install_signing_kid` is an install signing key's kid whose install id is
/// `install_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawDeploymentCert", into = "RawDeploymentCert")]
pub struct DeploymentCertContent {
    install_id: InstallId,
    install_name: NonEmptyString,
    install_signing_key: Jwk,
    install_signing_kid: Kid,
    issued_at: UtcTimestamp,
}

impl DeploymentCertContent {
    /// Creates the content.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::InstallSigningKidKind`] if
    /// `install_signing_kid` is not an install signing key's kid, and
    /// [`ContentError::InstallSigningKidInstallId`] if its install id is not
    /// `install_id`.
    pub fn new(
        install_id: InstallId,
        install_name: NonEmptyString,
        install_signing_key: Jwk,
        install_signing_kid: Kid,
        issued_at: UtcTimestamp,
    ) -> Result<Self, ContentError> {
        if install_signing_kid.kind() != KeyKind::InstallSigning {
            return Err(ContentError::InstallSigningKidKind);
        }
        if install_signing_kid.install_id() != Some(install_id.as_str()) {
            return Err(ContentError::InstallSigningKidInstallId);
        }
        Ok(Self {
            install_id,
            install_name,
            install_signing_key,
            install_signing_kid,
            issued_at,
        })
    }

    /// Returns `install_id`.
    #[must_use]
    pub fn install_id(&self) -> &InstallId {
        &self.install_id
    }

    /// Returns `install_name`.
    #[must_use]
    pub fn install_name(&self) -> &NonEmptyString {
        &self.install_name
    }

    /// Returns the Ed25519 or ML-DSA-87 install signing key.
    #[must_use]
    pub fn install_signing_key(&self) -> &Jwk {
        &self.install_signing_key
    }

    /// Returns `install_signing_kid`.
    #[must_use]
    pub fn install_signing_kid(&self) -> &Kid {
        &self.install_signing_kid
    }

    /// Returns `issued_at`.
    #[must_use]
    pub fn issued_at(&self) -> Timestamp {
        self.issued_at.get()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RawDeploymentCert {
    install_id: InstallId,
    install_name: NonEmptyString,
    install_signing_key: Jwk,
    install_signing_kid: Kid,
    issued_at: UtcTimestamp,
}

impl TryFrom<RawDeploymentCert> for DeploymentCertContent {
    type Error = ContentError;

    fn try_from(raw: RawDeploymentCert) -> Result<Self, ContentError> {
        Self::new(
            raw.install_id,
            raw.install_name,
            raw.install_signing_key,
            raw.install_signing_kid,
            raw.issued_at,
        )
    }
}

impl From<DeploymentCertContent> for RawDeploymentCert {
    fn from(content: DeploymentCertContent) -> Self {
        Self {
            install_id: content.install_id,
            install_name: content.install_name,
            install_signing_key: content.install_signing_key,
            install_signing_kid: content.install_signing_kid,
            issued_at: content.issued_at,
        }
    }
}

// --- senta-install-config -----------------------------------------------

/// The content of a `senta-install-config` document, signed by an install
/// signing key.
///
/// The JWS strings it carries (`keyset`, `addresses`, `enroll_token`,
/// `deployment_cert`) are not verified here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallConfigContent {
    /// The install id.
    pub install_id: InstallId,
    /// The customer's endpoint id.
    pub customer_endpoint_id: LowerUuid,
    /// The customer key name, `endpoint-<uuid>`.
    pub customer_key_name: CustomerKeyName,
    /// The `senta-keyset` JWS.
    pub keyset: JwsText,
    /// The Ed25519 or ML-DSA-87 recovery key.
    pub recovery_key: Jwk,
    /// The recovery key version, at least 1.
    pub recovery_key_version: PositiveInteger,
    /// The `senta-addresses` JWS.
    pub addresses: JwsText,
    /// The `senta-enroll` JWS.
    pub enroll_token: JwsText,
    /// The hardware salt, exactly 32 bytes.
    pub hw_salt: Hash32,
    /// Whether the endpoint runs in VDI mode.
    pub vdi_mode: bool,
    /// The `senta-deployment-cert` JWS.
    pub deployment_cert: JwsText,
}

// --- senta-keyset --------------------------------------------------------

/// One key of a key set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeysetEntry {
    /// The key's kid.
    pub kid: CustomerKid,
    /// The Ed25519 or ML-DSA-87 public key.
    pub key: Jwk,
}

/// The content of a `senta-keyset` document, signed by a customer key or a
/// recovery key.
///
/// `keys` is not empty and repeats no kid, `current_kid` is one of its
/// kids, and no kid of `revoked_kids` is among them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawKeyset", into = "RawKeyset")]
pub struct KeysetContent {
    customer_endpoint_id: LowerUuid,
    customer_key_name: CustomerKeyName,
    recovery_epoch: Integer,
    keyset_version: PositiveInteger,
    keys: Vec<KeysetEntry>,
    current_kid: CustomerKid,
    revoked_kids: Vec<CustomerKid>,
}

impl KeysetContent {
    /// Creates the content.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::EmptyKeys`] if `keys` is empty,
    /// [`ContentError::DuplicateKid`] if it repeats a kid,
    /// [`ContentError::CurrentKidNotInKeys`] if `current_kid` is not one of
    /// its kids, and [`ContentError::RevokedKidInKeys`] if a kid of
    /// `revoked_kids` is.
    pub fn new(
        customer_endpoint_id: LowerUuid,
        customer_key_name: CustomerKeyName,
        recovery_epoch: Integer,
        keyset_version: PositiveInteger,
        keys: Vec<KeysetEntry>,
        current_kid: CustomerKid,
        revoked_kids: Vec<CustomerKid>,
    ) -> Result<Self, ContentError> {
        if keys.is_empty() {
            return Err(ContentError::EmptyKeys);
        }
        let mut kids = BTreeSet::new();
        if !keys.iter().all(|entry| kids.insert(&entry.kid)) {
            return Err(ContentError::DuplicateKid);
        }
        if !kids.contains(&current_kid) {
            return Err(ContentError::CurrentKidNotInKeys);
        }
        if revoked_kids.iter().any(|kid| kids.contains(kid)) {
            return Err(ContentError::RevokedKidInKeys);
        }
        Ok(Self {
            customer_endpoint_id,
            customer_key_name,
            recovery_epoch,
            keyset_version,
            keys,
            current_kid,
            revoked_kids,
        })
    }

    /// Returns `customer_endpoint_id`.
    #[must_use]
    pub fn customer_endpoint_id(&self) -> LowerUuid {
        self.customer_endpoint_id
    }

    /// Returns `customer_key_name`.
    #[must_use]
    pub fn customer_key_name(&self) -> &CustomerKeyName {
        &self.customer_key_name
    }

    /// Returns `recovery_epoch`.
    #[must_use]
    pub fn recovery_epoch(&self) -> Integer {
        self.recovery_epoch
    }

    /// Returns `keyset_version`.
    #[must_use]
    pub fn keyset_version(&self) -> PositiveInteger {
        self.keyset_version
    }

    /// Returns `keys`, never empty.
    #[must_use]
    pub fn keys(&self) -> &[KeysetEntry] {
        &self.keys
    }

    /// Returns `current_kid`.
    #[must_use]
    pub fn current_kid(&self) -> &CustomerKid {
        &self.current_kid
    }

    /// Returns `revoked_kids`.
    #[must_use]
    pub fn revoked_kids(&self) -> &[CustomerKid] {
        &self.revoked_kids
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RawKeyset {
    customer_endpoint_id: LowerUuid,
    customer_key_name: CustomerKeyName,
    recovery_epoch: Integer,
    keyset_version: PositiveInteger,
    keys: Vec<KeysetEntry>,
    current_kid: CustomerKid,
    revoked_kids: Vec<CustomerKid>,
}

impl TryFrom<RawKeyset> for KeysetContent {
    type Error = ContentError;

    fn try_from(raw: RawKeyset) -> Result<Self, ContentError> {
        Self::new(
            raw.customer_endpoint_id,
            raw.customer_key_name,
            raw.recovery_epoch,
            raw.keyset_version,
            raw.keys,
            raw.current_kid,
            raw.revoked_kids,
        )
    }
}

impl From<KeysetContent> for RawKeyset {
    fn from(content: KeysetContent) -> Self {
        Self {
            customer_endpoint_id: content.customer_endpoint_id,
            customer_key_name: content.customer_key_name,
            recovery_epoch: content.recovery_epoch,
            keyset_version: content.keyset_version,
            keys: content.keys,
            current_kid: content.current_kid,
            revoked_kids: content.revoked_kids,
        }
    }
}

// --- senta-recovery-key ---------------------------------------------------

/// The content of a `senta-recovery-key` document, signed by a recovery key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryKeyContent {
    /// The install id.
    pub install_id: InstallId,
    /// The version of the new recovery key, at least 1.
    pub recovery_key_version: PositiveInteger,
    /// The new Ed25519 or ML-DSA-87 recovery key.
    pub recovery_key: Jwk,
}

// --- senta-enroll -----------------------------------------------------------

/// The content of a `senta-enroll` document, the enrollment token, signed by
/// a customer key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollContent {
    /// The token id.
    pub token_id: LowerUuid,
    /// When the token expires; a token without one does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<UtcTimestamp>,
}

// --- senta-enroll-result -----------------------------------------------------

/// The content of a `senta-enroll-result` document, signed by a customer
/// key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollResultContent {
    /// The recovery epoch.
    pub recovery_epoch: Integer,
    /// The endpoint id given to the enrolled endpoint.
    pub endpoint_id: LowerUuid,
    /// The SHA-256 of the endpoint's SubjectPublicKeyInfo.
    pub spki_sha256: Hash32,
    /// The id of the enrollment token used.
    pub token_id: LowerUuid,
    /// The id of the enrollment attempt.
    pub attempt_id: LowerUuid,
}

// --- senta-policy ----------------------------------------------------------

/// How much a policy collects, as a signed policy writes it.
///
/// Closed: a value other than these is a schema error, unlike a transport
/// enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyCollectionMode {
    /// `extended`.
    Extended,
    /// `essential`.
    Essential,
}

string_enum!(PolicyCollectionMode, "`extended` or `essential`", {
    Extended => "extended",
    Essential => "essential",
});

/// How the endpoint shows its status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StatusUi {
    /// `tray`.
    Tray,
    /// `notify`.
    Notify,
    /// `hidden`.
    Hidden,
}

string_enum!(StatusUi, "`tray`, `notify` or `hidden`", {
    Tray => "tray",
    Notify => "notify",
    Hidden => "hidden",
});

/// What the endpoint does with a standalone Sysmon already installed on
/// its host, as `existing_sysmon` writes it.
///
/// Closed: a value other than these is a schema error, unlike a transport
/// enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExistingSysmon {
    /// `keep`: the installed Sysmon is used as it is.
    Keep,
    /// `take_over`: the endpoint takes the installed Sysmon over.
    TakeOver,
}

string_enum!(ExistingSysmon, "`keep` or `take_over`", {
    Keep => "keep",
    TakeOver => "take_over",
});

/// The Sysmon configuration of a policy for one operating system, an entry
/// of `sysmon_configs`.
///
/// `os` is a lowercase operating system name, such as `windows` or
/// `linux`, of which only emptiness is checked: a name the endpoint does
/// not know is kept, and the endpoint ignores it. `sources` is not empty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawSysmonConfig", into = "RawSysmonConfig")]
pub struct SysmonConfig {
    os: NonEmptyString,
    sha256: Hash32,
    sources: Vec<AbsoluteUrl>,
}

impl SysmonConfig {
    /// Creates the configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::EmptySysmonConfigSources`] if `sources` is
    /// empty.
    pub fn new(
        os: NonEmptyString,
        sha256: Hash32,
        sources: Vec<AbsoluteUrl>,
    ) -> Result<Self, ContentError> {
        if sources.is_empty() {
            return Err(ContentError::EmptySysmonConfigSources);
        }
        Ok(Self {
            os,
            sha256,
            sources,
        })
    }

    /// Returns `os`, the operating system the configuration is for.
    #[must_use]
    pub fn os(&self) -> &NonEmptyString {
        &self.os
    }

    /// Returns `sha256`, the SHA-256 of the configuration file.
    #[must_use]
    pub fn sha256(&self) -> &Hash32 {
        &self.sha256
    }

    /// Returns `sources`, where the configuration file is fetched from;
    /// never empty.
    #[must_use]
    pub fn sources(&self) -> &[AbsoluteUrl] {
        &self.sources
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RawSysmonConfig {
    os: NonEmptyString,
    sha256: Hash32,
    sources: Vec<AbsoluteUrl>,
}

impl TryFrom<RawSysmonConfig> for SysmonConfig {
    type Error = ContentError;

    fn try_from(raw: RawSysmonConfig) -> Result<Self, ContentError> {
        Self::new(raw.os, raw.sha256, raw.sources)
    }
}

impl From<SysmonConfig> for RawSysmonConfig {
    fn from(config: SysmonConfig) -> Self {
        Self {
            os: config.os,
            sha256: config.sha256,
            sources: config.sources,
        }
    }
}

/// The Sysmon configurations of a policy, `sysmon_configs`: at most one
/// per `os`, and possibly none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<SysmonConfig>", into = "Vec<SysmonConfig>")]
pub struct SysmonConfigs(Vec<SysmonConfig>);

impl SysmonConfigs {
    /// Creates the list, in the order given.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::DuplicateSysmonOs`] if two configurations
    /// have the same `os`.
    pub fn new(configs: Vec<SysmonConfig>) -> Result<Self, ContentError> {
        let mut names = BTreeSet::new();
        if !configs.iter().all(|config| names.insert(&config.os)) {
            return Err(ContentError::DuplicateSysmonOs);
        }
        Ok(Self(configs))
    }

    /// Returns the configurations, in the order written.
    #[must_use]
    pub fn as_slice(&self) -> &[SysmonConfig] {
        &self.0
    }

    /// Returns the configuration whose `os` is exactly `os`, if any.
    #[must_use]
    pub fn get(&self, os: &str) -> Option<&SysmonConfig> {
        self.0.iter().find(|config| config.os.as_str() == os)
    }
}

impl TryFrom<Vec<SysmonConfig>> for SysmonConfigs {
    type Error = ContentError;

    fn try_from(configs: Vec<SysmonConfig>) -> Result<Self, ContentError> {
        Self::new(configs)
    }
}

impl From<SysmonConfigs> for Vec<SysmonConfig> {
    fn from(configs: SysmonConfigs) -> Self {
        configs.0
    }
}

/// The standalone Sysmon package a policy has Windows endpoints install,
/// `windows_sysmon_package`.
///
/// `version` is the Sysmon version, `size` at least 1, and `sources` not
/// empty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawWindowsSysmonPackage", into = "RawWindowsSysmonPackage")]
pub struct WindowsSysmonPackage {
    version: NonEmptyString,
    sha256: Hash32,
    size: PositiveInteger,
    sources: Vec<AbsoluteUrl>,
}

impl WindowsSysmonPackage {
    /// Creates the package.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::EmptyWindowsSysmonPackageSources`] if
    /// `sources` is empty.
    pub fn new(
        version: NonEmptyString,
        sha256: Hash32,
        size: PositiveInteger,
        sources: Vec<AbsoluteUrl>,
    ) -> Result<Self, ContentError> {
        if sources.is_empty() {
            return Err(ContentError::EmptyWindowsSysmonPackageSources);
        }
        Ok(Self {
            version,
            sha256,
            size,
            sources,
        })
    }

    /// Returns `version`, the Sysmon version of the package.
    #[must_use]
    pub fn version(&self) -> &NonEmptyString {
        &self.version
    }

    /// Returns `sha256`, the SHA-256 of the package file.
    #[must_use]
    pub fn sha256(&self) -> &Hash32 {
        &self.sha256
    }

    /// Returns `size`, the size of the package file in bytes.
    #[must_use]
    pub fn size(&self) -> PositiveInteger {
        self.size
    }

    /// Returns `sources`, where the package file is fetched from; never
    /// empty.
    #[must_use]
    pub fn sources(&self) -> &[AbsoluteUrl] {
        &self.sources
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RawWindowsSysmonPackage {
    version: NonEmptyString,
    sha256: Hash32,
    size: PositiveInteger,
    sources: Vec<AbsoluteUrl>,
}

impl TryFrom<RawWindowsSysmonPackage> for WindowsSysmonPackage {
    type Error = ContentError;

    fn try_from(raw: RawWindowsSysmonPackage) -> Result<Self, ContentError> {
        Self::new(raw.version, raw.sha256, raw.size, raw.sources)
    }
}

impl From<WindowsSysmonPackage> for RawWindowsSysmonPackage {
    fn from(package: WindowsSysmonPackage) -> Self {
        Self {
            version: package.version,
            sha256: package.sha256,
            size: package.size,
            sources: package.sources,
        }
    }
}

/// The audit settings of a policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSettings {
    /// Whether the Windows local audit policy is applied.
    pub windows_local_apply: bool,
    /// Whether the Linux auditd rules are applied.
    pub linux_auditd_rules: bool,
}

/// The content of a `senta-policy` document, signed by a customer key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyContent {
    /// The recovery epoch.
    pub recovery_epoch: Integer,
    /// The group the policy is for.
    pub group_id: LowerUuid,
    /// The policy version.
    pub version: Integer,
    /// How much is collected.
    pub collection_mode: PolicyCollectionMode,
    /// The Sysmon configuration of each operating system, at most one per
    /// `os`.
    pub sysmon_configs: SysmonConfigs,
    /// What the endpoint does with a standalone Sysmon already installed.
    pub existing_sysmon: ExistingSysmon,
    /// The standalone Sysmon package Windows endpoints install, or `None`
    /// when the policy deploys none; written only when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_sysmon_package: Option<WindowsSysmonPackage>,
    /// The names of the fields left out of each event kind, by kind number.
    ///
    /// The names the macOS kinds take, and what else a name takes out with
    /// it, are in the documentation of `senta_protocol::telemetry::macos`,
    /// under the `telemetry` feature.
    pub field_exclusions: BTreeMap<KindNumber, Vec<NonEmptyString>>,
    /// The audit settings.
    pub audit_settings: AuditSettings,
    /// The event ids collected from each event log channel, by channel name.
    pub event_log_channels: BTreeMap<NonEmptyString, Vec<u16>>,
    /// How the endpoint shows its status.
    pub status_ui: StatusUi,
    /// The optional host-state collection policy, omitted when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_state: Option<HostStatePolicy>,
    /// The optional collection-depth policy; the endpoint interprets absence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth: Option<DepthPolicy>,
    /// The optional self-protection policy; the endpoint interprets absence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_protection: Option<SelfProtectionPolicy>,
}

/// A collection-depth policy with sorted, unique ETW provider names.
///
/// Unknown provider names and an empty list are accepted. The endpoint
/// decides how to interpret them and the absence of this policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawDepthPolicy")]
pub struct DepthPolicy {
    amsi: bool,
    etw_disabled: Vec<NonEmptyString>,
}

impl DepthPolicy {
    /// Creates a collection-depth policy.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::UnsortedEtwDisabled`] if names are not in
    /// strictly increasing byte order, including when a name is repeated.
    pub fn new(amsi: bool, etw_disabled: Vec<NonEmptyString>) -> Result<Self, ContentError> {
        if etw_disabled.windows(2).any(|pair| {
            // `windows(2)` always yields exactly two elements.
            pair[0].as_str().as_bytes() >= pair[1].as_str().as_bytes()
        }) {
            return Err(ContentError::UnsortedEtwDisabled);
        }
        Ok(Self { amsi, etw_disabled })
    }

    /// Returns whether AMSI collection is enabled.
    #[must_use]
    pub fn amsi(&self) -> bool {
        self.amsi
    }

    /// Returns the disabled provider names in byte order.
    #[must_use]
    pub fn etw_disabled(&self) -> &[NonEmptyString] {
        &self.etw_disabled
    }
}

#[derive(Deserialize)]
struct RawDepthPolicy {
    amsi: bool,
    etw_disabled: Vec<NonEmptyString>,
}

impl TryFrom<RawDepthPolicy> for DepthPolicy {
    type Error = ContentError;

    fn try_from(raw: RawDepthPolicy) -> Result<Self, Self::Error> {
        Self::new(raw.amsi, raw.etw_disabled)
    }
}

/// A self-protection policy interpreted by the endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfProtectionPolicy {
    /// Whether self-protection is enabled.
    pub enabled: bool,
}

/// A host-state collection policy keyed by decimal record kind numbers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStatePolicy {
    /// Per-table settings; an empty map selects no tables.
    pub tables: BTreeMap<KindNumber, HostStateTable>,
}

/// The collection settings for one host-state table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStateTable {
    /// Whether the table is collected.
    pub enabled: bool,
    /// The positive collection interval in seconds.
    pub interval_secs: PositiveInteger,
}

// --- senta-assign -------------------------------------------------------------

/// The content of a `senta-assign` document, signed by a customer key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignContent {
    /// The recovery epoch.
    pub recovery_epoch: Integer,
    /// The endpoint assigned.
    pub endpoint_id: LowerUuid,
    /// The assignment version.
    pub version: Integer,
    /// The group the endpoint is assigned to.
    pub group_id: LowerUuid,
    /// The SHA-256 of the uninstall token.
    pub uninstall_token_sha256: Hash32,
}

// --- senta-addresses -----------------------------------------------------------

/// A control ingress entry of an address document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlEntry {
    /// Where to connect.
    pub address: Address,
    /// The DNS name the server's certificate is verified against.
    pub expected_name: DnsName,
}

/// A telemetry ingress entry of an address document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryEntry {
    /// The entry's id, which `HelloAck` names the entry by.
    pub entry_id: LowerUuid,
    /// Where to connect.
    pub address: Address,
    /// The DNS name the server's certificate is verified against.
    pub expected_name: DnsName,
}

/// The evidence store of an address document, `evidence_store`: the
/// object store endpoints upload evidence to.
///
/// `host` is the store's own name and port, which presigned upload URLs
/// name and the TLS server name is checked against; `entries` is where to
/// connect to reach it, not empty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawEvidenceStore", into = "RawEvidenceStore")]
pub struct EvidenceStore {
    host: EvidenceStoreHost,
    entries: Vec<Address>,
}

impl EvidenceStore {
    /// Creates the evidence store.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::EmptyEvidenceStoreEntries`] if `entries` is
    /// empty.
    pub fn new(host: EvidenceStoreHost, entries: Vec<Address>) -> Result<Self, ContentError> {
        if entries.is_empty() {
            return Err(ContentError::EmptyEvidenceStoreEntries);
        }
        Ok(Self { host, entries })
    }

    /// Returns `host`, the store's `<DNS name>:<port>`.
    #[must_use]
    pub fn host(&self) -> &EvidenceStoreHost {
        &self.host
    }

    /// Returns `entries`, the addresses to connect to; never empty.
    #[must_use]
    pub fn entries(&self) -> &[Address] {
        &self.entries
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RawEvidenceStore {
    host: EvidenceStoreHost,
    entries: Vec<Address>,
}

impl TryFrom<RawEvidenceStore> for EvidenceStore {
    type Error = ContentError;

    fn try_from(raw: RawEvidenceStore) -> Result<Self, ContentError> {
        Self::new(raw.host, raw.entries)
    }
}

impl From<EvidenceStore> for RawEvidenceStore {
    fn from(store: EvidenceStore) -> Self {
        Self {
            host: store.host,
            entries: store.entries,
        }
    }
}

/// The content of a `senta-addresses` document, signed by a customer key.
///
/// `trust_roots` is not empty, and no two telemetry entries have the same
/// `entry_id`. `evidence_store` is optional: when absent the document is
/// written without it, and an explicit `null` is rejected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawAddresses", into = "RawAddresses")]
pub struct AddressesContent {
    recovery_epoch: Integer,
    version: Integer,
    control_entries: Vec<ControlEntry>,
    telemetry_entries: Vec<TelemetryEntry>,
    trust_roots: Vec<CertificatePem>,
    distribution_points: Vec<AbsoluteUrl>,
    evidence_store: Option<EvidenceStore>,
}

impl AddressesContent {
    /// Creates the content.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::EmptyTrustRoots`] if `trust_roots` is empty,
    /// and [`ContentError::DuplicateEntryId`] if two telemetry entries have
    /// the same `entry_id`.
    pub fn new(
        recovery_epoch: Integer,
        version: Integer,
        control_entries: Vec<ControlEntry>,
        telemetry_entries: Vec<TelemetryEntry>,
        trust_roots: Vec<CertificatePem>,
        distribution_points: Vec<AbsoluteUrl>,
        evidence_store: Option<EvidenceStore>,
    ) -> Result<Self, ContentError> {
        if trust_roots.is_empty() {
            return Err(ContentError::EmptyTrustRoots);
        }
        let mut entry_ids = BTreeSet::new();
        if !telemetry_entries
            .iter()
            .all(|entry| entry_ids.insert(entry.entry_id))
        {
            return Err(ContentError::DuplicateEntryId);
        }
        Ok(Self {
            recovery_epoch,
            version,
            control_entries,
            telemetry_entries,
            trust_roots,
            distribution_points,
            evidence_store,
        })
    }

    /// Returns `recovery_epoch`.
    #[must_use]
    pub fn recovery_epoch(&self) -> Integer {
        self.recovery_epoch
    }

    /// Returns `version`.
    #[must_use]
    pub fn version(&self) -> Integer {
        self.version
    }

    /// Returns `control_entries`.
    #[must_use]
    pub fn control_entries(&self) -> &[ControlEntry] {
        &self.control_entries
    }

    /// Returns `telemetry_entries`.
    #[must_use]
    pub fn telemetry_entries(&self) -> &[TelemetryEntry] {
        &self.telemetry_entries
    }

    /// Returns `trust_roots`, never empty.
    #[must_use]
    pub fn trust_roots(&self) -> &[CertificatePem] {
        &self.trust_roots
    }

    /// Returns `distribution_points`.
    #[must_use]
    pub fn distribution_points(&self) -> &[AbsoluteUrl] {
        &self.distribution_points
    }

    /// Returns `evidence_store`, or `None` when the document has none.
    #[must_use]
    pub fn evidence_store(&self) -> Option<&EvidenceStore> {
        self.evidence_store.as_ref()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RawAddresses {
    recovery_epoch: Integer,
    version: Integer,
    control_entries: Vec<ControlEntry>,
    telemetry_entries: Vec<TelemetryEntry>,
    trust_roots: Vec<CertificatePem>,
    distribution_points: Vec<AbsoluteUrl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence_store: Option<EvidenceStore>,
}

impl TryFrom<RawAddresses> for AddressesContent {
    type Error = ContentError;

    fn try_from(raw: RawAddresses) -> Result<Self, ContentError> {
        Self::new(
            raw.recovery_epoch,
            raw.version,
            raw.control_entries,
            raw.telemetry_entries,
            raw.trust_roots,
            raw.distribution_points,
            raw.evidence_store,
        )
    }
}

impl From<AddressesContent> for RawAddresses {
    fn from(content: AddressesContent) -> Self {
        Self {
            recovery_epoch: content.recovery_epoch,
            version: content.version,
            control_entries: content.control_entries,
            telemetry_entries: content.telemetry_entries,
            trust_roots: content.trust_roots,
            distribution_points: content.distribution_points,
            evidence_store: content.evidence_store,
        }
    }
}

// --- senta-update ------------------------------------------------------------

/// Whom an update is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UpdateTarget {
    /// Every endpoint of a group, written as `group_id`.
    Group(LowerUuid),
    /// One endpoint, written as `endpoint_id`.
    Endpoint(LowerUuid),
}

/// The package of an update for one platform, an entry of `packages`.
///
/// `platform` is a lowercase `<os>-<arch>-<format>` string, such as
/// `windows-x86_64-msi`, of which only emptiness is checked: a platform
/// the endpoint does not know is kept, and the endpoint looks only at the
/// entry of its own. `size` is at least 1, and `sources` is not empty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawUpdatePackage", into = "RawUpdatePackage")]
pub struct UpdatePackage {
    platform: NonEmptyString,
    sha256: Hash32,
    size: PositiveInteger,
    sources: Vec<AbsoluteUrl>,
}

impl UpdatePackage {
    /// Creates the package.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::EmptyPackageSources`] if `sources` is empty.
    pub fn new(
        platform: NonEmptyString,
        sha256: Hash32,
        size: PositiveInteger,
        sources: Vec<AbsoluteUrl>,
    ) -> Result<Self, ContentError> {
        if sources.is_empty() {
            return Err(ContentError::EmptyPackageSources);
        }
        Ok(Self {
            platform,
            sha256,
            size,
            sources,
        })
    }

    /// Returns `platform`, the platform the package is for.
    #[must_use]
    pub fn platform(&self) -> &NonEmptyString {
        &self.platform
    }

    /// Returns `sha256`, the SHA-256 of the package.
    #[must_use]
    pub fn sha256(&self) -> &Hash32 {
        &self.sha256
    }

    /// Returns `size`, the size of the package in bytes.
    #[must_use]
    pub fn size(&self) -> PositiveInteger {
        self.size
    }

    /// Returns `sources`, where the package is fetched from; never empty.
    #[must_use]
    pub fn sources(&self) -> &[AbsoluteUrl] {
        &self.sources
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RawUpdatePackage {
    platform: NonEmptyString,
    sha256: Hash32,
    size: PositiveInteger,
    sources: Vec<AbsoluteUrl>,
}

impl TryFrom<RawUpdatePackage> for UpdatePackage {
    type Error = ContentError;

    fn try_from(raw: RawUpdatePackage) -> Result<Self, ContentError> {
        Self::new(raw.platform, raw.sha256, raw.size, raw.sources)
    }
}

impl From<UpdatePackage> for RawUpdatePackage {
    fn from(package: UpdatePackage) -> Self {
        Self {
            platform: package.platform,
            sha256: package.sha256,
            size: package.size,
            sources: package.sources,
        }
    }
}

/// What an update with a `target_version` installs: that version, and its
/// package for each platform, `packages`.
///
/// `packages` is not empty and repeats no `platform`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateRelease {
    target_version: SemVer,
    packages: Vec<UpdatePackage>,
}

impl UpdateRelease {
    /// Creates the release, its packages in the order given.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::EmptyPackages`] if `packages` is empty, and
    /// [`ContentError::DuplicatePlatform`] if two packages have the same
    /// `platform`.
    pub fn new(target_version: SemVer, packages: Vec<UpdatePackage>) -> Result<Self, ContentError> {
        if packages.is_empty() {
            return Err(ContentError::EmptyPackages);
        }
        let mut platforms = BTreeSet::new();
        if !packages
            .iter()
            .all(|package| platforms.insert(&package.platform))
        {
            return Err(ContentError::DuplicatePlatform);
        }
        Ok(Self {
            target_version,
            packages,
        })
    }

    /// Returns `target_version`, the version to install.
    #[must_use]
    pub fn target_version(&self) -> &SemVer {
        &self.target_version
    }

    /// Returns `packages`, in the order written; never empty.
    #[must_use]
    pub fn packages(&self) -> &[UpdatePackage] {
        &self.packages
    }

    /// Returns the package whose `platform` is exactly `platform`, if any.
    #[must_use]
    pub fn package(&self, platform: &str) -> Option<&UpdatePackage> {
        self.packages
            .iter()
            .find(|package| package.platform.as_str() == platform)
    }
}

/// The content of a `senta-update` document, signed by a customer key.
///
/// It names exactly one of `group_id` and `endpoint_id`. Its
/// `target_version` is a SemVer version together with `packages`, or an
/// explicit `null` without `packages`, which releases the endpoint from a
/// pinned version and only an update to an endpoint may have. `expires_at`
/// is not before `issued_at`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawUpdate", into = "RawUpdate")]
pub struct UpdateContent {
    recovery_epoch: Integer,
    version: Integer,
    target: UpdateTarget,
    release: Option<UpdateRelease>,
    rollback: bool,
    issued_at: UtcTimestamp,
    expires_at: UtcTimestamp,
}

impl UpdateContent {
    /// Creates the content; `release` is `None` for a `null`
    /// `target_version`.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::NullTargetVersionForGroup`] if `release` is
    /// `None` and `target` a group, and
    /// [`ContentError::ExpiresBeforeIssued`] if `expires_at` is before
    /// `issued_at`.
    pub fn new(
        recovery_epoch: Integer,
        version: Integer,
        target: UpdateTarget,
        release: Option<UpdateRelease>,
        rollback: bool,
        issued_at: UtcTimestamp,
        expires_at: UtcTimestamp,
    ) -> Result<Self, ContentError> {
        if release.is_none() && matches!(target, UpdateTarget::Group(_)) {
            return Err(ContentError::NullTargetVersionForGroup);
        }
        check_window(issued_at, expires_at)?;
        Ok(Self {
            recovery_epoch,
            version,
            target,
            release,
            rollback,
            issued_at,
            expires_at,
        })
    }

    /// Returns `recovery_epoch`.
    #[must_use]
    pub fn recovery_epoch(&self) -> Integer {
        self.recovery_epoch
    }

    /// Returns `version`.
    #[must_use]
    pub fn version(&self) -> Integer {
        self.version
    }

    /// Returns whom the update is for.
    #[must_use]
    pub fn target(&self) -> UpdateTarget {
        self.target
    }

    /// Returns the release, or `None` when `target_version` is `null`.
    #[must_use]
    pub fn release(&self) -> Option<&UpdateRelease> {
        self.release.as_ref()
    }

    /// Returns `target_version`, or `None` when it is `null`.
    #[must_use]
    pub fn target_version(&self) -> Option<&SemVer> {
        self.release.as_ref().map(UpdateRelease::target_version)
    }

    /// Returns `packages`, or an empty slice when `target_version` is
    /// `null` and the update has none.
    #[must_use]
    pub fn packages(&self) -> &[UpdatePackage] {
        self.release.as_ref().map_or(&[], UpdateRelease::packages)
    }

    /// Returns `rollback`.
    #[must_use]
    pub fn rollback(&self) -> bool {
        self.rollback
    }

    /// Returns `issued_at`.
    #[must_use]
    pub fn issued_at(&self) -> Timestamp {
        self.issued_at.get()
    }

    /// Returns `expires_at`.
    #[must_use]
    pub fn expires_at(&self) -> Timestamp {
        self.expires_at.get()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RawUpdate {
    recovery_epoch: Integer,
    version: Integer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group_id: Option<LowerUuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint_id: Option<LowerUuid>,
    // Required: without `#[serde(default)]`, a missing key is an error, and
    // `null` is the only explicit null any content accepts.
    target_version: Nullable<SemVer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    packages: Option<Vec<UpdatePackage>>,
    rollback: bool,
    issued_at: UtcTimestamp,
    expires_at: UtcTimestamp,
}

impl TryFrom<RawUpdate> for UpdateContent {
    type Error = ContentError;

    fn try_from(raw: RawUpdate) -> Result<Self, ContentError> {
        let target = match (raw.group_id, raw.endpoint_id) {
            (Some(group_id), None) => UpdateTarget::Group(group_id),
            (None, Some(endpoint_id)) => UpdateTarget::Endpoint(endpoint_id),
            _ => return Err(ContentError::UpdateTarget),
        };
        let release = match (raw.target_version, raw.packages) {
            (Nullable::Value(target_version), Some(packages)) => {
                Some(UpdateRelease::new(target_version, packages)?)
            }
            (Nullable::Value(_), None) => return Err(ContentError::MissingPackages),
            (_, None) => None,
            (_, Some(_)) => return Err(ContentError::UnexpectedPackages),
        };
        Self::new(
            raw.recovery_epoch,
            raw.version,
            target,
            release,
            raw.rollback,
            raw.issued_at,
            raw.expires_at,
        )
    }
}

impl From<UpdateContent> for RawUpdate {
    fn from(content: UpdateContent) -> Self {
        let (group_id, endpoint_id) = match content.target {
            UpdateTarget::Group(group_id) => (Some(group_id), None),
            UpdateTarget::Endpoint(endpoint_id) => (None, Some(endpoint_id)),
        };
        let (target_version, packages) = match content.release {
            Some(release) => (
                Nullable::Value(release.target_version),
                Some(release.packages),
            ),
            None => (Nullable::Null, None),
        };
        Self {
            recovery_epoch: content.recovery_epoch,
            version: content.version,
            group_id,
            endpoint_id,
            target_version,
            packages,
            rollback: content.rollback,
            issued_at: content.issued_at,
            expires_at: content.expires_at,
        }
    }
}

// --- senta-command ----------------------------------------------------------

/// The kind of a command, as written in `kind`.
///
/// Every kind but `diagnose`, including `run_script`, has a fifteen-minute
/// maximum signed lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CommandKind {
    /// `isolate`.
    Isolate,
    /// `release_isolation`.
    ReleaseIsolation,
    /// `list_processes`.
    ListProcesses,
    /// `kill_process`.
    KillProcess,
    /// `quarantine_file`.
    QuarantineFile,
    /// `restore_file`.
    RestoreFile,
    /// `diagnose`.
    Diagnose,
    /// `collect_file`.
    CollectFile,
    /// `collect_triage`.
    CollectTriage,
    /// `collect_memory`.
    CollectMemory,
    /// `upload_evidence`.
    UploadEvidence,
    /// `cancel_evidence`.
    CancelEvidence,
    /// `run_script`.
    RunScript,
    /// `open_shell`.
    OpenShell,
    /// `run_query`.
    RunQuery,
}

string_enum!(CommandKind, "a command kind", {
    Isolate => "isolate",
    ReleaseIsolation => "release_isolation",
    ListProcesses => "list_processes",
    KillProcess => "kill_process",
    QuarantineFile => "quarantine_file",
    RestoreFile => "restore_file",
    Diagnose => "diagnose",
    CollectFile => "collect_file",
    CollectTriage => "collect_triage",
    CollectMemory => "collect_memory",
    UploadEvidence => "upload_evidence",
    CancelEvidence => "cancel_evidence",
    RunScript => "run_script",
    OpenShell => "open_shell",
    RunQuery => "run_query",
});

/// The `args` of a `diagnose` command: the empty object `{}`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DiagnoseArgs {}

/// The `args` of a `release_isolation` command: the empty object `{}`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ReleaseIsolationArgs {}

/// The arguments for applying network isolation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IsolateArgs {
    /// The destinations allowed through isolation.
    pub allow: Vec<crate::response::AllowEntry>,
    /// The SHA-256 of the local release token.
    pub release_token_sha256: Hash32,
}

/// The arguments for listing processes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ListProcessesArgs {
    /// Whether to include command lines.
    pub include_command_line: bool,
}

/// A nonempty process key byte value as unpadded base64url.
///
/// It is a Sysmon ProcessGuid, or on macOS the 24 bytes that
/// `senta_protocol::telemetry::macos::macos_process_key` makes: the boot
/// session UUID (16 bytes), the pid (4 bytes) and the pidversion (4 bytes),
/// both integers big-endian. Only that it is not empty is checked.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "Base64UrlBytes", into = "Base64UrlBytes")]
pub struct CommandProcessKey(Base64UrlBytes);

impl CommandProcessKey {
    /// Returns the process key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl TryFrom<Base64UrlBytes> for CommandProcessKey {
    type Error = ContentError;

    fn try_from(value: Base64UrlBytes) -> Result<Self, Self::Error> {
        if value.as_bytes().is_empty() {
            Err(ContentError::CommandArgs)
        } else {
            Ok(Self(value))
        }
    }
}

impl From<CommandProcessKey> for Base64UrlBytes {
    fn from(value: CommandProcessKey) -> Self {
        value.0
    }
}

/// The identity of a process to terminate.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawProcessTarget", into = "RawProcessTarget")]
pub enum ProcessTarget {
    /// A process key: a Sysmon ProcessGuid, or the macOS value
    /// [`CommandProcessKey`] describes.
    ProcessKey(CommandProcessKey),
    /// A process matched by all three identity fields.
    Pid {
        /// The process id.
        pid: u32,
        /// The process start time.
        start_time: UtcTimestamp,
        /// The executable path.
        image_path: NonEmptyString,
    },
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct RawProcessTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    process_key: Option<CommandProcessKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    start_time: Option<UtcTimestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image_path: Option<NonEmptyString>,
}

impl TryFrom<RawProcessTarget> for ProcessTarget {
    type Error = ContentError;

    fn try_from(raw: RawProcessTarget) -> Result<Self, Self::Error> {
        match (raw.process_key, raw.pid, raw.start_time, raw.image_path) {
            (Some(key), None, None, None) => Ok(Self::ProcessKey(key)),
            (None, Some(pid), Some(start_time), Some(image_path)) => Ok(Self::Pid {
                pid,
                start_time,
                image_path,
            }),
            _ => Err(ContentError::CommandArgs),
        }
    }
}

impl From<ProcessTarget> for RawProcessTarget {
    fn from(value: ProcessTarget) -> Self {
        match value {
            ProcessTarget::ProcessKey(key) => Self {
                process_key: Some(key),
                ..Self::default()
            },
            ProcessTarget::Pid {
                pid,
                start_time,
                image_path,
            } => Self {
                pid: Some(pid),
                start_time: Some(start_time),
                image_path: Some(image_path),
                ..Self::default()
            },
        }
    }
}

/// The arguments for terminating a process.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KillProcessArgs {
    /// The process identity.
    pub target: ProcessTarget,
    /// Whether to terminate descendants too.
    pub tree: bool,
}

/// The arguments for quarantining a file.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QuarantineFileArgs {
    /// The original path.
    pub path: NonEmptyString,
    /// The expected SHA-256, if supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Hash32>,
}

/// The arguments for restoring a quarantined file.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RestoreFileArgs {
    /// The quarantine identifier.
    pub quarantine_id: LowerUuid,
}

/// The arguments for collecting one file as evidence.
///
/// `max_bytes` is from 1 to [`MAX_COLLECT_FILE_BYTES`], which
/// [`CommandContent::new`] checks. The path rules are the endpoint's to
/// check.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CollectFileArgs {
    /// The evidence id the collection is stored under.
    pub evidence_id: LowerUuid,
    /// The path of the file to collect.
    pub path: NonEmptyString,
    /// The largest evidence file the collection may make, in bytes.
    pub max_bytes: u64,
}

/// The set of files a triage collection gathers.
///
/// Closed: a value other than these is a schema error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TriageProfile {
    /// `standard`.
    Standard,
}

string_enum!(TriageProfile, "`standard`", {
    Standard => "standard",
});

/// The arguments for collecting a triage bundle as evidence.
///
/// `max_bytes` is from 1 to [`MAX_COLLECT_TRIAGE_BYTES`], which
/// [`CommandContent::new`] checks.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CollectTriageArgs {
    /// The evidence id the collection is stored under.
    pub evidence_id: LowerUuid,
    /// What the triage gathers.
    pub profile: TriageProfile,
    /// The largest evidence file the collection may make, in bytes.
    pub max_bytes: u64,
}

/// The arguments for collecting the host's memory as evidence.
///
/// `max_bytes` is from 1 to [`MAX_COLLECT_MEMORY_BYTES`], which
/// [`CommandContent::new`] checks.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CollectMemoryArgs {
    /// The evidence id the collection is stored under.
    pub evidence_id: LowerUuid,
    /// The largest evidence file the collection may make, in bytes.
    pub max_bytes: u64,
}

/// One part of an `upload_evidence` command: its number and the presigned
/// URL to upload it to.
///
/// `number` is from 1 to [`MAX_UPLOAD_PARTS`], which
/// [`CommandContent::new`] checks. The URL's authority, path and part
/// number are the endpoint's to check.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UploadPart {
    /// The part number, counting from 1.
    pub number: u16,
    /// The presigned URL, exactly as it was signed.
    pub url: HttpsUrl,
}

/// The arguments for uploading staged evidence.
///
/// [`CommandContent::new`] checks that `parts` has 1 to
/// [`MAX_UPLOAD_PARTS`] entries whose numbers increase strictly, and that
/// `part_size` is one the part size rule can give: a whole number of MiB
/// from [`MIN_PART_SIZE`](super::MIN_PART_SIZE) to
/// [`MAX_PART_SIZE`](super::MAX_PART_SIZE). The numbers need not
/// start at 1 or be consecutive: a command sent again carries only the
/// parts left.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UploadEvidenceArgs {
    /// The evidence to upload.
    pub evidence_id: LowerUuid,
    /// The size of every part but the last, in bytes.
    pub part_size: u64,
    /// The parts to upload, by increasing number.
    pub parts: Vec<UploadPart>,
}

/// The arguments for cancelling an evidence collection or upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CancelEvidenceArgs {
    /// The evidence whose collection or upload is cancelled.
    pub evidence_id: LowerUuid,
}

/// The interpreter of a signed script command.
///
/// Closed: a value other than these is a schema error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScriptInterpreter {
    /// `powershell`.
    PowerShell,
    /// `sh`.
    Sh,
}

string_enum!(ScriptInterpreter, "`powershell` or `sh`", {
    PowerShell => "powershell",
    Sh => "sh",
});

/// The arguments for executing a customer-signed script.
///
/// [`CommandContent::new`] checks the body, its SHA-256, parameter bounds
/// and timeout. Parameters are passed as environment variables by the
/// endpoint. Interpreter/OS pairing and library-specific parameter rules
/// are the caller's responsibility.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RunScriptArgs {
    /// The script library identifier.
    pub script_id: LowerUuid,
    /// The script library revision, at least 1.
    pub revision: PositiveInteger,
    /// The interpreter to run.
    pub interpreter: ScriptInterpreter,
    /// The UTF-8 body, at most 64 KiB, without a leading U+FEFF.
    pub body: String,
    /// The SHA-256 of the body's UTF-8 bytes.
    pub body_sha256: Hash32,
    /// Up to 16 environment parameters with uppercase ASCII names.
    pub params: BTreeMap<String, String>,
    /// The execution timeout, from 60 through 3,600 seconds.
    pub timeout_secs: u32,
}

/// The interpreter of an interactive shell. OS pairing is the endpoint's responsibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShellInterpreter {
    /// PowerShell.
    PowerShell,
    /// Windows command interpreter.
    Cmd,
    /// POSIX shell.
    Sh,
}
string_enum!(ShellInterpreter, "a shell interpreter", { PowerShell => "powershell", Cmd => "cmd", Sh => "sh" });

/// The arguments for opening an interactive shell, checked by [`CommandContent::new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OpenShellArgs {
    /// A version 4 session UUID.
    pub session_id: LowerUuid,
    /// The interpreter to run.
    pub shell: ShellInterpreter,
    /// The hybrid group.
    pub kem: ShellKem,
    /// The encapsulation key followed by the classical public key.
    pub client_share: Base64UrlArray<1216>,
    /// Terminal columns, from 1 through 1,000.
    pub cols: u16,
    /// Terminal rows, from 1 through 1,000.
    pub rows: u16,
    /// Display name: 1–64 scalar values, without Cc controls.
    pub requester: String,
}

/// The required query arguments, checked by [`CommandContent::new`]. No defaults are filled in.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RunQueryArgs {
    /// SQL: 1–16,384 UTF-8 bytes, without NUL.
    pub sql: String,
    /// Row limit: 1–10,000.
    pub max_rows: u32,
    /// Timeout: 1–120 seconds.
    pub timeout_secs: u32,
    /// Whether access to sensitive tables is authorized.
    pub sensitive_tables: bool,
}

/// What a command does: its `kind` with the `args` of that kind.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
// Keep the specified by-value argument API; the fixed hybrid share dominates its size.
#[allow(clippy::large_enum_variant)]
pub enum CommandAction {
    /// `kind` `isolate`.
    Isolate(IsolateArgs),
    /// `kind` `release_isolation`.
    ReleaseIsolation(ReleaseIsolationArgs),
    /// `kind` `list_processes`.
    ListProcesses(ListProcessesArgs),
    /// `kind` `kill_process`.
    KillProcess(KillProcessArgs),
    /// `kind` `quarantine_file`.
    QuarantineFile(QuarantineFileArgs),
    /// `kind` `restore_file`.
    RestoreFile(RestoreFileArgs),
    /// `kind` `diagnose`.
    Diagnose(DiagnoseArgs),
    /// `kind` `collect_file`.
    CollectFile(CollectFileArgs),
    /// `kind` `collect_triage`.
    CollectTriage(CollectTriageArgs),
    /// `kind` `collect_memory`.
    CollectMemory(CollectMemoryArgs),
    /// `kind` `upload_evidence`.
    UploadEvidence(UploadEvidenceArgs),
    /// `kind` `cancel_evidence`.
    CancelEvidence(CancelEvidenceArgs),
    /// `kind` `run_script`.
    RunScript(RunScriptArgs),
    /// `kind` `open_shell`.
    OpenShell(OpenShellArgs),
    /// `kind` `run_query`.
    RunQuery(RunQueryArgs),
}

impl CommandAction {
    /// Returns the kind.
    #[must_use]
    pub fn kind(&self) -> CommandKind {
        match self {
            Self::Isolate(_) => CommandKind::Isolate,
            Self::ReleaseIsolation(_) => CommandKind::ReleaseIsolation,
            Self::ListProcesses(_) => CommandKind::ListProcesses,
            Self::KillProcess(_) => CommandKind::KillProcess,
            Self::QuarantineFile(_) => CommandKind::QuarantineFile,
            Self::RestoreFile(_) => CommandKind::RestoreFile,
            Self::Diagnose(_) => CommandKind::Diagnose,
            Self::CollectFile(_) => CommandKind::CollectFile,
            Self::CollectTriage(_) => CommandKind::CollectTriage,
            Self::CollectMemory(_) => CommandKind::CollectMemory,
            Self::UploadEvidence(_) => CommandKind::UploadEvidence,
            Self::CancelEvidence(_) => CommandKind::CancelEvidence,
            Self::RunScript(_) => CommandKind::RunScript,
            Self::OpenShell(_) => CommandKind::OpenShell,
            Self::RunQuery(_) => CommandKind::RunQuery,
        }
    }

    /// Checks the argument rules of each command kind.
    fn check_args(&self) -> Result<(), ContentError> {
        let valid = match self {
            Self::CollectFile(args) => (1..=MAX_COLLECT_FILE_BYTES).contains(&args.max_bytes),
            Self::CollectTriage(args) => (1..=MAX_COLLECT_TRIAGE_BYTES).contains(&args.max_bytes),
            Self::CollectMemory(args) => (1..=MAX_COLLECT_MEMORY_BYTES).contains(&args.max_bytes),
            Self::UploadEvidence(args) => {
                let mut last = 0;
                is_upload_part_size(args.part_size)
                    && !args.parts.is_empty()
                    && args.parts.len() <= usize::from(MAX_UPLOAD_PARTS)
                    && args.parts.iter().all(|part| {
                        let increasing = part.number > last && part.number <= MAX_UPLOAD_PARTS;
                        last = part.number;
                        increasing
                    })
            }
            Self::OpenShell(args) => {
                args.session_id.get().get_version_num() == 4
                    && (1..=MAX_SHELL_TERMINAL_SIZE).contains(&args.cols)
                    && (1..=MAX_SHELL_TERMINAL_SIZE).contains(&args.rows)
                    && (1..=MAX_SHELL_REQUESTER_CHARS).contains(&args.requester.chars().count())
                    && !args.requester.chars().any(char::is_control)
            }
            Self::RunQuery(args) => {
                (1..=MAX_QUERY_SQL_BYTES).contains(&args.sql.len())
                    && !args.sql.contains('\0')
                    && (1..=MAX_QUERY_ROWS).contains(&args.max_rows)
                    && (1..=MAX_QUERY_TIMEOUT_SECS).contains(&args.timeout_secs)
            }
            Self::RunScript(args) => {
                args.body.len() <= MAX_SCRIPT_BODY_BYTES
                    && !args.body.starts_with('\u{feff}')
                    && aws_lc_rs::constant_time::verify_slices_are_equal(
                        &Sha256::digest(args.body.as_bytes()),
                        args.body_sha256.get(),
                    )
                    .is_ok()
                    && args.params.len() <= MAX_SCRIPT_PARAMS
                    && args.params.iter().all(|(name, value)| {
                        !name.is_empty()
                            && name.len() <= MAX_SCRIPT_PARAM_NAME_LEN
                            && name.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
                            && name
                                .bytes()
                                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                            && value.len() <= MAX_SCRIPT_PARAM_VALUE_BYTES
                            && !value.contains('\0')
                    })
                    && (MIN_SCRIPT_TIMEOUT_SECS..=MAX_SCRIPT_TIMEOUT_SECS)
                        .contains(&args.timeout_secs)
            }
            Self::Isolate(_)
            | Self::ReleaseIsolation(_)
            | Self::ListProcesses(_)
            | Self::KillProcess(_)
            | Self::QuarantineFile(_)
            | Self::RestoreFile(_)
            | Self::Diagnose(_)
            | Self::CancelEvidence(_) => true,
        };
        if valid {
            Ok(())
        } else {
            Err(ContentError::CommandArgs)
        }
    }
}

/// The content of a `senta-command` document, signed by a customer key.
///
/// `expires_at` is not before `issued_at`; response kinds, every kind but
/// `diagnose`, live at most fifteen minutes. Evidence arguments keep to
/// their bounds; `run_script` checks its body hash, leading BOM, parameter
/// names and values, and execution timeout. Shell and query arguments enforce
/// the bounds documented on [`OpenShellArgs`] and [`RunQueryArgs`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawCommand", into = "RawCommand")]
pub struct CommandContent {
    command_id: LowerUuid,
    endpoint_id: LowerUuid,
    seq: Integer,
    issued_at: UtcTimestamp,
    expires_at: UtcTimestamp,
    recovery_epoch: Integer,
    action: CommandAction,
}

impl CommandContent {
    /// Creates the content.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::ExpiresBeforeIssued`] if `expires_at` is
    /// before `issued_at`.
    /// Returns [`ContentError::ResponseCommandLifetime`] for a response kind
    /// whose lifetime exceeds fifteen minutes.
    /// Returns [`ContentError::CommandArgs`] for evidence `args` out of
    /// bounds: a `max_bytes` of 0 or above its kind's limit, an
    /// `upload_evidence` with no parts or more than 200, a part number of 0,
    /// above 200 or not above the one before, or a `part_size` the part size
    /// rule cannot give. Also returns it for `run_script` with a body above
    /// 65,536 UTF-8 bytes, a leading U+FEFF, a mismatched SHA-256, more than
    /// 16 parameters, a name outside `^[A-Z][A-Z0-9_]{0,31}$`, a value above
    /// 1,024 UTF-8 bytes or containing NUL, or a timeout outside 60–3,600
    /// seconds. Also returns it for invalid shell or query arguments as documented
    /// on [`OpenShellArgs`] and [`RunQueryArgs`].
    pub fn new(
        command_id: LowerUuid,
        endpoint_id: LowerUuid,
        seq: Integer,
        issued_at: UtcTimestamp,
        expires_at: UtcTimestamp,
        recovery_epoch: Integer,
        action: CommandAction,
    ) -> Result<Self, ContentError> {
        check_window(issued_at, expires_at)?;
        action.check_args()?;
        if action.kind() != CommandKind::Diagnose
            && expires_at.get().duration_since(issued_at.get())
                > super::window::MAX_RESPONSE_COMMAND_LIFETIME
        {
            return Err(ContentError::ResponseCommandLifetime);
        }
        Ok(Self {
            command_id,
            endpoint_id,
            seq,
            issued_at,
            expires_at,
            recovery_epoch,
            action,
        })
    }

    /// Returns `command_id`.
    #[must_use]
    pub fn command_id(&self) -> LowerUuid {
        self.command_id
    }

    /// Returns `endpoint_id`.
    #[must_use]
    pub fn endpoint_id(&self) -> LowerUuid {
        self.endpoint_id
    }

    /// Returns `seq`.
    #[must_use]
    pub fn seq(&self) -> Integer {
        self.seq
    }

    /// Returns `issued_at`.
    #[must_use]
    pub fn issued_at(&self) -> Timestamp {
        self.issued_at.get()
    }

    /// Returns `expires_at`.
    #[must_use]
    pub fn expires_at(&self) -> Timestamp {
        self.expires_at.get()
    }

    /// Returns `recovery_epoch`.
    #[must_use]
    pub fn recovery_epoch(&self) -> Integer {
        self.recovery_epoch
    }

    /// Returns `kind`.
    #[must_use]
    pub fn kind(&self) -> CommandKind {
        self.action.kind()
    }

    /// Returns the kind with its `args`.
    #[must_use]
    pub fn action(&self) -> &CommandAction {
        &self.action
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RawCommand {
    command_id: LowerUuid,
    endpoint_id: LowerUuid,
    seq: Integer,
    issued_at: UtcTimestamp,
    expires_at: UtcTimestamp,
    recovery_epoch: Integer,
    kind: CommandKind,
    args: RawCommandArgs,
}

// Every possible argument field is typed before dispatch, so the strict
// parser checks unknown fields, nulls and numeric spellings without an
// untyped serde buffer. Dispatch then requires exactly the kind's fields.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct RawCommandArgs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allow: Option<Vec<crate::response::AllowEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    release_token_sha256: Option<Hash32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    include_command_line: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<ProcessTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tree: Option<bool>,
    // `evidence_id` comes first of the fields of the evidence kinds, and
    // before `path`, which `collect_file` shares with `quarantine_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence_id: Option<LowerUuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path: Option<NonEmptyString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<Hash32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quarantine_id: Option<LowerUuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<TriageProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    part_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parts: Option<Vec<UploadPart>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    script_id: Option<LowerUuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revision: Option<PositiveInteger>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    interpreter: Option<ScriptInterpreter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body_sha256: Option<Hash32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    params: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_id: Option<LowerUuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shell: Option<ShellInterpreter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kem: Option<ShellKem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_share: Option<Base64UrlArray<1216>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cols: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rows: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    requester: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sql: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_rows: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timeout_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sensitive_tables: Option<bool>,
}

impl RawCommandArgs {
    fn into_action(mut self, kind: CommandKind) -> Result<CommandAction, ContentError> {
        let action = match kind {
            CommandKind::Diagnose => CommandAction::Diagnose(DiagnoseArgs {}),
            CommandKind::ReleaseIsolation => {
                CommandAction::ReleaseIsolation(ReleaseIsolationArgs {})
            }
            CommandKind::Isolate => CommandAction::Isolate(IsolateArgs {
                allow: self.allow.take().ok_or(ContentError::CommandArgs)?,
                release_token_sha256: self
                    .release_token_sha256
                    .take()
                    .ok_or(ContentError::CommandArgs)?,
            }),
            CommandKind::ListProcesses => CommandAction::ListProcesses(ListProcessesArgs {
                include_command_line: self
                    .include_command_line
                    .take()
                    .ok_or(ContentError::CommandArgs)?,
            }),
            CommandKind::KillProcess => CommandAction::KillProcess(KillProcessArgs {
                target: self.target.take().ok_or(ContentError::CommandArgs)?,
                tree: self.tree.take().ok_or(ContentError::CommandArgs)?,
            }),
            CommandKind::QuarantineFile => CommandAction::QuarantineFile(QuarantineFileArgs {
                path: self.path.take().ok_or(ContentError::CommandArgs)?,
                sha256: self.sha256.take(),
            }),
            CommandKind::RestoreFile => CommandAction::RestoreFile(RestoreFileArgs {
                quarantine_id: self.quarantine_id.take().ok_or(ContentError::CommandArgs)?,
            }),
            CommandKind::CollectFile => CommandAction::CollectFile(CollectFileArgs {
                evidence_id: self.evidence_id.take().ok_or(ContentError::CommandArgs)?,
                path: self.path.take().ok_or(ContentError::CommandArgs)?,
                max_bytes: self.max_bytes.take().ok_or(ContentError::CommandArgs)?,
            }),
            CommandKind::CollectTriage => CommandAction::CollectTriage(CollectTriageArgs {
                evidence_id: self.evidence_id.take().ok_or(ContentError::CommandArgs)?,
                profile: self.profile.take().ok_or(ContentError::CommandArgs)?,
                max_bytes: self.max_bytes.take().ok_or(ContentError::CommandArgs)?,
            }),
            CommandKind::CollectMemory => CommandAction::CollectMemory(CollectMemoryArgs {
                evidence_id: self.evidence_id.take().ok_or(ContentError::CommandArgs)?,
                max_bytes: self.max_bytes.take().ok_or(ContentError::CommandArgs)?,
            }),
            CommandKind::UploadEvidence => CommandAction::UploadEvidence(UploadEvidenceArgs {
                evidence_id: self.evidence_id.take().ok_or(ContentError::CommandArgs)?,
                part_size: self.part_size.take().ok_or(ContentError::CommandArgs)?,
                parts: self.parts.take().ok_or(ContentError::CommandArgs)?,
            }),
            CommandKind::OpenShell => CommandAction::OpenShell(OpenShellArgs {
                session_id: self.session_id.take().ok_or(ContentError::CommandArgs)?,
                shell: self.shell.take().ok_or(ContentError::CommandArgs)?,
                kem: self.kem.take().ok_or(ContentError::CommandArgs)?,
                client_share: self.client_share.take().ok_or(ContentError::CommandArgs)?,
                cols: self.cols.take().ok_or(ContentError::CommandArgs)?,
                rows: self.rows.take().ok_or(ContentError::CommandArgs)?,
                requester: self.requester.take().ok_or(ContentError::CommandArgs)?,
            }),
            CommandKind::RunQuery => CommandAction::RunQuery(RunQueryArgs {
                sql: self.sql.take().ok_or(ContentError::CommandArgs)?,
                max_rows: self.max_rows.take().ok_or(ContentError::CommandArgs)?,
                timeout_secs: self.timeout_secs.take().ok_or(ContentError::CommandArgs)?,
                sensitive_tables: self
                    .sensitive_tables
                    .take()
                    .ok_or(ContentError::CommandArgs)?,
            }),
            CommandKind::RunScript => CommandAction::RunScript(RunScriptArgs {
                script_id: self.script_id.take().ok_or(ContentError::CommandArgs)?,
                revision: self.revision.take().ok_or(ContentError::CommandArgs)?,
                interpreter: self.interpreter.take().ok_or(ContentError::CommandArgs)?,
                body: self.body.take().ok_or(ContentError::CommandArgs)?,
                body_sha256: self.body_sha256.take().ok_or(ContentError::CommandArgs)?,
                params: self.params.take().ok_or(ContentError::CommandArgs)?,
                timeout_secs: self.timeout_secs.take().ok_or(ContentError::CommandArgs)?,
            }),
            CommandKind::CancelEvidence => CommandAction::CancelEvidence(CancelEvidenceArgs {
                evidence_id: self.evidence_id.take().ok_or(ContentError::CommandArgs)?,
            }),
        };
        if self != Self::default() {
            return Err(ContentError::CommandArgs);
        }
        Ok(action)
    }
}

impl From<CommandAction> for RawCommandArgs {
    fn from(action: CommandAction) -> Self {
        match action {
            CommandAction::Diagnose(_) | CommandAction::ReleaseIsolation(_) => Self::default(),
            CommandAction::Isolate(args) => Self {
                allow: Some(args.allow),
                release_token_sha256: Some(args.release_token_sha256),
                ..Self::default()
            },
            CommandAction::ListProcesses(args) => Self {
                include_command_line: Some(args.include_command_line),
                ..Self::default()
            },
            CommandAction::KillProcess(args) => Self {
                target: Some(args.target),
                tree: Some(args.tree),
                ..Self::default()
            },
            CommandAction::QuarantineFile(args) => Self {
                path: Some(args.path),
                sha256: args.sha256,
                ..Self::default()
            },
            CommandAction::RestoreFile(args) => Self {
                quarantine_id: Some(args.quarantine_id),
                ..Self::default()
            },
            CommandAction::CollectFile(args) => Self {
                evidence_id: Some(args.evidence_id),
                path: Some(args.path),
                max_bytes: Some(args.max_bytes),
                ..Self::default()
            },
            CommandAction::CollectTriage(args) => Self {
                evidence_id: Some(args.evidence_id),
                profile: Some(args.profile),
                max_bytes: Some(args.max_bytes),
                ..Self::default()
            },
            CommandAction::CollectMemory(args) => Self {
                evidence_id: Some(args.evidence_id),
                max_bytes: Some(args.max_bytes),
                ..Self::default()
            },
            CommandAction::UploadEvidence(args) => Self {
                evidence_id: Some(args.evidence_id),
                part_size: Some(args.part_size),
                parts: Some(args.parts),
                ..Self::default()
            },
            CommandAction::OpenShell(args) => Self {
                session_id: Some(args.session_id),
                shell: Some(args.shell),
                kem: Some(args.kem),
                client_share: Some(args.client_share),
                cols: Some(args.cols),
                rows: Some(args.rows),
                requester: Some(args.requester),
                ..Self::default()
            },
            CommandAction::RunQuery(args) => Self {
                sql: Some(args.sql),
                max_rows: Some(args.max_rows),
                timeout_secs: Some(args.timeout_secs),
                sensitive_tables: Some(args.sensitive_tables),
                ..Self::default()
            },
            CommandAction::RunScript(args) => Self {
                script_id: Some(args.script_id),
                revision: Some(args.revision),
                interpreter: Some(args.interpreter),
                body: Some(args.body),
                body_sha256: Some(args.body_sha256),
                params: Some(args.params),
                timeout_secs: Some(args.timeout_secs),
                ..Self::default()
            },
            CommandAction::CancelEvidence(args) => Self {
                evidence_id: Some(args.evidence_id),
                ..Self::default()
            },
        }
    }
}

impl TryFrom<RawCommand> for CommandContent {
    type Error = ContentError;

    fn try_from(raw: RawCommand) -> Result<Self, ContentError> {
        let action = raw.args.into_action(raw.kind)?;
        Self::new(
            raw.command_id,
            raw.endpoint_id,
            raw.seq,
            raw.issued_at,
            raw.expires_at,
            raw.recovery_epoch,
            action,
        )
    }
}

impl From<CommandContent> for RawCommand {
    fn from(content: CommandContent) -> Self {
        Self {
            command_id: content.command_id,
            endpoint_id: content.endpoint_id,
            seq: content.seq,
            issued_at: content.issued_at,
            expires_at: content.expires_at,
            recovery_epoch: content.recovery_epoch,
            kind: content.action.kind(),
            args: content.action.into(),
        }
    }
}

// --- senta-evidence -----------------------------------------------------------

/// What an evidence statement's evidence was collected by, as written in
/// `kind`: the command kind that collected it.
///
/// Closed: a value other than these is a schema error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvidenceKind {
    /// `collect_file`.
    CollectFile,
    /// `collect_triage`.
    CollectTriage,
    /// `collect_memory`.
    CollectMemory,
}

string_enum!(EvidenceKind, "`collect_file`, `collect_triage` or `collect_memory`", {
    CollectFile => "collect_file",
    CollectTriage => "collect_triage",
    CollectMemory => "collect_memory",
});

impl EvidenceKind {
    /// Returns the format evidence of this kind is written in.
    #[must_use]
    pub const fn format(self) -> EvidenceFormat {
        match self {
            Self::CollectFile => EvidenceFormat::ZipAes,
            Self::CollectTriage => EvidenceFormat::Zip,
            Self::CollectMemory => EvidenceFormat::LimeAvml,
        }
    }
}

/// What an evidence statement records about a memory image, `memory`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EvidenceMemory {
    /// The host's `MemTotal`, in bytes.
    pub mem_total: PositiveInteger,
    /// The running kernel's release.
    pub kernel: NonEmptyString,
    /// The version of AVML that made the image.
    pub avml_version: NonEmptyString,
}

/// The fields of an evidence statement, to make an [`EvidenceContent`]
/// from with [`EvidenceContent::new`].
///
/// `manifest_sha256` and `memory` are `None` for a `null`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceFields {
    /// The evidence id the collecting command gave.
    pub evidence_id: LowerUuid,
    /// The `command_id` of the command that collected the evidence.
    pub command_id: LowerUuid,
    /// The endpoint that collected the evidence and signed the statement.
    pub endpoint_id: LowerUuid,
    /// The endpoint's own identity key, the key of its TLS certificate,
    /// that signs the statement.
    pub endpoint_key: Jwk,
    /// The command kind that collected the evidence.
    pub kind: EvidenceKind,
    /// When the collection started.
    pub started_at: UtcTimestamp,
    /// When the collection finished.
    pub finished_at: UtcTimestamp,
    /// The format of the evidence file.
    pub format: EvidenceFormat,
    /// The size of the evidence file, in bytes.
    pub size: PositiveInteger,
    /// The part size the file is uploaded in, in bytes.
    pub part_size: PositiveInteger,
    /// The SHA-256 of the evidence file.
    pub sha256: Hash32,
    /// The SHA-256 of the parts' SHA-256 hashes, joined in part order as
    /// raw bytes (32 bytes a part).
    pub parts_sha256_digest: Hash32,
    /// The SHA-256 of the ZIP archive's manifest, `None` for a memory
    /// image.
    pub manifest_sha256: Option<Hash32>,
    /// What the statement records of a memory image, `None` for a ZIP
    /// archive.
    pub memory: Option<EvidenceMemory>,
    /// The version of senta that collected the evidence.
    pub senta_version: SemVer,
}

/// The content of a `senta-evidence` document, an evidence statement,
/// signed by the endpoint's own agent key.
///
/// `kind` and `format` pair as `collect_file` and `zip_aes`,
/// `collect_triage` and `zip`, `collect_memory` and `lime_avml`.
/// `manifest_sha256` is a hash for a ZIP format and `null` for
/// `lime_avml`; `memory` is an object for `lime_avml` and `null` otherwise;
/// both are always written. `size` is at most
/// [`MAX_EVIDENCE_SIZE`](super::MAX_EVIDENCE_SIZE), `part_size` is the one
/// [`part_size`](super::part_size) gives for `size`, and `finished_at` is
/// not before `started_at`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawEvidence", into = "RawEvidence")]
pub struct EvidenceContent(EvidenceFields);

impl EvidenceContent {
    /// Creates the content.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::EvidenceStatement`] if the fields break a
    /// rule across them: `kind` and `format` do not pair, `manifest_sha256`
    /// or `memory` is present or `None` against `format`, `size` is above
    /// [`MAX_EVIDENCE_SIZE`](super::MAX_EVIDENCE_SIZE), `part_size` is not
    /// the one [`part_size`](super::part_size) gives for `size`, or
    /// `finished_at` is before `started_at`.
    pub fn new(fields: EvidenceFields) -> Result<Self, ContentError> {
        let is_memory = fields.format == EvidenceFormat::LimeAvml;
        let size = fields.size.get();
        let valid = fields.kind.format() == fields.format
            && fields.manifest_sha256.is_some() != is_memory
            && fields.memory.is_some() == is_memory
            && size <= MAX_EVIDENCE_SIZE
            && NonZeroU64::new(size).is_some_and(|size| part_size(size) == fields.part_size.get())
            && fields.finished_at >= fields.started_at;
        if valid {
            Ok(Self(fields))
        } else {
            Err(ContentError::EvidenceStatement)
        }
    }

    /// Returns the fields.
    #[must_use]
    pub fn fields(&self) -> &EvidenceFields {
        &self.0
    }

    /// Returns the fields, consuming `self`.
    #[must_use]
    pub fn into_fields(self) -> EvidenceFields {
        self.0
    }

    /// Returns `evidence_id`.
    #[must_use]
    pub fn evidence_id(&self) -> LowerUuid {
        self.0.evidence_id
    }

    /// Returns `command_id`.
    #[must_use]
    pub fn command_id(&self) -> LowerUuid {
        self.0.command_id
    }

    /// Returns `endpoint_id`.
    #[must_use]
    pub fn endpoint_id(&self) -> LowerUuid {
        self.0.endpoint_id
    }

    /// Returns `endpoint_key`, the Ed25519 or ML-DSA-87 key that signs the
    /// statement.
    #[must_use]
    pub fn endpoint_key(&self) -> &Jwk {
        &self.0.endpoint_key
    }

    /// Returns `kind`.
    #[must_use]
    pub fn kind(&self) -> EvidenceKind {
        self.0.kind
    }

    /// Returns `started_at`.
    #[must_use]
    pub fn started_at(&self) -> Timestamp {
        self.0.started_at.get()
    }

    /// Returns `finished_at`.
    #[must_use]
    pub fn finished_at(&self) -> Timestamp {
        self.0.finished_at.get()
    }

    /// Returns `format`.
    #[must_use]
    pub fn format(&self) -> EvidenceFormat {
        self.0.format
    }

    /// Returns `size`.
    #[must_use]
    pub fn size(&self) -> PositiveInteger {
        self.0.size
    }

    /// Returns `part_size`.
    #[must_use]
    pub fn part_size(&self) -> PositiveInteger {
        self.0.part_size
    }

    /// Returns `sha256`.
    #[must_use]
    pub fn sha256(&self) -> &Hash32 {
        &self.0.sha256
    }

    /// Returns `parts_sha256_digest`.
    #[must_use]
    pub fn parts_sha256_digest(&self) -> &Hash32 {
        &self.0.parts_sha256_digest
    }

    /// Returns `manifest_sha256`, or `None` when it is `null`.
    #[must_use]
    pub fn manifest_sha256(&self) -> Option<&Hash32> {
        self.0.manifest_sha256.as_ref()
    }

    /// Returns `memory`, or `None` when it is `null`.
    #[must_use]
    pub fn memory(&self) -> Option<&EvidenceMemory> {
        self.0.memory.as_ref()
    }

    /// Returns `senta_version`.
    #[must_use]
    pub fn senta_version(&self) -> &SemVer {
        &self.0.senta_version
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RawEvidence {
    evidence_id: LowerUuid,
    command_id: LowerUuid,
    endpoint_id: LowerUuid,
    endpoint_key: Jwk,
    kind: EvidenceKind,
    started_at: UtcTimestamp,
    finished_at: UtcTimestamp,
    format: EvidenceFormat,
    size: PositiveInteger,
    part_size: PositiveInteger,
    sha256: Hash32,
    parts_sha256_digest: Hash32,
    // Required: without `#[serde(default)]`, a missing key is an error, and
    // `null` is the only explicit null these accept.
    manifest_sha256: Nullable<Hash32>,
    memory: Nullable<EvidenceMemory>,
    senta_version: SemVer,
}

/// Reads a required [`Nullable`]: `Absent` cannot reach here, since the
/// field has no `#[serde(default)]`.
fn required_nullable<T>(value: Nullable<T>) -> Option<T> {
    match value {
        Nullable::Value(value) => Some(value),
        Nullable::Absent | Nullable::Null => None,
    }
}

fn nullable<T>(value: Option<T>) -> Nullable<T> {
    value.map_or(Nullable::Null, Nullable::Value)
}

impl TryFrom<RawEvidence> for EvidenceContent {
    type Error = ContentError;

    fn try_from(raw: RawEvidence) -> Result<Self, ContentError> {
        Self::new(EvidenceFields {
            evidence_id: raw.evidence_id,
            command_id: raw.command_id,
            endpoint_id: raw.endpoint_id,
            endpoint_key: raw.endpoint_key,
            kind: raw.kind,
            started_at: raw.started_at,
            finished_at: raw.finished_at,
            format: raw.format,
            size: raw.size,
            part_size: raw.part_size,
            sha256: raw.sha256,
            parts_sha256_digest: raw.parts_sha256_digest,
            manifest_sha256: required_nullable(raw.manifest_sha256),
            memory: required_nullable(raw.memory),
            senta_version: raw.senta_version,
        })
    }
}

impl From<EvidenceContent> for RawEvidence {
    fn from(content: EvidenceContent) -> Self {
        let fields = content.0;
        Self {
            evidence_id: fields.evidence_id,
            command_id: fields.command_id,
            endpoint_id: fields.endpoint_id,
            endpoint_key: fields.endpoint_key,
            kind: fields.kind,
            started_at: fields.started_at,
            finished_at: fields.finished_at,
            format: fields.format,
            size: fields.size,
            part_size: fields.part_size,
            sha256: fields.sha256,
            parts_sha256_digest: fields.parts_sha256_digest,
            manifest_sha256: nullable(fields.manifest_sha256),
            memory: nullable(fields.memory),
            senta_version: fields.senta_version,
        }
    }
}

/// The signed transcript binding of an endpoint's shell handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellOpenContent {
    /// The session identifier.
    pub session_id: LowerUuid,
    /// The authorizing command.
    pub command_id: LowerUuid,
    /// The endpoint identity.
    pub endpoint_id: LowerUuid,
    /// The endpoint's signing public key.
    pub endpoint_key: Jwk,
    /// The hybrid group.
    pub kem: ShellKem,
    /// SHA-256 of the client share.
    pub client_share_sha256: Hash32,
    /// SHA-256 of the server share actually sent.
    pub server_share_sha256: Hash32,
    /// The endpoint's start time.
    pub started_at: UtcTimestamp,
}

/// The endpoint's signed shell closure statement. Clock order is not checked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCloseContent {
    /// The session identifier.
    pub session_id: LowerUuid,
    /// The authorizing command.
    pub command_id: LowerUuid,
    /// The endpoint identity.
    pub endpoint_id: LowerUuid,
    /// The endpoint's signing public key.
    pub endpoint_key: Jwk,
    /// The endpoint's start time.
    pub started_at: UtcTimestamp,
    /// The endpoint's close time.
    pub closed_at: UtcTimestamp,
    /// The authenticated reason for closure.
    pub reason: ShellCloseReason,
    /// Number of Input bytes passed to the shell.
    pub input_bytes: Integer,
    /// SHA-256 of concatenated Input bytes passed to the shell.
    pub input_sha256: Hash32,
    /// Number of Output bytes read from the shell.
    pub output_bytes: Integer,
    /// SHA-256 of concatenated Output bytes read from the shell.
    pub output_sha256: Hash32,
    /// The shell's exit code, omitted when unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u32>,
}
