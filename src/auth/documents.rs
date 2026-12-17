//! Signed documents: the content of each `typ`, its verification, and the
//! validity window of commands and updates.
//!
//! Each of the fifteen [`Typ`]s has a content type, whose JSON schema is
//! fixed, and a verification function: `verify_<typ>` runs
//! [`jws::verify`] with that `typ` and, only once the signature has
//! verified, parses the content with [`strict::from_slice`]. Every rule of
//! the schema, the cross-field ones included, is checked inside that parse,
//! so every violation is a [`strict::SchemaError`] naming where it is.
//! Endpoint key documents are exceptions to that order; see below.
//!
//! A failure is a [`DocumentError`], which gives the [`DocumentResult`] to
//! report, the original cause, and the header's diagnostic `typ` and `kid`:
//!
//! | Failure | [`DocumentResult`] |
//! | --- | --- |
//! | format, header, `typ` mismatch, kid grammar | `SchemaError` |
//! | key kind | `WrongKeyClass` |
//! | unknown kid | `UnknownKid` |
//! | revoked kid | `RevokedKid` |
//! | signature | `BadSignature` |
//! | content schema | `SchemaError` |
//!
//! Verification checks the response-command lifetime cap as content schema.
//! It does not compare recovery epochs, versions or sequence
//! numbers, targets, or validity windows; the state machines do.
//! [`check_validity_window`] is the window check they run on commands and
//! updates.
//!
//! [`verify_self_signed_keyset`] verifies a `senta-keyset` document with no
//! key source: the key is the one its own content gives its `current_kid`.
//! That shows the document is self-signed, not that it is to be trusted.
//!
//! [`verify_evidence`] verifies a `senta-evidence` statement, which an
//! endpoint signs with its own identity key, against the SubjectPublicKeyInfo
//! hash the caller expects of that endpoint. The key is the one its own
//! content gives as `endpoint_key`, so the content is parsed strictly
//! before the signature is checked, to pick the key and compare it with the
//! expected hash. That parsed content is never returned: what comes back is
//! the content parsed again once the signature has verified.
//! [`verify_shell_open`] and [`verify_shell_close`] use the same verification
//! order for the endpoint-signed shell handshake and closure documents.
//!
//! Three `typ`s, `senta-keyset`, `senta-recovery-key` and
//! `senta-install-config`, can also be read before their signature is
//! verified, with `inspect_<typ>`, to choose the key to verify with or to
//! skip a document already held. **That reading checks no signature**; see
//! [`InspectedDocument`] for the only uses it may be put to.

mod content;
mod rule_pack;
pub use rule_pack::{
    MAX_RULE_COUNT, MAX_RULE_PACK_BYTES, RULE_PACK_FORMAT, RulePack, RulePackContent,
    RulePackError, RulePackSource, RuleSource,
};
mod forms;
#[cfg(test)]
mod tests;
mod window;

use serde::de::DeserializeOwned;
use subtle::ConstantTimeEq as _;

pub use self::content::{
    AddressesContent, AssignContent, AuditSettings, CancelEvidenceArgs, CollectFileArgs,
    CollectMemoryArgs, CollectTriageArgs, CommandAction, CommandContent, CommandKind,
    CommandProcessKey, ContentError, ControlEntry, DeploymentCertContent, DepthPolicy,
    DiagnoseArgs, EnrollContent, EnrollResultContent, EvidenceContent, EvidenceFields,
    EvidenceKind, EvidenceMemory, EvidenceStore, ExistingSysmon, Hash32, HostStatePolicy,
    HostStateTable, InstallConfigContent, IsolateArgs, KeysetContent, KeysetEntry, KillProcessArgs,
    ListProcessesArgs, OpenShellArgs, PolicyCollectionMode, PolicyContent, ProcessTarget,
    QuarantineFileArgs, RecoveryKeyContent, ReleaseIsolationArgs, RestoreFileArgs, RunQueryArgs,
    RunScriptArgs, ScriptInterpreter, SelfProtectionPolicy, ShellCloseContent, ShellInterpreter,
    ShellOpenContent, StatusUi, SysmonConfig, SysmonConfigs, TelemetryEntry, TriageProfile,
    UpdateContent, UpdatePackage, UpdateRelease, UpdateTarget, UploadEvidenceArgs, UploadPart,
    WindowsSysmonPackage,
};
pub use self::forms::{
    AbsoluteUrl, Address, AddressHost, CertificatePem, CustomerKeyName, CustomerKid, DnsName,
    EvidenceStoreHost, HttpsUrl, InstallId, Integer, JwsText, KindNumber, NonEmptyString,
    PositiveInteger, SemVer,
};
pub use self::window::{
    CLOCK_SKEW, MAX_COMMAND_LIFETIME, MAX_RESPONSE_COMMAND_LIFETIME, MAX_UPDATE_LIFETIME,
    check_validity_window,
};
use super::jws::strict::{self, SchemaError};
use super::jws::{
    self, HeaderDiagnostics, KeyKind, KeyLookup, KeySource, Kid, PublicKey, Typ, Unverified,
    Verified, VerifyError,
};
use super::keyset::CurrentKidSource;
use super::tls;
pub use crate::evidence::{
    EvidenceFormat, MAX_COLLECT_FILE_BYTES, MAX_COLLECT_MEMORY_BYTES, MAX_COLLECT_TRIAGE_BYTES,
    MAX_EVIDENCE_SIZE, MAX_PART_SIZE, MAX_UPLOAD_PARTS, MIN_PART_SIZE, part_count, part_size,
};
pub use crate::investigation::{
    CLIENT_SHARE_BYTES, DEFAULT_QUERY_MAX_ROWS, DEFAULT_QUERY_TIMEOUT_SECS, MAX_QUERY_ROWS,
    MAX_QUERY_SQL_BYTES, MAX_QUERY_TIMEOUT_SECS, MAX_SHELL_PLAINTEXT_BYTES,
    MAX_SHELL_REQUESTER_CHARS, MAX_SHELL_TERMINAL_SIZE, SERVER_SHARE_BYTES,
    SHELL_FLOW_WINDOW_BYTES, SHELL_IDLE_SECS, SHELL_MAX_DURATION_SECS, ShellCloseReason, ShellKem,
};
pub use crate::response::{AllowEntry, AllowProtocol, Cidr};
use crate::results::DocumentResult;
pub use crate::script::{
    MAX_SCRIPT_BODY_BYTES, MAX_SCRIPT_PARAM_NAME_LEN, MAX_SCRIPT_PARAM_VALUE_BYTES,
    MAX_SCRIPT_PARAMS, MAX_SCRIPT_STREAM_BYTES, MAX_SCRIPT_TIMEOUT_SECS, MIN_SCRIPT_TIMEOUT_SECS,
};

/// A signed document whose signature verified, with its content parsed.
///
/// Only the `verify_<typ>` functions make one.
#[derive(Clone, Debug)]
pub struct VerifiedDocument<C> {
    content: C,
    jws: Verified,
}

impl<C> VerifiedDocument<C> {
    /// Returns the content.
    #[must_use]
    pub fn content(&self) -> &C {
        &self.content
    }

    /// Returns the content, consuming `self`.
    #[must_use]
    pub fn into_content(self) -> C {
        self.content
    }

    /// Returns the kid that signed the document.
    #[must_use]
    pub fn kid(&self) -> &Kid {
        self.jws.kid()
    }

    /// Returns the SHA-256 of the content bytes: the payload segment
    /// base64url-decoded, not the content serialized again.
    #[must_use]
    pub fn payload_hash(&self) -> &[u8; 32] {
        self.jws.payload_hash()
    }

    /// Returns the content bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.jws.payload()
    }

    /// Returns the `typ` of the document.
    #[must_use]
    pub fn typ(&self) -> Typ {
        self.jws.typ()
    }

    /// Returns the header's `typ` and `kid` as the header held them, for
    /// diagnostics.
    #[must_use]
    pub fn header(&self) -> &HeaderDiagnostics {
        self.jws.header()
    }
}

/// A signed document read **without verifying its signature**, with its
/// content parsed.
///
/// Only `inspect_keyset`, `inspect_recovery_key` and
/// `inspect_install_config` make one. Its signature may be anything, a
/// forgery included, so it is no ground for trusting the document. The
/// contract is that nothing in it creates or changes trust state: use it to
/// choose the key to verify the document with (the kid's kind, install id
/// and version; the deployment certificate inside an install configuration),
/// to reject, or to skip a document already held without changing state
/// (the version, and the payload hash, which is the same for the same
/// content however it is signed). Every value that creates or changes state
/// comes from the [`VerifiedDocument`] of the same document.
///
/// It is a different type from [`VerifiedDocument`], and does not pass
/// where one is expected:
///
/// ```compile_fail,E0308
/// use senta_protocol::auth::documents::{InspectedDocument, KeysetContent, VerifiedDocument};
///
/// fn accept(_: VerifiedDocument<KeysetContent>) {}
/// fn pass(inspected: InspectedDocument<KeysetContent>) {
///     accept(inspected);
/// }
/// ```
#[derive(Clone, Debug)]
pub struct InspectedDocument<C> {
    content: C,
    jws: Unverified,
}

impl<C> InspectedDocument<C> {
    /// Returns the content, whose signature has not been verified.
    #[must_use]
    pub fn content(&self) -> &C {
        &self.content
    }

    /// Returns the content, whose signature has not been verified, consuming
    /// `self`.
    #[must_use]
    pub fn into_content(self) -> C {
        self.content
    }

    /// Returns the header's kid, which has not been shown to have signed
    /// the document.
    #[must_use]
    pub fn kid(&self) -> &Kid {
        self.jws.kid()
    }

    /// Returns the SHA-256 of the content bytes, as
    /// [`VerifiedDocument::payload_hash`] does for the same document.
    #[must_use]
    pub fn payload_hash(&self) -> &[u8; 32] {
        self.jws.payload_hash()
    }

    /// Returns the content bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.jws.payload()
    }

    /// Returns the `typ` of the document.
    #[must_use]
    pub fn typ(&self) -> Typ {
        self.jws.typ()
    }

    /// Returns the header's `typ` and `kid` as the header held them, for
    /// diagnostics.
    #[must_use]
    pub fn header(&self) -> &HeaderDiagnostics {
        self.jws.header()
    }
}

/// Why a signed document was rejected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DocumentError {
    /// The JWS failed a check of [`jws::verify`] (or, for an
    /// `inspect_<typ>` function, of [`jws::inspect`]).
    #[error(transparent)]
    Verify(VerifyError),
    /// The JWS passed, but its content does not match the schema of its
    /// `typ`.
    #[error("the document content does not match its schema")]
    Schema {
        /// Where and how the content broke the schema.
        #[source]
        source: SchemaError,
        /// The header's values.
        header: HeaderDiagnostics,
    },
}

impl DocumentError {
    /// Returns the result to report for the failure.
    #[must_use]
    pub fn result(&self) -> DocumentResult {
        match self {
            Self::Verify(
                VerifyError::Format(_)
                | VerifyError::Header(_)
                | VerifyError::TypMismatch { .. }
                | VerifyError::Kid { .. },
            )
            | Self::Schema { .. } => DocumentResult::SchemaError,
            Self::Verify(VerifyError::KeyKind { .. }) => DocumentResult::WrongKeyClass,
            Self::Verify(VerifyError::UnknownKid { .. }) => DocumentResult::UnknownKid,
            Self::Verify(VerifyError::RevokedKid { .. }) => DocumentResult::RevokedKid,
            Self::Verify(VerifyError::Signature { .. }) => DocumentResult::BadSignature,
        }
    }

    /// Returns the header's `typ` and `kid` as the header held them, for
    /// diagnostics and reports only; absent when the format or the header
    /// itself was at fault.
    #[must_use]
    pub fn header(&self) -> Option<&HeaderDiagnostics> {
        match self {
            Self::Verify(error) => error.header(),
            Self::Schema { header, .. } => Some(header),
        }
    }

    /// Returns the JWS check that failed, if one did.
    #[must_use]
    pub fn verify_error(&self) -> Option<&VerifyError> {
        match self {
            Self::Verify(error) => Some(error),
            Self::Schema { .. } => None,
        }
    }

    /// Returns the schema error, if the content was at fault.
    #[must_use]
    pub fn schema_error(&self) -> Option<&SchemaError> {
        match self {
            Self::Verify(_) => None,
            Self::Schema { source, .. } => Some(source),
        }
    }
}

fn verify_as<C: DeserializeOwned, K: KeySource + ?Sized>(
    jws: &str,
    typ: Typ,
    key_source: &K,
) -> Result<VerifiedDocument<C>, DocumentError> {
    let verified = jws::verify(jws, typ, key_source).map_err(DocumentError::Verify)?;
    match strict::from_slice(verified.payload()) {
        Ok(content) => Ok(VerifiedDocument {
            content,
            jws: verified,
        }),
        Err(source) => Err(DocumentError::Schema {
            source,
            header: verified.header().clone(),
        }),
    }
}

fn inspect_as<C: DeserializeOwned>(
    jws: &str,
    typ: Typ,
) -> Result<InspectedDocument<C>, DocumentError> {
    let unverified = jws::inspect(jws, typ).map_err(DocumentError::Verify)?;
    match strict::from_slice(unverified.payload()) {
        Ok(content) => Ok(InspectedDocument {
            content,
            jws: unverified,
        }),
        Err(source) => Err(DocumentError::Schema {
            source,
            header: unverified.header().clone(),
        }),
    }
}

macro_rules! verify_fn {
    ($(#[$doc:meta])* $name:ident, $typ:expr, $content:ty) => {
        $(#[$doc])*
        ///
        /// Runs [`jws::verify`] with the key `key_source` holds under the
        /// header's kid, then parses the content strictly, only once the
        /// signature has verified. Recovery epochs, versions, targets and
        /// validity against the receiver clock are not checked. Response command
        /// lifetime limits are part of the content schema and are checked.
        ///
        /// # Errors
        ///
        /// Returns [`DocumentError::Verify`] if the JWS fails a check of
        /// [`jws::verify`], and [`DocumentError::Schema`] if the content does
        /// not match its schema.
        pub fn $name<K: KeySource + ?Sized>(
            jws: &str,
            key_source: &K,
        ) -> Result<VerifiedDocument<$content>, DocumentError> {
            verify_as(jws, $typ, key_source)
        }
    };
}

macro_rules! inspect_fn {
    ($(#[$doc:meta])* $name:ident, $typ:expr, $content:ty) => {
        $(#[$doc])*
        ///
        /// **The signature is not verified.** Runs the checks of
        /// [`jws::inspect`] — the format, the header, the `typ`, the kid
        /// grammar and the key kind, as [`jws::verify`] does — and parses the
        /// content strictly, with no key lookup and no signature check. See
        /// [`InspectedDocument`] for what the result may be used for.
        ///
        /// # Errors
        ///
        /// Returns [`DocumentError::Verify`] if the JWS fails a check of
        /// [`jws::inspect`], and [`DocumentError::Schema`] if the content
        /// does not match its schema.
        pub fn $name(jws: &str) -> Result<InspectedDocument<$content>, DocumentError> {
            inspect_as(jws, $typ)
        }
    };
}

verify_fn!(
    /// Verifies a `senta-deployment-cert` document, signed by the vendor key.
    verify_deployment_cert,
    Typ::DeploymentCert,
    DeploymentCertContent
);
verify_fn!(
    /// Verifies a `senta-install-config` document, signed by an install
    /// signing key.
    verify_install_config,
    Typ::InstallConfig,
    InstallConfigContent
);
verify_fn!(
    /// Verifies a `senta-keyset` document, signed by a customer key or a
    /// recovery key.
    verify_keyset,
    Typ::Keyset,
    KeysetContent
);
verify_fn!(
    /// Verifies a `senta-recovery-key` document, signed by a recovery key.
    verify_recovery_key,
    Typ::RecoveryKey,
    RecoveryKeyContent
);
verify_fn!(
    /// Verifies a `senta-enroll` document, signed by a customer key.
    verify_enroll,
    Typ::Enroll,
    EnrollContent
);
verify_fn!(
    /// Verifies a `senta-enroll-result` document, signed by a customer key.
    verify_enroll_result,
    Typ::EnrollResult,
    EnrollResultContent
);
verify_fn!(
    /// Verifies a `senta-policy` document, signed by a customer key.
    verify_policy,
    Typ::Policy,
    PolicyContent
);
verify_fn!(
    /// Verifies a `senta-assign` document, signed by a customer key.
    verify_assign,
    Typ::Assign,
    AssignContent
);
verify_fn!(
    /// Verifies a `senta-addresses` document, signed by a customer key.
    verify_addresses,
    Typ::Addresses,
    AddressesContent
);
verify_fn!(
    /// Verifies a `senta-update` document, signed by a customer key.
    verify_update,
    Typ::Update,
    UpdateContent
);
verify_fn!(
    /// Verifies a `senta-command` document, signed by a customer key.
    verify_command,
    Typ::Command,
    CommandContent
);

/// Verifies a `senta-keyset` document against its own `current_kid`.
///
/// The document passes only if it is signed by the customer kid its content
/// names as `current_kid`, under that kid's key in its own `keys`: the rule
/// the install configuration's chain applies to its key set. Any other kid —
/// another customer kid of the same key set, a recovery kid — is a kid with
/// no key. The JWS goes through the checks of [`verify_keyset`] and its
/// content through the strict parse of [`KeysetContent`], every rule of
/// that schema included.
///
/// **This shows only that the document is consistently self-signed, not
/// that it comes from anyone in particular.** Anyone holding a key can make
/// a key set naming that key as its `current_kid`, so the result is no
/// ground for trusting the document. That ground must come from how the
/// caller obtained the document. Nothing else is checked: not the recovery
/// epoch or version, not the customer endpoint identifier or key name, and
/// not the `revoked_kids` of a key set already trusted.
///
/// # Errors
///
/// Returns [`DocumentError::Verify`] if the JWS fails a check of
/// [`jws::inspect`] or [`jws::verify`]: a header kid that is a customer kid
/// other than `current_kid`, or a recovery kid, is
/// [`VerifyError::UnknownKid`], and a signature that does not verify under
/// `current_kid`'s key is [`VerifyError::Signature`]. Returns
/// [`DocumentError::Schema`] if the content does not match its schema,
/// including a `current_kid` that is not in `keys`.
pub fn verify_self_signed_keyset(
    jws: &str,
) -> Result<VerifiedDocument<KeysetContent>, DocumentError> {
    // Read only to pick the key: the key set's own `current_kid`.
    let inspected = inspect_keyset(jws)?;
    verify_keyset(
        jws,
        &CurrentKidSource {
            keyset: inspected.content(),
        },
    )
}

/// Why an endpoint key document was rejected.
///
/// Shared by [`verify_evidence`], [`verify_shell_open`] and [`verify_shell_close`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceError {
    /// The JWS failed a check of [`jws::inspect`] or [`jws::verify`], or its
    /// content does not match the schema of the endpoint key document.
    #[error(transparent)]
    Document(#[from] DocumentError),
    /// The header kid's endpoint id is not the content's `endpoint_id`.
    #[error("the kid names another endpoint than the statement's endpoint_id")]
    EndpointIdMismatch {
        /// The header's values.
        header: HeaderDiagnostics,
    },
    /// The SubjectPublicKeyInfo hash of the content's `endpoint_key` is not
    /// the one expected.
    #[error("the statement's endpoint_key is not the endpoint's expected key")]
    SpkiMismatch {
        /// The header's values.
        header: HeaderDiagnostics,
    },
}

impl EvidenceError {
    /// Returns the header's `typ` and `kid` as the header held them, for
    /// diagnostics and reports only; absent when the format or the header
    /// itself was at fault.
    #[must_use]
    pub fn header(&self) -> Option<&HeaderDiagnostics> {
        match self {
            Self::Document(error) => error.header(),
            Self::EndpointIdMismatch { header } | Self::SpkiMismatch { header } => Some(header),
        }
    }
}

/// The one key a statement may verify under: its own `endpoint_key`, once
/// it matched the expected SubjectPublicKeyInfo hash.
struct EndpointKeySource {
    key: PublicKey,
}

impl KeySource for EndpointKeySource {
    fn find_key(&self, _: &Kid, _: &[KeyKind]) -> KeyLookup {
        KeyLookup::Found {
            key: self.key.clone(),
            kind: KeyKind::Agent,
        }
    }
}

/// Returns the SHA-256 of the SubjectPublicKeyInfo DER of `key`: RFC 8410's
/// for Ed25519, RFC 9881's for ML-DSA-87.
fn spki_hash(key: &PublicKey) -> Option<[u8; 32]> {
    if let Some(bytes) = key.to_bytes() {
        Some(tls::spki_hash_from_ed25519_public_key(&bytes))
    } else {
        key.as_ml_dsa_87_bytes()
            .map(tls::spki_hash_from_ml_dsa_87_public_key)
    }
}

/// Verifies a `senta-evidence` statement, signed by an endpoint's own
/// identity key, against the SHA-256 of that endpoint's
/// SubjectPublicKeyInfo, `expected_spki_sha256`.
///
/// The caller passes the hash it holds for the endpoint, from its enrollment
/// or its certificate; the key in the statement is never trusted on its
/// own. The checks run in this order, and the first to fail decides the
/// error:
///
/// 1. the checks of [`jws::inspect`] with `senta-evidence`: the format, the
///    header, the `typ`, the kid grammar (an `agent-<endpoint id>:1` kid,
///    version 1 only) and the key kind;
/// 2. the strict parse of the content as [`EvidenceContent`], every rule of
///    its schema included;
/// 3. the kid's endpoint id against the content's `endpoint_id`;
/// 4. the SHA-256 of the SubjectPublicKeyInfo DER of the content's
///    `endpoint_key` (RFC 8410 for Ed25519, RFC 9881 for ML-DSA-87) against
///    `expected_spki_sha256`, in constant time;
/// 5. [`jws::verify`] with that key alone: the header's `alg` against the
///    key's algorithm, then the signature.
///
/// The content is read in step 2 only to pick the key. The content returned
/// is parsed again from the payload once the signature has verified.
///
/// # Errors
///
/// Returns [`EvidenceError::Document`] with [`DocumentError::Verify`] for a
/// failure of step 1 or 5 — an `alg` that does not match the key is
/// [`VerifyError::Signature`] — and with [`DocumentError::Schema`] for step
/// 2. Returns [`EvidenceError::EndpointIdMismatch`] for step 3 and
/// [`EvidenceError::SpkiMismatch`] for step 4.
pub fn verify_evidence(
    jws: &str,
    expected_spki_sha256: &[u8; 32],
) -> Result<VerifiedDocument<EvidenceContent>, EvidenceError> {
    // Read only to pick the key and check it against the expected hash.
    let inspected: InspectedDocument<EvidenceContent> = inspect_as(jws, Typ::Evidence)?;
    let header = inspected.header();
    let content = inspected.content();
    if inspected.kid().agent_endpoint_id() != Some(content.endpoint_id().get()) {
        return Err(EvidenceError::EndpointIdMismatch {
            header: header.clone(),
        });
    }
    let key = content.endpoint_key().public_key();
    let matches = spki_hash(&key).is_some_and(|spki| bool::from(spki.ct_eq(expected_spki_sha256)));
    if !matches {
        return Err(EvidenceError::SpkiMismatch {
            header: header.clone(),
        });
    }
    Ok(verify_as(jws, Typ::Evidence, &EndpointKeySource { key })?)
}

/// Verifies a `senta-shell-open` endpoint key document against the expected SPKI hash.
///
/// Uses the five checks of [`verify_evidence`] in exactly the same order.
/// The body key is never trusted on its own.
///
/// # Errors
///
/// Returns [`EvidenceError`] at the first failed check, as [`verify_evidence`] does.
pub fn verify_shell_open(
    jws: &str,
    expected_spki_sha256: &[u8; 32],
) -> Result<VerifiedDocument<ShellOpenContent>, EvidenceError> {
    // Read only to pick the key and check it against the expected hash.
    let inspected: InspectedDocument<ShellOpenContent> = inspect_as(jws, Typ::ShellOpen)?;
    let header = inspected.header();
    let content = inspected.content();
    if inspected.kid().agent_endpoint_id() != Some(content.endpoint_id.get()) {
        return Err(EvidenceError::EndpointIdMismatch {
            header: header.clone(),
        });
    }
    let key = content.endpoint_key.public_key();
    let matches = spki_hash(&key).is_some_and(|spki| bool::from(spki.ct_eq(expected_spki_sha256)));
    if !matches {
        return Err(EvidenceError::SpkiMismatch {
            header: header.clone(),
        });
    }
    Ok(verify_as(jws, Typ::ShellOpen, &EndpointKeySource { key })?)
}

/// Verifies a `senta-shell-close` endpoint key document against the expected SPKI hash.
///
/// Uses the five checks of [`verify_evidence`] in exactly the same order.
/// The body key is never trusted on its own.
///
/// # Errors
///
/// Returns [`EvidenceError`] at the first failed check, as [`verify_evidence`] does.
pub fn verify_shell_close(
    jws: &str,
    expected_spki_sha256: &[u8; 32],
) -> Result<VerifiedDocument<ShellCloseContent>, EvidenceError> {
    // Read only to pick the key and check it against the expected hash.
    let inspected: InspectedDocument<ShellCloseContent> = inspect_as(jws, Typ::ShellClose)?;
    let header = inspected.header();
    let content = inspected.content();
    if inspected.kid().agent_endpoint_id() != Some(content.endpoint_id.get()) {
        return Err(EvidenceError::EndpointIdMismatch {
            header: header.clone(),
        });
    }
    let key = content.endpoint_key.public_key();
    let matches = spki_hash(&key).is_some_and(|spki| bool::from(spki.ct_eq(expected_spki_sha256)));
    if !matches {
        return Err(EvidenceError::SpkiMismatch {
            header: header.clone(),
        });
    }
    Ok(verify_as(jws, Typ::ShellClose, &EndpointKeySource { key })?)
}

inspect_fn!(
    /// Reads a `senta-keyset` document without verifying its signature, for
    /// its version and keys: to skip a key set already held, and to check a
    /// key set signed by its own `current_kid`.
    inspect_keyset,
    Typ::Keyset,
    KeysetContent
);
inspect_fn!(
    /// Reads a `senta-recovery-key` document without verifying its
    /// signature, for its version: to skip a replacement already held.
    inspect_recovery_key,
    Typ::RecoveryKey,
    RecoveryKeyContent
);
inspect_fn!(
    /// Reads a `senta-install-config` document without verifying its
    /// signature, for its `deployment_cert` and `install_id`: to verify the
    /// deployment certificate first and get the install signing key from it.
    inspect_install_config,
    Typ::InstallConfig,
    InstallConfigContent
);

/// Doctests asserting that exactly three `typ`s can be read before their
/// signature is verified: every other `inspect_<typ>` must not resolve.
#[cfg(doctest)]
mod inspection_scope {
    /// ```
    /// use senta_protocol::auth::documents::{
    ///     inspect_install_config, inspect_keyset, inspect_recovery_key,
    /// };
    /// ```
    struct Inspectable;

    macro_rules! not_inspectable {
        ($($name:ident: $function:literal)*) => {$(
            #[doc = "```compile_fail,E0432"]
            #[doc = concat!("use senta_protocol::auth::documents::", $function, ";")]
            #[doc = "```"]
            struct $name;
        )*};
    }

    not_inspectable! {
        DeploymentCert: "inspect_deployment_cert"
        Enroll: "inspect_enroll"
        EnrollResult: "inspect_enroll_result"
        Policy: "inspect_policy"
        Assign: "inspect_assign"
        Addresses: "inspect_addresses"
        Update: "inspect_update"
        Command: "inspect_command"
        Evidence: "inspect_evidence"
        ShellOpen: "inspect_shell_open"
        ShellClose: "inspect_shell_close"
    }
}

verify_fn!(
    /// Verifies a customer-signed `senta-rule-pack` document.
    verify_rule_pack,
    Typ::RulePack,
    RulePackContent
);
