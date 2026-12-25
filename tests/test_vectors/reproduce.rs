//! Runs the vector files through the crate's public API and compares what
//! it gives with each case's expected result and expected state.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use senta_protocol::auth::active_list::ListUpdate;
use senta_protocol::auth::commands::{CommandStateMachine, CommandVerdict, MemoryCommandStore};
use senta_protocol::auth::documents::{
    DocumentError, EvidenceError, SemVer, VerifiedDocument, verify_addresses, verify_assign,
    verify_command, verify_deployment_cert, verify_enroll, verify_enroll_result, verify_evidence,
    verify_install_config, verify_keyset, verify_policy, verify_recovery_key, verify_update,
};
use senta_protocol::auth::jws::strict::LowerUuid;
use senta_protocol::auth::jws::test_util::{MlDsa87TestKey, TestKey};
use senta_protocol::auth::jws::{
    Algorithm, Jwk, KeyKind, KeyLookup, KeySource, Kid, PublicKey, Typ,
};
use senta_protocol::auth::keyset::{
    ChainOutcome, EnrollAttempt, EnrollFailure, EpochChange, TrustState, receive_enroll_result,
};
use senta_protocol::auth::trust_chain::{self, VendorKeys};
use senta_protocol::auth::versions::{
    DocumentContent, DocumentVersions, EntryOutcome, MemoryTrustStore, MemoryVersionStore, Slot,
    SlotStatus, TrustStore as _, receive_documents,
};
use senta_protocol::connection::{Envelope, cbor};
use senta_protocol::control::{
    ControlMessage, EnrollRequest, MachineId, StatusReport, machine_id_hash,
};
use senta_protocol::results::CommandResultKind;
use serde::de::DeserializeOwned;

use crate::cbor_cases::{self, Schema, b64_standard, b64_standard_decode, rebuild, view};
use crate::fixtures::{b64, b64_decode, sha256};
use crate::json::J;
use crate::model::{
    Action, ActiveListCase, Category, ChainCase, ChainInput, ControlCborCase, ControlMessageType,
    FORMAT_VERSION, FileHeader, HardwareCase, JwsCase, KeyEntry, KeyKindName, MachineIdKind,
    SequenceCase, SlotSummary, StateSummary, Step, VectorFile,
};
use crate::notation::{chain_verified, enrolled, execute, jws_verified, not_processed, ok};

/// Runs every JSON vector file of `files` and returns one line per
/// disagreement; an empty list means every case reproduced.
pub fn reproduce(files: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
    let mut mismatches = Vec::new();
    for (name, bytes) in files {
        if !crate::generate::is_vector_file(name) {
            continue;
        }
        let mut report = Report {
            prefix: name.clone(),
            lines: &mut mismatches,
        };
        reproduce_file(name, bytes, &mut report);
    }
    mismatches
}

struct Report<'a> {
    prefix: String,
    lines: &'a mut Vec<String>,
}

impl Report<'_> {
    fn fail(&mut self, at: &str, message: impl std::fmt::Display) {
        self.lines.push(format!("{}: {at}: {message}", self.prefix));
    }

    fn check_result(&mut self, at: &str, expected: &J, actual: &J) {
        if !expected.same(actual) {
            self.fail(at, format!("expected {expected}, got {actual}"));
        }
    }
}

fn parse<T: DeserializeOwned>(bytes: &[u8], report: &mut Report<'_>) -> Option<T> {
    match serde_json::from_slice(bytes) {
        Ok(value) => Some(value),
        Err(error) => {
            report.fail("file", format!("does not parse: {error}"));
            None
        }
    }
}

fn reproduce_file(name: &str, bytes: &[u8], report: &mut Report<'_>) {
    let Some(header) = parse::<FileHeader>(bytes, report) else {
        return;
    };
    if header.format_version != FORMAT_VERSION {
        report.fail("format_version", format!("is {}", header.format_version));
    }
    if name != header.category.file_name() {
        report.fail(
            "category",
            format!("{} is not this file's", header.category.as_str()),
        );
    }
    let mut names = BTreeSet::new();
    for case in &header.cases {
        if !names.insert(case.name.as_str()) {
            report.fail(&case.name, "the case name appears twice");
        }
    }
    match header.category {
        Category::RuleEvaluation => {
            if let Some(file) = parse::<VectorFile<crate::rules_cases::Case>>(bytes, report) {
                for error in crate::rules_cases::check(&file) {
                    report.fail("rule_evaluation", error);
                }
            }
        }
        Category::BlobTransport => {
            if let Some(file) = parse::<VectorFile<crate::blob_cases::Case>>(bytes, report) {
                for error in crate::blob_cases::check(&file) {
                    report.fail("blob_transport", error);
                }
            }
        }
        Category::Verdict => {
            if let Some(file) = parse::<VectorFile<crate::verdict_cases::Case>>(bytes, report) {
                for error in crate::verdict_cases::check(&file) {
                    report.fail("verdict", error);
                }
            }
        }
        Category::EndpointDepth => {
            if let Some(file) =
                parse::<VectorFile<crate::endpoint_depth_cases::Case>>(bytes, report)
            {
                for error in crate::endpoint_depth_cases::check(&file) {
                    report.fail("endpoint_depth", error);
                }
            }
        }
        Category::Macos => {
            if let Some(file) = parse::<VectorFile<crate::macos_cases::Case>>(bytes, report) {
                if !file.keys.is_empty() {
                    report.fail("keys", "the macOS file uses no key");
                }
                for error in crate::macos_cases::check(&file) {
                    report.fail("macos", error);
                }
            }
        }
        Category::Shell => {
            if let Some(file) = parse::<crate::shell_cases::File>(bytes, report) {
                for error in crate::shell_cases::check(&file) {
                    report.fail("shell", error);
                }
            }
        }
        Category::HostState => {
            if let Some(file) = parse::<VectorFile<crate::host_state_cases::Case>>(bytes, report) {
                for error in crate::host_state_cases::check(&file) {
                    report.fail("host_state", error);
                }
            }
        }
        Category::Jws => {
            if let Some(file) = parse::<VectorFile<JwsCase>>(bytes, report) {
                let keys = read_keys(&file.keys, report);
                for case in &file.cases {
                    run_jws(case, &keys, report);
                }
            }
        }
        Category::TrustChain => {
            if let Some(file) = parse::<VectorFile<ChainCase>>(bytes, report) {
                let keys = read_keys(&file.keys, report);
                for case in &file.cases {
                    let actual = run_chain(&case.input, &keys)
                        .map_or_else(|failure| failure, |install| verified_chain(&install));
                    report.check_result(&case.name, &case.expected, &actual);
                }
            }
        }
        Category::HardwareHash => {
            if let Some(file) = parse::<VectorFile<HardwareCase>>(bytes, report) {
                if !file.keys.is_empty() {
                    report.fail("keys", "the hardware hash file uses no key");
                }
                for case in &file.cases {
                    run_hardware(case, report);
                }
            }
        }
        Category::ControlCbor => {
            if let Some(file) = parse::<VectorFile<ControlCborCase>>(bytes, report) {
                if !file.keys.is_empty() {
                    report.fail("keys", "the control CBOR file uses no key");
                }
                for case in &file.cases {
                    run_control_cbor(case, report);
                }
            }
        }
        Category::ActiveList => {
            if let Some(file) = parse::<VectorFile<ActiveListCase>>(bytes, report) {
                if !file.keys.is_empty() {
                    report.fail("keys", "the active list file uses no key");
                }
                for case in &file.cases {
                    run_active_list(case, report);
                }
            }
        }
        Category::Keyset
        | Category::Leak
        | Category::DocumentVersions
        | Category::EnrollResult
        | Category::Commands => {
            if let Some(file) = parse::<VectorFile<SequenceCase>>(bytes, report) {
                let keys = read_keys(&file.keys, report);
                for case in &file.cases {
                    run_sequence(case, &keys, report);
                }
            }
        }
    }
}

// --- keys ----------------------------------------------------------------------------------

/// A key of the key list: its seed and its public key, which the list's
/// JWK gives.
struct Key {
    seed: [u8; 32],
    public: PublicKey,
}

fn read_keys(entries: &[KeyEntry], report: &mut Report<'_>) -> BTreeMap<String, Key> {
    let mut keys = BTreeMap::new();
    for entry in entries {
        let at = format!("key {}", entry.kid);
        let seed: Option<[u8; 32]> = b64_decode(&entry.seed).and_then(|seed| seed.try_into().ok());
        let Some(seed) = seed else {
            report.fail(&at, "seed is not 32 bytes of base64url");
            continue;
        };
        let public = entry.jwk.public_key();
        let derived = match public.algorithm() {
            Algorithm::EdDsa => TestKey::from_seed(&seed).public_key(),
            Algorithm::MlDsa87 => MlDsa87TestKey::from_seed(&seed).public_key(),
            other => {
                report.fail(&at, format!("no test key for algorithm {other:?}"));
                continue;
            }
        };
        if public != derived {
            report.fail(&at, "the JWK is not the public key of the seed");
        }
        if keys
            .insert(entry.kid.clone(), Key { seed, public })
            .is_some()
        {
            report.fail(&at, "the kid appears twice");
        }
    }
    keys
}

fn key_kind(kind: KeyKindName) -> KeyKind {
    match kind {
        KeyKindName::Vendor => KeyKind::Vendor,
        KeyKindName::InstallSigning => KeyKind::InstallSigning,
        KeyKindName::Customer => KeyKind::Customer,
        KeyKindName::Recovery => KeyKind::Recovery,
        KeyKindName::Agent => KeyKind::Agent,
    }
}

/// The key source of a `jws` case: the trusted keys and the revoked kids.
struct CaseKeys(BTreeMap<String, KeyLookup>);

impl KeySource for CaseKeys {
    fn find_key(&self, kid: &Kid, _allowed: &[KeyKind]) -> KeyLookup {
        self.0
            .get(kid.as_str())
            .cloned()
            .unwrap_or(KeyLookup::Unknown)
    }
}

// --- jws --------------------------------------------------------------------------------------

fn hash_of<C>(
    result: Result<VerifiedDocument<C>, DocumentError>,
) -> Result<[u8; 32], DocumentError> {
    result.map(|document| *document.payload_hash())
}

fn verify_typ<K: KeySource>(typ: Typ, jws: &str, keys: &K) -> Result<[u8; 32], DocumentError> {
    match typ {
        Typ::DeploymentCert => hash_of(verify_deployment_cert(jws, keys)),
        Typ::InstallConfig => hash_of(verify_install_config(jws, keys)),
        Typ::Keyset => hash_of(verify_keyset(jws, keys)),
        Typ::RecoveryKey => hash_of(verify_recovery_key(jws, keys)),
        Typ::Enroll => hash_of(verify_enroll(jws, keys)),
        Typ::EnrollResult => hash_of(verify_enroll_result(jws, keys)),
        Typ::RulePack => hash_of(senta_protocol::auth::documents::verify_rule_pack(jws, keys)),
        Typ::Policy => hash_of(verify_policy(jws, keys)),
        Typ::Assign => hash_of(verify_assign(jws, keys)),
        Typ::Addresses => hash_of(verify_addresses(jws, keys)),
        Typ::Update => hash_of(verify_update(jws, keys)),
        Typ::Command => hash_of(verify_command(jws, keys)),
        Typ::Evidence | Typ::ShellOpen | Typ::ShellClose => {
            unreachable!("a statement is verified against an SPKI hash")
        }
    }
}

/// Verifies a `senta-evidence` statement against `spki` and gives its
/// result in the vector notation.
fn verify_evidence_case(typ: Typ, jws: &str, spki: &[u8; 32]) -> J {
    let result = match typ {
        Typ::ShellOpen => {
            senta_protocol::auth::documents::verify_shell_open(jws, spki).map(|d| *d.payload_hash())
        }
        Typ::ShellClose => senta_protocol::auth::documents::verify_shell_close(jws, spki)
            .map(|d| *d.payload_hash()),
        _ => verify_evidence(jws, spki).map(|d| *d.payload_hash()),
    };
    match result {
        Ok(hash) => jws_verified(&b64(&hash)),
        Err(EvidenceError::Document(error)) => J::of(&error.result()),
        Err(EvidenceError::EndpointIdMismatch { .. }) => J::str("endpoint_id_mismatch"),
        Err(EvidenceError::SpkiMismatch { .. }) => J::str("spki_mismatch"),
    }
}

/// Verifies `jws` as a `senta-policy`, `senta-update`, `senta-command`,
/// `senta-addresses` or `senta-evidence` (against `spki`) and returns its
/// content serialized again, which writes the members in the order the
/// crate fixes; `None` for another `typ`, or a document that fails.
fn reserialized<K: KeySource>(
    typ: Typ,
    jws: &str,
    keys: &K,
    spki: Option<&[u8; 32]>,
) -> Option<Vec<u8>> {
    fn to_json<C: serde::Serialize>(document: VerifiedDocument<C>) -> Option<Vec<u8>> {
        serde_json::to_vec(document.content()).ok()
    }
    match typ {
        Typ::RulePack => senta_protocol::auth::documents::verify_rule_pack(jws, keys)
            .ok()
            .and_then(to_json),
        Typ::Policy => verify_policy(jws, keys).ok().and_then(to_json),
        Typ::Update => verify_update(jws, keys).ok().and_then(to_json),
        Typ::Command => verify_command(jws, keys).ok().and_then(to_json),
        Typ::Addresses => verify_addresses(jws, keys).ok().and_then(to_json),
        Typ::Evidence => verify_evidence(jws, spki?).ok().and_then(to_json),
        Typ::ShellOpen => senta_protocol::auth::documents::verify_shell_open(jws, spki?)
            .ok()
            .and_then(to_json),
        Typ::ShellClose => senta_protocol::auth::documents::verify_shell_close(jws, spki?)
            .ok()
            .and_then(to_json),
        _ => None,
    }
}

/// Returns the compact form of a JWS: the text itself, or the
/// `protected`, `payload` and `signature` members of the JSON
/// serialization joined with `.`.
fn compact_form(jws: &str) -> Option<String> {
    if !jws.starts_with('{') {
        return Some(jws.to_owned());
    }
    let value: serde_json::Value = serde_json::from_str(jws).ok()?;
    let member = |name: &str| value.get(name).and_then(serde_json::Value::as_str);
    Some(format!(
        "{}.{}.{}",
        member("protected")?,
        member("payload")?,
        member("signature")?
    ))
}

/// Decodes the header and payload of a JWS in its compact form.
fn jws_parts(compact: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut parts = compact.split('.');
    let header = b64_decode(parts.next()?)?;
    let payload = b64_decode(parts.next()?)?;
    Some((header, payload))
}

fn run_jws(case: &JwsCase, keys: &BTreeMap<String, Key>, report: &mut Report<'_>) {
    let at = case.name.as_str();
    let input = &case.input;
    let Some(typ) = Typ::ALL
        .into_iter()
        .find(|typ| typ.as_str() == input.expected_typ)
    else {
        report.fail(at, format!("unknown expected_typ {}", input.expected_typ));
        return;
    };

    let mut lookups = BTreeMap::new();
    for trusted in &input.trusted_keys {
        let key_kid = trusted.key_kid.as_deref().unwrap_or(&trusted.kid);
        let Some(key) = keys.get(key_kid) else {
            report.fail(at, format!("trusted key {key_kid} is not in the key list"));
            return;
        };
        lookups.insert(
            trusted.kid.clone(),
            KeyLookup::Found {
                key: key.public.clone(),
                kind: key_kind(trusted.kind),
            },
        );
    }
    for kid in &input.revoked_kids {
        lookups.insert(kid.clone(), KeyLookup::Revoked);
    }

    let keys_of_case = CaseKeys(lookups);
    let spki = match (typ, &input.expected_spki_sha256) {
        (Typ::Evidence | Typ::ShellOpen | Typ::ShellClose, Some(spki)) => {
            let Some(spki) = b64_decode(spki).and_then(|spki| <[u8; 32]>::try_from(spki).ok())
            else {
                report.fail(at, "expected_spki_sha256 is not 32 bytes of base64url");
                return;
            };
            Some(spki)
        }
        (Typ::Evidence | Typ::ShellOpen | Typ::ShellClose, None) => {
            report.fail(at, "a senta-evidence case has no expected_spki_sha256");
            return;
        }
        (_, Some(_)) => {
            report.fail(at, "only a senta-evidence case has an expected_spki_sha256");
            return;
        }
        (_, None) => None,
    };
    let actual = match &spki {
        Some(spki) => {
            if !input.trusted_keys.is_empty() || !input.revoked_kids.is_empty() {
                report.fail(at, "a senta-evidence case has no trusted or revoked keys");
            }
            verify_evidence_case(typ, &input.jws, spki)
        }
        None => match verify_typ(typ, &input.jws, &keys_of_case) {
            Ok(hash) => jws_verified(&b64(&hash)),
            Err(error) => J::of(&error.result()),
        },
    };
    report.check_result(at, &case.expected, &actual);

    let Some(compact) = compact_form(&input.jws) else {
        report.fail(at, "the JWS JSON serialization lacks a member");
        return;
    };
    let Some((header, payload)) = jws_parts(&compact) else {
        report.fail(at, "the header and payload do not decode");
        return;
    };
    let readable = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).ok();
    if input.header_json != readable(&header) || input.payload_json != readable(&payload) {
        report.fail(at, "header_json or payload_json is not the decoded segment");
    }
    if let Some(content) = reserialized(typ, &input.jws, &keys_of_case, spki.as_ref())
        && content != payload
    {
        report.fail(
            at,
            "the payload's members are not in the order the crate serializes them",
        );
    }
    if let Some(verified) = case.expected.get("verified") {
        if verified.get("payload_sha256") != Some(&J::str(b64(&sha256(&payload)))) {
            report.fail(
                at,
                "payload_sha256 is not the SHA-256 of the decoded payload",
            );
        }
        if case.signed_by.is_none() {
            report.fail(at, "a valid case names no signed_by");
        }
    }
    if let Some(kid) = &case.signed_by {
        let Some(key) = keys.get(kid) else {
            report.fail(at, format!("signed_by {kid} is not in the key list"));
            return;
        };
        let signed = match key.public.algorithm() {
            Algorithm::EdDsa => TestKey::from_seed(&key.seed).sign_raw(&header, &payload),
            Algorithm::MlDsa87 => MlDsa87TestKey::from_seed(&key.seed).sign_raw(&header, &payload),
            other => {
                report.fail(at, format!("no test key for algorithm {other:?}"));
                return;
            }
        };
        if signed != compact {
            report.fail(
                at,
                format!("the signature is not {kid}'s seed signing the signing input"),
            );
        }
    }
}

// --- trust chain ----------------------------------------------------------------------------

fn run_chain(
    input: &ChainInput,
    keys: &BTreeMap<String, Key>,
) -> Result<trust_chain::VerifiedInstall, J> {
    let mut vendor = Vec::new();
    for kid in &input.vendor_keys {
        let key = keys
            .get(kid)
            .ok_or_else(|| J::str(format!("vendor key {kid} is not in the key list")))?;
        vendor.push((kid.as_str(), Jwk::from(key.public.clone())));
    }
    let vendor_keys =
        VendorKeys::new(vendor).map_err(|error| J::str(format!("vendor keys: {error}")))?;
    trust_chain::verify(&input.install_config, &vendor_keys, input.trust_test_keys).map_err(
        |error| {
            J::tagged(
                "install_failed",
                J::obj([
                    ("failure", J::of(error.failure())),
                    ("step", J::Int(u64::from(error.step().number()))),
                    ("document", J::str(error.document().typ().as_str())),
                ]),
            )
        },
    )
}

fn verified_chain(install: &trust_chain::VerifiedInstall) -> J {
    let trust = install.trust_state();
    chain_verified(
        trust.recovery_epoch(),
        trust.keyset_version(),
        trust.recovery_key_version(),
    )
}

// --- hardware hash ------------------------------------------------------------------------------

fn run_hardware(case: &HardwareCase, report: &mut Report<'_>) {
    let at = case.name.as_str();
    let Some(salt) =
        b64_decode(&case.input.hw_salt).and_then(|salt| <[u8; 32]>::try_from(salt).ok())
    else {
        report.fail(at, "hw_salt is not 32 bytes of base64url");
        return;
    };
    let machine_id = match case.input.machine_id_kind {
        MachineIdKind::Linux => MachineId::Linux(&case.input.machine_id),
        MachineIdKind::Windows => MachineId::Windows(&case.input.machine_id),
        MachineIdKind::Macos => MachineId::Macos(&case.input.machine_id),
    };
    match machine_id_hash(machine_id, &salt) {
        Ok(hash) if b64(&hash) == case.expected.machine_id_hash => {}
        Ok(hash) => report.fail(
            at,
            format!(
                "expected {}, got {}",
                case.expected.machine_id_hash,
                b64(&hash)
            ),
        ),
        Err(error) => report.fail(at, format!("the crate rejected the machine id: {error}")),
    }
}

// --- CBOR ------------------------------------------------------------------------------------------

/// Checks that `value` is the JSON view of `bytes` and that it encodes back
/// to them, and returns the bytes.
fn check_cbor(
    at: &str,
    cbor: &str,
    value: &J,
    schema: &Schema,
    report: &mut Report<'_>,
) -> Option<Vec<u8>> {
    let Some(bytes) = b64_standard_decode(cbor).filter(|bytes| b64_standard(bytes) == cbor) else {
        report.fail(at, "cbor is not canonical standard base64");
        return None;
    };
    match view(&bytes, schema) {
        Ok(actual) if actual == *value => {}
        Ok(actual) => report.fail(at, format!("the JSON view of cbor is {actual}, not value")),
        Err(error) => report.fail(at, format!("cbor has no JSON view: {error}")),
    }
    match rebuild(value, schema).and_then(|tree| cbor::to_vec(&tree).map_err(|e| e.to_string())) {
        Ok(encoded) if encoded == bytes => {}
        Ok(_) => report.fail(at, "value does not encode to cbor"),
        Err(error) => report.fail(at, format!("value does not encode: {error}")),
    }
    Some(bytes)
}

/// Decodes `bytes` as `T` with the crate's decoder and returns the value
/// encoded again.
fn decode_again<T: serde::Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let value: T = cbor::from_slice(bytes).map_err(|error| format!("decoding: {error}"))?;
    cbor::to_vec(&value).map_err(|error| format!("encoding: {error}"))
}

fn check_decodes(at: &str, bytes: &[u8], again: Result<Vec<u8>, String>, report: &mut Report<'_>) {
    match again {
        Ok(again) if again == bytes => {}
        Ok(_) => report.fail(at, "the decoded value encodes to other bytes"),
        Err(error) => report.fail(at, format!("the crate rejects cbor: {error}")),
    }
}

fn run_control_cbor(case: &ControlCborCase, report: &mut Report<'_>) {
    let at = case.name.as_str();
    let prefix = match case.message_type {
        ControlMessageType::BlobRequest => "blob_request:",
        ControlMessageType::BlobChunk => "blob_chunk:",
        ControlMessageType::BlobMissing => "blob_missing:",
        ControlMessageType::CommandResult => "command_result:",
        ControlMessageType::EnrollRequest => "enroll_request:",
        ControlMessageType::StatusReport => "status_report:",
        ControlMessageType::ShellData => "shell_data:",
        ControlMessageType::ShellClosed => "shell_closed:",
        ControlMessageType::ShellClosedAck => "shell_closed_ack:",
    };
    if !at.starts_with(prefix) {
        report.fail(at, "the name does not start with the case's type");
    }
    let schema = cbor_cases::schema_of(case.message_type);
    let Some(bytes) = check_cbor(at, &case.cbor, &case.value, schema, report) else {
        return;
    };
    let again = match case.message_type {
        ControlMessageType::CommandResult => {
            decode_again::<senta_protocol::control::CommandResult>(&bytes)
        }
        ControlMessageType::BlobRequest => {
            decode_again::<senta_protocol::control::BlobRequest>(&bytes)
        }
        ControlMessageType::BlobChunk => decode_again::<senta_protocol::control::BlobChunk>(&bytes),
        ControlMessageType::BlobMissing => {
            decode_again::<senta_protocol::control::BlobMissing>(&bytes)
        }
        ControlMessageType::EnrollRequest => decode_again::<EnrollRequest>(&bytes),
        ControlMessageType::StatusReport => decode_again::<StatusReport>(&bytes),
        ControlMessageType::ShellData => decode_again::<senta_protocol::control::ShellData>(&bytes),
        ControlMessageType::ShellClosed => {
            decode_again::<senta_protocol::control::ShellClosed>(&bytes)
        }
        ControlMessageType::ShellClosedAck => {
            decode_again::<senta_protocol::control::ShellClosedAck>(&bytes)
        }
    };
    check_decodes(at, &bytes, again, report);
}

fn run_active_list(case: &ActiveListCase, report: &mut Report<'_>) {
    let at = case.name.as_str();
    if !at.starts_with("list_update:") {
        report.fail(at, "the name does not start with list_update");
    }
    let Some(bytes) = check_cbor(
        at,
        &case.cbor,
        &case.value,
        &cbor_cases::LIST_UPDATE,
        report,
    ) else {
        return;
    };
    let again = ListUpdate::decode(&bytes)
        .map_err(|error| format!("decoding: {error}"))
        .and_then(|update| {
            update
                .encode()
                .map_err(|error| format!("encoding: {error}"))
        });
    check_decodes(at, &bytes, again, report);
}

// --- sequences ------------------------------------------------------------------------------------

/// The endpoint's state through a sequence case, every store in memory.
struct Endpoint {
    trust_store: MemoryTrustStore,
    versions: DocumentVersions<MemoryVersionStore>,
    commands: Option<CommandStateMachine<MemoryCommandStore>>,
}

/// What made a step impossible to run, as opposed to a result that differs.
type StepError = String;

fn applier(_: &DocumentContent) -> Result<(), String> {
    Ok(())
}

impl Endpoint {
    fn start(initial: &ChainInput, keys: &BTreeMap<String, Key>) -> Result<Self, StepError> {
        let install = run_chain(initial, keys)
            .map_err(|failure| format!("the initial install configuration failed: {failure}"))?;
        let trust_store = MemoryTrustStore::with_state(install.trust_state().clone());
        let versions = install
            .create_document_versions(MemoryVersionStore::new())
            .map_err(|error| format!("creating the document versions: {error}"))?;
        Ok(Self {
            trust_store,
            versions,
            commands: None,
        })
    }

    fn trust(&self) -> TrustState {
        self.trust_store
            .state()
            .cloned()
            .expect("the trust store holds the installation's state from the start")
    }

    /// Stores a trust state a step changed, then hands its epoch changes on.
    fn store_trust(
        &mut self,
        trust: &TrustState,
        changes: &[EpochChange],
    ) -> Result<(), StepError> {
        self.trust_store
            .save(trust)
            .map_err(|error| format!("storing the trust state: {error}"))?;
        for &change in changes {
            self.versions
                .epoch_changed(change)
                .map_err(|error| format!("epoch change: {error}"))?;
            self.apply_epoch_change(change)?;
        }
        Ok(())
    }

    fn apply_epoch_change(&mut self, change: EpochChange) -> Result<(), StepError> {
        if let Some(commands) = &mut self.commands {
            commands
                .apply_epoch_change(change)
                .map_err(|error| format!("command epoch change: {error:?}"))?;
        }
        Ok(())
    }

    fn commands(&mut self) -> Result<&mut CommandStateMachine<MemoryCommandStore>, StepError> {
        self.commands
            .as_mut()
            .ok_or_else(|| "no command state machine before enrolling".to_owned())
    }

    fn run(&mut self, step: &Step) -> Result<J, StepError> {
        let input = &step.input;
        match step.action {
            Action::ReceiveKeyset => {
                let mut trust = self.trust();
                let receipt = trust.receive_keyset(required(input.jws.as_deref(), "jws")?);
                let changes: Vec<EpochChange> = receipt.epoch_change().into_iter().collect();
                self.store_trust(&trust, &changes)?;
                Ok(J::of(receipt.result()))
            }
            Action::ReceiveChain => {
                let documents = required(input.documents.as_deref(), "documents")?;
                let mut trust = self.trust();
                let outcome = trust.receive_chain(documents);
                self.store_trust(&trust, outcome.epoch_changes())?;
                Ok(J::Arr(chain_results(&outcome, documents.len())))
            }
            Action::ReceiveEnrollResult => {
                let chain = required(input.chain.as_deref(), "chain")?;
                let result = required(input.enroll_result.as_deref(), "enroll_result")?;
                self.enroll(step, chain, result)
            }
            Action::ReceiveEnrollResultMessage => {
                let message = decode_message(required(input.message.as_deref(), "message")?)?;
                let ControlMessage::EnrollResult(enroll_result) = message else {
                    return Err(format!(
                        "the message is a {}, not an enroll_result",
                        message.t()
                    ));
                };
                let (result, chain) = enroll_result
                    .approved()
                    .ok_or("the enroll_result is not an approval")?;
                self.enroll(step, chain, result)
            }
            Action::RestartVersions => {
                self.versions = DocumentVersions::restore(self.versions.store().clone())
                    .map_err(|error| format!("restoring document versions: {error}"))?;
                Ok(ok())
            }
            Action::ResumeVersions => {
                let error = step.env.apply_error.as_deref();
                let mut apply =
                    |_: &DocumentContent| error.map_or(Ok(()), |reason| Err(reason.to_owned()));
                let trust = self.trust();
                let results = self
                    .versions
                    .resume(&trust, &mut apply)
                    .map_err(|error| format!("resuming document versions: {error}"))?;
                Ok(J::arr(results.into_iter().map(|(slot, result)| {
                    J::arr([J::of(&slot), J::of(&result)])
                })))
            }
            Action::ReceiveDocument => {
                let jws = required(input.jws.as_deref(), "jws")?;
                let (now, senta_version) = document_env(step)?;
                let trust = self.trust();
                let error = step.env.apply_error.as_deref();
                let mut apply =
                    |_: &DocumentContent| error.map_or(Ok(()), |reason| Err(reason.to_owned()));
                let receipt = self
                    .versions
                    .receive(jws, &trust, now, &senta_version, &mut apply)
                    .map_err(|error| format!("receive: {error}"))?;
                Ok(J::of(receipt.result()))
            }
            Action::ReceiveDocumentsMessage => {
                let message = decode_message(required(input.message.as_deref(), "message")?)?;
                let ControlMessage::Documents(documents) = message else {
                    return Err(format!("the message is a {}, not a documents", message.t()));
                };
                self.documents(step, &documents.documents)
            }
            Action::ReceiveCommand => {
                let jws = required(input.jws.as_deref(), "jws")?;
                let now = time(required(step.env.now.as_deref(), "now")?)?;
                let trust = self.trust();
                let verdict = self
                    .commands()?
                    .receive(jws, &trust, now)
                    .map_err(|error| format!("receive: {error:?}"))?;
                Ok(match verdict {
                    CommandVerdict::Execute(_) => execute(),
                    other => other
                        .result()
                        .map_or_else(|| J::str("no result"), |result| J::of(&result)),
                })
            }
            Action::FinishCommand => {
                let id = uuid(required(input.command_id.as_deref(), "command_id")?)?;
                let result: CommandResultKind =
                    serde_json::from_value(required(input.result.as_ref(), "result")?.to_value())
                        .map_err(|error| format!("result: {error}"))?;
                let now = time(required(step.env.now.as_deref(), "now")?)?;
                Ok(match self.commands()?.finish(id, result, now) {
                    Ok(()) => ok(),
                    Err(error) => J::str(format!("finish failed: {error:?}")),
                })
            }
            Action::Prune => {
                let now = time(required(step.env.now.as_deref(), "now")?)?;
                let pruned = self
                    .commands()?
                    .prune(now)
                    .map_err(|error| format!("prune: {error:?}"))?;
                Ok(J::arr(pruned.into_iter().map(|command_id| {
                    J::str(command_id.get().hyphenated().to_string())
                })))
            }
        }
    }

    fn enroll<S: AsRef<str>>(
        &mut self,
        step: &Step,
        chain: &[S],
        enroll_result: &str,
    ) -> Result<J, StepError> {
        let attempt = required(step.env.attempt.as_ref(), "attempt")?;
        let attempt = EnrollAttempt {
            spki_sha256: b64_decode(&attempt.spki_sha256)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or("spki_sha256 is not 32 bytes of base64url")?,
            attempt_id: uuid(&attempt.attempt_id)?.get(),
            token_id: uuid(&attempt.token_id)?.get(),
        };
        let outcome = receive_enroll_result(self.trust(), chain, enroll_result, &attempt);
        self.store_trust(outcome.state(), outcome.epoch_changes())?;
        let result = match outcome.result() {
            Ok(endpoint_id) => {
                let endpoint_id = uuid(&endpoint_id.to_string())?;
                self.versions
                    .set_endpoint_id(endpoint_id)
                    .map_err(|error| format!("set_endpoint_id: {error}"))?;
                if self.commands.is_none() {
                    let commands = CommandStateMachine::create(
                        MemoryCommandStore::new(),
                        endpoint_id,
                        &self.trust(),
                    )
                    .map_err(|error| format!("creating the command state machine: {error:?}"))?;
                    self.commands = Some(commands);
                }
                enrolled(&endpoint_id.get().to_string())
            }
            Err(failure) => J::tagged("enroll_failed", failure_notation(failure)),
        };
        Ok(J::obj([
            ("chain", J::Arr(chain_results(outcome.chain(), chain.len()))),
            ("result", result),
        ]))
    }

    fn documents(&mut self, step: &Step, documents: &[String]) -> Result<J, StepError> {
        let (now, senta_version) = document_env(step)?;
        let mut trust = self.trust();
        let outcome = receive_documents(
            documents,
            &mut trust,
            &mut self.trust_store,
            &mut self.versions,
            now,
            &senta_version,
            &mut applier,
        )
        .map_err(|error| format!("receive_documents: {error}"))?;
        // `receive_documents` stored the trust state and passed the epoch
        // changes to the document versions itself.
        for &change in outcome.epoch_changes() {
            self.apply_epoch_change(change)?;
        }
        Ok(J::Arr(
            outcome
                .entries()
                .iter()
                .map(|entry| match entry.outcome() {
                    EntryOutcome::Processed(result) => J::of(result),
                    EntryOutcome::NotProcessed => not_processed(),
                })
                .collect(),
        ))
    }

    fn state(&self, expected: &StateSummary) -> Result<StateSummary, StepError> {
        let trust = self.trust();
        let mut actual = StateSummary::default();
        if expected.keyset.is_some() {
            actual.keyset = Some(crate::model::KeysetPosition {
                recovery_epoch: trust.recovery_epoch(),
                keyset_version: trust.keyset_version(),
            });
        }
        if expected.recovery_key_version.is_some() {
            actual.recovery_key_version = Some(trust.recovery_key_version());
        }
        if let Some(slot) = &expected.slot {
            let parsed: Slot = serde_json::from_value(slot.slot.to_value())
                .map_err(|error| format!("slot {}: {error}", slot.slot))?;
            let report = self.versions.report(parsed);
            actual.slot = Some(SlotSummary {
                slot: slot.slot.clone(),
                verified_version: report.verified_version,
                applied_version: report.applied_version,
            });
        }
        if let Some(details) = &expected.document_details {
            let slot: Slot = serde_json::from_value(details.slot.to_value())
                .map_err(|error| format!("slot {}: {error}", details.slot))?;
            let report = self.versions.report(slot);
            actual.document_details = Some(crate::model::DocumentDetails {
                slot: details.slot.clone(),
                current: report.current,
                untrusted: report.untrusted,
                status: match report.status {
                    SlotStatus::Normal => "normal",
                    SlotStatus::Pending => "pending",
                    SlotStatus::PendingOutOfTarget => "pending_out_of_target",
                    SlotStatus::Halted { .. } => "halted",
                }
                .to_owned(),
            });
        }
        if expected.last_seq.is_some() {
            let commands = self
                .commands
                .as_ref()
                .ok_or("no command state machine before enrolling")?;
            actual.last_seq = Some(commands.last_seq());
        }
        if expected.endpoint_id.is_some() {
            actual.endpoint_id = Some(
                self.versions
                    .endpoint_id()
                    .map(|endpoint_id| endpoint_id.get().to_string()),
            );
        }
        Ok(actual)
    }
}

fn run_sequence(case: &SequenceCase, keys: &BTreeMap<String, Key>, report: &mut Report<'_>) {
    let mut endpoint = match Endpoint::start(&case.initial, keys) {
        Ok(endpoint) => endpoint,
        Err(error) => {
            report.fail(&case.name, error);
            return;
        }
    };
    for (index, step) in case.steps.iter().enumerate() {
        let at = format!("{} step {index}", case.name);
        match endpoint.run(step) {
            Ok(actual) => report.check_result(&at, &step.expected, &actual),
            Err(error) => {
                report.fail(&at, error);
                return;
            }
        }
        if let Some(expected) = &step.state {
            match endpoint.state(expected) {
                Ok(actual) if actual == *expected => {}
                Ok(actual) => {
                    report.fail(&at, format!("expected state {expected:?}, got {actual:?}"))
                }
                Err(error) => {
                    report.fail(&at, error);
                    return;
                }
            }
        }
    }
}

fn chain_results(outcome: &ChainOutcome, count: usize) -> Vec<J> {
    (0..count)
        .map(|index| {
            outcome
                .results()
                .get(index)
                .map_or_else(not_processed, J::of)
        })
        .collect()
}

fn failure_notation(failure: &EnrollFailure) -> J {
    match failure {
        EnrollFailure::Chain { index, result } => J::tagged(
            "chain",
            J::obj([
                (
                    "index",
                    J::Int(u64::try_from(*index).expect("a chain index fits in u64")),
                ),
                ("result", J::of(result)),
            ]),
        ),
        EnrollFailure::Rejected(result) => J::tagged("rejected", J::of(result)),
        EnrollFailure::SpkiMismatch => J::str("spki_mismatch"),
        EnrollFailure::AttemptIdMismatch => J::str("attempt_id_mismatch"),
        EnrollFailure::TokenIdMismatch => J::str("token_id_mismatch"),
        EnrollFailure::EpochMismatch { .. } => J::str("recovery_epoch_mismatch"),
        other => J::str(format!("unknown failure {other:?}")),
    }
}

fn required<'a, T: ?Sized>(value: Option<&'a T>, field: &str) -> Result<&'a T, StepError> {
    value.ok_or_else(|| format!("the step has no {field}"))
}

fn time(text: &str) -> Result<Timestamp, StepError> {
    text.parse()
        .map_err(|error| format!("time {text:?}: {error}"))
}

fn uuid(text: &str) -> Result<LowerUuid, StepError> {
    LowerUuid::parse(text).ok_or_else(|| format!("{text:?} is not a lowercase UUID"))
}

fn document_env(step: &Step) -> Result<(Timestamp, SemVer), StepError> {
    let now = time(required(step.env.now.as_deref(), "now")?)?;
    let version = required(step.env.senta_version.as_deref(), "senta_version")?;
    let version = SemVer::parse(version).ok_or_else(|| format!("{version:?} is not SemVer"))?;
    Ok((now, version))
}

fn decode_message(message: &str) -> Result<ControlMessage, StepError> {
    let bytes = b64_decode(message).ok_or("the message is not base64url")?;
    let envelope = Envelope::parse(&bytes).map_err(|error| format!("envelope: {error}"))?;
    ControlMessage::decode(envelope.t(), envelope.body())
        .map_err(|error| format!("control message: {error}"))
}
