//! The language-neutral test vectors under `tests/vectors/`: their
//! generator, the check that the committed files are its output, and the
//! check that the crate gives every expected result.
//!
//! `tests/vectors/README.md` describes the files. To write them again:
//!
//! ```sh
//! cargo test --no-default-features --features auth,control,shell,telemetry,test-util \
//!   --test test_vectors -- --ignored regenerate_vectors
//! ```
#![cfg(all(
    feature = "auth",
    feature = "control",
    feature = "test-util",
    feature = "shell",
    feature = "telemetry"
))]

mod blob_cases;
mod cbor_cases;
mod chain_cases;
mod endpoint_depth_cases;
mod fixtures;
mod generate;
mod hardware_cases;
mod host_state_cases;
mod json;
mod jws_cases;
mod macos_cases;
mod model;
mod notation;
mod reproduce;
mod rules_cases;
mod sequence_cases;
mod shell_cases;
mod shell_inputs;
mod verdict_cases;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use senta_protocol::auth::active_list::{EntryState, ListUpdate};
use senta_protocol::connection::cbor;
use senta_protocol::control::{
    CommandReadiness, EnrollRequest, MissingRequirement, Problem, ResponderFullDiskAccess,
    StatusReport,
};
use senta_protocol::standing::SuspendReason;

use crate::generate::{compare, generate, is_vector_file};
use crate::json::J;
use crate::model::{
    ActiveListCase, ControlCborCase, ControlMessageType, JwsCase, SequenceCase, VectorFile,
    to_file_bytes,
};
use crate::reproduce::reproduce;

/// The command that writes the vector files again.
const REGENERATE: &str = "cargo test --no-default-features --features auth,control,shell,telemetry,test-util \
     --test test_vectors -- --ignored regenerate_vectors";

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

/// Reads every file of `tests/vectors/`, by file name.
fn read_committed() -> BTreeMap<String, Vec<u8>> {
    let dir = vectors_dir();
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(&dir).unwrap_or_else(|error| panic!("reading {dir:?}: {error}")) {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            let name = entry.file_name().into_string().unwrap();
            files.insert(name, fs::read(entry.path()).unwrap());
        }
    }
    files
}

/// Writes the generator's output to `tests/vectors/`, and removes any JSON
/// vector file it no longer produces.
#[test]
#[ignore = "writes tests/vectors/; run it to regenerate the vectors"]
fn regenerate_vectors() {
    let dir = vectors_dir();
    let generated = generate();
    for name in read_committed().keys() {
        if is_vector_file(name) && !generated.contains_key(name) {
            fs::remove_file(dir.join(name)).unwrap();
        }
    }
    for (name, bytes) in &generated {
        fs::write(dir.join(name), bytes).unwrap();
    }
}

#[test]
fn generator_is_deterministic() {
    assert_eq!(generate(), generate());
}

#[test]
fn committed_vectors_match_the_generator() {
    let mismatches = compare(&generate(), &read_committed());
    assert!(
        mismatches.is_empty(),
        "the committed vectors are not the generator's output:\n  {}\nregenerate them with:\n  {REGENERATE}",
        mismatches.join("\n  ")
    );
}

#[test]
fn every_category_has_a_file() {
    let generated = generate();
    for category in model::Category::ALL {
        assert!(generated.contains_key(&category.file_name()));
    }
}

#[test]
fn comparison_catches_a_changed_byte() {
    let generated = generate();
    let mut committed = generated.clone();
    let bytes = committed.get_mut("keyset.json").unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    let mismatches = compare(&generated, &committed);
    assert_eq!(mismatches.len(), 1, "{mismatches:?}");
    assert!(mismatches[0].starts_with("keyset.json:"), "{mismatches:?}");
}

#[test]
fn comparison_catches_a_missing_file() {
    let generated = generate();
    let mut committed = generated.clone();
    committed.remove("leak.json");
    let mismatches = compare(&generated, &committed);
    assert_eq!(mismatches.len(), 1, "{mismatches:?}");
    assert!(mismatches[0].starts_with("leak.json:"), "{mismatches:?}");
}

#[test]
fn comparison_catches_a_file_the_generator_does_not_produce() {
    let generated = generate();
    let mut committed = generated.clone();
    committed.insert("stale.json".to_owned(), b"{}\n".to_vec());
    let mismatches = compare(&generated, &committed);
    assert_eq!(mismatches.len(), 1, "{mismatches:?}");
    assert!(mismatches[0].starts_with("stale.json:"), "{mismatches:?}");
}

#[test]
fn comparison_ignores_the_readme() {
    let generated = generate();
    let mut committed = generated.clone();
    committed.insert("README.md".to_owned(), b"# Test vectors\n".to_vec());
    assert_eq!(compare(&generated, &committed), Vec::<String>::new());
    assert!(read_committed().contains_key("README.md"));
}

#[test]
fn committed_vectors_reproduce() {
    let mismatches = reproduce(&read_committed());
    assert!(
        mismatches.is_empty(),
        "the crate disagrees with the vectors:\n  {}",
        mismatches.join("\n  ")
    );
}

#[test]
fn generated_vectors_reproduce() {
    let mismatches = reproduce(&generate());
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// Changes one generated file through `change` and returns what the
/// reproduction reports for it.
fn reproduce_changed<C>(file_name: &str, change: impl FnOnce(&mut VectorFile<C>)) -> Vec<String>
where
    C: serde::Serialize + serde::de::DeserializeOwned,
{
    let mut files = generate();
    let bytes = files.get_mut(file_name).unwrap();
    let mut file: VectorFile<C> = serde_json::from_slice(bytes).unwrap();
    change(&mut file);
    *bytes = to_file_bytes(&file);
    reproduce(&files)
}

#[test]
fn reproduction_catches_a_wrong_jws_result() {
    let mismatches = reproduce_changed::<JwsCase>("jws.json", |file| {
        let case = file
            .cases
            .iter_mut()
            .find(|case| case.name.ends_with(":signature_bit_flipped"))
            .unwrap();
        case.expected = J::str("unknown_kid");
    });
    assert_eq!(mismatches.len(), 1, "{mismatches:?}");
    assert!(
        mismatches[0].contains(":signature_bit_flipped"),
        "{mismatches:?}"
    );
}

#[test]
fn reproduction_catches_a_wrong_signer() {
    let mismatches = reproduce_changed::<JwsCase>("jws.json", |file| {
        let case = file
            .cases
            .iter_mut()
            .find(|case| case.name == "senta-command:json_serialization")
            .unwrap();
        case.signed_by = Some(fixtures::install_kid(fixtures::INSTALL_ID));
    });
    assert_eq!(mismatches.len(), 1, "{mismatches:?}");
    assert!(
        mismatches[0].contains("senta-command:json_serialization"),
        "{mismatches:?}"
    );
}

#[test]
fn reproduction_catches_a_valid_case_without_signer() {
    let mismatches = reproduce_changed::<JwsCase>("jws.json", |file| {
        let case = file
            .cases
            .iter_mut()
            .find(|case| case.name == "senta-policy:valid")
            .unwrap();
        case.signed_by = None;
    });
    assert_eq!(mismatches.len(), 1, "{mismatches:?}");
    assert!(
        mismatches[0].contains("senta-policy:valid"),
        "{mismatches:?}"
    );
}

#[test]
fn reproduction_catches_a_repeated_case_name() {
    let mismatches = reproduce_changed::<model::HardwareCase>("hardware_hash.json", |file| {
        let first = file.cases.first().unwrap().name.clone();
        file.cases.last_mut().unwrap().name = first;
    });
    assert_eq!(mismatches.len(), 1, "{mismatches:?}");
    assert!(mismatches[0].contains("appears twice"), "{mismatches:?}");
}

#[test]
fn reproduction_catches_a_wrong_step_result() {
    let mismatches = reproduce_changed::<SequenceCase>("leak.json", |file| {
        let step = file
            .cases
            .iter_mut()
            .find(|case| case.name == "seq_floor_raised_then_recovery")
            .unwrap()
            .steps
            .iter_mut()
            .find(|step| step.expected == J::tagged("rejected", J::str("stale")))
            .unwrap();
        step.expected = notation::execute();
    });
    assert_eq!(mismatches.len(), 1, "{mismatches:?}");
}

#[test]
fn reproduction_catches_a_wrong_state() {
    let mismatches = reproduce_changed::<SequenceCase>("keyset.json", |file| {
        let case = file.cases.first_mut().unwrap();
        let state = case.steps.first_mut().unwrap().state.as_mut().unwrap();
        state.keyset.as_mut().unwrap().keyset_version += 1;
    });
    assert_eq!(mismatches.len(), 1, "{mismatches:?}");
}

#[test]
fn reproduction_catches_a_wrong_hardware_hash() {
    let mut files = generate();
    let bytes = files.get("hardware_hash.json").unwrap();
    let mut file: VectorFile<model::HardwareCase> = serde_json::from_slice(bytes).unwrap();
    file.cases.first_mut().unwrap().expected.machine_id_hash = fixtures::b64(&[0; 32]);
    files.insert("hardware_hash.json".to_owned(), to_file_bytes(&file));
    let mismatches = reproduce(&files);
    assert_eq!(mismatches.len(), 1, "{mismatches:?}");
}

/// Reads the committed vector file `name` as cases of type `C`.
fn committed_file<C: serde::de::DeserializeOwned>(name: &str) -> VectorFile<C> {
    let committed = read_committed();
    let bytes = committed
        .get(name)
        .unwrap_or_else(|| panic!("{name} is committed"));
    serde_json::from_slice(bytes).unwrap()
}

/// Decodes the CBOR bytes of a case, which are standard base64.
fn case_bytes(cbor: &str) -> Vec<u8> {
    cbor_cases::b64_standard_decode(cbor).unwrap()
}

/// Asserts that two enrollment requests are equal field by field:
/// `EnrollRequest` has no equality, since `EnrollToken` has none.
#[track_caller]
fn assert_same_enroll_request(actual: &EnrollRequest, expected: &EnrollRequest, at: &str) {
    assert_eq!(actual.attempt_id, expected.attempt_id, "{at}");
    assert_eq!(actual.trusted_keyset, expected.trusted_keyset, "{at}");
    assert_eq!(
        actual.trusted_recovery_key_version, expected.trusted_recovery_key_version,
        "{at}"
    );
    assert_eq!(
        actual.enroll_token.expose(),
        expected.enroll_token.expose(),
        "{at}"
    );
    assert_eq!(actual.hardware, expected.hardware, "{at}");
    assert_eq!(actual.hostname, expected.hostname, "{at}");
    assert_eq!(actual.os, expected.os, "{at}");
    assert_eq!(actual.senta_version, expected.senta_version, "{at}");
    assert_eq!(actual.key_storage, expected.key_storage, "{at}");
    assert_eq!(actual.vdi_mode, expected.vdi_mode, "{at}");
}

#[test]
fn control_cbor_cases_decode_to_the_values_they_stand_for() {
    let file: VectorFile<ControlCborCase> = committed_file("control_cbor.json");
    let find = |name: &str| {
        file.cases
            .iter()
            .find(|case| case.name == name)
            .unwrap_or_else(|| panic!("{name} is a case of control_cbor.json"))
    };
    let requests = cbor_cases::enroll_requests();
    let reports = cbor_cases::status_reports();
    assert_eq!(
        file.cases.len(),
        requests.len() + reports.len() + cbor_cases::command_results().len() + 6
    );
    for case in &requests {
        let name = format!("enroll_request:{}", case.variant);
        let vector = find(&name);
        assert_eq!(vector.message_type, ControlMessageType::EnrollRequest);
        let decoded: EnrollRequest = cbor::from_slice(&case_bytes(&vector.cbor)).unwrap();
        assert_same_enroll_request(&decoded, &case.value, &name);
        assert_eq!(decoded.enroll_token.expose(), cbor_cases::TEST_ENROLL_TOKEN);
    }
    for case in &reports {
        let name = format!("status_report:{}", case.variant);
        let vector = find(&name);
        assert_eq!(vector.message_type, ControlMessageType::StatusReport);
        let decoded: StatusReport = cbor::from_slice(&case_bytes(&vector.cbor)).unwrap();
        assert_eq!(decoded, case.value, "{name}");
    }
}

#[test]
fn active_list_cases_decode_to_the_values_they_stand_for() {
    let file: VectorFile<ActiveListCase> = committed_file("active_list.json");
    let updates = cbor_cases::list_updates();
    assert_eq!(file.cases.len(), updates.len());
    for case in &updates {
        let name = format!("list_update:{}", case.variant);
        let vector = file
            .cases
            .iter()
            .find(|vector| vector.name == name)
            .unwrap_or_else(|| panic!("{name} is a case of active_list.json"));
        let bytes = case_bytes(&vector.cbor);
        assert_eq!(ListUpdate::decode(&bytes).unwrap(), case.value, "{name}");
        assert_eq!(case.value.encode().unwrap(), bytes, "{name}");
    }
}

/// Names a `Problem` value by its variant; a variant this test does not
/// know fails it, so that a new one is added to the vectors.
fn problem_variant(problem: &Problem) -> &'static str {
    match problem {
        Problem::QuarantineStagingLost { .. } => "quarantine_staging_lost",
        Problem::QuarantineRecoveryBlocked { .. } => "quarantine_recovery_blocked",
        Problem::QuarantineRecoveryPending { .. } => "quarantine_recovery_pending",
        Problem::SignatureRejected { .. } => "signature_rejected",
        Problem::UnknownKid { .. } => "unknown_kid",
        Problem::KeysetGap => "keyset_gap",
        Problem::UpdateFailed => "update_failed",
        Problem::UpdateRolledBack => "update_rolled_back",
        Problem::SourceUnreachable => "source_unreachable",
        Problem::PriorEpochState => "prior_epoch_state",
        Problem::SysmonMissing => "sysmon_missing",
        Problem::ClockSkew => "clock_skew",
        Problem::InstallConfigInvalid => "install_config_invalid",
        Problem::SysmonStopped => "sysmon_stopped",
        Problem::SysmonConfigChanged => "sysmon_config_changed",
        Problem::UnexpectedRestart => "unexpected_restart",
        Problem::TamperRepaired { .. } => "tamper_repaired",
        Problem::MaintenanceMode { .. } => "maintenance_mode",
        Problem::VerdictPaused { .. } => "verdict_paused",
        Problem::MacosApprovalMissing { .. } => "macos_approval_missing",
        Problem::MacosExtensionOutdated { .. } => "macos_extension_outdated",
        Problem::Other(_) => "other",
        other => panic!("a Problem value the vectors do not cover: {other:?}"),
    }
}

#[test]
fn cbor_cases_cover_every_problem_and_every_entry_state() {
    let problems: BTreeSet<&str> = cbor_cases::status_reports()
        .iter()
        .flat_map(|case| case.value.problems.iter().map(problem_variant))
        .collect();
    assert_eq!(
        problems,
        BTreeSet::from([
            "quarantine_staging_lost",
            "quarantine_recovery_blocked",
            "quarantine_recovery_pending",
            "signature_rejected",
            "unknown_kid",
            "keyset_gap",
            "update_failed",
            "update_rolled_back",
            "source_unreachable",
            "prior_epoch_state",
            "sysmon_missing",
            "clock_skew",
            "install_config_invalid",
            "sysmon_stopped",
            "sysmon_config_changed",
            "unexpected_restart",
            "tamper_repaired",
            "maintenance_mode",
            "verdict_paused",
            "macos_approval_missing",
            "macos_extension_outdated",
            "other",
        ])
    );

    let state_name = |state: &EntryState| match state {
        EntryState::Active => "active",
        EntryState::LicensePending => "license_pending",
        EntryState::Suspended {
            reason: SuspendReason::Revoked,
        } => "revoked",
        EntryState::Suspended {
            reason: SuspendReason::Operator,
        } => "operator",
        EntryState::Suspended {
            reason: SuspendReason::License,
        } => "license",
        EntryState::Suspended { reason } => panic!("an unexpected reason {reason:?}"),
    };
    let every_state = BTreeSet::from([
        "active",
        "license_pending",
        "revoked",
        "operator",
        "license",
    ]);
    let (mut full, mut diff) = (BTreeSet::new(), BTreeSet::new());
    for case in cbor_cases::list_updates() {
        match &case.value {
            ListUpdate::Full { entries, .. } => {
                full.extend(entries.iter().map(|entry| state_name(&entry.state)));
            }
            ListUpdate::Diff { upserts, .. } => {
                diff.extend(upserts.iter().map(|entry| state_name(&entry.state)));
            }
        }
    }
    assert_eq!(full, every_state, "Full");
    assert_eq!(diff, every_state, "Diff");
}

#[test]
fn cbor_cases_cover_every_command_readiness_and_engine_access() {
    let reports = cbor_cases::status_reports();
    let (mut states, mut missing) = (BTreeSet::new(), BTreeSet::new());
    let commands = reports
        .iter()
        .find(|case| case.variant == "macos_commands")
        .and_then(|case| case.value.response.as_ref()?.commands.as_ref())
        .expect("macos_commands has commands");
    for command in commands {
        states.insert(match &command.state {
            CommandReadiness::Ready => "ready",
            CommandReadiness::Limited => "limited",
            CommandReadiness::Blocked => "blocked",
            other => panic!("an unexpected state {other:?}"),
        });
        for requirement in &command.missing {
            missing.insert(match requirement {
                MissingRequirement::ContentFilter => "content_filter",
                MissingRequirement::FilterOutdated => "filter_outdated",
                MissingRequirement::ResponderFullDiskAccess => "responder_full_disk_access",
                MissingRequirement::Es => "es",
                MissingRequirement::Responder => "responder",
                other => panic!("an unexpected requirement {other:?}"),
            });
        }
    }
    assert_eq!(states, BTreeSet::from(["ready", "limited", "blocked"]));
    assert_eq!(
        missing,
        BTreeSet::from([
            "content_filter",
            "filter_outdated",
            "responder_full_disk_access",
            "es",
            "responder",
        ])
    );

    let access: BTreeSet<&str> = reports
        .iter()
        .filter_map(|case| {
            let macos = case.value.collection.macos.as_ref()?;
            Some(match macos.responder_full_disk_access.as_ref()? {
                ResponderFullDiskAccess::Pending => "pending",
                ResponderFullDiskAccess::Approved => "approved",
                ResponderFullDiskAccess::Partial => "partial",
                ResponderFullDiskAccess::Revoked => "revoked",
                ResponderFullDiskAccess::Other(_) => "other",
                other => panic!("an unexpected access {other:?}"),
            })
        })
        .collect();
    assert_eq!(
        access,
        BTreeSet::from(["pending", "approved", "partial", "revoked", "other"])
    );
}

#[test]
fn reproduction_catches_a_wrong_cbor_view() {
    let mismatches = reproduce_changed::<ControlCborCase>("control_cbor.json", |file| {
        let case = file
            .cases
            .iter_mut()
            .find(|case| case.name == "status_report:every_problem")
            .unwrap();
        case.value = case.value.with("problems", J::arr([]));
    });
    assert_eq!(mismatches.len(), 2, "{mismatches:?}");
    assert!(
        mismatches
            .iter()
            .all(|line| line.contains("status_report:every_problem")),
        "{mismatches:?}"
    );
}

#[test]
fn reproduction_catches_wrong_cbor_bytes() {
    let mismatches = reproduce_changed::<ActiveListCase>("active_list.json", |file| {
        let other = file
            .cases
            .iter()
            .find(|case| case.name == "list_update:diff_removals_only")
            .unwrap()
            .cbor
            .clone();
        let case = file
            .cases
            .iter_mut()
            .find(|case| case.name == "list_update:full_empty")
            .unwrap();
        // Bytes the crate decodes, of another update than the value.
        case.cbor = other;
    });
    assert_eq!(mismatches.len(), 2, "{mismatches:?}");
    assert!(
        mismatches
            .iter()
            .all(|line| line.contains("list_update:full_empty")),
        "{mismatches:?}"
    );
}

#[test]
fn reproduction_catches_a_payload_out_of_member_order() {
    let mismatches = reproduce_changed::<JwsCase>("jws.json", |file| {
        let case = file
            .cases
            .iter_mut()
            .find(|case| case.name == "senta-update:valid")
            .unwrap();
        let kid = case.signed_by.clone().unwrap();
        let header = case.input.header_json.clone().unwrap();
        // `serde_json`'s map writes the members in name order.
        let value: serde_json::Value =
            serde_json::from_str(case.input.payload_json.as_deref().unwrap()).unwrap();
        let payload = serde_json::to_string(&value).unwrap();
        let key =
            senta_protocol::auth::jws::test_util::TestKey::from_seed(&fixtures::seed_of(&kid));
        case.input.jws = key.sign_raw(header.as_bytes(), payload.as_bytes());
        case.expected =
            notation::jws_verified(&fixtures::b64(&fixtures::sha256(payload.as_bytes())));
        case.input.payload_json = Some(payload);
    });
    assert_eq!(mismatches.len(), 1, "{mismatches:?}");
    assert!(
        mismatches[0].contains("senta-update:valid")
            && mismatches[0].contains("order the crate serializes"),
        "{mismatches:?}"
    );
}

#[test]
fn reproduction_catches_an_incorrect_amsi_hash_preimage() {
    for field in ["original_bytes", "stored_hash_input"] {
        let mismatches =
            reproduce_changed::<endpoint_depth_cases::Case>("endpoint_depth.json", |file| {
                let case = file
                    .cases
                    .iter_mut()
                    .find(|case| case.name == "amsi:full_text")
                    .unwrap();
                let incorrect = Some(cbor_cases::b64_standard(b"incorrect hash input"));
                if field == "original_bytes" {
                    case.original_bytes = incorrect;
                } else {
                    case.stored_hash_input = incorrect;
                }
            });
        assert_eq!(mismatches.len(), 1, "{mismatches:?}");
        assert!(mismatches[0].contains("hash"), "{mismatches:?}");
    }
}

#[test]
fn macos_cases_cover_every_kind_with_and_without_optional_fields() {
    let file: VectorFile<macos_cases::Case> = committed_file("macos.json");
    for kind in 1200..=1211 {
        for suffix in [":full", ":bare"] {
            assert!(
                file.cases
                    .iter()
                    .any(|case| case.name.starts_with(&format!("{kind}:"))
                        && case.name.ends_with(suffix)),
                "{kind}{suffix}"
            );
        }
    }
}

#[test]
fn reproduction_catches_a_wrong_macos_process_key() {
    let mismatches = reproduce_changed::<macos_cases::Case>("macos.json", |file| {
        let case = file
            .cases
            .iter_mut()
            .find(|case| case.name == "process_key:byte_order")
            .unwrap();
        // The pid and the pidversion in little-endian order.
        let mut bytes = case_bytes(case.process_key.as_deref().unwrap());
        bytes[16..20].reverse();
        bytes[20..].reverse();
        case.process_key = Some(cbor_cases::b64_standard(&bytes));
    });
    assert_eq!(mismatches.len(), 1, "{mismatches:?}");
    assert!(
        mismatches[0].contains("process_key:byte_order"),
        "{mismatches:?}"
    );
}

#[test]
fn command_output_vectors_decode_as_their_kind() {
    use senta_protocol::auth::documents::verify_evidence;
    use senta_protocol::auth::tls::spki_hash_from_ed25519_public_key;
    use senta_protocol::control::{
        CancelEvidenceOutput, CommandResult, EvidenceOutput, IsolateOutput, KillProcessOutput,
        ListProcessesOutput, QuarantineFileOutput, ReleaseIsolationOutput, RestoreFileOutput,
        RunScriptOutput, UploadEvidenceOutput,
    };
    let agent = fixtures::KeyRing::default().key(&fixtures::agent_kid(fixtures::ENDPOINT));
    let agent_spki = spki_hash_from_ed25519_public_key(&agent.public_key_bytes());
    let file: VectorFile<ControlCborCase> = committed_file("control_cbor.json");
    for case in cbor_cases::command_results() {
        let vector = file
            .cases
            .iter()
            .find(|v| v.name == format!("command_result:{}", case.variant))
            .unwrap();
        let result: CommandResult = cbor::from_slice(&case_bytes(&vector.cbor)).unwrap();
        assert_eq!(result, case.value);
        let output = result.output.as_ref().unwrap();
        match case.variant {
            "open_shell" => {
                output
                    .decode::<senta_protocol::control::OpenShellOutput>()
                    .unwrap();
            }
            "run_query" => {
                output
                    .decode::<senta_protocol::control::RunQueryOutput>()
                    .unwrap();
            }
            "isolate" => {
                output.decode::<IsolateOutput>().unwrap();
            }
            "release_isolation" => {
                output.decode::<ReleaseIsolationOutput>().unwrap();
            }
            "list_processes" => {
                output.decode::<ListProcessesOutput>().unwrap();
            }
            "kill_process" | "failed_with_output" | "kill_process_respawned" => {
                let decoded = output.decode::<KillProcessOutput>().unwrap();
                assert_eq!(
                    decoded.respawned,
                    (case.variant == "kill_process_respawned").then_some(true)
                );
            }
            "quarantine_file" => {
                output.decode::<QuarantineFileOutput>().unwrap();
            }
            "restore_file" | "restore_file_dropped_attributes" => {
                let decoded = output.decode::<RestoreFileOutput>().unwrap();
                assert_eq!(
                    decoded.dropped_attributes,
                    (case.variant == "restore_file_dropped_attributes")
                        .then(|| vec!["com.apple.macl".to_owned(), "UF_COMPRESSED".to_owned()])
                );
            }
            "collect_triage" | "collect_memory" => {
                // The statement it carries verifies, and states the same
                // evidence.
                let evidence = output.decode::<EvidenceOutput>().unwrap();
                let statement = verify_evidence(&evidence.statement, &agent_spki).unwrap();
                let content = statement.content();
                assert_eq!(content.format(), evidence.format);
                assert_eq!(content.size().get(), evidence.size);
                assert_eq!(content.part_size().get(), evidence.part_size);
                assert_eq!(content.evidence_id().get(), evidence.evidence_id.get());
                assert_eq!(content.sha256().get(), evidence.sha256.as_bytes());
                let joined: Vec<u8> = evidence
                    .parts_sha256
                    .iter()
                    .flat_map(|hash| hash.as_bytes().to_vec())
                    .collect();
                assert_eq!(
                    content.parts_sha256_digest().get(),
                    &fixtures::sha256(&joined)
                );
                assert_eq!(
                    usize::try_from(senta_protocol::control::part_count(
                        evidence.size.try_into().unwrap()
                    ))
                    .unwrap(),
                    evidence.parts_sha256.len()
                );
                assert_eq!(content.memory().is_some(), evidence.memory.is_some());
            }
            "upload_evidence"
            | "upload_evidence_failed"
            | "upload_evidence_failed_before_any_part" => {
                output.decode::<UploadEvidenceOutput>().unwrap();
            }
            "run_script" | "run_script_timeout" | "run_script_left_running" => {
                let decoded = output.decode::<RunScriptOutput>().unwrap();
                assert_eq!(
                    decoded.exit_code,
                    (case.variant != "run_script_timeout").then_some(0)
                );
                assert_eq!(
                    decoded.left_running,
                    (case.variant == "run_script_left_running").then_some(2)
                );
            }
            "cancel_evidence" => {
                output.decode::<CancelEvidenceOutput>().unwrap();
            }
            _ => panic!("unknown command output vector"),
        }
    }
}

#[test]
fn reproduction_catches_verdict_sender_key_order_drift() {
    let mismatches = reproduce_changed::<verdict_cases::Case>("verdict.json", |file| {
        let case = file
            .cases
            .iter_mut()
            .find(|case| case.name == "not_sent")
            .unwrap();
        let mut value: ciborium::Value = cbor::from_slice(&case_bytes(&case.cbor)).unwrap();
        value.as_map_mut().unwrap().reverse();
        let J::Obj(members) = &mut case.value else {
            panic!("verdict view is an object");
        };
        members.reverse();
        case.cbor = cbor_cases::b64_standard(&cbor::to_vec(&value).unwrap());
    });
    assert_eq!(mismatches.len(), 1, "{mismatches:?}");
    assert!(
        mismatches[0].contains("sender bytes differ"),
        "{mismatches:?}"
    );
}
