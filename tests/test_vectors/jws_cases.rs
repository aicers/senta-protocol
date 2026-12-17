//! The `jws` vector file: a valid document of each `typ`, and the
//! rejections of the JWS rules and the content schema.

use senta_protocol::auth::jws::Typ;
use senta_protocol::auth::tls::{
    spki_hash_from_ed25519_public_key, spki_hash_from_ml_dsa_87_public_key,
};

use crate::fixtures::{
    self, CommandSpec, ENDPOINT, EPOCH, EnrollResultSpec, EvidenceSpec, FOREIGN_ENDPOINT,
    INSTALL_ID, KeyRing, KeysetSpec, LINUX_DEB, MAX_INTEGER, MIB, OTHER_ENDPOINT, TOKEN,
    VENDOR_RELEASE, WINDOWS_MSI, agent_kid, b64, b64_decode, bytes32, customer_kid, install_kid,
    recovery_kid, sha256, sysmon_config, update_package,
};
use crate::json::J;
use crate::model::{Category, FORMAT_VERSION, JwsCase, JwsInput, TrustedKey, VectorFile};
use crate::notation::{jws_verified, tag};

/// The integer field set to 2^53 in each `typ` that has one. A
/// `senta-deployment-cert` and a `senta-enroll` have no integer field.
fn integer_field(typ: Typ) -> Option<&'static str> {
    match typ {
        Typ::DeploymentCert | Typ::Enroll | Typ::ShellOpen => None,
        Typ::InstallConfig | Typ::RecoveryKey => Some("recovery_key_version"),
        Typ::Keyset => Some("keyset_version"),
        Typ::EnrollResult => Some("recovery_epoch"),
        Typ::RulePack | Typ::Policy | Typ::Assign | Typ::Addresses | Typ::Update => Some("version"),
        Typ::Command => Some("seq"),
        Typ::Evidence => Some("size"),
        Typ::ShellClose => Some("input_bytes"),
    }
}

/// The kid that signs a valid document of `typ`.
fn signer(typ: Typ) -> String {
    match typ {
        Typ::DeploymentCert => VENDOR_RELEASE.to_owned(),
        Typ::InstallConfig => install_kid(INSTALL_ID),
        Typ::RecoveryKey => recovery_kid(INSTALL_ID, 1),
        Typ::Evidence | Typ::ShellOpen | Typ::ShellClose => agent_kid(ENDPOINT),
        _ => customer_kid(1),
    }
}

/// A kid of a kind `typ` does not allow.
fn wrong_class_signer(typ: Typ) -> String {
    match typ {
        Typ::DeploymentCert
        | Typ::InstallConfig
        | Typ::RecoveryKey
        | Typ::Evidence
        | Typ::ShellOpen
        | Typ::ShellClose => customer_kid(1),
        _ => install_kid(INSTALL_ID),
    }
}

/// The SPKI hash of `ENDPOINT`'s Ed25519 agent key, which the statements
/// it signs verify against.
fn agent_spki(ring: &mut KeyRing) -> [u8; 32] {
    spki_hash_from_ed25519_public_key(&ring.key(&agent_kid(ENDPOINT)).public_key_bytes())
}

/// The SPKI hash of `OTHER_ENDPOINT`'s ML-DSA-87 agent key.
fn ml_dsa_87_agent_spki(ring: &mut KeyRing) -> [u8; 32] {
    let key = ring.ml_dsa_87_key(&agent_kid(OTHER_ENDPOINT));
    let public = key.public_key();
    spki_hash_from_ml_dsa_87_public_key(
        public
            .as_ml_dsa_87_bytes()
            .expect("the agent key of OTHER_ENDPOINT is ML-DSA-87"),
    )
}

/// A valid content of `typ`.
fn valid_content(ring: &mut KeyRing, typ: Typ) -> J {
    let mut issuer = fixtures::Issuer::new();
    match typ {
        Typ::DeploymentCert => fixtures::deployment_cert(ring, INSTALL_ID),
        Typ::InstallConfig => {
            let spec = fixtures::standard_install_spec(ring);
            fixtures::install_config_content(ring, &spec)
        }
        Typ::Keyset => fixtures::keyset(ring, &KeysetSpec::of(EPOCH, 1, &[1], 1, &[])),
        Typ::RecoveryKey => fixtures::recovery_key(ring, 2),
        Typ::Enroll => fixtures::enroll(TOKEN),
        Typ::EnrollResult => fixtures::enroll_result(&EnrollResultSpec::matching(EPOCH)),
        Typ::RulePack => J::obj([
            ("recovery_epoch", J::Int(EPOCH)),
            ("group_id", J::str(fixtures::GROUP)),
            ("version", J::Int(1)),
            ("pack_sha256", J::str(b64(&[5; 32]))),
            ("pack_size", J::Int(1)),
            ("format", J::Int(1)),
            ("rule_count", J::Int(0)),
            (
                "sources",
                J::arr([J::obj([
                    ("source", J::str("sigma_hq")),
                    ("source_version", J::str("1")),
                    ("converter_version", J::str("1")),
                    ("applied_at", J::str("2026-01-01T00:00:00Z")),
                ])]),
            ),
            ("hog_revision", J::Int(0)),
            ("record_bodies", J::Bool(false)),
        ]),
        Typ::Policy => {
            let (_, version) = issuer.issue(&format!("{typ}:{}", fixtures::GROUP));
            fixtures::policy(EPOCH, version, "tray")
        }
        Typ::Assign => {
            let (_, version) = issuer.issue(&format!("{typ}:{ENDPOINT}"));
            fixtures::assign(EPOCH, version)
        }
        Typ::Addresses => {
            let (_, version) = issuer.issue(typ.as_str());
            fixtures::addresses(EPOCH, version)
        }
        Typ::Update => {
            let (at, version) = issuer.issue(&format!("{typ}:{}", fixtures::GROUP));
            fixtures::group_update(
                EPOCH,
                version,
                at,
                at + jiff::SignedDuration::from_hours(24),
            )
        }
        Typ::Command => {
            let id = fixtures::command_id(1);
            let at = issuer.tick();
            let seq = issuer.number(&format!("command:{ENDPOINT}"), at);
            fixtures::command(&CommandSpec {
                command_id: &id,
                endpoint_id: ENDPOINT,
                seq,
                issued_at: at,
                epoch: EPOCH,
            })
        }
        Typ::ShellOpen | Typ::ShellClose => {
            fixtures::shell_document(ring, typ == Typ::ShellOpen, ENDPOINT)
        }
        Typ::Evidence => fixtures::evidence(&EvidenceSpec {
            endpoint_id: ENDPOINT,
            endpoint_key: ring.jwk(&agent_kid(ENDPOINT)),
        }),
    }
}

/// A content of `senta-policy` or `senta-update` that changes the valid
/// one in a field those two carry, and whether it is still valid.
struct FieldVariant {
    name: &'static str,
    description: &'static str,
    content: J,
    valid: bool,
}

fn valid_variant(name: &'static str, description: &'static str, content: J) -> FieldVariant {
    FieldVariant {
        name,
        description,
        content,
        valid: true,
    }
}

fn invalid_variant(name: &'static str, description: &'static str, content: J) -> FieldVariant {
    FieldVariant {
        name,
        description,
        content,
        valid: false,
    }
}

/// The variants of the valid policy `content` in `sysmon_configs`,
/// `existing_sysmon` and `windows_sysmon_package`.
fn policy_variants(content: &J) -> Vec<FieldVariant> {
    let package = content
        .get("windows_sysmon_package")
        .cloned()
        .expect("the valid policy has a windows_sysmon_package");
    let configs = |items: Vec<J>| content.with("sysmon_configs", J::arr(items));
    let windows = sysmon_config("windows");
    let linux = sysmon_config("linux");
    let with_package = |package: J| content.with("windows_sysmon_package", package);
    let depth = J::obj([
        ("amsi", J::Bool(false)),
        (
            "etw_disabled",
            J::arr([J::str("Microsoft-Windows-DotNETRuntime")]),
        ),
    ]);
    let protection = J::obj([("enabled", J::Bool(false))]);
    vec![
        valid_variant(
            "valid_collection_depth",
            "Depth and self-protection follow status_ui, with all inner keys in contract order.",
            content
                .with("depth", depth.clone())
                .with("self_protection", protection.clone()),
        ),
        valid_variant(
            "valid_collection_depth_after_host_state",
            "Depth and self-protection follow host_state when present.",
            content
                .with(
                    "host_state",
                    J::obj([("tables", J::obj([] as [(&str, J); 0]))]),
                )
                .with("depth", depth.clone())
                .with("self_protection", protection.clone()),
        ),
        invalid_variant(
            "depth_null",
            "An explicitly null depth is invalid.",
            content.with("depth", J::Null),
        ),
        invalid_variant(
            "depth_missing_amsi",
            "All depth fields are required.",
            content.with("depth", depth.without("amsi")),
        ),
        invalid_variant(
            "self_protection_unknown_field",
            "Self-protection rejects unknown fields.",
            content.with("self_protection", protection.with("future", J::Bool(true))),
        ),
        invalid_variant(
            "depth_unsorted_etw_disabled",
            "Provider names must be in byte order.",
            content.with(
                "depth",
                depth.with("etw_disabled", J::arr([J::str("b"), J::str("a")])),
            ),
        ),
        invalid_variant(
            "depth_duplicate_etw_disabled",
            "Provider names must be unique.",
            content.with(
                "depth",
                depth.with("etw_disabled", J::arr([J::str("a"), J::str("a")])),
            ),
        ),
        invalid_variant(
            "depth_empty_provider",
            "Provider names must be nonempty.",
            content.with("depth", depth.with("etw_disabled", J::arr([J::str("")]))),
        ),
        valid_variant(
            "valid_host_state",
            "A host-state policy serialized immediately after status_ui, including a disabled table.",
            content.with(
                "host_state",
                J::obj([(
                    "tables",
                    J::obj([
                        (
                            "1300",
                            J::obj([("enabled", J::Bool(true)), ("interval_secs", J::Int(300))]),
                        ),
                        (
                            "1312",
                            J::obj([
                                ("enabled", J::Bool(false)),
                                ("interval_secs", J::Int(86400)),
                            ]),
                        ),
                    ]),
                )]),
            ),
        ),
        valid_variant(
            "valid_without_windows_sysmon_package",
            "A valid senta-policy without windows_sysmon_package, which deploys no standalone Sysmon.",
            content.without("windows_sysmon_package"),
        ),
        valid_variant(
            "valid_empty_sysmon_configs",
            "A valid senta-policy whose sysmon_configs is empty.",
            configs(Vec::new()),
        ),
        valid_variant(
            "valid_unknown_os",
            "A valid senta-policy with a Sysmon configuration for macos, an os the endpoint may not know.",
            configs(vec![windows.clone(), sysmon_config("macos")]),
        ),
        valid_variant(
            "valid_existing_sysmon_take_over",
            "A valid senta-policy whose existing_sysmon is take_over.",
            content.with("existing_sysmon", J::str("take_over")),
        ),
        invalid_variant(
            "sysmon_configs_repeated_os",
            "Two entries of sysmon_configs have the os windows.",
            configs(vec![windows.clone(), linux.with("os", J::str("windows"))]),
        ),
        invalid_variant(
            "sysmon_configs_empty_os",
            "An entry of sysmon_configs has an empty os.",
            configs(vec![windows.clone(), linux.with("os", J::str(""))]),
        ),
        invalid_variant(
            "sysmon_configs_empty_sources",
            "An entry of sysmon_configs has an empty sources.",
            configs(vec![windows.with("sources", J::arr([])), linux.clone()]),
        ),
        invalid_variant(
            "sysmon_configs_unknown_field",
            "An entry of sysmon_configs carries a field its schema does not define.",
            configs(vec![windows.with("unknown_field", J::str("value")), linux]),
        ),
        invalid_variant(
            "existing_sysmon_missing",
            "The content lacks existing_sysmon.",
            content.without("existing_sysmon"),
        ),
        invalid_variant(
            "existing_sysmon_unknown",
            "existing_sysmon is replace, neither keep nor take_over.",
            content.with("existing_sysmon", J::str("replace")),
        ),
        invalid_variant(
            "windows_sysmon_package_null",
            "windows_sysmon_package is null rather than left out.",
            with_package(J::Null),
        ),
        invalid_variant(
            "windows_sysmon_package_empty_version",
            "windows_sysmon_package has an empty version.",
            with_package(package.with("version", J::str(""))),
        ),
        invalid_variant(
            "windows_sysmon_package_sha256_31_bytes",
            "The sha256 of windows_sysmon_package is 31 bytes.",
            with_package(package.with("sha256", J::str(b64(&[7; 31])))),
        ),
        invalid_variant(
            "windows_sysmon_package_size_0",
            "The size of windows_sysmon_package is 0.",
            with_package(package.with("size", J::Int(0))),
        ),
        invalid_variant(
            "windows_sysmon_package_empty_sources",
            "windows_sysmon_package has an empty sources.",
            with_package(package.with("sources", J::arr([]))),
        ),
        invalid_variant(
            "windows_sysmon_package_unknown_field",
            "windows_sysmon_package carries a field its schema does not define.",
            with_package(package.with("unknown_field", J::str("value"))),
        ),
        invalid_variant(
            "sysmon_config_present",
            "The content also carries sysmon_config, the field sysmon_configs replaced.",
            content.with("sysmon_config", windows.without("os")),
        ),
    ]
}

/// The variants of the valid group update `content` in `target_version`
/// and `packages`; `release` is a valid update of an endpoint whose
/// `target_version` is `null`.
fn update_variants(content: &J, release: J) -> Vec<FieldVariant> {
    let packages = |items: Vec<J>| content.with("packages", J::arr(items));
    let msi = update_package(WINDOWS_MSI);
    let deb = update_package(LINUX_DEB);
    vec![
        valid_variant(
            "valid_null_target_version",
            "A valid senta-update of an endpoint whose target_version is null, without packages.",
            release.clone(),
        ),
        valid_variant(
            "valid_one_platform",
            "A valid senta-update with a package for one platform.",
            packages(vec![msi.clone()]),
        ),
        valid_variant(
            "valid_unknown_platform",
            "A valid senta-update with a package for macos-aarch64-pkg, a platform the endpoint may not know.",
            packages(vec![msi.clone(), update_package("macos-aarch64-pkg")]),
        ),
        invalid_variant(
            "packages_missing",
            "The target_version is a version and the content lacks packages.",
            content.without("packages"),
        ),
        invalid_variant("packages_empty", "packages is empty.", packages(Vec::new())),
        invalid_variant(
            "packages_repeated_platform",
            "Two entries of packages have the platform windows-x86_64-msi.",
            packages(vec![msi.clone(), deb.with("platform", J::str(WINDOWS_MSI))]),
        ),
        invalid_variant(
            "packages_empty_platform",
            "An entry of packages has an empty platform.",
            packages(vec![msi.clone(), deb.with("platform", J::str(""))]),
        ),
        invalid_variant(
            "packages_empty_sources",
            "An entry of packages has an empty sources.",
            packages(vec![msi.clone(), deb.with("sources", J::arr([]))]),
        ),
        invalid_variant(
            "packages_size_0",
            "An entry of packages has the size 0.",
            packages(vec![msi.clone(), deb.with("size", J::Int(0))]),
        ),
        invalid_variant(
            "packages_sha256_33_bytes",
            "The sha256 of an entry of packages is 33 bytes.",
            packages(vec![msi.with("sha256", J::str(b64(&[7; 33]))), deb.clone()]),
        ),
        invalid_variant(
            "packages_unknown_field",
            "An entry of packages carries a field its schema does not define.",
            packages(vec![
                msi.clone(),
                deb.with("unknown_field", J::str("value")),
            ]),
        ),
        invalid_variant(
            "null_target_version_with_packages",
            "The target_version is null and the content has packages.",
            release.with("packages", J::arr([msi.clone()])),
        ),
        invalid_variant(
            "package_sha256_present",
            "The content also carries package_sha256, a field packages replaced.",
            content.with("package_sha256", J::str(b64(&bytes32("package")))),
        ),
        invalid_variant(
            "package_size_present",
            "The content also carries package_size, a field packages replaced.",
            content.with("package_size", J::Int(1_048_576)),
        ),
        invalid_variant(
            "sources_present",
            "The content also carries sources, a field packages replaced.",
            content.with(
                "sources",
                J::arr([J::str("https://dist.example/senta-1.2.0.msi")]),
            ),
        ),
    ]
}

/// The cases of the fields `senta-policy` and `senta-update` carry beyond
/// the cases every `typ` has; none for another `typ`.
fn field_cases(ring: &mut KeyRing, typ: Typ, content: &J) -> Vec<JwsCase> {
    let variants = match typ {
        Typ::RulePack => rule_pack_variants(content),
        Typ::Policy => policy_variants(content),
        Typ::Command => command_variants(content),
        Typ::Addresses => addresses_variants(content),
        Typ::Evidence => evidence_variants(content),
        Typ::Update => {
            let mut issuer = fixtures::Issuer::new();
            let (at, version) = issuer.issue(&format!("{typ}:{ENDPOINT}"));
            let release = fixtures::endpoint_release(
                EPOCH,
                version,
                at,
                at + jiff::SignedDuration::from_hours(24),
            );
            update_variants(content, release)
        }
        _ => return Vec::new(),
    };
    let kid = signer(typ);
    variants
        .into_iter()
        .map(|variant| {
            let expected = if variant.valid {
                jws_verified(&b64(&sha256(variant.content.to_text().as_bytes())))
            } else {
                tag("schema_error")
            };
            case(
                typ,
                variant.name,
                variant.description.to_owned(),
                ring.sign(typ, &kid, &variant.content),
                Some(kid.clone()),
                expected,
            )
        })
        .collect()
}

/// The content with its first member written twice.
fn with_duplicate_key(content: &J) -> J {
    match content {
        J::Obj(members) => {
            let mut members = members.clone();
            if let Some(first) = members.first().cloned() {
                members.push(first);
            }
            J::Obj(members)
        }
        other => other.clone(),
    }
}

/// The name of the first member, which every content requires.
fn first_member(content: &J) -> String {
    match content {
        J::Obj(members) => members
            .first()
            .map(|(name, _)| name.clone())
            .expect("every content has members"),
        _ => panic!("every content is an object"),
    }
}

fn header(alg: &str, typ: &str, kid: &str, extra: &str) -> String {
    format!(
        r#"{{"alg":{},"typ":{},"kid":{}{extra}}}"#,
        J::str(alg),
        J::str(typ),
        J::str(kid)
    )
}

/// Returns the segments of a compact JWS.
fn segments(jws: &str) -> (&str, &str, &str) {
    let mut parts = jws.splitn(3, '.');
    let header = parts.next().expect("a compact JWS has a header");
    let payload = parts.next().expect("a compact JWS has a payload");
    let signature = parts.next().expect("a compact JWS has a signature");
    (header, payload, signature)
}

/// Decodes a segment and reads it as UTF-8, if it is.
fn readable(segment: &str) -> Option<String> {
    b64_decode(segment).and_then(|bytes| String::from_utf8(bytes).ok())
}

/// Flips the lowest bit of the first signature byte.
fn flip_signature_bit(jws: &str) -> String {
    let (header, payload, signature) = segments(jws);
    let mut bytes = b64_decode(signature).expect("the signature is base64url");
    if let Some(first) = bytes.first_mut() {
        *first ^= 1;
    }
    format!("{header}.{payload}.{}", b64(&bytes))
}

/// The JWS JSON serialization (flattened) of the same parts.
fn json_serialization(jws: &str) -> String {
    let (header, payload, signature) = segments(jws);
    J::obj([
        ("protected", J::str(header)),
        ("payload", J::str(payload)),
        ("signature", J::str(signature)),
    ])
    .to_text()
}

fn trusted_keys() -> Vec<TrustedKey> {
    [
        VENDOR_RELEASE.to_owned(),
        install_kid(INSTALL_ID),
        customer_kid(1),
        recovery_kid(INSTALL_ID, 1),
    ]
    .into_iter()
    .map(|kid| TrustedKey {
        kind: fixtures::kind_of(&kid),
        kid,
        key_kid: None,
    })
    .collect()
}

/// A case of `typ`. A `senta-evidence` case has no trusted keys and is
/// verified against the SPKI hash of `ENDPOINT`'s agent key, which a case
/// may change afterwards.
fn case(
    typ: Typ,
    variant: &str,
    description: String,
    jws: String,
    signed_by: Option<String>,
    expected: J,
) -> JwsCase {
    let (trusted_keys, expected_spki_sha256) =
        if matches!(typ, Typ::Evidence | Typ::ShellOpen | Typ::ShellClose) {
            let spki = agent_spki(&mut KeyRing::default());
            (Vec::new(), Some(b64(&spki)))
        } else {
            (trusted_keys(), None)
        };
    let (header_json, payload_json) = if jws.starts_with('{') {
        let parsed: serde_json::Value =
            serde_json::from_str(&jws).expect("the JSON serialization is JSON");
        let member = |name: &str| {
            parsed
                .get(name)
                .and_then(|value| value.as_str())
                .and_then(readable)
        };
        (member("protected"), member("payload"))
    } else {
        let (header, payload, _) = segments(&jws);
        (readable(header), readable(payload))
    };
    JwsCase {
        name: format!("{typ}:{variant}"),
        description,
        signed_by,
        input: JwsInput {
            jws,
            header_json,
            payload_json,
            expected_typ: typ.as_str().to_owned(),
            expected_spki_sha256,
            trusted_keys,
            revoked_kids: Vec::new(),
        },
        expected,
    }
}

fn cases_of(ring: &mut KeyRing, typ: Typ, index: usize) -> Vec<JwsCase> {
    let content = valid_content(ring, typ);
    let payload = content.to_text();
    let kid = signer(typ);
    let typ_text = typ.as_str();
    let mut cases = Vec::new();

    let valid = ring.sign(typ, &kid, &content);
    cases.push(case(
        typ,
        "valid",
        format!("A valid {typ_text} signed by {kid}."),
        valid.clone(),
        Some(kid.clone()),
        jws_verified(&b64(&sha256(payload.as_bytes()))),
    ));

    let signed_raw = |ring: &mut KeyRing, header: &str| {
        ring.sign_raw(&kid, header.as_bytes(), payload.as_bytes())
    };
    cases.push(case(
        typ,
        "alg_not_eddsa",
        "The header's alg is ES256, not EdDSA.".to_owned(),
        signed_raw(ring, &header("ES256", typ_text, &kid, "")),
        Some(kid.clone()),
        tag("schema_error"),
    ));

    let other = Typ::ALL
        .get((index + 1) % Typ::ALL.len())
        .copied()
        .expect("the index is within the fifteen typs");
    cases.push(case(
        typ,
        "typ_mismatch",
        format!("The header's typ is {other}, not the expected {typ_text}."),
        ring.sign(other, &kid, &content),
        Some(kid.clone()),
        tag("schema_error"),
    ));
    cases.push(case(
        typ,
        "crit_header",
        "The header carries crit.".to_owned(),
        signed_raw(ring, &header("EdDSA", typ_text, &kid, r#","crit":["b64"]"#)),
        Some(kid.clone()),
        tag("schema_error"),
    ));
    cases.push(case(
        typ,
        "unknown_header_member",
        "The header carries a member other than alg, typ and kid.".to_owned(),
        signed_raw(
            ring,
            &header("EdDSA", typ_text, &kid, r#","extra":"value""#),
        ),
        Some(kid.clone()),
        tag("schema_error"),
    ));
    cases.push(case(
        typ,
        "unknown_content_field",
        "The content carries a field its schema does not define.".to_owned(),
        ring.sign(typ, &kid, &content.with("unknown_field", J::str("value"))),
        Some(kid.clone()),
        tag("schema_error"),
    ));
    let missing = first_member(&content);
    cases.push(case(
        typ,
        "missing_content_field",
        format!("The content lacks its required field {missing}."),
        ring.sign(typ, &kid, &content.without(&missing)),
        Some(kid.clone()),
        tag("schema_error"),
    ));
    cases.push(case(
        typ,
        "duplicate_content_key",
        format!("The content writes its field {missing} twice."),
        ring.sign(typ, &kid, &with_duplicate_key(&content)),
        Some(kid.clone()),
        tag("schema_error"),
    ));
    if let Some(field) = integer_field(typ) {
        let too_large = (MAX_INTEGER + 1).to_string();
        cases.push(case(
            typ,
            "integer_2_pow_53",
            format!("The content's {field} is 2^53, one above the largest integer accepted."),
            ring.sign(typ, &kid, &content.with(field, J::Raw(too_large))),
            Some(kid.clone()),
            tag("schema_error"),
        ));
    }
    cases.push(case(
        typ,
        "signature_bit_flipped",
        "The valid document with the lowest bit of the first signature byte flipped.".to_owned(),
        flip_signature_bit(&valid),
        None,
        tag("bad_signature"),
    ));
    cases.push(case(
        typ,
        "json_serialization",
        "The valid document in the flattened JWS JSON serialization.".to_owned(),
        json_serialization(&valid),
        Some(kid.clone()),
        tag("schema_error"),
    ));
    let wrong = wrong_class_signer(typ);
    cases.push(case(
        typ,
        "wrong_key_class",
        format!("Signed by {wrong}, a kind of key {typ_text} does not allow."),
        ring.sign(typ, &wrong, &content),
        Some(wrong),
        tag("wrong_key_class"),
    ));
    cases.extend(field_cases(ring, typ, &content));
    cases
}

fn ml_dsa_87_cases(ring: &mut KeyRing) -> Vec<JwsCase> {
    let kid = customer_kid(2);
    let key = ring.ml_dsa_87_key(&kid);
    let assign = valid_content(ring, Typ::Assign).to_text();
    let signed = key.sign(Typ::Assign, &kid, assign.as_bytes());

    let ml_case = |typ, name, description: &str, jws, expected, key_kid| {
        let mut vector = case(
            typ,
            name,
            description.to_owned(),
            jws,
            Some(kid.clone()),
            expected,
        );
        vector.input.trusted_keys.push(TrustedKey {
            kid: kid.clone(),
            kind: fixtures::kind_of(&kid),
            key_kid,
        });
        vector
    };

    // The current key is ML-DSA-87, while the previous Ed25519 key stays
    // in the key set under its own kid.
    let keyset = fixtures::keyset(ring, &KeysetSpec::of(EPOCH, 2, &[1, 2], 2, &[]));
    let keyset_payload = keyset.to_text();
    let J::Arr(mut entries) = keyset.get("keys").expect("keys are present").clone() else {
        panic!("fixture keys are an array");
    };
    let entry = entries.last_mut().expect("the current key is in the list");
    let public = key.public_key();
    let public = public
        .as_ml_dsa_87_bytes()
        .expect("the test key uses ML-DSA-87");
    *entry = entry.with(
        "key",
        J::obj([
            ("kty", J::str("AKP")),
            ("alg", J::str("ML-DSA-87")),
            ("pub", J::str(b64(public))),
            ("priv", J::str(b64(&fixtures::seed_of(&kid)))),
        ]),
    );
    let with_priv = keyset.with("keys", J::arr(entries)).to_text();

    let ed_kid = customer_kid(1);
    let wrong_length = header("ML-DSA-87", Typ::Assign.as_str(), &ed_kid, "");
    let unsupported = header("ML-DSA-44", Typ::Assign.as_str(), &kid, "");
    vec![
        ml_case(
            Typ::Assign,
            "ml_dsa_87",
            "An assignment signed with ML-DSA-87.",
            signed.clone(),
            jws_verified(&b64(&sha256(assign.as_bytes()))),
            None,
        ),
        ml_case(
            Typ::Keyset,
            "ml_dsa_87_akp",
            "A mixed key set signed by its current ML-DSA-87 key.",
            key.sign(Typ::Keyset, &kid, keyset_payload.as_bytes()),
            jws_verified(&b64(&sha256(keyset_payload.as_bytes()))),
            None,
        ),
        ml_case(
            Typ::Assign,
            "unsupported_ml_dsa_44",
            "The header names the unsupported ML-DSA-44 algorithm.",
            key.sign_raw(unsupported.as_bytes(), assign.as_bytes()),
            tag("schema_error"),
            None,
        ),
        case(
            Typ::Assign,
            "ml_dsa_87_wrong_signature_length",
            "The ML-DSA-87 header is followed by a 64-byte signature.".to_owned(),
            ring.sign_raw(&ed_kid, wrong_length.as_bytes(), assign.as_bytes()),
            Some(ed_kid.clone()),
            tag("schema_error"),
        ),
        ml_case(
            Typ::Keyset,
            "akp_with_priv",
            "The current key's AKP JWK carries a priv member.",
            key.sign(Typ::Keyset, &kid, with_priv.as_bytes()),
            tag("schema_error"),
            None,
        ),
        ml_case(
            Typ::Assign,
            "ml_dsa_87_with_ed25519_key",
            "The ML-DSA-87 document's kid is registered with an Ed25519 key.",
            signed,
            tag("bad_signature"),
            Some(ed_kid),
        ),
    ]
}

pub fn file() -> VectorFile<JwsCase> {
    let mut ring = KeyRing::default();
    let mut cases = Vec::new();
    for (index, typ) in Typ::ALL.into_iter().enumerate() {
        cases.extend(cases_of(&mut ring, typ, index));
    }
    // Every trusted key is in the key list, whether or not a case signs
    // with it.
    for key in trusted_keys() {
        ring.key(&key.kid);
    }
    cases.extend(ml_dsa_87_cases(&mut ring));
    cases.extend(evidence_cases(&mut ring));
    cases.extend(shell_document_cases(&mut ring));
    VectorFile {
        format_version: FORMAT_VERSION,
        category: Category::Jws,
        keys: ring.entries(),
        cases,
    }
}

#[test]
fn mixed_keyset_verifies_using_its_own_akp_key() {
    use senta_protocol::auth::documents::verify_self_signed_keyset;
    use senta_protocol::auth::jws::Algorithm;

    let case = file()
        .cases
        .into_iter()
        .find(|case| case.name == "senta-keyset:ml_dsa_87_akp")
        .unwrap();
    let verified = verify_self_signed_keyset(&case.input.jws).unwrap();
    let keys: Vec<_> = verified
        .content()
        .keys()
        .iter()
        .map(|entry| {
            (
                entry.kid.as_str().to_owned(),
                entry.key.public_key().algorithm(),
            )
        })
        .collect();
    assert_eq!(
        keys,
        [
            (customer_kid(1), Algorithm::EdDsa),
            (customer_kid(2), Algorithm::MlDsa87),
        ]
    );
}

fn command_variants(content: &J) -> Vec<FieldVariant> {
    let mut cases = Vec::new();
    let J::Str(issued) = content.get("issued_at").unwrap() else {
        panic!("issued timestamp");
    };
    let expires = fixtures::time(issued) + jiff::SignedDuration::from_mins(15);
    let content = content.with("expires_at", J::str(fixtures::rfc3339(expires)));
    for (name, kind, args) in fixtures::response_actions() {
        cases.push(valid_variant(
            name,
            "A response command with kind-specific arguments.",
            content.with("kind", J::str(kind)).with("args", args),
        ));
    }
    cases.extend(run_script_variants(&content));
    cases.extend(investigation_variants(&content));
    let kill = content.with("kind", J::str("kill_process"));
    let target = J::obj([
        ("process_key", J::str("AQIDBA")),
        ("pid", J::Int(42)),
        ("start_time", J::str("2026-01-01T00:00:00.123Z")),
        ("image_path", J::str("/bin/example")),
    ]);
    for (name, target) in [
        ("target_mixed", target),
        ("target_empty", J::obj::<&str>([])),
        ("process_key_empty", J::obj([("process_key", J::str(""))])),
    ] {
        cases.push(invalid_variant(
            name,
            "An invalid process target.",
            kill.with(
                "args",
                J::obj([("target", target), ("tree", J::Bool(false))]),
            ),
        ));
    }
    let isolate = content.with("kind", J::str("isolate"));
    let args = fixtures::response_actions().remove(0).2;
    for (name, entry) in [
        (
            "port_without_protocol",
            J::obj([("cidr", J::str("192.0.2.0/24")), ("port", J::Int(443))]),
        ),
        (
            "unknown_protocol",
            J::obj([
                ("cidr", J::str("192.0.2.0/24")),
                ("protocol", J::str("icmp")),
            ]),
        ),
        ("invalid_cidr", J::obj([("cidr", J::str("192.0.2.1"))])),
    ] {
        cases.push(invalid_variant(
            name,
            "An invalid isolation allow entry.",
            isolate.with("args", args.with("allow", J::arr([entry]))),
        ));
    }
    for (name, args) in [
        ("args_unknown_field", args.with("extra", J::Bool(true))),
        (
            "release_token_sha256_31_bytes",
            args.with("release_token_sha256", J::str(b64(&[7; 31]))),
        ),
        (
            "args_wrong_kind",
            J::obj([("include_command_line", J::Bool(true))]),
        ),
        ("args_null", J::Null),
    ] {
        cases.push(invalid_variant(
            name,
            "Invalid isolate arguments.",
            isolate.with("args", args),
        ));
    }
    for (name, cidr) in [
        ("invalid_cidr_prefix_ipv4_zero", "192.0.2.0/00"),
        ("invalid_cidr_prefix_ipv4_padded", "192.0.2.0/024"),
        ("invalid_cidr_prefix_ipv4_many_zeroes", "192.0.2.0/00024"),
        ("invalid_cidr_prefix_ipv6_zero", "2001:db8::/00"),
        ("invalid_cidr_prefix_ipv6_padded", "2001:db8::/064"),
    ] {
        cases.push(invalid_variant(
            name,
            "A CIDR prefix length with leading zeroes is rejected.",
            isolate.with(
                "args",
                args.with("allow", J::arr([J::obj([("cidr", J::str(cidr))])])),
            ),
        ));
    }
    for (name, cidr) in [
        ("valid_cidr_ipv4_zero", "192.0.2.9/0"),
        ("valid_cidr_ipv6_zero", "2001:db8::9/0"),
        ("valid_cidr_ipv4_host_bits", "192.0.2.9/24"),
        ("valid_cidr_ipv6_host_bits", "2001:db8::9/64"),
    ] {
        cases.push(valid_variant(
            name,
            "A CIDR with host bits set is preserved, including with prefix length zero.",
            isolate.with(
                "args",
                args.with("allow", J::arr([J::obj([("cidr", J::str(cidr))])])),
            ),
        ));
    }
    cases
}

/// Script command bounds, including duplicate parameter names on the wire.
fn run_script_variants(content: &J) -> Vec<FieldVariant> {
    let content = content.with("kind", J::str("run_script"));
    let args = fixtures::run_script_args();
    let body = |text: &str| {
        args.with("body", J::str(text)).with(
            "body_sha256",
            J::str(b64(&fixtures::sha256(text.as_bytes()))),
        )
    };
    let params = |count: u8| J::obj((0..count).map(|n| (format!("P{n:02}"), J::str("v"))));
    let param = |name: &str, value: &str| args.with("params", J::obj([(name, J::str(value))]));
    let mut cases = Vec::new();
    for (name, args) in [
        ("run_script_valid_empty_body", body("")),
        ("run_script_valid_body_65536", body(&"a".repeat(65_536))),
        ("run_script_valid_no_params", args.with("params", params(0))),
        (
            "run_script_valid_16_params",
            args.with("params", params(16)),
        ),
        ("run_script_valid_name_1", param("A", "v")),
        ("run_script_valid_name_32", param(&"A".repeat(32), "v")),
        ("run_script_valid_value_empty", param("A", "")),
        (
            "run_script_valid_value_1024",
            param("A", &("한".repeat(341) + "a")),
        ),
        (
            "run_script_valid_timeout_60",
            args.with("timeout_secs", J::Int(60)),
        ),
        (
            "run_script_valid_timeout_3600",
            args.with("timeout_secs", J::Int(3_600)),
        ),
        (
            "run_script_valid_powershell",
            args.with("interpreter", J::str("powershell")),
        ),
    ] {
        cases.push(valid_variant(
            name,
            "Valid script command arguments at their boundaries.",
            content.with("args", args),
        ));
    }
    for (name, args) in [
        ("run_script_body_65537", body(&"a".repeat(65_537))),
        ("run_script_body_bom", body("\u{feff}echo hello")),
        (
            "run_script_body_sha256_mismatch",
            args.with("body_sha256", J::str(b64(&[0; 32]))),
        ),
        ("run_script_17_params", args.with("params", params(17))),
        ("run_script_name_33", param(&"A".repeat(33), "v")),
        ("run_script_name_lowercase", param("lowercase", "v")),
        ("run_script_name_leading_digit", param("1A", "v")),
        ("run_script_name_hyphen", param("A-B", "v")),
        ("run_script_name_empty", param("", "v")),
        (
            "run_script_value_1025",
            param("A", &("한".repeat(341) + "ab")),
        ),
        ("run_script_value_nul", param("A", "a\0b")),
        (
            "run_script_duplicate_param",
            args.with(
                "params",
                J::obj([("A", J::str("one")), ("A", J::str("two"))]),
            ),
        ),
        (
            "run_script_timeout_59",
            args.with("timeout_secs", J::Int(59)),
        ),
        (
            "run_script_timeout_3601",
            args.with("timeout_secs", J::Int(3_601)),
        ),
        (
            "run_script_unknown_interpreter",
            args.with("interpreter", J::str("bash")),
        ),
        ("run_script_revision_0", args.with("revision", J::Int(0))),
        (
            "run_script_script_id_uppercase",
            args.with("script_id", J::str(fixtures::EVIDENCE.to_ascii_uppercase())),
        ),
    ] {
        cases.push(invalid_variant(
            name,
            "Invalid script command arguments are a schema error.",
            content.with("args", args),
        ));
    }
    cases
}

/// The variants of the valid address document `content` in
/// `evidence_store`.
fn addresses_variants(content: &J) -> Vec<FieldVariant> {
    let store = |host: &str| {
        J::obj([
            ("host", J::str(host)),
            (
                "entries",
                J::arr([J::str("10.0.0.5:9443"), J::str("store-lb.example:443")]),
            ),
        ])
    };
    vec![
        valid_variant(
            "evidence_store",
            "A valid senta-addresses with an evidence_store, whose entries may use port 443.",
            content.with("evidence_store", store("store.example:9443")),
        ),
        invalid_variant(
            "evidence_store_port_443",
            "The evidence_store host names port 443, which a signer may drop from its URLs.",
            content.with("evidence_store", store("store.example:443")),
        ),
    ]
}

/// The variants of the valid evidence statement `content` that break, or
/// keep to, the rules across its fields.
fn evidence_variants(content: &J) -> Vec<FieldVariant> {
    let memory = content
        .with("kind", J::str("collect_memory"))
        .with("format", J::str("lime_avml"))
        .with("size", J::Int(200 * 328 * MIB))
        .with("part_size", J::Int(328 * MIB))
        .with("manifest_sha256", J::Null)
        .with(
            "memory",
            J::obj([
                ("mem_total", J::Int((64 << 30) - 4096)),
                ("kernel", J::str("6.8.0-45-generic")),
                ("avml_version", J::str("0.14.0")),
            ]),
        );
    vec![
        valid_variant(
            "valid_collect_memory",
            "A valid statement of a LiME image of MAX_EVIDENCE_SIZE, 200 parts of 328 MiB.",
            memory.clone(),
        ),
        valid_variant(
            "valid_collect_file",
            "A valid statement of an AES-encrypted ZIP archive of one byte.",
            content
                .with("kind", J::str("collect_file"))
                .with("format", J::str("zip_aes"))
                .with("size", J::Int(1))
                .with("part_size", J::Int(64 * MIB)),
        ),
        invalid_variant(
            "kind_format_mismatch",
            "kind collect_file with format zip, which only collect_triage writes.",
            content.with("kind", J::str("collect_file")),
        ),
        invalid_variant(
            "manifest_sha256_null_for_zip",
            "A ZIP statement whose manifest_sha256 is null.",
            content.with("manifest_sha256", J::Null),
        ),
        invalid_variant(
            "manifest_sha256_for_lime_avml",
            "A lime_avml statement with a manifest_sha256.",
            memory.with(
                "manifest_sha256",
                J::str(b64(&bytes32("evidence manifest_sha256"))),
            ),
        ),
        invalid_variant(
            "memory_null_for_lime_avml",
            "A lime_avml statement whose memory is null.",
            memory.with("memory", J::Null),
        ),
        invalid_variant(
            "memory_for_zip",
            "A ZIP statement with a memory.",
            content.with(
                "memory",
                memory.get("memory").cloned().expect("memory is present"),
            ),
        ),
        invalid_variant(
            "manifest_sha256_missing",
            "The statement leaves out manifest_sha256 rather than writing null.",
            memory.without("manifest_sha256"),
        ),
        invalid_variant(
            "memory_missing",
            "The statement leaves out memory rather than writing null.",
            content.without("memory"),
        ),
        invalid_variant("size_0", "The size is 0.", content.with("size", J::Int(0))),
        invalid_variant(
            "size_above_max",
            "The size is MAX_EVIDENCE_SIZE + 1, with the part size the rule gives for it.",
            memory
                .with("size", J::Int(200 * 328 * MIB + 1))
                .with("part_size", J::Int(329 * MIB)),
        ),
        invalid_variant(
            "part_size_not_the_rule",
            "The part size is 64 MiB, where the rule gives 65 MiB for the size.",
            content.with("part_size", J::Int(64 * MIB)),
        ),
        invalid_variant(
            "finished_before_started",
            "finished_at is before started_at.",
            content.with("finished_at", J::str("2026-01-01T22:59:59Z")),
        ),
    ]
}

/// The `senta-evidence` cases beyond those every `typ` has: an ML-DSA-87
/// identity, and the checks of the key against the expected SPKI hash.
fn evidence_cases(ring: &mut KeyRing) -> Vec<JwsCase> {
    let typ = Typ::Evidence;
    let ed_kid = agent_kid(ENDPOINT);
    let ml_kid = agent_kid(OTHER_ENDPOINT);
    let ed_spki = b64(&agent_spki(ring));
    let ml_spki = b64(&ml_dsa_87_agent_spki(ring));
    let ml_key = ring.ml_dsa_87_key(&ml_kid);

    let ed_content = valid_content(ring, typ);
    let ed_payload = ed_content.to_text();
    let ed_valid = ring.sign(typ, &ed_kid, &ed_content);
    let ml_content = fixtures::evidence(&EvidenceSpec {
        endpoint_id: OTHER_ENDPOINT,
        endpoint_key: ring.jwk(&ml_kid),
    });
    let ml_payload = ml_content.to_text();

    let with_spki = |mut case: JwsCase, spki: &str| {
        case.input.expected_spki_sha256 = Some(spki.to_owned());
        case
    };
    let verified = |payload: &str| jws_verified(&b64(&sha256(payload.as_bytes())));
    let ed_header_for_ml = header("EdDSA", typ.as_str(), &ml_kid, "");
    let kid_2 = format!("agent-{ENDPOINT}:2");
    let foreign_kid = agent_kid(FOREIGN_ENDPOINT);
    let foreign_signature = ring.sign_raw(
        &foreign_kid,
        header("EdDSA", typ.as_str(), &ed_kid, "").as_bytes(),
        ed_payload.as_bytes(),
    );
    let altered = ed_content.with("sha256", J::str(b64(&bytes32("another file"))));
    let (valid_header, _, valid_signature) = segments(&ed_valid);
    let altered_jws = format!(
        "{valid_header}.{}.{valid_signature}",
        b64(altered.to_text().as_bytes())
    );
    vec![
        with_spki(
            case(
                typ,
                "valid_ml_dsa_87",
                "A valid statement of an ML-DSA-87 identity, with an AKP endpoint_key.".to_owned(),
                ml_key.sign(typ, &ml_kid, ml_payload.as_bytes()),
                Some(ml_kid.clone()),
                verified(&ml_payload),
            ),
            &ml_spki,
        ),
        with_spki(
            case(
                typ,
                "eddsa_header_with_akp_key",
                "An EdDSA header over an ML-DSA-87 identity's AKP endpoint_key, whose SPKI is the expected one."
                    .to_owned(),
                ring.sign_raw(&ed_kid, ed_header_for_ml.as_bytes(), ml_payload.as_bytes()),
                Some(ed_kid.clone()),
                tag("bad_signature"),
            ),
            &ml_spki,
        ),
        with_spki(
            case(
                typ,
                "ed25519_statement_for_ml_dsa_87_identity",
                "A valid EdDSA statement of an Ed25519 key, against an ML-DSA-87 identity's SPKI."
                    .to_owned(),
                ed_valid.clone(),
                Some(ed_kid.clone()),
                tag("spki_mismatch"),
            ),
            &ml_spki,
        ),
        with_spki(
            case(
                typ,
                "other_spki",
                "The valid statement, against another endpoint's SPKI hash.".to_owned(),
                ed_valid,
                Some(ed_kid.clone()),
                tag("spki_mismatch"),
            ),
            &b64(&bytes32("another endpoint spki")),
        ),
        with_spki(
            case(
                typ,
                "endpoint_id_mismatch",
                "The kid names another endpoint than the statement's endpoint_id.".to_owned(),
                ring.sign_raw(
                    &ed_kid,
                    header("EdDSA", typ.as_str(), &ml_kid, "").as_bytes(),
                    ed_payload.as_bytes(),
                ),
                Some(ed_kid.clone()),
                tag("endpoint_id_mismatch"),
            ),
            &ed_spki,
        ),
        case(
            typ,
            "kid_version_2",
            "The agent kid's version is 2; an agent kid has version 1 only.".to_owned(),
            ring.sign_raw(
                &ed_kid,
                header("EdDSA", typ.as_str(), &kid_2, "").as_bytes(),
                ed_payload.as_bytes(),
            ),
            Some(ed_kid.clone()),
            tag("schema_error"),
        ),
        case(
            typ,
            "other_key_signature",
            "The valid header and payload, signed by another Ed25519 key than the endpoint_key."
                .to_owned(),
            foreign_signature,
            Some(foreign_kid),
            tag("bad_signature"),
        ),
        case(
            typ,
            "sha256_altered",
            "The valid statement's signature over a payload whose sha256 was changed after signing."
                .to_owned(),
            altered_jws,
            None,
            tag("bad_signature"),
        ),
    ]
}

fn shell_document_cases(ring: &mut KeyRing) -> Vec<JwsCase> {
    let mut cases = Vec::new();
    for typ in [Typ::ShellOpen, Typ::ShellClose] {
        let ed_kid = agent_kid(ENDPOINT);
        let ed = fixtures::shell_document(ring, typ == Typ::ShellOpen, ENDPOINT);
        let ml_kid = agent_kid(OTHER_ENDPOINT);
        let ml_key = ring.ml_dsa_87_key(&ml_kid);
        let ml = fixtures::shell_document(ring, typ == Typ::ShellOpen, OTHER_ENDPOINT);
        let mut valid_ml = case(
            typ,
            "valid_ml_dsa_87",
            "An ML-DSA-87 endpoint key document.".into(),
            ml_key.sign(typ, &ml_kid, ml.to_text().as_bytes()),
            Some(ml_kid.clone()),
            jws_verified(&b64(&sha256(ml.to_text().as_bytes()))),
        );
        valid_ml.input.expected_spki_sha256 = Some(b64(&ml_dsa_87_agent_spki(ring)));
        cases.push(valid_ml);
        for (name, signed, expected, spki) in [
            (
                "other_spki_ml_dsa_87",
                ml_key.sign(typ, &ml_kid, ml.to_text().as_bytes()),
                "spki_mismatch",
                b64(&[0; 32]),
            ),
            (
                "endpoint_id_mismatch_ml_dsa_87",
                ml_key.sign(
                    typ,
                    &ml_kid,
                    ml.with("endpoint_id", J::str(ENDPOINT))
                        .to_text()
                        .as_bytes(),
                ),
                "endpoint_id_mismatch",
                b64(&ml_dsa_87_agent_spki(ring)),
            ),
            (
                "wrong_key_class_ml_dsa_87",
                ml_key.sign(typ, &customer_kid(1), ml.to_text().as_bytes()),
                "wrong_key_class",
                b64(&ml_dsa_87_agent_spki(ring)),
            ),
        ] {
            let mut variant = case(
                typ,
                name,
                "ML-DSA-87 endpoint verification rejection.".into(),
                signed,
                Some(ml_kid.clone()),
                tag(expected),
            );
            variant.input.expected_spki_sha256 = Some(spki);
            cases.push(variant);
        }
        let mut other_spki = case(
            typ,
            "other_spki",
            "The expected endpoint SPKI differs.".into(),
            ring.sign(typ, &ed_kid, &ed),
            Some(ed_kid.clone()),
            tag("spki_mismatch"),
        );
        other_spki.input.expected_spki_sha256 = Some(b64(&[0; 32]));
        cases.push(other_spki);
        cases.push(case(
            typ,
            "endpoint_id_mismatch",
            "The header and body name different endpoints.".into(),
            ring.sign_raw(
                &ed_kid,
                header("EdDSA", typ.as_str(), &ml_kid, "").as_bytes(),
                ed.to_text().as_bytes(),
            ),
            Some(ed_kid.clone()),
            tag("endpoint_id_mismatch"),
        ));
        if typ == Typ::ShellClose {
            cases.push(case(
                typ,
                "unknown_reason",
                "Unknown closure reasons are rejected.".into(),
                ring.sign(typ, &ed_kid, &ed.with("reason", J::str("future"))),
                Some(ed_kid.clone()),
                tag("schema_error"),
            ));
            for (name, value) in [
                ("valid_exit_max", J::Int(u64::from(u32::MAX))),
                ("exit_overflow", J::Int(u64::from(u32::MAX) + 1)),
            ] {
                let content = ed.with("exit_code", value);
                let expected = if name.starts_with("valid") {
                    jws_verified(&b64(&sha256(content.to_text().as_bytes())))
                } else {
                    tag("schema_error")
                };
                cases.push(case(
                    typ,
                    name,
                    "Exit code boundary.".into(),
                    ring.sign(typ, &ed_kid, &content),
                    Some(ed_kid.clone()),
                    expected,
                ));
            }
        }
    }
    cases
}

fn investigation_variants(content: &J) -> Vec<FieldVariant> {
    let mut out = Vec::new();
    let shell = fixtures::open_shell_args();
    let query = fixtures::run_query_args();
    for (name, kind, args, valid) in [
        (
            "open_shell_valid_min",
            "open_shell",
            shell
                .with("cols", J::Int(1))
                .with("rows", J::Int(1))
                .with("requester", J::str("a")),
            true,
        ),
        (
            "open_shell_valid_max",
            "open_shell",
            shell
                .with("cols", J::Int(1000))
                .with("rows", J::Int(1000))
                .with("requester", J::str("한".repeat(64))),
            true,
        ),
        (
            "open_shell_valid_powershell",
            "open_shell",
            shell.with("shell", J::str("powershell")),
            true,
        ),
        (
            "open_shell_valid_cmd",
            "open_shell",
            shell.with("shell", J::str("cmd")),
            true,
        ),
        (
            "open_shell_uuid_not_v4",
            "open_shell",
            shell.with("session_id", J::str(TOKEN)),
            false,
        ),
        (
            "open_shell_client_share_1215",
            "open_shell",
            shell.with("client_share", J::str(b64(&[7; 1215]))),
            false,
        ),
        (
            "open_shell_client_share_1217",
            "open_shell",
            shell.with("client_share", J::str(b64(&[7; 1217]))),
            false,
        ),
        (
            "open_shell_unknown_kem",
            "open_shell",
            shell.with("kem", J::str("unknown")),
            false,
        ),
        (
            "open_shell_unknown_shell",
            "open_shell",
            shell.with("shell", J::str("bash")),
            false,
        ),
        (
            "open_shell_cols_0",
            "open_shell",
            shell.with("cols", J::Int(0)),
            false,
        ),
        (
            "open_shell_cols_1001",
            "open_shell",
            shell.with("cols", J::Int(1001)),
            false,
        ),
        (
            "open_shell_rows_0",
            "open_shell",
            shell.with("rows", J::Int(0)),
            false,
        ),
        (
            "open_shell_rows_1001",
            "open_shell",
            shell.with("rows", J::Int(1001)),
            false,
        ),
        (
            "open_shell_requester_empty",
            "open_shell",
            shell.with("requester", J::str("")),
            false,
        ),
        (
            "open_shell_requester_65",
            "open_shell",
            shell.with("requester", J::str("한".repeat(65))),
            false,
        ),
        (
            "open_shell_requester_control",
            "open_shell",
            shell.with("requester", J::str("a\u{85}")),
            false,
        ),
        (
            "run_query_valid_min",
            "run_query",
            query
                .with("sql", J::str("x"))
                .with("max_rows", J::Int(1))
                .with("timeout_secs", J::Int(1)),
            true,
        ),
        (
            "run_query_valid_max",
            "run_query",
            query
                .with("sql", J::str("x".repeat(16384)))
                .with("max_rows", J::Int(10000))
                .with("timeout_secs", J::Int(120))
                .with("sensitive_tables", J::Bool(true)),
            true,
        ),
        (
            "run_query_sql_empty",
            "run_query",
            query.with("sql", J::str("")),
            false,
        ),
        (
            "run_query_sql_16385",
            "run_query",
            query.with("sql", J::str("x".repeat(16385))),
            false,
        ),
        (
            "run_query_sql_nul",
            "run_query",
            query.with("sql", J::str("x\0")),
            false,
        ),
        (
            "run_query_max_rows_0",
            "run_query",
            query.with("max_rows", J::Int(0)),
            false,
        ),
        (
            "run_query_max_rows_10001",
            "run_query",
            query.with("max_rows", J::Int(10001)),
            false,
        ),
        (
            "run_query_timeout_0",
            "run_query",
            query.with("timeout_secs", J::Int(0)),
            false,
        ),
        (
            "run_query_timeout_121",
            "run_query",
            query.with("timeout_secs", J::Int(121)),
            false,
        ),
        (
            "run_query_missing_field",
            "run_query",
            query.without("sensitive_tables"),
            false,
        ),
    ] {
        out.push(FieldVariant {
            name,
            description: "Investigation argument boundary.",
            content: content.with("kind", J::str(kind)).with("args", args),
            valid,
        });
    }
    out
}

fn rule_pack_variants(content: &J) -> Vec<FieldVariant> {
    let fields = [
        "pack_sha256",
        "pack_size",
        "format",
        "rule_count",
        "sources",
        "hog_revision",
        "record_bodies",
    ];
    let mut empty = content.clone();
    for field in fields {
        empty = empty.without(field);
    }
    let mut out = vec![valid_variant(
        "empty",
        "Empty document pauses verdicts.",
        empty,
    )];
    for (name, field, value, valid) in [
        ("size_min", "pack_size", 1, true),
        ("size_max", "pack_size", 8_388_608, true),
        ("size_zero", "pack_size", 0, false),
        ("size_over", "pack_size", 8_388_609, false),
        ("count_zero", "rule_count", 0, true),
        ("count_max", "rule_count", 4_000, true),
        ("count_over", "rule_count", 4_001, false),
        ("format_unsupported", "format", 2, false),
    ] {
        out.push(FieldVariant {
            name,
            description: "Rule pack inclusive bounds.",
            content: content.with(field, J::Int(value)),
            valid,
        });
    }
    for field in fields {
        out.push(invalid_variant(
            field,
            "One of seven pack fields is missing.",
            content.without(field),
        ));
        out.push(invalid_variant(
            match field {
                "pack_sha256" => "null_sha",
                "pack_size" => "null_size",
                "format" => "null_format",
                "rule_count" => "null_count",
                "sources" => "null_sources",
                "hog_revision" => "null_revision",
                _ => "null_bodies",
            },
            "Explicit null is rejected.",
            content.with(field, J::Null),
        ));
    }
    let sources = J::arr([J::obj([
        ("source", J::str("unknown")),
        ("source_version", J::str("1")),
        ("converter_version", J::str("1")),
        ("applied_at", J::str("2026-01-01T00:00:00Z")),
    ])]);
    out.push(invalid_variant(
        "unknown_source",
        "Unknown source is rejected.",
        content.with("sources", sources),
    ));
    out
}
