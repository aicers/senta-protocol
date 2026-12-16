//! Unit tests of the document forms and of the strict reading of contents.
//!
//! These run without the `test-util` feature too, so with serde_json's
//! `arbitrary_precision` feature on as well.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use super::*;
use crate::auth::jws::strict::UtcTimestamp;
use crate::auth::jws::test_util::TestKey;
use crate::auth::jws::{KeyKind, KeyLookup};
use crate::auth::tls;

const ENDPOINT: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
const KID: &str = "endpoint-0f8fad5b-d9cb-469f-a165-70867728950e:1";

#[test]
fn integers_hold_their_range() {
    assert_eq!(Integer::new(0).map(Integer::get), Some(0));
    assert_eq!(Integer::new(strict::MAX_INTEGER), Some(Integer::MAX));
    assert_eq!(Integer::new(strict::MAX_INTEGER + 1), None);
    assert_eq!(Integer::from(u32::MAX).get(), u64::from(u32::MAX));
    assert_eq!(PositiveInteger::new(0), None);
    assert_eq!(PositiveInteger::new(1).map(PositiveInteger::get), Some(1));
    assert_eq!(PositiveInteger::new(strict::MAX_INTEGER + 1), None);
}

#[test]
fn integers_parse_strictly() {
    #[derive(Debug, serde::Deserialize)]
    struct Content {
        n: Integer,
        p: PositiveInteger,
        e: Vec<u16>,
    }
    let parsed: Content =
        strict::from_slice(br#"{"n":9007199254740991,"p":1,"e":[0,65535]}"#).unwrap();
    assert_eq!(
        (parsed.n, parsed.p.get(), parsed.e),
        (Integer::MAX, 1, vec![0, 65535])
    );
    for bad in [
        r#"{"n":9007199254740992,"p":1,"e":[]}"#,
        r#"{"n":-1,"p":1,"e":[]}"#,
        r#"{"n":1.0,"p":1,"e":[]}"#,
        r#"{"n":1e2,"p":1,"e":[]}"#,
        r#"{"n":100000000000000000000,"p":1,"e":[]}"#,
        r#"{"n":0,"p":0,"e":[]}"#,
        r#"{"n":0,"p":1,"e":[65536]}"#,
        r#"{"n":"0","p":1,"e":[]}"#,
    ] {
        assert!(
            strict::from_slice::<Content>(bad.as_bytes()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn string_forms_parse_their_grammar() {
    assert!(InstallId::parse("!~x/y").is_some());
    for bad in ["", "a:b", "a b", "é", "\u{7f}"] {
        assert!(InstallId::parse(bad).is_none(), "{bad:?}");
    }

    let name = CustomerKeyName::parse(&format!("endpoint-{ENDPOINT}")).unwrap();
    assert_eq!(name.to_string(), format!("endpoint-{ENDPOINT}"));
    assert_eq!(name.endpoint_id().get().to_string(), ENDPOINT);
    assert_eq!(CustomerKeyName::from_endpoint_id(name.endpoint_id()), name);
    for bad in [
        ENDPOINT.to_owned(),
        format!("endpoint-{}", ENDPOINT.to_uppercase()),
        format!("endpoint-{ENDPOINT}:1"),
        format!("recovery-{ENDPOINT}"),
    ] {
        assert!(CustomerKeyName::parse(&bad).is_none(), "{bad}");
    }

    let kid = CustomerKid::parse(KID).unwrap();
    assert_eq!(kid.as_str(), KID);
    assert_eq!(kid.as_kid().kind(), KeyKind::Customer);
    assert!(CustomerKid::parse("recovery-a:1").is_none());
    assert!(CustomerKid::parse("endpoint-x:1").is_none());

    for good in ["1", "9", "10", "65535"] {
        assert_eq!(KindNumber::parse(good).unwrap().to_string(), good);
    }
    for bad in ["", "0", "01", "65536", "+1", "-1", " 1", "1 ", "x"] {
        assert!(KindNumber::parse(bad).is_none(), "{bad:?}");
    }
    assert!(KindNumber::new(0).is_none());

    assert!(NonEmptyString::new("").is_none());
    assert!(JwsText::new("").is_none());
    assert_eq!(NonEmptyString::new("x").unwrap().as_str(), "x");

    let url = AbsoluteUrl::parse("HTTPS://Dist.Example").unwrap();
    assert_eq!(url.as_str(), "https://dist.example/");
    for bad in [
        "",
        "/x",
        "x",
        " https://a/",
        "https://a/\t",
        "https://a/\r\n",
    ] {
        assert!(AbsoluteUrl::parse(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn dns_names_are_a_subset_of_what_rustls_accepts() {
    let good = [
        "a",
        "localhost",
        "1.node.example",
        "A-1.b2.example",
        "x--y.example",
    ];
    for name in good {
        assert!(DnsName::parse(name).is_some(), "{name}");
        assert!(tls::expected_server_name(name).is_ok(), "{name}");
    }
    let bad = [
        "", "1.2.3.4", "::1", "[::1]", "a.", ".a", "a..b", "-a", "a-", "a_b", "a.1", "a:1", "a b",
    ];
    for name in bad {
        assert!(DnsName::parse(name).is_none(), "{name:?}");
    }
    assert!(DnsName::parse(&"a".repeat(63)).is_some());
    assert!(DnsName::parse(&"a".repeat(64)).is_none());
}

#[test]
fn addresses_round_trip_through_their_display() {
    for (text, written) in [
        ("a.example:443", "a.example:443"),
        ("10.1.2.3:1", "10.1.2.3:1"),
        ("[0::1]:65535", "[::1]:65535"),
    ] {
        let address = Address::parse(text).unwrap();
        assert_eq!(address.to_string(), written);
        assert_eq!(Address::parse(written), Some(address));
    }
    for bad in [
        "a.example",
        "a.example:0",
        "a.example:01",
        "::1:443",
        "[::1]",
        "1.2.3:4",
    ] {
        assert!(Address::parse(bad).is_none(), "{bad}");
    }
}

#[test]
fn pem_follows_the_tls_rule() {
    let block = "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n";
    assert!(CertificatePem::parse(block).is_some());
    assert!(CertificatePem::parse(&format!("notes\n{block}{block}more")).is_some());
    assert!(CertificatePem::parse(&block.replace('\n', "\r")).is_some());
    for bad in [
        String::new(),
        "text".to_owned(),
        block.replace("CERTIFICATE", "PUBLIC KEY"),
        block.replace("-----END CERTIFICATE-----\n", ""),
        format!("{block}-----END CERTIFICATE-----\n"),
        block.replace("MAMCAQE=", "!!"),
    ] {
        assert!(CertificatePem::parse(&bad).is_none(), "{bad:?}");
        assert_eq!(
            tls::pem_certificates(&bad).is_err(),
            CertificatePem::parse(&bad).is_none()
        );
    }
}

#[test]
fn semver_precedence_ignores_build_metadata() {
    let parse = |text| SemVer::parse(text).unwrap();
    assert_eq!(
        parse("1.0.0-rc.1").cmp_precedence(&parse("1.0.0")),
        Ordering::Less
    );
    assert_eq!(
        parse("1.0.0+a").cmp_precedence(&parse("1.0.0+b")),
        Ordering::Equal
    );
    assert_ne!(parse("1.0.0+a"), parse("1.0.0+b"));
    assert!(SemVer::parse("v1.0.0").is_none());
}

struct OneKey(TestKey);

impl KeySource for OneKey {
    fn find_key(&self, kid: &Kid, _: &[KeyKind]) -> KeyLookup {
        if kid.as_str() == KID {
            KeyLookup::Found {
                key: self.0.public_key(),
                kind: KeyKind::Customer,
            }
        } else {
            KeyLookup::Unknown
        }
    }
}

#[test]
fn verification_parses_only_after_the_signature() {
    let key = TestKey::from_seed(&[1; 32]);
    let source = OneKey(TestKey::from_seed(&[1; 32]));
    let content = json!({"token_id": ENDPOINT});
    let payload = serde_json::to_vec(&content).unwrap();

    let document = verify_enroll(&key.sign(Typ::Enroll, KID, &payload), &source).unwrap();
    assert_eq!(document.content().token_id.get().to_string(), ENDPOINT);
    assert_eq!(document.content().expires_at, None);

    let forged = TestKey::from_seed(&[2; 32]).sign(Typ::Enroll, KID, b"{\"x\":1}");
    let error = verify_enroll(&forged, &source).unwrap_err();
    assert_eq!(error.result(), DocumentResult::BadSignature);

    let bad = key.sign(Typ::Enroll, KID, b"{\"token_id\":1}");
    let error = verify_enroll(&bad, &source).unwrap_err();
    assert_eq!(error.result(), DocumentResult::SchemaError);
    assert_eq!(
        error.schema_error().map(SchemaError::path),
        Some("$.token_id")
    );
    assert_eq!(error.header().map(HeaderDiagnostics::kid), Some(KID));
}

#[test]
fn window_bounds_are_strict() {
    let issued: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    let expires = issued + MAX_COMMAND_LIFETIME;
    let nano = SignedDuration::from_nanos(1);
    let check = |now| check_validity_window(now, issued, expires, MAX_COMMAND_LIFETIME);
    assert_eq!(check(issued - CLOCK_SKEW), Ok(()));
    assert_eq!(
        check(issued - CLOCK_SKEW - nano),
        Err(DocumentResult::NotYetValid)
    );
    assert_eq!(check(expires + CLOCK_SKEW), Ok(()));
    assert_eq!(
        check(expires + CLOCK_SKEW + nano),
        Err(DocumentResult::Expired)
    );
    assert_eq!(
        check_validity_window(issued, issued, expires + nano, MAX_COMMAND_LIFETIME),
        Err(DocumentResult::Expired)
    );
}

fn response_command(kind: &str, args: &str, lifetime: i64) -> String {
    let issued: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    let expires = issued + SignedDuration::from_secs(lifetime);
    format!(
        r#"{{"command_id":"{ENDPOINT}","endpoint_id":"{ENDPOINT}","seq":1,"issued_at":"{issued}","expires_at":"{expires}","recovery_epoch":1,"kind":"{kind}","args":{args}}}"#
    )
}

fn response_args() -> Vec<(&'static str, String)> {
    let hash = serde_json::to_string(&Hash32::from([7; 32])).unwrap();
    vec![
        ("isolate", format!(r#"{{"allow":[{{"cidr":"192.0.2.0/24","protocol":"tcp","port":443}},{{"cidr":"2001:db8::/32"}}],"release_token_sha256":{hash}}}"#)),
        ("release_isolation", "{}".into()),
        ("list_processes", r#"{"include_command_line":true}"#.into()),
        ("kill_process", r#"{"target":{"process_key":"AQIDBA"},"tree":true}"#.into()),
        ("kill_process", r#"{"target":{"pid":42,"start_time":"2026-01-01T00:00:00.123Z","image_path":"/bin/example"},"tree":false}"#.into()),
        ("quarantine_file", format!(r#"{{"path":"/tmp/example","sha256":{hash}}}"#)),
        ("restore_file", format!(r#"{{"quarantine_id":"{ENDPOINT}"}}"#)),
        ("diagnose", "{}".into()),
        ("run_script", script_args_json(&script_args())),
    ]
}

#[test]
fn response_arguments_round_trip_in_contract_member_order() {
    for (kind, args) in response_args() {
        let json = response_command(kind, &args, 900);
        let content: CommandContent = strict::from_slice(json.as_bytes()).unwrap();
        assert_eq!(content.kind().as_str(), kind);
        assert_eq!(serde_json::to_string(&content).unwrap(), json);
        let encoded_kind = serde_json::to_vec(&content.kind()).unwrap();
        assert_eq!(
            serde_json::from_slice::<CommandKind>(&encoded_kind).unwrap(),
            content.kind()
        );
    }
    let empty_allow = format!(
        r#"{{"allow":[],"release_token_sha256":{}}}"#,
        serde_json::to_string(&Hash32::from([7; 32])).unwrap()
    );
    assert!(
        strict::from_slice::<CommandContent>(
            response_command("isolate", &empty_allow, 900).as_bytes()
        )
        .is_ok()
    );
    let args = r#"{"path":"/tmp/example"}"#;
    let json = response_command("quarantine_file", args, 900);
    let content: CommandContent = strict::from_slice(json.as_bytes()).unwrap();
    assert_eq!(serde_json::to_string(&content).unwrap(), json);
}

#[test]
fn response_arguments_reject_schema_violations() {
    for (kind, args) in response_args() {
        for bad in [
            "null".to_owned(),
            r#"{"unexpected":true}"#.to_owned(),
            format!(
                "{}{}",
                args.trim_end_matches('}'),
                r#", "unexpected":true}"#
            ),
        ] {
            assert!(
                strict::from_slice::<CommandContent>(response_command(kind, &bad, 900).as_bytes())
                    .is_err(),
                "{kind}: {bad}"
            );
        }
        let value: serde_json::Value = serde_json::from_str(&args).unwrap();
        let object = value.as_object().unwrap();
        for key in object.keys() {
            let mut missing = object.clone();
            missing.remove(key);
            if key != "sha256" {
                assert!(
                    strict::from_slice::<CommandContent>(
                        response_command(kind, &serde_json::to_string(&missing).unwrap(), 900)
                            .as_bytes()
                    )
                    .is_err(),
                    "{kind}: missing {key}"
                );
            }
            let mut null = object.clone();
            null.insert(key.clone(), serde_json::Value::Null);
            assert!(
                strict::from_slice::<CommandContent>(
                    response_command(kind, &serde_json::to_string(&null).unwrap(), 900).as_bytes()
                )
                .is_err()
            );
        }
    }
    for target in [
        r#"{}"#,
        r#"{"process_key":""}"#,
        r#"{"process_key":"AQ","pid":42}"#,
        r#"{"pid":42,"start_time":"2026-01-01T00:00:00Z"}"#,
        r#"{"pid":42,"start_time":"2026-01-01T00:00:00+00:00","image_path":"/bin/x"}"#,
        r#"{"pid":42,"start_time":"2026-01-01T00:00:00Z","image_path":""}"#,
        r#"{"pid":4294967296,"start_time":"2026-01-01T00:00:00Z","image_path":"/bin/x"}"#,
    ] {
        assert!(
            strict::from_slice::<CommandContent>(
                response_command(
                    "kill_process",
                    &format!(r#"{{"target":{target},"tree":false}}"#),
                    900
                )
                .as_bytes()
            )
            .is_err(),
            "{target}"
        );
    }
    let hash = serde_json::to_string(&Hash32::from([7; 32])).unwrap();
    for entry in [
        r#"{"cidr":"192.0.2.0/24","port":443}"#,
        r#"{"cidr":"192.0.2.0/24","protocol":"icmp"}"#,
        r#"{"cidr":"192.0.2.0/24","protocol":"tcp","port":0}"#,
        r#"{"cidr":"192.0.2.0/24","protocol":"tcp","port":65536}"#,
        r#"{"cidr":"192.0.2.0/24","protocol":"tcp","port":1.0}"#,
        r#"{"cidr":"192.0.2.1"}"#,
        r#"{"cidr":"192.0.2.0/33"}"#,
        r#"{"cidr":"2001:db8::/129"}"#,
        r#"{"cidr":"192.0.2.0/00"}"#,
        r#"{"cidr":"192.0.2.0/024"}"#,
        r#"{"cidr":"192.0.2.0/00024"}"#,
        r#"{"cidr":"2001:db8::/00"}"#,
        r#"{"cidr":"2001:db8::/064"}"#,
        r#"{"cidr":"192.0.2.0/24","protocol":null}"#,
        r#"{"cidr":"192.0.2.0/24","extra":false}"#,
    ] {
        let args = format!(r#"{{"allow":[{entry}],"release_token_sha256":{hash}}}"#);
        assert!(
            strict::from_slice::<CommandContent>(
                response_command("isolate", &args, 900).as_bytes()
            )
            .is_err(),
            "{entry}"
        );
    }
    for (kind, args) in [
        ("isolate", r#"{"include_command_line":true}"#.to_owned()),
        (
            "isolate",
            r#"{"allow":[],"release_token_sha256":"AQ"}"#.to_owned(),
        ),
        ("quarantine_file", r#"{"path":""}"#.to_owned()),
        (
            "quarantine_file",
            r#"{"path":"/tmp/x","sha256":"AQ"}"#.to_owned(),
        ),
        (
            "restore_file",
            format!(r#"{{"quarantine_id":"{}"}}"#, ENDPOINT.to_uppercase()),
        ),
        ("other", "{}".to_owned()),
    ] {
        assert!(
            strict::from_slice::<CommandContent>(response_command(kind, &args, 900).as_bytes())
                .is_err()
        );
    }
}

#[test]
fn response_lifetime_is_content_schema_at_constructor_and_verification() {
    let source = OneKey(TestKey::from_seed(&[1; 32]));
    for (kind, args) in response_args() {
        let content: CommandContent =
            strict::from_slice(response_command(kind, &args, 900).as_bytes()).unwrap();
        for seconds in [900, 901, 86400] {
            let valid = kind == "diagnose" || seconds == 900;
            let expires =
                UtcTimestamp::from(content.issued_at() + SignedDuration::from_secs(seconds));
            let constructed = CommandContent::new(
                content.command_id(),
                content.endpoint_id(),
                content.seq(),
                content.issued_at().into(),
                expires,
                content.recovery_epoch(),
                content.action().clone(),
            );
            assert_eq!(constructed.is_ok(), valid, "{kind}: {seconds}");
            if !valid {
                assert_eq!(
                    constructed.unwrap_err(),
                    ContentError::ResponseCommandLifetime
                );
            }
            let signed = source.0.sign(
                Typ::Command,
                KID,
                response_command(kind, &args, seconds).as_bytes(),
            );
            let verified = verify_command(&signed, &source);
            assert_eq!(verified.is_ok(), valid, "{kind}: {seconds}");
            if !valid {
                assert_eq!(verified.unwrap_err().result(), DocumentResult::SchemaError);
            }
        }
    }
}

fn script_args() -> RunScriptArgs {
    let body = "echo hello".to_owned();
    RunScriptArgs {
        script_id: strict::LowerUuid::parse(ENDPOINT).unwrap(),
        revision: PositiveInteger::new(1).unwrap(),
        interpreter: ScriptInterpreter::Sh,
        body_sha256: Hash32::from(<[u8; 32]>::from(Sha256::digest(body.as_bytes()))),
        body,
        params: BTreeMap::from([
            ("A".into(), "hello".into()),
            ("Z_09".into(), "world".into()),
        ]),
        timeout_secs: 60,
    }
}

// Build wire args independently of CommandContent::new so invalid Rust
// values can also be tested through signature verification.
fn script_args_json(args: &RunScriptArgs) -> String {
    format!(
        r#"{{"script_id":{},"revision":{},"interpreter":{},"body":{},"body_sha256":{},"params":{},"timeout_secs":{}}}"#,
        serde_json::to_string(&args.script_id).unwrap(),
        args.revision.get(),
        serde_json::to_string(&args.interpreter).unwrap(),
        serde_json::to_string(&args.body).unwrap(),
        serde_json::to_string(&args.body_sha256).unwrap(),
        serde_json::to_string(&args.params).unwrap(),
        args.timeout_secs,
    )
}

#[test]
fn script_rules_at_constructor_and_signed_verification() {
    let source = OneKey(TestKey::from_seed(&[1; 32]));
    let mut cases = Vec::new();
    for (body, valid) in [
        (String::new(), true),
        ("a".repeat(MAX_SCRIPT_BODY_BYTES), true),
        ("한".repeat(21_845) + "a", true),
        ("한".repeat(21_845) + "ab", false),
        ("a".repeat(MAX_SCRIPT_BODY_BYTES + 1), false),
        ("\u{feff}echo hello".into(), false),
        ("echo \u{feff}hello\0".into(), true),
    ] {
        let body_sha256 = Hash32::from(<[u8; 32]>::from(Sha256::digest(body.as_bytes())));
        cases.push((
            RunScriptArgs {
                body,
                body_sha256,
                ..script_args()
            },
            valid,
        ));
    }
    cases.push((
        RunScriptArgs {
            body_sha256: Hash32::from([0; 32]),
            ..script_args()
        },
        false,
    ));
    for count in [0, 16, 17] {
        let params = (0..count).map(|n| (format!("P{n}"), "v".into())).collect();
        cases.push((
            RunScriptArgs {
                params,
                ..script_args()
            },
            count <= 16,
        ));
    }
    for (name, valid) in [
        ("A".into(), true),
        ("A".repeat(32), true),
        ("A".repeat(33), false),
        ("lowercase".into(), false),
        ("1A".into(), false),
        ("A-B".into(), false),
        (String::new(), false),
        ("_A".into(), false),
        ("한".into(), false),
        ("A_09Z".into(), true),
    ] {
        cases.push((
            RunScriptArgs {
                params: BTreeMap::from([(name, "v".into())]),
                ..script_args()
            },
            valid,
        ));
    }
    for (value, valid) in [
        (String::new(), true),
        ("한".repeat(341) + "a", true),
        ("한".repeat(341) + "ab", false),
        ("a\0b".into(), false),
    ] {
        cases.push((
            RunScriptArgs {
                params: BTreeMap::from([("A".into(), value)]),
                ..script_args()
            },
            valid,
        ));
    }
    for timeout_secs in [0, 59, 60, 3_600, 3_601, u32::MAX] {
        cases.push((
            RunScriptArgs {
                timeout_secs,
                ..script_args()
            },
            (60..=3_600).contains(&timeout_secs),
        ));
    }
    cases.push((
        RunScriptArgs {
            interpreter: ScriptInterpreter::PowerShell,
            ..script_args()
        },
        true,
    ));
    let at: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    for (n, (args, valid)) in cases.into_iter().enumerate() {
        let wire = response_command("run_script", &script_args_json(&args), 900);
        let constructed = CommandContent::new(
            args.script_id,
            args.script_id,
            Integer::from(1),
            at.into(),
            (at + SignedDuration::from_mins(15)).into(),
            Integer::from(1),
            CommandAction::RunScript(args),
        );
        assert_eq!(constructed.is_ok(), valid, "case {n}");
        let signed = source.0.sign(Typ::Command, KID, wire.as_bytes());
        let verified = verify_command(&signed, &source);
        assert_eq!(verified.is_ok(), valid, "signed case {n}");
        if valid {
            assert_eq!(verified.unwrap().content(), &constructed.unwrap());
        } else {
            assert_eq!(
                constructed.unwrap_err(),
                ContentError::CommandArgs,
                "case {n}"
            );
            assert_eq!(
                verified.unwrap_err().result(),
                DocumentResult::SchemaError,
                "case {n}"
            );
        }
    }
}

#[test]
fn script_wire_type_rules_and_duplicate_params() {
    let source = OneKey(TestKey::from_seed(&[1; 32]));
    let args = script_args_json(&script_args());
    let check = |args: &str| {
        let signed = source.0.sign(
            Typ::Command,
            KID,
            response_command("run_script", args, 900).as_bytes(),
        );
        assert_eq!(
            verify_command(&signed, &source).unwrap_err().result(),
            DocumentResult::SchemaError,
            "{args}"
        );
    };
    let value: serde_json::Value = serde_json::from_str(&args).unwrap();
    for key in value.as_object().unwrap().keys() {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(key);
        check(&serde_json::to_string(&missing).unwrap());
        let mut null = value.clone();
        null[key] = serde_json::Value::Null;
        check(&serde_json::to_string(&null).unwrap());
    }
    for (key, bad) in [
        ("unexpected", json!(true)),
        ("include_command_line", json!(true)),
        ("revision", json!(0)),
        ("revision", json!(1.0)),
        ("script_id", json!(ENDPOINT.to_uppercase())),
        ("interpreter", json!("bash")),
        ("interpreter", json!({"sh": null})),
        ("body", json!(42)),
        ("body_sha256", json!("AQ")),
        ("params", json!([])),
        ("params", json!({"A": 42})),
        ("timeout_secs", json!(-1)),
        ("timeout_secs", json!(60.0)),
        ("timeout_secs", json!(u64::from(u32::MAX) + 1)),
    ] {
        let mut bad_args = value.clone();
        bad_args[key] = bad;
        check(&serde_json::to_string(&bad_args).unwrap());
    }
    check(&args.replace(r#""A":"hello""#, r#""A":"hello","A":"again""#));
    // Received parameter order is unrestricted; encoding restores byte order.
    let reversed = args.replace(
        r#""A":"hello","Z_09":"world""#,
        r#""Z_09":"world","A":"hello""#,
    );
    let parsed: CommandContent =
        strict::from_slice(response_command("run_script", &reversed, 900).as_bytes()).unwrap();
    assert_eq!(
        serde_json::to_string(&parsed).unwrap(),
        response_command("run_script", &args, 900)
    );
}
