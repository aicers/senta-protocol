//! The macOS record bodies and process key, driven through the public API
//! against hand-made CBOR.
#![cfg(feature = "telemetry")]

use std::fmt::Debug;

use ciborium::Value;
use jiff::Timestamp;
use senta_protocol::connection::{DecodeError, DecodeErrorKind, EncodeError, cbor};
use senta_protocol::host::OsFamily;
use senta_protocol::telemetry::macos::{
    MacosEventBody, MacosExecBody, MacosExitBody, MacosField, MacosFileBody, MacosNetworkBody,
    MacosProcess, MacosProcessKey, macos_process_key, read_macos_process_key,
};
use senta_protocol::telemetry::{ProcessKey, RecordBody};
use uuid::Uuid;

/// The digits rise in the order written, so a byte out of place shows.
const BOOT_UUID: &str = "00112233-4455-6677-8899-AABBCCDDEEFF";

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(key, value)| (text(key), value))
            .collect(),
    )
}

fn entries(value: &mut Value) -> &mut Vec<(Value, Value)> {
    match value {
        Value::Map(entries) => entries,
        other => panic!("expected a map, got {other:?}"),
    }
}

fn set(value: &mut Value, key: &str, new: Value) {
    entries(value)
        .iter_mut()
        .find(|(name, _)| name.as_text() == Some(key))
        .unwrap_or_else(|| panic!("no key {key}"))
        .1 = new;
}

fn field(name: &str, value: &str) -> MacosField {
    MacosField {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

/// The process fields, as [`process`] holds them.
fn process_entries() -> Vec<(&'static str, Value)> {
    vec![
        ("process_id", Value::from(u32::MAX)),
        ("image", text("/private/tmp/도구")),
        ("signing_id", text("com.example.tool")),
        ("team_id", text("ABCDE12345")),
        ("platform_binary", Value::Bool(false)),
        ("user_id", Value::from(0)),
        ("user", text("root")),
    ]
}

fn process() -> MacosProcess {
    MacosProcess {
        process_id: Some(u32::MAX),
        image: Some("/private/tmp/도구".to_owned()),
        signing_id: Some("com.example.tool".to_owned()),
        team_id: Some("ABCDE12345".to_owned()),
        platform_binary: Some(false),
        user_id: Some(0),
        user: Some("root".to_owned()),
    }
}

/// Fills a body's process fields from [`process`].
macro_rules! with_process {
    ($name:ident { $($rest:tt)* }) => {{
        let MacosProcess {
            process_id,
            image,
            signing_id,
            team_id,
            platform_binary,
            user_id,
            user,
        } = process();
        $name {
            process_id,
            image,
            signing_id,
            team_id,
            platform_binary,
            user_id,
            user,
            $($rest)*
        }
    }};
}

fn exec() -> (MacosExecBody, Vec<(&'static str, Value)>) {
    let body = with_process!(MacosExecBody {
        action: "exec".to_owned(),
        command_line: Some("tool -v".to_owned()),
        args: Some(vec!["tool".to_owned(), "-v".to_owned()]),
        args_truncated: Some(false),
        current_directory: Some("/".to_owned()),
        script_path: Some("/usr/local/bin/tool.sh".to_owned()),
        tty: Some("/dev/ttys001".to_owned()),
        cdhash: Some("ab".repeat(20)),
        sha256: Some("cd".repeat(32)),
        quarantined: Some(true),
        previous_process_key: Some(vec![1; 24]),
        parent_process_key: Some(vec![2; 24]),
        parent_process_id: Some(1),
        parent_image: Some("/sbin/launchd".to_owned()),
        parent_command_line: Some("launchd".to_owned()),
        responsible_process_key: Some(vec![3; 24]),
        responsible_image: Some("/bin/zsh".to_owned()),
    });
    let mut wire = vec![("action", text("exec"))];
    wire.extend(process_entries());
    wire.extend([
        ("command_line", text("tool -v")),
        ("args", Value::Array(vec![text("tool"), text("-v")])),
        ("args_truncated", Value::Bool(false)),
        ("current_directory", text("/")),
        ("script_path", text("/usr/local/bin/tool.sh")),
        ("tty", text("/dev/ttys001")),
        ("cdhash", text(&"ab".repeat(20))),
        ("sha256", text(&"cd".repeat(32))),
        ("quarantined", Value::Bool(true)),
        ("previous_process_key", Value::Bytes(vec![1; 24])),
        ("parent_process_key", Value::Bytes(vec![2; 24])),
        ("parent_process_id", Value::from(1)),
        ("parent_image", text("/sbin/launchd")),
        ("parent_command_line", text("launchd")),
        ("responsible_process_key", Value::Bytes(vec![3; 24])),
        ("responsible_image", text("/bin/zsh")),
    ]);
    (body, wire)
}

fn exit() -> (MacosExitBody, Vec<(&'static str, Value)>) {
    let body = with_process!(MacosExitBody {
        action: "exit".to_owned(),
        exit_code: Some(i32::MIN),
        signal: Some(i32::MAX),
    });
    let mut wire = vec![("action", text("exit"))];
    wire.extend(process_entries());
    wire.extend([
        ("exit_code", Value::from(i32::MIN)),
        ("signal", Value::from(i32::MAX)),
    ]);
    (body, wire)
}

fn file() -> (MacosFileBody, Vec<(&'static str, Value)>) {
    let body = with_process!(MacosFileBody {
        action: "rename".to_owned(),
        target_filename: Some("/private/tmp/new".to_owned()),
        previous_filename: Some("/private/tmp/old".to_owned()),
    });
    let mut wire = vec![("action", text("rename"))];
    wire.extend(process_entries());
    wire.extend([
        ("target_filename", text("/private/tmp/new")),
        ("previous_filename", text("/private/tmp/old")),
    ]);
    (body, wire)
}

fn network() -> (MacosNetworkBody, Vec<(&'static str, Value)>) {
    let body = with_process!(MacosNetworkBody {
        action: "disconnect".to_owned(),
        flow_id: Uuid::from_u128(7),
        via_process_id: Some(301),
        via_image: Some("/usr/libexec/nsurlsessiond".to_owned()),
        protocol: Some(17),
        initiated: Some(true),
        local_ip: Some("192.0.2.10".parse().unwrap()),
        local_port: Some(u16::MAX),
        remote_ip: Some("2001:db8::1".parse().unwrap()),
        remote_port: Some(0),
        remote_hostname: Some("example.com".to_owned()),
        dns_query: Some("example.org".to_owned()),
        dns_count: Some(u32::MAX),
        ended_at: Some(Timestamp::from_nanosecond(1_700_000_000_123_456_789).unwrap()),
        bytes_in: Some(u64::MAX),
        bytes_out: Some(0),
    });
    let mut wire = vec![
        ("action", text("disconnect")),
        (
            "flow_id",
            Value::Bytes(Uuid::from_u128(7).as_bytes().to_vec()),
        ),
    ];
    wire.extend(process_entries());
    let mut remote = vec![0x20, 0x01, 0x0d, 0xb8];
    remote.resize(15, 0);
    remote.push(1);
    wire.extend([
        ("via_process_id", Value::from(301)),
        ("via_image", text("/usr/libexec/nsurlsessiond")),
        ("protocol", Value::from(17)),
        ("initiated", Value::Bool(true)),
        ("local_ip", Value::Bytes(vec![192, 0, 2, 10])),
        ("local_port", Value::from(u16::MAX)),
        ("remote_ip", Value::Bytes(remote)),
        ("remote_port", Value::from(0)),
        ("remote_hostname", text("example.com")),
        ("dns_query", text("example.org")),
        ("dns_count", Value::from(u32::MAX)),
        ("ended_at", Value::from(1_700_000_000_123_456_789_i64)),
        ("bytes_in", Value::from(u64::MAX)),
        ("bytes_out", Value::from(0)),
    ]);
    (body, wire)
}

/// Two members share a name, with another name between them.
fn event() -> (MacosEventBody, Vec<(&'static str, Value)>) {
    let named = [
        ("group_name", "admin"),
        ("member_name", "kim"),
        ("node_name", "/Local/Default"),
        ("member_name", "lee"),
        ("error_code", "0"),
    ];
    let body = MacosEventBody {
        event: "od_group_set".to_owned(),
        process: Some(process()),
        submitter_image: Some("/usr/libexec/opendirectoryd".to_owned()),
        fields: Some(
            named
                .iter()
                .map(|(name, value)| field(name, value))
                .collect(),
        ),
    };
    let fields = named
        .iter()
        .map(|(name, value)| map(vec![("name", text(name)), ("value", text(value))]))
        .collect();
    let wire = vec![
        ("event", text("od_group_set")),
        ("process", map(process_entries())),
        ("submitter_image", text("/usr/libexec/opendirectoryd")),
        ("fields", Value::Array(fields)),
    ];
    (body, wire)
}

/// Runs the checks every body shares: `wire` is the body with every field,
/// and its first `required` entries are the required ones.
fn check_body<T: Clone + PartialEq + Debug>(
    (body, wire): (T, Vec<(&'static str, Value)>),
    required: usize,
    decode: fn(&RecordBody) -> Result<T, DecodeError>,
    to_body: fn(&T) -> Result<RecordBody, EncodeError>,
) {
    let open = |entries: &[(&'static str, Value)]| {
        RecordBody::encode(&map(entries.to_vec())).expect("a map encodes")
    };
    let bytes = |body: &RecordBody| cbor::to_vec(body).unwrap();

    // Everything present: the keys and their order are the documented ones.
    let full = open(&wire);
    assert_eq!(
        to_body(&body).unwrap().decode::<Value>().unwrap(),
        map(wire.clone())
    );
    assert_eq!(bytes(&to_body(&body).unwrap()), bytes(&full));
    assert_eq!(decode(&full).unwrap(), body);

    // Only the required fields: nothing else is written back.
    let least = &wire[..required];
    let decoded = decode(&open(least)).unwrap();
    assert_eq!(bytes(&to_body(&decoded).unwrap()), bytes(&open(least)));

    for (index, (key, _)) in wire.iter().enumerate() {
        let mut without = wire.clone();
        without.remove(index);
        let mut null = wire.clone();
        null[index].1 = Value::Null;
        let mut mistyped = wire.clone();
        mistyped[index].1 = Value::Float(0.5);
        let mut twice = wire.clone();
        twice.push(wire[index].clone());
        if index < required {
            for broken in [&without, &null] {
                assert_eq!(
                    decode(&open(broken)).unwrap_err().kind(),
                    DecodeErrorKind::Invalid,
                    "{key}"
                );
            }
        } else {
            let decoded = decode(&open(&without)).unwrap_or_else(|e| panic!("{key}: {e}"));
            assert_ne!(decoded, body, "{key}");
            assert_eq!(
                bytes(&to_body(&decoded).unwrap()),
                bytes(&open(&without)),
                "{key}"
            );
            assert_eq!(decode(&open(&null)).unwrap(), decoded, "{key}");
        }
        assert_eq!(
            decode(&open(&mistyped)).unwrap_err().kind(),
            DecodeErrorKind::Invalid,
            "{key}"
        );
        assert!(RecordBody::encode(&map(twice)).is_err(), "{key}");
    }

    // A key of a later schema version is ignored.
    let mut future = wire.clone();
    future.insert(0, ("future", Value::Array(vec![Value::Null])));
    assert_eq!(decode(&open(&future)).unwrap(), body);

    // The leading text field, `action` or `event`, keeps an unknown value.
    let mut unknown = wire;
    unknown[0].1 = text("future_value");
    let decoded = decode(&open(&unknown)).unwrap();
    assert_ne!(decoded, body);
    assert_eq!(bytes(&to_body(&decoded).unwrap()), bytes(&open(&unknown)));
}

#[test]
fn bodies_round_trip_under_their_field_names() {
    check_body(exec(), 1, MacosExecBody::decode, MacosExecBody::to_body);
    check_body(exit(), 1, MacosExitBody::decode, MacosExitBody::to_body);
    check_body(file(), 1, MacosFileBody::decode, MacosFileBody::to_body);
    check_body(
        network(),
        2,
        MacosNetworkBody::decode,
        MacosNetworkBody::to_body,
    );
    check_body(event(), 1, MacosEventBody::decode, MacosEventBody::to_body);
}

#[test]
fn an_events_process_fields_are_each_optional() {
    for (index, (key, _)) in process_entries().iter().enumerate() {
        let mut fields = process_entries();
        fields.remove(index);
        let (_, mut wire) = event();
        wire[1].1 = map(fields);
        let open = RecordBody::encode(&map(wire.clone())).unwrap();
        let decoded = MacosEventBody::decode(&open).unwrap();
        assert_ne!(decoded.process, Some(process()), "{key}");
        assert_eq!(
            decoded.to_body().unwrap().decode::<Value>().unwrap(),
            map(wire)
        );
    }
    let (_, mut wire) = event();
    wire[1].1 = map(vec![("future", Value::Null)]);
    let decoded = MacosEventBody::decode(&RecordBody::encode(&map(wire)).unwrap()).unwrap();
    assert_eq!(decoded.process, Some(MacosProcess::default()));
}

#[test]
fn event_fields_keep_their_order_and_repeated_names() {
    let (body, _) = event();
    let decoded = MacosEventBody::decode(&body.to_body().unwrap()).unwrap();
    let names: Vec<_> = decoded
        .fields
        .as_deref()
        .unwrap()
        .iter()
        .map(|field| (field.name.as_str(), field.value.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("group_name", "admin"),
            ("member_name", "kim"),
            ("node_name", "/Local/Default"),
            ("member_name", "lee"),
            ("error_code", "0"),
        ]
    );

    let decode = |entry: Value| {
        let wire = map(vec![
            ("event", text("mount")),
            ("fields", Value::Array(vec![entry])),
        ]);
        MacosEventBody::decode(&RecordBody::encode(&wire).unwrap())
    };
    for broken in [
        map(vec![("name", text("uid"))]),
        map(vec![("value", text("0"))]),
        map(vec![("name", text("uid")), ("value", Value::from(0))]),
        map(vec![
            ("name", text("uid")),
            ("value", Value::Bytes(vec![0])),
        ]),
        text("uid"),
    ] {
        assert_eq!(decode(broken).unwrap_err().kind(), DecodeErrorKind::Invalid);
    }
    let later = map(vec![
        ("name", text("uid")),
        ("value", text("0")),
        ("type", text("number")),
    ]);
    assert_eq!(decode(later).unwrap().fields, Some(vec![field("uid", "0")]));
}

#[test]
fn receivers_do_not_check_the_senders_rules() {
    // Hashes and keys of another length, and a command line past the limit.
    let (_, wire) = exec();
    let mut wire = map(wire);
    set(&mut wire, "sha256", text("NOT A HASH"));
    set(&mut wire, "cdhash", text(""));
    set(&mut wire, "command_line", text(&"x".repeat(40_000)));
    set(&mut wire, "parent_process_key", Value::Bytes(vec![0; 3]));
    let decoded = MacosExecBody::decode(&RecordBody::encode(&wire).unwrap()).unwrap();
    assert_eq!(decoded.sha256.as_deref(), Some("NOT A HASH"));
    assert_eq!(decoded.command_line.as_ref().map(String::len), Some(40_000));
    assert_eq!(decoded.parent_process_key, Some(vec![0; 3]));

    // A name the event does not have, and a value past the limit.
    let body = MacosEventBody {
        event: "mount".to_owned(),
        process: None,
        submitter_image: None,
        fields: Some(vec![field("future_name", &"y".repeat(40_000))]),
    };
    assert_eq!(
        MacosEventBody::decode(&body.to_body().unwrap()).unwrap(),
        body
    );
}

#[test]
fn network_fields_out_of_range_do_not_decode_or_encode() {
    for (key, value) in [
        ("protocol", Value::from(256)),
        ("local_port", Value::from(65_536)),
        ("dns_count", Value::from(4_294_967_296_u64)),
        ("bytes_in", Value::from(-1)),
        ("local_ip", Value::Bytes(vec![0; 5])),
        ("remote_ip", text("192.0.2.1")),
        ("flow_id", Value::Bytes(vec![0; 15])),
        ("flow_id", text(&Uuid::nil().to_string())),
    ] {
        let mut wire = map(network().1);
        set(&mut wire, key, value);
        let error = MacosNetworkBody::decode(&RecordBody::encode(&wire).unwrap()).unwrap_err();
        assert_eq!(error.kind(), DecodeErrorKind::Invalid, "{key}");
    }
    let (mut body, _) = network();
    body.ended_at = Some(Timestamp::MAX);
    assert!(body.to_body().is_err());
}

#[test]
fn process_key_has_its_fixed_bytes() {
    let boot_uuid = Uuid::parse_str(BOOT_UUID).unwrap();
    let key = macos_process_key(boot_uuid, 0x0102_0304, 0xa0b0_c0d0);
    assert_eq!(key.os, OsFamily::Macos);
    assert_eq!(
        key.value,
        [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0xa0, 0xb0, 0xc0, 0xd0,
        ]
    );
}

#[test]
fn process_key_reads_back_what_it_was_made_of() {
    for boot_uuid in [
        Uuid::nil(),
        Uuid::max(),
        Uuid::parse_str(BOOT_UUID).unwrap(),
    ] {
        for (pid, pidversion) in [
            (0, 0),
            (0, u32::MAX),
            (u32::MAX, 0),
            (u32::MAX, u32::MAX),
            (501, 1_234),
        ] {
            let key = macos_process_key(boot_uuid, pid, pidversion);
            assert_eq!(key.value.len(), 24);
            assert_eq!(
                read_macos_process_key(&key),
                Some(MacosProcessKey {
                    boot_uuid,
                    pid,
                    pidversion,
                })
            );
        }
    }
}

#[test]
fn process_key_of_another_os_or_length_is_not_read() {
    let key = macos_process_key(Uuid::from_u128(1), 2, 3);
    for os in [
        OsFamily::Windows,
        OsFamily::Linux,
        OsFamily::Other("ios".to_owned()),
    ] {
        let other = ProcessKey {
            os,
            value: key.value.clone(),
        };
        assert_eq!(read_macos_process_key(&other), None, "{other:?}");
    }
    for len in [0, 8, 15, 16, 20, 23, 25, 48] {
        let other = ProcessKey {
            os: OsFamily::Macos,
            value: vec![1; len],
        };
        assert_eq!(read_macos_process_key(&other), None, "{len}");
    }
}

#[test]
fn macos_kinds_are_not_evaluated_on_the_endpoint() {
    for number in 1200..=1299 {
        assert!(
            !senta_protocol::telemetry::fields::supported_kind(number),
            "{number}"
        );
    }
}
