use super::*;
use crate::auth::documents::{Hash32, Integer, OpenShellArgs, ShellInterpreter, ShellOpenContent};
use crate::auth::evidence::{EndpointKey, sign_shell_open};
#[cfg(feature = "test-util")]
use crate::auth::jws::strict::LowerUuid;
use crate::auth::jws::{Jwk, strict::UtcTimestamp};
use crate::auth::tls::spki_hash_from_ed25519_public_key;
use crate::control::{OutputTimestamp, ShellSessionId};

fn id() -> Uuid {
    "e0eebc99-9c0b-4ef8-bb6d-6bb9bd380a14".parse().unwrap()
}
fn command(share: &[u8; CLIENT_SHARE_BYTES]) -> CommandContent {
    let at = UtcTimestamp::parse("2026-01-01T00:00:00Z").unwrap();
    CommandContent::new(
        id().into(),
        id().into(),
        Integer::new(1).unwrap(),
        at,
        at,
        Integer::new(0).unwrap(),
        CommandAction::OpenShell(OpenShellArgs {
            session_id: id().into(),
            shell: ShellInterpreter::Sh,
            kem: ShellKem::X25519MlKem768,
            client_share: (*share).into(),
            cols: 80,
            rows: 24,
            requester: "조사자".into(),
        }),
    )
    .unwrap()
}
fn signed_output(
    share: &[u8],
    server_share: Vec<u8>,
) -> (ShellOpenContent, OpenShellOutput, EndpointKey, [u8; 32]) {
    let key = EndpointKey::ed25519(&[42; 32]);
    let spki = spki_hash_from_ed25519_public_key(&key.public_key().to_bytes().unwrap());
    let at = UtcTimestamp::parse("2026-01-01T00:00:00Z").unwrap();
    let content = ShellOpenContent {
        session_id: id().into(),
        command_id: id().into(),
        endpoint_id: id().into(),
        endpoint_key: Jwk::from(key.public_key()),
        kem: ShellKem::X25519MlKem768,
        client_share_sha256: Hash32::from(<[u8; 32]>::from(Sha256::digest(share))),
        server_share_sha256: Hash32::from(<[u8; 32]>::from(Sha256::digest(&server_share))),
        started_at: at,
    };
    let output = OpenShellOutput {
        session_id: ShellSessionId::new(id()),
        server_share,
        handshake_jws: sign_shell_open(&key, &content).unwrap(),
        started_at: OutputTimestamp::new(at.get()).unwrap(),
    };
    (content, output, key, spki)
}
fn pair() -> (ClientSession, ServerSession) {
    let client = ClientHandshake::generate(ShellKem::X25519MlKem768).unwrap();
    let command = command(client.client_share());
    let (share, server) = accept(id(), ShellKem::X25519MlKem768, client.client_share()).unwrap();
    let (_, output, _, spki) = signed_output(client.client_share(), share);
    (client.finish(&command, &output, &spki).unwrap(), server)
}
#[test]
fn hybrid_round_trip_both_directions_and_redaction() {
    let (mut client, mut server) = pair();
    assert_eq!(format!("{client:?}"), "ClientSession(<redacted>)");
    assert_eq!(format!("{server:?}"), "ServerSession(<redacted>)");
    for frame in [
        ClientFrame::Input {
            bytes: vec![0, 1, 255],
        },
        ClientFrame::Resize {
            cols: 1,
            rows: 1000,
        },
        ClientFrame::Ack { seq: u64::MAX },
        ClientFrame::Close,
        ClientFrame::KeepAlive,
    ] {
        let sealed = client.seal(&frame).unwrap();
        assert_eq!(server.open(&sealed).unwrap(), frame);
    }
    for frame in [
        ServerFrame::Output {
            bytes: b"hello".to_vec(),
        },
        ServerFrame::Ack { seq: 4 },
        ServerFrame::Exit { code: u32::MAX },
    ] {
        let sealed = server.seal(&frame).unwrap();
        assert_eq!(client.open(&sealed).unwrap(), frame);
    }
}
#[test]
#[cfg(feature = "test-util")]
fn finish_checks_every_binding_before_giving_keys() {
    // The single closed group cannot be mismatched by a typed value: an unknown
    // group is rejected by the verified content's strict string decoder.
    for field in [
        "session_id",
        "command_id",
        "endpoint_id",
        "kem",
        "client_hash",
        "server_hash",
        "actual_server",
        "actual_session",
        "command_share",
    ] {
        let client = ClientHandshake::generate(ShellKem::X25519MlKem768).unwrap();
        let mut command = command(client.client_share());
        let (share, _) = accept(id(), ShellKem::X25519MlKem768, client.client_share()).unwrap();
        let (mut content, mut output, key, spki) = signed_output(client.client_share(), share);
        match field {
            "session_id" => content.session_id = LowerUuid::from(Uuid::nil()),
            "command_id" => content.command_id = LowerUuid::from(Uuid::nil()),
            "endpoint_id" => content.endpoint_id = LowerUuid::from(Uuid::nil()),
            "client_hash" => content.client_share_sha256 = [0; 32].into(),
            "server_hash" => content.server_share_sha256 = [0; 32].into(),
            "actual_server" => output.server_share[0] ^= 1,
            "actual_session" => output.session_id = ShellSessionId::new(Uuid::nil()),
            "command_share" => {
                let mut share = *client.client_share();
                share[0] ^= 1;
                command = self::command(&share);
            }
            "kem" => {}
            _ => unreachable!(),
        }
        output.handshake_jws = sign_shell_open(&key, &content).unwrap();
        if field == "kem" {
            use crate::auth::jws::test_util::TestKey;
            let mut value = serde_json::to_value(&content).unwrap();
            value["kem"] = "unknown".into();
            output.handshake_jws = TestKey::from_seed(&[42; 32]).sign(
                crate::auth::jws::Typ::ShellOpen,
                &format!("agent-{}:1", id()),
                &serde_json::to_vec(&value).unwrap(),
            );
        }
        assert!(client.finish(&command, &output, &spki).is_err(), "{field}");
    }
}
#[test]
fn rejects_all_zero_classical_peer_on_both_sides() {
    let client = ClientHandshake::generate(ShellKem::X25519MlKem768).unwrap();
    let mut share = *client.client_share();
    share[KEM_PUBLIC_BYTES..].fill(0);
    assert!(accept(id(), ShellKem::X25519MlKem768, &share).is_err());
    let (mut server_share, _) =
        accept(id(), ShellKem::X25519MlKem768, client.client_share()).unwrap();
    server_share[KEM_CIPHERTEXT_BYTES..].fill(0);
    let command = command(client.client_share());
    let (_, output, _, spki) = signed_output(client.client_share(), server_share);
    assert!(matches!(
        client.finish(&command, &output, &spki),
        Err(ShellError::KeyExchange)
    ));
}
#[test]
fn tampering_sequence_order_direction_and_type_poison_receiving() {
    for bad in [
        "ct",
        "skipped",
        "reordered",
        "direction",
        "session",
        "wrong_type",
    ] {
        let (mut client, mut server) = pair();
        let first = client.seal(&ClientFrame::Close).unwrap();
        let second = client.seal(&ClientFrame::KeepAlive).unwrap();
        let mut altered = first.clone();
        match bad {
            "ct" => altered.ct[0] ^= 1,
            "skipped" => altered.seq += 1,
            "reordered" => altered = second,
            "direction" => altered.dir = ShellDirection::S2c,
            "session" => altered.session_id = Uuid::nil(),
            "wrong_type" => {
                client.send.next = Some(0);
                altered = client
                    .send
                    .seal(&ServerFrame::Output { bytes: vec![] })
                    .unwrap();
            }
            _ => unreachable!(),
        }
        assert!(server.open(&altered).is_err(), "{bad}");
        assert!(
            server.open(&first).is_err(),
            "a failed direction stays poisoned"
        );
    }
    let (mut client, mut server) = pair();
    let first = client.seal(&ClientFrame::Close).unwrap();
    server.open(&first).unwrap();
    assert!(server.open(&first).is_err());
}
#[test]
fn plaintext_limit_and_sequence_exhaustion_do_not_reuse_nonces() {
    let (mut client, mut server) = pair();
    let frame = ClientFrame::Input {
        bytes: vec![7; MAX_SHELL_PLAINTEXT_BYTES - 17],
    };
    assert_eq!(
        cbor::to_vec(&frame).unwrap().len(),
        MAX_SHELL_PLAINTEXT_BYTES
    );
    let sealed = client.seal(&frame).unwrap();
    assert_eq!(server.open(&sealed).unwrap(), frame);
    assert!(
        client
            .seal(&ClientFrame::Input {
                bytes: vec![0; MAX_SHELL_PLAINTEXT_BYTES]
            })
            .is_err()
    );
    assert_eq!(client.seal(&ClientFrame::Close).unwrap().seq, 1);
    client.send.next = Some(u64::MAX - 1);
    assert_eq!(client.seal(&ClientFrame::Close).unwrap().seq, u64::MAX - 1);
    assert!(matches!(
        client.seal(&ClientFrame::Close),
        Err(ShellError::Exhausted)
    ));
}

#[test]
fn client_rejects_invalid_server_frames_and_poisoned_receive_state() {
    for bad in [
        "ct",
        "skipped",
        "reordered",
        "replayed",
        "direction",
        "session",
        "wrong_type",
        "malformed",
        "trailing",
        "oversized",
    ] {
        let (mut client, mut server) = pair();
        let first = server.seal(&ServerFrame::Exit { code: 0 }).unwrap();
        let second = server.seal(&ServerFrame::Ack { seq: 0 }).unwrap();
        let mut altered = first.clone();
        match bad {
            "ct" => altered.ct[0] ^= 1,
            "skipped" => altered.seq = 2,
            "reordered" => altered = second,
            "replayed" => {
                client.open(&first).unwrap();
            }
            "direction" => altered.dir = ShellDirection::C2s,
            "session" => altered.session_id = Uuid::nil(),
            "wrong_type" | "malformed" | "trailing" | "oversized" => {
                let mut plaintext = match bad {
                    "wrong_type" => cbor::to_vec(&ClientFrame::Close).unwrap(),
                    "malformed" => vec![0xff],
                    "trailing" => {
                        let mut encoded = cbor::to_vec(&ServerFrame::Exit { code: 0 }).unwrap();
                        encoded.push(0);
                        encoded
                    }
                    "oversized" => cbor::to_vec(&ServerFrame::Output {
                        bytes: vec![0; MAX_SHELL_PLAINTEXT_BYTES],
                    })
                    .unwrap(),
                    _ => unreachable!(),
                };
                // Authenticate invalid plaintext with the correct server key to
                // exercise decoding and size checks independently of GCM failure.
                server
                    .send
                    .key
                    .seal_in_place_append_tag(
                        DirectionState::nonce(altered.seq),
                        aead::Aad::from(server.send.aad(altered.seq)),
                        &mut plaintext,
                    )
                    .unwrap();
                altered.ct = plaintext;
            }
            _ => unreachable!(),
        }
        assert!(
            matches!(client.open(&altered), Err(ShellError::Frame)),
            "{bad}"
        );
        assert!(
            client.open(&first).is_err(),
            "{bad}: receive stays poisoned"
        );
    }
}
