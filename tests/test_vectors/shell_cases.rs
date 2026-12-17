//! Fixed hybrid inputs and cross-language shell protection vectors.

use aws_lc_rs::agreement;
use senta_protocol::auth::documents::{
    CommandAction, CommandContent, Integer, OpenShellArgs, ShellInterpreter, ShellKem,
    ShellOpenContent,
};
use senta_protocol::auth::evidence::{EndpointKey, sign_shell_open};
use senta_protocol::auth::jws::{
    Jwk,
    strict::{self, LowerUuid, UtcTimestamp},
};
use senta_protocol::auth::tls::spki_hash_from_ed25519_public_key;
use senta_protocol::connection::cbor;
use senta_protocol::control::{
    ClientFrame, OpenShellOutput, OutputTimestamp, ServerFrame, ShellData, ShellDirection,
    ShellSessionId,
};
use senta_protocol::shell::test_util;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::fixtures::{ENDPOINT, EVIDENCE, b64, b64_decode, command_id, sha256};
use crate::model::{Category, FORMAT_VERSION};
use crate::shell_inputs::{KEM_CT, KEM_PRIVATE, KEM_PUBLIC};

#[derive(Serialize, Deserialize)]
pub struct File {
    pub format_version: u32,
    pub category: Category,
    pub inputs: Inputs,
    pub handshake: Handshake,
    pub cases: Vec<Case>,
}
#[derive(Serialize, Deserialize)]
pub struct Inputs {
    session_id: String,
    kem: ShellKem,
    kem_private: String,
    kem_public: String,
    client_private: String,
    server_private: String,
    kem_ciphertext: String,
}
#[derive(Serialize, Deserialize)]
pub struct Handshake {
    client_share: String,
    server_share: String,
    ss: String,
    th: String,
    c2s: String,
    s2c: String,
    endpoint_seed: String,
    expected_spki_sha256: String,
    command: CommandContent,
    handshake_jws: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Case {
    name: String,
    dir: ShellDirection,
    seq: u64,
    plaintext: String,
    ct: String,
    expected: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    received_server_share: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    received_before: Vec<u64>,
}
fn bytes(s: &str) -> Vec<u8> {
    b64_decode(s).unwrap()
}
fn array(s: &str) -> [u8; 32] {
    bytes(s).try_into().unwrap()
}
fn session() -> Uuid {
    EVIDENCE.parse().unwrap()
}
fn fixed() -> (Inputs, Vec<u8>, test_util::Fixture) {
    let group = ShellKem::X25519MlKem768;
    let private = agreement::PrivateKey::from_private_key(&agreement::X25519, &[0x22; 32]).unwrap();
    let public = private.compute_public_key().unwrap();
    let mut share = bytes(KEM_CT);
    share.extend_from_slice(public.as_ref());
    let fixture = test_util::fixture(
        session(),
        group,
        &bytes(KEM_PRIVATE),
        &bytes(KEM_PUBLIC),
        &[0x11; 32],
        &share,
    )
    .unwrap();
    let input = Inputs {
        session_id: EVIDENCE.into(),
        kem: group,
        kem_private: KEM_PRIVATE.into(),
        kem_public: KEM_PUBLIC.into(),
        client_private: b64(&[0x11; 32]),
        server_private: b64(&[0x22; 32]),
        kem_ciphertext: KEM_CT.into(),
    };
    (input, share, fixture)
}
pub fn file() -> File {
    let (inputs, server_share, mut fixture) = fixed();
    let key = EndpointKey::ed25519(&[42; 32]);
    let at = UtcTimestamp::parse("2026-01-01T23:00:00Z").unwrap();
    let command = CommandContent::new(
        LowerUuid::parse(&command_id(1)).unwrap(),
        LowerUuid::parse(ENDPOINT).unwrap(),
        Integer::new(1).unwrap(),
        at,
        at,
        Integer::new(0).unwrap(),
        CommandAction::OpenShell(OpenShellArgs {
            session_id: session().into(),
            shell: ShellInterpreter::Sh,
            kem: inputs.kem,
            client_share: <[u8; 1216]>::try_from(fixture.client_share.as_slice())
                .unwrap()
                .into(),
            cols: 80,
            rows: 24,
            requester: "조사자".into(),
        }),
    )
    .unwrap();
    let content = ShellOpenContent {
        session_id: session().into(),
        command_id: command.command_id(),
        endpoint_id: command.endpoint_id(),
        endpoint_key: Jwk::from(key.public_key()),
        kem: inputs.kem,
        client_share_sha256: sha256(&fixture.client_share).into(),
        server_share_sha256: sha256(&server_share).into(),
        started_at: at,
    };
    let handshake = Handshake {
        client_share: b64(&fixture.client_share),
        server_share: b64(&server_share),
        ss: b64(&fixture.shared_secret),
        th: b64(&fixture.transcript_hash),
        c2s: b64(&fixture.c2s),
        s2c: b64(&fixture.s2c),
        endpoint_seed: b64(&[42; 32]),
        expected_spki_sha256: b64(&spki_hash_from_ed25519_public_key(
            &key.public_key().to_bytes().unwrap(),
        )),
        command,
        handshake_jws: sign_shell_open(&key, &content).unwrap(),
    };
    let mut cases = Vec::new();
    for (n, frame) in [
        ClientFrame::Input {
            bytes: b"whoami\n".to_vec(),
        },
        ClientFrame::Resize {
            cols: 100,
            rows: 30,
        },
        ClientFrame::Close,
    ]
    .into_iter()
    .enumerate()
    {
        let sealed = fixture.client.seal(&frame).unwrap();
        cases.push(Case {
            name: format!("c2s_{n}"),
            dir: sealed.dir,
            seq: sealed.seq,
            plaintext: b64(&cbor::to_vec(&frame).unwrap()),
            ct: b64(&sealed.ct),
            expected: "opened".into(),
            received_server_share: None,
            received_before: Vec::new(),
        });
    }
    for (n, frame) in [
        ServerFrame::Output {
            bytes: b"root\n".to_vec(),
        },
        ServerFrame::Ack { seq: 0 },
        ServerFrame::Exit { code: 0 },
    ]
    .into_iter()
    .enumerate()
    {
        let sealed = fixture.server.seal(&frame).unwrap();
        cases.push(Case {
            name: format!("s2c_{n}"),
            dir: sealed.dir,
            seq: sealed.seq,
            plaintext: b64(&cbor::to_vec(&frame).unwrap()),
            ct: b64(&sealed.ct),
            expected: "opened".into(),
            received_server_share: None,
            received_before: Vec::new(),
        });
    }
    for name in [
        "server_share_altered",
        "skipped_seq",
        "replayed_seq",
        "ct_altered",
    ] {
        let mut case = cases.first().unwrap().clone();
        case.name = name.into();
        case.expected = "rejected".into();
        if name == "server_share_altered" {
            let mut altered = server_share.clone();
            *altered.first_mut().unwrap() ^= 1;
            case.received_server_share = Some(b64(&altered));
        }
        if name == "replayed_seq" {
            case.received_before = vec![0];
        }
        if name == "skipped_seq" {
            case.seq = 1;
        }
        if name == "ct_altered" {
            let mut ct = bytes(&case.ct);
            *ct.first_mut().unwrap() ^= 1;
            case.ct = b64(&ct);
        }
        cases.push(case);
    }
    File {
        format_version: FORMAT_VERSION,
        category: Category::Shell,
        inputs,
        handshake,
        cases,
    }
}

pub fn check(file: &File) -> Vec<String> {
    // Read every fixed input from the committed file, then exercise production
    // finish, seal and open. No generated expected byte is used as an input key.
    let run = || -> Result<(), String> {
        let i = &file.inputs;
        let h = &file.handshake;
        let session: Uuid = i.session_id.parse().map_err(|e| format!("{e}"))?;
        let dk = bytes(&i.kem_private);
        let x = array(&i.client_private);
        let private =
            agreement::PrivateKey::from_private_key(&agreement::X25519, &array(&i.server_private))
                .map_err(|e| format!("{e}"))?;
        let public = private.compute_public_key().map_err(|e| format!("{e}"))?;
        let mut server = bytes(&i.kem_ciphertext);
        server.extend_from_slice(public.as_ref());
        if b64(&server) != h.server_share {
            return Err("server share".into());
        }
        let fixture = test_util::fixture(session, i.kem, &dk, &bytes(&i.kem_public), &x, &server)
            .map_err(|e| e.to_string())?;
        for (name, actual, expected) in [
            ("client_share", b64(&fixture.client_share), &h.client_share),
            ("ss", b64(&fixture.shared_secret), &h.ss),
            ("th", b64(&fixture.transcript_hash), &h.th),
            ("c2s", b64(&fixture.c2s), &h.c2s),
            ("s2c", b64(&fixture.s2c), &h.s2c),
        ] {
            if actual != *expected {
                return Err(name.into());
            }
        }
        if fixture.client_share.get(..1184) != Some(bytes(&i.kem_public).as_slice()) {
            return Err("encapsulation key".into());
        }
        let at = UtcTimestamp::parse("2026-01-01T23:00:00Z").unwrap();
        let output = OpenShellOutput {
            session_id: ShellSessionId::new(session),
            server_share: server.clone(),
            handshake_jws: h.handshake_jws.clone(),
            started_at: OutputTimestamp::new(at.get()).unwrap(),
        };
        let mut client = test_util::client_from_private_keys(i.kem, &dk, &bytes(&i.kem_public), &x)
            .unwrap()
            .finish(&h.command, &output, &array(&h.expected_spki_sha256))
            .map_err(|e| e.to_string())?;
        let mut endpoint = fixture.server;
        for case in &file.cases {
            let frame = ShellData {
                session_id: session,
                dir: case.dir,
                seq: case.seq,
                ct: bytes(&case.ct),
            };
            if case.expected == "opened" {
                let wire = match case.dir {
                    ShellDirection::C2s => {
                        let plain: ClientFrame =
                            cbor::from_slice(&bytes(&case.plaintext)).map_err(|e| e.to_string())?;
                        let sealed = client.seal(&plain).map_err(|e| e.to_string())?;
                        if endpoint.open(&frame).map_err(|e| e.to_string())? != plain {
                            return Err(case.name.clone());
                        }
                        sealed
                    }
                    ShellDirection::S2c => {
                        let plain: ServerFrame =
                            cbor::from_slice(&bytes(&case.plaintext)).map_err(|e| e.to_string())?;
                        let sealed = endpoint.seal(&plain).map_err(|e| e.to_string())?;
                        if client.open(&frame).map_err(|e| e.to_string())? != plain {
                            return Err(case.name.clone());
                        }
                        sealed
                    }
                };
                if wire != frame {
                    return Err(case.name.clone());
                }
            } else {
                let mut fixture =
                    test_util::fixture(session, i.kem, &dk, &bytes(&i.kem_public), &x, &server)
                        .unwrap();
                let rejected = match case.name.as_str() {
                    "server_share_altered" => {
                        let mut output = output.clone();
                        output.server_share = bytes(
                            case.received_server_share
                                .as_ref()
                                .ok_or("missing altered server share")?,
                        );
                        test_util::client_from_private_keys(i.kem, &dk, &bytes(&i.kem_public), &x)
                            .unwrap()
                            .finish(&h.command, &output, &array(&h.expected_spki_sha256))
                            .is_err()
                    }
                    "replayed_seq" => {
                        if case.received_before != [frame.seq] {
                            return Err("replay precondition".into());
                        }
                        fixture.server.open(&frame).map_err(|e| e.to_string())?;
                        fixture.server.open(&frame).is_err()
                    }
                    "skipped_seq" | "ct_altered" => fixture.server.open(&frame).is_err(),
                    _ => return Err(format!("unknown rejection {}", case.name)),
                };
                if !rejected {
                    return Err(case.name.clone());
                }
            }
        }
        // Strict parsing must preserve command bytes for the TypeScript signer.
        let encoded = serde_json::to_vec(&h.command).unwrap();
        strict::from_slice::<CommandContent>(&encoded).map_err(|e| e.to_string())?;
        Ok(())
    };
    run().err().into_iter().collect()
}
