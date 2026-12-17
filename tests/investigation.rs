//! Investigation command contracts independent of the shell crypto feature.

#[cfg(all(feature = "auth", feature = "test-util"))]
mod auth {
    use senta_protocol::auth::documents::{
        CommandAction, CommandContent, ContentError, Integer, OpenShellArgs, RunQueryArgs,
        ShellInterpreter, ShellKem, verify_command,
    };
    use senta_protocol::auth::jws::{
        KeyKind, KeyLookup, KeySource, Kid, Typ, strict::UtcTimestamp, test_util::TestKey,
    };

    fn shell() -> OpenShellArgs {
        OpenShellArgs {
            session_id: "e0eebc99-9c0b-4ef8-bb6d-6bb9bd380a14"
                .parse::<uuid::Uuid>()
                .unwrap()
                .into(),
            shell: ShellInterpreter::Sh,
            kem: ShellKem::X25519MlKem768,
            client_share: [7; 1216].into(),
            cols: 80,
            rows: 24,
            requester: "a".into(),
        }
    }
    fn query() -> RunQueryArgs {
        RunQueryArgs {
            sql: "x".into(),
            max_rows: 1,
            timeout_secs: 1,
            sensitive_tables: false,
        }
    }
    fn content(action: CommandAction, seconds: u32) -> Result<CommandContent, ContentError> {
        let at = UtcTimestamp::parse("2026-01-01T00:00:00Z").unwrap();
        CommandContent::new(
            shell().session_id,
            shell().session_id,
            Integer::new(1).unwrap(),
            at,
            (at.get() + jiff::SignedDuration::from_secs(i64::from(seconds))).into(),
            Integer::new(0).unwrap(),
            action,
        )
    }
    struct Keys(TestKey);
    impl KeySource for Keys {
        fn find_key(&self, _: &Kid, _: &[KeyKind]) -> KeyLookup {
            KeyLookup::Found {
                key: self.0.public_key(),
                kind: KeyKind::Customer,
            }
        }
    }
    #[test]
    fn rust_shell_arguments_accept_each_boundary_and_reject_outside() {
        for dimension in [1, 1000] {
            let mut args = shell();
            args.cols = dimension;
            args.rows = dimension;
            assert!(content(CommandAction::OpenShell(args), 900).is_ok());
        }
        for requester in ["a".into(), "한".repeat(64), "\u{200d}".into()] {
            let mut args = shell();
            args.requester = requester;
            assert!(content(CommandAction::OpenShell(args), 900).is_ok());
        }
        for (cols, rows) in [(0, 24), (1001, 24), (80, 0), (80, 1001)] {
            let mut args = shell();
            args.cols = cols;
            args.rows = rows;
            assert_eq!(
                content(CommandAction::OpenShell(args), 0),
                Err(ContentError::CommandArgs)
            );
        }
        for requester in [
            String::new(),
            "한".repeat(65),
            "a\0".into(),
            "a\n".into(),
            "a\u{7f}".into(),
            "a\u{85}".into(),
            "a\u{9f}".into(),
        ] {
            let mut args = shell();
            args.requester = requester;
            assert_eq!(
                content(CommandAction::OpenShell(args), 0),
                Err(ContentError::CommandArgs)
            );
        }
        let mut args = shell();
        args.session_id = uuid::Uuid::nil().into();
        assert_eq!(
            content(CommandAction::OpenShell(args), 0),
            Err(ContentError::CommandArgs)
        );
        for interpreter in [
            ShellInterpreter::PowerShell,
            ShellInterpreter::Cmd,
            ShellInterpreter::Sh,
        ] {
            let mut args = shell();
            args.shell = interpreter;
            assert!(content(CommandAction::OpenShell(args), 0).is_ok());
        }
        assert_eq!(
            content(CommandAction::OpenShell(shell()), 901),
            Err(ContentError::ResponseCommandLifetime)
        );
    }
    #[test]
    fn rust_query_arguments_accept_each_boundary_and_reject_outside() {
        for sql in ["x".into(), "한".repeat(5461) + "a"] {
            let mut args = query();
            args.sql = sql;
            assert!(content(CommandAction::RunQuery(args), 900).is_ok());
        }
        for sql in [String::new(), "x".repeat(16385), "x\0".into()] {
            let mut args = query();
            args.sql = sql;
            assert_eq!(
                content(CommandAction::RunQuery(args), 0),
                Err(ContentError::CommandArgs)
            );
        }
        for max_rows in [1, 10000] {
            let mut args = query();
            args.max_rows = max_rows;
            assert!(content(CommandAction::RunQuery(args), 0).is_ok());
        }
        for max_rows in [0, 10001] {
            let mut args = query();
            args.max_rows = max_rows;
            assert_eq!(
                content(CommandAction::RunQuery(args), 0),
                Err(ContentError::CommandArgs)
            );
        }
        for timeout_secs in [1, 120] {
            let mut args = query();
            args.timeout_secs = timeout_secs;
            assert!(content(CommandAction::RunQuery(args), 0).is_ok());
        }
        for timeout_secs in [0, 121] {
            let mut args = query();
            args.timeout_secs = timeout_secs;
            assert_eq!(
                content(CommandAction::RunQuery(args), 0),
                Err(ContentError::CommandArgs)
            );
        }
        assert_eq!(
            content(CommandAction::RunQuery(query()), 901),
            Err(ContentError::ResponseCommandLifetime)
        );
    }
    #[test]
    fn every_argument_is_required_and_signed_schema_rejects_missing_null_and_extra_fields() {
        let keys = Keys(TestKey::from_seed(&[3; 32]));
        for action in [
            CommandAction::OpenShell(shell()),
            CommandAction::RunQuery(query()),
        ] {
            let good = content(action, 900).unwrap();
            let signed = keys.0.sign(
                Typ::Command,
                "endpoint-0f8fad5b-d9cb-469f-a165-70867728950e:1",
                &serde_json::to_vec(&good).unwrap(),
            );
            assert!(verify_command(&signed, &keys).is_ok());
            let value = serde_json::to_value(&good).unwrap();
            let mut extra = value.clone();
            extra["args"]["future"] = serde_json::Value::Bool(true);
            let signed = keys.0.sign(
                Typ::Command,
                "endpoint-0f8fad5b-d9cb-469f-a165-70867728950e:1",
                &serde_json::to_vec(&extra).unwrap(),
            );
            assert_eq!(
                verify_command(&signed, &keys).unwrap_err().result(),
                senta_protocol::results::DocumentResult::SchemaError
            );
            let fields: Vec<String> = value["args"].as_object().unwrap().keys().cloned().collect();
            for field in fields {
                for null in [false, true] {
                    let mut bad = value.clone();
                    if null {
                        bad["args"][&field] = serde_json::Value::Null;
                    } else {
                        bad["args"].as_object_mut().unwrap().remove(&field);
                    }
                    let signed = keys.0.sign(
                        Typ::Command,
                        "endpoint-0f8fad5b-d9cb-469f-a165-70867728950e:1",
                        &serde_json::to_vec(&bad).unwrap(),
                    );
                    assert_eq!(
                        verify_command(&signed, &keys).unwrap_err().result(),
                        senta_protocol::results::DocumentResult::SchemaError,
                        "{field}, null={null}"
                    );
                }
            }
        }
    }
    #[test]
    fn endpoint_key_shell_documents_sign_verify_and_reject_key_mismatches() {
        use senta_protocol::auth::documents::{
            EvidenceError, ShellCloseContent, ShellCloseReason, ShellOpenContent,
            verify_shell_close, verify_shell_open,
        };
        use senta_protocol::auth::evidence::{
            EndpointKey, SignEvidenceError, sign_shell_close, sign_shell_open,
        };
        use senta_protocol::auth::jws::{Jwk, strict};
        use senta_protocol::auth::tls::{
            spki_hash_from_ed25519_public_key, spki_hash_from_ml_dsa_87_public_key,
        };
        for key in [
            EndpointKey::ed25519(&[42; 32]),
            EndpointKey::ml_dsa_87(&[42; 32]).unwrap(),
        ] {
            let public = key.public_key();
            let spki = if let Some(bytes) = public.to_bytes() {
                spki_hash_from_ed25519_public_key(&bytes)
            } else {
                spki_hash_from_ml_dsa_87_public_key(public.as_ml_dsa_87_bytes().unwrap())
            };
            let at = UtcTimestamp::parse("2026-01-01T00:00:00Z").unwrap();
            let id = shell().session_id;
            let open = ShellOpenContent {
                session_id: id,
                command_id: id,
                endpoint_id: id,
                endpoint_key: Jwk::from(public.clone()),
                kem: ShellKem::X25519MlKem768,
                client_share_sha256: [1; 32].into(),
                server_share_sha256: [2; 32].into(),
                started_at: at,
            };
            let signed = sign_shell_open(&key, &open).unwrap();
            assert_eq!(verify_shell_open(&signed, &spki).unwrap().content(), &open);
            assert!(matches!(
                verify_shell_open(&signed, &[0; 32]),
                Err(EvidenceError::SpkiMismatch { .. })
            ));
            assert_eq!(
                sign_shell_open(&EndpointKey::ed25519(&[43; 32]), &open),
                Err(SignEvidenceError::KeyMismatch)
            );
            let close = ShellCloseContent {
                session_id: id,
                command_id: id,
                endpoint_id: id,
                endpoint_key: Jwk::from(public),
                started_at: at,
                closed_at: UtcTimestamp::parse("2025-01-01T00:00:00Z").unwrap(),
                reason: ShellCloseReason::Exited,
                input_bytes: Integer::new(0).unwrap(),
                input_sha256: [1; 32].into(),
                output_bytes: Integer::new(0).unwrap(),
                output_sha256: [2; 32].into(),
                exit_code: Some(u32::MAX),
            };
            let signed = sign_shell_close(&key, &close).unwrap();
            assert_eq!(
                verify_shell_close(&signed, &spki).unwrap().content(),
                &close
            );
            assert!(matches!(
                verify_shell_close(&signed, &[0; 32]),
                Err(EvidenceError::SpkiMismatch { .. })
            ));
            assert_eq!(
                sign_shell_close(&EndpointKey::ed25519(&[43; 32]), &close),
                Err(SignEvidenceError::KeyMismatch)
            );
            let mut malformed = serde_json::to_value(&close).unwrap();
            malformed["reason"] = "future".into();
            assert!(
                strict::from_slice::<ShellCloseContent>(&serde_json::to_vec(&malformed).unwrap())
                    .is_err()
            );
            for field in ["input_bytes", "output_bytes", "exit_code"] {
                let mut malformed = serde_json::to_value(&close).unwrap();
                malformed[field] = serde_json::json!(-1);
                assert!(
                    strict::from_slice::<ShellCloseContent>(
                        &serde_json::to_vec(&malformed).unwrap()
                    )
                    .is_err()
                );
            }
        }
    }
}

#[cfg(feature = "control")]
mod control {
    use ciborium::Value;
    use senta_protocol::connection::{Envelope, Frame, Message, cbor};
    use senta_protocol::control::{
        ClientFrame, CommandOutput, ControlMessage, MAX_SHELL_PLAINTEXT_BYTES, OUTPUT_LIMIT,
        OpenShellOutput, OutputTimestamp, QueryColumn, QueryColumnType, QueryValue, RunQueryOutput,
        ServerFrame, ShellCloseReason, ShellClosed, ShellClosedAck, ShellData, ShellDirection,
        ShellSessionId,
    };
    fn query() -> RunQueryOutput {
        RunQueryOutput {
            columns: vec![QueryColumn {
                name: "x".into(),
                r#type: QueryColumnType::Text,
            }],
            rows: vec![vec![QueryValue::Integer(-1)]],
            row_count: 1,
            truncated: false,
            duration_ms: 0,
            warnings: vec![],
        }
    }
    fn at() -> OutputTimestamp {
        OutputTimestamp::new("2026-01-01T00:00:00Z".parse().unwrap()).unwrap()
    }
    fn mutate<T: serde::Serialize>(value: &T, key: &str, bad: Value) -> Vec<u8> {
        let mut map: ciborium::Value = cbor::from_slice(&cbor::to_vec(value).unwrap()).unwrap();
        let Value::Map(entries) = &mut map else {
            panic!()
        };
        entries
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some(key))
            .unwrap()
            .1 = bad;
        cbor::to_vec(&map).unwrap()
    }
    #[test]
    fn outputs_enforce_fixed_share_row_width_and_row_count_both_ways() {
        let open = OpenShellOutput {
            session_id: ShellSessionId::new(uuid::Uuid::nil()),
            server_share: vec![7; 1120],
            handshake_jws: "jws".into(),
            started_at: at(),
        };
        assert_eq!(
            CommandOutput::encode(&open)
                .unwrap()
                .decode::<OpenShellOutput>()
                .unwrap(),
            open
        );
        let mut extended = cbor::to_vec(&open).unwrap();
        *extended.first_mut().unwrap() += 1;
        extended.extend_from_slice(&[0x61, b'x', 0xf0]);
        assert_eq!(
            cbor::from_slice::<OpenShellOutput>(&extended).unwrap(),
            open
        );
        for length in [1119, 1121] {
            let bad = OpenShellOutput {
                server_share: vec![7; length],
                ..open.clone()
            };
            assert!(CommandOutput::encode(&bad).is_err());
            assert!(
                cbor::from_slice::<OpenShellOutput>(&mutate(
                    &open,
                    "server_share",
                    Value::Bytes(vec![7; length])
                ))
                .is_err()
            );
        }
        let good = query();
        assert_eq!(
            CommandOutput::encode(&good)
                .unwrap()
                .decode::<RunQueryOutput>()
                .unwrap(),
            good
        );
        let mut bad = good.clone();
        bad.rows[0].push(QueryValue::Null);
        assert!(CommandOutput::encode(&bad).is_err());
        assert!(
            cbor::from_slice::<RunQueryOutput>(&mutate(
                &good,
                "rows",
                Value::Array(vec![Value::Array(vec![])])
            ))
            .is_err()
        );
        let mut bad = good.clone();
        bad.row_count = 0;
        assert!(CommandOutput::encode(&bad).is_err());
        assert!(
            cbor::from_slice::<RunQueryOutput>(&mutate(
                &good,
                "row_count",
                Value::Integer(0.into())
            ))
            .is_err()
        );
        // Unknown keys are skipped even if they contain a CBOR-only simple value.
        let mut encoded = cbor::to_vec(&good).unwrap();
        *encoded.first_mut().unwrap() += 1;
        encoded.extend_from_slice(&[0x61, b'x', 0xf0]);
        assert_eq!(cbor::from_slice::<RunQueryOutput>(&encoded).unwrap(), good);
    }
    #[test]
    fn query_value_types_and_lossless_shortest_floats() {
        for value in [
            QueryValue::Null,
            QueryValue::Integer(i64::MIN),
            QueryValue::Integer(i64::MAX),
            QueryValue::Real(1.5),
            QueryValue::Real(1.0000001192092896),
            QueryValue::Real(f64::MAX),
            QueryValue::Text("한".into()),
            QueryValue::Blob(vec![0, 255]),
        ] {
            assert_eq!(
                cbor::from_slice::<QueryValue>(&cbor::to_vec(&value).unwrap()).unwrap(),
                value
            );
        }
        assert_eq!(
            cbor::to_vec(&QueryValue::Real(1.5)).unwrap(),
            [0xf9, 0x3e, 0]
        );
        assert_eq!(
            cbor::to_vec(&QueryValue::Real(1.0000001192092896))
                .unwrap()
                .len(),
            5
        );
        assert_eq!(cbor::to_vec(&QueryValue::Real(f64::MAX)).unwrap().len(), 9);
        for encoded in [
            vec![0xf9, 0x3e, 0],
            vec![0xfa, 0x3f, 0xc0, 0, 0],
            vec![0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0],
        ] {
            assert_eq!(
                cbor::from_slice::<QueryValue>(&encoded).unwrap(),
                QueryValue::Real(1.5)
            );
        }
        assert_eq!(
            cbor::from_slice::<QueryValue>(&[1]).unwrap(),
            QueryValue::Integer(1)
        );
        assert!(cbor::from_slice::<QueryValue>(&cbor::to_vec(&u64::MAX).unwrap()).is_err());
        assert!(cbor::from_slice::<QueryValue>(&[0xf5]).is_err());
    }
    #[test]
    fn query_truncation_keeps_the_longest_prefix_including_exact_limit() {
        let overhead = cbor::to_vec(&RunQueryOutput {
            rows: vec![vec![QueryValue::Blob(vec![])]],
            ..query()
        })
        .unwrap()
        .len();
        // Empty byte strings have a one-byte head; this large blob has a five-byte head.
        let length = OUTPUT_LIMIT - overhead - 4;
        let mut exact = RunQueryOutput {
            rows: vec![vec![QueryValue::Blob(vec![0; length])]],
            ..query()
        };
        assert_eq!(cbor::to_vec(&exact).unwrap().len(), OUTPUT_LIMIT);
        assert_eq!(exact.clone().truncate_to_limit().unwrap(), exact);
        exact.rows.push(vec![QueryValue::Null]);
        exact.row_count = 2;
        let truncated = exact.truncate_to_limit().unwrap();
        assert!(truncated.truncated);
        assert_eq!(truncated.row_count, 1);
        assert_eq!(cbor::to_vec(&truncated).unwrap().len(), OUTPUT_LIMIT);
        let mut large = query();
        large.rows = vec![vec![QueryValue::Text("x".repeat(10000))]; 200];
        large.row_count = 200;
        let result = large.truncate_to_limit().unwrap();
        assert!(result.truncated);
        assert!(CommandOutput::encode(&result).is_ok());
        let mut more = result.clone();
        more.rows.push(vec![QueryValue::Text("x".repeat(10000))]);
        more.row_count += 1;
        assert!(CommandOutput::encode(&more).is_err());
        assert!(
            RunQueryOutput {
                rows: vec![],
                row_count: 0,
                warnings: vec!["x".repeat(OUTPUT_LIMIT)],
                ..query()
            }
            .truncate_to_limit()
            .is_err()
        );
    }
    #[test]
    fn query_truncation_can_drop_every_row_and_preserves_existing_truncation() {
        for value in [
            QueryValue::Text("x".repeat(OUTPUT_LIMIT * 2)),
            QueryValue::Blob(vec![0; OUTPUT_LIMIT * 2]),
        ] {
            let result = RunQueryOutput {
                rows: vec![vec![value], vec![QueryValue::Null]],
                row_count: 2,
                ..query()
            }
            .truncate_to_limit()
            .unwrap();
            assert!(result.rows.is_empty());
            assert_eq!(result.row_count, 0);
            assert!(result.truncated);
            assert!(CommandOutput::encode(&result).is_ok());
        }
        let already_truncated = RunQueryOutput {
            truncated: true,
            ..query()
        };
        assert_eq!(
            already_truncated.clone().truncate_to_limit().unwrap(),
            already_truncated
        );
    }
    #[test]
    fn shell_messages_enums_and_plaintexts_round_trip_and_refuse_bad_shapes() {
        let id = uuid::Uuid::nil();
        let data = ShellData {
            session_id: id,
            dir: ShellDirection::C2s,
            seq: u64::MAX,
            ct: vec![7; MAX_SHELL_PLAINTEXT_BYTES + 16],
        };
        assert_eq!(
            cbor::from_slice::<ShellData>(&cbor::to_vec(&data).unwrap()).unwrap(),
            data
        );
        assert!(
            cbor::from_slice::<ShellData>(&mutate(
                &data,
                "ct",
                Value::Bytes(vec![0; MAX_SHELL_PLAINTEXT_BYTES + 17])
            ))
            .is_err()
        );
        let frame = Frame::from_message(&data).unwrap();
        let envelope = Envelope::parse(frame.payload()).unwrap();
        assert_eq!(
            ControlMessage::decode(ShellData::T, envelope.body())
                .unwrap()
                .t(),
            "shell_data"
        );
        let closed = ShellClosed {
            session_id: id,
            reason: ShellCloseReason::Exited,
            statement_jws: "jws".into(),
        };
        assert_eq!(
            cbor::from_slice::<ShellClosed>(&cbor::to_vec(&closed).unwrap()).unwrap(),
            closed
        );
        assert!(
            cbor::from_slice::<ShellClosed>(&mutate(
                &closed,
                "reason",
                Value::Text("future".into())
            ))
            .is_err()
        );
        let ack = ShellClosedAck { session_id: id };
        assert_eq!(
            cbor::from_slice::<ShellClosedAck>(&cbor::to_vec(&ack).unwrap()).unwrap(),
            ack
        );
        for frame in [
            ClientFrame::Close,
            ClientFrame::KeepAlive,
            ClientFrame::Input {
                bytes: vec![0, 255],
            },
            ClientFrame::Resize {
                cols: 1,
                rows: 1000,
            },
            ClientFrame::Ack { seq: u64::MAX },
        ] {
            assert_eq!(
                cbor::from_slice::<ClientFrame>(&cbor::to_vec(&frame).unwrap()).unwrap(),
                frame
            );
        }
        for frame in [
            ServerFrame::Output {
                bytes: vec![0, 255],
            },
            ServerFrame::Ack { seq: u64::MAX },
            ServerFrame::Exit { code: u32::MAX },
        ] {
            assert_eq!(
                cbor::from_slice::<ServerFrame>(&cbor::to_vec(&frame).unwrap()).unwrap(),
                frame
            );
        }
        assert_eq!(cbor::to_vec(&ClientFrame::Close).unwrap(), b"\x65close");
        assert_eq!(
            cbor::to_vec(&ClientFrame::KeepAlive).unwrap(),
            b"\x6akeep_alive"
        );
        assert!(
            cbor::from_slice::<ServerFrame>(
                &cbor::to_vec(&ClientFrame::Input { bytes: vec![] }).unwrap()
            )
            .is_err()
        );
        assert!(
            cbor::from_slice::<ClientFrame>(&cbor::to_vec(&ServerFrame::Exit { code: 0 }).unwrap())
                .is_err()
        );
        for (cols, rows) in [(0, 1), (1, 0), (1001, 1), (1, 1001)] {
            let value = Value::Map(vec![(
                Value::Text("resize".into()),
                Value::Map(vec![
                    (Value::Text("cols".into()), Value::Integer(cols.into())),
                    (Value::Text("rows".into()), Value::Integer(rows.into())),
                ]),
            )]);
            assert!(cbor::from_slice::<ClientFrame>(&cbor::to_vec(&value).unwrap()).is_err());
        }
    }
}
