//! End-to-end MCP cryptography and signature-suite tests (`ML-DSA-65` + `SLH-DSA-SHA2-128s` PQC
//! default suite, `ECDSA P-384` suite, and `governor` CLI PQC init/verify/keygen).
//!
//! All tests live under `mod crypto` so CI can skip them (`-- --skip crypto::`) when
//! cryptography modules are unchanged and run them explicitly (`--tests -- crypto::`) when they do.

mod crypto {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::json;
    use swarm_governor_core::payloads::RotateAgentKeyPayload;
    use swarm_governor_core::{
        AgentId, CanonicalBytes, EventAuthor, EventKind, KeyId, SignedCommand, to_canonical_cbor,
    };
    use swarm_governor_mcp::{
        ALG_ECDSA_P384, ALG_ML_DSA_65, ALG_SLH_DSA, AgentCheckpointHeader, DispatchProof,
        DispatcherConfig, EcdsaP384Seed, EventStore, EvidenceSource, FileKeyBackend,
        GovernorRuntime, HandlerRegistry, KeyBackend, MlDsa65Seed, SchedulerConfig, SigningClient,
        build_agent_router, default_engine, init_workspace, parse_server_pubkey, unix_now_secs,
    };
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    fn minimal_constitution_yaml(signature_suite_line: &str) -> String {
        format!(
            r#"constitution_version: 2
{signature_suite_line}
swarm_graph_genesis:
  groups:
    - id: workers
      kind: pod
  agents:
    - id: worker_1
      groups: [workers]

defaults:
  ttl: 300
  quorum: "1/1"
  ballot_visibility_after_close: tally_only
  early_finalize: true

invariants:
  mutable_constitution: false
  always_allow_human_escalation: true

actions:
  immediate_hook:
    module: std.external_handler
    module_config:
      handler_id: "builtin.escalate"
    proposers: workers
    policy:
      type: immediate
    params_schema:
      tag: string
"#
        )
    }

    #[test]
    fn pqc_cli_binary_init_keygen_and_verify() {
        let bin = env!("CARGO_BIN_EXE_governor");
        let tmp = TempDir::new().unwrap();
        let tpl_path = tmp.path().join("constitution.yaml");
        let data_dir = tmp.path().join("gov_data");

        // 1. `governor init --write-template`
        let out1 = std::process::Command::new(bin)
            .args(["init", "--write-template", tpl_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            out1.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out1.stderr)
        );
        assert!(tpl_path.exists());

        // 2. `governor init --constitution ... --data-dir ...` (default PQC suite: SLH-DSA + ML-DSA-65)
        let out2 = std::process::Command::new(bin)
            .args([
                "init",
                "--constitution",
                tpl_path.to_str().unwrap(),
                "--data-dir",
                data_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out2.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out2.stderr)
        );
        let summary: BTreeMap<String, serde_json::Value> =
            serde_json::from_slice(&out2.stdout).unwrap();
        assert!(summary.contains_key("genesis_event_hash_hex"));
        assert_eq!(summary["server_pubkey_alg"], ALG_ML_DSA_65);

        // 3. `governor verify --data-dir ...`
        let out3 = std::process::Command::new(bin)
            .args(["verify", "--data-dir", data_dir.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            out3.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out3.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&out3.stdout).unwrap();
        assert_eq!(report["verified"], true);
        assert_eq!(report["event_count"], 1);

        // 4. `governor keygen --id new_agent --keys-dir ...` (defaults to ml-dsa-65)
        let out4 = std::process::Command::new(bin)
            .args([
                "keygen",
                "--id",
                "new_agent",
                "--keys-dir",
                data_dir.join("keys").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out4.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out4.stderr)
        );
        let kg: serde_json::Value = serde_json::from_slice(&out4.stdout).unwrap();
        assert_eq!(kg["alg"], ALG_ML_DSA_65);
        assert!(!kg["pubkey_hex"].as_str().unwrap().is_empty());
    }

    #[tokio::test]
    async fn pqc_signature_suite_end_to_end_mcp_and_audit() {
        let dir = TempDir::new().unwrap();
        let const_path = dir.path().join("constitution.yaml");
        std::fs::write(&const_path, minimal_constitution_yaml("")).unwrap();

        let engine = default_engine();
        let data_dir = dir.path().join("data");
        let now = unix_now_secs();
        let summary = init_workspace(
            &const_path,
            &data_dir,
            "http://127.0.0.1:0",
            "http://127.0.0.1:0",
            now,
            &engine,
        )
        .unwrap();
        assert_eq!(summary.server_pubkey_alg, ALG_ML_DSA_65);

        // Default ML-DSA-65 `server_pubkey.hex` uses bare hex format and parses back as ML-DSA-65.
        let raw_pk_file = std::fs::read_to_string(&summary.server_pubkey_path).unwrap();
        assert!(!raw_pk_file.contains(':'));
        let server_pk = parse_server_pubkey(&raw_pk_file).unwrap();
        assert_eq!(server_pk.alg(), ALG_ML_DSA_65);

        let keys = FileKeyBackend::new(&summary.keys_dir).unwrap();
        let store = Arc::new(EventStore::open(&summary.ledger_path).unwrap());
        let server_op = keys.get_server_operational_key().unwrap();
        let server_cp = keys.get_server_checkpoint_key().unwrap();
        let root_seed = keys.get_human_root_key(&KeyId::new("root_1")).unwrap();
        assert_eq!(server_op.alg_name(), ALG_ML_DSA_65);
        assert_eq!(server_cp.alg_name(), ALG_SLH_DSA);
        assert_eq!(root_seed.alg_name(), ALG_SLH_DSA);

        let runtime = GovernorRuntime::open(
            Arc::clone(&engine),
            Arc::clone(&store),
            server_op.clone(),
            server_cp,
            Arc::new(HandlerRegistry::with_builtins(None, None)),
            DispatcherConfig {
                max_attempts: 2,
                initial_backoff: Duration::from_millis(1),
                ..DispatcherConfig::default()
            },
            SchedulerConfig {
                checkpoint_every_n_events: 0,
                checkpoint_interval_secs: 0,
                tick_interval: Duration::from_secs(60),
            },
            EvidenceSource::None,
        )
        .unwrap();

        let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let agent_addr = agent_listener.local_addr().unwrap();
        let agent_router = build_agent_router(Arc::clone(&runtime));
        tokio::spawn(async move {
            let _ = axum::serve(agent_listener, agent_router).await;
        });

        let server_url = format!("http://{agent_addr}");
        let w1 = SigningClient::new(
            AgentId::new("worker_1"),
            server_url,
            server_pk.clone(),
            Arc::new(keys.clone()),
        )
        .unwrap();
        w1.connect_and_authenticate().await.unwrap();

        // Verify ML-DSA-65 AgentCheckpointHeader roundtrip.
        let hdr = runtime.agent_checkpoint_header();
        let encoded_hdr = hdr.encode_header_value().unwrap();
        AgentCheckpointHeader::decode_header_value(&encoded_hdr)
            .unwrap()
            .verify(&server_pk)
            .unwrap();

        // Propose an immediate action signed with worker_1's ML-DSA-65 key.
        let prop = w1
            .call_tool(
                "gov_propose",
                json!({ "action_type": "immediate_hook", "params": { "tag": "pqc-live" } }),
            )
            .await
            .unwrap();
        assert_eq!(prop["accepted"].as_bool(), Some(true));

        // Verify ML-DSA-65 DispatchProof signing & verification.
        let st_snap = runtime.state_snapshot();
        if let Some(cmd) = st_snap
            .pending_effects
            .values()
            .next()
            .map(|pe| pe.command.clone())
        {
            let proof =
                DispatchProof::sign(&cmd, st_snap.state_root_hash().unwrap(), &server_op).unwrap();
            proof.verify(&cmd, &server_pk).unwrap();
        }

        // Rotate worker_1's key to a fresh ML-DSA-65 key via HumanRoot SLH-DSA command.
        let new_w1_seed = MlDsa65Seed::generate().unwrap();
        let mut rot_cmd = SignedCommand {
            author: EventAuthor::HumanRoot(KeyId::new("root_1")),
            author_nonce: 1,
            recent_checkpoint: runtime.state_snapshot().latest_checkpoint_hash().unwrap(),
            kind: EventKind::RotateAgentKey,
            payload: CanonicalBytes(
                to_canonical_cbor(&RotateAgentKeyPayload {
                    agent_id: AgentId::new("worker_1"),
                    new_pubkey: new_w1_seed.public_key(),
                })
                .unwrap(),
            ),
            author_sig: root_seed.empty_signature(),
        };
        root_seed.sign_command(&mut rot_cmd).unwrap();
        runtime
            .submit_signed_command(rot_cmd, unix_now_secs() + 1)
            .await
            .unwrap();
        keys.set_agent_key(&AgentId::new("worker_1"), new_w1_seed.into())
            .unwrap();

        // SigningClient automatically re-handshakes with the rotated ML-DSA-65 key.
        let status = w1.call_tool("gov_status", json!({})).await.unwrap();
        assert_eq!(
            status["governor_health"]["checkpoint_verified"].as_bool(),
            Some(true)
        );

        // Emit an SLH-DSA checkpoint and run full offline ledger verification.
        runtime.emit_checkpoint(unix_now_secs() + 2).await.unwrap();
        let report = store.verify_ledger(&engine).unwrap();
        assert!(report.event_count >= 4);
    }

    #[tokio::test]
    async fn ecdsa_p384_signature_suite_end_to_end_mcp_and_audit() {
        let dir = TempDir::new().unwrap();
        let const_path = dir.path().join("constitution.yaml");
        std::fs::write(
            &const_path,
            minimal_constitution_yaml("signature_suite: ecdsa-p384"),
        )
        .unwrap();

        let engine = default_engine();
        let data_dir = dir.path().join("data");
        let now = unix_now_secs();
        let summary = init_workspace(
            &const_path,
            &data_dir,
            "http://127.0.0.1:0",
            "http://127.0.0.1:0",
            now,
            &engine,
        )
        .unwrap();
        assert_eq!(summary.server_pubkey_alg, ALG_ECDSA_P384);

        // Pinned `server_pubkey.hex` parses cleanly as a 49-byte SEC1 compressed ECDSA P-384 key.
        let raw_pk_file = std::fs::read_to_string(&summary.server_pubkey_path).unwrap();
        assert!(raw_pk_file.starts_with("ecdsa-p384:"));
        let server_pk = parse_server_pubkey(&raw_pk_file).unwrap();
        assert_eq!(server_pk.alg(), ALG_ECDSA_P384);
        assert_eq!(server_pk.as_bytes().len(), 49);

        let keys = FileKeyBackend::new(&summary.keys_dir).unwrap();
        let store = Arc::new(EventStore::open(&summary.ledger_path).unwrap());
        let server_op = keys.get_server_operational_key().unwrap();
        let server_cp = keys.get_server_checkpoint_key().unwrap();
        assert_eq!(server_op.alg_name(), ALG_ECDSA_P384);
        assert_eq!(server_cp.alg_name(), ALG_ECDSA_P384);

        let runtime = GovernorRuntime::open(
            Arc::clone(&engine),
            Arc::clone(&store),
            server_op.clone(),
            server_cp,
            Arc::new(HandlerRegistry::with_builtins(None, None)),
            DispatcherConfig {
                max_attempts: 2,
                initial_backoff: Duration::from_millis(1),
                ..DispatcherConfig::default()
            },
            SchedulerConfig {
                checkpoint_every_n_events: 0,
                checkpoint_interval_secs: 0,
                tick_interval: Duration::from_secs(60),
            },
            EvidenceSource::None,
        )
        .unwrap();

        let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let agent_addr = agent_listener.local_addr().unwrap();
        let agent_router = build_agent_router(Arc::clone(&runtime));
        tokio::spawn(async move {
            let _ = axum::serve(agent_listener, agent_router).await;
        });

        let server_url = format!("http://{agent_addr}");
        let w1 = SigningClient::new(
            AgentId::new("worker_1"),
            server_url,
            server_pk.clone(),
            Arc::new(keys.clone()),
        )
        .unwrap();
        w1.connect_and_authenticate().await.unwrap();

        // Compact P-384 checkpoint header is tiny (< 300 chars base64 vs ~4.5 KB for ML-DSA-65).
        let hdr = runtime.agent_checkpoint_header();
        let encoded_hdr = hdr.encode_header_value().unwrap();
        assert!(
            encoded_hdr.len() < 300,
            "expected compact ECDSA P-384 checkpoint header, got {} bytes",
            encoded_hdr.len()
        );
        AgentCheckpointHeader::decode_header_value(&encoded_hdr)
            .unwrap()
            .verify(&server_pk)
            .unwrap();

        // Propose an immediate action signed with worker_1's ECDSA P-384 key.
        let prop = w1
            .call_tool(
                "gov_propose",
                json!({ "action_type": "immediate_hook", "params": { "tag": "p384-live" } }),
            )
            .await
            .unwrap();
        assert_eq!(prop["accepted"].as_bool(), Some(true));

        // Verify P-384 DispatchProof signing & verification.
        let st_snap = runtime.state_snapshot();
        if let Some(cmd) = st_snap
            .pending_effects
            .values()
            .next()
            .map(|pe| pe.command.clone())
        {
            let proof =
                DispatchProof::sign(&cmd, st_snap.state_root_hash().unwrap(), &server_op).unwrap();
            proof.verify(&cmd, &server_pk).unwrap();
        }

        // Rotate worker_1's key to a fresh ECDSA P-384 key via HumanRoot P-384 command and verify seamless re-handshake.
        let new_w1_seed = EcdsaP384Seed::generate().unwrap();
        let root_seed = keys.get_human_root_key(&KeyId::new("root_1")).unwrap();
        let mut rot_cmd = SignedCommand {
            author: EventAuthor::HumanRoot(KeyId::new("root_1")),
            author_nonce: 1,
            recent_checkpoint: runtime.state_snapshot().latest_checkpoint_hash().unwrap(),
            kind: EventKind::RotateAgentKey,
            payload: CanonicalBytes(
                to_canonical_cbor(&RotateAgentKeyPayload {
                    agent_id: AgentId::new("worker_1"),
                    new_pubkey: new_w1_seed.public_key(),
                })
                .unwrap(),
            ),
            author_sig: root_seed.empty_signature(),
        };
        root_seed.sign_command(&mut rot_cmd).unwrap();
        runtime
            .submit_signed_command(rot_cmd, unix_now_secs() + 1)
            .await
            .unwrap();
        keys.set_agent_key(&AgentId::new("worker_1"), new_w1_seed.into())
            .unwrap();

        // SigningClient automatically re-handshakes with the rotated P-384 key.
        let status = w1.call_tool("gov_status", json!({})).await.unwrap();
        assert_eq!(
            status["governor_health"]["checkpoint_verified"].as_bool(),
            Some(true)
        );

        // Emit a P-384 checkpoint and run full offline ledger verification.
        runtime.emit_checkpoint(unix_now_secs() + 2).await.unwrap();
        let report = store.verify_ledger(&engine).unwrap();
        assert!(report.event_count >= 4);
    }
}
