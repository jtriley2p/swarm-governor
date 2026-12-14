//! Single `governor` CLI binary shipping the Phase 2 MCP server, unified local PQC signer
//! (`proxy` / `signer`), bootstrapper (`init` / `up`), key generator (`keygen`), and
//! full linear hash-chain auditor verifier (`verify`).

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use governor_core::{AgentId, KeyId, PqcPublicKey};
use governor_mcp::{
    DispatcherConfig, EventStore, EvidenceSource, FileKeyBackend, GovernorEngine, GovernorRuntime,
    HandlerRegistry, HttpWebhookHandler, KeyBackend, McpError, McpResult, MlDsa65Seed,
    MultiplexedSigner, ResearchManifest, SchedulerConfig, SigningClient, SlhDsaSeed,
    build_admin_router, build_agent_router, default_constitution_template, default_engine,
    init_workspace, run_stdio_proxy, unix_now_secs,
};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "governor",
    version,
    about = "Swarm Governor — post-quantum MCP governance server, local signer, and ledger verifier"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KeyAlg {
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    #[value(name = "slh-dsa")]
    SlhDsa,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Zero-ceremony workspace initialization: mint PQC keys, sign Genesis #0, and emit manifests.
    Init {
        /// Path to `constitution.yaml` (omit with `--write-template` to generate a starter file).
        #[arg(long)]
        constitution: Option<PathBuf>,
        /// Write a starter `constitution.yaml` template to this path and exit.
        #[arg(long)]
        write_template: Option<PathBuf>,
        /// Directory for `ledger.db`, `keys/`, `mcp.json`, and `research_manifest.json`.
        #[arg(long, default_value = ".governor")]
        data_dir: PathBuf,
        /// Agent MCP server URL written into generated manifests.
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        server_url: String,
        /// Multiplexed signer localhost HTTP URL written into `research_manifest.json`.
        #[arg(long, default_value = "http://127.0.0.1:8789")]
        signer_http_url: String,
    },

    /// Zero-ceremony bootstrapper: initialize if needed, then boot `serve` (and optionally `signer`).
    Up {
        #[arg(long)]
        constitution: PathBuf,
        #[arg(long, default_value = ".governor")]
        data_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:8788")]
        admin_bind: SocketAddr,
        #[arg(long, env = "GOVERNOR_ADMIN_TOKEN")]
        admin_token: Option<String>,
        #[arg(long)]
        evidence_dir: Option<PathBuf>,
        #[arg(long)]
        evidence_base_url: Option<String>,
        #[arg(long)]
        escalation_webhook: Option<String>,
        #[arg(long)]
        sanction_webhook: Option<String>,
        /// Static external handler webhook mappings (`handler_id=https://...`).
        #[arg(long = "handler")]
        handlers: Vec<String>,
        /// Also start the multiplexed `governor signer` daemon in-process.
        #[arg(long, default_value_t = false)]
        with_signer: bool,
        #[arg(long, default_value = "127.0.0.1:8789")]
        signer_http_bind: SocketAddr,
        #[arg(long, default_value_t = false)]
        no_sockets: bool,
    },

    /// Run the authenticated MCP server, scheduler, and action effect runtime.
    Serve {
        #[arg(long, default_value = ".governor")]
        data_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:8788")]
        admin_bind: SocketAddr,
        #[arg(long, env = "GOVERNOR_ADMIN_TOKEN")]
        admin_token: Option<String>,
        #[arg(long)]
        evidence_dir: Option<PathBuf>,
        #[arg(long)]
        evidence_base_url: Option<String>,
        #[arg(long)]
        escalation_webhook: Option<String>,
        #[arg(long)]
        sanction_webhook: Option<String>,
        /// Static external handler webhook mappings (`handler_id=https://...`).
        #[arg(long = "handler")]
        handlers: Vec<String>,
        #[arg(long, default_value_t = 50)]
        checkpoint_every: u64,
        #[arg(long, default_value_t = 60)]
        checkpoint_interval_secs: i64,
    },

    /// Single-agent `stdio` MCP proxy for local clients (Cursor, Claude Code, Codex).
    Proxy {
        #[arg(long)]
        agent: String,
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        server_url: String,
        #[arg(long)]
        keys_dir: PathBuf,
        #[arg(long)]
        server_pubkey_file: Option<PathBuf>,
        #[arg(long)]
        server_pubkey_hex: Option<String>,
    },

    /// Multiplexed host signer daemon (per-agent Unix sockets + localhost bearer-token HTTP).
    Signer {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        keys_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8789")]
        http_bind: SocketAddr,
        /// Disable Unix domain socket listeners (use localhost HTTP bearer-token mode only).
        #[arg(long, default_value_t = false)]
        no_sockets: bool,
    },

    /// Generate a host-side PQC keypair (`ml-dsa-65` for agents, `slh-dsa` for human root).
    Keygen {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = ".governor/keys")]
        keys_dir: PathBuf,
        #[arg(long, value_enum, default_value_t = KeyAlg::MlDsa65)]
        alg: KeyAlg,
    },

    /// Human/auditor full linear hash-chain, PQC signature, and state-root ledger verifier.
    Verify {
        #[arg(long)]
        ledger: Option<PathBuf>,
        #[arg(long, default_value = ".governor")]
        data_dir: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    if let Err(e) = run().await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run() -> McpResult<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Init {
            constitution,
            write_template,
            data_dir,
            server_url,
            signer_http_url,
        } => {
            if let Some(tpl_path) = write_template {
                fs::write(&tpl_path, default_constitution_template())?;
                println!("Wrote starter constitution template to {}", tpl_path.display());
                return Ok(());
            }
            let const_path = constitution.ok_or_else(|| {
                McpError::Config(
                    "provide `--constitution <path>` or `--write-template <path>`".into(),
                )
            })?;
            let engine = default_engine();
            let summary = init_workspace(
                &const_path,
                &data_dir,
                &server_url,
                &signer_http_url,
                unix_now_secs(),
                &engine,
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        Commands::Up {
            constitution,
            data_dir,
            bind,
            admin_bind,
            admin_token,
            evidence_dir,
            evidence_base_url,
            escalation_webhook,
            sanction_webhook,
            handlers,
            with_signer,
            signer_http_bind,
            no_sockets,
        } => {
            let engine = default_engine();
            let ledger_path = data_dir.join("ledger.db");
            if !ledger_path.exists() {
                let server_url = format!("http://{bind}");
                let signer_http_url = format!("http://{signer_http_bind}");
                let summary = init_workspace(
                    &constitution,
                    &data_dir,
                    &server_url,
                    &signer_http_url,
                    unix_now_secs(),
                    &engine,
                )?;
                info!(
                    genesis = %summary.genesis_event_hash_hex,
                    agents = summary.agent_ids.len(),
                    "initialized new governance workspace"
                );
            }
            let runtime = build_runtime(
                engine,
                &data_dir,
                evidence_dir,
                evidence_base_url,
                escalation_webhook,
                sanction_webhook,
                &handlers,
                SchedulerConfig::default(),
            )?;

            if with_signer {
                let manifest_path = data_dir.join("research_manifest.json");
                let keys_dir = data_dir.join("keys");
                let signer = build_signer_from_manifest(&manifest_path, &keys_dir, !no_sockets)?;
                // Wire in-process lifecycle broadcast for immediate Expel zeroization!
                let mut rx = runtime.subscribe_lifecycle();
                let signer_watch = Arc::clone(&signer);
                tokio::spawn(async move {
                    while let Ok(notice) = rx.recv().await {
                        if let governor_mcp::AgentLifecycleNotice::Expelled { agent_id, .. } = notice {
                            let _ = signer_watch.revoke_and_zeroize_agent(&agent_id);
                        }
                    }
                });
                let signer_router = signer.build_http_router();
                let signer_listener = tokio::net::TcpListener::bind(signer_http_bind).await?;
                info!(addr = %signer_http_bind, "multiplexed signer HTTP listening");
                tokio::spawn(async move {
                    let _ = axum::serve(signer_listener, signer_router).await;
                });
            }

            run_server(runtime, bind, admin_bind, admin_token).await
        }
        Commands::Serve {
            data_dir,
            bind,
            admin_bind,
            admin_token,
            evidence_dir,
            evidence_base_url,
            escalation_webhook,
            sanction_webhook,
            handlers,
            checkpoint_every,
            checkpoint_interval_secs,
        } => {
            let scheduler_cfg = SchedulerConfig {
                checkpoint_every_n_events: checkpoint_every,
                checkpoint_interval_secs,
                tick_interval: Duration::from_secs(1),
            };
            let runtime = build_runtime(
                default_engine(),
                &data_dir,
                evidence_dir,
                evidence_base_url,
                escalation_webhook,
                sanction_webhook,
                &handlers,
                scheduler_cfg,
            )?;
            run_server(runtime, bind, admin_bind, admin_token).await
        }
        Commands::Proxy {
            agent,
            server_url,
            keys_dir,
            server_pubkey_file,
            server_pubkey_hex,
        } => {
            let pk_hex = match (server_pubkey_hex, server_pubkey_file) {
                (Some(h), _) => h,
                (None, Some(path)) => fs::read_to_string(path)?.trim().to_owned(),
                (None, None) => {
                    return Err(McpError::Config(
                        "provide `--server-pubkey-file` or `--server-pubkey-hex`".into(),
                    ));
                }
            };
            let pk_bytes = hex::decode(pk_hex.trim())
                .map_err(|e| McpError::Config(format!("invalid server_pubkey hex: {e}")))?;
            let keys = Arc::new(FileKeyBackend::new(keys_dir)?);
            let client = Arc::new(SigningClient::new(
                AgentId::new(agent),
                server_url,
                PqcPublicKey::MlDsa65(pk_bytes),
                keys,
            )?);
            client.connect_and_authenticate().await?;
            run_stdio_proxy(client).await
        }
        Commands::Signer {
            manifest,
            keys_dir,
            http_bind,
            no_sockets,
        } => {
            let signer = build_signer_from_manifest(&manifest, &keys_dir, !no_sockets)?;
            let router = signer.build_http_router();
            let listener = tokio::net::TcpListener::bind(http_bind).await?;
            info!(addr = %http_bind, "governor signer listening");
            axum::serve(listener, router).await?;
            Ok(())
        }
        Commands::Keygen { id, keys_dir, alg } => {
            let backend = FileKeyBackend::new(&keys_dir)?;
            match alg {
                KeyAlg::MlDsa65 => {
                    let seed = MlDsa65Seed::generate()?;
                    let PqcPublicKey::MlDsa65(pk) = seed.public_key() else {
                        unreachable!()
                    };
                    backend.set_agent_key(&AgentId::new(&id), seed)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "id": id,
                            "alg": "ml-dsa-65",
                            "pubkey_hex": hex::encode(pk),
                            "keys_dir": keys_dir,
                        }))?
                    );
                }
                KeyAlg::SlhDsa => {
                    let seed = SlhDsaSeed::generate()?;
                    let PqcPublicKey::SlhDsa(pk) = seed.public_key() else {
                        unreachable!()
                    };
                    backend.set_human_root_key(&KeyId::new(&id), seed)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "id": id,
                            "alg": "slh-dsa-sha2-128s",
                            "pubkey_hex": hex::encode(pk),
                            "keys_dir": keys_dir,
                        }))?
                    );
                }
            }
            Ok(())
        }
        Commands::Verify { ledger, data_dir } => {
            let path = ledger.unwrap_or_else(|| data_dir.join("ledger.db"));
            let store = EventStore::open(&path)?;
            let engine = default_engine();
            let report = store.verify_ledger(&engine)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_runtime(
    engine: Arc<GovernorEngine>,
    data_dir: &Path,
    evidence_dir: Option<PathBuf>,
    evidence_base_url: Option<String>,
    escalation_webhook: Option<String>,
    sanction_webhook: Option<String>,
    handlers: &[String],
    scheduler_cfg: SchedulerConfig,
) -> McpResult<Arc<GovernorRuntime>> {
    let ledger_path = data_dir.join("ledger.db");
    let keys_dir = data_dir.join("keys");
    let store = Arc::new(EventStore::open(&ledger_path)?);
    let keys = FileKeyBackend::new(&keys_dir)?;
    let server_op = keys.get_server_operational_key()?;
    let server_cp = keys.get_server_checkpoint_key()?;

    let mut registry = HandlerRegistry::with_builtins(escalation_webhook, sanction_webhook);
    for spec in handlers {
        let (hid, url) = spec.split_once('=').ok_or_else(|| {
            McpError::Config(format!(
                "invalid --handler `{spec}` (expected `handler_id=https://...`)"
            ))
        })?;
        registry.register(hid.trim(), Arc::new(HttpWebhookHandler::new(url.trim())));
    }

    let evidence = EvidenceSource::from_options(evidence_dir, evidence_base_url)?;
    GovernorRuntime::open(
        engine,
        store,
        server_op,
        server_cp,
        Arc::new(registry),
        DispatcherConfig::default(),
        scheduler_cfg,
        evidence,
    )
}

fn build_signer_from_manifest(
    manifest_path: &Path,
    keys_dir: &Path,
    enable_sockets: bool,
) -> McpResult<Arc<MultiplexedSigner>> {
    let raw = fs::read_to_string(manifest_path)?;
    let manifest: ResearchManifest = serde_json::from_str(&raw)?;
    let pk_bytes = hex::decode(manifest.server_pubkey_hex.trim())
        .map_err(|e| McpError::Config(format!("invalid server_pubkey_hex in manifest: {e}")))?;

    let file_keys = FileKeyBackend::new(keys_dir)?;
    let pool = Arc::new(file_keys.load_agents_into_memory()?);
    let signer = MultiplexedSigner::new(
        manifest.server_url,
        PqcPublicKey::MlDsa65(pk_bytes),
        Arc::clone(&pool),
    );

    for entry in manifest.agents {
        let seed = pool.get_agent_key(&entry.agent_id)?;
        let sock = if enable_sockets {
            Some(entry.socket_path)
        } else {
            None
        };
        signer.register_agent(entry.agent_id, seed, Some(entry.bearer_token), sock)?;
    }
    Ok(signer)
}

async fn run_server(
    runtime: Arc<GovernorRuntime>,
    bind: SocketAddr,
    admin_bind: SocketAddr,
    admin_token: Option<String>,
) -> McpResult<()> {
    // Crash recovery: re-dispatch all remaining pending effects from replayed ledger!
    let recovered = runtime.spawn_pending_effect_recovery();
    if recovered > 0 {
        info!(recovered, "re-dispatched pending effects from crash recovery");
    }

    let _scheduler = runtime.spawn_scheduler();

    let agent_router = build_agent_router(Arc::clone(&runtime));
    let admin_router = build_admin_router(Arc::clone(&runtime), admin_token);

    let agent_listener = tokio::net::TcpListener::bind(bind).await?;
    let admin_listener = tokio::net::TcpListener::bind(admin_bind).await?;
    info!(agent_bind = %bind, admin_bind = %admin_bind, "governor serve started");

    tokio::try_join!(
        async { axum::serve(agent_listener, agent_router).await.map_err(McpError::Io) },
        async { axum::serve(admin_listener, admin_router).await.map_err(McpError::Io) },
    )?;
    Ok(())
}
