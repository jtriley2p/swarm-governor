//! Single `governor` CLI binary shipping the Phase 2 MCP server, unified local PQC signer
//! (`proxy` / `signer`), bootstrapper (`init` / `up`), key generator (`keygen`), and
//! full linear hash-chain auditor verifier (`verify`).

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use governor_core::{AgentId, KeyId};
use governor_mcp::{
    AdminRouterConfig, DispatcherConfig, EcdsaP384Seed, EventStore, EvidenceSource, FileKeyBackend,
    GovernorEngine, GovernorRuntime, HandlerRegistry, HttpWebhookHandler, KeyBackend, McpError,
    McpResult, MlDsa65Seed, MultiplexedSigner, ResearchManifest, SchedulerConfig, SigningClient,
    SigningKeySeed, SlhDsaSeed, build_admin_router_with_config, build_agent_router,
    default_constitution_template, default_engine, init_workspace, parse_server_pubkey,
    public_key_from_alg_and_bytes, run_stdio_proxy, unix_now_secs,
};
use tracing::{info, warn};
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
    #[value(name = "ecdsa-p384")]
    EcdsaP384,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KeyRole {
    Agent,
    Root,
}

/// Shared runtime & HTTP binding options for `governor up` and `governor serve`.
#[derive(Debug, Args)]
struct ServeArgs {
    #[arg(long, default_value = ".governor")]
    data_dir: PathBuf,
    #[arg(long, default_value = "127.0.0.1:8787")]
    bind: SocketAddr,
    #[arg(long, default_value = "127.0.0.1:8788")]
    admin_bind: SocketAddr,
    #[arg(long, env = "GOVERNOR_ADMIN_TOKEN")]
    admin_token: Option<String>,
    /// Allowed CORS origin(s) for admin API (repeatable or comma-separated, e.g. `http://localhost:5173`).
    #[arg(long = "admin-cors-origin")]
    admin_cors_origins: Vec<String>,
    /// Optional path to built web UI directory (`web/dist`) served directly from the admin server.
    #[arg(long)]
    ui_dir: Option<PathBuf>,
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
        #[command(flatten)]
        serve: ServeArgs,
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
        #[command(flatten)]
        serve: ServeArgs,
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

    /// Generate a host-side keypair (`ml-dsa-65`, `slh-dsa`, or `ecdsa-p384`).
    Keygen {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = ".governor/keys")]
        keys_dir: PathBuf,
        #[arg(long, value_enum, default_value_t = KeyAlg::MlDsa65)]
        alg: KeyAlg,
        /// Target key role (`agent` or `root`); defaults to `root` for `slh-dsa` and `agent` otherwise.
        #[arg(long, value_enum)]
        role: Option<KeyRole>,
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
            serve,
            with_signer,
            signer_http_bind,
            no_sockets,
        } => {
            validate_admin_bind(serve.admin_bind, serve.admin_token.as_deref())?;
            let engine = default_engine();
            if !serve.data_dir.join("ledger.db").exists() {
                let server_url = format!("http://{}", serve.bind);
                let signer_http_url = format!("http://{signer_http_bind}");
                let summary = init_workspace(
                    &constitution,
                    &serve.data_dir,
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
            } else {
                warn!(
                    constitution = %constitution.display(),
                    data_dir = %serve.data_dir.display(),
                    "existing ledger.db found; booting from persisted Genesis #0 and ignoring --constitution"
                );
            }
            let runtime = build_runtime(engine, &serve, SchedulerConfig::default())?;

            if with_signer {
                let manifest_path = serve.data_dir.join("research_manifest.json");
                let keys_dir = serve.data_dir.join("keys");
                let initial_state = runtime.state_snapshot();
                let signer = build_signer_from_manifest(
                    &manifest_path,
                    &keys_dir,
                    !no_sockets,
                    Some(&initial_state),
                )?;
                // Wire in-process lifecycle broadcast for immediate Expel zeroization and KeyRotated reload.
                let mut rx = runtime.subscribe_lifecycle();
                let signer_watch = Arc::clone(&signer);
                let runtime_watch = Arc::clone(&runtime);
                let keys_dir_watch = keys_dir.clone();
                tokio::spawn(async move {
                    loop {
                        match rx.recv().await {
                            Ok(governor_mcp::AgentLifecycleNotice::Expelled {
                                agent_id, ..
                            }) => {
                                let _ = signer_watch.revoke_and_zeroize_agent(&agent_id);
                            }
                            Ok(governor_mcp::AgentLifecycleNotice::KeyRotated {
                                agent_id, ..
                            }) => {
                                match FileKeyBackend::new(&keys_dir_watch)
                                    .and_then(|fk| fk.get_agent_key(&agent_id))
                                {
                                    Ok(new_seed) => {
                                        if let Err(e) =
                                            signer_watch.rotate_agent_key(&agent_id, new_seed).await
                                        {
                                            warn!(agent_id = %agent_id, error = %e, "signer key rotation re-handshake failed");
                                        }
                                    }
                                    Err(e) => {
                                        warn!(agent_id = %agent_id, error = %e, "failed reloading rotated agent key from disk");
                                    }
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                warn!(skipped, "lifecycle watcher lagged; reconciling expelled agents against live state");
                                let snap = runtime_watch.state_snapshot();
                                for (aid, node) in &snap.org_graph.agents {
                                    if node.status.is_expelled() {
                                        let _ = signer_watch.revoke_and_zeroize_agent(aid);
                                    }
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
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

            let admin_cfg = AdminRouterConfig {
                admin_token: serve.admin_token,
                cors_origins: serve.admin_cors_origins,
                ui_dir: serve.ui_dir,
            };
            run_server(runtime, serve.bind, serve.admin_bind, admin_cfg).await
        }
        Commands::Serve {
            serve,
            checkpoint_every,
            checkpoint_interval_secs,
        } => {
            validate_admin_bind(serve.admin_bind, serve.admin_token.as_deref())?;
            let scheduler_cfg = SchedulerConfig {
                checkpoint_every_n_events: checkpoint_every,
                checkpoint_interval_secs,
                tick_interval: Duration::from_secs(1),
            };
            let runtime = build_runtime(default_engine(), &serve, scheduler_cfg)?;
            let admin_cfg = AdminRouterConfig {
                admin_token: serve.admin_token,
                cors_origins: serve.admin_cors_origins,
                ui_dir: serve.ui_dir,
            };
            run_server(runtime, serve.bind, serve.admin_bind, admin_cfg).await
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
            let server_pubkey = parse_server_pubkey(&pk_hex)?;
            let keys = Arc::new(FileKeyBackend::new(keys_dir)?);
            let client = Arc::new(SigningClient::new(
                AgentId::new(agent),
                server_url,
                server_pubkey,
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
            let signer = build_signer_from_manifest(&manifest, &keys_dir, !no_sockets, None)?;
            let router = signer.build_http_router();
            let listener = tokio::net::TcpListener::bind(http_bind).await?;
            info!(addr = %http_bind, "governor signer listening");
            axum::serve(listener, router).await?;
            Ok(())
        }
        Commands::Keygen {
            id,
            keys_dir,
            alg,
            role,
        } => {
            let backend = FileKeyBackend::new(&keys_dir)?;
            let role = role.unwrap_or(match alg {
                KeyAlg::SlhDsa => KeyRole::Root,
                KeyAlg::MlDsa65 | KeyAlg::EcdsaP384 => KeyRole::Agent,
            });
            let seed: SigningKeySeed = match alg {
                KeyAlg::MlDsa65 => MlDsa65Seed::generate()?.into(),
                KeyAlg::SlhDsa => SlhDsaSeed::generate()?.into(),
                KeyAlg::EcdsaP384 => EcdsaP384Seed::generate()?.into(),
            };
            let pk = seed.public_key();
            let alg_name = seed.alg_name();
            match role {
                KeyRole::Agent => backend.set_agent_key(&AgentId::new(&id), seed)?,
                KeyRole::Root => backend.set_human_root_key(&KeyId::new(&id), seed)?,
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "id": id,
                    "alg": alg_name,
                    "role": match role { KeyRole::Agent => "agent", KeyRole::Root => "root" },
                    "pubkey_hex": hex::encode(pk.as_bytes()),
                    "tagged_pubkey": format!("{alg_name}:{}", hex::encode(pk.as_bytes())),
                    "keys_dir": keys_dir,
                }))?
            );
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

fn validate_admin_bind(admin_bind: SocketAddr, admin_token: Option<&str>) -> McpResult<()> {
    let has_token = admin_token.is_some_and(|t| !t.trim().is_empty());
    if !admin_bind.ip().is_loopback() && !has_token {
        return Err(McpError::Config(format!(
            "refusing to bind admin API on non-loopback address `{admin_bind}` without `--admin-token` / `GOVERNOR_ADMIN_TOKEN`"
        )));
    }
    if !has_token {
        warn!(
            admin_bind = %admin_bind,
            "admin API running without bearer token on loopback; set `--admin-token` for authenticated admin access"
        );
    }
    Ok(())
}

fn build_runtime(
    engine: Arc<GovernorEngine>,
    args: &ServeArgs,
    scheduler_cfg: SchedulerConfig,
) -> McpResult<Arc<GovernorRuntime>> {
    let store = Arc::new(EventStore::open(args.data_dir.join("ledger.db"))?);
    let keys = FileKeyBackend::new(args.data_dir.join("keys"))?;
    let server_op = keys.get_server_operational_key()?;
    let server_cp = keys.get_server_checkpoint_key()?;

    let mut registry = HandlerRegistry::with_builtins(
        args.escalation_webhook.clone(),
        args.sanction_webhook.clone(),
    );
    for spec in &args.handlers {
        let (hid, url) = spec.split_once('=').ok_or_else(|| {
            McpError::Config(format!(
                "invalid --handler `{spec}` (expected `handler_id=https://...`)"
            ))
        })?;
        registry.register(hid.trim(), Arc::new(HttpWebhookHandler::new(url.trim())));
    }

    let evidence =
        EvidenceSource::from_options(args.evidence_dir.clone(), args.evidence_base_url.clone())?;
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
    live_state: Option<&governor_core::State>,
) -> McpResult<Arc<MultiplexedSigner>> {
    let raw = fs::read_to_string(manifest_path)?;
    let manifest: ResearchManifest = serde_json::from_str(&raw)?;
    let pk_bytes = hex::decode(manifest.server_pubkey_hex.trim())
        .map_err(|e| McpError::Config(format!("invalid server_pubkey_hex in manifest: {e}")))?;
    let server_pubkey = public_key_from_alg_and_bytes(&manifest.server_pubkey_alg, pk_bytes)?;

    let file_keys = FileKeyBackend::new(keys_dir)?;
    let pool = Arc::new(governor_mcp::InMemoryKeyBackend::new());
    let signer = MultiplexedSigner::new(manifest.server_url, server_pubkey, Arc::clone(&pool));

    for entry in manifest.agents {
        if let Some(st) = live_state
            && st
                .org_graph
                .agents
                .get(&entry.agent_id)
                .is_some_and(|n| n.status.is_expelled())
        {
            info!(agent_id = %entry.agent_id, "skipping already-expelled agent in signer startup");
            continue;
        }
        let seed = file_keys.get_agent_key(&entry.agent_id)?;
        let sock = enable_sockets.then_some(entry.socket_path);
        signer.register_agent(entry.agent_id, seed, Some(entry.bearer_token), sock)?;
    }
    Ok(signer)
}

async fn run_server(
    runtime: Arc<GovernorRuntime>,
    bind: SocketAddr,
    admin_bind: SocketAddr,
    admin_cfg: AdminRouterConfig,
) -> McpResult<()> {
    validate_admin_bind(admin_bind, admin_cfg.admin_token.as_deref())?;

    // Crash recovery: re-dispatch all remaining pending effects from replayed ledger.
    let recovered = runtime.spawn_pending_effect_recovery();
    if recovered > 0 {
        info!(recovered, "re-dispatched pending effects from crash recovery");
    }

    let _scheduler = runtime.spawn_scheduler();

    let ui_dir_log = admin_cfg.ui_dir.as_ref().map(|p| p.display().to_string());
    let agent_router = build_agent_router(Arc::clone(&runtime));
    let admin_router = build_admin_router_with_config(Arc::clone(&runtime), admin_cfg);

    let agent_listener = tokio::net::TcpListener::bind(bind).await?;
    let admin_listener = tokio::net::TcpListener::bind(admin_bind).await?;
    info!(
        agent_bind = %bind,
        admin_bind = %admin_bind,
        ui_dir = ?ui_dir_log,
        "governor serve started"
    );

    tokio::try_join!(
        async { axum::serve(agent_listener, agent_router).await.map_err(McpError::Io) },
        async { axum::serve(admin_listener, admin_router).await.map_err(McpError::Io) },
    )?;
    Ok(())
}
