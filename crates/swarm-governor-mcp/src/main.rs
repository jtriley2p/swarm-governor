//! Single `governor` CLI binary shipping the Phase 2 MCP server, unified local PQC signer
//! (`proxy` / `signer`), bootstrapper (`init` / `up`), key generator (`keygen`), and
//! full linear hash-chain auditor verifier (`verify`).

use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use swarm_governor_mcp::config::{check_with_explanation, expand_constitution};

use clap::{Args, Parser, Subcommand, ValueEnum};
use swarm_governor_core::{AgentId, KeyId};
use swarm_governor_mcp::{
    AdminRouterConfig, DEFAULT_MAX_CONCURRENT_DISPATCHES, DispatcherConfig, EcdsaP384Seed,
    EventStore, EvidenceSource, FileKeyBackend, GovernorEngine, GovernorRuntime, HandlerRegistry,
    HttpWebhookHandler, KeyBackend, McpError, McpResult, MlDsa65Seed, MultiplexedSigner,
    ResearchManifest, SchedulerConfig, SigningClient, SigningKeySeed, SlhDsaSeed,
    build_admin_router_with_config, build_agent_router, default_constitution_template,
    default_engine, init_workspace, parse_server_pubkey, public_key_from_alg_and_bytes,
    random_bytes, run_stdio_proxy, unix_now_secs, validate_webhook_url, write_atomic_restricted,
};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Parser)]
#[command(
    name = "governor",
    version,
    about = "Swarm Governor — post-quantum MCP governance server, local signer, and ledger verifier"
)]
struct Cli {
    /// Log output format written to stderr (`text` or `json`).
    #[arg(long, global = true, value_enum, env = "GOVERNOR_LOG_FORMAT", default_value_t = LogFormat::Text)]
    log_format: LogFormat,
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
    /// Explicitly opt in to running the loopback admin API without a bearer token
    /// (by default a random bearer token is auto-generated if `--admin-token` is omitted).
    #[arg(long, default_value_t = false)]
    allow_unauthenticated_admin: bool,
    /// Allowed CORS origin(s) for admin API (repeatable or comma-separated, e.g. `http://localhost:5173`; `*` is rejected).
    #[arg(long = "admin-cors-origin")]
    admin_cors_origins: Vec<String>,
    /// Additional allowed `Host` header hostnames for the admin API beyond loopback defaults.
    #[arg(long = "admin-allowed-host")]
    admin_allowed_hosts: Vec<String>,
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
    /// Maximum concurrent outbound webhook dispatches (`>= 1`).
    #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_DISPATCHES)]
    max_concurrent_dispatches: usize,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate a constitution without minting keys or opening a workspace.
    Check {
        path: PathBuf,
        /// Explain one concrete action at genesis.
        #[arg(long, value_name = "ACTION")]
        explain: Option<String>,
    },
    /// Emit a validated concrete constitution as YAML.
    Expand { path: PathBuf },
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
        /// Explicitly allow binding the plaintext signer HTTP oracle to a non-loopback address.
        #[arg(long, default_value_t = false)]
        allow_non_loopback_signer_http: bool,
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
        /// Explicitly allow binding the plaintext signer HTTP oracle to a non-loopback address.
        #[arg(long, default_value_t = false)]
        allow_non_loopback_signer_http: bool,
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

    /// Create a consistent online single-file SQLite backup snapshot (`VACUUM INTO`).
    Backup {
        #[arg(long)]
        ledger: Option<PathBuf>,
        #[arg(long, default_value = ".governor")]
        data_dir: PathBuf,
        /// Destination file path for the consistent backup snapshot (must not already exist).
        #[arg(long)]
        out: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match cli.log_format {
        LogFormat::Text => {
            tracing_subscriber::fmt()
                .with_env_filter(env_filter)
                .with_writer(std::io::stderr)
                .init();
        }
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .json()
                .with_env_filter(env_filter)
                .with_writer(std::io::stderr)
                .init();
        }
    }

    if let Err(e) = run(cli).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> McpResult<()> {
    match cli.command {
        Commands::Check { path, explain } => {
            let report = check_with_explanation(&path, &default_engine(), explain.as_deref())?;
            std::io::stdout().lock().write_all(report.as_bytes())?;
            Ok(())
        }
        Commands::Expand { path } => {
            let yaml = expand_constitution(&path, &default_engine())?;
            std::io::stdout().lock().write_all(yaml.as_bytes())?;
            Ok(())
        }
        Commands::Init {
            constitution,
            write_template,
            data_dir,
            server_url,
            signer_http_url,
        } => {
            if let Some(tpl_path) = write_template {
                fs::write(&tpl_path, default_constitution_template())?;
                println!(
                    "Wrote starter constitution template to {}",
                    tpl_path.display()
                );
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
            allow_non_loopback_signer_http,
            no_sockets,
        } => {
            validate_admin_cors_origins(&serve.admin_cors_origins)?;
            if with_signer {
                validate_signer_bind(signer_http_bind, allow_non_loopback_signer_http)?;
            }
            let admin_token_plan = plan_admin_token(
                serve.admin_bind,
                serve.admin_token.as_deref(),
                serve.allow_unauthenticated_admin,
                &serve.data_dir,
            )?;
            let engine = default_engine();
            if !serve.data_dir.join("ledger.db").exists() {
                let server_url = routable_http_url(serve.bind);
                let signer_http_url = routable_http_url(signer_http_bind);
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

            let mut allowed_hosts = serve.admin_allowed_hosts;
            if !serve.admin_bind.ip().is_loopback() && !serve.admin_bind.ip().is_unspecified() {
                allowed_hosts.push(serve.admin_bind.ip().to_string());
            }
            let admin_cfg = AdminRouterConfig {
                admin_token: admin_token_plan.token.clone(),
                cors_origins: serve.admin_cors_origins,
                ui_dir: serve.ui_dir,
                allowed_hosts,
            };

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
                // Wire in-process lifecycle broadcast for immediate Expel zeroization (RAM + disk)
                // and KeyRotated reload (including full reconciliation on broadcast lag).
                let mut rx = runtime.subscribe_lifecycle();
                let signer_watch = Arc::clone(&signer);
                let runtime_watch = Arc::clone(&runtime);
                let keys_dir_watch = keys_dir.clone();
                tokio::spawn(async move {
                    loop {
                        match rx.recv().await {
                            Ok(swarm_governor_mcp::AgentLifecycleNotice::Expelled {
                                agent_id,
                                ..
                            }) => {
                                let _ = signer_watch.revoke_and_zeroize_agent(&agent_id);
                            }
                            Ok(swarm_governor_mcp::AgentLifecycleNotice::KeyRotated {
                                agent_id,
                                ..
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
                                warn!(
                                    skipped,
                                    "lifecycle watcher lagged; reconciling expelled and rotated agents against live state"
                                );
                                let snap = runtime_watch.state_snapshot();
                                for (aid, node) in &snap.org_graph.agents {
                                    if node.status.is_expelled() {
                                        let _ = signer_watch.revoke_and_zeroize_agent(aid);
                                    } else if let Some(current_pk) =
                                        signer_watch.registered_agent_pubkey(aid)
                                        && current_pk != node.pubkey
                                    {
                                        match FileKeyBackend::new(&keys_dir_watch)
                                            .and_then(|fk| fk.get_agent_key(aid))
                                        {
                                            Ok(new_seed)
                                                if new_seed.public_key() == node.pubkey =>
                                            {
                                                if let Err(e) = signer_watch
                                                    .rotate_agent_key(aid, new_seed)
                                                    .await
                                                {
                                                    warn!(agent_id = %aid, error = %e, "lag reconciliation key rotation failed");
                                                }
                                            }
                                            Ok(_) => {
                                                warn!(agent_id = %aid, "on-disk key does not yet match rotated ledger pubkey during lag reconciliation");
                                            }
                                            Err(e) => {
                                                warn!(agent_id = %aid, error = %e, "failed reloading rotated key during lag reconciliation");
                                            }
                                        }
                                    }
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                });
                let signer_router = signer.clone().build_http_router();
                let signer_listener = tokio::net::TcpListener::bind(signer_http_bind).await?;
                info!(addr = %signer_http_bind, "multiplexed signer HTTP listening");
                let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                let signal_tx = shutdown_tx.clone();
                tokio::spawn(async move {
                    shutdown_signal().await;
                    let _ = signal_tx.send(true);
                });
                let mut signer_shutdown = shutdown_rx.clone();
                let res = tokio::try_join!(
                    run_server(
                        runtime,
                        serve.bind,
                        serve.admin_bind,
                        admin_cfg,
                        serve.allow_unauthenticated_admin,
                        admin_token_plan.ephemeral_persist_path,
                        shutdown_rx,
                    ),
                    async {
                        axum::serve(signer_listener, signer_router)
                            .with_graceful_shutdown(async move {
                                wait_for_shutdown(&mut signer_shutdown).await;
                            })
                            .await
                            .map_err(McpError::Io)
                    }
                );
                let _ = shutdown_tx.send(true);
                signer.shutdown_all();
                res?;
                Ok(())
            } else {
                let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                let signal_tx = shutdown_tx.clone();
                tokio::spawn(async move {
                    shutdown_signal().await;
                    let _ = signal_tx.send(true);
                });
                run_server(
                    runtime,
                    serve.bind,
                    serve.admin_bind,
                    admin_cfg,
                    serve.allow_unauthenticated_admin,
                    admin_token_plan.ephemeral_persist_path,
                    shutdown_rx,
                )
                .await
            }
        }
        Commands::Serve {
            serve,
            checkpoint_every,
            checkpoint_interval_secs,
        } => {
            validate_admin_cors_origins(&serve.admin_cors_origins)?;
            let admin_token_plan = plan_admin_token(
                serve.admin_bind,
                serve.admin_token.as_deref(),
                serve.allow_unauthenticated_admin,
                &serve.data_dir,
            )?;
            let scheduler_cfg = SchedulerConfig {
                checkpoint_every_n_events: checkpoint_every,
                checkpoint_interval_secs,
                tick_interval: Duration::from_secs(1),
            };
            let runtime = build_runtime(default_engine(), &serve, scheduler_cfg)?;
            let mut allowed_hosts = serve.admin_allowed_hosts;
            if !serve.admin_bind.ip().is_loopback() && !serve.admin_bind.ip().is_unspecified() {
                allowed_hosts.push(serve.admin_bind.ip().to_string());
            }
            let admin_cfg = AdminRouterConfig {
                admin_token: admin_token_plan.token,
                cors_origins: serve.admin_cors_origins,
                ui_dir: serve.ui_dir,
                allowed_hosts,
            };
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            tokio::spawn(async move {
                shutdown_signal().await;
                let _ = shutdown_tx.send(true);
            });
            run_server(
                runtime,
                serve.bind,
                serve.admin_bind,
                admin_cfg,
                serve.allow_unauthenticated_admin,
                admin_token_plan.ephemeral_persist_path,
                shutdown_rx,
            )
            .await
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
            allow_non_loopback_signer_http,
            no_sockets,
        } => {
            validate_signer_bind(http_bind, allow_non_loopback_signer_http)?;
            let signer = build_signer_from_manifest(&manifest, &keys_dir, !no_sockets, None)?;
            let router = signer.clone().build_http_router();
            let listener = tokio::net::TcpListener::bind(http_bind).await?;
            info!(addr = %http_bind, "governor signer listening");
            let serve_res = axum::serve(listener, router)
                .with_graceful_shutdown(shutdown_signal())
                .await;
            signer.shutdown_all();
            serve_res?;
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
            let store = EventStore::open_read_only(&path)?;
            let engine = default_engine();
            let report = store.verify_ledger(&engine)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Commands::Backup {
            ledger,
            data_dir,
            out,
        } => {
            let path = ledger.unwrap_or_else(|| data_dir.join("ledger.db"));
            let store = EventStore::open_read_only(&path)?;
            store.backup_to(&out)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "source": path,
                    "backup": out,
                    "status": "ok",
                }))?
            );
            Ok(())
        }
    }
}

fn routable_http_url(bind: SocketAddr) -> String {
    let ip = bind.ip();
    let port = bind.port();
    if ip.is_unspecified() {
        if ip.is_ipv6() {
            format!("http://[::1]:{port}")
        } else {
            format!("http://127.0.0.1:{port}")
        }
    } else if ip.is_ipv6() {
        format!("http://[{ip}]:{port}")
    } else {
        format!("http://{ip}:{port}")
    }
}

fn validate_admin_cors_origins(origins: &[String]) -> McpResult<()> {
    for entry in origins {
        for part in entry.split(',') {
            let trimmed = part.trim().trim_end_matches('/');
            if trimmed == "*" {
                return Err(McpError::Config(
                    "wildcard `*` is forbidden in `--admin-cors-origin`; specify explicit origins"
                        .into(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_signer_bind(bind: SocketAddr, allow_non_loopback: bool) -> McpResult<()> {
    if !bind.ip().is_loopback() && !allow_non_loopback {
        return Err(McpError::Config(format!(
            "refusing to bind plaintext signer HTTP oracle on non-loopback address `{bind}` without `--allow-non-loopback-signer-http`"
        )));
    }
    if !bind.ip().is_loopback() {
        warn!(
            signer_http_bind = %bind,
            "plaintext signer HTTP oracle bound to non-loopback address via explicit opt-in"
        );
    }
    Ok(())
}

struct AdminTokenPlan {
    token: Option<String>,
    /// Populated only when an auto-generated ephemeral token should be persisted to disk
    /// AFTER workspace validation and listener binding succeed.
    ephemeral_persist_path: Option<PathBuf>,
}

fn plan_admin_token(
    admin_bind: SocketAddr,
    admin_token: Option<&str>,
    allow_unauthenticated: bool,
    data_dir: &Path,
) -> McpResult<AdminTokenPlan> {
    if let Some(tok) = admin_token.map(str::trim).filter(|t| !t.is_empty()) {
        return Ok(AdminTokenPlan {
            token: Some(tok.to_owned()),
            ephemeral_persist_path: None,
        });
    }
    if !admin_bind.ip().is_loopback() {
        return Err(McpError::Config(format!(
            "refusing to bind admin API on non-loopback address `{admin_bind}` without `--admin-token` / `GOVERNOR_ADMIN_TOKEN`"
        )));
    }
    if allow_unauthenticated {
        warn!(
            admin_bind = %admin_bind,
            "admin API running without bearer token on loopback via `--allow-unauthenticated-admin`"
        );
        return Ok(AdminTokenPlan {
            token: None,
            ephemeral_persist_path: None,
        });
    }
    let generated = Zeroizing::new(hex::encode(random_bytes::<32>()?));
    Ok(AdminTokenPlan {
        token: Some(generated.as_str().to_owned()),
        ephemeral_persist_path: Some(data_dir.join("admin_token")),
    })
}

fn persist_ephemeral_admin_token(
    admin_bind: SocketAddr,
    token_path: &Path,
    token: &str,
) -> McpResult<()> {
    if let Some(parent) = token_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let token_file_body = Zeroizing::new(format!("{token}\n"));
    write_atomic_restricted(token_path, token_file_body.as_bytes(), false)?;
    warn!(
        admin_bind = %admin_bind,
        admin_token_file = %token_path.display(),
        "no `--admin-token` supplied; wrote auto-generated ephemeral admin bearer token to restricted 0600 file (pass `--allow-unauthenticated-admin` on loopback to disable)"
    );
    Ok(())
}

fn validate_admin_bind(
    admin_bind: SocketAddr,
    admin_token: Option<&str>,
    allow_unauthenticated: bool,
) -> McpResult<()> {
    let has_token = admin_token.is_some_and(|t| !t.trim().is_empty());
    if !admin_bind.ip().is_loopback() && !has_token {
        return Err(McpError::Config(format!(
            "refusing to bind admin API on non-loopback address `{admin_bind}` without `--admin-token` / `GOVERNOR_ADMIN_TOKEN`"
        )));
    }
    if !has_token && !allow_unauthenticated {
        return Err(McpError::Config(
            "admin API requires a bearer token unless `--allow-unauthenticated-admin` is explicitly set on loopback".into(),
        ));
    }
    Ok(())
}

fn build_runtime(
    engine: Arc<GovernorEngine>,
    args: &ServeArgs,
    scheduler_cfg: SchedulerConfig,
) -> McpResult<Arc<GovernorRuntime>> {
    if let Some(ref url) = args.escalation_webhook {
        validate_webhook_url(url).map_err(McpError::Config)?;
    }
    if let Some(ref url) = args.sanction_webhook {
        validate_webhook_url(url).map_err(McpError::Config)?;
    }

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
        let trimmed_url = url.trim();
        validate_webhook_url(trimmed_url).map_err(McpError::Config)?;
        registry.register(hid.trim(), Arc::new(HttpWebhookHandler::new(trimmed_url)));
    }

    let evidence =
        EvidenceSource::from_options(args.evidence_dir.clone(), args.evidence_base_url.clone())?;
    GovernorRuntime::open(
        engine,
        store,
        server_op,
        server_cp,
        Arc::new(registry),
        DispatcherConfig {
            max_concurrent_dispatches: args.max_concurrent_dispatches.max(1),
            ..DispatcherConfig::default()
        },
        scheduler_cfg,
        evidence,
    )
}

fn build_signer_from_manifest(
    manifest_path: &Path,
    keys_dir: &Path,
    enable_sockets: bool,
    live_state: Option<&swarm_governor_core::State>,
) -> McpResult<Arc<MultiplexedSigner>> {
    let raw = Zeroizing::new(fs::read_to_string(manifest_path)?);
    let manifest: ResearchManifest = serde_json::from_str(&raw)?;
    let pk_bytes = hex::decode(manifest.server_pubkey_hex.trim())
        .map_err(|e| McpError::Config(format!("invalid server_pubkey_hex in manifest: {e}")))?;
    let server_pubkey = public_key_from_alg_and_bytes(&manifest.server_pubkey_alg, pk_bytes)?;

    let file_keys = FileKeyBackend::new(keys_dir)?;
    let pool = Arc::new(swarm_governor_mcp::InMemoryKeyBackend::new());
    let signer = MultiplexedSigner::new(manifest.server_url, server_pubkey, Arc::clone(&pool));
    signer.set_on_disk_keys_dir(keys_dir.to_path_buf());
    if let Some(manifest_dir) = manifest_path.parent() {
        let base_dir = if manifest_dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            manifest_dir
        };
        signer.set_socket_dir(base_dir.join("sockets"));
    }

    for mut entry in manifest.agents {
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
        let sock = enable_sockets.then(|| entry.socket_path.clone());
        let bearer = std::mem::take(&mut entry.bearer_token);
        signer.register_agent(entry.agent_id.clone(), seed, Some(bearer), sock)?;
    }
    Ok(signer)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            info!("received SIGINT; initiating graceful shutdown");
        }
        _ = terminate => {
            info!("received SIGTERM; initiating graceful shutdown");
        }
    }
}

async fn wait_for_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

async fn run_server(
    runtime: Arc<GovernorRuntime>,
    bind: SocketAddr,
    admin_bind: SocketAddr,
    admin_cfg: AdminRouterConfig,
    allow_unauthenticated_admin: bool,
    ephemeral_admin_token_path: Option<PathBuf>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> McpResult<()> {
    validate_admin_bind(
        admin_bind,
        admin_cfg.admin_token.as_deref(),
        allow_unauthenticated_admin,
    )?;

    let ui_dir_log = admin_cfg.ui_dir.as_ref().map(|p| p.display().to_string());
    let ephemeral_token_to_write = ephemeral_admin_token_path.zip(
        admin_cfg
            .admin_token
            .as_ref()
            .map(|t| Zeroizing::new(t.clone())),
    );
    let agent_router = build_agent_router(Arc::clone(&runtime));
    let admin_router = build_admin_router_with_config(Arc::clone(&runtime), admin_cfg);

    let agent_listener = tokio::net::TcpListener::bind(bind).await?;
    let admin_listener = tokio::net::TcpListener::bind(admin_bind).await?;

    // Persist auto-generated ephemeral admin token ONLY after runtime initialization and both
    // TCP binds succeed, so a failed startup (e.g., EADDRINUSE) never clobbers a live server's token.
    if let Some((token_path, token)) = ephemeral_token_to_write {
        persist_ephemeral_admin_token(admin_bind, &token_path, token.as_str())?;
    }

    // Crash recovery: re-dispatch all remaining pending effects from replayed ledger.
    let recovered = runtime.spawn_pending_effect_recovery();
    if recovered > 0 {
        info!(
            recovered,
            "re-dispatched pending effects from crash recovery"
        );
    }

    let scheduler_handle = runtime.spawn_scheduler_with_shutdown(shutdown_rx.clone());

    info!(
        agent_bind = %bind,
        admin_bind = %admin_bind,
        ui_dir = ?ui_dir_log,
        "governor serve started"
    );

    let mut agent_shutdown = shutdown_rx.clone();
    let mut admin_shutdown = shutdown_rx;

    let serve_res = tokio::try_join!(
        async {
            axum::serve(
                agent_listener,
                agent_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                wait_for_shutdown(&mut agent_shutdown).await;
            })
            .await
            .map_err(McpError::Io)
        },
        async {
            axum::serve(admin_listener, admin_router)
                .with_graceful_shutdown(async move {
                    wait_for_shutdown(&mut admin_shutdown).await;
                })
                .await
                .map_err(McpError::Io)
        },
    );

    let _ = scheduler_handle.await;
    if let Err(e) = runtime.store().checkpoint_wal() {
        warn!(error = %e, "SQLite WAL checkpoint during shutdown failed");
    }
    serve_res?;
    Ok(())
}
