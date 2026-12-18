# Threat Model 01: Swarm & MCP Server on the Same Server

## Architecture & Trust Boundaries

All components run on one host: `governor up --with-signer` (or `governor serve` alongside `governor proxy` / `governor signer`) and the agent swarm (containers, microVMs, or local processes).

```text
+---------------------------------- Single Host ----------------------------------+
|                                                                                 |
|  [Agent Sandbox 1..N]  --(T1: stdio / per-agent .sock / loopback :8789)-->      |
|                        [Host Signer: governor proxy | governor signer]          |
|                                   |                                             |
|                          (T2: 127.0.0.1:8787)                                   |
|                                   v                                             |
|                        [MCP Server: governor serve] <--(T4: 127.0.0.1:8788)--   |
|                         |           |           |         [Admin / Operator]    |
|                         v           v           v                               |
|        (T3: FS)  .governor/keys/  ledger.db  --evidence-dir / webhooks          |
+---------------------------------------------------------------------------------+
```

- **T1 (Agent Sandbox <-> Host Signer):** Agent processes never see private keys, nonces, or raw `seq`. Identity is bound by `stdio` process spawn (`governor proxy`), per-agent Unix socket (`.governor/sockets/<agent_id>.sock`), or loopback HTTP bearer token (`127.0.0.1:8789/mcp`).
- **T2 (Host Signer <-> MCP Server):** Loopback HTTP (`127.0.0.1:8787`) with challenge-response session auth and `SignedCommand` envelopes.
- **T3 (Host Filesystem & Process Isolation):** `.governor/keys/` (`0700`/`0600`), `ledger.db` (`0600`), `research_manifest.json` (`0600`), `admin_token` (`0600`), `sockets/` (`0700`/`0600`).
- **T4 (Admin API & External I/O):** `127.0.0.1:8788` (Host-header allowlist + bearer token), confined `--evidence-dir` / `--evidence-base-url`, and outbound signed webhooks.

---

## Threat Analysis

| # | Threat | Impact | Current Codebase Controls | Gaps & Required Mitigations |
| --- | --- | --- | --- | --- |
| **1.1** | **Same-UID process access** (unsandboxed agent or sibling local process runs as the same OS user as `governor`) | Agent reads `.governor/keys/*`, `research_manifest.json`, `admin_token`, `ledger.db`, or connects to any peer `.sock` -> total impersonation & secret-ballot disclosure. | `0700`/`0600` DAC permissions on `keys/`, `sockets/`, `research_manifest.json`, `admin_token`, `ledger.db` (`keys.rs`, `signer.rs`, `store.rs`). | DAC does not isolate same-UID processes. Run `governor` under a dedicated service UID and run each agent in an isolated container/VM or distinct UID. |
| **1.2** | **Container / host escape** | Attacker gains `server_op`, `server_cp`, all agent keys, `ledger.db`, and (if not removed) `roots/` -> total forgery, silent ledger rewrite, and permanent governance capture. | None in-process (below process boundary). | Enforce strong container/VM isolation (rootless containers, seccomp, gVisor/Firecracker); move `.governor/keys/roots/` offline immediately after `init`; ship checkpoints to an external off-host witness. |
| **1.3** | **Socket directory over-mounting / peer impersonation** | Mounting `.governor/sockets/` instead of a single `<agent_id>.sock` lets one compromised container connect to every agent's socket and sign as any juror/worker. | `MultiplexedSigner` confines socket creation to `socket_dir` and sets `0700`/`0600` (`signer.rs:229-354`). | `signer.rs` does **not** verify `SO_PEERCRED` (UID/GID/PID) on `accept()`. Bind-mount only `/path/to/<agent_id>.sock` read-write into that specific agent's container. |
| **1.4** | **Shared network namespace exposes `:8788` / `:8789` / `:8787`** | Containers with `--network=host` can reach the admin API (secret ballots, `POST /admin/command`), signer HTTP oracle, or `/auth/challenge`. | Admin API auto-generates a `0600` random bearer token and enforces `Host` header allowlist (`main.rs:588-638`, `admin.rs:260-288`); signer HTTP requires per-agent bearer token and defaults to loopback (`main.rs:566-579`). | Never run agents in `--network=host`; never pass `--allow-unauthenticated-admin`; disable signer HTTP or rely solely on per-agent bind-mounted Unix sockets; keep `research_manifest.json` host-only (inject only one agent's token/socket). |
| **1.5** | **SQLite WAL/SHM sidecar permission window** | On a multi-user host with default umask (`0022`), `ledger.db-wal` / `-shm` may briefly inherit looser permissions than `0600`, leaking unredacted ballots/proposals. | `EventStore::open` sets `0600` on `ledger.db` and existing `-wal`/`-shm` (`store.rs:138-172`). | `init_workspace` creates `data_dir` with default umask (`config.rs:1189`) and `PRAGMA journal_mode = WAL` creates `-wal`/`-shm` *after* the `chmod` loop. Set `umask 0077` for `governor` and `chmod 0700 .governor`. |
| **1.6** | **Local DoS / noisy-neighbor starvation** | Compromised agent exhausts host CPU, RAM, FDs, or disk I/O, starving SQLite WAL fsyncs, PQC verification, or scheduler deadlines (`ProposalExpired`/`JurorReplaced`). | Per-socket cap `MAX_CONCURRENT_CONNS_PER_SOCKET = 32` (`signer.rs:39`), `MAX_PROXY_FRAME_BYTES = 2 MiB` (`proxy.rs:16`), `MAX_MCP_BODY_BYTES = 2 MiB` (`mcp.rs:655`), `spawn_blocking` for crypto/SQLite (`commit.rs`, `sessions.rs`). | Enforce cgroups CPU/memory/PID/IO quotas on agent containers; keep `governor` on reserved resources and a separate disk/volume if possible. |
| **1.7** | **Co-resident `--evidence-dir` tampering** | Agent with write access to `--evidence-dir` deletes or mutates evidence files referenced by an open proposal (blocking juror verification), or plants symlinks/FIFOs. | `open_confined_file_unix` walks segments with `openat(..., O_NOFOLLOW | O_NONBLOCK)` and checks `is_file()` + exact `BLAKE3`/`SHA-256` digest + `max_evidence_bytes` (`evidence.rs:328-480`). | Mount `--evidence-dir` strictly **read-only** for agents (or write-once content-addressed storage) so agents cannot cause availability DoS on pending evidence. |
| **1.8** | **Prompt injection via `gov_status` / `gov_fetch_evidence`** | Malicious proposer embeds instructions in proposal strings or evidence blobs to hijack a juror LLM's vote or cause `gov_escalate` spam. | All untrusted strings/evidence wrapped in `UntrustedText` / `<<<UNTRUSTED_DATA>>>` (`projection.rs`, `evidence.rs`); escalation rate-limited (`state.rs:593-605`). | Treat framing as defense-in-depth only; constrain juror LLM toolsets to governance tools only (no shell/filesystem access in jury sandboxes). |

---

## Key Operational Controls

1. **Process & UID separation:** Run `governor up --with-signer` under a dedicated OS user with `umask 0077` and `chmod 0700 .governor`. Never run agents under that UID.
2. **Transport least privilege:** Prefer per-agent Unix sockets bind-mounted one-to-one into isolated containers (no `--network=host`); if using `governor proxy`, ensure the LLM runs inside a sandbox that only sees the proxy's `stdio` pipe—not `--keys-dir`.
3. **Offline root keys & external witness:** Remove `.governor/keys/roots/` to offline storage immediately after `governor init`; periodically export `GET /admin/checkpoints` to an independent host/log.
4. **Live lifecycle wiring:** Prefer `governor up --with-signer` over standalone `governor signer` so `Expel` immediately closes sockets, drops tokens, and zeroizes RAM + disk keys, and `RotateAgentKey` reloads keys automatically (`main.rs:308-377`).
