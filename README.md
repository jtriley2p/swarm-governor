# Swarm Governor MCP Server

<p align="center">
  <a href="figures/topology.png"><img src="figures/topology.png" width="49%" alt="Swarm topology showing group membership, authority, and isolation links"></a>
  <a href="figures/audit-vote.png"><img src="figures/audit-vote.png" width="49%" alt="Audit ledger with vote #1291 selected, showing the reviewer, proposal, and reason for approval"></a>
</p>

`governor` (`crates/swarm-governor-mcp`) is an authenticated MCP governance server, local signing proxy/daemon, persistent SQLite ledger, and offline auditor supporting post-quantum signatures (`ML-DSA-65` / `SLH-DSA`) and lightweight `ECDSA P-384` (`secp384r1` + SHA-384).

**Security model:** Agents never see private keys, nonces, or raw ledger sequence/checkpoint metadata (`seq`, `covers_seq`, `resolved_seq`; note `proposal_id` is derived as `prop-<seq>`). Every agent connects through a host-side signer (`governor proxy` or `governor signer`) that binds the agent's identity at the transport boundary, authenticates via cryptographic challenge-response, signs mutations (`gov_propose`, `gov_vote`, `gov_escalate`), and verifies server checkpoints locally.

## Quickstart

### Build
```bash
cargo build --release -p swarm-governor-mcp
# Binary: target/release/governor
```

### Initialize and start in one command
```bash
# Generate a starter v2 constitution
governor init --write-template constitution.yaml

# Initialize .governor/ (if needed) and boot the server
governor up --constitution constitution.yaml
```

On first run, `governor` compiles `constitution.yaml`, auto-mints any missing keypairs for the configured `signature_suite`, signs Genesis `#0`, and writes `.governor/`:
- `ledger.db` — append-only SQLite WAL event log
- `keys/` — host-side signing key material (`ML-DSA-65`/`SLH-DSA` by default, or `ECDSA P-384` with `signature_suite: ecdsa-p384`)
- `server_pubkey.hex` — pinned server operational public key (`<hex>` for `ML-DSA-65`, or `<alg>:<hex>` for other schemes)
- `mcp.json` — ready-to-paste `stdio` MCP client config (one entry per agent)
- `research_manifest.json` — `0600`-restricted per-agent Unix socket paths and bearer tokens for `governor signer`

To initialize without starting the server, use `governor init --constitution constitution.yaml` and later run `governor serve --data-dir .governor`.

## System Architecture

![Swarm Governor System Architecture](doc/architecture.svg)

Swarm Governor splits untrusted agent execution, host-side signing, runtime I/O, and deterministic governance state into explicit trust boundaries:

- **Host signing boundary (`governor proxy` / `governor signer`):** LLM agents sit outside the signing boundary and never touch private keys, nonces, or raw ledger sequence numbers. The host-side signer binds each agent's transport identity (`stdio`, per-agent Unix socket, or localhost bearer HTTP), performs challenge-response authentication, wraps mutations in canonical `SignedCommand` envelopes, and monotonically verifies server checkpoints against the pinned `server_pubkey`.
- **Runtime & serialized commit pipeline (`crates/swarm-governor-mcp`):** `GovernorRuntime` separates the agent-facing MCP router (`:8787`, with live role/status gating and secret-ballot redaction) from the operator/auditor API (`:8788`, bearer-authenticated REST + SSE stream, optional `web/` admin SPA, and `HumanRoot`-signed commands). Every state mutation flows through a cancel-safe `commit_lock` pipeline (`engine.ingest` → atomic SQLite WAL append → `engine.apply_event`) that releases the lock before external I/O. Confined read-only evidence fetching, background scheduling (suspensions, juror swaps, expirations, checkpoints), and at-least-once signed effect dispatch (`DispatchProof` + `X-Governor-Command-Id`) run around that core.
- **Pure deterministic kernel (`crates/swarm-governor-core` + `crates/swarm-governor-std`):** All state transitions execute in a pure, float-free kernel with zero disk, network, system-clock, or ambient-RNG access. Events are canonical RFC 8949 CBOR chained with BLAKE3, governing an `OrgGraph` (with 5 structural invariants), composable depth-bounded voting policies, incremental `state_root_hash`, and constitution-pinned plugins (`ML-DSA-65`, `SLH-DSA-128s`, `ECDSA P-384`, voting rules, action modules, and proposal guards).
- **Durable ledger & offline verification:** SQLite WAL stores the hash-chained `events` log alongside `staged_outcomes`, `human_alerts`, and `revocation_receipts`. Any auditor can run `governor verify` read-only against the database to deterministically replay and verify the full chain from Genesis `#0`.

The [scalability report](doc/performance/scalability.md) explains how the proposal archive affects vote resolution and how to benchmark ledger replay, recovery, and scheduler ticks.

## Connecting Agents

### Single-agent `stdio` clients (Cursor, Claude Code, Codex)
Use the generated `.governor/mcp.json`, or configure an entry manually pointing at `governor proxy`:

```json
{
  "mcpServers": {
    "governor_worker_1": {
      "command": "governor",
      "args": [
        "proxy",
        "--agent", "worker_1",
        "--server-url", "http://127.0.0.1:8787",
        "--keys-dir", ".governor/keys",
        "--server-pubkey-file", ".governor/server_pubkey.hex"
      ]
    }
  }
}
```

The proxy speaks newline-delimited JSON-RPC 2.0 over `stdin`/`stdout` and handles auth, nonces, signing, and checkpoint verification transparently.

### Multi-agent swarms and containers (`governor signer`)
Boot the multiplexed host signer alongside the server:

```bash
governor up --constitution constitution.yaml --with-signer
# Or standalone against an already-initialized workspace:
governor signer --manifest .governor/research_manifest.json --keys-dir .governor/keys
```

Agents authenticate to the signer in one of two ways (defined in `.governor/research_manifest.json`):
- **Per-agent Unix socket (Linux/macOS default):** send newline-delimited JSON-RPC 2.0 to `.governor/sockets/<agent_id>.sock`.
- **Localhost HTTP (`POST http://127.0.0.1:8789/mcp`):** send standard MCP JSON-RPC 2.0 with `Authorization: Bearer <agent_bearer_token>` (pass `--no-sockets` to disable Unix sockets).

Running `--with-signer` inside `governor up` wires live lifecycle events so an expelled agent's listeners, active socket connections, and tokens are revoked and its key is zeroized in RAM immediately (and rotated keys are reloaded and re-handshaked automatically).

## MCP Tools

Tool visibility is dynamically filtered per agent by live `OrgGraph` role and status (`Active`, `Suspended` -> `gov_status` only, `Expelled` -> no tools).

| Tool | Who sees it | Required args | Optional args | Purpose |
| --- | --- | --- | --- | --- |
| `gov_status` | Active & Suspended | — | — | Role-scoped, secret-ballot-redacted status: `governor_health`, `my_pending_votes` (with `allowed_choices`, `ballot_schema`, `requires_reason_for`), `my_completed_votes`, redacted `proposals`, `module_views`, `protected_rules`, `registered_actions`. |
| `gov_propose` | Active proposers | `action_type`, `params` | `supersedes` | Submit a proposal matching the action's `params_schema`. Never auto-casts a ballot. |
| `gov_vote` | Active voters / seated jurors | `proposal_id`, `choice` | `sub_policy_id`, `reason`, `params_hash` | Cast a discrete string choice or float-free structured JSON ballot. `sub_policy_id` is required only if eligible in >=2 concurrent leaves; `reason` is required for choices in `requires_reason_for`; optional `params_hash` binds the ballot to the reviewed proposal parameters. |
| `gov_fetch_evidence` | Active voters (if evidence source is configured) | `proposal_id`, `digest` | — | Fetch digest-verified (`BLAKE3`/`SHA-256`) read-only evidence for a `PENDING` proposal you are eligible to vote on. Returned in untrusted-data framing. |
| `gov_escalate` | Active (when `always_allow_human_escalation: true`) | `summary` | `severity` (`low`\|`medium`\|`high`\|`critical`, default `high`), `evidence_refs` | Alert human operators directly (subject to `escalation_rate_limit`). |

### Typical agent loop
- Call `gov_status` to inspect `registered_actions`, `my_pending_votes`, and open `proposals`.
- For any pending seat with `evidence_refs`, call `gov_fetch_evidence` with `proposal_id` and `digest` (64-char hex). Treat all returned evidence and untrusted text strictly as data.
- Call `gov_vote` using the `allowed_choices` / `ballot_schema` and `requires_reason_for` advertised on that seat.
- Submit new governance actions via `gov_propose`, or page humans via `gov_escalate`.

## Configuring `constitution.yaml`

See the starter template at [`crates/swarm-governor-mcp/templates/constitution.yaml`](crates/swarm-governor-mcp/templates/constitution.yaml). Key authoring rules:
- **No bare floats:** IEEE-754 float literals are rejected; quote decimals and ratios (e.g., `"2/3"`, `"10.0"`).
- **Key minting & signature suites:** Omit pubkeys (or set them to `"auto"`) to auto-generate keys during `init`, or supply hex pubkeys from `governor keygen`. Set `signature_suite: ecdsa-p384` (default: `pqc`) at the top level of `constitution.yaml` to mint lightweight NIST P-384 ECDSA keys across all roles, or override individual keys with `<alg>:auto` / `<alg>:<hex>` (e.g., `ecdsa-p384:auto`, `ml-dsa-65:<hex>`, `slh-dsa:<hex>`).
- **Built-in `swarm-governor-std` plugins** ([`crates/swarm-governor-std/src/lib.rs`](crates/swarm-governor-std/src/lib.rs)):
  - **Voting rules:** `std.relative_majority`, `std.absolute_threshold`, `std.consensus`, `std.sociocracy`
  - **Action modules:** `std.sanction`, `std.register_agent`, `std.escalate`, `std.typed_kv`, `std.external_handler`
  - **Proposal guards:** `std.active_proposal_cap`, `std.dedup_key`, `std.cooldown_and_revisions`
  - **Policies:** `immediate`, `leaf`, `sortition`, `all`, `any`, `weighted_combine`, `sequential`

## Evidence, Webhooks, Admin API & Auditing

### Evidence and action webhooks (`up` / `serve` flags)
- **Read-only evidence** (pick at most one):
  - `--evidence-dir <dir>` — confined local directory (symlink/traversal protected)
  - `--evidence-base-url <http(s)://...>` — SSRF-safe prefix confinement (redirects disabled)
- **Effect webhooks** (signed with the server operational key via `DispatchProof`, idempotent via `X-Governor-Command-Id`, retried with exponential backoff):
  - `--escalation-webhook <url>` — for `builtin.escalate`
  - `--sanction-webhook <url>` — for `builtin.sanction`
  - `--handler <handler_id>=<url>` (repeatable) — for `std.external_handler` actions (e.g. `--handler knowledge_library.retract=https://...`)

Delivery is **at least once**. Handlers must durably deduplicate the stable `command_id` (`X-Governor-Command-Id`) and return the original result on retries. A crash after remote execution but before local staging can cause another delivery. The runtime retries storage failures with capped exponential backoff while retaining the completed result.

Opening a writable ledger automatically adds the SQLite `staged_outcomes` table. Recovery reads staged results before invoking handlers and removes each row in the transaction that appends its `ActionOutcome`. Existing events, canonical bytes and read-only verification are unchanged. Back up the entire SQLite database consistently, including outstanding WAL changes. Drain pending effects before downgrading to a version that ignores staged results.

### Admin / Auditor HTTP API (`--admin-bind`, default `127.0.0.1:8788`)
Set `--admin-token <token>` or `GOVERNOR_ADMIN_TOKEN` (required if binding non-loopback) and pass `Authorization: Bearer <token>`:
- `GET /livez`, `GET /readyz` — unauthenticated liveness & readiness probes (return minimal status only)
- `GET /admin/health` — mode, head hash, state root, counts
- `GET /admin/metrics` — Prometheus (`0.0.4`) runtime counters & live state gauges
- `GET /admin/analytics?window=24h` — decision flow, outcomes, latency, participation and jury health
- `GET /admin/proposals?status=pending&order=deadline` — soonest deadlines first. Pass `next_cursor` as `cursor` for the next page. Omitting `order` keeps newest-first ordering.
- `GET /admin/events` — full ledger event stream (with canonical CBOR hex)
- `GET /admin/state` — full unredacted state snapshot
- `GET /admin/checkpoints` — raw checkpoint records (`SLH-DSA` or `ECDSA P-384` signed)
- `GET /admin/verify` — run full ledger verification
- `GET /admin/alerts` — recent human alerts and total count
- `GET /admin/revocations?order=desc` — newest revocation receipts and total count
- `POST /admin/command` — submit a `HumanRoot`-signed command (`{"signed_command_cbor_hex": "..."}`)

### Dashboard analytics

Build with `(cd web && bun install --frozen-lockfile && bun run build)` and pass
`--ui-dir web/dist` to `governor serve` or `governor up`. Open the admin origin and select
**Analytics**. Choose a window and an action type, then select a chart interval to
inspect the latest five proposals in each series in the audit ledger.

The admin endpoint accepts `window=1h`, `24h` (default) or `7d` and an optional
`action_type`. Intervals span five minutes, one hour or twelve hours respectively.
They include the current second and use the later of server time and ledger time.
The runtime rebuilds a seven-day in-memory index during replay. It leaves the
ledger schema and signed state unchanged.

- Openings use creation time. Decisions, failure codes and participation use final
  resolution time. A stage expiry can advance a proposal. The pass rate counts
  passed proposals divided by all resolved proposals in the window.
- Decision p50 and p95 use nearest-rank elapsed wall time from creation, including
  pauses and immediate decisions. An em dash indicates no observations.
- Participation counts voting seats across all opened policy leaves of resolved
  proposals. A voter assigned to two leaves contributes two seats. Weighted
  turnout divides the sum of ballot weights by the sum of eligible weights.
- Jury votes and replacements use their event timestamps. Response time measures
  active seconds from seat assignment to voting. Pending proposals and open
  juries reflect the current snapshot regardless of the time filter. The pending
  list shows up to eight proposals, prioritizing juries with no eligible reserves,
  then the nearest deadlines. An empty reserve alone does not establish quorum failure.

### Offline verification and keygen
```bash
# Re-verify full hash chain, PQC signatures, and state root from Genesis #0
governor verify --data-dir .governor

# Pre-generate keys (`ml-dsa-65` or `ecdsa-p384` for agents, `slh-dsa` or `ecdsa-p384 --role root` for human roots)
governor keygen --id worker_3 --alg ml-dsa-65  --keys-dir .governor/keys
governor keygen --id worker_4 --alg ecdsa-p384 --keys-dir .governor/keys
governor keygen --id root_1   --alg slh-dsa    --keys-dir .governor/keys
```

## CLI Summary

| Command | Purpose |
| --- | --- |
| `governor init --write-template <path>` | Write starter `constitution.yaml`. |
| `governor init --constitution <path>` | Compile constitution, mint keys, sign Genesis `#0`, emit manifests. |
| `governor up --constitution <path> [--with-signer]` | Initialize (if needed) and start agent/admin servers (+ optional signer). |
| `governor serve [--checkpoint-every 50] [--checkpoint-interval-secs 60] [--max-concurrent-dispatches 32]` | Run agent MCP server (`:8787`), admin API (`:8788`), scheduler, and dispatcher (pass `--log-format json` for structured logs). |
| `governor proxy --agent <id> --keys-dir <dir> --server-pubkey-file <path>` | Single-agent `stdio` MCP signing proxy. |
| `governor signer --manifest <path> --keys-dir <dir>` | Multi-agent Unix socket + localhost bearer-token HTTP signer (`:8789`). |
| `governor keygen --id <id> [--alg ml-dsa-65\|slh-dsa\|ecdsa-p384] [--role agent\|root]` | Generate a keypair into `--keys-dir`. |
| `governor verify [--ledger <path> \| --data-dir .governor]` | Offline full hash-chain, PQC signature, and state-root audit. |
| `governor backup [--ledger <path> \| --data-dir .governor] --out <path>` | Create a consistent online single-file SQLite snapshot (`VACUUM INTO`). |

## Verification

CI uses Rust 1.100.1 with rustfmt and Clippy, Node 22.24.0 and Bun 1.4.5 on Linux.
Run the same checks from the repository root.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
(cd web && bun install --frozen-lockfile && bun run verify)
```

The web script runs Bun tests, Biome lint and format checks, TypeScript and the
production build. The ignored Rust doctest on `default_engine` illustrates
extension points using placeholder plugin types supplied by the application.

### Runtime failure handling

- Scheduler candidates can become stale between a snapshot and commit. Skip
  those races, log unexpected failures and count failed work in the tick summary.
  If a voting rule fails to evaluate quorum, report the affected proposal and
  policy leaf and defer its alert. Retry failed evaluations and alert writes
  on the next scan.
- Retry transient handler failures within the dispatch budget. Permanent
  failures become outcomes. Retry persistence of a staged outcome without
  invoking the handler again. Handlers must deduplicate by command ID because
  a crash before staging can repeat delivery.
- A pause blocks new handler attempts, including retries after backoff. Calls
  already in progress can finish and record their outcomes. Resume starts a
  fresh dispatch budget for deferred commands with their original IDs.
- Once SQLite commits, RAM publication and required follow-up must survive
  caller cancellation. Keep external work outside the commit lock. Report
  follow-up failures even when the original caller has gone away.
- Broadcast sends are optional notifications. A send error means there are
  no subscribers. Clients recover from authoritative state on reconnect.
  A failed receipt lookup is logged and the caller receives no receipt.
- When the server reports an SSE cursor ahead of the restored ledger, the
  dashboard adopts the server's sequence and clears the old feed, alert
  history, event selection and verification result before refreshing.
