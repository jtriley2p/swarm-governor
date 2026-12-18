# Swarm Governor — Deployment Threat Models

Succinct threat models for the three primary deployment topologies of `swarm-governor` (`governor-core`, `governor-std`, `governor-mcp`), grounded in the current implementation.

## Topologies

| Document | Topology | Where Agent Keys Live | Primary Security Posture |
| --- | --- | --- | --- |
| [`01-same-server.md`](01-same-server.md) | Swarm & MCP server on the same host | Same host (`governor proxy` or `governor signer`) | Single-host blast radius; relies on OS/container isolation and per-agent transport boundaries. |
| [`02-remote-mcp-server-signing.md`](02-remote-mcp-server-signing.md) | MCP server on separate hardware; signatures generated on MCP server hardware | MCP server host (`governor signer` HTTP oracle) | Isolates ledger/keys from disposable swarm workers, but sacrifices non-repudiation and remote checkpoint verification; relies heavily on network TLS/mTLS and static bearer tokens. |
| [`03-remote-mcp-local-signing.md`](03-remote-mcp-local-signing.md) | MCP server on separate hardware; signatures generated on agents' local hardware | Agent/swarm host (`governor proxy` / local `governor signer`) | Strongest split-trust model: true agent non-repudiation, local checkpoint verification, and bounded blast radius; residual risk is limited to server-side authority (sequencing, sortition seed, timestamps, read projections). |

---

## Shared Security Baseline (Applies to All Topologies)

### Assets & Key Roles
Defined in `crates/governor-core/src/crypto.rs` and `crates/governor-mcp/src/keys.rs`:

- **`HumanRoot` (`slh-dsa-sha2-128s` or `ecdsa-p384`):** Signs Genesis `#0` and privileged `POST /admin/command` events (`EmergencyPause`, `EmergencyResume`, `RegisterAgent`, `Expel`, `RotateAgentKey`, `LiftSanction`, `ResetStrikes`, `HumanGraphMutation`).
- **`ServerOperational` (`ml-dsa-65` or `ecdsa-p384`):** Signs server operational events (`ProposalExpired`, `JurorReplaced`, `SuspensionLifted`, `ActionOutcome`), `AgentCheckpointHeader`, `DispatchProof`, and `RevocationReceipt`.
- **`ServerCheckpoint` (`slh-dsa-sha2-128s` or `ecdsa-p384`):** Signs periodic/post-resolution `Checkpoint` events covering `(checkpoint_id, covers_seq, covers_head_hash, state_root_hash)`.
- **`Agent` (`ml-dsa-65` or `ecdsa-p384`):** Signs session auth challenges (`governor.session_auth.v1`) and governance mutations (`Proposal`, `Vote`, `Escalate`) over `governor.cmd.v1` binding `(author, author_nonce, recent_checkpoint, kind, BLAKE3(payload))`.
- **Ledger & Projections:** Append-only SQLite WAL (`ledger.db`) holding unredacted ballots (including `tally_only` and `auditor_only`), `OrgGraph`, `pending_effects`, alerts, and revocation receipts.

### Universal Server-Side Authority & Codebase Assumptions
Even with cryptographic signatures and offline `governor verify`, the following properties hold across **all** topologies:

1. **No built-in TLS on HTTP listeners:** `governor serve` (`:8787`, `:8788`) and `governor signer` (`:8789`) bind plaintext TCP via `axum::serve` (`crates/governor-mcp/src/main.rs`). Any cross-host traffic requires external TLS/mTLS (reverse proxy, WireGuard/Tailscale, or service mesh).
2. **Unencrypted key seeds on disk:** `FileKeyBackend` stores raw hex seeds in `0600` JSON files (`crates/governor-mcp/src/keys.rs`). Disk compromise or backup leakage exposes raw private keys; HSM/KMS integration requires a custom `KeyBackend`.
3. **Bootstrap `HumanRoot` key co-residency:** `governor init` / `governor up` auto-mints `.governor/keys/roots/root_1.key.json` alongside server keys unless pre-provisioned externally (`crates/governor-mcp/src/config.rs`). Operators must move `roots/` offline after Genesis `#0`; otherwise any MCP-host compromise escalates to `HumanRoot`.
4. **MCP server unilateral powers (valid under `governor verify`):**
   - **Sortition grinding:** `server_meta.sortition_seed` is sampled server-side outside `SignedCommand` (`crates/governor-mcp/src/runtime/commit.rs`). A compromised MCP server can grind seeds at proposal ingestion to seat preferred jurors while producing a valid hash chain.
   - **Timestamp & liveness control:** The kernel enforces only `event.timestamp >= state.last_timestamp` (`crates/governor-core/src/engine.rs`). A compromised server can censor commands, stall deadlines, or jump time forward to trigger `ProposalExpired`, `SilentTimeout` juror replacement, or `SuspensionLifted`.
   - **`VotePayload` does not commit to `params_hash`:** `VotePayload` binds only `(proposal_id, sub_policy_id, value, reason)` (`crates/governor-core/src/payloads.rs`). A malicious server (or MITM) can lie in `gov_status` about a proposal's parameters to induce a valid vote signature on a different payload.
   - **Single-server rollback without external witness:** A host holding `server_op` + `server_cp` + `ledger.db` can rewrite the ledger from Genesis `#0` unless checkpoints are externally witnessed/replicated.
5. **Prompt injection & evidence/webhook boundaries:**
   - Agent-supplied text and `gov_fetch_evidence` responses are wrapped in `UntrustedText` / `<<<UNTRUSTED_DATA>>>` delimiters (`crates/governor-mcp/src/projection.rs`, `evidence.rs`), which is defense-in-depth—not a hard security boundary against a susceptible LLM.
   - Effect webhooks carry server-signed `DispatchProof` with redirects disabled and bounded error bodies (`crates/governor-mcp/src/dispatcher.rs`); downstream handlers must verify `DispatchProof` against pinned `server_pubkey` and durably deduplicate `X-Governor-Command-Id`.

---

## Side-by-Side Comparison

| Dimension | 01: Same Server | 02: Remote MCP, Server-Side Signing | 03: Remote MCP, Local Signing |
| --- | --- | --- | --- |
| **MCP host root compromise** | Total compromise (all agent keys, server keys, ledger, admin, swarm) | Total governance forgery (forges any agent + server + ledger); swarm hosts unaffected | Cannot forge agent signatures; retains censorship, sortition grinding, timestamp, read-projection, and `RevocationReceipt` abuse |
| **Single swarm worker compromise** | High risk of host/peer escalation if UID/namespace/mount isolation is weak | Bounded to that agent's static bearer token (cannot extract raw key or touch ledger) | Bounded to that agent's sandbox (or key if LLM holds key directly); peer hosts & ledger isolated |
| **Network MITM (without external TLS)** | N/A (loopback / Unix socket / stdio) | **Critical:** steals static signing-oracle bearer token & tampers with unsigned RPCs | **High:** steals 24h read session token & tampers with `gov_status` (vote bait-and-switch); cannot forge `SignedCommand` |
| **Cryptographic non-repudiation** | Weak (server host holds all agent keys) | None (server host holds all agent keys) | **Strong** (only agent's host holds its private key) |
| **Client checkpoint verification** | Local on same host (defeated by host compromise) | Runs on MCP server (no remote assurance) | Runs on swarm host (detects active server equivocation within process lifetime) |
| **Expel / RotateAgentKey sync** | Immediate with `governor up --with-signer` | Immediate with `governor up --with-signer` | Reactive on `Expel`; `RotateAgentKey` auto-reloads in `governor proxy`, **not** standalone `governor signer` |
