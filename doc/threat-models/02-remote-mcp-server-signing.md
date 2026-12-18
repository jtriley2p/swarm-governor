# Threat Model 02: Remote MCP Server with Server-Side Agent Signing

## Architecture & Trust Boundaries

The swarm runs on separate worker hardware (Host B), while **both** `governor serve` and `governor signer` (e.g., `governor up --with-signer --no-sockets`) run on dedicated MCP server hardware (Host A). All agent private keys stay on Host A; remote agents send unsigned MCP JSON-RPC requests over the network to Host A's signer HTTP endpoint (`POST /mcp`) using static per-agent bearer tokens from `research_manifest.json`.

```text
+-------- Swarm Hardware (Host B) --------+          +----------- MCP Server Hardware (Host A) -----------+
|                                         |          |                                                    |
|  [Agent 1] (static bearer token 1) --\  |   (T1)   |  [TLS/mTLS Reverse Proxy or VPN]                   |
|                                       --+-- Net -->+         | (127.0.0.1:8789)                         |
|  [Agent N] (static bearer token N) --/  |          |         v                                          |
|                                         |          |  [governor signer] (holds ALL agent keys in RAM)   |
|  (No private keys, no ledger,           |          |         | (T2: 127.0.0.1:8787)                     |
|   no local checkpoint verification)     |          |         v                                          |
|                                         |          |  [governor serve] <--(T4)-- [Admin API :8788]      |
|                                         |          |   |           |                                    |
+-----------------------------------------+          |   v (T3)      v                                    |
                                                     |  keys/      ledger.db                              |
                                                     +----------------------------------------------------+
```

- **T1 (Swarm Network <-> Host A Signer Oracle):** Cross-host HTTP carrying static per-agent bearer tokens and **unsigned** JSON-RPC calls (`gov_propose`, `gov_vote`, `gov_escalate`, `gov_status`, `gov_fetch_evidence`).
- **T2 (Host A Internal):** `governor signer` (`SigningClient`) <-> `governor serve` (`127.0.0.1:8787`), with in-process `lifecycle_tx` when run via `governor up --with-signer`.
- **T3 (Host A Storage & RAM):** Holds `server_op`, `server_cp`, **all** `agents/*` keys, `ledger.db`, `research_manifest.json`, and (unless removed) `roots/`.
- **T4 (Admin API & Webhooks):** `127.0.0.1:8788` (or remote admin behind TLS) and outbound signed webhooks.

---

## Threat Analysis

| # | Threat | Impact | Current Codebase Controls | Gaps & Required Mitigations |
| --- | --- | --- | --- | --- |
| **2.1** | **Loss of cryptographic non-repudiation (custodial signing)** | Host A holds every agent's private key alongside `ledger.db` and `server_op`/`server_cp`. A compromised MCP host (or rogue operator) can forge arbitrary proposals, votes, and escalations for any agent that pass `governor verify` identically to genuine agent actions. | None possible in this topology—by definition Host A is a custodial signer. | Accept that ledger signatures only attest *"Host A signed this"* rather than *"remote Agent X authored this"*. If non-repudiation against the MCP host is required, use [Topology 03](03-remote-mcp-local-signing.md). |
| **2.2** | **Plaintext signer HTTP oracle exposed across network** | `governor signer` has no built-in TLS. Passing `--allow-non-loopback-signer-http` without an encrypted tunnel allows passive sniffing of static bearer tokens and active MITM tampering of unsigned JSON-RPC arguments (`choice`, `params`) *before* Host A cryptographically signs them. | CLI refuses non-loopback `--signer-http-bind` / `--http-bind` without explicit `--allow-non-loopback-signer-http` opt-in (`main.rs:566-579`). | **Never** expose `:8789` directly on a network interface. Keep `governor signer` bound to `127.0.0.1:8789` and terminate **mTLS** (reverse proxy) or **WireGuard/Tailscale** on Host A. |
| **2.3** | **Static, non-expiring, unrotatable signer bearer tokens** | `research_manifest.json` mints static 24-byte hex bearer tokens (`config.rs:1240-1245`). Any leaked token (logs, container dump, env var, proxy logs) gives indefinite signing-oracle access as that agent until `Expel` or signer restart/re-config. | Tokens stored as `blake3` hashes in `token_to_agent` (`signer.rs:118`), manifest written `0600`, duplicate/empty tokens rejected (`signer.rs:111-129`), `Expel` immediately removes token (`signer.rs:424-434`). | No token TTL, no rotation endpoint, no IP/cert binding, and **no per-token rate limit** on `signer_http_mcp` (`signer.rs:498-565`). Enforce mTLS client-certificate-to-agent binding and rate limiting at the reverse proxy; distribute only each agent's own token (never the whole manifest). |
| **2.4** | **No remote checkpoint verification or rollback detection** | `SigningClient` verifies `AgentCheckpointHeader` and checkpoint monotonicity *on Host A itself*. Remote swarm agents on Host B have zero cryptographic verification that Host A hasn't rolled back, forked, or equivocated on `gov_status`. | `AgentCheckpointHeader` verification runs inside `SigningClient` on Host A (`client.rs:316-323`, `529-540`). | Export signed `Checkpoint` records (`GET /admin/checkpoints`) to an independent witness outside Host A; accept that remote agents trust Host A's view. |
| **2.5** | **Cross-agent signer HTTP DoS** | A single compromised swarm worker floods Host A's `POST /mcp` on `:8789` with up to 2 MiB requests or slow connections, starving legitimate agents sharing the same `MultiplexedSigner` process and Tokio runtime. | Auth runs before buffering body (`signer.rs:502-531`); body capped at `MAX_SIGNER_HTTP_BODY_BYTES = 2 MiB` (`signer.rs:496`); per-agent `SigningClient` serializes via its own `Mutex`. | `signer_http_mcp` has no per-agent concurrency cap or request rate limit, and `axum::serve` has no HTTP header/idle timeout (`main.rs:391`, `486`). Enforce connection limits, timeouts, and per-client rate limits at the TLS reverse proxy in front of `:8789`. |
| **2.6** | **Swarm worker compromise (blast radius comparison)** | Compromise of one worker on Host B exposes *that* agent's bearer token and allows governance mutations within its role, but **cannot** extract raw private key material, read `ledger.db`, access `admin_token`, or pivot to Host A's filesystem. | Host A enforces live `OrgGraph` role/status gating, secret-ballot redaction, `IsolatedFrom` filtering, and proposal guards; `Expel` immediately invalidates the bearer token and zeroizes the agent key on Host A (with `--with-signer`). | Ensure worker containers on Host B are isolated from each other so one compromised worker cannot read sibling workers' bearer tokens or mTLS client certificates. |
| **2.7** | **Standalone `governor signer` lifecycle drift** | Running `governor signer` as a separate process from `governor serve` on Host A disconnects it from `runtime.subscribe_lifecycle()`: `Expel` revocation becomes reactive, and `RotateAgentKey` stalls because `InMemoryKeyBackend` is not reloaded from disk on `409`. | `governor up --with-signer` wires `lifecycle_tx` for instant `Expel` zeroization and `KeyRotated` reload (`main.rs:308-377`). | Always run `governor up --with-signer` (not standalone `governor signer`) when co-locating signer and server on Host A. |

---

## When to Use & Key Operational Controls

- **Appropriate when:** Swarm workers run on ephemeral or lower-trust compute (e.g., bursty GPU/sandbox workers) where storing persistent private keys is undesirable, and Host A is a hardened, higher-trust control plane where non-repudiation *against the control plane operator* is not required.
- **Avoid when:** Auditors or peers must verify that the MCP server operator could not have forged agent votes/proposals—use [Topology 03](03-remote-mcp-local-signing.md) instead.
- **Mandatory controls:**
  1. Bind `governor signer` to `127.0.0.1:8789` (`--no-sockets`) and front it with an **mTLS reverse proxy** (or WireGuard + per-agent proxy rules) enforcing TLS 1.3, per-agent client cert pinning, timeouts, and rate limits.
  2. Run `governor up --with-signer` on Host A so `Expel` and `RotateAgentKey` sync immediately.
  3. Never copy `research_manifest.json` to Host B; provision each agent with only its individual bearer token (and matching mTLS cert) via a secret manager.
  4. Move `.governor/keys/roots/` offline after `init`, keep `:8787` and `:8788` strictly loopback/admin-only, and replicate checkpoints off Host A.
