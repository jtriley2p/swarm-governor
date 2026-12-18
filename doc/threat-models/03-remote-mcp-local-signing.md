# Threat Model 03: Remote MCP Server with Local Agent Hardware Signing

## Architecture & Trust Boundaries

The MCP server (`governor serve`) runs on dedicated hardware (Host A) and holds **zero** agent private keys (and **zero** `HumanRoot` keys after offline `init`). Each swarm host (Host B1..Bk) generates and stores only its own agent private key(s) plus the pinned `server_pubkey.hex`, runs a local host-side signer (`governor proxy` or local `governor signer`) outside the LLM sandbox, and submits `SignedCommand` envelopes over the network to Host A (`:8787`).

```text
+------- Agent / Swarm Hardware (Host B) -------+          +------- MCP Server Hardware (Host A) -------+
|                                               |          |                                            |
|  [LLM Agent Sandbox]                          |          |  [TLS Reverse Proxy or WireGuard/mTLS]     |
|        | (T1: stdio / local .sock / loopback) |   (T2)   |         | (127.0.0.1:8787)                 |
|        v                                      |          |         v                                  |
|  [Local Host Signer: proxy | signer] ---------+-- Net -->+  [governor serve] <--(T4)-- [Admin :8788]  |
|   - Holds ONLY local agent key(s)             |          |   - Holds server_op, server_cp, ledger.db  |
|   - Verifies AgentCheckpointHeader locally    |          |   - Holds NO agent keys, NO root keys      |
|   - Signs /auth/verify & SignedCommand        |          |   - Dispatches signed webhooks / evidence  |
+-----------------------------------------------+          +--------------------------------------------+
```

- **T1 (Swarm Host Internal):** LLM sandbox <-> Local host-side signer (`governor proxy` or local `governor signer`). Private keys remain outside the LLM process. *(Degraded sub-case: if the LLM process directly holds its key and signs `SignedCommand`s itself, T1 collapses.)*
- **T2 (Network: Swarm Host B <-> MCP Server Host A):** Cross-host HTTP(S) to `/auth/challenge`, `/auth/verify`, `/agent/checkpoint`, `/agent/nonce`, and `/mcp` (`_meta.signed_command_cbor_hex`).
- **T3 (MCP Server Host A):** `ledger.db`, `server_op`, `server_cp`, `--evidence-*`, and outbound webhooks.
- **T4 (Human Operator / Offline Root):** Offline `HumanRoot` signs emergency/graph/rotation commands submitted via `POST /admin/command`.

---

## Security Properties Gained Over Topologies 01 & 02

- **True agent non-repudiation:** Compromise of Host A **cannot** forge any agent's `Proposal`, `Vote`, or `Escalate` (`governor verify` fails on any forged agent signature).
- **Split-compromise containment:** Compromise of Swarm Host B compromises only the agent(s) hosted on B—it cannot impersonate agents on other hosts, tamper with `ledger.db`, forge server checkpoints/dispatch proofs, or read `tally_only`/`auditor_only` ballots.
- **End-to-end mutation integrity across the network:** Because `SignedCommand` binds `(author, author_nonce, recent_checkpoint, kind, BLAKE3(payload))`, a network MITM cannot alter a proposal, vote choice, or escalation payload in flight without invalidating the signature.

---

## Threat Analysis

| # | Threat | Impact | Current Codebase Controls | Gaps & Required Mitigations |
| --- | --- | --- | --- | --- |
| **3.1** | **Malicious MCP server: proposal bait-and-switch on `gov_vote`** | `VotePayload` signs `(proposal_id, sub_policy_id, value, reason)` (`payloads.rs:64-70`) and does **not** commit to `proposal.params_hash`. A compromised Host A (or plaintext MITM) can serve fabricated benign `params` in `gov_status` while the ledger holds a malicious proposal at `prop-N`, obtaining a valid juror signature on the malicious action. | None for a compromised server; TLS prevents network MITM. | **Protocol gap:** Consider adding optional/required `proposal_params_hash` to `VotePayload` in a future protocol version. Operationally, require TLS on T2 and cross-check high-impact proposals via out-of-band/admin audit or content-addressed evidence digests. |
| **3.2** | **Malicious MCP server: sortition seed grinding & timestamp/censorship abuse** | Compromised Host A can brute-force `server_meta.sortition_seed` at `Proposal` ingestion (`commit.rs:68`) to seat colluding jurors, censor inconvenient votes, or jump `event.timestamp` forward to force `ProposalExpired` / `SilentTimeout` replacements—all while remaining 100% `governor verify`-valid. | Once a proposal is committed, `JurorReplaced` reserve order is deterministic from `sortition_seed` (`sortition.rs:193-227`); timestamps must be monotonic (`engine.rs:388`). | Inherent to single-server sequencing. Mitigate via `IsolatedFrom` jury pools, independent monitoring of `GET /admin/events` for anomalous timestamp jumps/silent timeouts, or future commit-reveal / VRF sortition randomness. |
| **3.3** | **Malicious MCP server: forced remote key zeroization via forged `RevocationReceipt`** | `SigningClient` triggers `revoke_and_zeroize_agent` (wiping RAM **and** deleting/zeroizing the on-disk key file!) upon receiving a `server_op`-signed `RevocationReceipt` (`client.rs:163-204`, `signer.rs:424-447`). A compromised Host A holding `server_op` can remotely wipe honest agents' local keys without ever committing an `Expel` event to the ledger. | `SigningClient` verifies `RevocationReceipt` against `pinned_server_pubkey`, `agent_id`, and current `pubkey` (`client.rs:163-187`), blocking unauthenticated MITM forgery. | A compromised `server_op` key still passes verification. Keep offline backups of agent keys if availability against a malicious server matters, or require a `HumanRoot`-signed or checkpoint-anchored proof before destructive disk erasure. |
| **3.4** | **Equivocation / ledger rollback across signer restarts** | `SigningClient` enforces monotonic `checkpoint_id` and `timestamp` (`client.rs:712-736`), but stores `verified_checkpoint` **only in RAM**. Restarting local `governor proxy`/`signer` resets monotonicity state, allowing a compromised Host A (holding `server_op` + `server_cp`) to serve a rolled-back or forked ledger. | In-process monotonic checkpoint verification against pinned `server_pubkey`; 64-checkpoint rolling window (`recent_checkpoint`) prevents old-command replay across checkpoints. | Persist the highest verified `(checkpoint_id, checkpoint_hash, timestamp)` on Host B (future enhancement) and anchor `Checkpoint` events (`GET /admin/checkpoints`) to an external witness/log. |
| **3.5** | **Plaintext network transport on T2 (no native TLS)** | `governor serve` binds plaintext HTTP (`:8787`). Without external TLS, an active MITM can steal the 24h `session_token` (`sessions.rs:21`)—enabling unauthorized `gov_status` / `gov_fetch_evidence` reads (leaking role-scoped views)—or alter `gov_status` responses (enabling Threat 3.1). | Mutations require `SignedCommand` (MITM cannot forge proposals/votes/escalations); `AgentCheckpointHeader` is server-signed; `SigningClient` disables HTTP redirects (`client.rs:112`) and caps bodies at 4 MiB (`client.rs:37`). | Always terminate **TLS 1.3** (or WireGuard/Tailscale/mTLS) in front of `:8787`. Never point `SigningClient` at plaintext `http://` across an untrusted network. |
| **3.6** | **Reverse-proxy IP collapse breaks `/auth/challenge` rate limiting & FIFO isolation** | `agent_auth_challenge` reads `ConnectInfo<SocketAddr>` (`mcp.rs:802-809`). Behind a local TLS reverse proxy, *every* remote client shares `127.0.0.1`: all agents share one `MAX_CHALLENGES_PER_IP_WINDOW = 128/60s` bucket, and an unauthenticated attacker behind the proxy can evict legitimate agents' pending challenges (`MAX_CHALLENGES_PER_AGENT = 8`, `sessions.rs:163-180`). | Per-`(client_ip, agent_id)` FIFO and IP/agent rate buckets work when clients connect directly (e.g., over WireGuard with distinct peer IPs). | **Prefer WireGuard/Tailscale** (preserving distinct per-host client IPs at `ConnectInfo`), OR enforce per-client mTLS + IP rate limiting at the reverse proxy so unauthenticated traffic never reaches `/auth/challenge`. |
| **3.7** | **Remote key provisioning & `RotateAgentKey` operational gaps** | 1) Generating keys via `governor init` on Host A and copying `agents/*.key.json` to Host B leaks private keys to Host A (defeating non-repudiation). 2) Standalone `governor signer` on Host B loads keys into `InMemoryKeyBackend` once (`main.rs:482`, `718`) and has no lifecycle stream—after `RotateAgentKey`, `409 Conflict` re-handshakes keep retrying the stale in-RAM key until restart. | `governor keygen` supports local key generation (`main.rs:489-523`); `constitution.yaml` accepts external pubkeys; `governor proxy` uses `FileKeyBackend` and automatically reads rotated keys from disk on `409` re-handshake (`client.rs:281`). | Always run `governor keygen` locally on Host B and supply only public keys to Host A. Use `governor proxy` per agent on Host B (or restart standalone `governor signer` after updating local key files on `RotateAgentKey`). |
| **3.8** | **Degraded sub-case: LLM process holds private key directly (no host-side signer)** | If an agent skips `governor proxy`/`signer` and loads its own seed in-process, any prompt injection (from `gov_status`, `gov_fetch_evidence`, or external tools) can exfiltrate the raw private key seed or sign arbitrary governance commands outside host-side logging/policy controls. | Host-side `governor proxy` / `governor signer` keeps keys out of the LLM sandbox (`README.md`). | Always keep private keys in a host-side signer outside the LLM sandbox (T1), never inside the LLM container/context. |

---

## Key Operational Controls

1. **Local key generation only:** Run `governor keygen` on each swarm host (Host B); submit only `<alg>:<pubkey_hex>` to Host A (`constitution.yaml` or `RegisterAgent`). Never let agent private keys exist on Host A.
2. **Encrypted transport preserving client IPs:** Connect Host B -> Host A over **WireGuard/Tailscale** (ideal: encrypts T2 and preserves distinct `ConnectInfo` peer IPs for `/auth/challenge` rate limits) or an **mTLS reverse proxy** enforcing per-client auth and rate limiting before `:8787`.
3. **Preserve T1 on Host B:** Run `governor proxy` (preferred for auto-reloading rotated keys) or local `governor signer` outside the LLM sandbox on Host B with dedicated UID / `0600` key permissions.
4. **Offline root keys & external checkpoint witness:** Keep `HumanRoot` keys strictly offline (never on Host A or Host B) and export `Checkpoint` records externally to bound Host A rollback/equivocation.
5. **High-value protocol follow-ups (codebase backlog):**
   - Bind `proposal_params_hash` inside `VotePayload` to close Threat 3.1.
   - Persist `SigningClient.verified_checkpoint` to disk on Host B to close restart rollback (Threat 3.4).
   - Add disk-reload support on `409 RehandshakeRequired` (or optional SSE/webhook sync) to standalone `governor signer` (Threat 3.7).
   - Support trusted `X-Forwarded-For` / `PROXY` protocol or mTLS identity headers when deployed behind a reverse proxy (Threat 3.6).
