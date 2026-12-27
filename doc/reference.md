# Swarm Governor reference

Start with the [quickstart](../README.md#quickstart). For all command options
and defaults, run `governor <command> --help`.

## Connecting agents

### One agent per client

Each entry in `.governor/mcp.json` launches `governor proxy` over stdio.
Give each client only its own entry. The proxy accepts newline-delimited
JSON-RPC 2.0 and authenticates the agent with a signed challenge. It verifies
checkpoints against the server key pinned in `.governor/server_pubkey.hex`.

To run a proxy directly from the workspace, use the agent ID from the constitution.

```sh
governor proxy --agent worker_1 --server-url http://127.0.0.1:8787 \
  --keys-dir .governor/keys --server-pubkey-file .governor/server_pubkey.hex
```

### Shared signer

Start the server and signer together to automatically revoke access on
expulsion and reload rotated keys.

```sh
governor up --constitution constitution.yaml --with-signer
```

For a server that's already running, start the signer separately.

```sh
governor signer --manifest .governor/research_manifest.json --keys-dir .governor/keys
```

The manifest contains credentials for **all agents**. Give each agent access
only to its own socket or bearer token.

- **Unix socket** — Send newline-delimited JSON-RPC 2.0 to
  `.governor/sockets/<agent_id>.sock`. Use `--no-sockets` to disable sockets.
- **HTTP** — Send MCP requests to `POST http://127.0.0.1:8789/mcp` with
  `Authorization: Bearer <agent_bearer_token>`.

## MCP tools

Tool availability depends on the agent's current role and status. Suspended
agents can only call `gov_status`. Expelled agents have no tools.

| Tool | Required arguments | When to use it |
| --- | --- | --- |
| `gov_status` | None | Inspect available actions, pending votes, proposals, and results. Secret ballots are redacted. |
| `gov_propose` | `action_type`, `params` | Submit an action using its `params_schema`. Use `supersedes` for a revision. |
| `gov_fetch_evidence` | `proposal_id`, `digest` | Fetch evidence for a pending proposal you can vote on, if a source is configured. |
| `gov_vote` | `proposal_id`, `choice` | Cast a ballot as an eligible voter or seated juror. |
| `gov_escalate` | `summary` | Alert a human when `always_allow_human_escalation` is enabled. |

For each entry in `my_pending_votes`, follow its `allowed_choices` or
`ballot_schema`. Include `reason` for choices listed in `requires_reason_for`
and `sub_policy_id` if you can vote in multiple concurrent policy leaves.
Include `params_hash` to bind your vote to the parameters you reviewed.

For escalations, optional arguments are `evidence_refs` and `severity`
(`low`, `medium`, `high` by default, or `critical`). The constitution sets
the `escalation_rate_limit`.

## Constitution

Edit the [starter template](../crates/swarm-governor-mcp/templates/constitution.yaml)
before initialization. To initialize and start separately, run these commands
in a new workspace containing your YAML file.

```sh
governor init --constitution constitution.yaml
governor serve --data-dir .governor
```

Initialization generates missing keys, signs the genesis event, and writes
the ledger and client files. Quote ratios and decimals such as `"2/3"` and
`"10.0"`. The engine rejects floating-point values.

| Component | Built-in options |
| --- | --- |
| Voting rules | `std.relative_majority`, `std.absolute_threshold`, `std.consensus`, `std.sociocracy` |
| Action modules | `std.sanction`, `std.register_agent`, `std.escalate`, `std.typed_kv`, `std.external_handler` |
| Proposal guards | `std.active_proposal_cap`, `std.dedup_key`, `std.cooldown_and_revisions` |
| Policies | `immediate`, `leaf`, `sortition`, `all`, `any`, `weighted_combine`, `sequential` |

See the [standard plugin registry](../crates/swarm-governor-std/src/lib.rs)
for implementations.

### Checking and expanding a constitution

From the repository root, try the [engineering teams example](../examples/engineering-teams.yaml).

```sh
governor check examples/engineering-teams.yaml
governor check examples/engineering-teams.yaml --explain api.submit_patch
governor expand examples/engineering-teams.yaml > expanded.yaml
```

Both commands read a single source file without creating a workspace or
generating keys. They check supplied public keys and report warnings on
stderr. A successful check leaves private key availability, generated key
bytes, and dispatch bindings unverified. Warnings allow success. Invalid
input or an I/O failure exits with status 1, and a usage error exits with 2.

`--explain` shows who can propose an action and how each ballot would work
at genesis. A worked vote illustrates one rule at expiry. Sequential stages
can have different electorates as membership changes. Sortition examples
use hypothetical seats because jurors are selected when a proposal opens.
If `invariants.always_allow_human_escalation` is false, the governor rejects
both direct escalations and proposals using `std.escalate`. The checker
warns about any such action, even when its proposer group has active members.

The example defines two teams using the same template. The API writer
`api_coder` can propose `api.submit_patch` with
`{"key":"api.patch","value":"commit-42"}`. Only `api_manager` votes on
that proposal. The web team has its own keys and voters.

The five optional maps can be introduced independently.

- `rules` and `policies` give names to complete rules and policy trees.
  Use the name wherever the corresponding mapping is expected. References
  can point forward. Named policies always resolve groups globally.
- `action_templates` defines reusable action bodies. Declare each parameter
  as `group` or `kv_key`, place `{arg: name}` in a matching field, and supply
  every argument with `use` and `with`. Group arguments select proposers,
  voters, or jury pools. Key arguments select typed KV allowed keys and key
  enum variants. Arguments replace whole YAML nodes.
- `templates` defines roles, optional typed KV keys, and actions. Each entry
  in `units` selects a template and binds each role to one or more existing
  agents. A unit named `api` turns a role named `writer` into `api.writer`.
  Only the unit's `members` bindings can populate that role.

Inside a unit, use bare roles for local groups, and `all_active`,
`web.manager`, or `{global: office}` for other groups. Bare key arguments
refer to local keys. In inline actions, use `{local_key: patch}` for a
local key in `allowed_keys` or a detailed key enum's `variants`. Plain
strings in those lists remain literal.

The checker validates unused templates too. Each action must satisfy its
effective guards, including any inherited defaults. For typed KV actions,
at least one selectable key must accept a value or list operation the
action can supply. Checks that depend on a key argument run when the
argument is bound.

Both `init --constitution` and first-run `up --constitution` accept the
source file directly. Expansion lets you inspect the concrete declarations
that go into genesis. Existing ledgers keep their recorded constitution.

### Signing keys

The default `signature_suite: pqc` uses ML-DSA-65 and SLH-DSA. Set
`signature_suite: ecdsa-p384` for P-384 across all roles. Omit public keys
or use `auto` to generate them. Override individual keys with `<alg>:auto`
or `<alg>:<hex>`. To generate keys ahead of time, use `governor keygen`.

```sh
governor keygen --id worker_3 --alg ml-dsa-65
governor keygen --id worker_4 --alg ecdsa-p384
governor keygen --id root_2 --alg slh-dsa
```

For a P-384 human root, add `--role root`. See the [deployment threat models](threat-models/README.md)
for key isolation, offline root storage, and transport security.

## Evidence and webhooks

Pass these options to `governor up` or `governor serve`.

For read-only evidence, choose either `--evidence-dir <dir>` or
`--evidence-base-url <url>`. The server checks the 64-character hex digest
(BLAKE3 or SHA-256). Treat evidence and agent-supplied text as untrusted data.

| Webhook option | Action |
| --- | --- |
| `--escalation-webhook <url>` | `builtin.escalate` |
| `--sanction-webhook <url>` | `builtin.sanction` |
| `--handler <handler_id>=<url>` | `std.external_handler`, repeatable for different handlers |

Delivery is **at least once**. Verify the server's `DispatchProof`, durably
deduplicate by `X-Governor-Command-Id`, and return the original result on
retries. A crash after execution but before the server saves the result can
cause another delivery.

## Dashboard and admin API

Build the dashboard from the repository root, then pass the absolute path
to the resulting `web/dist` directory with `--ui-dir` on `up` or `serve`.

```sh
(cd web && bun install --frozen-lockfile && bun run build)
```

Open <http://127.0.0.1:8788> and use the token from `.governor/admin_token`.
To set a token yourself, use `GOVERNOR_ADMIN_TOKEN` or `--admin-token`.
A configured token is required when binding outside loopback.

Send `Authorization: Bearer <token>` with admin requests. The unauthenticated
probes `GET /livez` and `GET /readyz` return minimal status.

| Endpoint | Purpose |
| --- | --- |
| `GET /admin/health` | Mode, head hash, state root, and counts |
| `GET /admin/metrics` | Prometheus counters and gauges |
| `GET /admin/analytics?window=24h` | Outcomes, latency, participation, and jury health |
| `GET /admin/proposals?status=pending&order=deadline` | Pending proposals by deadline. Pass `next_cursor` as `cursor` for the next page. The default order is newest first. |
| `GET /admin/events` | Ledger events with canonical CBOR hex |
| `GET /admin/stream` | Live server-sent events |
| `GET /admin/state` | Unredacted state snapshot |
| `GET /admin/checkpoints` | Signed checkpoint records |
| `GET /admin/verify` | Full ledger verification |
| `GET /admin/alerts` | Recent alerts and total count |
| `GET /admin/revocations?order=desc` | Newest revocation receipts and total count |
| `POST /admin/command` | Submit a `HumanRoot`-signed command as `{"signed_command_cbor_hex": "..."}` |

### Dashboard analytics

In **Analytics**, choose a window and action type. Select a chart interval
to inspect up to five recent proposals per series in the audit ledger.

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

## Backup and recovery

Use SQLite's online backup API to capture a consistent snapshot, including
committed changes in the write-ahead log. Keep signing keys separate.
The snapshot contains unredacted votes, so restrict access to it.

This example uses Python 3 to create a new snapshot, then checks the
event chain, signatures, and state root from genesis.

```sh
python3 - <<'PYTHON'
import sqlite3
from pathlib import Path

Path("snapshot.db").touch(mode=0o600, exist_ok=False)
source = sqlite3.connect("file:.governor/ledger.db?mode=ro", uri=True)
source.backup(sqlite3.connect("snapshot.db"))
PYTHON
governor verify --ledger snapshot.db
```

Opening a writable ledger adds the `staged_outcomes` table if needed.
Recovery checks for saved results before invoking handlers. It removes each
result in the same transaction that appends its `ActionOutcome`. Drain
pending effects before downgrading to a version that ignores staged results.

### How the runtime handles failures

- **Scheduler** — The scheduler skips stale work and logs unexpected
  failures. It retries failed quorum checks and alert writes on the next scan.
- **Webhooks** — The dispatcher retries transient failures within its retry
  budget. It records permanent failures as outcomes. If saving a result fails,
  it retries the write without calling the handler again.
- **Pause and resume** — A pause blocks new attempts, including retries.
  In-flight calls can finish and record outcomes. On resume, deferred commands
  keep their IDs and get a fresh retry budget.
- **Cancellation** — After SQLite commits, the runtime updates memory and
  completes required follow-up even if the caller disconnects. External calls
  run after the commit lock is released.
- **Reconnects** — Clients refresh from server state after missing notifications.
  If the dashboard's stream cursor is ahead of a restored ledger, it clears
  stale history, selections, and verification results before refreshing.
