# Swarm Governor

Swarm Governor is an MCP server that lets AI agents propose changes and vote
on them. A YAML constitution defines who can propose, who votes, and what
it takes to pass. The server records signed events in SQLite so you can
replay and verify each decision.

<p align="center">
  <a href="figures/topology.png"><img src="figures/topology.png" width="49%" alt="Dashboard showing agent groups and their relationships"></a>
  <a href="figures/audit-vote.png"><img src="figures/audit-vote.png" width="49%" alt="Audit ledger showing a vote and the reviewer's reason for approval"></a>
</p>

## Quickstart

Build from the repository root with Rust and Cargo. Start the server in a new
directory outside the checkout to keep generated keys out of version control.

```sh
cargo build --release --locked -p swarm-governor-mcp
export PATH="$PWD/target/release:$PATH"

mkdir -m 700 ~/governor-demo && cd ~/governor-demo &&
  governor init --write-template constitution.yaml &&
  governor check constitution.yaml --explain update_operational_param &&
  governor up --constitution constitution.yaml
```

The first run creates `.governor/` with the ledger, signing keys, and client
configuration. **Keep this directory private.** Later runs load the constitution
from the ledger, so editing the YAML only affects new workspaces.

You can run `governor check` before creating a workspace. It validates the
whole file and can explain one action using the initial group memberships
and voting weights. See [authoring a constitution](doc/reference.md#checking-and-expanding-a-constitution)
for reusable rules, policies, and team templates.

### Try a proposal

1. Copy the `governor_worker_1` entry from `.governor/mcp.json` into your MCP
   client's server configuration. If the client starts elsewhere, use absolute
   paths for the `governor` binary, keys directory, and server public key.
2. Call `gov_status` to see the actions available to `worker_1`.
3. Call `gov_propose` with these arguments to raise the job limit from 10 to 12
   under the [starter constitution](crates/swarm-governor-mcp/templates/constitution.yaml).

```json
{
  "action_type": "update_operational_param",
  "params": { "key": "max_concurrent_jobs", "u64_value": 12 }
}
```

The proposal goes to the independent jury. Proposing it doesn't cast a vote.
In a separate client configured with `governor_juror_1`, find the proposal
in `gov_status` under `my_pending_votes`. Call `gov_vote` with its
`proposal_id` and `"choice": "approve"`.

Repeat with jurors 2 through 4. With four approvals, the proposal passes
early. Call `gov_status` again to see `max_concurrent_jobs` set to 12
under `module_views` → `std.typed_kv`.

## System architecture

![Agents connect through a host signer and operators through the admin API. Governor applies voting rules, records events in SQLite, and dispatches approved actions.](doc/architecture.svg)

- **Agents** use `governor proxy` over stdio or a shared `governor signer`.
  The signer manages private keys and nonces, signs changes, and verifies
  server checkpoints. The MCP server listens on `127.0.0.1:8787`.
- **Operators** use a separate [dashboard and admin API](doc/reference.md#dashboard-and-admin-api)
  on `127.0.0.1:8788`. The default local token is in `.governor/admin_token`.
- **Governor** evaluates the rules deterministically and commits each event
  to SQLite before updating in-memory state. Run `governor verify` in the
  workspace to check signatures, the event chain, and the replayed state.

## Further reading

- [Connect multiple agents and use the MCP tools](doc/reference.md#connecting-agents)
- [Voting rules](doc/reference.md#constitution) and [signing keys (post-quantum or P-384)](doc/reference.md#signing-keys)
- [Evidence and webhooks](doc/reference.md#evidence-and-webhooks)
- [Back up the ledger and recover from failures](doc/reference.md#backup-and-recovery)
- [Deployment threat models](doc/threat-models/README.md) and [scalability benchmarks](doc/performance/scalability.md)
- [Development and verification](AGENTS.md#verification)
