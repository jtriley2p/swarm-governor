# Swarm Governor

## Where to make changes

- `crates/swarm-governor-core` owns governance transitions, replay, canonical CBOR and plugin traits.
- `crates/swarm-governor-std` implements built-in plugins. Register new implementations in `src/lib.rs` and check the constitution's plugin manifest.
- `crates/swarm-governor-mcp` builds the `governor` CLI and owns signing, SQLite, scheduling, dispatch and the agent and admin APIs.
- `web/` is the React dashboard. `bun run dev` proxies `/admin` to `GOVERNOR_ADMIN_URL` (default `http://127.0.0.1:8788`).

## Invariants

- Keep core and standard plugins deterministic. Use exact arithmetic and ordered iteration. Leave I/O, clocks and randomness to the runtime. Test replay and state roots when changing event encoding or transitions.
- Route governance mutations through the MCP crate's `src/runtime/commit.rs`. Under `commit_lock`, compute the next state, commit the event and related records atomically, then publish to memory. Preserve cancellation safety and release the lock before external calls.
- Keep agent private keys and nonce management in the host signer. Preserve access checks and secret-ballot redaction on agent-facing responses.

## Verification

Run the relevant checks from the repository root. CI pins tool versions in `.github/workflows/verify.yml`.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
(cd web && bun install --frozen-lockfile && bun run verify)
```

Real signature-scheme and PQC integration tests live under `mod crypto` in `crates/swarm-governor-std/tests/crypto.rs` and `crates/swarm-governor-mcp/tests/crypto.rs`. CI skips them (`-- --skip crypto::`) unless cryptography modules, crypto tests, Cargo manifests/lockfile, toolchain, or `.github/workflows/verify.yml` change; run them directly with `cargo test --workspace --locked --tests -- crypto::`. Keep non-crypto MCP integration tests on `signature_suite: ecdsa-p384`.

For admin API changes, update `web/src/api/` types and tests alongside Rust and run both suites. For intentional changes to the shared health or SSE fixture, regenerate it and review the diff.

```sh
UPDATE_DASHBOARD_FIXTURE=1 cargo test --locked -p swarm-governor-mcp --lib dashboard_wire_contract
```
