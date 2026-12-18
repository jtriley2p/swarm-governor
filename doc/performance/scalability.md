# Scalability measurements

Swarm Governor uses a persistent ordered map so that resolving a proposal can
reuse most of the archive held by earlier state snapshots. At 100,000 archived
proposals, the switch reduced the median time to apply a deciding vote from
**24,598 µs to 70 µs** and cut allocated bytes by **99.2%**. Memory use still
grows with the number of proposals because the archive retains their contents.

These measurements document the [archive change in `36004d6`](https://github.com/jtriley2p/swarm-governor/commit/36004d6764216c4c04d518f7fb5fa5fb881f28c2).
The 100,000 proposals were synthetic history in a five-agent kernel test.
The runtime tests used ten agents and at most 32 pending proposals. These
tests cannot establish production throughput, maximum swarm size, or tail latency.

## Run the benchmarks

The benchmarks require Bash, Python 3, Cargo, and GNU time at `/usr/bin/time`.
Run the following command from the repository root.

```sh
./scripts/scalability.sh
```

The [script](../../scripts/scalability.sh) builds the release benchmarks with
`--locked` and prints individual samples for the current checkout. It reports
resolution in nanoseconds, runtime durations in microseconds, and peak resident
memory (RSS) in KiB. Compare medians on the same machine. Peak RSS covers setup
and all samples in a process, including the fixture and memory the allocator
retains. CI does not run these measurements. The regular Criterion benchmarks
remain available through `cargo bench`.

To reproduce both sides of the historical comparison, run the script at
`36004d6` for the persistent map. For the original map, use the same revision
and restore the archive type, iterator, serialization, deserialization, and
insertion logic in `crates/governor-core/src/state.rs` from `d166c9a`. Keep
`seed_archive` from `36004d6` so the benchmark can build the same history.
The crate directory has since been renamed to `crates/swarm-governor-core`.

## Historical results

Each pair reads **original BTreeMap / persistent OrdMap**. The runs took place
sequentially on 2026-12-18 after builds and tests finished, on a shared
DO-Premium-Intel VM with two CPUs, 7.8 GiB RAM, no swap, and rustc 1.100.1.
Timings, allocated bytes, rates, and peak handler counts are medians.

### Proposal resolution

The [kernel benchmark](../../crates/swarm-governor-core/benches/kernel.rs)
applies the same pre-ingested deciding vote seven times to a retained five-agent
snapshot using mock signatures. It copies a real resolved proposal under distinct
IDs and folds each copy into the digest. Timing excludes setup and result
destruction. Only this benchmark counts allocations, which adds overhead.

| Archived | Resolution µs | Allocated bytes | Peak KiB |
|---:|---:|---:|---:|
| 1,000 | 179 / 75 | 134475 / 61449 | 10624 / 10752 |
| 10,000 | 1270 / 78 | 815019 / 62181 | 59392 / 58624 |
| 100,000 | 24598 / 70 | 7620283 / 62877 | 545280 / 538112 |

When snapshots shared the old `BTreeMap`, inserting a resolved proposal copied
every key and `Arc` handle. The [current archive](../../crates/swarm-governor-core/src/state.rs)
uses `imbl::OrdMap` to copy only the modified tree path and share untouched
branches. The lower allocation cost justified the extra dependency and tree
traversal overhead. Peak RSS changed little because retained proposals dominated
memory use.

The [archive regression test](../../crates/swarm-governor-core/tests/kernel_tests.rs)
checks the pre-change canonical hash of a state with 256 archived proposals,
round-trip equality, ordering, snapshot isolation, and state roots after replay.

### Runtime benchmarks

The [runtime benchmark](../../crates/swarm-governor-mcp/benches/runtime.rs)
builds three fresh fixtures per case, each with ten agents, generated ECDSA P-384
keys, fixed policies, payloads and timestamps, and a temporary local SQLite
database in WAL mode with `synchronous=FULL`. Setup is outside the timed region.
`SIZE` counts seeded proposals. Each workload interprets `VARIANT` differently.

#### Ledger replay

The benchmark times `GovernorRuntime::open` against an already open, warm store
and checks the resulting state root. `VARIANT` sets the number of proposals
between checkpoints. Zero disables checkpoints.

| Replay events (checkpoints) | Ready ms | Events/s | Peak KiB |
|---|---:|---:|---:|
| 9 (0) | 19.8 / 20.1 | 454 / 448 | 12644 / 12080 |
| 33 (0) | 51.2 / 52.1 | 645 / 633 | 13048 / 12508 |
| 41 (8) | 69.4 / 73.4 | 591 / 559 | 13128 / 12560 |

The last two cases both seed 32 proposals. Adding eight checkpoints adds eight
events and their state-root checks. The [runtime](../../crates/swarm-governor-mcp/src/runtime.rs)
still replays from Genesis and now also rebuilds the seven-day analytics index.
The historical timings predate that work and exclude cold database startup.

#### Pending action recovery

Three of every four seeded proposals resolve before the runtime opens.
Variants 0 and 1 simulate local handlers taking 1 and 20 ms respectively.
Variant 2 adds one transient failure per four unique commands at 20 ms with
1 ms initial backoff. Drain time includes durable outcome commits and polling
at 1 ms intervals. Duplicate counts exclude expected retries.

| Pending, delay, retries | Drain ms | Median peak handlers | Peak KiB |
|---|---:|---:|---:|
| 3, 1 ms, 0 | 34.9 / 30.9 | 2 / 2 | 12216 / 12000 |
| 12, 1 ms, 0 | 119.4 / 121.4 | 11 / 11 | 13772 / 13572 |
| 12, 20 ms, 0 | 117.9 / 125.0 | 12 / 12 | 13960 / 13428 |
| 12, 20 ms, 3 | 111.9 / 137.0 | 12 / 12 | 13800 / 13464 |

Handler calls overlapped, with zero unexpected duplicates in these runs.
Drain time tracked backlog more closely than handler delay, consistent with
serialized outcome commits. The effect of retries was inconclusive. Handlers
still need to deduplicate by command ID because a crash can repeat delivery.

The [dispatcher](../../crates/swarm-governor-mcp/src/dispatcher.rs) now limits
concurrent outbound dispatches to 32 by default. Set the limit with
`governor serve --max-concurrent-dispatches <N>`. The largest backlog here was
12 commands, too small to exercise the default limit. To assess that limit,
test queues above 32 against a downstream service with known capacity.

#### Scheduler ticks

Variants 0, 1, and 3 expire none, half, and all of the pending proposals,
respectively. Variant 2 is idle with two jurors on every fourth proposal.
Commits count ledger sequence advances, including checkpoints. Remaining
proposals are those still pending after the tick.

| Pending, jury seats, due | Tick ms | Commits, remaining (both) | Peak KiB |
|---|---:|---:|---:|
| 8, 0, 0 | 0.226 / 0.217 | 0, 8 | 13136 / 12564 |
| 32, 0, 0 | 0.213 / 0.223 | 0, 32 | 13636 / 12948 |
| 32, 16, 0 | 0.243 / 0.215 | 0, 32 | 13612 / 13216 |
| 32, 0, 16 | 298.5 / 286.7 | 32, 16 | 14828 / 14324 |
| 32, 0, 32 | 550.0 / 584.3 | 64, 0 | 14924 / 14484 |

With 32 proposals, an idle tick took about 0.2 ms. Expiring all 32 required
64 commits and took over half a second. Expiry and checkpoint commits dominated
busy ticks. These small scans provide little evidence for adding a scheduler
index. Larger pending sets remain unmeasured.
