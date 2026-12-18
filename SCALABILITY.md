# Scalability measurements

Run `scripts/scalability.sh` at the workspace root with Bash, Python 3, GNU time and Cargo. The script builds the locked release benches and prints individual samples. Regular Criterion runs still work. To reproduce the original archive with this harness, restore the archive representation, iterator, serde and insertion in state.rs from d166c9a, keeping the test-only seed helper.

Measured on 2026-12-18 on a shared DO-Premium-Intel VM with two CPUs, 7.8 GiB RAM and no swap, rustc 1.100.1. Numbers are medians. Peak RSS is the process high-water mark in KiB across setup and samples. It includes the fixture and allocator retention. Compare trends on the same machine. These small samples give no tail-latency guarantees.

## Resolution

Seven applications of the same pre-ingested deciding vote to a retained five-agent snapshot, using mock signatures. Synthetic history copies a real resolved proposal with distinct IDs and folds each into the digest. Setup and result destruction are excluded. The allocation counter is enabled only for these runs and adds overhead per allocation.

The old shared BTreeMap copied keys and Arc handles for the entire archive on insertion. The persistent imbl ordered map copies the modified tree path. It adds dependencies and tree traversal overhead. Proposal bodies still occupy memory proportional to history. Sorted serialization and digest folding are unchanged. The kernel test pins the pre-change canonical hash of a 256-entry archive and checks round-trip equality, ordering and snapshot isolation.

## Runtime

Three fresh fixtures per case, ten agents, generated ECDSA P-384 keys, fixed policies, payloads and event timestamps, local temporary SQLite WAL with synchronous FULL. Setup is outside timing. SIZE counts seeded proposals. VARIANT selects the following cases.

- Replay measures GovernorRuntime::open against an already open, warm store and checks the resulting root. The variant is the checkpoint stride in proposals, with zero disabling checkpoints.
- Recovery resolves three of every four proposals before opening. Variants 0 and 1 simulate 1 and 20 ms local handlers. Variant 2 adds one transient failure per four unique commands at 20 ms with 1 ms initial backoff. Drain includes durable outcomes and polling at 1 ms intervals. Duplicate counts exclude expected retries.
- Tick variants 0, 1 and 3 expire none, half and all proposals. Variant 2 is idle with two jurors on every fourth proposal. Commits count sequence advances including checkpoints. Backlog counts pending proposals after the tick.

## Results and decisions

Each pair gives original / persistent map, run sequentially after builds and tests finished.

| Archived | Resolution µs | Allocated bytes | Peak KiB |
|---:|---:|---:|---:|
| 1,000 | 179 / 75 | 134475 / 61449 | 10624 / 10752 |
| 10,000 | 1270 / 78 | 815019 / 62181 | 59392 / 58624 |
| 100,000 | 24598 / 70 | 7620283 / 62877 | 545280 / 538112 |

Keep structural sharing. At 100k the measured vote allocates 99.2% fewer bytes. Peak RSS barely moves because the retained proposals dominate. The timing includes allocator instrumentation and should not be extrapolated to production throughput.

| Replay events (checkpoints) | Ready ms | Events/s | Peak KiB |
|---|---:|---:|---:|
| 9 (0) | 19.8 / 20.1 | 454 / 448 | 12644 / 12080 |
| 33 (0) | 51.2 / 52.1 | 645 / 633 | 13048 / 12508 |
| 41 (8) | 69.4 / 73.4 | 591 / 559 | 13128 / 12560 |

Full verified replay grows with event count. The eight extra checkpoints add work including root verification. These short warm runs do not isolate crypto or justify changing trust or startup semantics.

| Pending, delay, retries | Drain ms | Median peak handlers | Peak KiB |
|---|---:|---:|---:|
| 3, 1 ms, 0 | 34.9 / 30.9 | 2 / 2 | 12216 / 12000 |
| 12, 1 ms, 0 | 119.4 / 121.4 | 11 / 11 | 13772 / 13572 |
| 12, 20 ms, 0 | 117.9 / 125.0 | 12 / 12 | 13960 / 13428 |
| 12, 20 ms, 3 | 111.9 / 137.0 | 12 / 12 | 13800 / 13464 |

Zero unexpected duplicate calls. Handler waits overlap. Drain tracks backlog more closely than delay, consistent with serialized outcome commits. The retry difference is inconclusive. Keep dispatch unchanged for now. Concurrency reached the full backlog, so test larger queues against an explicit downstream capacity before selecting a limit. Handlers still need command-ID deduplication across crashes.

| Pending, jury seats, due | Tick ms | Commits, remaining (both) | Peak KiB |
|---|---:|---:|---:|
| 8, 0, 0 | 0.226 / 0.217 | 0, 8 | 13136 / 12564 |
| 32, 0, 0 | 0.213 / 0.223 | 0, 32 | 13636 / 12948 |
| 32, 16, 0 | 0.243 / 0.215 | 0, 32 | 13612 / 13216 |
| 32, 0, 16 | 298.5 / 286.7 | 32, 16 | 14828 / 14324 |
| 32, 0, 32 | 550.0 / 584.3 | 64, 0 | 14924 / 14484 |

Expiry and checkpoint commits dominate busy ticks. No evidence for a scheduler index at these sizes. Larger pending sets and cold ledgers remain unmeasured.
