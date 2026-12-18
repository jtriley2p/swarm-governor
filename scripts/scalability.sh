#!/usr/bin/env bash
# Run from the workspace root. Each process reports its high-water RSS including setup.
set -euo pipefail
bench_binary() {
    cargo bench --locked --no-run --message-format=json --bench "$@" |
        python3 -c 'import json,sys
paths = [m["executable"] for m in map(json.loads,sys.stdin)
         if m.get("executable") and "bench" in m["target"]["kind"]]
assert len(paths)==1, paths
print(paths[0])'
}
kernel=$(bench_binary kernel -p swarm-governor-core --features allocation-stats)
for size in 1000 10000 100000; do
    ARCHIVE_SIZE=$size /usr/bin/time -f '%M KiB' "$kernel"
done
bin=$(bench_binary runtime -p swarm-governor-mcp)
while read -r workload size variant; do
    echo "$workload $size $variant"
    SCALE_CASE=$workload SIZE=$size VARIANT=$variant /usr/bin/time -f '%M KiB' "$bin"
done <<'CASES'
replay 8 0
replay 32 0
replay 32 4
tick 8 0
tick 32 0
tick 32 2
tick 32 1
tick 32 3
recovery 4 0
recovery 16 0
recovery 16 1
recovery 16 2
CASES
