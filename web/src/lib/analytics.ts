import type { DecisionBucket } from "../api/types";

export function decisionTotals(buckets: DecisionBucket[]) {
  return buckets.reduce(
    (sum, b) => ({
      opened: sum.opened + b.opened,
      resolved: sum.resolved + b.resolved,
      passed: sum.passed + b.passed,
    }),
    { opened: 0, resolved: 0, passed: 0 },
  );
}

export function durationLabel(seconds: number | null) {
  if (seconds === null) return "—";
  if (seconds < 60) return `${seconds}s`;
  if (seconds % 3600 === 0) return `${seconds / 3600}h`;
  if (seconds % 60 === 0) return `${seconds / 60}m`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  return `${Math.floor(seconds / 3600)}h ${Math.floor(seconds / 60) % 60}m`;
}

// Decimal weights stay exact through rounding to a tenth of a percent.
function scaled(value: string | number) {
  const [units, fraction = ""] = String(value).split(".");
  return BigInt(units + fraction.padEnd(6, "0"));
}

export function percent(part: string | number, total: string | number) {
  const denominator = scaled(total);
  if (denominator === 0n) return "—";
  return `${Number((scaled(part) * 1000n + denominator / 2n) / denominator) / 10}%`;
}
