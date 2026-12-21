import { streamPresentation } from "../lib/dashboardStatus";
import { useGovernorStore } from "../store/useGovernorStore";

export function StreamIndicator({ showLabel = false }: { showLabel?: boolean }) {
  const status = useGovernorStore((s) => s.streamStatus);
  const stream = streamPresentation[status];
  return (
    <span className={`flint-eyebrow flex items-center gap-1 ${stream.color}`}>
      {showLabel && <span className="text-[var(--color-text-subtle)] max-sm:sr-only">Stream </span>}
      <span
        className={`h-2 w-2 bg-current ${status === "live" ? "flint-beacon" : ""}`}
        aria-hidden="true"
      />
      {stream.label}
    </span>
  );
}
