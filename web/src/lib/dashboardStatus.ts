import type { AdminHealthResponse } from "../api/types";
import type { StreamStatus } from "../store/useGovernorStore";

export const streamPresentation = {
  live: { label: "Live", color: "text-[var(--color-status-success)]" },
  connecting: { label: "Connecting", color: "text-[var(--color-status-warning)]" },
  reconnecting: { label: "Reconnecting", color: "text-[var(--color-status-warning)]" },
  auth_error: { label: "Auth required", color: "text-[var(--color-status-danger)]" },
  error: { label: "Offline", color: "text-[var(--color-status-danger)]" },
} satisfies Record<StreamStatus, { label: string; color: string }>;

export function governanceStatus(
  health: Pick<AdminHealthResponse, "mode" | "last_seq"> | undefined,
  healthStale: boolean,
  streamStatus: StreamStatus,
  streamLastSeq: number | null,
) {
  if (health?.mode !== "active" && health?.mode !== "paused") {
    return { label: "Unknown", current: false };
  }
  const current =
    !healthStale &&
    streamStatus === "live" &&
    (streamLastSeq === null || health.last_seq >= streamLastSeq);
  const mode = health.mode === "paused" ? "Paused" : "Active";
  return { label: current ? mode : `${mode} · stale`, current };
}
