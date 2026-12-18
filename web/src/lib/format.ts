import type { AdminEventItem, EventKind } from "../api/types";

export function shortHash(hex: string | null | undefined, head = 8, tail = 6): string {
  if (!hex) return "—";
  const safeHead = Math.max(0, Math.floor(head));
  const safeTail = Math.max(0, Math.floor(tail));
  if (safeTail === 0) {
    if (hex.length <= safeHead + 1) return hex;
    return `${hex.slice(0, safeHead)}…`;
  }
  if (hex.length <= safeHead + safeTail + 3) return hex;
  return `${hex.slice(0, safeHead)}…${hex.slice(-safeTail)}`;
}

export function formatUnixTs(unixSecs: number | null | undefined): string {
  if (unixSecs === null || unixSecs === undefined || !Number.isFinite(unixSecs) || unixSecs <= 0) {
    return "—";
  }
  const d = new Date(unixSecs * 1000);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleTimeString(undefined, {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatUnixDateTime(unixSecs: number | null | undefined): string {
  if (unixSecs === null || unixSecs === undefined || !Number.isFinite(unixSecs) || unixSecs <= 0) {
    return "—";
  }
  const d = new Date(unixSecs * 1000);
  if (Number.isNaN(d.getTime())) return "—";
  return d
    .toISOString()
    .replace("T", " ")
    .replace(/\.\d{3}Z$/, "Z");
}

export function formatCountdown(remainingSecs: number): string {
  if (!Number.isFinite(remainingSecs) || remainingSecs <= 0) return "00:00";
  const total = Math.floor(remainingSecs);
  const hrs = Math.floor(total / 3600);
  const mins = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  return hrs > 0 ? `${hrs}:${pad(mins)}:${pad(secs)}` : `${pad(mins)}:${pad(secs)}`;
}

/**
 * Computes `server_time - local_time_at_fetch` in whole seconds using TanStack Query's
 * `dataUpdatedAt` timestamp so cached query age does not skew countdowns.
 */
export function computeClockOffsetSecs(
  serverTime: number | null | undefined,
  dataUpdatedAtMs: number,
): number {
  if (
    serverTime === null ||
    serverTime === undefined ||
    !Number.isFinite(serverTime) ||
    !Number.isFinite(dataUpdatedAtMs) ||
    dataUpdatedAtMs <= 0
  ) {
    return 0;
  }
  return serverTime - Math.floor(dataUpdatedAtMs / 1000);
}

/**
 * Safely extracts a vote choice label from an untyped event `payload.value`.
 */
export function formatVoteChoice(val: unknown, fallback = ""): string {
  if (val !== null && typeof val === "object" && "choice" in val) {
    return String((val as { choice?: unknown }).choice);
  }
  if (typeof val === "string") {
    return val;
  }
  if (val === undefined || val === null) {
    return fallback;
  }
  try {
    return JSON.stringify(val) ?? fallback;
  } catch {
    return String(val);
  }
}

export function formatEventKindBadge(kind: EventKind): {
  label: string;
  className: string;
} {
  switch (kind) {
    case "genesis":
    case "proposal":
      return { label: kind, className: "flint-badge flint-badge-bright" };
    case "checkpoint":
    case "emergency_resume":
    case "lift_sanction":
    case "suspension_lifted":
    case "reset_strikes":
      return { label: kind, className: "flint-badge flint-badge-success" };
    case "escalate":
    case "expel":
    case "emergency_pause":
      return { label: kind, className: "flint-badge flint-badge-danger" };
    case "juror_replaced":
    case "proposal_expired":
      return { label: kind, className: "flint-badge flint-badge-warning" };
    default:
      return { label: kind, className: "flint-badge" };
  }
}

export function summarizeEventPayload(ev: AdminEventItem): string {
  const p = ev.payload ?? {};
  switch (ev.kind) {
    case "genesis":
      return `v${String(p.constitution_version ?? 2)} · ${String(p.group_count ?? 0)} groups · ${String(p.agent_count ?? 0)} agents`;
    case "proposal":
      return `action=${String(p.action_type ?? "?")}`;
    case "vote": {
      const choice = formatVoteChoice(p.value, "");
      return `${String(p.proposal_id ?? "")} → ${choice}${p.reason ? ` ("${String(p.reason).slice(0, 48)}")` : ""}`;
    }
    case "escalate":
      return `[${String(p.severity ?? "high")}] ${String(p.summary ?? "")}`;
    case "checkpoint":
      return `CP #${String(p.checkpoint_id ?? "?")} covers seq #${String(p.covers_seq ?? "?")}`;
    case "action_outcome":
      return `${String(p.status ?? "?")} cmd=${shortHash(String(p.command_id ?? ""), 8, 4)}${p.detail ? ` (${String(p.detail).slice(0, 48)})` : ""}`;
    case "juror_replaced":
      return `${String(p.old_juror ?? "?")} → ${String(p.new_juror ?? "?")} (${String(p.reason ?? "?")})`;
    case "proposal_expired":
      return `expired ${String(p.proposal_id ?? "")}`;
    case "expel":
    case "lift_sanction":
    case "reset_strikes":
      return `agent=${String(p.agent_id ?? "?")}${p.reason ? ` · ${String(p.reason)}` : ""}`;
    case "register_agent":
      return `agent=${String(p.agent_id ?? "?")} (${String(p.pubkey_alg ?? "?")})`;
    case "rotate_agent_key":
      return `agent=${String(p.agent_id ?? "?")} → ${String(p.new_pubkey_alg ?? "?")}`;
    case "suspension_lifted":
      return `agent=${String(p.agent_id ?? "?")}`;
    case "emergency_pause":
    case "emergency_resume":
      return String(p.reason ?? "human_root command");
    case "human_graph_mutation":
      return JSON.stringify(p.mutation ?? p).slice(0, 80);
    default:
      return JSON.stringify(p).slice(0, 80);
  }
}

export function formatProposalOutcome(outcome: unknown): {
  label: string;
  isPassed: boolean;
} {
  if (outcome === "passed") {
    return { label: "Passed", isPassed: true };
  }
  if (outcome && typeof outcome === "object" && "failed" in outcome) {
    const failed = (outcome as { failed: unknown }).failed;
    if (typeof failed === "string") {
      return { label: `Failed (${failed})`, isPassed: false };
    }
    if (failed && typeof failed === "object") {
      const code = "code" in failed && typeof failed.code === "string" ? failed.code : "unknown";
      return { label: `Failed (${code})`, isPassed: false };
    }
  }
  return { label: outcome ? JSON.stringify(outcome) : "Pending", isPassed: false };
}
