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

export function actionLabel(action: string) {
  const words = action.replaceAll("_", " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function graphChange(mutation: unknown) {
  if (!mutation || typeof mutation !== "object") return "Graph updated";
  const [name, edge] = Object.entries(mutation)[0] ?? [];
  if (!name || !edge || typeof edge !== "object") return "Graph updated";
  switch (name) {
    case "add_group":
      return `Added group ${edge.id}`;
    case "add_member_of":
      return `Added ${edge.agent_id} to ${edge.group_id}`;
    case "remove_member_of":
      return `Removed ${edge.agent_id} from ${edge.group_id}`;
    case "add_sub_group_of":
    case "remove_sub_group_of":
      return `${name.startsWith("add") ? "Added" : "Removed"} subgroup link · ${edge.child} → ${edge.parent}`;
    case "add_isolated_from":
    case "remove_isolated_from":
      return `${name.startsWith("add") ? "Added" : "Removed"} isolation · ${edge.group_a} and ${edge.group_b}`;
    case "add_authority_over":
    case "remove_authority_over":
      return `${name.startsWith("add") ? "Granted" : "Removed"} authority · ${edge.source?.agent ?? edge.source?.group} → ${edge.target}`;
    default:
      return actionLabel(name);
  }
}

export function summarizeEventPayload(ev: AdminEventItem): string {
  const p = ev.payload ?? {};
  if (p.decode_error) return "Payload could not be decoded";
  const proposal = ev.proposal_id ?? p.proposal_id;
  const reason = p.reason ? ` · ${p.reason}` : "";
  switch (ev.kind) {
    case "genesis":
      return `Constitution v${p.constitution_version ?? "?"} · ${p.group_count ?? "?"} groups · ${p.agent_count ?? "?"} agents`;
    case "proposal":
      return `${actionLabel(String(p.action_type ?? "Proposal"))} · ${proposal}`;
    case "vote":
      return `${proposal} → ${formatVoteChoice(p.value, "Choice unavailable")}${reason}`;
    case "escalate":
      return `${p.severity ?? "Escalation"} · ${p.summary ?? ""}`;
    case "checkpoint":
      return `Checkpoint #${p.checkpoint_id} covers through #${p.covers_seq}`;
    case "action_outcome":
      return `${actionLabel(String(p.status ?? "Outcome"))} · ${p.detail || shortHash(String(p.command_id ?? ""))}`;
    case "juror_replaced":
      return `${p.old_juror} → ${p.new_juror}${proposal ? " · " + proposal : ""}${reason}`;
    case "proposal_expired":
      return `${proposal} expired`;
    case "expel":
    case "lift_sanction":
    case "reset_strikes":
      return `${p.agent_id}${reason}`;
    case "register_agent":
      return `Registered ${p.agent_id} · ${p.pubkey_alg}`;
    case "rotate_agent_key":
      return `${p.agent_id} → ${p.new_pubkey_alg}`;
    case "suspension_lifted":
      return `Reinstated ${p.agent_id}`;
    case "emergency_pause":
    case "emergency_resume":
      return String(p.reason ?? "Human root command");
    case "human_graph_mutation":
      return graphChange(p.mutation);
    default:
      return "See decoded payload";
  }
}

export function formatProposalOutcome(outcome: unknown): {
  label: string;
  isPassed: boolean;
} {
  if (outcome === "pending") return { label: "Pending", isPassed: false };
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
