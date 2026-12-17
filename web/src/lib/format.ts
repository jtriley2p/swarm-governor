import type { AdminEventItem, EventKind } from "../api/types";

export function shortHash(hex: string | null | undefined, head = 8, tail = 6): string {
  if (!hex) return "—";
  if (hex.length <= head + tail + 3) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

export function formatUnixTs(unixSecs: number | null | undefined): string {
  if (!unixSecs) return "—";
  const d = new Date(unixSecs * 1000);
  return d.toLocaleTimeString(undefined, {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatUnixDateTime(unixSecs: number | null | undefined): string {
  if (!unixSecs) return "—";
  const d = new Date(unixSecs * 1000);
  return d.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, "Z");
}

export function formatCountdown(remainingSecs: number): string {
  if (remainingSecs <= 0) return "00:00";
  const hrs = Math.floor(remainingSecs / 3600);
  const mins = Math.floor((remainingSecs % 3600) / 60);
  const secs = Math.floor(remainingSecs % 60);
  const pad = (n: number) => String(n).padStart(2, "0");
  return hrs > 0 ? `${hrs}:${pad(mins)}:${pad(secs)}` : `${pad(mins)}:${pad(secs)}`;
}

export function formatEventKindBadge(kind: EventKind): {
  label: string;
  className: string;
} {
  switch (kind) {
    case "genesis":
      return { label: "genesis", className: "bg-indigo-500/15 text-indigo-300 border-indigo-500/30" };
    case "proposal":
      return { label: "proposal", className: "bg-sky-500/15 text-sky-300 border-sky-500/30" };
    case "vote":
      return { label: "vote", className: "bg-cyan-500/15 text-cyan-300 border-cyan-500/30" };
    case "checkpoint":
      return { label: "checkpoint", className: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30" };
    case "escalate":
      return { label: "escalate", className: "bg-rose-500/20 text-rose-300 border-rose-500/40" };
    case "expel":
    case "emergency_pause":
      return { label: kind, className: "bg-rose-500/15 text-rose-300 border-rose-500/30" };
    case "emergency_resume":
    case "lift_sanction":
    case "suspension_lifted":
    case "reset_strikes":
      return { label: kind, className: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30" };
    case "juror_replaced":
    case "proposal_expired":
      return { label: kind, className: "bg-amber-500/15 text-amber-300 border-amber-500/30" };
    case "action_outcome":
      return { label: "action_outcome", className: "bg-violet-500/15 text-violet-300 border-violet-500/30" };
    case "human_graph_mutation":
    case "register_agent":
    case "rotate_agent_key":
      return { label: kind, className: "bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/30" };
    default:
      return { label: kind, className: "bg-slate-800 text-slate-300 border-slate-700" };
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
      const val = p.value as Record<string, unknown> | undefined;
      const choice = val && "choice" in val ? String(val.choice) : JSON.stringify(val ?? "");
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
      const firstKey = Object.keys(failed)[0];
      return { label: `Failed (${firstKey ?? "rejected"})`, isPassed: false };
    }
  }
  return { label: outcome ? JSON.stringify(outcome) : "Pending", isPassed: false };
}
