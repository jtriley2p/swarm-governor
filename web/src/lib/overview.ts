import type {
  AdminStreamMessage,
  AlertsResponse,
  AnalyticsResponse,
  EventKind,
  LeafSummary,
  ProposalSummary,
  ProposalsResponse,
} from "../api/types";
import { actionLabel, computeClockOffsetSecs, formatCountdown } from "./format";

export type ProposalFilter = "pending" | "resolved" | "all";

export function proposalParams(status: ProposalFilter, cursor?: string) {
  return {
    status,
    limit: 50,
    cursor,
    order: status === "pending" ? ("deadline" as const) : undefined,
  };
}

export function mergeProposals(
  pages: Pick<ProposalsResponse, "proposals">[],
  filter: ProposalFilter,
) {
  // A stage change can move an item across the deadline cursor between requests.
  const byId = new Map<string, ProposalSummary>();
  for (const page of pages) {
    for (const proposal of page.proposals) byId.set(proposal.id, proposal);
  }
  const proposals = Array.from(byId.values());
  if (filter === "pending")
    proposals.sort(
      (a, b) => a.stage_expires_at - b.stage_expires_at || a.created_seq - b.created_seq,
    );
  return proposals;
}

export function proposalTime(
  page: Pick<ProposalsResponse, "server_time" | "paused_at"> & { receivedAt: number },
  now: number,
) {
  return page.paused_at ?? now + computeClockOffsetSecs(page.server_time, page.receivedAt);
}

export function timerLabel(deadline: number, now: number, paused: boolean) {
  const remaining = deadline - now;
  if (paused) return `Paused · ${formatCountdown(remaining)}`;
  return remaining <= 0 ? "Due" : formatCountdown(remaining);
}

export function awaitingVotes(p: ProposalSummary, leaf: LeafSummary) {
  return p.status === "pending" && leaf.stage_idx === p.active_stage && leaf.outcome === "pending";
}

export function reserveLabel(count: number | null) {
  if (count === null) return "Reserves unknown";
  if (count === 0) return "No reserves";
  return count === 1 ? "1 reserve" : `${count} reserves`;
}

export { actionLabel };

export const IMMINENT_SECONDS = 60;
export function proposalWarnings(
  pending: ProposalSummary[],
  now: number,
  paused: boolean,
  report?: AnalyticsResponse,
) {
  const warnings = [];
  const loaded = new Set<string>();
  for (const p of pending) {
    loaded.add(p.id);
    const depleted = p.leaves.filter(
      (l) => awaitingVotes(p, l) && l.sortition?.remaining_reserve_count === 0,
    );
    const due = !paused && p.stage_expires_at - now <= IMMINENT_SECONDS;
    if (due || depleted.length)
      warnings.push({
        id: p.id,
        action: p.action_type,
        deadline: due ? p.stage_expires_at : null,
        policies: depleted.map((l) => l.sub_policy_id),
      });
  }
  // Analytics ranks depleted juries first across *all* pending pages.
  for (const item of report?.attention ?? []) {
    if (loaded.has(item.id)) continue;
    const due = !paused && item.expires_at - now <= IMMINENT_SECONDS;
    if (item.no_reserve || due)
      warnings.push({
        id: item.id,
        action: item.action_type,
        deadline: due ? item.expires_at : null,
        policies: item.no_reserve ? ["Jury"] : [],
      });
  }
  return warnings;
}

export function rateUsage(alerts: AlertsResponse | undefined, now: number) {
  return Object.entries(alerts?.agent_saturation ?? {}).flatMap(([agent, sat]) => {
    const used = sat.recent_timestamps.filter((t) => t > now - sat.window_secs).length;
    return used ? [{ agent, used, max: sat.max_count, near: used * 5 >= sat.max_count * 4 }] : [];
  });
}

const eventLabels: Record<EventKind, string> = {
  genesis: "Ledger initialized",
  emergency_pause: "Governance paused",
  emergency_resume: "Governance resumed",
  register_agent: "Agent registered",
  expel: "Agent expelled",
  rotate_agent_key: "Agent key rotated",
  lift_sanction: "Sanction lifted",
  reset_strikes: "Strikes reset",
  human_graph_mutation: "Organization changed",
  proposal: "Proposal opened",
  vote: "Vote cast",
  escalate: "Escalated to a human",
  proposal_expired: "Proposal expired",
  juror_replaced: "Juror replaced",
  suspension_lifted: "Suspension lifted",
  action_outcome: "Delivery outcome recorded",
  checkpoint: "Checkpoint recorded",
};

export function activitySummary(m: AdminStreamMessage) {
  switch (m.type) {
    case "event_committed":
      return {
        text: [eventLabels[m.kind], m.proposal_id, m.author].filter(Boolean).join(" · "),
        seq: m.seq,
      };
    case "checkpoint":
      return {
        text: `Checkpoint ${m.checkpoint_id} covers events through #${m.covers_seq}`,
        seq: m.seq,
      };
    case "human_alert":
      return { text: `Human alert · ${m.alert.message}`, seq: m.alert.seq };
    case "revocation":
      return { text: `Key revoked · ${m.receipt.agent_id}`, seq: m.receipt.revoked_seq };
    case "effect_status":
      return {
        text: `${actionLabel(m.action_type)} · ${m.handler_id} · ${m.status.replaceAll("_", " ")}`,
        seq: m.resolving_seq,
      };
    case "resync_required":
      return { text: `Resync requested · ${m.reason.replaceAll("_", " ")}`, seq: m.last_seq };
    case "sync":
      return { text: "Stream synchronized", seq: m.last_seq };
  }
}
