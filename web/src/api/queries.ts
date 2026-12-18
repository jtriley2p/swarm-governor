import type { AdminStreamMessage } from "./types";
export type Resource =
  | "analytics"
  | "health"
  | "events"
  | "eventDetail"
  | "agents"
  | "agentDetail"
  | "orgSummary"
  | "proposals"
  | "effects"
  | "alerts"
  | "revocations"
  | "checkpoints";
export function adminKey(resource: Resource, url: string, epoch: number, ...args: unknown[]) {
  return [url, epoch, resource, ...args] as const;
}
export function refreshKeys(url: string, epoch: number, resources: Resource[]) {
  return resources.length ? resources.map((k) => adminKey(k, url, epoch)) : [[url, epoch] as const];
}
export function invalidations(msg: AdminStreamMessage): Resource[] {
  switch (msg.type) {
    case "sync":
    case "resync_required":
      return [];
    case "event_committed":
      return committedQueryKeys(msg.kind);
    case "checkpoint":
      return ["health", "checkpoints"];
    case "human_alert":
      return ["alerts", "health"];
    case "revocation":
      return ["revocations", "orgSummary", "agents", "agentDetail", "proposals", "analytics"];
    case "effect_status":
      return ["effects", "health"];
  }
}
export function committedQueryKeys(kind: string): Resource[] {
  const toInvalidate: Resource[] = ["health", "events"];
  const organizationChanged =
    kind === "proposal_expired" ||
    kind === "register_agent" ||
    kind === "expel" ||
    kind === "rotate_agent_key" ||
    kind === "lift_sanction" ||
    kind === "reset_strikes" ||
    kind === "human_graph_mutation" ||
    kind === "suspension_lifted" ||
    kind === "vote" ||
    kind === "proposal";
  if (
    organizationChanged ||
    kind === "juror_replaced" ||
    kind === "emergency_pause" ||
    kind === "emergency_resume"
  ) {
    toInvalidate.push("proposals", "analytics");
  }
  if (organizationChanged) {
    toInvalidate.push("orgSummary", "agents", "agentDetail");
  }
  if (
    kind === "action_outcome" ||
    kind === "escalate" ||
    kind === "proposal" ||
    kind === "vote" ||
    kind === "proposal_expired" ||
    kind === "emergency_resume"
  ) {
    toInvalidate.push("effects");
  }
  if (kind === "escalate") {
    toInvalidate.push("alerts", "agentDetail");
  }
  return toInvalidate;
}
