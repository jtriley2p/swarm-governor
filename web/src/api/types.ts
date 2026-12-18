export type GovernanceMode = "active" | "paused";

export type EventKind =
  | "genesis"
  | "emergency_pause"
  | "emergency_resume"
  | "register_agent"
  | "expel"
  | "rotate_agent_key"
  | "lift_sanction"
  | "reset_strikes"
  | "human_graph_mutation"
  | "proposal"
  | "vote"
  | "escalate"
  | "proposal_expired"
  | "juror_replaced"
  | "suspension_lifted"
  | "action_outcome"
  | "checkpoint";

export const ALL_EVENT_KINDS: EventKind[] = [
  "genesis",
  "proposal",
  "vote",
  "escalate",
  "checkpoint",
  "action_outcome",
  "proposal_expired",
  "juror_replaced",
  "suspension_lifted",
  "register_agent",
  "expel",
  "rotate_agent_key",
  "lift_sanction",
  "reset_strikes",
  "human_graph_mutation",
  "emergency_pause",
  "emergency_resume",
];

export interface EscalationRateLimit {
  max_count: number;
  window_secs: number;
}

export interface AdminHealthResponse {
  mode: GovernanceMode;
  paused_at: number | null;
  last_seq: number;
  last_timestamp: number;
  head_hash_hex: string;
  state_root_hash_hex: string;
  last_checkpoint_id: number;
  agent_count: number;
  group_count: number;
  proposal_count: number;
  pending_proposals_count: number;
  resolved_proposals_count: number;
  pending_effects_count: number;
  escalation_rate_limit: EscalationRateLimit | null;
  server_time: number;
}

export interface VerificationReport {
  verified: boolean;
  event_count: number;
  last_seq: number;
  head_hash_hex: string;
  state_root_hash_hex: string;
  last_checkpoint_id: number;
  agent_count: number;
  proposal_count: number;
  pending_effects_count: number;
}

export type GroupKind = "pod" | "role" | "jury_pool" | "council";

export interface GroupSummary {
  id: string;
  kind: GroupKind;
  metadata: Record<string, string>;
  direct_member_count: number;
  active_proposal_count?: number;
  counts: {
    active: number;
    suspended: number;
    expelled: number;
    total_strikes: number;
  };
}

export interface ActionSummary {
  action_type: string;
  scope: string | null;
  proposers: string;
}

export interface AuthorityEdgeSummary {
  source: { kind: "agent" | "group"; id: string };
  target: string;
  weight: string;
  weight_raw: number;
  scope: string | null;
}

export interface OrgSummaryResponse {
  last_seq: number;
  totals: {
    agents: number;
    active: number;
    suspended: number;
    expelled: number;
    total_strikes: number;
    groups: number;
  };
  all_active?: {
    active: number;
    active_proposal_count: number;
  };
  action_scopes?: string[];
  actions?: ActionSummary[];
  groups: GroupSummary[];
  sub_group_of: { child: string; parent: string }[];
  authority_over: AuthorityEdgeSummary[];
  isolated_from: [string, string][];
}

interface AgentIdentity {
  id: string;
  status: "active" | "suspended" | "expelled";
  suspended_until: number | null;
  strikes: number;
  pubkey_alg: string;
  direct_groups: string[];
  effective_groups: string[];
  metadata: Record<string, string>;
}

export interface AgentSummaryItem extends AgentIdentity {
  pubkey_bytes_len?: number;
  pubkey_hex_prefix: string;
  escalation_count_in_window: number;
  escalation_max_count: number;
  escalation_window_secs?: number;
}

export interface AgentBallotItem {
  seq: number;
  timestamp: number;
  proposal_id: string | null;
  event_hash_hex: string;
  payload: Record<string, unknown>;
}

export interface AgentDetailResponse extends AgentIdentity {
  pubkey_bytes_len: number;
  pubkey_hex: string;
  pubkey_hash_hex: string;
  direct_authority_edges: AuthorityEdgeSummary[];
  inherited_authority_edges: AuthorityEdgeSummary[];
  escalation: {
    count_in_window: number;
    max_count: number;
    window_secs: number;
    recent_timestamps: number[];
    all_timestamps: number[];
  };
  recent_proposals: ProposalSummary[];
  recent_ballots: AgentBallotItem[];
  server_time: number;
}

interface CursorPage {
  total_matched: number;
  next_cursor: string | null;
  has_more: boolean;
}

export interface AgentsResponse extends CursorPage {
  agents: AgentSummaryItem[];
}

export interface SeatedJurorSummary {
  agent_id: string;
  seat_assigned_at: number;
  replace_at: number;
  has_voted: boolean;
  agent_status: "active" | "suspended" | "expelled" | "unknown";
}

export interface SortitionSummary {
  k: number | null;
  seated_jurors: SeatedJurorSummary[];
  ever_seated_count: number;
  remaining_reserve_count: number | null;
}

export interface LeafSummary {
  sub_policy_id: string;
  stage_idx: number;
  outcome: unknown;
  rule_kind: string | null;
  target_group: string | null;
  is_sortition: boolean;
  ballot_count: number;
  eligible_count: number;
  cast_weight: string;
  total_weight: string;
  tally_summary: Record<string, unknown> | null;
  sortition: SortitionSummary | null;
}

export interface ProposalSummary {
  id: string;
  action_type: string;
  proposer: string;
  created_seq: number;
  created_at: number;
  active_stage: number;
  total_stages: number;
  stage_opened_at: number;
  stage_expires_at: number;
  ttl_secs: number | null;
  t_replace_secs: number | null;
  supersedes: string | null;
  excluded_voters: string[];
  status: "pending" | "resolved";
  outcome: unknown;
  resolved_at: number | null;
  resolved_seq: number | null;
  params: Record<string, unknown>;
  leaves: LeafSummary[];
}

export interface ProposalsResponse extends CursorPage {
  paused_at: number | null;
  proposals: ProposalSummary[];
  server_time: number;
}

export interface EventSignatureSummary {
  alg: string;
  bytes_len: number;
  hex_prefix: string;
  hex?: string;
}

export interface AdminEventItem {
  seq: number;
  event_hash_hex: string;
  prev_hash_hex: string;
  timestamp: number;
  author: string;
  author_nonce: number;
  recent_checkpoint_hex: string;
  kind: EventKind;
  proposal_id: string | null;
  signature: EventSignatureSummary;
  payload: Record<string, unknown>;
  cbor_hex?: string;
}

export interface EventsResponse {
  events: AdminEventItem[];
  total_ledger_events: number;
  has_more: boolean;
  next_from_seq: number | null;
  next_to_seq: number | null;
}

export interface StoredHumanAlert {
  id: number;
  code: string;
  message: string;
  proposal_id: string | null;
  seq: number;
  created_at: number;
}

export interface AgentEscalationSaturation {
  used: number;
  max_count: number;
  window_secs: number;
  recent_timestamps: number[];
}

export interface AlertsResponse {
  total: number;
  alerts: StoredHumanAlert[];
  escalation_rate_limit: EscalationRateLimit;
  agent_saturation: Record<string, AgentEscalationSaturation>;
  server_time: number;
}

export interface PendingEffectItem {
  command_id: string;
  proposal_id: string | null;
  action_type: string;
  handler_id: string;
  resolving_seq: number;
  emitted_at: number;
  in_flight: boolean;
  params: Record<string, unknown>;
}

export interface ActionOutcomeItem {
  seq: number;
  timestamp: number;
  command_id: string;
  status: "succeeded" | "permanent_failure";
  detail: string | null;
}

export interface EffectsResponse {
  pending_effects: PendingEffectItem[];
  recent_outcomes: ActionOutcomeItem[];
}

export interface RevocationReceipt {
  agent_id: string;
  pubkey_alg: string;
  pubkey_hex: string;
  revoked_seq: number;
  timestamp: number;
  signature_hex: string;
}

export interface RevocationsResponse {
  total: number;
  revocations: RevocationReceipt[];
}

export interface AdminCheckpointRecord {
  seq: number;
  timestamp: number;
  checkpoint_id: number;
  covers_seq: number;
  covers_head_hash_hex: string;
  state_root_hash_hex: string;
  checkpoint_hash_hex: string;
  event_hash_hex: string;
}

export interface CheckpointsResponse {
  checkpoints: AdminCheckpointRecord[];
}

export type AdminStreamMessage =
  | {
      type: "sync";
      last_seq: number;
      last_checkpoint_id: number;
      mode: GovernanceMode;
      caught_up_from: number | null;
      catchup_pending?: boolean;
      server_time: number;
    }
  | {
      type: "resync_required";
      reason: string;
      skipped?: number;
      after_seq?: number;
      last_seq: number;
    }
  | {
      type: "event_committed";
      seq: number;
      event_hash_hex: string;
      timestamp: number;
      kind: EventKind;
      author: string;
      proposal_id?: string;
      mode: GovernanceMode;
    }
  | {
      type: "checkpoint";
      seq: number;
      checkpoint_id: number;
      covers_seq: number;
      state_root_hash_hex: string;
      timestamp: number;
    }
  | {
      type: "human_alert";
      alert: StoredHumanAlert;
    }
  | {
      type: "revocation";
      receipt: RevocationReceipt;
    }
  | {
      type: "effect_status";
      command_id: string;
      proposal_id?: string;
      action_type: string;
      handler_id: string;
      status: string;
      detail?: string;
      resolving_seq: number;
      timestamp: number;
    };

export type AnalyticsWindow = "1h" | "24h" | "7d";

export interface DecisionBucket {
  start: number;
  opened: number;
  resolved: number;
  passed: number;
  opened_ids: string[];
  resolved_ids: string[];
}

export interface AnalyticsResponse {
  last_seq: number;
  server_time: number;
  paused_at: number | null;
  actions: string[];
  bucket_secs: number;
  buckets: DecisionBucket[];
  pending: number;
  failures: Record<string, number>;
  p50_secs: number | null;
  p95_secs: number | null;
  participation: {
    group: string;
    seats: number;
    ballots: number;
    eligible_weight: string;
    cast_weight: string;
  }[];
  attention: {
    id: string;
    action_type: string;
    expires_at: number;
    stage: number;
    unvoted: number;
    no_reserve: boolean;
  }[];
  jury: {
    active: number;
    unvoted: number;
    no_reserve: number;
    silent: number;
    sanctioned: number;
    response_p50_secs: number | null;
    responses: number;
  };
}
