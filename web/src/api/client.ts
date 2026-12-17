import type {
  AdminHealthResponse,
  AgentDetailResponse,
  AgentsResponse,
  AlertsResponse,
  CheckpointsResponse,
  EffectsResponse,
  EventsResponse,
  OrgSummaryResponse,
  ProposalsResponse,
  RevocationsResponse,
  VerificationReport,
} from "./types";

export interface AdminClientConfig {
  baseUrl: string;
  token: string;
}

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export function normalizeBaseUrl(raw: string): string {
  return raw.trim().replace(/\/+$/, "");
}

export function buildAdminUrl(baseUrl: string, path: string, params?: Record<string, string | number | boolean | undefined | null>): string {
  const cleanBase = normalizeBaseUrl(baseUrl);
  const url = `${cleanBase}${path}`;
  if (!params) return url;
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v).trim() !== "") {
      sp.set(k, String(v));
    }
  }
  const qs = sp.toString();
  return qs ? `${url}?${qs}` : url;
}

export function buildAuthHeaders(token: string): Record<string, string> {
  const headers: Record<string, string> = {};
  const trimmed = token.trim();
  if (trimmed) {
    headers["Authorization"] = `Bearer ${trimmed}`;
  }
  return headers;
}

async function fetchAdminJson<T>(
  cfg: AdminClientConfig,
  path: string,
  params?: Record<string, string | number | boolean | undefined | null>,
  signal?: AbortSignal,
): Promise<T> {
  const url = buildAdminUrl(cfg.baseUrl, path, params);
  const res = await fetch(url, {
    method: "GET",
    headers: {
      Accept: "application/json",
      ...buildAuthHeaders(cfg.token),
    },
    signal,
  });

  if (!res.ok) {
    let code = "http_error";
    let message = `${res.status} ${res.statusText}`;
    try {
      const body = (await res.json()) as { code?: string; error?: string };
      if (body.code) code = body.code;
      if (body.error) message = body.error;
    } catch {
      // keep default HTTP status message
    }
    throw new ApiError(res.status, code, message);
  }

  return (await res.json()) as T;
}

export function fetchHealth(cfg: AdminClientConfig, signal?: AbortSignal) {
  return fetchAdminJson<AdminHealthResponse>(cfg, "/admin/health", undefined, signal);
}

export function fetchVerify(cfg: AdminClientConfig, signal?: AbortSignal) {
  return fetchAdminJson<VerificationReport>(cfg, "/admin/verify", undefined, signal);
}

export function fetchOrgSummary(cfg: AdminClientConfig, signal?: AbortSignal) {
  return fetchAdminJson<OrgSummaryResponse>(cfg, "/admin/org/summary", undefined, signal);
}

export interface FetchAgentsParams {
  group?: string;
  status?: string;
  min_strikes?: number;
  membership?: "direct" | "transitive" | "";
  q?: string;
  cursor?: string;
  limit?: number;
}

export function fetchAgents(
  cfg: AdminClientConfig,
  params: FetchAgentsParams = {},
  signal?: AbortSignal,
) {
  return fetchAdminJson<AgentsResponse>(
    cfg,
    "/admin/agents",
    {
      group: params.group,
      status: params.status,
      min_strikes: params.min_strikes,
      membership: params.membership || undefined,
      q: params.q,
      cursor: params.cursor,
      limit: params.limit,
    },
    signal,
  );
}

export function fetchAgentDetail(
  cfg: AdminClientConfig,
  agentId: string,
  signal?: AbortSignal,
) {
  return fetchAdminJson<AgentDetailResponse>(
    cfg,
    `/admin/agents/${encodeURIComponent(agentId)}`,
    undefined,
    signal,
  );
}

export interface FetchProposalsParams {
  status?: "pending" | "resolved" | "all";
  action_type?: string;
  cursor?: string;
  limit?: number;
}

export function fetchProposals(
  cfg: AdminClientConfig,
  params: FetchProposalsParams = {},
  signal?: AbortSignal,
) {
  return fetchAdminJson<ProposalsResponse>(
    cfg,
    "/admin/proposals",
    {
      status: params.status,
      action_type: params.action_type,
      cursor: params.cursor,
      limit: params.limit,
    },
    signal,
  );
}

export interface FetchEventsParams {
  from_seq?: number;
  to_seq?: number;
  kind?: string;
  author?: string;
  proposal_id?: string;
  limit?: number;
  order?: "asc" | "desc";
  include_cbor?: boolean;
}

export function fetchEvents(
  cfg: AdminClientConfig,
  params: FetchEventsParams = {},
  signal?: AbortSignal,
) {
  return fetchAdminJson<EventsResponse>(
    cfg,
    "/admin/events",
    {
      from_seq: params.from_seq,
      to_seq: params.to_seq,
      kind: params.kind,
      author: params.author,
      proposal_id: params.proposal_id,
      limit: params.limit,
      order: params.order,
      include_cbor: params.include_cbor ? "true" : undefined,
    },
    signal,
  );
}

export function fetchEffects(cfg: AdminClientConfig, signal?: AbortSignal) {
  return fetchAdminJson<EffectsResponse>(cfg, "/admin/effects", undefined, signal);
}

export function fetchAlerts(cfg: AdminClientConfig, limit = 100, signal?: AbortSignal) {
  return fetchAdminJson<AlertsResponse>(cfg, "/admin/alerts", { limit }, signal);
}

export function fetchRevocations(cfg: AdminClientConfig, signal?: AbortSignal) {
  return fetchAdminJson<RevocationsResponse>(cfg, "/admin/revocations", undefined, signal);
}

export function fetchCheckpoints(cfg: AdminClientConfig, signal?: AbortSignal) {
  return fetchAdminJson<CheckpointsResponse>(cfg, "/admin/checkpoints", undefined, signal);
}
