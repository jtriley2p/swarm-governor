import type {
  AdminHealthResponse,
  AnalyticsResponse,
  AnalyticsWindow,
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

export type BaseUrlValidation =
  | {
      ok: true;
      value: string;
      origin: string | null;
      isCrossOrigin: boolean;
    }
  | {
      ok: false;
      error: string;
    };

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "::1" || lower === "[::1]";
}

export function validateBaseUrl(raw: string): BaseUrlValidation {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, value: "", origin: null, isCrossOrigin: false };
  }
  if (trimmed.startsWith("//") || !/^https?:\/\//i.test(trimmed)) {
    return {
      ok: false,
      error: "Admin base URL must be empty (same origin) or start with http:// or https://",
    };
  }
  // Inspect the raw path BEFORE `new URL()` resolves dot-segments so literal traversal
  // (`../`), encoded traversal (`%2e`, `%2f`, `%5c`, `%25`), and matrix params (`;`) are rejected.
  const schemeEnd = trimmed.indexOf("://");
  const rawAfterAuthority = schemeEnd >= 0 ? trimmed.slice(schemeEnd + 3) : trimmed;
  const firstSlash = rawAfterAuthority.indexOf("/");
  if (firstSlash >= 0) {
    const rawPath = rawAfterAuthority.slice(firstSlash).split(/[?#]/, 1)[0];
    if (
      rawPath.includes("\\") ||
      rawPath.includes(";") ||
      /%(?:2e|2f|5c|25)/i.test(rawPath) ||
      rawPath.split("/").some((seg) => seg === "." || seg === "..")
    ) {
      return { ok: false, error: "Path traversal segments are not permitted in Admin base URL" };
    }
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "Invalid Admin base URL" };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: "Only http:// and https:// URLs are permitted" };
  }
  if (parsed.username || parsed.password) {
    return {
      ok: false,
      error: "Embedded credentials (userinfo) are not permitted in Admin base URL",
    };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, error: "Query strings and fragments are not permitted in Admin base URL" };
  }
  if (parsed.protocol === "http:" && !isLoopbackHost(parsed.hostname)) {
    return {
      ok: false,
      error:
        "Cleartext http:// is only allowed for loopback hosts; use https:// for remote servers",
    };
  }
  const cleanPath = parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");
  if (
    cleanPath.includes("\\") ||
    cleanPath.includes(";") ||
    /%(?:2e|2f|5c|25)/i.test(cleanPath) ||
    cleanPath.split("/").some((seg) => seg === "." || seg === "..")
  ) {
    return { ok: false, error: "Path traversal segments are not permitted in Admin base URL" };
  }
  const value = `${parsed.origin}${cleanPath}`;
  const isCrossOrigin =
    typeof window !== "undefined" &&
    typeof window.location?.origin === "string" &&
    parsed.origin !== window.location.origin;

  return { ok: true, value, origin: parsed.origin, isCrossOrigin };
}

export function getEffectiveTargetOrigin(baseUrl: string): string {
  const res = validateBaseUrl(baseUrl);
  if (res.ok && res.origin) return res.origin;
  if (typeof window !== "undefined" && typeof window.location?.origin === "string") {
    return window.location.origin;
  }
  return "";
}

export function normalizeBaseUrl(raw: string): string {
  const res = validateBaseUrl(raw);
  return res.ok ? res.value : "";
}

export function buildAdminUrl(
  baseUrl: string,
  path: string,
  params?: Record<string, string | number | boolean | undefined | null>,
): string {
  const validated = validateBaseUrl(baseUrl);
  if (!validated.ok) {
    throw new ApiError(0, "invalid_base_url", validated.error);
  }
  const url = `${validated.value}${path}`;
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

export type TokenValidation =
  | {
      ok: true;
      value: string;
    }
  | {
      ok: false;
      error: string;
    };

/**
 * Validates that an admin bearer token (after trimming surrounding whitespace)
 * contains only printable ASCII non-whitespace characters (0x21..=0x7E).
 * Rejects CR/LF/control chars and non-ASCII code points that crash `fetch()`
 * or enable HTTP header injection.
 */
export function validateAdminToken(raw: string): TokenValidation {
  const trimmed = raw.replace(/^ +| +$/g, "");
  if (!trimmed) {
    return { ok: true, value: "" };
  }
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) {
      return {
        ok: false,
        error:
          "Bearer token must contain only printable ASCII characters (no spaces, newlines, control, or non-ASCII characters)",
      };
    }
  }
  return { ok: true, value: trimmed };
}

export function buildAuthHeaders(token: string): Record<string, string> {
  const validated = validateAdminToken(token);
  if (!validated.ok) {
    throw new ApiError(0, "invalid_token", validated.error);
  }
  const headers: Record<string, string> = {};
  if (validated.value) {
    headers["Authorization"] = `Bearer ${validated.value}`;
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
    cache: "no-store",
    redirect: "error",
    referrerPolicy: "no-referrer",
    credentials: "omit",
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

export function fetchAgentDetail(cfg: AdminClientConfig, agentId: string, signal?: AbortSignal) {
  return fetchAdminJson<AgentDetailResponse>(
    cfg,
    `/admin/agents/${encodeURIComponent(agentId)}`,
    undefined,
    signal,
  );
}

export interface FetchProposalsParams {
  order?: "deadline";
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
      order: params.order,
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
  exact_author?: boolean;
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
      exact_author: params.exact_author ? "true" : undefined,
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
  return fetchAdminJson<RevocationsResponse>(cfg, "/admin/revocations", { order: "desc" }, signal);
}

export function fetchCheckpoints(cfg: AdminClientConfig, signal?: AbortSignal) {
  return fetchAdminJson<CheckpointsResponse>(cfg, "/admin/checkpoints", undefined, signal);
}

export function fetchAnalytics(
  cfg: AdminClientConfig,
  window: AnalyticsWindow,
  action: string,
  signal?: AbortSignal,
) {
  return fetchAdminJson<AnalyticsResponse>(
    cfg,
    "/admin/analytics",
    { window, action_type: action || undefined },
    signal,
  );
}
