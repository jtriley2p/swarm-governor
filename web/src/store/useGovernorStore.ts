import { create } from "zustand";
import { getEffectiveTargetOrigin, validateAdminToken, validateBaseUrl } from "../api/client";
import type { AdminStreamMessage, EventKind, VerificationReport } from "../api/types";
import type {
  AuthorityScopeFilter,
  LayoutFocusEdge,
  LayoutMode,
  TopologyFrameMode,
} from "../lib/orgTopology";

const BASE_URL_KEY = "governor.adminBaseUrl";
const SESSION_TOKEN_KEY = "governor.adminToken";
const SESSION_TOKEN_ORIGIN_KEY = "governor.adminTokenOrigin";
const PERSIST_TOKEN_KEY = "governor.persistTokenInSession";
export const MAX_SEEN_ALERT_IDS = 2000;

/**
 * Hydrate a session-persisted admin token ONLY when the target base URL is valid AND
 * its effective origin matches the origin bound to the stored session token.
 * Prevents cross-origin bearer token exfiltration when another tab changes `localStorage[BASE_URL_KEY]`
 * or when a legacy/invalid URL falls back to same-origin.
 */
export function hydrateSessionConnection(
  rawBaseUrl: string,
  persistFlag: string,
  rawToken: string,
  storedTokenOrigin: string,
  pageOrigin?: string,
): {
  baseUrl: string;
  adminToken: string;
  persistTokenInSession: boolean;
  tokenOriginMismatch: boolean;
} {
  const persist = persistFlag === "1";
  const validatedUrl = validateBaseUrl(rawBaseUrl);
  const baseUrl = validatedUrl.ok ? validatedUrl.value : "";
  if (!persist || !rawToken) {
    return { baseUrl, adminToken: "", persistTokenInSession: persist, tokenOriginMismatch: false };
  }
  if (!validatedUrl.ok) {
    return { baseUrl: "", adminToken: "", persistTokenInSession: false, tokenOriginMismatch: true };
  }
  const effectiveOrigin = validatedUrl.origin || pageOrigin || getEffectiveTargetOrigin(baseUrl);
  if (!storedTokenOrigin || !effectiveOrigin || storedTokenOrigin !== effectiveOrigin) {
    return { baseUrl, adminToken: "", persistTokenInSession: false, tokenOriginMismatch: true };
  }
  const validatedToken = validateAdminToken(rawToken);
  return {
    baseUrl,
    adminToken: validatedToken.ok ? validatedToken.value : "",
    persistTokenInSession: validatedToken.ok && Boolean(validatedToken.value),
    tokenOriginMismatch: false,
  };
}

export function pruneSeenAlertIds(
  map: Record<number, true>,
  maxEntries = MAX_SEEN_ALERT_IDS,
): Record<number, true> {
  const keys = Object.keys(map);
  if (keys.length <= maxEntries) return map;
  const numericIds = keys
    .map((k) => Number(k))
    .filter((n) => Number.isFinite(n))
    .sort((a, b) => b - a)
    .slice(0, maxEntries);
  const pruned: Record<number, true> = {};
  for (const id of numericIds) {
    pruned[id] = true;
  }
  return pruned;
}

function safeReadLocal(key: string): string {
  try {
    return window.localStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

function safeReadSession(key: string): string {
  try {
    return window.sessionStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

export type ActiveTab = "analytics" | "overview" | "topology" | "ledger";
export type StreamStatus = "connecting" | "live" | "reconnecting" | "auth_error" | "error";

export interface TopologyState {
  frameMode: TopologyFrameMode;
  layoutMode: LayoutMode;
  layoutFocusEdge: LayoutFocusEdge;
  showAllActiveNode: boolean;
  showHierarchyLayer: boolean;
  muteHierarchyOnAuthority: boolean;
  showAuthorityLayer: boolean;
  authorityScopeFilter: AuthorityScopeFilter;
  showIsolationLayer: boolean;
}

export interface LedgerFilters {
  kind: EventKind | "";
  author: string;
  proposalId: string;
  fromSeq: string;
  toSeq: string;
  order: "desc" | "asc";
}

export interface StreamFeedEntry {
  id: string;
  receivedAt: number;
  message: AdminStreamMessage;
}

interface GovernorStore {
  adminBaseUrl: string;
  adminToken: string;
  persistTokenInSession: boolean;
  connectionEpoch: number;
  activeTab: ActiveTab;
  pendingOverviewScrollTarget: string | null;
  connectionModalOpen: boolean;

  streamStatus: StreamStatus;
  streamLastSeq: number | null;
  streamLastEventAt: number | null;
  streamError: string | null;
  streamReconnectNonce: number;

  unreadAlertCount: number;
  seenAlertIds: Record<number, true>;
  recentStreamFeed: StreamFeedEntry[];

  lastVerification: VerificationReport | null;
  lastVerificationAt: number | null;

  ledgerFilters: LedgerFilters;
  selectedEventSeq: number | null;

  topology: TopologyState;
  selectedGroupId: string | null;
  selectedAgentId: string | null;

  setConnection: (baseUrl: string, token: string, persistInSession: boolean) => void;
  setActiveTab: (tab: ActiveTab) => void;
  requestOverviewScroll: (elementId: string) => void;
  clearPendingOverviewScroll: () => void;
  setConnectionModalOpen: (open: boolean) => void;

  setStreamState: (patch: {
    status?: StreamStatus;
    lastSeq?: number | null;
    lastEventAt?: number | null;
    error?: string | null;
  }) => void;
  triggerStreamReconnect: () => void;

  recordStreamMessage: (msg: AdminStreamMessage) => void;
  markAllAlertsRead: (alertIds?: number[]) => void;

  setVerificationResult: (report: VerificationReport | null) => void;

  setLedgerFilters: (patch: Partial<LedgerFilters>) => void;
  resetLedgerFilters: () => void;
  jumpToProposalLedger: (proposalId: string) => void;
  jumpToAgentLedger: (agentId: string) => void;
  jumpToSeqInspector: (seq: number) => void;
  setSelectedEventSeq: (seq: number | null) => void;

  setTopologyState: (patch: Partial<TopologyState>) => void;
  setSelectedGroupId: (groupId: string | null) => void;
  setSelectedAgentId: (agentId: string | null) => void;
  openGroupInTopology: (groupId: string) => void;
}

const DEFAULT_TOPOLOGY: TopologyState = {
  frameMode: "edges",
  layoutMode: "force",
  layoutFocusEdge: "hierarchy",
  showAllActiveNode: true,
  showHierarchyLayer: true,
  muteHierarchyOnAuthority: false,
  showAuthorityLayer: true,
  authorityScopeFilter: "__all__",
  showIsolationLayer: true,
};

const DEFAULT_LEDGER_FILTERS: LedgerFilters = {
  kind: "",
  author: "",
  proposalId: "",
  fromSeq: "",
  toSeq: "",
  order: "desc",
};

const hydratedConnection = hydrateSessionConnection(
  safeReadLocal(BASE_URL_KEY),
  safeReadSession(PERSIST_TOKEN_KEY),
  safeReadSession(SESSION_TOKEN_KEY),
  safeReadSession(SESSION_TOKEN_ORIGIN_KEY),
);
if (hydratedConnection.tokenOriginMismatch) {
  try {
    window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
    window.sessionStorage.removeItem(SESSION_TOKEN_ORIGIN_KEY);
    window.sessionStorage.removeItem(PERSIST_TOKEN_KEY);
  } catch {
    // ignore storage errors
  }
}
const initialPersist = hydratedConnection.persistTokenInSession;
const initialBaseUrl = hydratedConnection.baseUrl;
const initialAdminToken = hydratedConnection.adminToken;

export const useGovernorStore = create<GovernorStore>((set) => ({
  adminBaseUrl: initialBaseUrl,
  adminToken: initialAdminToken,
  persistTokenInSession: initialPersist,
  connectionEpoch: 0,
  activeTab: "overview",
  pendingOverviewScrollTarget: null,
  connectionModalOpen: false,

  streamStatus: "connecting",
  streamLastSeq: null,
  streamLastEventAt: null,
  streamError: null,
  streamReconnectNonce: 0,

  unreadAlertCount: 0,
  seenAlertIds: {},
  recentStreamFeed: [],

  lastVerification: null,
  lastVerificationAt: null,

  ledgerFilters: DEFAULT_LEDGER_FILTERS,
  selectedEventSeq: null,

  topology: DEFAULT_TOPOLOGY,
  selectedGroupId: null,
  selectedAgentId: null,

  setConnection: (baseUrl, token, persistInSession) => {
    const validated = validateBaseUrl(baseUrl);
    if (!validated.ok) {
      set({ streamError: validated.error });
      return;
    }
    const validatedToken = validateAdminToken(token);
    if (!validatedToken.ok) {
      set({ streamError: validatedToken.error });
      return;
    }
    const cleanUrl = validated.value;
    const cleanToken = validatedToken.value;
    try {
      if (cleanUrl) {
        window.localStorage.setItem(BASE_URL_KEY, cleanUrl);
      } else {
        window.localStorage.removeItem(BASE_URL_KEY);
      }
    } catch {
      // ignore localStorage errors in private browsing / quota limits
    }
    try {
      if (persistInSession) {
        window.sessionStorage.setItem(PERSIST_TOKEN_KEY, "1");
        if (cleanToken) {
          const targetOrigin = getEffectiveTargetOrigin(cleanUrl);
          window.sessionStorage.setItem(SESSION_TOKEN_KEY, cleanToken);
          window.sessionStorage.setItem(SESSION_TOKEN_ORIGIN_KEY, targetOrigin);
        } else {
          window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
          window.sessionStorage.removeItem(SESSION_TOKEN_ORIGIN_KEY);
        }
      } else {
        window.sessionStorage.removeItem(PERSIST_TOKEN_KEY);
        window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
        window.sessionStorage.removeItem(SESSION_TOKEN_ORIGIN_KEY);
      }
    } catch {
      // ignore sessionStorage errors in private browsing
    }
    set((s) => ({
      adminBaseUrl: cleanUrl,
      adminToken: cleanToken,
      persistTokenInSession: persistInSession,
      connectionEpoch: s.connectionEpoch + 1,
      streamError: null,
      streamStatus: "connecting",
      streamLastSeq: null,
      streamLastEventAt: null,
      unreadAlertCount: 0,
      seenAlertIds: {},
      recentStreamFeed: [],
      lastVerification: null,
      lastVerificationAt: null,
      selectedEventSeq: null,
      selectedGroupId: null,
      selectedAgentId: null,
      streamReconnectNonce: s.streamReconnectNonce + 1,
    }));
  },

  setActiveTab: (activeTab) => set({ activeTab }),
  requestOverviewScroll: (elementId) =>
    set({ activeTab: "overview", pendingOverviewScrollTarget: elementId }),
  clearPendingOverviewScroll: () => set({ pendingOverviewScrollTarget: null }),
  setConnectionModalOpen: (connectionModalOpen) => set({ connectionModalOpen }),

  setStreamState: (patch) =>
    set((s) => ({
      streamStatus: patch.status ?? s.streamStatus,
      streamLastSeq: patch.lastSeq !== undefined ? patch.lastSeq : s.streamLastSeq,
      streamLastEventAt: patch.lastEventAt !== undefined ? patch.lastEventAt : s.streamLastEventAt,
      streamError: patch.error !== undefined ? patch.error : s.streamError,
    })),

  triggerStreamReconnect: () =>
    set((s) => ({
      streamReconnectNonce: s.streamReconnectNonce + 1,
      streamError: null,
      streamStatus: "connecting",
    })),

  recordStreamMessage: (msg) =>
    set((s) => {
      const now = Date.now();
      const entry: StreamFeedEntry = {
        id: `${now}-${Math.random().toString(36).slice(2, 8)}`,
        receivedAt: now,
        message: msg,
      };
      // A restored ledger can reuse sequence numbers and alert IDs from the old history.
      if (msg.type === "resync_required" && msg.reason === "cursor_ahead") {
        return {
          streamLastSeq: msg.last_seq,
          streamLastEventAt: now,
          unreadAlertCount: 0,
          seenAlertIds: {},
          recentStreamFeed: [entry],
          lastVerification: null,
          lastVerificationAt: null,
          selectedEventSeq: null,
        };
      }
      let nextLastSeq = s.streamLastSeq;
      if ("seq" in msg && typeof msg.seq === "number" && Number.isFinite(msg.seq)) {
        nextLastSeq = nextLastSeq === null ? msg.seq : Math.max(nextLastSeq, msg.seq);
      } else if (
        msg.type === "sync" &&
        typeof msg.last_seq === "number" &&
        Number.isFinite(msg.last_seq) &&
        !msg.catchup_pending &&
        !(msg.caught_up_from !== null && msg.last_seq > msg.caught_up_from)
      ) {
        nextLastSeq = nextLastSeq === null ? msg.last_seq : Math.max(nextLastSeq, msg.last_seq);
      } else if (
        msg.type === "resync_required" &&
        typeof msg.last_seq === "number" &&
        Number.isFinite(msg.last_seq)
      ) {
        nextLastSeq = nextLastSeq === null ? msg.last_seq : Math.max(nextLastSeq, msg.last_seq);
      }

      let unreadAlertCount = s.unreadAlertCount;
      let seenAlertIds = s.seenAlertIds;
      if (
        msg.type === "human_alert" &&
        msg.alert &&
        typeof msg.alert.id === "number" &&
        Number.isFinite(msg.alert.id) &&
        !Object.hasOwn(s.seenAlertIds, msg.alert.id)
      ) {
        unreadAlertCount += 1;
        seenAlertIds = pruneSeenAlertIds({ ...s.seenAlertIds, [msg.alert.id]: true });
      }

      const recentStreamFeed =
        msg.type === "sync" ? s.recentStreamFeed : [entry, ...s.recentStreamFeed].slice(0, 40);

      return {
        streamLastSeq: nextLastSeq,
        streamLastEventAt: now,
        unreadAlertCount,
        seenAlertIds,
        recentStreamFeed,
      };
    }),

  markAllAlertsRead: (alertIds) =>
    set((s) => {
      const nextSeen = { ...s.seenAlertIds };
      if (alertIds) {
        for (const id of alertIds) {
          nextSeen[id] = true;
        }
      }
      return {
        unreadAlertCount: 0,
        seenAlertIds: pruneSeenAlertIds(nextSeen),
      };
    }),

  setVerificationResult: (report) =>
    set({
      lastVerification: report,
      lastVerificationAt: report ? Date.now() : null,
    }),

  setLedgerFilters: (patch) =>
    set((s) => ({
      ledgerFilters: { ...s.ledgerFilters, ...patch },
    })),

  resetLedgerFilters: () => set({ ledgerFilters: DEFAULT_LEDGER_FILTERS }),

  jumpToProposalLedger: (proposalId) =>
    set({
      activeTab: "ledger",
      ledgerFilters: {
        ...DEFAULT_LEDGER_FILTERS,
        proposalId,
        order: "asc",
      },
      selectedEventSeq: null,
      selectedAgentId: null,
      selectedGroupId: null,
    }),

  jumpToAgentLedger: (agentId) =>
    set({
      activeTab: "ledger",
      ledgerFilters: {
        ...DEFAULT_LEDGER_FILTERS,
        author: `agent:${agentId}`,
        order: "desc",
      },
      selectedEventSeq: null,
      selectedAgentId: null,
      selectedGroupId: null,
    }),

  jumpToSeqInspector: (seq) =>
    set({
      activeTab: "ledger",
      selectedEventSeq: seq,
      selectedAgentId: null,
    }),

  setSelectedEventSeq: (selectedEventSeq) => set({ selectedEventSeq }),

  setTopologyState: (patch) =>
    set((s) => ({
      topology: { ...s.topology, ...patch },
    })),

  setSelectedGroupId: (selectedGroupId) => set({ selectedGroupId }),
  setSelectedAgentId: (selectedAgentId) => set({ selectedAgentId }),
  openGroupInTopology: (groupId) =>
    set({
      activeTab: "topology",
      selectedGroupId: groupId,
      selectedAgentId: null,
    }),
}));
