import { create } from "zustand";
import {
  fetchVerify,
  getEffectiveTargetOrigin,
  validateAdminToken,
  validateBaseUrl,
} from "../api/client";
import type {
  AdminStreamMessage,
  EventKind,
  StoredHumanAlert,
  VerificationReport,
} from "../api/types";
import type {
  AuthorityScopeFilter,
  LayoutFocusEdge,
  LayoutMode,
  TopologyFrameMode,
} from "../lib/orgTopology";
import { defaults, type ActiveTab, type Investigation, type LedgerFilters } from "./investigation";

export type { ActiveTab, LedgerFilters } from "./investigation";

const BASE_URL_KEY = "governor.adminBaseUrl";
const HIDE_ADDRESS_KEY = "governor.hideServerAddress";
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

export interface StreamFeedEntry {
  id: string;
  receivedAt: number;
  message: AdminStreamMessage;
}

interface GovernorStore extends Investigation {
  adminBaseUrl: string;
  serverAddressHidden: boolean;
  toggleServerAddress: () => void;
  adminToken: string;
  persistTokenInSession: boolean;
  connectionEpoch: number;
  ledgerVisit: number;
  pendingOverviewScrollTarget: string | null;
  connectionModalOpen: boolean;

  streamStatus: StreamStatus;
  streamLastSeq: number | null;
  streamLastEventAt: number | null;
  streamError: string | null;
  streamReconnectNonce: number;

  unreadAlertCount: number;
  unreadAlerts: StoredHumanAlert[];
  seenAlertIds: Record<number, true>;
  recentStreamFeed: StreamFeedEntry[];

  lastVerification: VerificationReport | null;
  lastVerificationAt: number | null;
  verifying: boolean;
  verificationError: string | null;

  topology: TopologyState;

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

  verifyLedger: () => Promise<void>;

  setLedgerFilters: (patch: Partial<LedgerFilters>) => void;
  resetLedgerFilters: () => void;
  jumpToLedger: (kind?: EventKind) => void;
  jumpToProposalLedger: (proposalId: string) => void;
  jumpToAgentLedger: (agentId: string) => void;
  jumpToSeqInspector: (seq: number, tab?: Investigation["inspectorTab"]) => void;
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

function ledgerVisit(
  state: GovernorStore,
  filters: Partial<LedgerFilters>,
  seq: number | null = null,
  tab: Investigation["inspectorTab"] = "Summary",
) {
  return {
    activeTab: "ledger" as const,
    ledgerVisit: state.ledgerVisit + 1,
    frozenHead: null,
    inspectorTab: tab,
    ledgerFilters: { ...defaults.ledgerFilters, ...filters },
    selectedEventSeq: seq,
    selectedAgentId: null,
    selectedGroupId: null,
  };
}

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

export const useGovernorStore = create<GovernorStore>((set, get) => ({
  adminBaseUrl: initialBaseUrl,
  serverAddressHidden: safeReadLocal(HIDE_ADDRESS_KEY) !== "0",
  toggleServerAddress: () => {
    const hidden = !get().serverAddressHidden;
    try {
      window.localStorage.setItem(HIDE_ADDRESS_KEY, hidden ? "1" : "0");
    } catch {
      // Keep the toggle usable when browser storage is blocked.
    }
    set({ serverAddressHidden: hidden });
  },
  adminToken: initialAdminToken,
  persistTokenInSession: initialPersist,
  connectionEpoch: 0,
  ...defaults,
  ledgerVisit: 0,
  pendingOverviewScrollTarget: null,
  connectionModalOpen: false,

  streamStatus: "connecting",
  streamLastSeq: null,
  streamLastEventAt: null,
  streamError: null,
  streamReconnectNonce: 0,

  unreadAlertCount: 0,
  unreadAlerts: [],
  seenAlertIds: {},
  recentStreamFeed: [],

  lastVerification: null,
  lastVerificationAt: null,
  verifying: false,
  verificationError: null,

  topology: DEFAULT_TOPOLOGY,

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
      unreadAlerts: [],
      seenAlertIds: {},
      recentStreamFeed: [],
      lastVerification: null,
      lastVerificationAt: null,
      verifying: false,
      verificationError: null,
      // Re-authentication on the same server should resume a shared link.
      ...(s.adminBaseUrl === cleanUrl ? {} : { ...defaults, activeTab: s.activeTab }),
      streamReconnectNonce: s.streamReconnectNonce + 1,
    }));
  },

  setActiveTab: (activeTab) => set({ activeTab, pendingOverviewScrollTarget: null }),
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
          // Retire cached pages, event details and outstanding verification requests.
          connectionEpoch: s.connectionEpoch + 1,
          streamStatus: "connecting",
          streamLastSeq: msg.last_seq,
          streamLastEventAt: now,
          unreadAlertCount: 0,
          unreadAlerts: [],
          seenAlertIds: {},
          recentStreamFeed: [entry],
          lastVerification: null,
          lastVerificationAt: null,
          verifying: false,
          verificationError: null,
          ...defaults,
          activeTab: s.activeTab,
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
      let unreadAlerts = s.unreadAlerts;
      let seenAlertIds = s.seenAlertIds;
      if (
        msg.type === "human_alert" &&
        msg.alert &&
        typeof msg.alert.id === "number" &&
        Number.isFinite(msg.alert.id) &&
        !Object.hasOwn(s.seenAlertIds, msg.alert.id)
      ) {
        unreadAlertCount += 1;
        // Match the inbox history limit, independent of stream feed eviction or HTTP errors.
        unreadAlerts = [msg.alert, ...unreadAlerts].slice(0, 100);
        seenAlertIds = pruneSeenAlertIds({ ...s.seenAlertIds, [msg.alert.id]: true });
      }

      const recentStreamFeed =
        msg.type === "sync" ? s.recentStreamFeed : [entry, ...s.recentStreamFeed].slice(0, 40);

      return {
        streamLastSeq: nextLastSeq,
        streamLastEventAt: now,
        unreadAlertCount,
        unreadAlerts,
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
        unreadAlerts: [],
        seenAlertIds: pruneSeenAlertIds(nextSeen),
      };
    }),

  verifyLedger: async () => {
    const { adminBaseUrl, adminToken, connectionEpoch, verifying } = get();
    if (verifying) return;
    set({ verifying: true, verificationError: null });
    try {
      const report = await fetchVerify({ baseUrl: adminBaseUrl, token: adminToken });
      if (get().connectionEpoch !== connectionEpoch) return;
      if (!report.verified) throw new Error("The server could not verify the ledger.");
      set({ lastVerification: report, lastVerificationAt: Date.now(), verifying: false });
    } catch (error) {
      if (get().connectionEpoch !== connectionEpoch) return;
      set({
        verifying: false,
        verificationError: error instanceof Error ? error.message : "Verification failed",
      });
    }
  },

  setLedgerFilters: (patch) =>
    set((s) => ({
      ledgerFilters: {
        ...s.ledgerFilters,
        ...patch,
        ...(patch.author !== undefined ? { exactAuthor: false } : {}),
      },
      selectedEventSeq: null,
    })),

  resetLedgerFilters: () => set({ ledgerFilters: defaults.ledgerFilters, selectedEventSeq: null }),

  jumpToLedger: (kind) => set((s) => ledgerVisit(s, { kind: kind ?? "" })),
  jumpToProposalLedger: (proposalId) => set((s) => ledgerVisit(s, { proposalId, order: "asc" })),
  jumpToAgentLedger: (agentId) =>
    set((s) => ledgerVisit(s, { author: `agent:${agentId}`, exactAuthor: true })),
  jumpToSeqInspector: (seq, tab) =>
    set((s) => {
      // Include the requested row and its immediate successors on the first page.
      const nearHead =
        s.streamLastSeq !== null && s.streamLastSeq >= seq && s.streamLastSeq - seq <= 4;
      const toSeq = nearHead ? "" : String(Math.min(Number.MAX_SAFE_INTEGER, seq + 4));
      return ledgerVisit(s, { toSeq }, seq, tab);
    }),

  setSelectedEventSeq: (selectedEventSeq) =>
    set((s) => ({
      selectedEventSeq,
      inspectorTab: s.selectedEventSeq === null ? "Summary" : s.inspectorTab,
    })),

  setTopologyState: (patch) =>
    set((s) => ({
      topology: { ...s.topology, ...patch },
    })),

  setSelectedGroupId: (selectedGroupId) => set({ selectedGroupId, roster: defaults.roster }),
  setSelectedAgentId: (selectedAgentId) => set({ selectedAgentId, agentActivity: "proposals" }),
  openGroupInTopology: (groupId) =>
    set({
      activeTab: "topology",
      selectedGroupId: groupId,
      roster: defaults.roster,
      selectedAgentId: null,
    }),
}));
