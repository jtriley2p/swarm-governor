import { create } from "zustand";
import type { AdminStreamMessage, EventKind, VerificationReport } from "../api/types";
import type {
  AuthorityScopeFilter,
  LayoutFocusEdge,
  LayoutMode,
  TopologyFrameMode,
} from "../lib/orgTopology";

const BASE_URL_KEY = "governor.adminBaseUrl";
const SESSION_TOKEN_KEY = "governor.adminToken";
const PERSIST_TOKEN_KEY = "governor.persistTokenInSession";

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

export type ActiveTab = "overview" | "topology" | "ledger";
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
  activeTab: ActiveTab;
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

const initialPersist = safeReadSession(PERSIST_TOKEN_KEY) === "1";

export const useGovernorStore = create<GovernorStore>((set) => ({
  adminBaseUrl: safeReadLocal(BASE_URL_KEY),
  adminToken: initialPersist ? safeReadSession(SESSION_TOKEN_KEY) : "",
  persistTokenInSession: initialPersist,
  activeTab: "overview",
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
    const cleanUrl = baseUrl.trim().replace(/\/+$/, "");
    const cleanToken = token.trim();
    try {
      if (cleanUrl) {
        window.localStorage.setItem(BASE_URL_KEY, cleanUrl);
      } else {
        window.localStorage.removeItem(BASE_URL_KEY);
      }
      if (persistInSession) {
        window.sessionStorage.setItem(PERSIST_TOKEN_KEY, "1");
        if (cleanToken) {
          window.sessionStorage.setItem(SESSION_TOKEN_KEY, cleanToken);
        } else {
          window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
        }
      } else {
        window.sessionStorage.removeItem(PERSIST_TOKEN_KEY);
        window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
      }
    } catch {
      // ignore storage errors in private browsing
    }
    set((s) => ({
      adminBaseUrl: cleanUrl,
      adminToken: cleanToken,
      persistTokenInSession: persistInSession,
      streamError: null,
      streamStatus: "connecting",
      streamReconnectNonce: s.streamReconnectNonce + 1,
    }));
  },

  setActiveTab: (activeTab) => set({ activeTab }),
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
      let nextLastSeq = s.streamLastSeq;
      if ("seq" in msg && typeof msg.seq === "number") {
        nextLastSeq = nextLastSeq === null ? msg.seq : Math.max(nextLastSeq, msg.seq);
      } else if ("last_seq" in msg && typeof msg.last_seq === "number") {
        nextLastSeq = nextLastSeq === null ? msg.last_seq : Math.max(nextLastSeq, msg.last_seq);
      }

      let unreadAlertCount = s.unreadAlertCount;
      let seenAlertIds = s.seenAlertIds;
      if (msg.type === "human_alert" && !s.seenAlertIds[msg.alert.id]) {
        unreadAlertCount += 1;
        seenAlertIds = { ...s.seenAlertIds, [msg.alert.id]: true };
      }

      const entry: StreamFeedEntry = {
        id: `${now}-${Math.random().toString(36).slice(2, 8)}`,
        receivedAt: now,
        message: msg,
      };
      const recentStreamFeed =
        msg.type === "sync"
          ? s.recentStreamFeed
          : [entry, ...s.recentStreamFeed].slice(0, 40);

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
        seenAlertIds: nextSeen,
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
