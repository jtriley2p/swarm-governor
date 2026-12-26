import { ALL_EVENT_KINDS, type AnalyticsWindow, type EventKind } from "../api/types";
import { parseSequence } from "../lib/ledger";
import type { ProposalFilter } from "../lib/overview";

export type ActiveTab = "analytics" | "overview" | "topology" | "ledger";
export const inspectorTabs = ["Summary", "Context", "Payload", "Integrity"] as const;

export interface LedgerFilters {
  kind: EventKind | "";
  author: string;
  exactAuthor: boolean;
  proposalId: string;
  fromSeq: string;
  toSeq: string;
  order: "desc" | "asc";
}

export interface Investigation {
  activeTab: ActiveTab;
  overview: {
    filter: ProposalFilter;
    detail: "history" | "usage" | null;
    expanded: string[];
  };
  analytics: { range: AnalyticsWindow; action: string; bucket: number | null };
  selectedGroupId: string | null;
  selectedAgentId: string | null;
  agentActivity: "proposals" | "ballots";
  roster: {
    search: string;
    status: string;
    membership: "" | "direct" | "transitive";
    minStrikes?: number;
  };
  ledgerFilters: LedgerFilters;
  selectedEventSeq: number | null;
  inspectorTab: (typeof inspectorTabs)[number];
  frozenHead: number | null;
}

export const defaults: Investigation = {
  activeTab: "overview",
  overview: { filter: "pending", detail: null, expanded: [] },
  analytics: { range: "24h", action: "", bucket: null },
  selectedGroupId: null,
  selectedAgentId: null,
  agentActivity: "proposals",
  roster: { search: "", status: "", membership: "" },
  ledgerFilters: {
    kind: "",
    author: "",
    exactAuthor: false,
    proposalId: "",
    fromSeq: "",
    toSeq: "",
    order: "desc",
  },
  selectedEventSeq: null,
  inspectorTab: "Summary",
  frozenHead: null,
};

// Only the visible page's investigation belongs in a link. Never serialize the store.
export function investigationSearch(s: Investigation) {
  const p = new URLSearchParams();
  p.set("tab", s.activeTab);
  switch (s.activeTab) {
    case "overview": {
      const { filter, detail, expanded } = s.overview;
      if (filter !== "pending") p.set("status", filter);
      if (detail) p.set("alerts", detail);
      for (const id of expanded) p.append("open", id);
      break;
    }
    case "analytics": {
      const { range, action, bucket } = s.analytics;
      p.set("window", range);
      if (action) p.set("action", action);
      if (bucket !== null) p.set("bucket", String(bucket));
      break;
    }
    case "topology":
      if (s.selectedGroupId) {
        p.set("group", s.selectedGroupId);
        if (s.roster.search) p.set("q", s.roster.search);
        if (s.roster.status) p.set("status", s.roster.status);
        if (s.roster.membership) p.set("membership", s.roster.membership);
        if (s.roster.minStrikes) p.set("strikes", String(s.roster.minStrikes));
      }
      if (s.selectedAgentId) {
        p.set("agent", s.selectedAgentId);
        if (s.agentActivity === "ballots") p.set("activity", "ballots");
      }
      break;
    case "ledger": {
      const f = s.ledgerFilters;
      p.set("order", f.order);
      if (f.kind) p.set("kind", f.kind);
      if (f.author) p.set("author", f.author);
      if (f.exactAuthor && f.author) p.set("exact", "1");
      if (f.proposalId) p.set("proposal", f.proposalId);
      if (f.fromSeq) p.set("from", f.fromSeq);
      if (f.toSeq) p.set("to", f.toSeq);
      if (s.frozenHead !== null) p.set("frozen", String(s.frozenHead));
      if (s.selectedEventSeq !== null) {
        p.set("seq", String(s.selectedEventSeq));
        if (s.inspectorTab !== "Summary") p.set("view", s.inspectorTab);
      }
      break;
    }
  }
  return "?" + p.toString();
}

export function readInvestigation(search: string): Partial<Investigation> {
  const p = new URLSearchParams(search);
  const value = (key: string) => p.get(key) ?? "";
  const number = (key: string) => parseSequence(value(key)) ?? null;
  const activeTab = value("tab");
  switch (activeTab) {
    case "ledger": {
      const author = value("author");
      return {
        activeTab,
        ledgerFilters: {
          order: value("order") === "asc" ? "asc" : "desc",
          kind: ALL_EVENT_KINDS.find((k) => k === value("kind")) ?? "",
          author,
          exactAuthor: !!author && value("exact") === "1",
          proposalId: value("proposal"),
          fromSeq: value("from"),
          toSeq: value("to"),
        },
        selectedEventSeq: number("seq"),
        frozenHead: number("frozen"),
        inspectorTab: inspectorTabs.find((t) => t === value("view")) ?? "Summary",
      };
    }
    case "analytics": {
      const range = value("window");
      return {
        activeTab,
        analytics: {
          range: range === "1h" || range === "7d" ? range : "24h",
          action: value("action"),
          bucket: number("bucket"),
        },
      };
    }
    case "topology": {
      const agent = value("agent");
      const membership = value("membership");
      const strikes = number("strikes");
      return {
        activeTab,
        selectedGroupId: value("group") || null,
        roster: {
          search: value("q"),
          status: ["active", "suspended", "expelled"].includes(value("status"))
            ? value("status")
            : "",
          membership: membership === "direct" || membership === "transitive" ? membership : "",
          minStrikes: strikes && strikes <= 3 ? strikes : undefined,
        },
        selectedAgentId: agent && agent !== "." && agent !== ".." ? agent : null,
        agentActivity: value("activity") === "ballots" ? "ballots" : "proposals",
      };
    }
    default: {
      const filter = value("status");
      const detail = value("alerts");
      return {
        activeTab: "overview",
        overview: {
          filter: filter === "all" || filter === "resolved" ? filter : "pending",
          detail: detail === "history" || detail === "usage" ? detail : null,
          expanded: [...new Set(p.getAll("open").filter(Boolean))],
        },
      };
    }
  }
}
