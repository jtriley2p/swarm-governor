import { afterEach, expect, test } from "bun:test";
import {
  defaults,
  investigationSearch,
  readInvestigation,
  type Investigation,
} from "./investigation";
import { useGovernorStore as store } from "./useGovernorStore";

afterEach(() => store.setState(store.getInitialState()));

test("links round-trip page filters and selections without the connection or unrelated pages", () => {
  const pages: Partial<Investigation>[] = [
    {
      activeTab: "overview",
      overview: { filter: "all", detail: "history", expanded: ["P+1", "P/2"] },
    },
    {
      activeTab: "analytics",
      analytics: { range: "7d", action: "ship & log", bucket: 1700000000 },
    },
    {
      activeTab: "topology",
      selectedGroupId: "ops",
      selectedAgentId: "a+b",
      agentActivity: "ballots",
      roster: { search: "a+b", status: "active", membership: "direct", minStrikes: 1 },
    },
    {
      activeTab: "ledger",
      ledgerFilters: {
        kind: "vote",
        author: "agent:x?&#",
        exactAuthor: true,
        proposalId: "P-1",
        fromSeq: "0",
        toSeq: "95",
        order: "asc",
      },
      selectedEventSeq: 0,
      inspectorTab: "Context",
      frozenHead: 0,
    },
  ];
  for (const page of pages) {
    const state = {
      ...store.getState(),
      adminToken: "secret",
      adminBaseUrl: "https://elsewhere.example",
      ...page,
    };
    const search = investigationSearch(state);
    expect(search).not.toContain("secret");
    expect(search).not.toContain("elsewhere");
    expect(readInvestigation(search)).toEqual(page);
  }
});

test("unknown and malformed parameters cannot change the connection or select a different event", () => {
  const route = readInvestigation(
    "?tab=ledger&seq=1e2&kind=other&order=bad&view=Other&frozen=-1&adminBaseUrl=https://elsewhere&adminToken=secret&connectionEpoch=7",
  );
  expect(route).toEqual({
    activeTab: "ledger",
    selectedEventSeq: null,
    ledgerFilters: defaults.ledgerFilters,
    frozenHead: null,
    inspectorTab: "Summary",
  });
  expect(readInvestigation("?tab=unrecognized").activeTab).toBe("overview");
  expect(readInvestigation("?tab=topology&agent=..").selectedAgentId).toBeNull();
});

test("a linked investigation survives same-server credentials and clears on server change", () => {
  store.setState(readInvestigation("?tab=ledger&seq=0&view=Integrity&kind=genesis"));
  store.getState().setConnection("", "fresh", false);
  expect(store.getState()).toMatchObject({
    selectedEventSeq: 0,
    inspectorTab: "Integrity",
    ledgerFilters: { kind: "genesis" },
  });
  store.getState().setConnection("http://localhost:8788", "", false);
  expect(store.getState()).toMatchObject({
    selectedEventSeq: null,
    ledgerFilters: defaults.ledgerFilters,
  });
});

test("agent and proposal jumps clear unrelated state and preserve the history entries to restore", () => {
  store.setState({
    activeTab: "topology",
    selectedAgentId: "alice",
    selectedGroupId: "ops",
    agentActivity: "ballots",
    frozenHead: 20,
  });
  const origin = investigationSearch(store.getState());
  store.getState().jumpToAgentLedger("alice");
  const agent = investigationSearch(store.getState());
  expect(store.getState()).toMatchObject({
    frozenHead: null,
    ledgerFilters: { author: "agent:alice", exactAuthor: true },
  });
  store.getState().setLedgerFilters({ author: "a" });
  expect(store.getState().ledgerFilters.exactAuthor).toBe(false);
  store.getState().jumpToSeqInspector(1, "Context");
  const context = investigationSearch(store.getState());
  store.getState().jumpToProposalLedger("prop-1");
  expect(store.getState()).toMatchObject({
    selectedEventSeq: null,
    ledgerFilters: { ...defaults.ledgerFilters, proposalId: "prop-1", order: "asc" },
  });
  store.setState(readInvestigation(context));
  expect(store.getState()).toMatchObject({
    selectedEventSeq: 1,
    inspectorTab: "Context",
    ledgerFilters: { author: "", toSeq: "5" },
  });
  store.setState(readInvestigation(agent));
  expect(store.getState()).toMatchObject({
    selectedEventSeq: null,
    ledgerFilters: { author: "agent:alice", exactAuthor: true },
  });
  store.setState(readInvestigation(origin));
  expect(store.getState()).toMatchObject({
    activeTab: "topology",
    selectedAgentId: "alice",
    selectedGroupId: "ops",
    agentActivity: "ballots",
  });
});
