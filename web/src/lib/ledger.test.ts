import { expect, test } from "bun:test";
import { InfiniteQueryObserver, QueryClient } from "@tanstack/react-query";
import { ledgerQuery } from "../api/ledger";
import { adminKey, committedQueryKeys } from "../api/queries";
import {
  ALL_EVENT_KINDS,
  type AdminEventItem,
  type AdminHealthResponse,
  type VerificationReport,
} from "../api/types";
import { useGovernorStore } from "../store/useGovernorStore";
import { summarizeEventPayload } from "./format";
import {
  parseSequence,
  selectionPage,
  formatLedgerTime,
  kindGroups,
  ledgerRange,
  nextRange,
  verificationStatus,
} from "./ledger";

test("sequence input accepts genesis and rejects partial, signed or unsafe numbers", () => {
  expect(parseSequence(" 0 ")).toBe(0);
  expect(parseSequence("00022")).toBe(22);
  for (const raw of ["", "1e5", "123x", "-1", "1.5", "0x10", "9007199254740992"])
    expect(parseSequence(raw)).toBeUndefined();
});

test("the kind selector exposes each supported server filter once", () => {
  expect(Object.values(kindGroups).flat().sort()).toEqual([...ALL_EVENT_KINDS].sort());
});

test("cursor requests keep the other bound and respect frozen history in either order", () => {
  const filters = {
    ...useGovernorStore.getInitialState().ledgerFilters,
    fromSeq: "0",
    toSeq: "500",
  };
  const { range } = ledgerRange(filters, 250);
  expect(range).toEqual({ from_seq: 0, to_seq: 250 });
  const page = {
    has_more: true,
    events: [],
    total_ledger_events: 1225,
    next_from_seq: 200,
    next_to_seq: 0,
  };
  expect(nextRange(page, "asc", range)).toEqual({ from_seq: 200, to_seq: 250 });
  expect(nextRange(page, "desc", range)).toEqual({ from_seq: 0, to_seq: 0 });
  expect(nextRange({ ...page, has_more: false }, "desc", range)).toBeUndefined();
  expect(ledgerRange({ ...filters, fromSeq: "501" }, null).error).toBeTruthy();
  expect(ledgerRange({ ...filters, toSeq: "bad" }, null).error).toBeTruthy();
  expect(ledgerRange({ ...filters, toSeq: "2" }, 250).range.to_seq).toBe(2);
});

test("verification requires a fresh matching head and state root", () => {
  const report = {
    verified: true,
    last_seq: 0,
    head_hash_hex: "abc",
    state_root_hash_hex: "123",
  } as VerificationReport;
  const health = { ...report } as AdminHealthResponse;
  expect(verificationStatus(null, health, true, false, null)).toBe("Unchecked");
  expect(verificationStatus(report, health, true, true, null)).toBe("Running");
  expect(verificationStatus(report, health, true, false, null)).toBe("Current");
  expect(verificationStatus(report, health, false, false, null)).toBe("Outdated");
  expect(
    verificationStatus(report, { ...health, last_seq: 1, head_hash_hex: "new" }, true, false, null),
  ).toBe("Outdated");
  for (const field of ["head_hash_hex", "state_root_hash_hex"])
    expect(verificationStatus(report, { ...health, [field]: "changed" }, true, false, null)).toBe(
      "Failed",
    );
  expect(verificationStatus(report, health, true, false, "unavailable")).toBe("Failed");
  expect(verificationStatus({ ...report, verified: false }, health, true, false, null)).toBe(
    "Failed",
  );
});

test("ledger timestamps and summaries make the affected entities visible", () => {
  expect(formatLedgerTime(0)).toBe("1970-01-01 00:00:00 UTC");
  expect(formatLedgerTime(Number.NaN)).toBe("—");
  expect(
    summarizeEventPayload({
      kind: "human_graph_mutation",
      payload: { mutation: { add_member_of: { agent_id: "rita", group_id: "ops" } } },
    } as AdminEventItem),
  ).toBe("Added rita to ops");
  expect(
    summarizeEventPayload({
      kind: "proposal",
      proposal_id: "prop-7",
      payload: { action_type: "deploy_service" },
    } as AdminEventItem),
  ).toBe("Deploy service · prop-7");
  expect(
    summarizeEventPayload({
      kind: "action_outcome",
      payload: { status: "permanent_failure", detail: "Denied" },
    } as AdminEventItem),
  ).toBe("Permanent failure · Denied");
});

test("commits and reconnects refresh live queries but leave a frozen page unchanged", async () => {
  const client = new QueryClient();
  const cfg = { baseUrl: "http://localhost:8788", token: "" };
  const filters = { ...useGovernorStore.getInitialState().ledgerFilters, kind: "vote" as const };
  const original = globalThis.fetch;
  const requests: URL[] = [];
  globalThis.fetch = (async (url: string) => {
    requests.push(new URL(url));
    return Response.json({
      events: [],
      total_ledger_events: 1225,
      has_more: false,
      next_to_seq: null,
      next_from_seq: null,
    });
  }) as typeof fetch;
  const cleanups: (() => void)[] = [];
  try {
    for (const head of [1224, null]) {
      const { options } = ledgerQuery(cfg, 1, filters, head);
      const observer = new InfiniteQueryObserver(client, options);
      cleanups.push(observer.subscribe(() => {}));
      await observer.refetch();
    }
    for (const key of committedQueryKeys("vote"))
      await client.invalidateQueries({ queryKey: adminKey(key, cfg.baseUrl, 1) });
    await client.invalidateQueries({ queryKey: [cfg.baseUrl, 1] });
    expect(requests.map((u) => u.searchParams.get("to_seq"))).toEqual(["1224", null, null, null]);
    for (const url of requests) {
      expect(url.searchParams.get("kind")).toBe("vote");
      expect(url.searchParams.has("include_cbor")).toBe(false);
    }
  } finally {
    for (const unsubscribe of cleanups) unsubscribe();
    client.clear();
    globalThis.fetch = original;
  }
});

test("deep selections skip distant pages but never widen an excluding filter", () => {
  const filters = { ...useGovernorStore.getInitialState().ledgerFilters, kind: "vote" as const };
  expect(selectionPage(0, filters, null, 1225, 1025, true)).toEqual({ ...filters, toSeq: "4" });
  expect(selectionPage(1024, filters, null, 1225, 1025, true)).toBe("next");
  expect(selectionPage(0, { ...filters, fromSeq: "1" }, null, 1225, 1025, true)).toBeNull();
  const asc = { ...filters, order: "asc" as const };
  expect(selectionPage(1100, asc, null, 1225, 199, true)).toEqual({ ...asc, fromSeq: "1096" });
  expect(selectionPage(1100, asc, 1099, 1225, 199, true)).toBeNull();
  expect(selectionPage(1100, asc, null, 1100, 199, true)).toBeNull();
  expect(selectionPage(1100, asc, null, 1225, 199, false)).toBeNull();
});

test("exact agent requests fail closed on a server that returns a partial match", async () => {
  const client = new QueryClient();
  const filters = {
    ...useGovernorStore.getInitialState().ledgerFilters,
    author: "agent:a",
    exactAuthor: true,
  };
  const { options } = ledgerQuery(
    { baseUrl: "http://localhost:8788", token: "" },
    0,
    filters,
    null,
  );
  const original = globalThis.fetch;
  const requests: URL[] = [];
  globalThis.fetch = (async (url: string) => {
    requests.push(new URL(url));
    return Response.json({
      events: [{ author: "agent:ab" }],
      total_ledger_events: 1,
      has_more: false,
    });
  }) as typeof fetch;
  try {
    await expect(client.fetchInfiniteQuery(options)).rejects.toThrow("exact author");
    expect(requests[0].searchParams.get("exact_author")).toBe("true");
    expect(requests[0].searchParams.get("author")).toBe("agent:a");
  } finally {
    globalThis.fetch = original;
    client.clear();
  }
});
