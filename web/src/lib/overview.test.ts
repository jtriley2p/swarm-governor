import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { OverviewPage } from "../pages/OverviewPage";
import { useGovernorStore } from "../store/useGovernorStore";
import { adminKey } from "../api/queries";
import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { AnalyticsResponse, AlertsResponse, ProposalSummary } from "../api/types";
import { ProposalDetails } from "../components/overview/ProposalRow";
import {
  activitySummary,
  mergeProposals,
  proposalParams,
  proposalTime,
  proposalWarnings,
  rateUsage,
  reserveLabel,
  timerLabel,
} from "./overview";

test("overview uses server totals, pages, active leaves and frozen deadlines", () => {
  const client = new QueryClient();
  const { adminBaseUrl, connectionEpoch } = useGovernorStore.getInitialState();
  client.setQueryData(adminKey("alerts", adminBaseUrl, connectionEpoch), {
    alerts: [],
    total: 450,
    server_time: 1000,
    agent_saturation: { a: { used: 1, max_count: 1, window_secs: 10, recent_timestamps: [990] } },
  });
  client.setQueryData(adminKey("revocations", adminBaseUrl, connectionEpoch), {
    revocations: [],
    total: 305,
  });
  const leaf = {
    stage_idx: 1,
    outcome: "pending",
    sub_policy_id: "current",
    ballot_count: 0,
    eligible_count: 1,
    sortition: { seated_jurors: [{ agent_id: "juror", replace_at: 925, has_voted: false }] },
  };
  const proposal = {
    id: "prop-1",
    action_type: "approve_budget",
    status: "pending",
    active_stage: 1,
    total_stages: 2,
    stage_expires_at: 960,
    leaves: [leaf, { ...leaf, sub_policy_id: "previous", stage_idx: 0 }],
  };
  client.setQueryData(adminKey("proposals", adminBaseUrl, connectionEpoch, "pending"), {
    pages: [
      {
        proposals: [proposal],
        server_time: 1000,
        receivedAt: Date.now(),
        paused_at: 900,
        total_matched: 51,
        next_cursor: "960:1",
      },
    ],
    pageParams: [undefined],
  });
  const html = renderToStaticMarkup(
    createElement(QueryClientProvider, { client }, createElement(OverviewPage)),
  );
  for (const text of [
    "0 / 305",
    "Alert history (450)",
    "Approve budget",
    "Load more proposals",
    "Paused · 01:00",
    "Reserves unknown",
  ])
    expect(html).toContain(text);
  expect(html).not.toContain("Replacement ·");
  expect(html.indexOf("escalation-inbox")).toBeLessThan(html.indexOf("Approve budget"));
  const details = renderToStaticMarkup(
    createElement(ProposalDetails, {
      proposal: proposal as ProposalSummary,
      paused: true,
      now: 900,
    }),
  );
  expect(details.match(/Paused · 00:25/g)).toHaveLength(1);
  expect(details).toContain("previous");
  expect(details).toContain("current");
  expect(html).not.toContain("Expiring");
  client.clear();
});

test("deadline cursors are opaque, and a later stage snapshot replaces a duplicate and moves it", () => {
  expect(proposalParams("pending", "960:1")).toEqual({
    limit: 50,
    status: "pending",
    order: "deadline",
    cursor: "960:1",
  });
  for (const status of ["resolved", "all"] as const)
    expect(proposalParams(status, "1").order).toBeUndefined();
  const p = { id: "a", stage_expires_at: 1, created_seq: 1 } as ProposalSummary;
  const b = { ...p, id: "b", stage_expires_at: 2, created_seq: 3 };
  const c = { ...p, id: "c", stage_expires_at: 2, created_seq: 2 };
  const changed = { ...p, stage_expires_at: 5 };
  const pages = [{ proposals: [p, b] }, { proposals: [c, changed] }];
  expect(mergeProposals(pages, "pending")).toEqual([c, b, changed]);
  expect(mergeProposals(pages, "all")).toEqual([changed, b, c]);
});

test("paused server time freezes each seat independently, including past-due replacements", () => {
  const page = { server_time: 1000, receivedAt: 500000, paused_at: null };
  expect(proposalTime(page, 515)).toBe(1015);
  const frozen = proposalTime({ ...page, paused_at: 900 }, 600);
  expect([899, 925, 964].map((t) => timerLabel(t, frozen, true))).toEqual([
    "Paused · 00:00",
    "Paused · 00:25",
    "Paused · 01:04",
  ]);
  expect(timerLabel(1015, 1015, false)).toBe("Due");
});

test("only pending active juries with known empty reserves warn, independently of deadlines", () => {
  const leaf = {
    sub_policy_id: "safety",
    stage_idx: 1,
    outcome: "pending",
    sortition: { remaining_reserve_count: 0 },
  };
  const proposal = {
    id: "p",
    action_type: "deploy_service",
    status: "pending",
    active_stage: 1,
    stage_expires_at: 160,
    leaves: [
      leaf,
      { ...leaf, stage_idx: 0 },
      { ...leaf, outcome: "passed" },
      { ...leaf, sortition: { remaining_reserve_count: null } },
    ],
  } as ProposalSummary;
  const report = {
    attention: [
      { id: "p", no_reserve: true },
      { id: "q", no_reserve: true, expires_at: 500, action_type: "inspect" },
    ],
  } as AnalyticsResponse;
  const warnings = proposalWarnings([proposal], 100, false, report);
  expect(warnings.map((w) => w.id)).toEqual(["p", "q"]);
  expect(warnings[0]).toMatchObject({ deadline: 160, policies: ["safety"] });
  expect(proposalWarnings([proposal], 100, true)[0].deadline).toBeNull();
  expect(proposalWarnings([{ ...proposal, leaves: proposal.leaves.slice(1) }], 99, false)).toEqual(
    [],
  );
  expect(reserveLabel(null)).toBe("Reserves unknown");
  expect(reserveLabel(0)).toBe("No reserves");
});

test("rate usage drops timestamps exactly at the window boundary and flags 80 percent", () => {
  const alerts = {
    agent_saturation: {
      a: { max_count: 5, window_secs: 10, recent_timestamps: [990, 991, 992, 993, 994] },
    },
  } as AlertsResponse;
  expect(rateUsage(alerts, 1000)[0]).toMatchObject({ near: true, used: 4 });
  expect(rateUsage(alerts, 1001)[0]).toMatchObject({ near: false, used: 3 });
  expect(rateUsage(alerts, 1004)).toEqual([]);
});

test("activity links to the event, including genesis, and distinguishes the effect's resolving sequence", () => {
  expect(
    activitySummary({
      type: "event_committed",
      seq: 0,
      author: "root",
      mode: "active",
      timestamp: 1,
      event_hash_hex: "ab",
      kind: "genesis",
    }),
  ).toEqual({ text: "Ledger initialized · root", seq: 0 });
  expect(
    activitySummary({
      type: "effect_status",
      action_type: "send_mail",
      command_id: "abc",
      handler_id: "mail",
      status: "permanent_failure",
      resolving_seq: 42,
      timestamp: 2,
    }),
  ).toEqual({ text: "Send mail · mail · permanent failure", seq: 42 });
});
