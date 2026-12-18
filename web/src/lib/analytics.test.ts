import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { OverviewPage } from "../pages/OverviewPage";
import { useGovernorStore } from "../store/useGovernorStore";
import { adminKey } from "../api/queries";
import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { committedQueryKeys } from "../api/queries";
import type { AnalyticsResponse } from "../api/types";
import { AnalyticsReport } from "../pages/AnalyticsPage";
import { decisionTotals, durationLabel, percent } from "./analytics";
import { formatProposalOutcome } from "./format";

test("structured failure labels use the code regardless of serialized field order", () => {
  for (const code of ["no_quorum", "threshold_not_met", "execution_failed"]) {
    expect(formatProposalOutcome({ failed: { block_driven: false, code } }).label).toBe(
      `Failed (${code})`,
    );
    expect(formatProposalOutcome({ failed: { code, block_driven: false } }).label).toBe(
      `Failed (${code})`,
    );
  }
  expect(formatProposalOutcome("passed").isPassed).toBe(true);
});

test("relevant ledger changes refresh analytics and proposal snapshots", () => {
  for (const kind of [
    "register_agent",
    "expel",
    "lift_sanction",
    "human_graph_mutation",
    "suspension_lifted",
    "proposal_expired",
    "juror_replaced",
    "vote",
    "proposal",
    "emergency_pause",
    "emergency_resume",
  ]) {
    expect(committedQueryKeys(kind)).toEqual(expect.arrayContaining(["analytics", "proposals"]));
  }
  expect(committedQueryKeys("checkpoint")).not.toContain("analytics");
});

test("empty denominators, zero latency and exact decimal weights stay distinct", () => {
  expect(percent(0, 0)).toBe("—");
  expect(percent(0, 1)).toBe("0%");
  expect(percent("1.25", "3.75")).toBe("33.3%");
  expect(percent("5004999999999999.999999", "10000000000000000")).toBe("50%");
  expect(percent("5005000000000000", "10000000000000000")).toBe("50.1%");
  expect(durationLabel(null)).toBe("—");
  expect(durationLabel(0)).toBe("0s");
});

const empty: AnalyticsResponse = {
  last_seq: 1,
  server_time: 1800000000,
  paused_at: null,
  actions: ["review"],
  bucket_secs: 300,
  buckets: [
    { start: 1799999701, opened: 0, resolved: 0, passed: 0, opened_ids: [], resolved_ids: [] },
  ],
  pending: 0,
  failures: {},
  p50_secs: null,
  p95_secs: null,
  participation: [],
  attention: [],
  jury: {
    active: 0,
    unvoted: 0,
    no_reserve: 0,
    silent: 0,
    sanctioned: 0,
    response_p50_secs: null,
    responses: 0,
  },
};
function render(data: AnalyticsResponse) {
  return renderToStaticMarkup(createElement(AnalyticsReport, { data, receivedAt: Date.now() }));
}

test("empty analytics render with no invented rates or invalid labels", () => {
  const html = render(empty);
  expect(html).toContain("No decisions in this window");
  expect(html).toContain("No pending proposals");
  expect(html).not.toMatch(/NaN|undefined|Infinity/);
});
test("resolved and opened cohorts differ, pending deadlines stop on pause, and links reach the ledger", () => {
  const data: AnalyticsResponse = {
    ...empty,
    paused_at: 1799999000,
    pending: 1,
    buckets: [
      ...empty.buckets,
      {
        start: 1800000001,
        opened: 1,
        resolved: 2,
        passed: 1,
        opened_ids: ["prop-8"],
        resolved_ids: ["prop-7", "prop-2"],
      },
    ],
    failures: { no_quorum: 1 },
    p50_secs: 20,
    p95_secs: 50,
    participation: [
      { group: "jurors", ballots: 1, seats: 2, cast_weight: "1", eligible_weight: "3" },
    ],
    attention: [
      {
        id: "prop-8",
        action_type: "review",
        expires_at: 1799999060,
        stage: 1,
        unvoted: 1,
        no_reserve: true,
      },
    ],
  };
  expect(decisionTotals(data.buckets)).toEqual({ opened: 1, resolved: 2, passed: 1 });
  const html = render(data);
  for (const value of [
    "2 at window start",
    "no_quorum",
    "50%",
    "33.3%",
    "01:00",
    "Inspect prop-2 in audit ledger",
    "No reserve",
  ])
    expect(html).toContain(value);
  expect(html).not.toContain("Expiring");
});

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
    "305 revoked · 450 alerts",
    "Load more proposals",
    "Paused · 01:00",
    "No active escalations in window.",
  ])
    expect(html).toContain(text);
  expect(html.match(/Paused · 00:25/g)).toHaveLength(1);
  expect(html).not.toContain("Expiring");
  client.clear();
});
