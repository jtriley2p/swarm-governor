import { adminKey } from "../api/queries";
import { useEffect, useMemo, useState } from "react";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import {
  fetchAlerts,
  fetchEffects,
  fetchHealth,
  fetchOrgSummary,
  fetchProposals,
  fetchRevocations,
} from "../api/client";
import type { ProposalSummary } from "../api/types";
import { FlintIcon, FlintLoader } from "../components/FlintIcon";
import { useUnixNow } from "../hooks/useNow";
import {
  computeClockOffsetSecs,
  formatCountdown,
  formatProposalOutcome,
  formatUnixTs,
  shortHash,
} from "../lib/format";
import { useGovernorStore } from "../store/useGovernorStore";

export function OverviewPage() {
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);
  const connectionEpoch = useGovernorStore((s) => s.connectionEpoch);
  const pendingOverviewScrollTarget = useGovernorStore((s) => s.pendingOverviewScrollTarget);
  const clearPendingOverviewScroll = useGovernorStore((s) => s.clearPendingOverviewScroll);
  const unreadAlertCount = useGovernorStore((s) => s.unreadAlertCount);
  const markAllAlertsRead = useGovernorStore((s) => s.markAllAlertsRead);
  const jumpToProposalLedger = useGovernorStore((s) => s.jumpToProposalLedger);
  const jumpToSeqInspector = useGovernorStore((s) => s.jumpToSeqInspector);
  const recentStreamFeed = useGovernorStore((s) => s.recentStreamFeed);

  const [proposalFilter, setProposalFilter] = useState<"pending" | "resolved" | "all">("pending");
  const nowSecs = useUnixNow();

  useEffect(() => {
    if (!pendingOverviewScrollTarget) return;
    const targetId = pendingOverviewScrollTarget;
    clearPendingOverviewScroll();
    const frame = requestAnimationFrame(() => {
      document.getElementById(targetId)?.scrollIntoView({
        behavior: "smooth",
        block: "start",
      });
    });
    return () => cancelAnimationFrame(frame);
  }, [pendingOverviewScrollTarget, clearPendingOverviewScroll]);

  const cfg = { baseUrl: adminBaseUrl, token: adminToken };

  const healthQ = useQuery({
    queryKey: adminKey("health", adminBaseUrl, connectionEpoch),
    queryFn: ({ signal }) => fetchHealth(cfg, signal),
    retry: false,
  });

  const orgQ = useQuery({
    queryKey: adminKey("orgSummary", adminBaseUrl, connectionEpoch),
    queryFn: ({ signal }) => fetchOrgSummary(cfg, signal),
    retry: false,
  });

  const proposalsQ = useInfiniteQuery({
    queryKey: adminKey("proposals", adminBaseUrl, connectionEpoch, proposalFilter),
    initialPageParam: undefined as string | undefined,
    queryFn: async ({ signal, pageParam }) => {
      const page = await fetchProposals(
        cfg,
        {
          status: proposalFilter,
          limit: 50,
          cursor: pageParam,
          order: proposalFilter === "pending" ? "deadline" : undefined,
        },
        signal,
      );
      return { ...page, receivedAt: Date.now() };
    },
    getNextPageParam: (page) => page.next_cursor,
    retry: false,
  });

  const alertsQ = useQuery({
    queryKey: adminKey("alerts", adminBaseUrl, connectionEpoch),
    queryFn: ({ signal }) => fetchAlerts(cfg, 100, signal),
    retry: false,
  });

  const effectsQ = useQuery({
    queryKey: adminKey("effects", adminBaseUrl, connectionEpoch),
    queryFn: ({ signal }) => fetchEffects(cfg, signal),
    retry: false,
  });

  const revocationsQ = useQuery({
    queryKey: adminKey("revocations", adminBaseUrl, connectionEpoch),
    queryFn: ({ signal }) => fetchRevocations(cfg, signal),
    retry: false,
  });

  const firstPage = proposalsQ.data?.pages[0];
  const clockOffset = useMemo(() => {
    if (firstPage?.server_time && firstPage?.receivedAt > 0) {
      return computeClockOffsetSecs(firstPage.server_time, firstPage?.receivedAt);
    }
    if (healthQ.data?.server_time && healthQ.dataUpdatedAt > 0) {
      return computeClockOffsetSecs(healthQ.data.server_time, healthQ.dataUpdatedAt);
    }
    return 0;
  }, [
    firstPage?.server_time,
    firstPage?.receivedAt,
    healthQ.data?.server_time,
    healthQ.dataUpdatedAt,
  ]);

  const effectiveNow = firstPage?.paused_at ?? nowSecs + clockOffset;

  const health = healthQ.data;
  const org = orgQ.data;
  const proposals = useMemo(() => {
    // Stage transitions can move a proposal across a deadline cursor between requests.
    const byId = new Map<string, ProposalSummary>();
    for (const page of proposalsQ.data?.pages ?? []) {
      for (const proposal of page.proposals) byId.set(proposal.id, proposal);
    }
    return Array.from(byId.values());
  }, [proposalsQ.data]);
  const alerts = alertsQ.data?.alerts ?? [];
  const escLimit = alertsQ.data?.escalation_rate_limit;
  const alertNow =
    nowSecs + computeClockOffsetSecs(alertsQ.data?.server_time, alertsQ.dataUpdatedAt);
  const saturationEntries = Object.entries(alertsQ.data?.agent_saturation ?? {}).flatMap(
    ([id, sat]) => {
      const used = sat.recent_timestamps.filter((t) => t > alertNow - sat.window_secs).length;
      return used ? [[id, { ...sat, used }] as const] : [];
    },
  );
  const pendingEffects = effectsQ.data?.pending_effects ?? [];
  const recentOutcomes = effectsQ.data?.recent_outcomes ?? [];
  const revocations = revocationsQ.data?.revocations ?? [];

  return (
    <div className="flex flex-col gap-[var(--space-section)]">
      {(
        [
          ["Health", healthQ],
          ["Organization", orgQ],
          ["Effects", effectsQ],
          ["Revocations", revocationsQ],
          ["Alerts", alertsQ],
        ] as const
      ).map(
        ([name, query]) =>
          query.isError && (
            <div
              role="alert"
              className="flint-surface flex items-center justify-between p-[var(--component-card-padding)]"
              key={name}
            >
              <span>
                {name} {query.data ? "refresh failed. Showing the last snapshot." : "unavailable."}
              </span>
              <button
                type="button"
                className="flint-btn-secondary"
                onClick={() => void query.refetch()}
              >
                Retry
              </button>
            </div>
          ),
      )}
      {/* KPI Telemetry Strip */}
      <section className="grid grid-cols-1 gap-[var(--space-grid)] sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          staggerClass="flint-stagger-1"
          label="Swarm population"
          value={
            org
              ? `${org.totals.active} / ${org.totals.agents}`
              : health
                ? String(health.agent_count)
                : "—"
          }
          sub={
            org
              ? `${org.totals.groups} groups · ${org.totals.suspended} susp · ${org.totals.expelled} expel`
              : "—"
          }
        />
        <KpiCard
          staggerClass="flint-stagger-2"
          label="Active proposals"
          value={health ? String(health.pending_proposals_count) : "—"}
          sub={
            health
              ? `${health.resolved_proposals_count} resolved · ${health.proposal_count} total`
              : "—"
          }
        />
        <KpiCard
          staggerClass="flint-stagger-3"
          label="Ledger head"
          value={health ? `#${health.last_seq}` : "—"}
          sub={
            health
              ? `${shortHash(health.head_hash_hex, 6, 4)} · root ${shortHash(health.state_root_hash_hex, 6, 4)}`
              : "—"
          }
          mono
        />
        <KpiCard
          staggerClass="flint-stagger-4"
          label="Effects & CRL"
          value={
            effectsQ.data
              ? `${pendingEffects.length} queued`
              : health
                ? `${health.pending_effects_count} queued`
                : "—"
          }
          sub={`${revocationsQ.data?.total ?? "—"} revoked · ${alertsQ.data?.total ?? "—"} alerts`}
        />
      </section>

      {/* Main Two-Column Live Ops Layout */}
      <div className="grid grid-cols-1 gap-[var(--space-grid)] xl:grid-cols-12">
        {/* Left 8 cols */}
        <div className="flex flex-col gap-[var(--space-section)] xl:col-span-8">
          {/* Proposals Panel */}
          <section className="flint-surface">
            <div className="flex flex-wrap items-center justify-between gap-[var(--space-3)] border-b-2 border-[var(--color-border-subtle)] px-[var(--component-card-padding)]">
              <div className="flex items-center gap-[var(--space-3)] py-[var(--component-card-header-padding-y)]">
                <h2 className="flint-heading text-[var(--color-text-default)]">Proposals</h2>
                <span className="flint-code text-[var(--color-text-subtle)]">
                  {firstPage ? `${proposals.length} / ${firstPage.total_matched}` : "—"}
                </span>
              </div>

              <div className="flex items-center gap-[var(--space-1)] self-end">
                {(["pending", "resolved", "all"] as const).map((status) => (
                  <button
                    key={status}
                    type="button"
                    data-active={proposalFilter === status}
                    onClick={() => setProposalFilter(status)}
                    className="flint-tab capitalize"
                  >
                    {status}
                  </button>
                ))}
              </div>
            </div>

            {proposalsQ.isLoading ? (
              <div className="p-[var(--component-card-padding)]">
                <FlintLoader label="Loading proposals" />
              </div>
            ) : proposalsQ.isError && !proposalsQ.isFetchNextPageError ? (
              <div className="flex flex-wrap items-center justify-between gap-[var(--space-3)] px-[var(--component-card-padding)] py-[var(--space-6)]">
                <div className="flex items-center gap-[var(--space-2)] text-[var(--color-status-danger)]">
                  <FlintIcon role="error" size={16} />
                  <span className="flint-small text-[var(--color-text-default)]">
                    Failed to load proposals:{" "}
                    {proposalsQ.error instanceof Error
                      ? proposalsQ.error.message
                      : "request failed"}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => void proposalsQ.refetch()}
                  className="flint-btn-secondary flint-btn-sm"
                >
                  Retry
                </button>
              </div>
            ) : proposals.length === 0 ? (
              <div className="flint-small px-[var(--component-card-padding)] py-[var(--space-8)] text-[var(--color-text-subtle)]">
                No {proposalFilter === "all" ? "" : `${proposalFilter} `}proposals.
              </div>
            ) : (
              <div key={proposalFilter} className="flint-view-enter overflow-x-auto">
                <table className="w-full text-left">
                  <thead className="border-b-2 border-[var(--color-border-subtle)]">
                    <tr className="flint-eyebrow text-[var(--component-table-header-text)]">
                      <th className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] font-medium">
                        Proposal
                      </th>
                      <th className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] font-medium">
                        Stage &amp; TTL
                      </th>
                      <th className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] font-medium">
                        Tallies &amp; sortition
                      </th>
                      <th className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] text-right font-medium">
                        Ledger
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y-2 divide-[var(--color-border-subtle)]">
                    {proposals.map((prop) => (
                      <ProposalRow
                        key={prop.id}
                        proposal={prop}
                        nowSecs={effectiveNow}
                        paused={firstPage?.paused_at != null}
                        onInspectLedger={() => jumpToProposalLedger(prop.id)}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {proposalsQ.hasNextPage && (
              <div className="flex justify-center p-[var(--component-card-padding)]">
                <button
                  type="button"
                  className="flint-btn-secondary"
                  disabled={proposalsQ.isFetching}
                  onClick={() => void proposalsQ.fetchNextPage()}
                >
                  {proposalsQ.isFetchNextPageError
                    ? "Retry next page"
                    : proposalsQ.isFetchingNextPage
                      ? "Loading…"
                      : "Load more proposals"}
                </button>
              </div>
            )}
          </section>

          {/* Pending Effects Queue & Recent Revocations */}
          <div className="grid grid-cols-1 gap-[var(--space-grid)] lg:grid-cols-2">
            {/* Effects Queue */}
            <section className="flint-surface flex flex-col">
              <div className="flex items-center justify-between border-b-2 border-[var(--color-border-subtle)] px-[var(--component-card-padding)] py-[var(--component-card-header-padding-y)]">
                <h2 className="flint-heading text-[var(--color-text-default)]">Pending effects</h2>
                <span className="flint-code text-[var(--color-text-subtle)]">
                  {effectsQ.data ? pendingEffects.length : "—"}
                </span>
              </div>

              <div className="divide-y-2 divide-[var(--color-border-subtle)]">
                {pendingEffects.length === 0 ? (
                  <div className="flint-small px-[var(--component-card-padding)] py-[var(--space-6)] text-[var(--color-text-subtle)]">
                    {effectsQ.data
                      ? "No pending effects."
                      : effectsQ.isError
                        ? "Effects unavailable."
                        : "Loading effects…"}
                  </div>
                ) : (
                  pendingEffects.map((eff) => (
                    <div
                      key={eff.command_id}
                      className="flint-row-interactive flex flex-col gap-[var(--space-1)] px-[var(--component-card-padding)] py-[var(--space-3)]"
                    >
                      <div className="flex items-center justify-between gap-[var(--space-2)]">
                        <span className="flint-code text-[var(--color-text-default)]">
                          {eff.handler_id}
                        </span>
                        <span
                          className={
                            eff.in_flight
                              ? "flint-badge flint-badge-bright"
                              : "flint-badge flint-badge-warning"
                          }
                        >
                          {eff.in_flight ? "Dispatching" : "Queued"}
                        </span>
                      </div>
                      <div className="flint-code flex items-center justify-between text-[var(--color-text-subtle)]">
                        <span>
                          {eff.action_type} · {shortHash(eff.command_id, 8, 4)}
                        </span>
                        <button
                          type="button"
                          onClick={() => jumpToSeqInspector(eff.resolving_seq)}
                          className="text-[var(--color-text-default)] underline-offset-4 hover:underline"
                        >
                          #{eff.resolving_seq}
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>

              {recentOutcomes.length > 0 && (
                <div className="flint-sunken mt-auto border-t-2 border-[var(--color-border-subtle)] px-[var(--component-card-padding)] py-[var(--space-4)]">
                  <div className="flint-eyebrow mb-[var(--space-2)] text-[var(--color-text-subtle)]">
                    Recent outcomes
                  </div>
                  <div className="flex flex-col gap-[var(--space-2)]">
                    {recentOutcomes.slice(0, 6).map((out) => (
                      <div
                        key={out.seq}
                        className="flex items-center justify-between gap-[var(--space-2)]"
                      >
                        <div className="flex min-w-0 items-center gap-[var(--space-2)]">
                          <span
                            className={`inline-block h-2 w-2 shrink-0 ${
                              out.status === "succeeded"
                                ? "bg-[var(--color-status-success)]"
                                : "bg-[var(--color-status-danger)]"
                            }`}
                            aria-hidden="true"
                          />
                          <span className="flint-eyebrow shrink-0 text-[var(--color-text-muted)]">
                            {out.status === "succeeded" ? "OK" : "Fail"}
                          </span>
                          <span className="flint-code text-[var(--color-text-default)]">
                            {shortHash(out.command_id, 8, 4)}
                          </span>
                          {out.detail && (
                            <span className="flint-small truncate text-[var(--color-text-subtle)]">
                              {out.detail}
                            </span>
                          )}
                        </div>
                        <button
                          type="button"
                          onClick={() => jumpToSeqInspector(out.seq)}
                          className="flint-code shrink-0 text-[var(--color-text-subtle)] hover:text-[var(--color-text-default)]"
                        >
                          #{out.seq}
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </section>

            {/* Recent Revocations CRL */}
            <section className="flint-surface flex flex-col">
              <div className="flex items-center justify-between border-b-2 border-[var(--color-border-subtle)] px-[var(--component-card-padding)] py-[var(--component-card-header-padding-y)]">
                <h2 className="flint-heading text-[var(--color-text-default)]">Revocations</h2>
                <span className="flint-code text-[var(--color-text-subtle)]">
                  {revocationsQ.data ? `${revocations.length} / ${revocationsQ.data.total}` : "—"}
                </span>
              </div>

              <div className="max-h-72 divide-y-2 divide-[var(--color-border-subtle)] overflow-y-auto">
                {revocations.length === 0 ? (
                  <div className="flint-small px-[var(--component-card-padding)] py-[var(--space-6)] text-[var(--color-text-subtle)]">
                    {revocationsQ.data
                      ? "No revocations."
                      : revocationsQ.isError
                        ? "Revocations unavailable."
                        : "Loading revocations…"}
                  </div>
                ) : (
                  revocations.map((rev) => (
                    <div
                      key={`${rev.agent_id}-${rev.revoked_seq}`}
                      className="flint-row-interactive flex flex-col gap-[var(--space-1)] px-[var(--component-card-padding)] py-[var(--space-3)]"
                    >
                      <div className="flex items-center justify-between gap-[var(--space-2)]">
                        <span className="flint-code text-[var(--color-status-danger)]">
                          {rev.agent_id}
                        </span>
                        <button
                          type="button"
                          onClick={() => jumpToSeqInspector(rev.revoked_seq)}
                          className="flint-code text-[var(--color-text-default)] underline-offset-4 hover:underline"
                        >
                          #{rev.revoked_seq}
                        </button>
                      </div>
                      <div className="flint-code flex items-center justify-between text-[var(--color-text-subtle)]">
                        <span>
                          {rev.pubkey_alg} · {shortHash(rev.pubkey_hex, 8, 4)}
                        </span>
                        <span>{formatUnixTs(rev.timestamp)}</span>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </section>
          </div>

          {/* Org Group Rollup */}
          {org && (
            <section className="flint-surface">
              <div className="flex flex-wrap items-center justify-between gap-[var(--space-3)] border-b-2 border-[var(--color-border-subtle)] px-[var(--component-card-padding)] py-[var(--component-card-header-padding-y)]">
                <h2 className="flint-heading text-[var(--color-text-default)]">Org groups</h2>
                <div className="flint-code flex items-center gap-[var(--space-4)] text-[var(--color-text-subtle)]">
                  <span>{org.sub_group_of.length} membership</span>
                  <span>{org.authority_over.length} authority</span>
                  <span>{org.isolated_from.length} isolated</span>
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left">
                  <thead className="border-b-2 border-[var(--color-border-subtle)]">
                    <tr className="flint-eyebrow text-[var(--component-table-header-text)]">
                      <th className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] font-medium">
                        Group
                      </th>
                      <th className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] font-medium">
                        Kind
                      </th>
                      <th className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] text-right font-medium">
                        Active
                      </th>
                      <th className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] text-right font-medium">
                        Suspended
                      </th>
                      <th className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] text-right font-medium">
                        Expelled
                      </th>
                      <th className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] text-right font-medium">
                        Strikes
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y-2 divide-[var(--color-border-subtle)]">
                    {org.groups.map((g) => (
                      <tr key={g.id} className="flint-row-interactive">
                        <td className="flint-code px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] text-[var(--color-text-default)]">
                          {g.id}
                        </td>
                        <td className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)]">
                          <span className="flint-badge">{g.kind}</span>
                        </td>
                        <td className="flint-code px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] text-right text-[var(--color-status-success)]">
                          {g.counts.active}
                        </td>
                        <td
                          className={`flint-code px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] text-right ${
                            g.counts.suspended > 0
                              ? "text-[var(--color-status-warning)]"
                              : "text-[var(--color-text-subtle)]"
                          }`}
                        >
                          {g.counts.suspended}
                        </td>
                        <td
                          className={`flint-code px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] text-right ${
                            g.counts.expelled > 0
                              ? "text-[var(--color-status-danger)]"
                              : "text-[var(--color-text-subtle)]"
                          }`}
                        >
                          {g.counts.expelled}
                        </td>
                        <td className="flint-code px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] text-right text-[var(--color-text-muted)]">
                          {g.counts.total_strikes}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </div>

        {/* Right 4 cols */}
        <div className="flex flex-col gap-[var(--space-section)] xl:col-span-4">
          {/* Human Escalation Inbox */}
          <section id="escalation-inbox" className="flint-surface">
            <div className="flex items-center justify-between gap-[var(--space-2)] border-b-2 border-[var(--color-border-subtle)] px-[var(--component-card-padding)] py-[var(--component-card-header-padding-y)]">
              <div className="flex items-center gap-[var(--space-2)]">
                <h2 className="flint-heading text-[var(--color-text-default)]">Alerts</h2>
                <span className="flint-code text-[var(--color-text-subtle)]">
                  {alertsQ.data ? `${alerts.length} / ${alertsQ.data.total}` : "—"}
                </span>
                {unreadAlertCount > 0 && (
                  <span className="flint-badge flint-badge-danger">{unreadAlertCount} new</span>
                )}
              </div>
              {unreadAlertCount > 0 && (
                <button
                  type="button"
                  onClick={() => markAllAlertsRead(alerts.map((a) => a.id))}
                  className="flint-btn-secondary flint-btn-sm"
                >
                  Mark read
                </button>
              )}
            </div>

            {/* Escalation Rate-Limit Saturation */}
            <div className="flint-sunken border-b-2 border-[var(--color-border-subtle)] px-[var(--component-card-padding)] py-[var(--space-4)]">
              <div className="mb-[var(--space-2)] flex items-center justify-between">
                <span className="flint-eyebrow text-[var(--color-text-subtle)]">
                  Rate-limit saturation
                </span>
                {escLimit && (
                  <span className="flint-code text-[var(--color-text-subtle)]">
                    {escLimit.max_count} / {escLimit.window_secs}s
                  </span>
                )}
              </div>
              {saturationEntries.length === 0 ? (
                <div className="flint-small text-[var(--color-text-subtle)]">
                  {alertsQ.data ? "No active escalations in window." : "—"}
                </div>
              ) : (
                <div className="flex flex-col gap-[var(--space-3)]">
                  {saturationEntries.map(([agentId, sat]) => {
                    const pct = Math.min(
                      100,
                      Math.round((sat.used / Math.max(1, sat.max_count)) * 100),
                    );
                    const isFull = sat.used >= sat.max_count;
                    return (
                      <div key={agentId} className="flex flex-col gap-[var(--space-1)]">
                        <div className="flint-code flex items-center justify-between">
                          <span className="text-[var(--color-text-default)]">{agentId}</span>
                          <span
                            className={
                              isFull
                                ? "text-[var(--color-status-danger)]"
                                : "text-[var(--color-text-muted)]"
                            }
                          >
                            {sat.used}/{sat.max_count} ({pct}%)
                          </span>
                        </div>
                        <div className="h-1.5 bg-[var(--color-bg-surface)]">
                          <div
                            className="flint-progress-fill h-full"
                            style={{
                              width: `${pct}%`,
                              backgroundColor: isFull
                                ? "var(--color-status-danger)"
                                : pct >= 66
                                  ? "var(--color-status-warning)"
                                  : "var(--color-accent-default)",
                            }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Alerts List */}
            <div className="max-h-[420px] divide-y-2 divide-[var(--color-border-subtle)] overflow-y-auto">
              {alerts.length === 0 ? (
                <div className="flint-small px-[var(--component-card-padding)] py-[var(--space-6)] text-[var(--color-text-subtle)]">
                  {alertsQ.data
                    ? "No alerts recorded."
                    : alertsQ.isError
                      ? "Alerts unavailable."
                      : "Loading alerts…"}
                </div>
              ) : (
                alerts.map((alert) => {
                  const isCritical =
                    alert.code.includes("critical") ||
                    alert.code.includes("permanent_failure") ||
                    alert.code.includes("exhausted");
                  return (
                    <div
                      key={alert.id}
                      className="flint-row-interactive flex flex-col gap-[var(--space-2)] px-[var(--component-card-padding)] py-[var(--space-4)]"
                    >
                      <div className="flex items-center justify-between gap-[var(--space-2)]">
                        <span
                          className={
                            isCritical
                              ? "flint-badge flint-badge-danger"
                              : "flint-badge flint-badge-warning"
                          }
                        >
                          <FlintIcon role={isCritical ? "error" : "warning"} size={16} />
                          {alert.code}
                        </span>
                        <span className="flint-code text-[var(--color-text-subtle)]">
                          {formatUnixTs(alert.created_at)}
                        </span>
                      </div>
                      <p className="flint-small text-[var(--color-text-default)]">
                        {alert.message}
                      </p>
                      <div className="flint-code flex items-center gap-[var(--space-4)] text-[var(--color-text-muted)]">
                        <button
                          type="button"
                          onClick={() => jumpToSeqInspector(alert.seq)}
                          className="text-[var(--color-text-default)] underline-offset-4 hover:underline"
                        >
                          seq #{alert.seq}
                        </button>
                        {alert.proposal_id && (
                          <button
                            type="button"
                            onClick={() => jumpToProposalLedger(alert.proposal_id!)}
                            className="group inline-flex items-center gap-1 text-[var(--color-text-default)] underline-offset-4 hover:underline"
                          >
                            {alert.proposal_id}
                            <FlintIcon role="right" size={16} className="flint-chevron-shift" />
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </section>

          {/* Live Stream Feed */}
          <section className="flint-surface">
            <div className="flex items-center justify-between border-b-2 border-[var(--color-border-subtle)] px-[var(--component-card-padding)] py-[var(--component-card-header-padding-y)]">
              <div className="flex items-center gap-[var(--space-2)]">
                <span
                  className="flint-beacon inline-block h-2 w-2 bg-[var(--color-status-success)]"
                  aria-hidden="true"
                />
                <h2 className="flint-heading text-[var(--color-text-default)]">Live stream</h2>
              </div>
              <span className="flint-eyebrow text-[var(--color-text-subtle)]">/admin/stream</span>
            </div>
            <div className="max-h-72 divide-y-2 divide-[var(--color-border-subtle)] overflow-y-auto">
              {recentStreamFeed.length === 0 ? (
                <div className="flint-small px-[var(--component-card-padding)] py-[var(--space-6)] text-[var(--color-text-subtle)]">
                  Waiting for events.
                </div>
              ) : (
                recentStreamFeed.slice(0, 15).map((entry) => {
                  const m = entry.message;
                  return (
                    <div
                      key={entry.id}
                      className="flint-row-enter flint-code flex items-center justify-between gap-[var(--space-3)] px-[var(--component-card-padding)] py-[var(--space-2)]"
                    >
                      <span className="truncate text-[var(--color-text-muted)]">
                        {m.type === "event_committed"
                          ? `#${m.seq} ${m.kind} · ${m.author}`
                          : m.type === "checkpoint"
                            ? `CP #${m.checkpoint_id} (covers #${m.covers_seq})`
                            : m.type === "human_alert"
                              ? `ALERT ${m.alert.code}`
                              : m.type === "revocation"
                                ? `REVOKED ${m.receipt.agent_id}`
                                : m.type === "effect_status"
                                  ? `EFFECT ${m.handler_id} → ${m.status}`
                                  : m.type}
                      </span>
                      <span className="shrink-0 text-[var(--color-text-subtle)]">
                        {new Date(entry.receivedAt).toLocaleTimeString(undefined, {
                          hour12: false,
                        })}
                      </span>
                    </div>
                  );
                })
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}

function KpiCard({
  label,
  value,
  sub,
  mono = false,
  staggerClass,
}: {
  label: string;
  value: string;
  sub: string;
  mono?: boolean;
  staggerClass: string;
}) {
  return (
    <div
      className={`flint-surface ${staggerClass} flex flex-col gap-[var(--space-2)] p-[var(--component-card-padding)]`}
    >
      <span className="flint-eyebrow text-[var(--color-text-subtle)]">{label}</span>
      <div
        className={`flint-title tabular-nums text-[var(--color-text-default)] ${
          mono ? "font-mono" : ""
        }`}
      >
        {value}
      </div>
      <div className="flint-code truncate text-[var(--color-text-subtle)]">{sub}</div>
    </div>
  );
}

function ProposalRow({
  proposal,
  nowSecs,
  paused,
  onInspectLedger,
}: {
  proposal: ProposalSummary;
  nowSecs: number;
  paused: boolean;
  onInspectLedger: () => void;
}) {
  const isPending = proposal.status === "pending";
  const ttlRemaining = proposal.stage_expires_at - nowSecs;
  const ttlUrgent = isPending && !paused && ttlRemaining <= 30;
  const outcomeInfo = !isPending ? formatProposalOutcome(proposal.outcome) : null;

  return (
    <tr className="flint-row-interactive align-top">
      <td className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)]">
        <div className="flex flex-wrap items-center gap-[var(--space-2)]">
          <span className="flint-code text-[var(--color-text-default)]">{proposal.id}</span>
          {!isPending && outcomeInfo && (
            <span
              className={
                outcomeInfo.isPassed
                  ? "flint-badge flint-badge-success"
                  : "flint-badge flint-badge-danger"
              }
            >
              {outcomeInfo.label}
            </span>
          )}
        </div>
        <div className="flint-code mt-1 text-[var(--color-text-muted)]">{proposal.action_type}</div>
        <div className="flint-code mt-0.5 text-[var(--color-text-subtle)]">
          {proposal.proposer} · {formatUnixTs(proposal.created_at)}
        </div>
      </td>

      <td className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)]">
        <div className="flint-code text-[var(--color-text-muted)]">
          Stage {proposal.active_stage + 1}/{proposal.total_stages}
        </div>
        {isPending ? (
          <div
            className={`mt-[var(--space-2)] ${
              ttlUrgent ? "flint-badge flint-badge-danger" : "flint-badge"
            }`}
            title={
              paused ? "Stage timer paused" : `Stage expires at unix ${proposal.stage_expires_at}`
            }
          >
            <FlintIcon role="clock" size={16} />
            <span className="tabular-nums">
              {paused ? "Paused · " : ""}
              {ttlRemaining > 0 || paused ? formatCountdown(ttlRemaining) : "Expiring"}
            </span>
          </div>
        ) : (
          <div className="flint-code mt-1 text-[var(--color-text-subtle)]">
            {formatUnixTs(proposal.resolved_at)}
          </div>
        )}
      </td>

      <td className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)]">
        <div className="flex flex-col gap-[var(--space-2)]">
          {proposal.leaves.map((leaf) => (
            <div
              key={leaf.sub_policy_id}
              className="flint-sunken border-l-2 border-[var(--color-border-strong)] px-[var(--space-3)] py-[var(--space-2)]"
            >
              <div className="flint-code flex flex-wrap items-center justify-between gap-[var(--space-2)]">
                <span className="text-[var(--color-text-default)]">
                  {leaf.sub_policy_id}
                  {leaf.rule_kind ? (
                    <span className="ml-1.5 text-[var(--color-text-subtle)]">
                      ({leaf.rule_kind})
                    </span>
                  ) : null}
                </span>
                <span className="tabular-nums text-[var(--color-text-muted)]">
                  {leaf.ballot_count}/{leaf.eligible_count} votes · w {leaf.cast_weight}/
                  {leaf.total_weight}
                </span>
              </div>

              {leaf.sortition && (
                <div className="mt-[var(--space-2)] flex flex-col gap-[var(--space-2)] border-t-2 border-[var(--color-border-subtle)] pt-[var(--space-2)]">
                  <div className="flint-eyebrow flex items-center justify-between text-[var(--color-text-subtle)]">
                    <span>Jurors k={leaf.sortition.k ?? leaf.eligible_count}</span>
                    <span>
                      Reserve {leaf.sortition.remaining_reserve_count ?? "?"} · seated{" "}
                      {leaf.sortition.ever_seated_count}
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-[var(--space-1)]">
                    {leaf.sortition.seated_jurors.map((juror) => {
                      const replaceIn = juror.replace_at - nowSecs;
                      const awaiting =
                        isPending &&
                        leaf.stage_idx === proposal.active_stage &&
                        leaf.outcome === "pending";
                      return (
                        <span
                          key={juror.agent_id}
                          className={
                            juror.has_voted
                              ? "flint-badge flint-badge-success"
                              : awaiting && !paused && replaceIn <= 15
                                ? "flint-badge flint-badge-warning"
                                : "flint-badge"
                          }
                          title={
                            juror.has_voted
                              ? `${juror.agent_id} voted`
                              : paused
                                ? "Replacement timer paused"
                                : `Replacement at unix ${juror.replace_at}`
                          }
                        >
                          <span>{juror.agent_id}</span>
                          {juror.has_voted ? (
                            <span>Voted</span>
                          ) : awaiting ? (
                            <span>
                              {paused ? "Paused · " : "T_rep "}
                              {replaceIn > 0 || paused ? formatCountdown(replaceIn) : "due"}
                            </span>
                          ) : null}
                        </span>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      </td>

      <td className="px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] text-right">
        <button
          type="button"
          onClick={onInspectLedger}
          className="group flint-btn-secondary flint-btn-sm"
        >
          Events
          <FlintIcon role="right" size={16} className="flint-chevron-shift" />
        </button>
      </td>
    </tr>
  );
}
