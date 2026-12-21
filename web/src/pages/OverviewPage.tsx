import { useEffect, useMemo } from "react";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import {
  fetchAlerts,
  fetchAnalytics,
  fetchEffects,
  fetchHealth,
  fetchOrgSummary,
  fetchProposals,
  fetchRevocations,
} from "../api/client";
import { adminKey } from "../api/queries";
import { Attention } from "../components/overview/Attention";
import { Activity, Delivery, Revocations } from "../components/overview/Operations";
import { ProposalList } from "../components/overview/ProposalList";
import { useUnixNow } from "../hooks/useNow";
import { computeClockOffsetSecs } from "../lib/format";
import {
  mergeProposals,
  type ProposalFilter,
  proposalParams,
  proposalTime,
  proposalWarnings,
} from "../lib/overview";
import { useGovernorStore } from "../store/useGovernorStore";
import "./overview.css";

// Limit automatic restoration to 250 proposals, even for a stale shared URL.
const MAX_RESTORE_PAGES = 5;

function useProposals(status: ProposalFilter, enabled = true) {
  const baseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const token = useGovernorStore((s) => s.adminToken);
  const epoch = useGovernorStore((s) => s.connectionEpoch);
  const query = useInfiniteQuery({
    queryKey: adminKey("proposals", baseUrl, epoch, status),
    initialPageParam: undefined as string | undefined,
    queryFn: async ({ signal, pageParam }) => {
      const page = await fetchProposals(
        { baseUrl, token },
        proposalParams(status, pageParam),
        signal,
      );
      return { ...page, receivedAt: Date.now() };
    },
    getNextPageParam: (page) => page.next_cursor,
    retry: false,
    enabled,
  });
  const rows = useMemo(() => mergeProposals(query.data?.pages ?? [], status), [query.data, status]);
  return { query, rows, first: query.data?.pages[0] };
}

export function OverviewPage() {
  const baseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const token = useGovernorStore((s) => s.adminToken);
  const epoch = useGovernorStore((s) => s.connectionEpoch);
  const tab = useGovernorStore((s) => s.setActiveTab);
  const ledger = useGovernorStore((s) => s.jumpToLedger);
  const lastSeq = useGovernorStore((s) => s.streamLastSeq);
  const overview = useGovernorStore((s) => s.overview);
  const { filter, expanded } = overview;
  const now = useUnixNow();
  const cfg = { baseUrl, token };
  const health = useQuery({
    queryKey: adminKey("health", baseUrl, epoch),
    queryFn: ({ signal }) => fetchHealth(cfg, signal),
    staleTime: 45000,
    retry: false,
  });
  const org = useQuery({
    queryKey: adminKey("orgSummary", baseUrl, epoch),
    queryFn: ({ signal }) => fetchOrgSummary(cfg, signal),
    retry: false,
  });
  const alerts = useQuery({
    queryKey: adminKey("alerts", baseUrl, epoch),
    queryFn: ({ signal }) => fetchAlerts(cfg, 100, signal),
    retry: false,
  });
  const effects = useQuery({
    queryKey: adminKey("effects", baseUrl, epoch),
    queryFn: ({ signal }) => fetchEffects(cfg, signal),
    retry: false,
  });
  const revocations = useQuery({
    queryKey: adminKey("revocations", baseUrl, epoch),
    queryFn: ({ signal }) => fetchRevocations(cfg, signal),
    retry: false,
  });

  // Keep deadline and jury checks live even when looking at resolved proposals.
  const pending = useProposals("pending");
  const other = useProposals(filter === "resolved" ? "resolved" : "all", filter !== "pending");
  const { query, rows, first } = filter === "pending" ? pending : other;
  const missing = useMemo(() => {
    const ids = new Set(expanded);
    for (const row of rows) ids.delete(row.id);
    return Array.from(ids);
  }, [expanded, rows]);
  const restoring =
    missing.length > 0 &&
    query.hasNextPage &&
    !query.isError &&
    (query.data?.pages.length ?? 0) < MAX_RESTORE_PAGES;
  useEffect(() => {
    if (restoring && !query.isFetching) void query.fetchNextPage();
  }, [restoring, query.isFetching, query.fetchNextPage, query.data]);
  const partial = pending.query.hasNextPage;
  const summary = useQuery({
    queryKey: adminKey("analytics", baseUrl, epoch, "1h", ""),
    queryFn: ({ signal }) => fetchAnalytics(cfg, "1h", "", signal),
    enabled: partial,
    retry: false,
  });
  const report = partial ? summary.data : undefined;
  const paused = pending.first?.paused_at != null || health.data?.mode === "paused";
  const pendingNow = pending.first ? proposalTime(pending.first, now) : now;
  const warnings = proposalWarnings(pending.rows, pendingNow, paused, report);
  const checks = [
    ["Health", health],
    ["Organization", org],
    ["Alerts", alerts],
    ["Delivery", effects],
    ["Revocations", revocations],
    ["Pending proposals", pending.query],
    ["Jury summary", partial ? summary : null],
    ["Proposals", filter === "pending" ? null : query],
  ] as const;
  const errors = checks.flatMap(([name, q]) =>
    q?.isError && !("isFetchNextPageError" in q && q.isFetchNextPageError)
      ? [{ name, cached: !!q.data, retry: () => void q.refetch() }]
      : [],
  );
  const head = health.data?.last_seq;
  const queued = effects.data?.pending_effects.length ?? health.data?.pending_effects_count;

  return (
    <div className="overview">
      <section className="overview-status flint-surface" aria-label="Swarm status">
        <button type="button" onClick={() => tab("topology")}>
          <strong>{org.data?.totals.active ?? "—"}</strong> active agents <span>Topology</span>
        </button>
        <div>
          <strong>{health.data?.pending_proposals_count ?? "—"}</strong> pending proposals
        </div>
        <div>
          <strong>{queued ?? "—"}</strong> queued effects
        </div>
        <button type="button" onClick={() => ledger()}>
          <strong>{head != null ? `#${head}` : "—"}</strong> ledger head <span>Audit</span>
        </button>
      </section>

      <Attention
        alerts={alerts.data}
        effects={effects.data}
        paused={paused}
        warnings={warnings}
        now={pendingNow}
        alertNow={now + computeClockOffsetSecs(alerts.data?.server_time, alerts.dataUpdatedAt)}
        errors={errors}
        loading={checks.some(([, q]) => q?.isPending)}
        stale={!!health.data && (health.isStale || (lastSeq ?? 0) > health.data.last_seq)}
        coverage={
          partial
            ? `Deadlines checked for the first ${pending.rows.length} pending proposals.${report ? ` Across all pages, ${report.jury.no_reserve} juries have no reserves.` : ""}`
            : undefined
        }
      />

      <div className="overview-columns">
        <section className="flint-surface min-w-0">
          <div className="overview-heading flex-wrap">
            <h2 className="flint-heading">Proposals</h2>
            <span className="flint-code muted">
              {first ? `${rows.length} / ${first.total_matched}` : "—"}
            </span>
            <div className="ml-auto">
              {(["pending", "resolved", "all"] as const).map((f) => (
                <button
                  type="button"
                  key={f}
                  className="flint-tab capitalize"
                  data-active={filter === f}
                  aria-pressed={filter === f}
                  onClick={() => {
                    if (filter !== f)
                      useGovernorStore.setState({
                        overview: { ...overview, filter: f, expanded: [] },
                      });
                  }}
                >
                  {f}
                </button>
              ))}
            </div>
          </div>
          {!first ? (
            <p className="overview-note">
              {query.isError ? "Proposals unavailable." : "Loading proposals…"}
            </p>
          ) : !rows.length && !expanded.length ? (
            <p className="overview-note">No {filter === "all" ? "" : `${filter} `}proposals.</p>
          ) : (
            <>
              <div className="proposal-columns flint-eyebrow flint-sunken muted" aria-hidden="true">
                <span>Action / ID</span>
                <span>Stage</span>
                <span>Participation</span>
                <span>
                  {filter === "pending"
                    ? "Time left"
                    : filter === "all"
                      ? "Time / result"
                      : "Outcome"}
                </span>
              </div>
              <ProposalList
                key={filter}
                proposals={rows}
                expanded={expanded}
                missing={missing}
                restoring={restoring}
                onToggle={(id) =>
                  useGovernorStore.setState({
                    overview: {
                      ...overview,
                      expanded: expanded.includes(id)
                        ? expanded.filter((other) => other !== id)
                        : [...expanded, id],
                    },
                  })
                }
                now={
                  first.paused_at ??
                  (paused ? (health.data?.paused_at ?? pendingNow) : proposalTime(first, now))
                }
                paused={paused || first.paused_at != null}
              />
            </>
          )}
          {query.hasNextPage && (
            <div className="flex justify-center p-4">
              <button
                type="button"
                className="flint-btn-secondary"
                id="load-proposals"
                aria-disabled={query.isFetching}
                onClick={() => {
                  if (!query.isFetching) void query.fetchNextPage();
                }}
              >
                {query.isFetchNextPageError
                  ? "Retry next page"
                  : query.isFetchingNextPage
                    ? "Loading…"
                    : "Load more proposals"}
              </button>
            </div>
          )}
        </section>
        <aside className="overview-operations">
          <Delivery data={effects.data} failed={effects.isError} />
          <Activity />
          <Revocations data={revocations.data} failed={revocations.isError} />
        </aside>
      </div>
    </div>
  );
}
