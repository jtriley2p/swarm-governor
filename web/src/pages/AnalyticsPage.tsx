import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { fetchAnalytics } from "../api/client";
import { adminKey } from "../api/queries";
import type { AnalyticsResponse } from "../api/types";
import { FlintLoader, FlintIcon } from "../components/FlintIcon";
import { useUnixNow } from "../hooks/useNow";
import { decisionTotals, durationLabel, percent } from "../lib/analytics";
import { computeClockOffsetSecs, formatCountdown, formatUnixDateTime } from "../lib/format";
import { useGovernorStore } from "../store/useGovernorStore";
import "./analytics.css";

export function AnalyticsPage() {
  const baseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const token = useGovernorStore((s) => s.adminToken);
  const epoch = useGovernorStore((s) => s.connectionEpoch);
  const { range, action } = useGovernorStore((s) => s.analytics);
  const query = useQuery({
    queryKey: adminKey("analytics", baseUrl, epoch, range, action),
    queryFn: ({ signal }) => fetchAnalytics({ baseUrl, token }, range, action, signal),
    retry: false,
    // Empty buckets and expired observations also change while the ledger is idle.
    refetchInterval: 30_000,
  });
  const data = query.data;
  return (
    <div className="analytics">
      <div className="analytics-row">
        <div className="analytics-inline">
          <h1 className="flint-title">Analytics</h1>
          {data && (
            <span className="flint-code subtle">
              #{data.last_seq} · {formatUnixDateTime(data.server_time)}
            </span>
          )}
        </div>
        <div className="analytics-inline">
          <select
            aria-label="Action type"
            className="flint-select"
            value={action}
            onChange={(e) =>
              useGovernorStore.setState({
                analytics: { range, action: e.target.value, bucket: null },
              })
            }
          >
            <option value="">All actions</option>
            {action && !data?.actions.includes(action) && (
              <option value={action}>
                {action}
                {data && " (unavailable)"}
              </option>
            )}
            {data?.actions.map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>
          <div className="flex">
            {(["1h", "24h", "7d"] as const).map((w) => (
              <button
                key={w}
                type="button"
                className="flint-tab"
                aria-pressed={range === w}
                data-active={range === w}
                onClick={() =>
                  useGovernorStore.setState({ analytics: { range: w, action, bucket: null } })
                }
              >
                {w}
              </button>
            ))}
          </div>
        </div>
      </div>
      {query.isError && (
        <div role="alert" className="analytics-row flint-surface">
          <span>
            {data ? "Refresh failed. Showing the last snapshot." : "Analytics unavailable."}{" "}
            {query.error.message}
          </span>
          <button
            className="flint-btn-secondary"
            type="button"
            onClick={() => void query.refetch()}
          >
            Retry
          </button>
        </div>
      )}
      {query.isLoading && <FlintLoader label="Loading analytics" />}
      {data && (
        <AnalyticsReport
          key={JSON.stringify([action, range])}
          data={data}
          receivedAt={query.dataUpdatedAt}
        />
      )}
    </div>
  );
}

function Panel({
  title,
  meta,
  children,
}: {
  title: string;
  meta?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="flint-surface">
      <header className="analytics-row">
        <h2 className="flint-heading">{title}</h2>
        <div className="flint-code subtle">{meta}</div>
      </header>
      {children}
    </section>
  );
}

function Metric({
  label,
  value,
  detail,
}: {
  label: string;
  value: string | number;
  detail: string;
}) {
  return (
    <div className="analytics-stat">
      <span className="flint-eyebrow subtle">{label}</span>
      <div className="flint-title tabular-nums">{value}</div>
      <div className="flint-code subtle">{detail}</div>
    </div>
  );
}

export function AnalyticsReport({
  data,
  receivedAt,
}: {
  data: AnalyticsResponse;
  receivedAt: number;
}) {
  const totals = decisionTotals(data.buckets);
  const failed = totals.resolved - totals.passed;
  const jury = data.jury;
  return (
    <>
      <div className="flint-surface analytics-stats flint-stagger-1">
        <Metric label="Opened" value={totals.opened} detail={`${totals.resolved} resolved`} />
        <Metric
          label="Pending now"
          value={data.pending}
          detail={`${data.pending + totals.resolved - totals.opened} at window start`}
        />
        <Metric
          label="Pass rate"
          value={percent(totals.passed, totals.resolved)}
          detail={`${totals.passed} passed · ${failed} failed`}
        />
        <Metric
          label="Time to decision"
          value={durationLabel(data.p50_secs)}
          detail={`Median · p95 ${durationLabel(data.p95_secs)}`}
        />
      </div>
      <div className="analytics-grid flint-stagger-2">
        <Panel title="Decision flow" meta={`${durationLabel(data.bucket_secs)} intervals · UTC`}>
          <DecisionFlow data={data} />
        </Panel>
        <Panel title="Outcomes" meta={`${totals.resolved} resolved`}>
          <div className="analytics-stack">
            {!totals.resolved ? (
              <span className="subtle">No decisions in this window.</span>
            ) : (
              <>
                <Measure label="Passed" part={totals.passed} total={totals.resolved} />
                <Measure label="Failed" part={failed} total={totals.resolved} />
                {failed > 0 && (
                  <>
                    <h3 className="flint-eyebrow subtle">Failure reasons</h3>
                    {Object.entries(data.failures)
                      .sort((a, b) => b[1] - a[1])
                      .map(([code, n]) => (
                        <div className="analytics-row flint-code" key={code}>
                          <span>{code}</span>
                          <span>{n}</span>
                        </div>
                      ))}
                  </>
                )}
              </>
            )}
          </div>
        </Panel>
      </div>
      <div className="analytics-grid flint-stagger-3">
        <Panel title="Participation" meta="Resolved proposals">
          {!data.participation.length ? (
            <div className="analytics-stack subtle">No resolved voting groups in this window.</div>
          ) : (
            <div className="overflow-x-auto">
              <table>
                <thead className="flint-eyebrow subtle">
                  <tr>
                    <th>Target group</th>
                    <th>Ballots / seats</th>
                    <th>Turnout</th>
                    <th>Cast / eligible weight</th>
                    <th>Weighted</th>
                  </tr>
                </thead>
                <tbody className="flint-code">
                  {data.participation.map((g) => (
                    <tr key={g.group}>
                      <td>{g.group}</td>
                      <td>
                        {g.ballots} / {g.seats}
                      </td>
                      <td>{percent(g.ballots, g.seats)}</td>
                      <td>
                        {g.cast_weight} / {g.eligible_weight}
                      </td>
                      <td>{percent(g.cast_weight, g.eligible_weight)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
        <Panel title="Jury activity" meta={`${jury.responses} votes`}>
          <div className="analytics-stack">
            <StatLine label="Median response" value={durationLabel(jury.response_p50_secs)} />
            <StatLine label="Replaced after timeout" value={jury.silent} />
            <StatLine label="Replaced after sanction" value={jury.sanctioned} />
          </div>
        </Panel>
      </div>
      <div className="analytics-grid flint-stagger-4">
        <Panel
          title="Pending proposals"
          meta={`${data.attention.length} / ${data.pending} · No reserve first`}
        >
          <PendingList data={data} receivedAt={receivedAt} />
        </Panel>
        <Panel title="Jury health" meta={data.paused_at === null ? "Current" : "Paused"}>
          <div className="analytics-stack">
            <StatLine label="Open juries" value={jury.active} />
            <StatLine label="Unvoted seats" value={jury.unvoted} />
            <StatLine
              label="Juries without reserves"
              value={jury.no_reserve}
              warning={jury.no_reserve > 0}
            />
          </div>
        </Panel>
      </div>
    </>
  );
}

function StatLine({
  label,
  value,
  warning,
}: {
  label: string;
  value: string | number;
  warning?: boolean;
}) {
  return (
    <div className="analytics-row">
      <span>{label}</span>
      <span className={warning ? "flint-badge flint-badge-warning" : "flint-code"}>{value}</span>
    </div>
  );
}

function Measure({ label, part, total }: { label: string; part: number; total: number }) {
  const share = percent(part, total);
  return (
    <div>
      <StatLine label={label} value={`${part} · ${share}`} />
      <div className="analytics-track">
        <div style={{ width: share }} />
      </div>
    </div>
  );
}

function ProposalLink({ id, source }: { id: string; source: string }) {
  const jump = useGovernorStore((s) => s.jumpToProposalLedger);
  return (
    <button
      type="button"
      onClick={() => jump(id)}
      className="flint-btn-ghost flint-btn-sm"
      data-return={`${source}-${id}`}
      aria-label={`Inspect ${id} in audit ledger`}
    >
      <span className="flint-code">{id}</span>
      <FlintIcon role="right" />
    </button>
  );
}

function PendingList({ data, receivedAt }: { data: AnalyticsResponse; receivedAt: number }) {
  const now = useUnixNow();
  const clock = data.paused_at ?? now + computeClockOffsetSecs(data.server_time, receivedAt);
  if (!data.pending) return <div className="analytics-stack subtle">No pending proposals.</div>;
  return (
    <div className="overflow-x-auto">
      <table>
        <thead className="flint-eyebrow subtle">
          <tr>
            <th>Proposal</th>
            <th>Action</th>
            <th>Stage</th>
            <th>Unvoted</th>
            <th>{data.paused_at === null ? "Time left" : "Paused"}</th>
          </tr>
        </thead>
        <tbody className="flint-code">
          {data.attention.map((p) => (
            <tr key={p.id}>
              <td>
                <ProposalLink id={p.id} source="pending" />
                {p.no_reserve && (
                  <span className="flint-badge flint-badge-warning">No reserve</span>
                )}
              </td>
              <td>{p.action_type}</td>
              <td>{p.stage}</td>
              <td>{p.unvoted}</td>
              <td>
                {p.expires_at <= clock && data.paused_at === null
                  ? "Expiring"
                  : formatCountdown(p.expires_at - clock)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DecisionFlow({ data }: { data: AnalyticsResponse }) {
  const selected = useGovernorStore((s) => s.analytics.bucket);
  const { buckets, bucket_secs: step } = data;
  const high = Math.max(1, ...buckets.flatMap((b) => [b.opened, b.resolved]));
  const max = Math.ceil(high / 2) * 2;
  // The server rolls bucket boundaries every second. Keep the selected interval's midpoint.
  const match = buckets.find(
    (b) => selected !== null && b.start <= selected && selected < b.start + step,
  );
  const active = match ?? buckets[buckets.length - 1];
  const stamp = (ts: number) => formatUnixDateTime(ts).slice(5, 19);
  const interval = (ts: number) => `${stamp(ts)} – ${stamp(ts + step - 1)}`;
  return (
    <div className="analytics-stack">
      <div className="analytics-inline flint-code">
        <span className="series opened">Opened</span>
        <span className="series resolved">Resolved</span>
      </div>
      <div className="flow-chart">
        <div className="flow-axis flint-eyebrow subtle">
          <span>{max}</span>
          <span>{max / 2}</span>
          <span>0</span>
        </div>
        <div className="flow-bars">
          {buckets.map((b, i) => {
            const label = `${interval(b.start)} UTC · ${b.opened} opened · ${b.resolved} resolved`;
            return (
              <button
                key={buckets.length - i}
                aria-label={label}
                aria-pressed={b === active}
                title={label}
                type="button"
                onClick={() =>
                  useGovernorStore.setState((s) => ({
                    analytics: { ...s.analytics, bucket: b.start + Math.floor(step / 2) },
                  }))
                }
              >
                <span className="opened" style={{ height: `${(100 * b.opened) / max}%` }} />
                <span className="resolved" style={{ height: `${(100 * b.resolved) / max}%` }} />
              </button>
            );
          })}
        </div>
      </div>
      <div className="analytics-row flint-eyebrow subtle">
        <span>{stamp(buckets[0].start)}</span>
        <span>{stamp(data.server_time)}</span>
      </div>
      <div aria-live="polite" className="flow-details flint-code">
        {selected !== null && !match && (
          <p>The selected interval is outside this window. Showing the latest interval.</p>
        )}
        <div className="analytics-row">
          <span>{interval(active.start)}</span>
          <span>
            {active.passed} passed · {active.resolved - active.passed} failed
          </span>
        </div>
        {(["opened", "resolved"] as const).map((kind) => (
          <div key={kind} className="analytics-inline">
            <span className={`series ${kind}`}>
              {active[kind]} {kind}
            </span>
            {active[kind] > 5 && <span className="subtle">Latest 5</span>}
            {active[`${kind}_ids`].map((id) => (
              <ProposalLink id={id} source={kind} key={id} />
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}
