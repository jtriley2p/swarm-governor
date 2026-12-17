import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowUpRight,
  BellRing,
  CheckCheck,
  CheckCircle2,
  Clock,
  ExternalLink,
  Layers,
  Loader2,
  Radio,
  ShieldAlert,
  Users,
  Webhook,
  XCircle,
} from "lucide-react";
import {
  fetchAlerts,
  fetchEffects,
  fetchHealth,
  fetchOrgSummary,
  fetchProposals,
  fetchRevocations,
} from "../api/client";
import type { ProposalSummary } from "../api/types";
import { useUnixNow } from "../hooks/useNow";
import {
  formatCountdown,
  formatProposalOutcome,
  formatUnixTs,
  shortHash,
} from "../lib/format";
import { useGovernorStore } from "../store/useGovernorStore";

export function OverviewPage() {
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);
  const unreadAlertCount = useGovernorStore((s) => s.unreadAlertCount);
  const markAllAlertsRead = useGovernorStore((s) => s.markAllAlertsRead);
  const jumpToProposalLedger = useGovernorStore((s) => s.jumpToProposalLedger);
  const jumpToSeqInspector = useGovernorStore((s) => s.jumpToSeqInspector);
  const recentStreamFeed = useGovernorStore((s) => s.recentStreamFeed);

  const [proposalFilter, setProposalFilter] = useState<"pending" | "resolved" | "all">("pending");
  const nowSecs = useUnixNow();

  const cfg = { baseUrl: adminBaseUrl, token: adminToken };

  const healthQ = useQuery({
    queryKey: ["health", adminBaseUrl, adminToken],
    queryFn: ({ signal }) => fetchHealth(cfg, signal),
    retry: false,
  });

  const orgQ = useQuery({
    queryKey: ["orgSummary", adminBaseUrl, adminToken],
    queryFn: ({ signal }) => fetchOrgSummary(cfg, signal),
    retry: false,
  });

  const proposalsQ = useQuery({
    queryKey: ["proposals", adminBaseUrl, adminToken, proposalFilter],
    queryFn: ({ signal }) =>
      fetchProposals(cfg, { status: proposalFilter, limit: 50 }, signal),
    retry: false,
  });

  const alertsQ = useQuery({
    queryKey: ["alerts", adminBaseUrl, adminToken],
    queryFn: ({ signal }) => fetchAlerts(cfg, 100, signal),
    retry: false,
  });

  const effectsQ = useQuery({
    queryKey: ["effects", adminBaseUrl, adminToken],
    queryFn: ({ signal }) => fetchEffects(cfg, signal),
    retry: false,
  });

  const revocationsQ = useQuery({
    queryKey: ["revocations", adminBaseUrl, adminToken],
    queryFn: ({ signal }) => fetchRevocations(cfg, signal),
    retry: false,
  });

  // Compute server-to-client clock offset so TTL / T_replace countdowns stay accurate despite skew.
  const clockOffset = useMemo(() => {
    const serverTime = proposalsQ.data?.server_time ?? healthQ.data?.server_time;
    if (!serverTime) return 0;
    return serverTime - Math.floor(Date.now() / 1000);
  }, [proposalsQ.data?.server_time, healthQ.data?.server_time]);

  const effectiveNow = nowSecs + clockOffset;

  const health = healthQ.data;
  const org = orgQ.data;
  const proposals = proposalsQ.data?.proposals ?? [];
  const alerts = alertsQ.data?.alerts ?? [];
  const escLimit = alertsQ.data?.escalation_rate_limit;
  const saturationEntries = Object.entries(alertsQ.data?.agent_saturation ?? {});
  const pendingEffects = effectsQ.data?.pending_effects ?? [];
  const recentOutcomes = effectsQ.data?.recent_outcomes ?? [];
  const revocations = revocationsQ.data?.revocations ?? [];

  return (
    <div className="space-y-6">
      {/* KPI Telemetry Strip */}
      <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          label="Swarm Population"
          value={org ? `${org.totals.active} / ${org.totals.agents}` : health ? String(health.agent_count) : "—"}
          sub={
            org
              ? `${org.totals.groups} groups · ${org.totals.suspended} suspended · ${org.totals.expelled} expelled`
              : "Active agents"
          }
          icon={<Users className="h-4 w-4 text-sky-400" />}
        />
        <KpiCard
          label="Active Proposals"
          value={health ? String(health.pending_proposals_count) : "—"}
          sub={
            health
              ? `${health.resolved_proposals_count} resolved · ${health.proposal_count} lifetime`
              : "Awaiting quorum"
          }
          icon={<Clock className="h-4 w-4 text-amber-400" />}
        />
        <KpiCard
          label="Ledger Head"
          value={health ? `seq #${health.last_seq}` : "—"}
          sub={
            health
              ? `head ${shortHash(health.head_hash_hex, 6, 4)} · root ${shortHash(health.state_root_hash_hex, 6, 4)}`
              : "Hash-chained WAL"
          }
          mono
          icon={<Layers className="h-4 w-4 text-emerald-400" />}
        />
        <KpiCard
          label="Effects & Revocations"
          value={health ? `${pendingEffects.length} queued` : "—"}
          sub={`${revocations.length} CRL revocations · ${alerts.length} alerts`}
          icon={<Webhook className="h-4 w-4 text-violet-400" />}
        />
      </section>

      {/* Main Two-Column Live Ops Layout */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Left 8 cols: Active Proposals Table + Effects/Revocations + Group Rollup */}
        <div className="space-y-6 xl:col-span-8">
          {/* Active Proposals Panel */}
          <section className="rounded-xl border border-slate-800 bg-slate-900/50">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-4 py-3">
              <div className="flex items-center gap-2">
                <Clock className="h-4 w-4 text-sky-400" />
                <h2 className="text-sm font-semibold text-slate-100">Proposals</h2>
                <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[11px] tabular-nums text-slate-300">
                  {proposalsQ.data?.total_matched ?? 0}
                </span>
              </div>

              <div className="flex items-center rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-xs">
                {(["pending", "resolved", "all"] as const).map((status) => (
                  <button
                    key={status}
                    type="button"
                    onClick={() => setProposalFilter(status)}
                    className={`rounded-md px-2.5 py-1 capitalize transition ${
                      proposalFilter === status
                        ? "bg-slate-800 font-medium text-slate-100"
                        : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {status}
                  </button>
                ))}
              </div>
            </div>

            {proposalsQ.isLoading ? (
              <div className="flex items-center gap-2 p-6 text-xs text-slate-400">
                <Loader2 className="h-4 w-4 animate-spin" />
                Loading proposals...
              </div>
            ) : proposals.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500">
                No {proposalFilter === "all" ? "" : proposalFilter} proposals right now. New
                proposals stream in live via SSE.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-4 py-2.5 font-medium">Proposal / Action</th>
                      <th className="px-4 py-2.5 font-medium">Stage &amp; TTL</th>
                      <th className="px-4 py-2.5 font-medium">Leaves / Tallies / Sortition T_replace</th>
                      <th className="px-4 py-2.5 text-right font-medium">Ledger</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {proposals.map((prop) => (
                      <ProposalRow
                        key={prop.id}
                        proposal={prop}
                        nowSecs={effectiveNow}
                        onInspectLedger={() => jumpToProposalLedger(prop.id)}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Pending Webhook Effects Queue & Recent Revocations */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            {/* Effects Queue */}
            <section className="rounded-xl border border-slate-800 bg-slate-900/50">
              <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
                <div className="flex items-center gap-2">
                  <Webhook className="h-4 w-4 text-violet-400" />
                  <h2 className="text-sm font-semibold text-slate-100">Pending Effects Queue</h2>
                </div>
                <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[11px] tabular-nums text-slate-300">
                  {pendingEffects.length}
                </span>
              </div>

              <div className="divide-y divide-slate-800/70">
                {pendingEffects.length === 0 ? (
                  <div className="px-4 py-5 text-xs text-slate-500">
                    No unacknowledged effects pending dispatch.
                  </div>
                ) : (
                  pendingEffects.map((eff) => (
                    <div key={eff.command_id} className="space-y-1 px-4 py-3 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-medium text-slate-200">
                          {eff.handler_id}
                        </span>
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[10px] font-medium uppercase ${
                            eff.in_flight
                              ? "border-sky-500/30 bg-sky-500/15 text-sky-300"
                              : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                          }`}
                        >
                          {eff.in_flight ? "dispatching" : "queued"}
                        </span>
                      </div>
                      <div className="flex items-center justify-between font-mono text-[11px] text-slate-400">
                        <span>
                          {eff.action_type} · cmd {shortHash(eff.command_id, 8, 4)}
                        </span>
                        <button
                          type="button"
                          onClick={() => jumpToSeqInspector(eff.resolving_seq)}
                          className="text-sky-400 hover:underline"
                        >
                          seq #{eff.resolving_seq}
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>

              {recentOutcomes.length > 0 && (
                <div className="border-t border-slate-800 bg-slate-950/40 px-4 py-3">
                  <div className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Recent Action Outcomes
                  </div>
                  <div className="space-y-1.5">
                    {recentOutcomes.slice(0, 6).map((out) => (
                      <div
                        key={out.seq}
                        className="flex items-center justify-between gap-2 text-[11px]"
                      >
                        <div className="flex items-center gap-1.5 truncate">
                          {out.status === "succeeded" ? (
                            <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                          ) : (
                            <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-400" />
                          )}
                          <span className="font-mono text-slate-300">
                            {shortHash(out.command_id, 8, 4)}
                          </span>
                          {out.detail && (
                            <span className="truncate text-slate-500">{out.detail}</span>
                          )}
                        </div>
                        <button
                          type="button"
                          onClick={() => jumpToSeqInspector(out.seq)}
                          className="shrink-0 font-mono text-slate-500 hover:text-sky-400"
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
            <section className="rounded-xl border border-slate-800 bg-slate-900/50">
              <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 text-rose-400" />
                  <h2 className="text-sm font-semibold text-slate-100">Recent Revocations (CRL)</h2>
                </div>
                <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[11px] tabular-nums text-slate-300">
                  {revocations.length}
                </span>
              </div>

              <div className="max-h-72 divide-y divide-slate-800/70 overflow-y-auto">
                {revocations.length === 0 ? (
                  <div className="px-4 py-5 text-xs text-slate-500">
                    No expelled agents or revocation receipts recorded.
                  </div>
                ) : (
                  [...revocations].reverse().map((rev) => (
                    <div
                      key={`${rev.agent_id}-${rev.revoked_seq}`}
                      className="space-y-1 px-4 py-3 text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-semibold text-rose-300">
                          {rev.agent_id}
                        </span>
                        <button
                          type="button"
                          onClick={() => jumpToSeqInspector(rev.revoked_seq)}
                          className="font-mono text-[11px] text-sky-400 hover:underline"
                        >
                          seq #{rev.revoked_seq}
                        </button>
                      </div>
                      <div className="flex items-center justify-between font-mono text-[11px] text-slate-400">
                        <span>
                          {rev.pubkey_alg} · key {shortHash(rev.pubkey_hash_hex, 8, 4)}
                        </span>
                        <span>{formatUnixTs(rev.timestamp)}</span>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </section>
          </div>

          {/* Compact Org Group Rollup (Scale-safe from /admin/org/summary) */}
          {org && (
            <section className="rounded-xl border border-slate-800 bg-slate-900/50">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
                <div className="flex items-center gap-2">
                  <Users className="h-4 w-4 text-sky-400" />
                  <h2 className="text-sm font-semibold text-slate-100">
                    Org Group Rollup
                  </h2>
                </div>
                <div className="flex items-center gap-3 font-mono text-[11px] text-slate-400">
                  <span>{org.sub_group_of.length} SubGroupOf</span>
                  <span>{org.authority_over.length} AuthorityOver</span>
                  <span>{org.isolated_from.length} IsolatedFrom</span>
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-4 py-2 font-medium">Group</th>
                      <th className="px-4 py-2 font-medium">Kind</th>
                      <th className="px-4 py-2 text-right font-medium">Active</th>
                      <th className="px-4 py-2 text-right font-medium">Suspended</th>
                      <th className="px-4 py-2 text-right font-medium">Expelled</th>
                      <th className="px-4 py-2 text-right font-medium">Strikes</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {org.groups.map((g) => (
                      <tr key={g.id} className="hover:bg-slate-800/30">
                        <td className="px-4 py-2 font-mono font-medium text-slate-200">{g.id}</td>
                        <td className="px-4 py-2">
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                            {g.kind}
                          </span>
                        </td>
                        <td className="px-4 py-2 text-right font-mono tabular-nums text-emerald-300">
                          {g.counts.active}
                        </td>
                        <td className="px-4 py-2 text-right font-mono tabular-nums text-amber-300">
                          {g.counts.suspended}
                        </td>
                        <td className="px-4 py-2 text-right font-mono tabular-nums text-rose-300">
                          {g.counts.expelled}
                        </td>
                        <td className="px-4 py-2 text-right font-mono tabular-nums text-slate-300">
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

        {/* Right 4 cols: Human Escalation Alert Inbox + Live SSE Feed */}
        <div className="space-y-6 xl:col-span-4">
          {/* Human Escalation Alert Inbox */}
          <section
            id="escalation-inbox"
            className="rounded-xl border border-slate-800 bg-slate-900/50"
          >
            <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
              <div className="flex items-center gap-2">
                <BellRing className="h-4 w-4 text-rose-400" />
                <h2 className="text-sm font-semibold text-slate-100">
                  Human Escalation Inbox
                </h2>
                {unreadAlertCount > 0 && (
                  <span className="rounded-full bg-rose-500/20 px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-300">
                    {unreadAlertCount} new
                  </span>
                )}
              </div>
              {unreadAlertCount > 0 && (
                <button
                  type="button"
                  onClick={() => markAllAlertsRead(alerts.map((a) => a.id))}
                  className="flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
                >
                  <CheckCheck className="h-3 w-3" />
                  Mark read
                </button>
              )}
            </div>

            {/* Per-agent escalation_rate_limit saturation */}
            <div className="border-b border-slate-800 bg-slate-950/50 px-4 py-3">
              <div className="mb-2 flex items-center justify-between text-[11px]">
                <span className="font-medium text-slate-300">
                  Escalation Rate-Limit Saturation
                </span>
                {escLimit && (
                  <span className="font-mono text-[10px] text-slate-400">
                    cap {escLimit.max_count} / {escLimit.window_secs}s
                  </span>
                )}
              </div>
              {saturationEntries.length === 0 ? (
                <div className="text-[11px] text-slate-500">
                  No agents with active escalations inside the current rolling window.
                </div>
              ) : (
                <div className="space-y-2">
                  {saturationEntries.map(([agentId, sat]) => {
                    const pct = Math.min(100, Math.round((sat.used / Math.max(1, sat.max_count)) * 100));
                    const isFull = sat.used >= sat.max_count;
                    return (
                      <div key={agentId} className="space-y-1">
                        <div className="flex items-center justify-between font-mono text-[11px]">
                          <span className="text-slate-200">{agentId}</span>
                          <span className={isFull ? "font-semibold text-rose-300" : "text-slate-400"}>
                            {sat.used} / {sat.max_count} ({pct}%)
                          </span>
                        </div>
                        <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                          <div
                            className={`h-full rounded-full transition-all ${
                              isFull
                                ? "bg-rose-500"
                                : pct >= 66
                                  ? "bg-amber-400"
                                  : "bg-sky-400"
                            }`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Alerts List */}
            <div className="max-h-[420px] divide-y divide-slate-800/70 overflow-y-auto">
              {alerts.length === 0 ? (
                <div className="px-4 py-6 text-center text-xs text-slate-500">
                  No escalations or operational alerts recorded.
                </div>
              ) : (
                alerts.map((alert) => {
                  const isCritical =
                    alert.code.includes("critical") ||
                    alert.code.includes("permanent_failure") ||
                    alert.code.includes("exhausted");
                  return (
                    <div key={alert.id} className="space-y-1.5 px-4 py-3 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-medium ${
                            isCritical
                              ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                              : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                          }`}
                        >
                          <AlertTriangle className="h-3 w-3" />
                          {alert.code}
                        </span>
                        <span className="font-mono text-[10px] text-slate-500">
                          {formatUnixTs(alert.created_at)}
                        </span>
                      </div>
                      <p className="leading-relaxed text-slate-200">{alert.message}</p>
                      <div className="flex items-center gap-3 font-mono text-[10px] text-slate-400">
                        <button
                          type="button"
                          onClick={() => jumpToSeqInspector(alert.seq)}
                          className="text-sky-400 hover:underline"
                        >
                          seq #{alert.seq}
                        </button>
                        {alert.proposal_id && (
                          <button
                            type="button"
                            onClick={() => jumpToProposalLedger(alert.proposal_id!)}
                            className="flex items-center gap-0.5 text-sky-400 hover:underline"
                          >
                            {alert.proposal_id}
                            <ArrowUpRight className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </section>

          {/* Live SSE Telemetry Ticker */}
          <section className="rounded-xl border border-slate-800 bg-slate-900/50">
            <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
              <div className="flex items-center gap-2">
                <Radio className="h-4 w-4 text-emerald-400" />
                <h2 className="text-sm font-semibold text-slate-100">Live Stream Feed</h2>
              </div>
              <span className="font-mono text-[10px] text-slate-500">SSE /admin/stream</span>
            </div>
            <div className="max-h-64 divide-y divide-slate-800/60 overflow-y-auto">
              {recentStreamFeed.length === 0 ? (
                <div className="px-4 py-5 text-xs text-slate-500">
                  Waiting for live governance events...
                </div>
              ) : (
                recentStreamFeed.slice(0, 15).map((entry) => {
                  const m = entry.message;
                  return (
                    <div
                      key={entry.id}
                      className="flex items-center justify-between gap-2 px-4 py-2 font-mono text-[11px]"
                    >
                      <span className="truncate text-slate-300">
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
                      <span className="shrink-0 text-[10px] text-slate-500">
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
  icon,
  mono = false,
}: {
  label: string;
  value: string;
  sub: string;
  icon: React.ReactNode;
  mono?: boolean;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3.5">
      <div className="flex items-center justify-between">
        <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
          {label}
        </span>
        {icon}
      </div>
      <div
        className={`mt-1.5 text-xl font-semibold tabular-nums text-slate-100 ${
          mono ? "font-mono" : ""
        }`}
      >
        {value}
      </div>
      <div className="mt-1 truncate font-mono text-[11px] text-slate-500">{sub}</div>
    </div>
  );
}

function ProposalRow({
  proposal,
  nowSecs,
  onInspectLedger,
}: {
  proposal: ProposalSummary;
  nowSecs: number;
  onInspectLedger: () => void;
}) {
  const isPending = proposal.status === "pending";
  const ttlRemaining = proposal.stage_expires_at - nowSecs;
  const ttlUrgent = isPending && ttlRemaining <= 30;
  const outcomeInfo = !isPending ? formatProposalOutcome(proposal.outcome) : null;

  return (
    <tr className="align-top hover:bg-slate-800/30">
      <td className="px-4 py-3">
        <div className="flex items-center gap-2">
          <span className="font-mono font-semibold text-sky-300">{proposal.id}</span>
          {!isPending && outcomeInfo && (
            <span
              className={`rounded-full border px-1.5 py-0.5 text-[10px] font-medium ${
                outcomeInfo.isPassed
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-rose-500/30 bg-rose-500/10 text-rose-300"
              }`}
            >
              {outcomeInfo.label}
            </span>
          )}
        </div>
        <div className="mt-0.5 font-mono text-[11px] text-slate-200">{proposal.action_type}</div>
        <div className="mt-0.5 font-mono text-[10px] text-slate-500">
          by {proposal.proposer} · {formatUnixTs(proposal.created_at)}
        </div>
      </td>

      <td className="px-4 py-3">
        <div className="font-mono text-[11px] text-slate-300">
          Stage {proposal.active_stage + 1}/{proposal.total_stages}
        </div>
        {isPending ? (
          <div
            className={`mt-1 inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] tabular-nums ${
              ttlUrgent
                ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                : "border-slate-700 bg-slate-950 text-slate-200"
            }`}
            title={`Stage expires at unix ${proposal.stage_expires_at}`}
          >
            <Clock className="h-3 w-3" />
            {ttlRemaining > 0 ? formatCountdown(ttlRemaining) : "expiring"}
          </div>
        ) : (
          <div className="mt-1 font-mono text-[10px] text-slate-500">
            resolved {formatUnixTs(proposal.resolved_at)}
          </div>
        )}
      </td>

      <td className="px-4 py-3">
        <div className="space-y-2">
          {proposal.leaves.map((leaf) => (
            <div
              key={leaf.sub_policy_id}
              className="rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-2"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                <span className="text-slate-300">
                  {leaf.sub_policy_id}
                  {leaf.rule_kind ? (
                    <span className="ml-1.5 text-slate-500">({leaf.rule_kind})</span>
                  ) : null}
                </span>
                <span className="tabular-nums text-sky-300">
                  {leaf.ballot_count}/{leaf.eligible_count} votes · w {leaf.cast_weight}/
                  {leaf.total_weight}
                </span>
              </div>

              {leaf.sortition && (
                <div className="mt-1.5 space-y-1 border-t border-slate-800/80 pt-1.5">
                  <div className="flex items-center justify-between font-mono text-[10px] text-slate-400">
                    <span>Sortition jurors (k={leaf.sortition.k ?? leaf.eligible_count})</span>
                    <span>
                      reserve: {leaf.sortition.remaining_reserve_count ?? "?"} · ever seated:{" "}
                      {leaf.sortition.ever_seated_count}
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {leaf.sortition.seated_jurors.map((juror) => {
                      const replaceIn = juror.replace_at - nowSecs;
                      return (
                        <span
                          key={juror.agent_id}
                          className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
                            juror.has_voted
                              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                              : isPending && replaceIn <= 15
                                ? "border-amber-500/40 bg-amber-500/15 text-amber-200"
                                : "border-slate-700 bg-slate-900 text-slate-300"
                          }`}
                          title={
                            juror.has_voted
                              ? `${juror.agent_id} voted`
                              : `Seated at unix ${juror.seat_assigned_at}; T_replace at ${juror.replace_at}`
                          }
                        >
                          <span>{juror.agent_id}</span>
                          {juror.has_voted ? (
                            <CheckCircle2 className="h-2.5 w-2.5" />
                          ) : isPending ? (
                            <span className="text-slate-400">
                              T_rep {replaceIn > 0 ? formatCountdown(replaceIn) : "due"}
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

      <td className="px-4 py-3 text-right">
        <button
          type="button"
          onClick={onInspectLedger}
          className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-300 hover:border-sky-500/50 hover:text-sky-300"
        >
          Events
          <ExternalLink className="h-3 w-3" />
        </button>
      </td>
    </tr>
  );
}
