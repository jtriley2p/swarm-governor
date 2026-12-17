import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowLeft,
  BellRing,
  Check,
  Clock,
  Copy,
  ExternalLink,
  FileText,
  Flame,
  KeyRound,
  Layers,
  Loader2,
  ScrollText,
  ShieldCheck,
  Vote,
  X,
  Zap,
} from "lucide-react";
import { fetchAgentDetail } from "../../api/client";
import { useUnixNow } from "../../hooks/useNow";
import {
  formatCountdown,
  formatProposalOutcome,
  formatUnixDateTime,
  shortHash,
} from "../../lib/format";
import { useGovernorStore } from "../../store/useGovernorStore";

interface AgentInspectorDrawerProps {
  agentId: string;
  hasParentGroupDrawer?: boolean;
  onClose: () => void;
  onSelectGroup?: (groupId: string) => void;
}

export function AgentInspectorDrawer({
  agentId,
  hasParentGroupDrawer = false,
  onClose,
  onSelectGroup,
}: AgentInspectorDrawerProps) {
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);
  const jumpToAgentLedger = useGovernorStore((s) => s.jumpToAgentLedger);
  const jumpToProposalLedger = useGovernorStore((s) => s.jumpToProposalLedger);
  const jumpToSeqInspector = useGovernorStore((s) => s.jumpToSeqInspector);
  const openGroupInTopology = useGovernorStore((s) => s.openGroupInTopology);

  const [showFullPubkey, setShowFullPubkey] = useState(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [activityTab, setActivityTab] = useState<"proposals" | "ballots">("proposals");
  const nowSecs = useUnixNow();

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const cfg = { baseUrl: adminBaseUrl, token: adminToken };

  const detailQ = useQuery({
    queryKey: ["agentDetail", adminBaseUrl, adminToken, agentId],
    queryFn: ({ signal }) => fetchAgentDetail(cfg, agentId, signal),
    retry: false,
  });

  const detail = detailQ.data;

  const clockOffset = useMemo(() => {
    if (!detail?.server_time) return 0;
    return detail.server_time - Math.floor(Date.now() / 1000);
  }, [detail?.server_time]);

  const effectiveNow = nowSecs + clockOffset;

  const copyText = async (label: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(label);
      setTimeout(() => setCopiedField(null), 1500);
    } catch {
      // clipboard unavailable
    }
  };

  const handleGroupClick = (gid: string) => {
    if (onSelectGroup) onSelectGroup(gid);
    else openGroupInTopology(gid);
  };

  const directSet = useMemo(
    () => new Set(detail?.direct_groups ?? []),
    [detail?.direct_groups],
  );
  const transitiveOnlyGroups = useMemo(
    () => (detail?.effective_groups ?? []).filter((g) => !directSet.has(g)),
    [detail?.effective_groups, directSet],
  );
  const metadataEntries = useMemo(
    () => Object.entries(detail?.metadata ?? {}).sort(([a], [b]) => a.localeCompare(b)),
    [detail?.metadata],
  );

  const statusBadge = (() => {
    switch (detail?.status) {
      case "active":
        return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
      case "suspended":
        return "border-amber-500/45 bg-amber-500/15 text-amber-200";
      case "expelled":
        return "border-rose-500/45 bg-rose-500/15 text-rose-200";
      default:
        return "border-slate-700 bg-slate-800 text-slate-300";
    }
  })();

  const escPct = detail?.escalation.max_count
    ? Math.min(
        100,
        Math.round((detail.escalation.count_in_window / detail.escalation.max_count) * 100),
      )
    : 0;

  return (
    <div
      data-agent-drawer="true"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-40 flex justify-end bg-slate-950/55 backdrop-blur-[1px]"
    >
      <div className="flex h-full w-full max-w-2xl flex-col border-l border-slate-800 bg-slate-950 shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-slate-800 px-5 py-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              {hasParentGroupDrawer && (
                <button
                  type="button"
                  onClick={onClose}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-800 bg-slate-900 px-2 py-0.5 text-[11px] text-slate-300 hover:bg-slate-800 hover:text-slate-100"
                >
                  <ArrowLeft className="h-3 w-3" />
                  Back to Group
                </button>
              )}
              <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Agent Inspector
              </span>
              {detail && (
                <span
                  className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${statusBadge}`}
                >
                  {detail.status}
                </span>
              )}
              {detail && detail.strikes > 0 && (
                <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/45 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-amber-200">
                  <Flame className="h-3 w-3" />
                  {detail.strikes} {detail.strikes === 1 ? "strike" : "strikes"}
                </span>
              )}
            </div>

            <div className="mt-1.5 flex items-center gap-2">
              <h2 className="truncate font-mono text-base font-semibold text-slate-100">
                {agentId}
              </h2>
              <button
                type="button"
                onClick={() => jumpToAgentLedger(agentId)}
                className="inline-flex shrink-0 items-center gap-1 rounded-md border border-slate-800 bg-slate-900 px-2 py-0.5 text-[11px] text-sky-300 hover:border-sky-500/40 hover:bg-slate-800"
                title="Filter Audit Ledger by this agent"
              >
                <ScrollText className="h-3 w-3" />
                Ledger
              </button>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            aria-label="Close agent inspector"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5 text-xs">
          {detailQ.isLoading ? (
            <div className="flex items-center justify-center gap-2 py-16 text-slate-400">
              <Loader2 className="h-4 w-4 animate-spin text-sky-400" />
              Loading agent profile...
            </div>
          ) : detailQ.isError || !detail ? (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 p-4 text-rose-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
              <span>
                {detailQ.error instanceof Error
                  ? detailQ.error.message
                  : "Unable to load agent details."}
              </span>
            </div>
          ) : (
            <div className="space-y-5">
              {/* Suspension Countdown Banner */}
              {detail.status === "suspended" && detail.suspended_until !== null && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-amber-100">
                  <div className="flex items-center gap-2">
                    <Clock className="h-4 w-4 text-amber-400" />
                    <span>
                      Suspended until{" "}
                      <span className="font-mono font-semibold">
                        {formatUnixDateTime(detail.suspended_until)}
                      </span>
                    </span>
                  </div>
                  <span className="rounded bg-amber-950/80 px-2 py-0.5 font-mono text-[11px] font-semibold tabular-nums text-amber-200">
                    {detail.suspended_until > effectiveNow
                      ? `lifts in ${formatCountdown(detail.suspended_until - effectiveNow)}`
                      : "lifting pending scheduler tick"}
                  </span>
                </div>
              )}

              {/* Cryptographic Identity Card */}
              <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
                <div className="mb-2.5 flex items-center justify-between">
                  <div className="flex items-center gap-1.5 font-semibold text-slate-200">
                    <KeyRound className="h-3.5 w-3.5 text-sky-400" />
                    Cryptographic Identity
                  </div>
                  <span className="inline-flex items-center gap-1 rounded-full border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-sky-300">
                    <ShieldCheck className="h-3 w-3" />
                    {detail.pubkey_alg} ({detail.pubkey_bytes_len} B)
                  </span>
                </div>

                <div className="space-y-2 font-mono text-[11px]">
                  <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-950/70 px-3 py-2">
                    <div className="min-w-0">
                      <span className="text-[10px] text-slate-500">BLAKE3 Pubkey Hash: </span>
                      <span className="text-slate-200">
                        {shortHash(detail.pubkey_hash_hex, 16, 12)}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => void copyText("pk_hash", detail.pubkey_hash_hex)}
                      className="flex shrink-0 items-center gap-1 text-slate-400 hover:text-slate-100"
                    >
                      {copiedField === "pk_hash" ? (
                        <Check className="h-3 w-3 text-emerald-400" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      {copiedField === "pk_hash" ? "Copied" : "Copy"}
                    </button>
                  </div>

                  <div className="rounded-lg border border-slate-800/80 bg-slate-950/70 px-3 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[10px] text-slate-500">
                        Raw Public Key Hex
                      </span>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setShowFullPubkey((v) => !v)}
                          className="text-[10px] text-sky-400 hover:text-sky-300"
                        >
                          {showFullPubkey ? "Collapse" : "Expand"}
                        </button>
                        <button
                          type="button"
                          onClick={() => void copyText("pk_hex", detail.pubkey_hex)}
                          className="flex items-center gap-1 text-slate-400 hover:text-slate-100"
                        >
                          {copiedField === "pk_hex" ? (
                            <Check className="h-3 w-3 text-emerald-400" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                          Copy
                        </button>
                      </div>
                    </div>
                    <div className="mt-1 break-all text-slate-300">
                      {showFullPubkey
                        ? detail.pubkey_hex
                        : shortHash(detail.pubkey_hex, 24, 16)}
                    </div>
                  </div>
                </div>
              </section>

              {/* Group Memberships (Direct + Effective Transitive) */}
              <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
                <div className="mb-2.5 flex items-center justify-between">
                  <div className="flex items-center gap-1.5 font-semibold text-slate-200">
                    <Layers className="h-3.5 w-3.5 text-indigo-400" />
                    Group Memberships
                  </div>
                  <span className="font-mono text-[10px] text-slate-400">
                    {detail.direct_groups.length} direct · {detail.effective_groups.length}{" "}
                    effective
                  </span>
                </div>

                {detail.effective_groups.length === 0 ? (
                  <div className="text-slate-500">
                    Not assigned to any concrete group (only virtual{" "}
                    <span className="font-mono text-cyan-300">all_active</span> if active).
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    <div>
                      <div className="mb-1 text-[10px] uppercase tracking-wider text-slate-500">
                        Direct (MemberOf)
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {detail.direct_groups.map((gid) => (
                          <button
                            key={gid}
                            type="button"
                            onClick={() => handleGroupClick(gid)}
                            className="inline-flex items-center gap-1 rounded-md border border-sky-500/40 bg-sky-500/10 px-2 py-1 font-mono text-[11px] text-sky-200 hover:bg-sky-500/20"
                          >
                            {gid}
                            <span className="rounded bg-sky-500/20 px-1 text-[9px] uppercase text-sky-300">
                              direct
                            </span>
                          </button>
                        ))}
                      </div>
                    </div>

                    {transitiveOnlyGroups.length > 0 && (
                      <div>
                        <div className="mb-1 text-[10px] uppercase tracking-wider text-slate-500">
                          Inherited via SubGroupOf
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {transitiveOnlyGroups.map((gid) => (
                            <button
                              key={gid}
                              type="button"
                              onClick={() => handleGroupClick(gid)}
                              className="inline-flex items-center gap-1 rounded-md border border-indigo-500/35 bg-indigo-500/10 px-2 py-1 font-mono text-[11px] text-indigo-200 hover:bg-indigo-500/20"
                            >
                              {gid}
                              <span className="rounded bg-indigo-500/20 px-1 text-[9px] uppercase text-indigo-300">
                                transitive
                              </span>
                            </button>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </section>

              {/* AuthorityOver Edges (Direct Agent Overrides + Inherited Group Authority) */}
              {(detail.direct_authority_edges.length > 0 ||
                detail.inherited_authority_edges.length > 0) && (
                <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
                  <div className="mb-2.5 flex items-center gap-1.5 font-semibold text-slate-200">
                    <Zap className="h-3.5 w-3.5 text-amber-400" />
                    AuthorityOver Weights
                  </div>
                  <div className="space-y-1.5">
                    {detail.direct_authority_edges.map((edge, idx) => (
                      <div
                        key={`dir-auth-${edge.target}-${edge.scope ?? "any"}-${idx}`}
                        className="flex items-center justify-between rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-1.5 font-mono text-[11px]"
                      >
                        <div className="flex items-center gap-2">
                          <span className="rounded bg-amber-500/25 px-1.5 py-0.5 text-[9px] uppercase text-amber-200">
                            direct agent
                          </span>
                          <button
                            type="button"
                            onClick={() => handleGroupClick(edge.target)}
                            className="text-slate-100 hover:text-sky-300"
                          >
                            → {edge.target}
                          </button>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-amber-300">{edge.weight}×</span>
                          <span className="text-[10px] text-slate-400">
                            {edge.scope ?? "any"}
                          </span>
                        </div>
                      </div>
                    ))}
                    {detail.inherited_authority_edges.map((edge, idx) => (
                      <div
                        key={`inh-auth-${edge.source.id}-${edge.target}-${edge.scope ?? "any"}-${idx}`}
                        className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-1.5 font-mono text-[11px]"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[9px] uppercase text-slate-400">
                            via {edge.source.id}
                          </span>
                          <button
                            type="button"
                            onClick={() => handleGroupClick(edge.target)}
                            className="truncate text-slate-200 hover:text-sky-300"
                          >
                            → {edge.target}
                          </button>
                        </div>
                        <div className="flex shrink-0 items-center gap-2">
                          <span className="font-semibold text-amber-300">{edge.weight}×</span>
                          <span className="text-[10px] text-slate-400">
                            {edge.scope ?? "any"}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </section>
              )}

              {/* Escalation Rate-Limit History */}
              <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
                <div className="mb-2 flex items-center justify-between">
                  <div className="flex items-center gap-1.5 font-semibold text-slate-200">
                    <BellRing className="h-3.5 w-3.5 text-rose-400" />
                    Escalation Rate-Limit History
                  </div>
                  <span className="font-mono text-[11px] tabular-nums text-slate-300">
                    {detail.escalation.count_in_window} / {detail.escalation.max_count} in{" "}
                    {detail.escalation.window_secs}s window
                  </span>
                </div>

                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className={`h-full transition-all ${
                      escPct >= 100
                        ? "bg-rose-500"
                        : escPct >= 66
                          ? "bg-amber-400"
                          : "bg-sky-400"
                    }`}
                    style={{ width: `${escPct}%` }}
                  />
                </div>

                {detail.escalation.all_timestamps.length === 0 ? (
                  <div className="mt-2.5 text-slate-500">
                    No escalations recorded for this agent.
                  </div>
                ) : (
                  <div className="mt-2.5 space-y-1">
                    {[...detail.escalation.all_timestamps]
                      .reverse()
                      .slice(0, 10)
                      .map((ts, idx) => {
                        const inWindow = detail.escalation.recent_timestamps.includes(ts);
                        return (
                          <div
                            key={`${ts}-${idx}`}
                            className="flex items-center justify-between rounded bg-slate-950/70 px-2.5 py-1 font-mono text-[11px]"
                          >
                            <span className="text-slate-300">{formatUnixDateTime(ts)}</span>
                            <span
                              className={`rounded px-1.5 py-0.5 text-[9px] uppercase ${
                                inWindow
                                  ? "bg-rose-500/20 text-rose-200"
                                  : "bg-slate-800 text-slate-500"
                              }`}
                            >
                              {inWindow ? "active window" : "expired"}
                            </span>
                          </div>
                        );
                      })}
                  </div>
                )}
              </section>

              {/* Metadata KV */}
              <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
                <div className="mb-2 font-semibold text-slate-200">
                  Metadata ({metadataEntries.length})
                </div>
                {metadataEntries.length === 0 ? (
                  <div className="text-slate-500">No metadata key-value pairs.</div>
                ) : (
                  <div className="overflow-hidden rounded-lg border border-slate-800">
                    <table className="w-full text-left font-mono text-[11px]">
                      <tbody className="divide-y divide-slate-800/80">
                        {metadataEntries.map(([k, v]) => (
                          <tr key={k} className="bg-slate-950/60">
                            <td className="w-1/3 px-3 py-1.5 text-slate-400">{k}</td>
                            <td className="px-3 py-1.5 text-slate-200 break-all">{v}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              {/* Recent Proposals & Ballots */}
              <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
                <div className="mb-3 flex items-center gap-1.5 border-b border-slate-800 pb-2">
                  <button
                    type="button"
                    onClick={() => setActivityTab("proposals")}
                    className={`flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium ${
                      activityTab === "proposals"
                        ? "bg-slate-800 text-slate-100"
                        : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    <FileText className="h-3.5 w-3.5" />
                    Authored Proposals ({detail.recent_proposals.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setActivityTab("ballots")}
                    className={`flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium ${
                      activityTab === "ballots"
                        ? "bg-slate-800 text-slate-100"
                        : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    <Vote className="h-3.5 w-3.5" />
                    Recent Ballots ({detail.recent_ballots.length})
                  </button>
                </div>

                {activityTab === "proposals" ? (
                  detail.recent_proposals.length === 0 ? (
                    <div className="py-4 text-center text-slate-500">
                      No proposals authored by this agent.
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {detail.recent_proposals.map((prop) => {
                        const out = formatProposalOutcome(prop.outcome);
                        return (
                          <div
                            key={prop.id}
                            className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2"
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-2">
                                <span className="font-mono font-semibold text-sky-300">
                                  {prop.id}
                                </span>
                                <span className="font-mono text-slate-200">
                                  {prop.action_type}
                                </span>
                              </div>
                              <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                                seq #{prop.created_seq} · {formatUnixDateTime(prop.created_at)}
                              </div>
                            </div>
                            <div className="flex shrink-0 items-center gap-2">
                              <span
                                className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-medium ${
                                  prop.status === "pending"
                                    ? "bg-sky-500/15 text-sky-300"
                                    : out.isPassed
                                      ? "bg-emerald-500/15 text-emerald-300"
                                      : "bg-rose-500/15 text-rose-300"
                                }`}
                              >
                                {prop.status === "pending" ? "Pending" : out.label}
                              </span>
                              <button
                                type="button"
                                onClick={() => jumpToProposalLedger(prop.id)}
                                className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-sky-300"
                                title="Inspect proposal in Audit Ledger"
                              >
                                <ExternalLink className="h-3.5 w-3.5" />
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )
                ) : detail.recent_ballots.length === 0 ? (
                  <div className="py-4 text-center text-slate-500">
                    No ballots cast by this agent.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {detail.recent_ballots.map((b) => {
                      const val = b.payload.value as Record<string, unknown> | undefined;
                      const choice =
                        val && "choice" in val
                          ? String(val.choice)
                          : JSON.stringify(val ?? "—");
                      const reason =
                        typeof b.payload.reason === "string" ? b.payload.reason : null;
                      return (
                        <button
                          key={b.seq}
                          type="button"
                          onClick={() => jumpToSeqInspector(b.seq)}
                          className="flex w-full items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-left hover:border-sky-500/40 hover:bg-slate-900"
                        >
                          <div className="min-w-0">
                            <div className="flex items-center gap-2 font-mono">
                              <span className="text-sky-300">
                                {b.proposal_id ?? `seq #${b.seq}`}
                              </span>
                              <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-cyan-200">
                                {choice}
                              </span>
                            </div>
                            {reason && (
                              <div className="mt-0.5 truncate text-[11px] text-slate-400">
                                "{reason}"
                              </div>
                            )}
                          </div>
                          <div className="shrink-0 text-right font-mono text-[10px] text-slate-500">
                            <div>seq #{b.seq}</div>
                            <div>{formatUnixDateTime(b.timestamp)}</div>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </section>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
