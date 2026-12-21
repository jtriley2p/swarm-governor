import { adminKey } from "../../api/queries";
import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { fetchAgentDetail } from "../../api/client";
import { useUnixNow } from "../../hooks/useNow";
import {
  computeClockOffsetSecs,
  formatCountdown,
  formatProposalOutcome,
  formatUnixDateTime,
  formatVoteChoice,
  shortHash,
} from "../../lib/format";
import { useGovernorStore } from "../../store/useGovernorStore";
import { FlintIcon, FlintLoader } from "../FlintIcon";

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
  const connectionEpoch = useGovernorStore((s) => s.connectionEpoch);
  const jumpToAgentLedger = useGovernorStore((s) => s.jumpToAgentLedger);
  const jumpToProposalLedger = useGovernorStore((s) => s.jumpToProposalLedger);
  const jumpToSeqInspector = useGovernorStore((s) => s.jumpToSeqInspector);
  const openGroupInTopology = useGovernorStore((s) => s.openGroupInTopology);

  const [showFullPubkey, setShowFullPubkey] = useState(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const activityTab = useGovernorStore((s) => s.agentActivity);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const nowSecs = useUnixNow();

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    if (copyTimerRef.current !== null) {
      clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
    setCopiedField(null);
  }, [agentId]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const cfg = { baseUrl: adminBaseUrl, token: adminToken };

  const detailQ = useQuery({
    queryKey: adminKey("agentDetail", adminBaseUrl, connectionEpoch, agentId),
    queryFn: ({ signal }) => fetchAgentDetail(cfg, agentId, signal),
    retry: false,
  });

  const detail = detailQ.data;

  const clockOffset = useMemo(
    () => computeClockOffsetSecs(detail?.server_time, detailQ.dataUpdatedAt),
    [detail?.server_time, detailQ.dataUpdatedAt],
  );

  const effectiveNow = nowSecs + clockOffset;

  const copyText = async (label: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(label);
      if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => {
        copyTimerRef.current = null;
        setCopiedField(null);
      }, 1500);
    } catch {
      // clipboard unavailable
    }
  };

  const handleGroupClick = (gid: string) => {
    if (onSelectGroup) onSelectGroup(gid);
    else openGroupInTopology(gid);
  };

  const directSet = useMemo(() => new Set(detail?.direct_groups ?? []), [detail?.direct_groups]);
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
        return "flint-badge flint-badge-success";
      case "suspended":
        return "flint-badge flint-badge-warning";
      case "expelled":
        return "flint-badge flint-badge-danger";
      default:
        return "flint-badge";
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
      className="flint-scrim flint-scrim-enter fixed inset-0 z-40 flex justify-end"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={`Agent ${agentId}`}
        className="flint-overlay flint-drawer-enter flex h-full w-full max-w-2xl flex-col border-y-0 border-r-0"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-[var(--space-3)] border-b-2 border-[var(--color-border-default)] px-[var(--component-card-padding)] py-[var(--component-card-header-padding-y)]">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-[var(--space-2)]">
              {hasParentGroupDrawer && (
                <button
                  type="button"
                  onClick={onClose}
                  className="flint-btn-secondary flint-btn-sm"
                >
                  <FlintIcon role="left" size={16} />
                  Group
                </button>
              )}
              <span className="flint-eyebrow text-[var(--color-text-subtle)]">Agent</span>
              {detail && <span className={statusBadge}>{detail.status}</span>}
              {detail && detail.strikes > 0 && (
                <span className="flint-badge flint-badge-warning">
                  {detail.strikes} {detail.strikes === 1 ? "strike" : "strikes"}
                </span>
              )}
            </div>

            <div className="mt-[var(--space-2)] flex flex-wrap items-center gap-[var(--space-3)]">
              <h2 className="flint-title truncate font-mono text-[var(--color-text-default)]">
                {agentId}
              </h2>
              <button
                type="button"
                data-return="agent-events"
                onClick={() => jumpToAgentLedger(agentId)}
                className="group flint-btn-secondary flint-btn-sm shrink-0"
              >
                Authored events
                <FlintIcon role="right" size={16} className="flint-chevron-shift" />
              </button>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="flint-icon-btn"
            aria-label="Close agent inspector"
          >
            <FlintIcon role="close" size={20} />
          </button>
        </div>

        {/* Body */}
        <div data-scroll="agent" className="flex-1 overflow-y-auto">
          {detailQ.isLoading ? (
            <div className="p-[var(--component-card-padding)]">
              <FlintLoader label="Loading agent" />
            </div>
          ) : detailQ.isError || !detail ? (
            <div className="m-[var(--component-card-padding)] flex items-center gap-[var(--space-2)] border-2 border-[var(--color-status-danger)] bg-[var(--color-status-danger-tint)] p-[var(--space-4)]">
              <FlintIcon role="error" size={16} className="text-[var(--color-status-danger)]" />
              <span className="flint-small text-[var(--color-text-default)]">
                {detailQ.error instanceof Error
                  ? detailQ.error.message
                  : "Unable to load agent details."}
              </span>
              <button
                type="button"
                className="flint-btn-secondary flint-btn-sm"
                onClick={() => useGovernorStore.getState().setConnectionModalOpen(true)}
              >
                Connection
              </button>
            </div>
          ) : (
            <div className="divide-y-2 divide-[var(--color-border-default)]">
              {/* Suspension Banner */}
              {detail.status === "suspended" && detail.suspended_until !== null && (
                <div className="flex flex-wrap items-center justify-between gap-[var(--space-3)] bg-[var(--color-status-warning-tint)] px-[var(--component-card-padding)] py-[var(--space-3)] text-[var(--color-status-warning)]">
                  <div className="flex items-center gap-[var(--space-2)]">
                    <FlintIcon role="clock" size={16} />
                    <span className="flint-small text-[var(--color-text-default)]">
                      Suspended until{" "}
                      <span className="flint-code">
                        {formatUnixDateTime(detail.suspended_until)}
                      </span>
                    </span>
                  </div>
                  <span className="flint-badge flint-badge-warning">
                    {detail.suspended_until > effectiveNow
                      ? `Lifts in ${formatCountdown(detail.suspended_until - effectiveNow)}`
                      : "Pending tick"}
                  </span>
                </div>
              )}

              {/* Cryptographic Identity */}
              <section className="flex flex-col gap-[var(--space-3)] p-[var(--component-card-padding)]">
                <div className="flex items-center justify-between gap-[var(--space-2)]">
                  <h3 className="flint-eyebrow text-[var(--color-text-subtle)]">
                    Cryptographic identity
                  </h3>
                  <span className="flint-badge flint-badge-bright">
                    {detail.pubkey_alg} · {detail.pubkey_bytes_len} B
                  </span>
                </div>

                <div className="flex flex-col gap-[var(--space-2)]">
                  <div className="flint-sunken flex items-center justify-between gap-[var(--space-3)] px-[var(--space-3)] py-[var(--space-2)]">
                    <div className="min-w-0">
                      <div className="flint-eyebrow text-[var(--color-text-subtle)]">
                        BLAKE3 pubkey hash
                      </div>
                      <div className="flint-code mt-0.5 text-[var(--color-text-default)]">
                        {shortHash(detail.pubkey_hash_hex, 16, 12)}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => void copyText("pk_hash", detail.pubkey_hash_hex)}
                      className={`flint-btn-ghost flint-btn-sm shrink-0 ${
                        copiedField === "pk_hash" ? "!text-[var(--color-status-success)]" : ""
                      }`}
                    >
                      {copiedField === "pk_hash" ? "Copied" : "Copy"}
                    </button>
                  </div>

                  <div className="flint-sunken px-[var(--space-3)] py-[var(--space-2)]">
                    <div className="flex items-center justify-between gap-[var(--space-2)]">
                      <span className="flint-eyebrow text-[var(--color-text-subtle)]">
                        Public key hex
                      </span>
                      <div className="flex items-center gap-[var(--space-2)]">
                        <button
                          type="button"
                          onClick={() => setShowFullPubkey((v) => !v)}
                          className="flint-btn-ghost flint-btn-sm"
                        >
                          {showFullPubkey ? "Collapse" : "Expand"}
                        </button>
                        <button
                          type="button"
                          onClick={() => void copyText("pk_hex", detail.pubkey_hex)}
                          className={`flint-btn-ghost flint-btn-sm ${
                            copiedField === "pk_hex" ? "!text-[var(--color-status-success)]" : ""
                          }`}
                        >
                          {copiedField === "pk_hex" ? "Copied" : "Copy"}
                        </button>
                      </div>
                    </div>
                    <div className="flint-code mt-1 break-all text-[var(--color-text-muted)]">
                      {showFullPubkey ? detail.pubkey_hex : shortHash(detail.pubkey_hex, 24, 16)}
                    </div>
                  </div>
                </div>
              </section>

              {/* Group Memberships */}
              <section className="flex flex-col gap-[var(--space-3)] p-[var(--component-card-padding)]">
                <div className="flex items-center justify-between">
                  <h3 className="flint-eyebrow text-[var(--color-text-subtle)]">
                    Group memberships
                  </h3>
                  <span className="flint-code text-[var(--color-text-subtle)]">
                    {detail.direct_groups.length} direct · {detail.effective_groups.length}{" "}
                    effective
                  </span>
                </div>

                {detail.effective_groups.length === 0 ? (
                  <div className="flint-small text-[var(--color-text-subtle)]">
                    No concrete group memberships.
                  </div>
                ) : (
                  <div className="flex flex-col gap-[var(--space-3)]">
                    <div>
                      <div className="flint-eyebrow mb-[var(--space-2)] text-[var(--color-text-subtle)]">
                        Direct
                      </div>
                      <div className="flex flex-wrap gap-[var(--space-2)]">
                        {detail.direct_groups.map((gid) => (
                          <button
                            key={gid}
                            type="button"
                            onClick={() => handleGroupClick(gid)}
                            className="flint-badge flint-badge-bright hover:bg-[var(--color-bg-muted)]"
                          >
                            {gid}
                          </button>
                        ))}
                      </div>
                    </div>

                    {transitiveOnlyGroups.length > 0 && (
                      <div>
                        <div className="flint-eyebrow mb-[var(--space-2)] text-[var(--color-text-subtle)]">
                          Inherited
                        </div>
                        <div className="flex flex-wrap gap-[var(--space-2)]">
                          {transitiveOnlyGroups.map((gid) => (
                            <button
                              key={gid}
                              type="button"
                              onClick={() => handleGroupClick(gid)}
                              className="flint-badge hover:border-[var(--color-border-bright)] hover:text-[var(--color-text-default)]"
                            >
                              {gid}
                            </button>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </section>

              {/* AuthorityOver Edges */}
              {(detail.direct_authority_edges.length > 0 ||
                detail.inherited_authority_edges.length > 0) && (
                <section className="flex flex-col gap-[var(--space-3)] p-[var(--component-card-padding)]">
                  <h3 className="flint-eyebrow text-[var(--color-text-subtle)]">
                    Authority weights
                  </h3>
                  <div className="flex flex-col gap-[var(--space-2)]">
                    {detail.direct_authority_edges.map((edge, idx) => (
                      <div
                        key={`dir-auth-${edge.target}-${edge.scope ?? "any"}-${idx}`}
                        className="flint-sunken flex items-center justify-between gap-[var(--space-3)] border-l-2 border-[var(--color-status-warning)] px-[var(--space-3)] py-[var(--space-2)]"
                      >
                        <div className="flex items-center gap-[var(--space-2)]">
                          <span className="flint-badge flint-badge-warning">Direct</span>
                          <button
                            type="button"
                            onClick={() => handleGroupClick(edge.target)}
                            className="flint-code text-[var(--color-text-default)] underline-offset-4 hover:underline"
                          >
                            → {edge.target}
                          </button>
                        </div>
                        <div className="flint-code flex items-center gap-[var(--space-2)]">
                          <span className="text-[var(--color-status-warning)]">{edge.weight}×</span>
                          <span className="text-[var(--color-text-subtle)]">
                            {edge.scope ?? "any"}
                          </span>
                        </div>
                      </div>
                    ))}
                    {detail.inherited_authority_edges.map((edge, idx) => (
                      <div
                        key={`inh-auth-${edge.source.id}-${edge.target}-${edge.scope ?? "any"}-${idx}`}
                        className="flint-sunken flex items-center justify-between gap-[var(--space-3)] px-[var(--space-3)] py-[var(--space-2)]"
                      >
                        <div className="flex min-w-0 items-center gap-[var(--space-2)]">
                          <span className="flint-badge">via {edge.source.id}</span>
                          <button
                            type="button"
                            onClick={() => handleGroupClick(edge.target)}
                            className="flint-code truncate text-[var(--color-text-default)] underline-offset-4 hover:underline"
                          >
                            → {edge.target}
                          </button>
                        </div>
                        <div className="flint-code flex shrink-0 items-center gap-[var(--space-2)]">
                          <span className="text-[var(--color-status-warning)]">{edge.weight}×</span>
                          <span className="text-[var(--color-text-subtle)]">
                            {edge.scope ?? "any"}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </section>
              )}

              {/* Escalation Rate-Limit History */}
              <section className="flex flex-col gap-[var(--space-3)] p-[var(--component-card-padding)]">
                <div className="flex items-center justify-between">
                  <h3 className="flint-eyebrow text-[var(--color-text-subtle)]">
                    Escalation history
                  </h3>
                  <span className="flint-code text-[var(--color-text-muted)]">
                    {detail.escalation.count_in_window}/{detail.escalation.max_count} ·{" "}
                    {detail.escalation.window_secs}s
                  </span>
                </div>

                <div className="h-2 w-full bg-[var(--color-bg-sunken)]">
                  <div
                    className="flint-progress-fill h-full"
                    style={{
                      width: `${escPct}%`,
                      backgroundColor:
                        escPct >= 100
                          ? "var(--color-status-danger)"
                          : escPct >= 66
                            ? "var(--color-status-warning)"
                            : "var(--color-accent-default)",
                    }}
                  />
                </div>

                {detail.escalation.all_timestamps.length === 0 ? (
                  <div className="flint-small text-[var(--color-text-subtle)]">
                    No escalations recorded.
                  </div>
                ) : (
                  <div className="flex flex-col gap-[var(--space-1)]">
                    {[...detail.escalation.all_timestamps]
                      .reverse()
                      .slice(0, 10)
                      .map((ts, idx) => {
                        const inWindow = detail.escalation.recent_timestamps.includes(ts);
                        return (
                          <div
                            key={`${ts}-${idx}`}
                            className="flint-sunken flex items-center justify-between px-[var(--space-3)] py-[var(--space-2)]"
                          >
                            <span className="flint-code text-[var(--color-text-default)]">
                              {formatUnixDateTime(ts)}
                            </span>
                            <span
                              className={
                                inWindow ? "flint-badge flint-badge-danger" : "flint-badge"
                              }
                            >
                              {inWindow ? "Active window" : "Expired"}
                            </span>
                          </div>
                        );
                      })}
                  </div>
                )}
              </section>

              {/* Metadata KV */}
              <section className="flex flex-col gap-[var(--space-3)] p-[var(--component-card-padding)]">
                <div className="flex items-center justify-between">
                  <h3 className="flint-eyebrow text-[var(--color-text-subtle)]">Metadata</h3>
                  <span className="flint-code text-[var(--color-text-subtle)]">
                    {metadataEntries.length}
                  </span>
                </div>
                {metadataEntries.length === 0 ? (
                  <div className="flint-small text-[var(--color-text-subtle)]">No metadata.</div>
                ) : (
                  <table className="flint-sunken w-full text-left">
                    <tbody className="divide-y-2 divide-[var(--color-border-subtle)]">
                      {metadataEntries.map(([k, v]) => (
                        <tr key={k}>
                          <td className="flint-code w-1/3 px-[var(--space-3)] py-[var(--space-2)] text-[var(--color-text-subtle)]">
                            {k}
                          </td>
                          <td className="flint-code break-all px-[var(--space-3)] py-[var(--space-2)] text-[var(--color-text-default)]">
                            {v}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </section>

              {/* Recent Proposals & Ballots */}
              <section className="flex flex-col gap-[var(--space-4)] p-[var(--component-card-padding)]">
                <div className="flex items-center gap-[var(--space-1)] border-b-2 border-[var(--color-border-default)]">
                  <button
                    type="button"
                    data-active={activityTab === "proposals"}
                    onClick={() => useGovernorStore.setState({ agentActivity: "proposals" })}
                    className="flint-tab"
                  >
                    <span>Proposals</span>
                    <span className="flint-code text-[var(--color-text-subtle)]">
                      {detail.recent_proposals.length}
                    </span>
                  </button>
                  <button
                    type="button"
                    data-active={activityTab === "ballots"}
                    onClick={() => useGovernorStore.setState({ agentActivity: "ballots" })}
                    className="flint-tab"
                  >
                    <span>Ballots</span>
                    <span className="flint-code text-[var(--color-text-subtle)]">
                      {detail.recent_ballots.length}
                    </span>
                  </button>
                </div>

                <div key={activityTab} className="flint-view-enter">
                  {activityTab === "proposals" ? (
                    detail.recent_proposals.length === 0 ? (
                      <div className="flint-small py-[var(--space-4)] text-[var(--color-text-subtle)]">
                        No proposals authored.
                      </div>
                    ) : (
                      <div className="flex flex-col gap-[var(--space-2)]">
                        {detail.recent_proposals.map((prop) => {
                          const out = formatProposalOutcome(prop.outcome);
                          return (
                            <div
                              key={prop.id}
                              className="flint-sunken flex items-center justify-between gap-[var(--space-3)] px-[var(--space-3)] py-[var(--space-3)]"
                            >
                              <div className="min-w-0">
                                <div className="flex flex-wrap items-center gap-[var(--space-2)]">
                                  <span className="flint-code text-[var(--color-text-default)]">
                                    {prop.id}
                                  </span>
                                  <span className="flint-code text-[var(--color-text-muted)]">
                                    {prop.action_type}
                                  </span>
                                </div>
                                <div className="flint-code mt-0.5 text-[var(--color-text-subtle)]">
                                  seq #{prop.created_seq} · {formatUnixDateTime(prop.created_at)}
                                </div>
                              </div>
                              <div className="flex shrink-0 items-center gap-[var(--space-2)]">
                                <span
                                  className={
                                    prop.status === "pending"
                                      ? "flint-badge flint-badge-bright"
                                      : out.isPassed
                                        ? "flint-badge flint-badge-success"
                                        : "flint-badge flint-badge-danger"
                                  }
                                >
                                  {prop.status === "pending" ? "Pending" : out.label}
                                </span>
                                <button
                                  type="button"
                                  onClick={() => jumpToProposalLedger(prop.id)}
                                  className="flint-icon-btn"
                                  aria-label={`Inspect ${prop.id}`}
                                >
                                  <FlintIcon role="right" size={16} />
                                </button>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )
                  ) : detail.recent_ballots.length === 0 ? (
                    <div className="flint-small py-[var(--space-4)] text-[var(--color-text-subtle)]">
                      No ballots cast.
                    </div>
                  ) : (
                    <div className="flex flex-col gap-[var(--space-2)]">
                      {detail.recent_ballots.map((b) => {
                        const payload = b.payload ?? {};
                        const choice = formatVoteChoice(payload.value, "—");
                        const reason = typeof payload.reason === "string" ? payload.reason : null;
                        return (
                          <button
                            key={b.seq}
                            type="button"
                            onClick={() => jumpToSeqInspector(b.seq)}
                            className="flint-sunken flint-row-interactive flex w-full items-center justify-between gap-[var(--space-3)] px-[var(--space-3)] py-[var(--space-3)] text-left"
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-[var(--space-2)]">
                                <span className="flint-code text-[var(--color-text-default)]">
                                  {b.proposal_id ?? `seq #${b.seq}`}
                                </span>
                                <span className="flint-badge flint-badge-bright">{choice}</span>
                              </div>
                              {reason && (
                                <div className="flint-small mt-1 truncate text-[var(--color-text-muted)]">
                                  {reason}
                                </div>
                              )}
                            </div>
                            <div className="flint-code shrink-0 text-right text-[var(--color-text-subtle)]">
                              <div>#{b.seq}</div>
                              <div>{formatUnixDateTime(b.timestamp)}</div>
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              </section>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
