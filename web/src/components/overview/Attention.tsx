import { useEffect } from "react";
import type { AlertsResponse, EffectsResponse, StoredHumanAlert } from "../../api/types";
import { streamPresentation } from "../../lib/dashboardStatus";
import { formatUnixDateTime, shortHash } from "../../lib/format";
import { actionLabel, type proposalWarnings, rateUsage, timerLabel } from "../../lib/overview";
import { useGovernorStore } from "../../store/useGovernorStore";
import { EventLink } from "./Operations";

interface AttentionProps {
  alerts?: AlertsResponse;
  alertNow: number;
  effects?: EffectsResponse;
  paused: boolean;
  warnings: ReturnType<typeof proposalWarnings>;
  now: number;
  coverage?: string;
  loading: boolean;
  errors: { name: string; cached: boolean; retry: () => void }[];
  stale: boolean;
}

function AlertRow({ alert, source }: { alert: StoredHumanAlert; source: string }) {
  const history = useGovernorStore((s) => s.jumpToProposalLedger);
  const inspect = useGovernorStore((s) => s.jumpToSeqInspector);
  return (
    <div>
      <div>
        <span className="warn">{actionLabel(alert.code)}</span> · {alert.message}
        <span className="flint-code muted block">{formatUnixDateTime(alert.created_at)}</span>
      </div>
      <div className="flex flex-wrap items-center justify-end gap-x-3">
        {alert.proposal_id && (
          <button
            type="button"
            className="overview-link"
            data-return={`${source}-proposal-${alert.id}`}
            onClick={() => history(alert.proposal_id!)}
          >
            {alert.proposal_id}
          </button>
        )}
        <button
          type="button"
          className="overview-link"
          data-return={`${source}-event-${alert.id}`}
          onClick={() => inspect(alert.seq, "Context")}
        >
          #{alert.seq}
        </button>
      </div>
    </div>
  );
}

export function Attention({
  alerts,
  alertNow,
  effects,
  paused,
  warnings,
  now,
  coverage,
  loading,
  errors,
  stale,
}: AttentionProps) {
  const target = useGovernorStore((s) => s.pendingOverviewScrollTarget);
  const clear = useGovernorStore((s) => s.clearPendingOverviewScroll);
  const unread = useGovernorStore((s) => s.unreadAlerts);
  const count = useGovernorStore((s) => s.unreadAlertCount);
  const markRead = useGovernorStore((s) => s.markAllAlertsRead);
  const history = useGovernorStore((s) => s.jumpToProposalLedger);
  const status = useGovernorStore((s) => s.streamStatus);
  const streamError = useGovernorStore((s) => s.streamError);
  const settings = useGovernorStore((s) => s.setConnectionModalOpen);
  const ledger = useGovernorStore((s) => s.jumpToLedger);
  const detail = useGovernorStore((s) => s.overview.detail);
  const setDetail = (detail: "history" | "usage" | null) =>
    useGovernorStore.setState((s) => ({ overview: { ...s.overview, detail } }));
  const usage = rateUsage(alerts, alertNow);
  const near = usage.filter((u) => u.near);
  const failures = effects?.recent_outcomes.filter((o) => o.status === "permanent_failure") ?? [];
  const disconnected = status !== "live";
  const issues =
    disconnected ||
    stale ||
    paused ||
    count ||
    failures.length ||
    near.length ||
    warnings.length ||
    errors.length;
  useEffect(() => {
    if (!target) return;
    const frame = requestAnimationFrame(() => {
      const heading = document.getElementById(target);
      heading?.focus({ preventScroll: true });
      heading?.scrollIntoView({ block: "start" });
      document.getElementById("attention-list")?.scrollTo(0, 0);
      // Clearing earlier cancels the requested frame during cleanup.
      clear();
    });
    return () => cancelAnimationFrame(frame);
  }, [target, clear]);

  return (
    <section className="flint-surface" aria-labelledby="escalation-inbox">
      <div className="overview-heading flex-wrap">
        <h2 className="flint-heading" id="escalation-inbox" tabIndex={-1}>
          Alerts
        </h2>
        {count > 0 && (
          <>
            <span className="flint-badge flint-badge-danger">{count} new</span>
            <button
              type="button"
              className="flint-btn-secondary flint-btn-sm"
              onClick={() => markRead(alerts?.alerts.map((a) => a.id))}
            >
              Mark read
            </button>
          </>
        )}
        {loading ? (
          <span className="muted">Checking…</span>
        ) : !issues && !coverage ? (
          <span className="muted">Nothing urgent</span>
        ) : null}
        <div className="ml-auto flex gap-4">
          <button
            type="button"
            className="overview-link"
            aria-expanded={detail === "history"}
            onClick={() => setDetail(detail === "history" ? null : "history")}
          >
            Alert history {alerts && `(${alerts.total})`}
          </button>
          <button
            type="button"
            className="overview-link"
            aria-expanded={detail === "usage"}
            onClick={() => setDetail(detail === "usage" ? null : "usage")}
          >
            Rate usage
          </button>
        </div>
      </div>
      <div className="overview-items" id="attention-list" data-scroll="attention">
        {disconnected ? (
          <div>
            <span>
              <span className="warn">{streamPresentation[status].label}</span> · Live updates may be
              delayed. {streamError}
            </span>
            <button type="button" className="overview-link" onClick={() => settings(true)}>
              Connection
            </button>
          </div>
        ) : (
          stale && (
            <div>
              Health is out of date. Check the latest ledger event.
              <button type="button" className="overview-link" onClick={() => ledger()}>
                Audit
              </button>
            </div>
          )
        )}
        {paused && (
          <div>
            <span className="warn">
              Governance paused · Stage and replacement timers are frozen.
            </span>
            <button
              type="button"
              className="overview-link"
              onClick={() => ledger("emergency_pause")}
            >
              Pause events
            </button>
          </div>
        )}
        {count > unread.length && <p>Showing the latest {unread.length} new alerts.</p>}
        {unread.map((a) => (
          <AlertRow source="inbox" key={a.id} alert={a} />
        ))}
        {failures.map((o) => (
          <div key={o.seq}>
            <span>
              <span className="danger">Delivery failed permanently</span> ·{" "}
              {shortHash(o.command_id, 8, 4)} {o.detail}
            </span>
            <EventLink seq={o.seq} />
          </div>
        ))}
        {warnings.map((w) => (
          <div key={w.id}>
            <span>
              {actionLabel(w.action)} · {w.id}
              {w.deadline !== null && (
                <span className="warn">
                  {" "}
                  ·{" "}
                  {w.deadline <= now
                    ? "Stage deadline reached"
                    : `Stage closes in ${timerLabel(w.deadline, now, false)}`}
                </span>
              )}
              {w.policies.length > 0 && (
                <span className="warn">
                  {" "}
                  · No replacement jurors available ({w.policies.join(", ")})
                </span>
              )}
            </span>
            <button type="button" className="overview-link" onClick={() => history(w.id)}>
              History
            </button>
          </div>
        ))}
        {near.map((u) => (
          <div key={u.agent}>
            <span className="warn">
              {u.agent} has used {u.used} of {u.max} allowed escalations.
            </span>
            <button type="button" className="overview-link" onClick={() => setDetail("usage")}>
              Usage
            </button>
          </div>
        ))}
        {errors.map((e) => (
          <div key={e.name} role="alert">
            <span>
              {e.name} {e.cached ? "refresh failed. Showing the last snapshot." : "unavailable."}
            </span>
            <button type="button" className="overview-link" onClick={e.retry}>
              Retry
            </button>
          </div>
        ))}
        {coverage && <p>{coverage}</p>}
      </div>
      {detail && (
        <div className="overview-items flint-sunken" data-scroll="alerts">
          {!alerts ? (
            <p>
              {errors.some((e) => e.name === "Alerts") ? "Alerts unavailable." : "Loading alerts…"}
            </p>
          ) : detail === "history" ? (
            <>
              <p>
                {alerts.alerts.length
                  ? `Latest ${alerts.alerts.length} of ${alerts.total} alerts`
                  : "No alerts recorded."}
              </p>
              {alerts.alerts.map((a) => (
                <AlertRow source="history" key={a.id} alert={a} />
              ))}
            </>
          ) : (
            <>
              {alerts.escalation_rate_limit && (
                <p>
                  Limit of {alerts.escalation_rate_limit.max_count} escalations per{" "}
                  {alerts.escalation_rate_limit.window_secs}s per agent
                </p>
              )}
              {!usage.length && <p>No escalations in the current window.</p>}
              {usage.map((u) => (
                <div key={u.agent} className={u.near ? "warn" : ""}>
                  {u.agent}
                  <span>
                    {u.used}/{u.max}
                  </span>
                </div>
              ))}
            </>
          )}
        </div>
      )}
    </section>
  );
}
