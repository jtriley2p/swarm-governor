import { adminKey } from "../api/queries";
import { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { fetchHealth, fetchVerify } from "../api/client";
import { shortHash } from "../lib/format";
import { useGovernorStore } from "../store/useGovernorStore";
import { FlintIcon, FlintLoader } from "./FlintIcon";

export function HeaderStrip() {
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);
  const connectionEpoch = useGovernorStore((s) => s.connectionEpoch);
  const activeTab = useGovernorStore((s) => s.activeTab);
  const setActiveTab = useGovernorStore((s) => s.setActiveTab);
  const requestOverviewScroll = useGovernorStore((s) => s.requestOverviewScroll);
  const setConnectionModalOpen = useGovernorStore((s) => s.setConnectionModalOpen);
  const streamStatus = useGovernorStore((s) => s.streamStatus);
  const streamLastSeq = useGovernorStore((s) => s.streamLastSeq);
  const triggerStreamReconnect = useGovernorStore((s) => s.triggerStreamReconnect);
  const unreadAlertCount = useGovernorStore((s) => s.unreadAlertCount);
  const lastVerification = useGovernorStore((s) => s.lastVerification);
  const setVerificationResult = useGovernorStore((s) => s.setVerificationResult);

  const [verifyError, setVerifyError] = useState<string | null>(null);

  useEffect(() => {
    setVerifyError(null);
  }, [connectionEpoch]);

  const cfg = { baseUrl: adminBaseUrl, token: adminToken };

  const healthQuery = useQuery({
    queryKey: adminKey("health", adminBaseUrl, connectionEpoch),
    queryFn: ({ signal }) => fetchHealth(cfg, signal),
    refetchInterval: streamStatus === "live" ? 30_000 : 10_000,
    retry: false,
  });

  const verifyMutation = useMutation({
    mutationFn: async (epoch: number) => ({
      epoch,
      report: await fetchVerify(cfg),
    }),
    onSuccess: ({ epoch, report }) => {
      // Discard verification results from superseded connection epochs.
      if (useGovernorStore.getState().connectionEpoch !== epoch) return;
      setVerifyError(null);
      setVerificationResult(report);
    },
    onError: (err, epoch) => {
      if (useGovernorStore.getState().connectionEpoch !== epoch) return;
      setVerificationResult(null);
      setVerifyError(err instanceof Error ? err.message : "Verification failed");
    },
  });

  const health = healthQuery.data;
  const mode = health?.mode ?? "active";
  const cpId = health?.last_checkpoint_id ?? 0;
  const headSeq = streamLastSeq ?? health?.last_seq ?? null;

  const verifyUpToDate = Boolean(
    lastVerification &&
      health &&
      lastVerification.verified &&
      lastVerification.last_seq === health.last_seq &&
      lastVerification.head_hash_hex === health.head_hash_hex &&
      lastVerification.state_root_hash_hex === health.state_root_hash_hex,
  );

  const streamMeta = (() => {
    switch (streamStatus) {
      case "live":
        return {
          label: "Live",
          badgeCls: "flint-badge-success",
          squareCls: "bg-[var(--color-status-success)] flint-beacon",
        };
      case "auth_error":
        return {
          label: "Auth required",
          badgeCls: "flint-badge-danger",
          squareCls: "bg-[var(--color-status-danger)]",
        };
      case "reconnecting":
      case "connecting":
        return {
          label: streamStatus === "connecting" ? "Connecting" : "Reconnecting",
          badgeCls: "flint-badge-warning",
          squareCls: "bg-[var(--color-status-warning)] flint-beacon",
        };
      default:
        return {
          label: "Offline",
          badgeCls: "flint-badge-danger",
          squareCls: "bg-[var(--color-status-danger)]",
        };
    }
  })();

  return (
    <header className="sticky top-0 z-30 border-b-2 border-[var(--color-border-default)] bg-[var(--color-bg-canvas)]">
      <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-[var(--space-4)] px-[var(--space-page)] pt-[var(--space-3)]">
        {/* Left: Brand & Tab Navigation */}
        <div className="flex flex-wrap items-end gap-[var(--space-6)]">
          <div className="pb-[var(--space-3)]">
            <div className="flex items-center gap-[var(--space-2)]">
              <span
                className="inline-block h-3 w-3 bg-[var(--color-accent-default)]"
                aria-hidden="true"
              />
              <span className="flint-heading text-[var(--color-text-default)]">Swarm Governor</span>
            </div>
            <div className="flint-code mt-0.5 text-[var(--color-text-subtle)]">
              {adminBaseUrl || "127.0.0.1:8788"}
              {headSeq !== null ? ` / #${headSeq}` : ""}
            </div>
          </div>

          <nav className="flex flex-wrap items-center gap-[var(--space-1)]" aria-label="Primary">
            <button
              type="button"
              data-active={activeTab === "overview"}
              onClick={() => setActiveTab("overview")}
              className="flint-tab"
            >
              Overview
            </button>
            <button
              type="button"
              data-active={activeTab === "analytics"}
              onClick={() => setActiveTab("analytics")}
              className="flint-tab"
            >
              Analytics
            </button>
            <button
              type="button"
              data-active={activeTab === "topology"}
              onClick={() => setActiveTab("topology")}
              className="flint-tab"
            >
              Topology
            </button>
            <button
              type="button"
              data-active={activeTab === "ledger"}
              onClick={() => setActiveTab("ledger")}
              className="flint-tab"
            >
              Audit ledger
            </button>
          </nav>
        </div>

        {/* Right: Global Telemetry Controls */}
        <div className="flex flex-wrap items-center gap-[var(--space-2)] pb-[var(--space-3)]">
          {/* GovernanceMode */}
          <div
            className={`flint-badge h-9 px-[var(--space-3)] ${
              mode === "paused" ? "flint-badge-warning" : "flint-badge-success"
            }`}
            title={
              mode === "paused" && health?.paused_at
                ? `EmergencyPause active since unix ${health.paused_at}`
                : "Governance mode active"
            }
          >
            <span
              className={`inline-block h-2 w-2 ${
                mode === "paused"
                  ? "bg-[var(--color-status-warning)]"
                  : "bg-[var(--color-status-success)]"
              }`}
              aria-hidden="true"
            />
            <span>{mode === "paused" ? "Paused" : "Active"}</span>
          </div>

          {/* Checkpoint + Verify */}
          <button
            type="button"
            onClick={() => verifyMutation.mutate(connectionEpoch)}
            disabled={verifyMutation.isPending}
            className={`flint-btn-secondary ${
              verifyError
                ? "!border-[var(--color-status-danger)] !bg-[var(--color-status-danger-tint)] !text-[var(--color-status-danger)]"
                : verifyUpToDate
                  ? "!border-[var(--color-status-success)] !bg-[var(--color-status-success-tint)] !text-[var(--color-status-success)]"
                  : ""
            }`}
            title={
              verifyError
                ? `Verify error: ${verifyError}`
                : lastVerification
                  ? `Verified ${lastVerification.event_count} events through seq #${lastVerification.last_seq} (root ${shortHash(lastVerification.state_root_hash_hex)}).`
                  : "Verify hash chain, PQC signatures, and state root"
            }
          >
            {verifyMutation.isPending ? (
              <FlintLoader />
            ) : verifyError ? (
              <FlintIcon role="error" size={16} />
            ) : null}
            <span className="flint-code">CP #{cpId}</span>
            <span className="flint-eyebrow">
              {verifyMutation.isPending
                ? "Verifying"
                : verifyError
                  ? "Failed"
                  : verifyUpToDate
                    ? "Verified"
                    : "Verify"}
            </span>
          </button>

          {/* Live SSE Connection */}
          <button
            type="button"
            onClick={() => {
              if (streamStatus === "auth_error") {
                setConnectionModalOpen(true);
              } else {
                triggerStreamReconnect();
              }
            }}
            className={`flint-badge h-9 px-[var(--space-3)] ${streamMeta.badgeCls} hover:border-[var(--color-border-bright)]`}
            title="Reconnect SSE stream"
          >
            <span className={`inline-block h-2 w-2 ${streamMeta.squareCls}`} aria-hidden="true" />
            <span>{streamMeta.label}</span>
          </button>

          {/* Alert counter */}
          <button
            type="button"
            onClick={() => requestOverviewScroll("escalation-inbox")}
            className={
              unreadAlertCount > 0
                ? "flint-badge flint-badge-danger h-9 px-[var(--space-3)] hover:border-[var(--color-border-bright)]"
                : "flint-btn-secondary"
            }
            title="Unread alerts"
          >
            {unreadAlertCount > 0 && <FlintIcon role="warning" size={16} />}
            <span className="flint-eyebrow">Alerts</span>
            <span className="flint-code">{unreadAlertCount}</span>
          </button>

          {/* Connection Settings */}
          <button
            type="button"
            onClick={() => setConnectionModalOpen(true)}
            className="flint-btn-secondary"
          >
            Connect
          </button>
        </div>
      </div>
    </header>
  );
}
