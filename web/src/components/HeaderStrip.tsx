import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  Activity,
  Bell,
  CheckCircle2,
  Loader2,
  Network,
  PauseCircle,
  RefreshCw,
  ScrollText,
  Settings,
  ShieldCheck,
  ShieldX,
  Wifi,
  WifiOff,
} from "lucide-react";
import { fetchHealth, fetchVerify } from "../api/client";
import { shortHash } from "../lib/format";
import { useGovernorStore } from "../store/useGovernorStore";

export function HeaderStrip() {
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);
  const activeTab = useGovernorStore((s) => s.activeTab);
  const setActiveTab = useGovernorStore((s) => s.setActiveTab);
  const setConnectionModalOpen = useGovernorStore((s) => s.setConnectionModalOpen);
  const streamStatus = useGovernorStore((s) => s.streamStatus);
  const streamLastSeq = useGovernorStore((s) => s.streamLastSeq);
  const triggerStreamReconnect = useGovernorStore((s) => s.triggerStreamReconnect);
  const unreadAlertCount = useGovernorStore((s) => s.unreadAlertCount);
  const lastVerification = useGovernorStore((s) => s.lastVerification);
  const setVerificationResult = useGovernorStore((s) => s.setVerificationResult);

  const [verifyError, setVerifyError] = useState<string | null>(null);

  const cfg = { baseUrl: adminBaseUrl, token: adminToken };

  const healthQuery = useQuery({
    queryKey: ["health", adminBaseUrl, adminToken],
    queryFn: ({ signal }) => fetchHealth(cfg, signal),
    refetchInterval: streamStatus === "live" ? 30_000 : 10_000,
    retry: false,
  });

  const verifyMutation = useMutation({
    mutationFn: () => fetchVerify(cfg),
    onSuccess: (report) => {
      setVerifyError(null);
      setVerificationResult(report);
    },
    onError: (err) => {
      setVerificationResult(null);
      setVerifyError(err instanceof Error ? err.message : "Verification failed");
    },
  });

  const health = healthQuery.data;
  const mode = health?.mode ?? "active";
  const cpId = health?.last_checkpoint_id ?? 0;
  const headSeq = streamLastSeq ?? health?.last_seq ?? null;

  const verifyUpToDate =
    lastVerification &&
    health &&
    lastVerification.verified &&
    lastVerification.last_seq === health.last_seq;

  const streamBadge = (() => {
    switch (streamStatus) {
      case "live":
        return {
          label: "LIVE SSE",
          cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
          dot: "bg-emerald-400 animate-pulse",
          icon: Wifi,
        };
      case "auth_error":
        return {
          label: "AUTH REQUIRED",
          cls: "border-rose-500/40 bg-rose-500/15 text-rose-300",
          dot: "bg-rose-400",
          icon: WifiOff,
        };
      case "reconnecting":
      case "connecting":
        return {
          label: streamStatus === "connecting" ? "CONNECTING" : "RECONNECTING",
          cls: "border-amber-500/30 bg-amber-500/10 text-amber-300",
          dot: "bg-amber-400 animate-pulse",
          icon: RefreshCw,
        };
      default:
        return {
          label: "OFFLINE",
          cls: "border-rose-500/30 bg-rose-500/10 text-rose-300",
          dot: "bg-rose-400",
          icon: WifiOff,
        };
    }
  })();

  const StreamIcon = streamBadge.icon;

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-slate-950/95 backdrop-blur-md">
      <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-3 px-4 py-2.5 sm:px-6">
        {/* Left: Brand & Nav */}
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-sky-500/30 bg-sky-500/10 text-sky-400">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold tracking-tight text-slate-100">
                  Swarm Governor
                </span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                  PHASE 2
                </span>
              </div>
              <div className="font-mono text-[10px] text-slate-500">
                {adminBaseUrl || "proxy -> 127.0.0.1:8788"}
                {headSeq !== null ? ` · seq #${headSeq}` : ""}
              </div>
            </div>
          </div>

          <nav className="ml-2 flex items-center rounded-lg border border-slate-800 bg-slate-900/80 p-0.5">
            <button
              type="button"
              onClick={() => setActiveTab("overview")}
              className={`flex items-center gap-1.5 rounded-md px-3 py-1 text-xs font-medium transition ${
                activeTab === "overview"
                  ? "bg-slate-800 text-slate-100 shadow-xs"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Activity className="h-3.5 w-3.5" />
              Overview
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("topology")}
              className={`flex items-center gap-1.5 rounded-md px-3 py-1 text-xs font-medium transition ${
                activeTab === "topology"
                  ? "bg-slate-800 text-slate-100 shadow-xs"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Network className="h-3.5 w-3.5" />
              Topology
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("ledger")}
              className={`flex items-center gap-1.5 rounded-md px-3 py-1 text-xs font-medium transition ${
                activeTab === "ledger"
                  ? "bg-slate-800 text-slate-100 shadow-xs"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <ScrollText className="h-3.5 w-3.5" />
              Audit Ledger
            </button>
          </nav>
        </div>

        {/* Right: Global Telemetry Strip */}
        <div className="flex flex-wrap items-center gap-2">
          {/* GovernanceMode Pill */}
          <div
            className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold tracking-wide uppercase ${
              mode === "paused"
                ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
            }`}
            title={
              mode === "paused" && health?.paused_at
                ? `EmergencyPause active since unix ${health.paused_at}`
                : "Governance mode Active"
            }
          >
            {mode === "paused" ? (
              <PauseCircle className="h-3.5 w-3.5" />
            ) : (
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
            )}
            {mode === "paused" ? "Paused" : "Active"}
          </div>

          {/* Checkpoint + Verify Badge */}
          <button
            type="button"
            onClick={() => verifyMutation.mutate()}
            disabled={verifyMutation.isPending}
            className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
              verifyError
                ? "border-rose-500/40 bg-rose-500/15 text-rose-300 hover:bg-rose-500/25"
                : verifyUpToDate
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                  : "border-slate-700 bg-slate-900 text-slate-200 hover:border-slate-600 hover:bg-slate-800"
            }`}
            title={
              verifyError
                ? `Verify error: ${verifyError}`
                : lastVerification
                  ? `Verified ${lastVerification.event_count} events through seq #${lastVerification.last_seq} (root ${shortHash(lastVerification.state_root_hash_hex)}). Click to re-verify.`
                  : "Click to run full linear hash-chain + PQC signature + state-root verification (/admin/verify)"
            }
          >
            {verifyMutation.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-sky-400" />
            ) : verifyError ? (
              <ShieldX className="h-3.5 w-3.5 text-rose-400" />
            ) : verifyUpToDate ? (
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
            ) : (
              <ShieldCheck className="h-3.5 w-3.5 text-sky-400" />
            )}
            <span className="font-mono tabular-nums">CP #{cpId}</span>
            <span className="text-[10px] uppercase opacity-80">
              {verifyMutation.isPending
                ? "verifying"
                : verifyError
                  ? "failed"
                  : verifyUpToDate
                    ? "verified"
                    : "verify"}
            </span>
          </button>

          {/* Live SSE Connection Indicator */}
          <button
            type="button"
            onClick={() => {
              if (streamStatus === "auth_error") {
                setConnectionModalOpen(true);
              } else {
                triggerStreamReconnect();
              }
            }}
            className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium ${streamBadge.cls}`}
            title="Click to reconnect SSE stream (or open auth settings)"
          >
            <span className={`h-1.5 w-1.5 rounded-full ${streamBadge.dot}`} />
            <StreamIcon className="h-3 w-3" />
            <span>{streamBadge.label}</span>
          </button>

          {/* Unread Human Escalations Counter */}
          <button
            type="button"
            onClick={() => {
              setActiveTab("overview");
              const el = document.getElementById("escalation-inbox");
              el?.scrollIntoView({ behavior: "smooth", block: "start" });
            }}
            className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
              unreadAlertCount > 0
                ? "border-rose-500/40 bg-rose-500/15 text-rose-200 hover:bg-rose-500/25"
                : "border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200"
            }`}
            title="Unread human escalation & operational alerts"
          >
            <Bell className={`h-3.5 w-3.5 ${unreadAlertCount > 0 ? "text-rose-400" : ""}`} />
            <span className="font-mono tabular-nums">{unreadAlertCount}</span>
          </button>

          {/* Connection Settings */}
          <button
            type="button"
            onClick={() => setConnectionModalOpen(true)}
            className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-300 hover:border-slate-700 hover:bg-slate-800 hover:text-slate-100"
            title="Admin URL & bearer token settings"
          >
            <Settings className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Connect</span>
          </button>
        </div>
      </div>
    </header>
  );
}
