import { useLedgerStatus } from "../api/useLedgerStatus";
import { Bell, Eye, EyeOff, Menu, RefreshCw } from "lucide-react";
import { useRef } from "react";
import { getEffectiveTargetOrigin } from "../api/client";
import { shortHash } from "../lib/format";
import { useGovernorStore } from "../store/useGovernorStore";
import { StreamIndicator } from "./StreamIndicator";
import { FlintIcon, FlintLoader } from "./FlintIcon";

const tabs = [
  ["overview", "Overview"],
  ["analytics", "Analytics"],
  ["topology", "Topology"],
  ["ledger", "Audit ledger"],
] as const;

export function HeaderStrip() {
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const addressHidden = useGovernorStore((s) => s.serverAddressHidden);
  const toggleAddress = useGovernorStore((s) => s.toggleServerAddress);
  const addressLabel = addressHidden ? "Show server address" : "Hide server address";
  const AddressIcon = addressHidden ? EyeOff : Eye;
  const activeTab = useGovernorStore((s) => s.activeTab);
  const setActiveTab = useGovernorStore((s) => s.setActiveTab);
  const requestOverviewScroll = useGovernorStore((s) => s.requestOverviewScroll);
  const setConnectionModalOpen = useGovernorStore((s) => s.setConnectionModalOpen);
  const streamStatus = useGovernorStore((s) => s.streamStatus);
  const triggerStreamReconnect = useGovernorStore((s) => s.triggerStreamReconnect);
  const unreadAlertCount = useGovernorStore((s) => s.unreadAlertCount);
  const menu = useRef<HTMLDivElement>(null);
  const {
    health,
    governance,
    head: headSeq,
    report: lastVerification,
    running,
    verify,
    status,
    error: verifyError,
  } = useLedgerStatus(true);
  const server = adminBaseUrl || getEffectiveTargetOrigin("");
  const verifyUpToDate = status === "Current";

  const controls = (
    <>
      <button
        type="button"
        onClick={() => {
          // Keep focus inside the popover while verification runs.
          void verify();
        }}
        aria-disabled={running}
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
              ? `${status} · Verified ${lastVerification.event_count} events through seq #${lastVerification.last_seq} (root ${shortHash(lastVerification.state_root_hash_hex)}).`
              : "Verify hash chain, PQC signatures, and state root"
        }
      >
        {running ? <FlintLoader /> : verifyError ? <FlintIcon role="error" size={16} /> : null}
        <span className="flint-code">CP {health ? `#${health.last_checkpoint_id}` : "—"}</span>
        <span className="flint-eyebrow">
          {running
            ? "Verifying"
            : verifyError
              ? "Failed"
              : verifyUpToDate
                ? "Verified"
                : status === "Outdated"
                  ? "Outdated"
                  : "Verify"}
        </span>
      </button>

      <button
        type="button"
        title="Reconnect event stream"
        aria-label="Reconnect event stream"
        className="flint-btn-secondary"
        onClick={() => {
          menu.current?.hidePopover();
          if (streamStatus === "auth_error") setConnectionModalOpen(true);
          else triggerStreamReconnect();
        }}
      >
        <RefreshCw size={16} aria-hidden="true" />
        <span className="md:hidden">Reconnect</span>
      </button>
      <button
        type="button"
        className="flint-btn-secondary"
        onClick={() => {
          menu.current?.hidePopover();
          setConnectionModalOpen(true);
        }}
      >
        Connect
      </button>
    </>
  );

  return (
    <header className="sticky top-0 left-0 z-30 border-b-2 border-[var(--color-border-default)] bg-[var(--color-bg-canvas)]">
      <div className="dashboard-header mx-auto max-w-[1600px]">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span
              className="hidden h-3 w-3 bg-[var(--color-accent-default)] sm:block"
              aria-hidden="true"
            />
            <span className="flint-heading truncate">Swarm Governor</span>
          </div>
          <div className="flint-code flex items-center text-[var(--color-text-muted)]">
            <button
              type="button"
              className="flint-icon-btn -ml-1 size-6! shrink-0"
              aria-label={addressLabel}
              title={addressLabel}
              onClick={toggleAddress}
            >
              <AddressIcon size={14} aria-hidden="true" />
            </button>
            <span className="truncate" title={addressHidden ? undefined : server}>
              {addressHidden ? "••••••••" : server.replace(/^https?:\/\//, "")}
            </span>
            {headSeq != null && (
              <span className="hidden shrink-0 sm:inline">&nbsp;/ #{headSeq}</span>
            )}
          </div>
        </div>
        <nav className="flex items-end" aria-label="Primary">
          {tabs.map(([tab, label]) => (
            <button
              type="button"
              key={tab}
              className="flint-tab"
              data-active={activeTab === tab}
              aria-current={activeTab === tab ? "page" : undefined}
              onClick={() => setActiveTab(tab)}
            >
              {label}
            </button>
          ))}
        </nav>
        <div role="status" className="flint-eyebrow flex flex-col whitespace-nowrap">
          <span
            className={
              governance.current && health?.mode === "active"
                ? "text-[var(--color-text-default)]"
                : "text-[var(--color-status-warning)]"
            }
            title={
              health?.mode === "paused" && health.paused_at != null
                ? `Emergency pause since unix ${health.paused_at}`
                : undefined
            }
          >
            <span className="text-[var(--color-text-subtle)] max-sm:sr-only">Mode </span>
            {governance.label}
          </span>
          <StreamIndicator showLabel />
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => requestOverviewScroll("escalation-inbox")}
            className={`flint-badge h-11 md:h-9 hover:border-[var(--color-border-bright)] ${unreadAlertCount > 0 ? "flint-badge-danger" : "flint-badge-bright"}`}
            aria-label={`Alerts, ${unreadAlertCount} unread`}
            title="Unread alerts"
          >
            <Bell size={16} aria-hidden="true" />
            <span className="hidden sm:inline">Alerts</span>
            <span className="flint-code">{unreadAlertCount}</span>
          </button>
          <div className="hidden gap-2 md:flex">{controls}</div>
          <button
            type="button"
            popoverTarget="dashboard-controls"
            className="dashboard-menu-toggle flint-btn-secondary"
            aria-label="Server and verification options"
          >
            <Menu size={20} aria-hidden="true" />
          </button>
          <div ref={menu} id="dashboard-controls" popover="auto" className="flint-overlay">
            {!addressHidden && <div className="flint-code wrap-anywhere">{server}</div>}
            <div className="flint-code text-[var(--color-text-muted)]">
              Ledger head {headSeq != null ? `#${headSeq}` : "—"}
            </div>
            {controls}
          </div>
        </div>
      </div>
    </header>
  );
}
