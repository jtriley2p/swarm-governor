import { lazy, Suspense } from "react";
import { validateBaseUrl } from "./api/client";
import { useAdminStream } from "./api/stream";
import { ConnectionModal } from "./components/ConnectionModal";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { FlintIcon, FlintLoader } from "./components/FlintIcon";
import { HeaderStrip } from "./components/HeaderStrip";
import { AnalyticsPage } from "./pages/AnalyticsPage";
import { LedgerPage } from "./pages/LedgerPage";
import { OverviewPage } from "./pages/OverviewPage";
import { useGovernorStore } from "./store/useGovernorStore";

const TopologyPage = lazy(() =>
  import("./pages/TopologyPage").then((m) => ({ default: m.TopologyPage })),
);

export function App() {
  useAdminStream();

  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const addressHidden = useGovernorStore((s) => s.serverAddressHidden);
  const activeTab = useGovernorStore((s) => s.activeTab);
  const setActiveTab = useGovernorStore((s) => s.setActiveTab);
  const connectionEpoch = useGovernorStore((s) => s.connectionEpoch);
  const streamStatus = useGovernorStore((s) => s.streamStatus);
  const streamError = useGovernorStore((s) => s.streamError);
  const setConnectionModalOpen = useGovernorStore((s) => s.setConnectionModalOpen);

  const baseUrlInfo = validateBaseUrl(adminBaseUrl);
  const isCrossOrigin = baseUrlInfo.ok && baseUrlInfo.isCrossOrigin;

  return (
    <div className="min-h-screen bg-[var(--color-bg-canvas)] text-[var(--color-text-default)]">
      <HeaderStrip />

      {isCrossOrigin && (
        <div className="border-b-2 border-[var(--color-status-warning)] bg-[var(--color-status-warning-tint)]">
          <div className="mx-auto flex max-w-[1600px] items-center justify-between gap-[var(--space-4)] px-[var(--space-page)] py-[var(--space-2)]">
            <div className="flex items-center gap-[var(--space-2)] text-[var(--color-status-warning)]">
              <FlintIcon role="warning" size={16} />
              <span className="flint-small text-[var(--color-text-default)]">
                External admin origin{" "}
                <span className="flint-code wrap-anywhere">
                  {addressHidden ? "hidden" : baseUrlInfo.origin}
                </span>
                . Verify this target before entering credentials.
              </span>
            </div>
            <button
              type="button"
              onClick={() => setConnectionModalOpen(true)}
              className="flint-btn-secondary flint-btn-sm shrink-0"
            >
              Change server
            </button>
          </div>
        </div>
      )}

      {streamStatus === "auth_error" && (
        <div
          role="alert"
          className="flint-dropdown-enter border-b-2 border-[var(--color-status-danger)] bg-[var(--color-status-danger-tint)]"
        >
          <div className="mx-auto flex max-w-[1600px] items-center justify-between gap-[var(--space-4)] px-[var(--space-page)] py-[var(--space-3)]">
            <div className="flex items-center gap-[var(--space-2)] text-[var(--color-status-danger)]">
              <FlintIcon role="error" size={16} />
              <span className="flint-small text-[var(--color-text-default)]">
                {streamError ?? "Admin API requires a valid bearer token."}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setConnectionModalOpen(true)}
              className="flint-btn-primary flint-btn-sm shrink-0"
            >
              Configure token
            </button>
          </div>
        </div>
      )}

      <ErrorBoundary
        resetKey={`${activeTab}:${connectionEpoch}`}
        onResetToOverview={activeTab !== "overview" ? () => setActiveTab("overview") : undefined}
      >
        <main className="mx-auto max-w-[1600px] p-[var(--space-page)]">
          <div key={activeTab} className="flint-view-enter">
            {activeTab === "overview" ? (
              <OverviewPage key={connectionEpoch} />
            ) : activeTab === "analytics" ? (
              <AnalyticsPage key={connectionEpoch} />
            ) : activeTab === "topology" ? (
              <Suspense
                fallback={
                  <div className="flint-surface flex h-[540px] items-center justify-center">
                    <FlintLoader label="Loading topology" />
                  </div>
                }
              >
                <TopologyPage />
              </Suspense>
            ) : (
              <LedgerPage key={connectionEpoch} />
            )}
          </div>
        </main>
      </ErrorBoundary>

      <ConnectionModal />
    </div>
  );
}
