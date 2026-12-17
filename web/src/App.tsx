import { lazy, Suspense } from "react";
import { useAdminStream } from "./api/stream";
import { ConnectionModal } from "./components/ConnectionModal";
import { FlintIcon, FlintLoader } from "./components/FlintIcon";
import { HeaderStrip } from "./components/HeaderStrip";
import { LedgerPage } from "./pages/LedgerPage";
import { OverviewPage } from "./pages/OverviewPage";
import { useGovernorStore } from "./store/useGovernorStore";

const TopologyPage = lazy(() =>
  import("./pages/TopologyPage").then((m) => ({ default: m.TopologyPage })),
);

export function App() {
  useAdminStream();

  const activeTab = useGovernorStore((s) => s.activeTab);
  const streamStatus = useGovernorStore((s) => s.streamStatus);
  const streamError = useGovernorStore((s) => s.streamError);
  const setConnectionModalOpen = useGovernorStore((s) => s.setConnectionModalOpen);

  return (
    <div className="min-h-screen bg-[var(--color-bg-canvas)] text-[var(--color-text-default)]">
      <HeaderStrip />

      {streamStatus === "auth_error" && (
        <div className="flint-dropdown-enter border-b-2 border-[var(--color-status-danger)] bg-[var(--color-status-danger-tint)]">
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

      <main className="mx-auto max-w-[1600px] p-[var(--space-page)]">
        <div key={activeTab} className="flint-view-enter">
          {activeTab === "overview" ? (
            <OverviewPage />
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
            <LedgerPage />
          )}
        </div>
      </main>

      <ConnectionModal />
    </div>
  );
}
