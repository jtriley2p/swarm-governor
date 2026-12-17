import { lazy, Suspense } from "react";
import { Loader2, ShieldAlert } from "lucide-react";
import { useAdminStream } from "./api/stream";
import { ConnectionModal } from "./components/ConnectionModal";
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
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <HeaderStrip />

      {streamStatus === "auth_error" && (
        <div className="border-b border-rose-500/30 bg-rose-500/10">
          <div className="mx-auto flex max-w-[1600px] items-center justify-between gap-3 px-4 py-2.5 text-xs text-rose-200 sm:px-6">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
              <span>
                {streamError ?? "Admin API requires a valid bearer token."}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setConnectionModalOpen(true)}
              className="shrink-0 rounded-md bg-rose-500 px-3 py-1 text-xs font-semibold text-slate-950 hover:bg-rose-400"
            >
              Configure Token
            </button>
          </div>
        </div>
      )}

      <main className="mx-auto max-w-[1600px] px-4 py-5 sm:px-6">
        {activeTab === "overview" ? (
          <OverviewPage />
        ) : activeTab === "topology" ? (
          <Suspense
            fallback={
              <div className="flex h-[540px] items-center justify-center gap-2 rounded-xl border border-slate-800 bg-slate-950 text-sm text-slate-400">
                <Loader2 className="h-5 w-5 animate-spin text-sky-400" />
                Loading Topology workspace...
              </div>
            }
          >
            <TopologyPage />
          </Suspense>
        ) : (
          <LedgerPage />
        )}
      </main>

      <ConnectionModal />
    </div>
  );
}
