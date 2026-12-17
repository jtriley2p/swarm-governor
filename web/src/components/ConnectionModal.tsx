import { useEffect, useState } from "react";
import { KeyRound, Link2, ShieldAlert, X } from "lucide-react";
import { useGovernorStore } from "../store/useGovernorStore";

export function ConnectionModal() {
  const open = useGovernorStore((s) => s.connectionModalOpen);
  const setOpen = useGovernorStore((s) => s.setConnectionModalOpen);
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);
  const persistTokenInSession = useGovernorStore((s) => s.persistTokenInSession);
  const setConnection = useGovernorStore((s) => s.setConnection);
  const streamError = useGovernorStore((s) => s.streamError);

  const [urlInput, setUrlInput] = useState(adminBaseUrl);
  const [tokenInput, setTokenInput] = useState(adminToken);
  const [persistInput, setPersistInput] = useState(persistTokenInSession);

  useEffect(() => {
    if (open) {
      setUrlInput(adminBaseUrl);
      setTokenInput(adminToken);
      setPersistInput(persistTokenInSession);
    }
  }, [open, adminBaseUrl, adminToken, persistTokenInSession]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, setOpen]);

  if (!open) return null;

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    setConnection(urlInput, tokenInput, persistInput);
    setOpen(false);
  };

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) setOpen(false);
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
    >
      <div className="w-full max-w-lg rounded-xl border border-slate-800 bg-slate-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <Link2 className="h-4 w-4 text-sky-400" />
            <h2 className="text-sm font-semibold text-slate-100">
              Admin Connection &amp; Authentication
            </h2>
          </div>
          <button
            type="button"
            onClick={() => setOpen(false)}
            className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            aria-label="Close settings"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSave} className="space-y-4 px-5 py-4">
          {streamError && (
            <div className="flex items-start gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-200">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <div>
                <div className="font-medium">Connection notice</div>
                <div className="text-rose-200/80">{streamError}</div>
              </div>
            </div>
          )}

          <div>
            <label
              htmlFor="admin-url-input"
              className="mb-1.5 block text-xs font-medium text-slate-300"
            >
              Admin API Base URL
            </label>
            <input
              id="admin-url-input"
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="(same origin / Vite proxy -> http://127.0.0.1:8788)"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
            <p className="mt-1 text-[11px] text-slate-400">
              Leave empty to use the Vite dev proxy or built-in <code className="text-slate-300">--ui-dir</code>{" "}
              origin. Set an explicit URL (e.g. <code className="text-slate-300">http://127.0.0.1:8788</code>)
              with <code className="text-slate-300">--admin-cors-origin</code> when connecting cross-origin.
            </p>
          </div>

          <div>
            <label
              htmlFor="admin-token-input"
              className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-slate-300"
            >
              <KeyRound className="h-3.5 w-3.5 text-slate-400" />
              Admin Bearer Token (optional on loopback)
            </label>
            <input
              id="admin-token-input"
              type="password"
              autoComplete="off"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder="Paste --admin-token / GOVERNOR_ADMIN_TOKEN"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <input
              type="checkbox"
              checked={persistInput}
              onChange={(e) => setPersistInput(e.target.checked)}
              className="mt-0.5 rounded border-slate-600 bg-slate-900 text-sky-500 focus:ring-sky-500"
            />
            <span className="text-xs text-slate-300">
              Persist bearer token in <code className="text-slate-200">sessionStorage</code> for this browser tab
              <span className="mt-0.5 block text-[11px] text-slate-500">
                Unchecked keeps the token strictly in memory (cleared on page reload). Never stored in{" "}
                <code>localStorage</code>.
              </span>
            </span>
          </label>

          <div className="flex items-center justify-end gap-2 border-t border-slate-800 pt-3">
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="rounded-lg border border-slate-700 px-3.5 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400"
            >
              Save &amp; Reconnect
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
