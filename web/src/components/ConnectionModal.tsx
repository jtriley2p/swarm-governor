import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  getEffectiveTargetOrigin,
  validateAdminToken,
  validateBaseUrl,
} from "../api/client";
import { useGovernorStore } from "../store/useGovernorStore";
import { FlintIcon } from "./FlintIcon";

export function ConnectionModal() {
  const queryClient = useQueryClient();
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
  const [tokenClearedNotice, setTokenClearedNotice] = useState(false);
  const lastOriginRef = useRef<string>(getEffectiveTargetOrigin(adminBaseUrl));

  useEffect(() => {
    if (open) {
      setUrlInput(adminBaseUrl);
      setTokenInput(adminToken);
      setPersistInput(persistTokenInSession);
      setTokenClearedNotice(false);
      lastOriginRef.current = getEffectiveTargetOrigin(adminBaseUrl);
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

  const urlValidation = validateBaseUrl(urlInput);
  const tokenValidation = validateAdminToken(tokenInput);

  const handleUrlChange = (nextUrl: string) => {
    setUrlInput(nextUrl);
    const nextCheck = validateBaseUrl(nextUrl);
    if (nextCheck.ok) {
      const nextOrigin = getEffectiveTargetOrigin(nextCheck.value);
      if (nextOrigin !== lastOriginRef.current) {
        lastOriginRef.current = nextOrigin;
        if (tokenInput) {
          setTokenInput("");
          setTokenClearedNotice(true);
        }
      }
    }
  };

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlValidation.ok || !tokenValidation.ok) return;
    queryClient.clear();
    setConnection(urlValidation.value, tokenValidation.value, persistInput);
    setOpen(false);
  };

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) setOpen(false);
      }}
      className="flint-scrim flint-scrim-enter fixed inset-0 z-50 flex items-center justify-center p-[var(--space-4)]"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="connection-dialog-title"
        className="flint-overlay flint-modal-enter w-full max-w-lg"
      >
        <div className="flex items-center justify-between border-b-2 border-[var(--color-border-default)] px-[var(--component-card-padding)] py-[var(--component-card-header-padding-y)]">
          <h2 id="connection-dialog-title" className="flint-heading text-[var(--color-text-default)]">
            Admin connection
          </h2>
          <button
            type="button"
            onClick={() => setOpen(false)}
            className="flint-icon-btn"
            aria-label="Close"
          >
            <FlintIcon role="close" size={20} />
          </button>
        </div>

        <form
          onSubmit={handleSave}
          className="flex flex-col gap-[var(--component-card-gap)] p-[var(--component-card-padding)]"
        >
          {streamError && (
            <div className="flex items-start gap-[var(--space-2)] border-2 border-[var(--color-status-danger)] bg-[var(--color-status-danger-tint)] px-[var(--space-3)] py-[var(--space-3)]">
              <FlintIcon
                role="error"
                size={16}
                className="mt-0.5 text-[var(--color-status-danger)]"
              />
              <div className="flint-small text-[var(--color-text-default)]">{streamError}</div>
            </div>
          )}

          {urlValidation.ok && urlValidation.isCrossOrigin && (
            <div className="flex items-start gap-[var(--space-2)] border-2 border-[var(--color-status-warning)] bg-[var(--color-status-warning-tint)] px-[var(--space-3)] py-[var(--space-3)]">
              <FlintIcon
                role="warning"
                size={16}
                className="mt-0.5 shrink-0 text-[var(--color-status-warning)]"
              />
              <div className="flint-small text-[var(--color-text-default)]">
                Cross-origin target:{" "}
                <span className="flint-code">{urlValidation.origin}</span>. Bearer tokens entered
                here will be sent to this remote origin.
              </div>
            </div>
          )}

          <div className="flex flex-col gap-[var(--component-field-gap)]">
            <label
              htmlFor="admin-url-input"
              className="flint-eyebrow text-[var(--color-text-subtle)]"
            >
              Admin base URL
            </label>
            <input
              id="admin-url-input"
              type="text"
              value={urlInput}
              onChange={(e) => handleUrlChange(e.target.value)}
              placeholder="Same origin (leave empty) or http://127.0.0.1:8788"
              className="flint-input flint-input-mono w-full"
            />
            {!urlValidation.ok && (
              <div className="flint-small text-[var(--color-status-danger)]">
                {urlValidation.error}
              </div>
            )}
          </div>

          <div className="flex flex-col gap-[var(--component-field-gap)]">
            <label
              htmlFor="admin-token-input"
              className="flint-eyebrow text-[var(--color-text-subtle)]"
            >
              Bearer token
            </label>
            <input
              id="admin-token-input"
              type="password"
              autoComplete="off"
              value={tokenInput}
              onChange={(e) => {
                setTokenInput(e.target.value);
                setTokenClearedNotice(false);
              }}
              placeholder="Admin bearer token"
              className="flint-input flint-input-mono w-full"
            />
            {!tokenValidation.ok && (
              <div className="flint-small text-[var(--color-status-danger)]">
                {tokenValidation.error}
              </div>
            )}
            {tokenClearedNotice && (
              <div className="flint-small text-[var(--color-text-muted)]">
                Bearer token cleared automatically because the target origin changed.
              </div>
            )}
          </div>

          <label className="flex cursor-pointer items-center gap-[var(--space-3)] pt-[var(--space-1)]">
            <input
              type="checkbox"
              checked={persistInput}
              onChange={(e) => setPersistInput(e.target.checked)}
              className="flint-checkbox"
            />
            <span className="flint-small text-[var(--color-text-muted)]">
              Keep token in <span className="flint-code text-[var(--color-text-default)]">sessionStorage</span> for this tab
            </span>
          </label>

          <div className="flex items-center justify-end gap-[var(--space-2)] border-t-2 border-[var(--color-border-default)] pt-[var(--space-4)]">
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="flint-btn-secondary"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={!urlValidation.ok || !tokenValidation.ok}
              className="flint-btn-primary disabled:opacity-50"
            >
              Save and reconnect
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
