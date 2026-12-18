import { adminKey } from "../api/queries";
import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { fetchEvents } from "../api/client";
import type { AdminEventItem } from "../api/types";
import { formatEventKindBadge, formatUnixDateTime, shortHash } from "../lib/format";
import { useGovernorStore } from "../store/useGovernorStore";
import { FlintIcon, FlintLoader } from "./FlintIcon";

interface EventInspectorDrawerProps {
  eventSummary: AdminEventItem | null;
  onClose: () => void;
}

type InspectorTab = "json" | "cbor" | "crypto";

export function EventInspectorDrawer({ eventSummary, onClose }: EventInspectorDrawerProps) {
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);
  const connectionEpoch = useGovernorStore((s) => s.connectionEpoch);
  const selectedSeq = useGovernorStore((s) => s.selectedEventSeq);
  const [tab, setTab] = useState<InspectorTab>("json");
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const seq = eventSummary?.seq ?? selectedSeq;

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
  }, [seq]);

  useEffect(() => {
    if (seq === null) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [seq, onClose]);

  const fullEventQuery = useQuery({
    queryKey: adminKey("eventDetail", adminBaseUrl, connectionEpoch, seq),
    queryFn: ({ signal }) =>
      fetchEvents(
        { baseUrl: adminBaseUrl, token: adminToken },
        { from_seq: seq!, to_seq: seq!, limit: 1, include_cbor: true },
        signal,
      ),
    enabled: seq !== null,
    staleTime: Infinity,
    retry: false,
  });

  if (seq === null) return null;

  const ev = fullEventQuery.data?.events[0] ?? eventSummary;
  const badge = ev ? formatEventKindBadge(ev.kind) : null;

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

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="flint-scrim flint-scrim-enter fixed inset-0 z-40 flex justify-end"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={`Event seq #${seq}`}
        className="flint-overlay flint-drawer-enter flex h-full w-full max-w-2xl flex-col border-y-0 border-r-0"
      >
        {/* Header */}
        <div className="flex items-center justify-between gap-[var(--space-3)] border-b-2 border-[var(--color-border-default)] px-[var(--component-card-padding)] py-[var(--component-card-header-padding-y)]">
          <div className="flex flex-wrap items-center gap-[var(--space-2)]">
            <span className="flint-heading font-mono tabular-nums text-[var(--color-text-default)]">
              seq #{seq}
            </span>
            {badge && <span className={badge.className}>{badge.label}</span>}
            {ev?.proposal_id && <span className="flint-badge">{ev.proposal_id}</span>}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="flint-icon-btn"
            aria-label="Close inspector"
          >
            <FlintIcon role="close" size={20} />
          </button>
        </div>

        {/* Tabs */}
        <div className="flex items-center gap-[var(--space-1)] border-b-2 border-[var(--color-border-default)] px-[var(--component-card-padding)]">
          <button
            type="button"
            data-active={tab === "json"}
            onClick={() => setTab("json")}
            className="flint-tab"
          >
            Decoded JSON
          </button>
          <button
            type="button"
            data-active={tab === "cbor"}
            onClick={() => setTab("cbor")}
            className="flint-tab"
          >
            Canonical CBOR
          </button>
          <button
            type="button"
            data-active={tab === "crypto"}
            onClick={() => setTab("crypto")}
            className="flint-tab"
          >
            Signature &amp; chain
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-[var(--component-card-padding)]">
          {!ev ? (
            fullEventQuery.isError ? (
              <div className="flex flex-wrap items-center justify-between gap-[var(--space-3)] border-2 border-[var(--color-status-danger)] bg-[var(--color-status-danger-tint)] p-[var(--space-4)]">
                <div className="flex items-center gap-[var(--space-2)] text-[var(--color-status-danger)]">
                  <FlintIcon role="error" size={16} />
                  <span className="flint-small text-[var(--color-text-default)]">
                    {fullEventQuery.error instanceof Error
                      ? fullEventQuery.error.message
                      : `Failed to load event #${seq}.`}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => void fullEventQuery.refetch()}
                  className="flint-btn-secondary flint-btn-sm"
                >
                  Retry
                </button>
              </div>
            ) : fullEventQuery.isPending || fullEventQuery.isFetching ? (
              <div className="py-[var(--space-6)]">
                <FlintLoader label={`Loading event #${seq}`} />
              </div>
            ) : (
              <div className="flint-sunken border-2 border-[var(--color-border-default)] p-[var(--space-4)]">
                <div className="flint-small text-[var(--color-text-muted)]">
                  Event <span className="flint-code text-[var(--color-text-default)]">#{seq}</span>{" "}
                  was not found in the ledger.
                </div>
              </div>
            )
          ) : (
            <div className="flex flex-col gap-[var(--component-card-gap)]">
              {/* Envelope Metadata Grid */}
              <div className="flint-sunken grid grid-cols-2 gap-[var(--space-4)] p-[var(--space-4)]">
                <div>
                  <div className="flint-eyebrow text-[var(--color-text-subtle)]">Author</div>
                  <div className="flint-code mt-1 text-[var(--color-text-default)]">
                    {ev.author}
                  </div>
                </div>
                <div>
                  <div className="flint-eyebrow text-[var(--color-text-subtle)]">Timestamp UTC</div>
                  <div className="flint-code mt-1 text-[var(--color-text-default)]">
                    {formatUnixDateTime(ev.timestamp)}
                  </div>
                </div>
                <div>
                  <div className="flint-eyebrow text-[var(--color-text-subtle)]">Author nonce</div>
                  <div className="flint-code mt-1 text-[var(--color-text-default)]">
                    {ev.author_nonce}
                  </div>
                </div>
                <div>
                  <div className="flint-eyebrow text-[var(--color-text-subtle)]">
                    Signature scheme
                  </div>
                  <div className="flint-code mt-1 text-[var(--color-text-default)]">
                    {ev.signature.alg} ({ev.signature.bytes_len} B)
                  </div>
                </div>
              </div>

              <div key={tab} className="flint-view-enter">
                {tab === "json" && (
                  <div className="flex flex-col gap-[var(--space-2)]">
                    <div className="flex items-center justify-between">
                      <span className="flint-eyebrow text-[var(--color-text-subtle)]">
                        Decoded payload
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          void copyText("payload", JSON.stringify(ev.payload, null, 2))
                        }
                        className={`flint-btn-secondary flint-btn-sm ${
                          copiedField === "payload"
                            ? "!border-[var(--color-status-success)] !text-[var(--color-status-success)]"
                            : ""
                        }`}
                      >
                        {copiedField === "payload" ? "Copied" : "Copy JSON"}
                      </button>
                    </div>
                    <pre className="flint-code-block max-h-[55vh] overflow-auto p-[var(--space-4)]">
                      {JSON.stringify(ev.payload, null, 2)}
                    </pre>
                  </div>
                )}

                {tab === "cbor" && (
                  <div className="flex flex-col gap-[var(--space-2)]">
                    <div className="flex items-center justify-between">
                      <span className="flint-eyebrow text-[var(--color-text-subtle)]">
                        Canonical CBOR
                        {ev.cbor_hex ? ` · ${ev.cbor_hex.length / 2} B` : ""}
                      </span>
                      {ev.cbor_hex && (
                        <button
                          type="button"
                          onClick={() => void copyText("cbor", ev.cbor_hex!)}
                          className={`flint-btn-secondary flint-btn-sm ${
                            copiedField === "cbor"
                              ? "!border-[var(--color-status-success)] !text-[var(--color-status-success)]"
                              : ""
                          }`}
                        >
                          {copiedField === "cbor" ? "Copied" : "Copy hex"}
                        </button>
                      )}
                    </div>
                    {fullEventQuery.isFetching && !ev.cbor_hex ? (
                      <div className="flint-sunken p-[var(--space-4)]">
                        <FlintLoader label="Fetching CBOR bytes" />
                      </div>
                    ) : (
                      <pre className="flint-code-block max-h-[55vh] overflow-auto break-all !whitespace-pre-wrap p-[var(--space-4)] text-[var(--color-text-muted)]">
                        {ev.cbor_hex ?? "Unavailable"}
                      </pre>
                    )}
                  </div>
                )}

                {tab === "crypto" && (
                  <div className="flex flex-col gap-[var(--space-3)]">
                    <HashField
                      label="Event hash (BLAKE3)"
                      value={ev.event_hash_hex}
                      copied={copiedField === "ev_hash"}
                      onCopy={() => void copyText("ev_hash", ev.event_hash_hex)}
                    />
                    <HashField
                      label="Previous event hash"
                      value={ev.prev_hash_hex}
                      copied={copiedField === "prev_hash"}
                      onCopy={() => void copyText("prev_hash", ev.prev_hash_hex)}
                    />
                    <HashField
                      label="Bound checkpoint hash"
                      value={ev.recent_checkpoint_hex}
                      copied={copiedField === "cp_hash"}
                      onCopy={() => void copyText("cp_hash", ev.recent_checkpoint_hex)}
                    />

                    {ev.kind === "checkpoint" && (
                      <div className="flex flex-col gap-[var(--space-2)] border-2 border-[var(--color-status-success)] bg-[var(--color-status-success-tint)] p-[var(--space-4)]">
                        <div className="flint-eyebrow text-[var(--color-status-success)]">
                          SLH-DSA checkpoint commitment
                        </div>
                        <div className="flint-code grid grid-cols-2 gap-[var(--space-2)]">
                          <div>
                            <span className="text-[var(--color-text-subtle)]">checkpoint_id </span>
                            <span className="text-[var(--color-text-default)]">
                              #{String(ev.payload.checkpoint_id ?? "?")}
                            </span>
                          </div>
                          <div>
                            <span className="text-[var(--color-text-subtle)]">covers_seq </span>
                            <span className="text-[var(--color-text-default)]">
                              #{String(ev.payload.covers_seq ?? "?")}
                            </span>
                          </div>
                        </div>
                        <div className="flint-code break-all text-[var(--color-text-muted)]">
                          <span className="text-[var(--color-text-subtle)]">state_root </span>
                          {String(ev.payload.state_root_hash_hex ?? "")}
                        </div>
                        <div className="flint-code break-all text-[var(--color-text-muted)]">
                          <span className="text-[var(--color-text-subtle)]">covers_head </span>
                          {String(ev.payload.covers_head_hash_hex ?? "")}
                        </div>
                      </div>
                    )}

                    <div className="flex flex-col gap-[var(--space-2)] pt-[var(--space-2)]">
                      <div className="flex items-center justify-between">
                        <span className="flint-eyebrow text-[var(--color-text-subtle)]">
                          Author signature · {ev.signature.alg} ({ev.signature.bytes_len} B)
                        </span>
                        {ev.signature.hex && (
                          <button
                            type="button"
                            onClick={() => void copyText("sig", ev.signature.hex!)}
                            className={`flint-btn-secondary flint-btn-sm ${
                              copiedField === "sig"
                                ? "!border-[var(--color-status-success)] !text-[var(--color-status-success)]"
                                : ""
                            }`}
                          >
                            {copiedField === "sig" ? "Copied" : "Copy signature"}
                          </button>
                        )}
                      </div>
                      <pre className="flint-code-block max-h-48 overflow-auto break-all !whitespace-pre-wrap p-[var(--space-3)] text-[var(--color-text-muted)]">
                        {ev.signature.hex ??
                          `${shortHash(ev.signature.hex_prefix, 24, 0)} (loading)`}
                      </pre>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function HashField({
  label,
  value,
  copied,
  onCopy,
}: {
  label: string;
  value: string;
  copied: boolean;
  onCopy: () => void;
}) {
  return (
    <div className="flint-sunken p-[var(--space-3)]">
      <div className="mb-1.5 flex items-center justify-between gap-[var(--space-2)]">
        <span className="flint-eyebrow text-[var(--color-text-subtle)]">{label}</span>
        <button
          type="button"
          onClick={onCopy}
          className={`flint-btn-ghost flint-btn-sm ${
            copied ? "!text-[var(--color-status-success)]" : ""
          }`}
        >
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <div className="flint-code break-all text-[var(--color-text-default)]">{value}</div>
    </div>
  );
}
