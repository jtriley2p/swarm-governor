import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Check, Copy, FileCode2, KeySquare, Loader2, ShieldCheck, X } from "lucide-react";
import { fetchEvents } from "../api/client";
import type { AdminEventItem } from "../api/types";
import { formatEventKindBadge, formatUnixDateTime, shortHash } from "../lib/format";
import { useGovernorStore } from "../store/useGovernorStore";

interface EventInspectorDrawerProps {
  eventSummary: AdminEventItem | null;
  onClose: () => void;
}

type InspectorTab = "json" | "cbor" | "crypto";

export function EventInspectorDrawer({ eventSummary, onClose }: EventInspectorDrawerProps) {
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);
  const selectedSeq = useGovernorStore((s) => s.selectedEventSeq);
  const [tab, setTab] = useState<InspectorTab>("json");
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const seq = eventSummary?.seq ?? selectedSeq;

  useEffect(() => {
    if (seq === null) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [seq, onClose]);

  // Fetch full event with canonical CBOR & full signature hex on demand when drawer is open.
  const fullEventQuery = useQuery({
    queryKey: ["eventDetail", adminBaseUrl, adminToken, seq],
    queryFn: ({ signal }) =>
      fetchEvents(
        { baseUrl: adminBaseUrl, token: adminToken },
        { from_seq: seq!, to_seq: seq!, limit: 1, include_cbor: true },
        signal,
      ),
    enabled: seq !== null,
    staleTime: Infinity,
  });

  if (seq === null) return null;

  const ev = fullEventQuery.data?.events[0] ?? eventSummary;
  const badge = ev ? formatEventKindBadge(ev.kind) : null;

  const copyText = async (label: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(label);
      setTimeout(() => setCopiedField(null), 1500);
    } catch {
      // clipboard unavailable
    }
  };

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-40 flex justify-end bg-slate-950/60 backdrop-blur-[1px]"
    >
      <div className="flex h-full w-full max-w-2xl flex-col border-l border-slate-800 bg-slate-950 shadow-2xl">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <span className="font-mono text-sm font-semibold text-slate-100">seq #{seq}</span>
            {badge && (
              <span
                className={`rounded-full border px-2 py-0.5 font-mono text-[11px] font-medium ${badge.className}`}
              >
                {badge.label}
              </span>
            )}
            {ev?.proposal_id && (
              <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-sky-300">
                {ev.proposal_id}
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            aria-label="Close inspector"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Tabs */}
        <div className="flex items-center gap-1 border-b border-slate-800 px-5 py-2">
          <button
            type="button"
            onClick={() => setTab("json")}
            className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium ${
              tab === "json"
                ? "bg-slate-800 text-slate-100"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <FileCode2 className="h-3.5 w-3.5" />
            Decoded JSON
          </button>
          <button
            type="button"
            onClick={() => setTab("cbor")}
            className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium ${
              tab === "cbor"
                ? "bg-slate-800 text-slate-100"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <KeySquare className="h-3.5 w-3.5" />
            Canonical CBOR
          </button>
          <button
            type="button"
            onClick={() => setTab("crypto")}
            className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium ${
              tab === "crypto"
                ? "bg-slate-800 text-slate-100"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            Signature &amp; Chain
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5">
          {!ev ? (
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Loader2 className="h-4 w-4 animate-spin" />
              Loading event #{seq}...
            </div>
          ) : (
            <div className="space-y-4">
              {/* Envelope Metadata Grid */}
              <div className="grid grid-cols-2 gap-3 rounded-lg border border-slate-800 bg-slate-900/60 p-3.5 text-xs">
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-500">Author</div>
                  <div className="mt-0.5 font-mono text-slate-200">{ev.author}</div>
                </div>
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-500">
                    Timestamp (UTC)
                  </div>
                  <div className="mt-0.5 font-mono text-slate-200">
                    {formatUnixDateTime(ev.timestamp)}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-500">
                    Author Nonce
                  </div>
                  <div className="mt-0.5 font-mono tabular-nums text-slate-200">
                    {ev.author_nonce}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-500">
                    Signature Scheme
                  </div>
                  <div className="mt-0.5 font-mono text-sky-300">
                    {ev.signature.alg} ({ev.signature.bytes_len} B)
                  </div>
                </div>
              </div>

              {tab === "json" && (
                <div>
                  <div className="mb-1.5 flex items-center justify-between">
                    <span className="text-xs font-medium text-slate-300">Decoded Payload</span>
                    <button
                      type="button"
                      onClick={() => void copyText("payload", JSON.stringify(ev.payload, null, 2))}
                      className="flex items-center gap-1 rounded border border-slate-700 px-2 py-0.5 text-[11px] text-slate-300 hover:bg-slate-800"
                    >
                      {copiedField === "payload" ? (
                        <Check className="h-3 w-3 text-emerald-400" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      Copy JSON
                    </button>
                  </div>
                  <pre className="max-h-[55vh] overflow-auto rounded-lg border border-slate-800 bg-slate-900 p-3.5 font-mono text-xs leading-relaxed text-slate-200">
                    {JSON.stringify(ev.payload, null, 2)}
                  </pre>
                </div>
              )}

              {tab === "cbor" && (
                <div>
                  <div className="mb-1.5 flex items-center justify-between">
                    <span className="text-xs font-medium text-slate-300">
                      Canonical CBOR (RFC 8949)
                      {ev.cbor_hex ? ` · ${ev.cbor_hex.length / 2} bytes` : ""}
                    </span>
                    {ev.cbor_hex && (
                      <button
                        type="button"
                        onClick={() => void copyText("cbor", ev.cbor_hex!)}
                        className="flex items-center gap-1 rounded border border-slate-700 px-2 py-0.5 text-[11px] text-slate-300 hover:bg-slate-800"
                      >
                        {copiedField === "cbor" ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        Copy Hex
                      </button>
                    )}
                  </div>
                  {fullEventQuery.isFetching && !ev.cbor_hex ? (
                    <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 p-4 text-xs text-slate-400">
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Fetching canonical CBOR bytes...
                    </div>
                  ) : (
                    <pre className="max-h-[55vh] overflow-auto break-all whitespace-pre-wrap rounded-lg border border-slate-800 bg-slate-900 p-3.5 font-mono text-[11px] leading-relaxed text-emerald-300/90">
                      {ev.cbor_hex ?? "Unavailable"}
                    </pre>
                  )}
                </div>
              )}

              {tab === "crypto" && (
                <div className="space-y-3 text-xs">
                  <HashField
                    label="Event Hash (BLAKE3)"
                    value={ev.event_hash_hex}
                    copied={copiedField === "ev_hash"}
                    onCopy={() => void copyText("ev_hash", ev.event_hash_hex)}
                  />
                  <HashField
                    label="Previous Event Hash"
                    value={ev.prev_hash_hex}
                    copied={copiedField === "prev_hash"}
                    onCopy={() => void copyText("prev_hash", ev.prev_hash_hex)}
                  />
                  <HashField
                    label="Bound Recent Checkpoint Hash"
                    value={ev.recent_checkpoint_hex}
                    copied={copiedField === "cp_hash"}
                    onCopy={() => void copyText("cp_hash", ev.recent_checkpoint_hex)}
                  />

                  {ev.kind === "checkpoint" && (
                    <div className="space-y-2 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3.5">
                      <div className="flex items-center gap-1.5 font-medium text-emerald-300">
                        <ShieldCheck className="h-4 w-4" />
                        SLH-DSA Checkpoint Commitment
                      </div>
                      <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                        <div>
                          <span className="text-slate-500">checkpoint_id: </span>
                          <span className="text-slate-100">#{String(ev.payload.checkpoint_id ?? "?")}</span>
                        </div>
                        <div>
                          <span className="text-slate-500">covers_seq: </span>
                          <span className="text-slate-100">#{String(ev.payload.covers_seq ?? "?")}</span>
                        </div>
                      </div>
                      <div className="font-mono text-[11px] text-slate-300">
                        <span className="text-slate-500">state_root: </span>
                        <span className="break-all">
                          {String(ev.payload.state_root_hash_hex ?? "")}
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-slate-300">
                        <span className="text-slate-500">covers_head: </span>
                        <span className="break-all">
                          {String(ev.payload.covers_head_hash_hex ?? "")}
                        </span>
                      </div>
                    </div>
                  )}

                  <div>
                    <div className="mb-1 flex items-center justify-between">
                      <span className="text-slate-400">
                        Author Signature ({ev.signature.alg}, {ev.signature.bytes_len} bytes)
                      </span>
                      {ev.signature.hex && (
                        <button
                          type="button"
                          onClick={() => void copyText("sig", ev.signature.hex!)}
                          className="flex items-center gap-1 rounded border border-slate-700 px-2 py-0.5 text-[11px] text-slate-300 hover:bg-slate-800"
                        >
                          {copiedField === "sig" ? (
                            <Check className="h-3 w-3 text-emerald-400" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                          Copy Sig
                        </button>
                      )}
                    </div>
                    <pre className="max-h-48 overflow-auto break-all whitespace-pre-wrap rounded-lg border border-slate-800 bg-slate-900 p-3 font-mono text-[11px] text-slate-300">
                      {ev.signature.hex ?? `${shortHash(ev.signature.hex_prefix, 24, 0)}... (loading full signature)`}
                    </pre>
                  </div>
                </div>
              )}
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
    <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
      <div className="mb-1 flex items-center justify-between">
        <span className="text-[11px] text-slate-400">{label}</span>
        <button
          type="button"
          onClick={onCopy}
          className="flex items-center gap-1 text-[11px] text-slate-400 hover:text-slate-100"
        >
          {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <div className="break-all font-mono text-[11px] text-slate-200">{value}</div>
    </div>
  );
}
