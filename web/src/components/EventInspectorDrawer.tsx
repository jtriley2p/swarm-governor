import { useQuery } from "@tanstack/react-query";
import { useLayoutEffect, useRef, useState } from "react";
import { fetchEvents } from "../api/client";
import { adminKey } from "../api/queries";
import type { AdminEventItem } from "../api/types";
import type { LedgerStatus } from "../api/useLedgerStatus";
import { summarizeEventPayload } from "../lib/format";
import { formatLedgerTime } from "../lib/ledger";
import { inspectorTabs as tabs } from "../store/investigation";
import { useGovernorStore } from "../store/useGovernorStore";
import { EventContext } from "./ledger/EventContext";

interface InspectorProps {
  seq: number;
  event?: AdminEventItem;
  previous?: number;
  next?: number;
  unavailable: "loading" | "error" | "excluded" | "missing";
  retry: () => void;
  ledger: LedgerStatus;
  onClose: () => void;
  lookup: (seq: number) => void;
}

export function EventInspectorDrawer({
  seq,
  event,
  unavailable,
  retry,
  previous,
  next,
  ledger,
  onClose,
  lookup,
}: InspectorProps) {
  const select = useGovernorStore((s) => s.setSelectedEventSeq);
  const tab = useGovernorStore((s) => s.inspectorTab);
  const dialog = useRef<HTMLDialogElement>(null);
  useLayoutEffect(() => {
    const panel = dialog.current!;
    const mobile = window.matchMedia("(width < 56rem)");
    function show() {
      panel.close();
      if (mobile.matches) panel.showModal();
      else panel.show();
    }
    show();
    mobile.addEventListener("change", show);
    return () => {
      mobile.removeEventListener("change", show);
      panel.close();
    };
  }, []);
  return (
    <dialog
      ref={dialog}
      className="flint-surface ledger-inspector"
      aria-label={`Event seq #${seq}`}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onKeyDown={(e) => {
        if (e.altKey || e.metaKey || e.ctrlKey || e.shiftKey) return;
        if (e.key === "Escape") {
          e.preventDefault();
          onClose();
        }
        if (e.key === "ArrowUp" && previous !== undefined) {
          e.preventDefault();
          select(previous);
        }
        if (e.key === "ArrowDown" && next !== undefined) {
          e.preventDefault();
          select(next);
        }
      }}
    >
      <div className="flex items-center justify-between px-3 pt-3">
        <button
          type="button"
          className="flint-btn-ghost"
          onClick={onClose}
          aria-label="Back to event list"
        >
          ← Back
        </button>
        <div className="flex gap-2">
          <button
            type="button"
            className="flint-btn-secondary"
            aria-keyshortcuts="ArrowUp"
            disabled={previous === undefined}
            onClick={() => select(previous!)}
          >
            ↑ Previous
          </button>
          <button
            type="button"
            className="flint-btn-secondary"
            aria-keyshortcuts="ArrowDown"
            disabled={next === undefined}
            onClick={() => select(next!)}
          >
            Next ↓
          </button>
        </div>
      </div>
      <h2 aria-live="polite" className="flint-heading px-4 py-3 wrap-anywhere">
        #{seq} {event && "· " + event.kind.replaceAll("_", " ")}
      </h2>
      <div className="ledger-tabs">
        {tabs.map((t) => (
          <button
            type="button"
            key={t}
            aria-pressed={t === tab}
            data-active={t === tab}
            className="flint-tab"
            onClick={() => useGovernorStore.setState({ inspectorTab: t })}
          >
            {t}
          </button>
        ))}
      </div>
      <div
        data-scroll="inspector"
        key={seq + tab}
        className="min-h-0 overflow-auto p-4 wrap-anywhere flint-small"
      >
        {!event ? (
          unavailable === "loading" ? (
            <p>Loading event #{seq}…</p>
          ) : (
            <>
              <p role="status">
                {unavailable === "error"
                  ? "Could not load event"
                  : unavailable === "excluded"
                    ? "Event excluded by the current filters or frozen head"
                    : "Event not found in this ledger"}{" "}
                · #{seq}
              </p>
              {unavailable === "excluded" ? (
                <button
                  type="button"
                  className="flint-btn-secondary mt-3"
                  onClick={() => lookup(seq)}
                >
                  Show #{seq} in context
                </button>
              ) : (
                <div className="flex flex-wrap gap-2 mt-3">
                  <button type="button" className="flint-btn-secondary" onClick={retry}>
                    Retry
                  </button>
                  <button
                    type="button"
                    className="flint-btn-secondary"
                    onClick={() => useGovernorStore.getState().setConnectionModalOpen(true)}
                  >
                    Connection
                  </button>
                  <button
                    type="button"
                    className="flint-btn-secondary"
                    onClick={() => useGovernorStore.getState().jumpToLedger()}
                  >
                    Latest events
                  </button>
                </div>
              )}
            </>
          )
        ) : tab === "Summary" ? (
          <EventSummary event={event} />
        ) : tab === "Context" ? (
          <EventContext event={event} lookup={lookup} />
        ) : (
          <EventDetail event={event} ledger={ledger} integrity={tab === "Integrity"} />
        )}
      </div>
    </dialog>
  );
}

function EventSummary({ event }: { event: AdminEventItem }) {
  const p = event.payload;
  const fields = [
    ["Actor", event.author],
    ["Recorded", formatLedgerTime(event.timestamp)],
    ["Author nonce", event.author_nonce],
    ["Proposal", event.proposal_id],
    ["Supersedes", p.supersedes],
    ["Policy", p.sub_policy_id],
    ["Agent", p.agent_id],
    ["Groups", p.groups],
    ["Former juror", p.old_juror],
    ["New juror", p.new_juror],
    ["Command", p.command_id],
    ["Outcome", p.status],
    ["Detail", p.detail],
    ["Reason", p.reason],
  ] as const;
  return (
    <div className="ledger-stack">
      <p className="flint-sunken p-3">{summarizeEventPayload(event)}</p>
      <dl className="ledger-fields">
        {fields.map(
          ([label, value]) =>
            value != null && (
              <div key={label}>
                <dt className="flint-eyebrow">{label}</dt>
                <dd className="flint-code">
                  {typeof value === "object" ? JSON.stringify(value) : String(value)}
                </dd>
              </div>
            ),
        )}
      </dl>
    </div>
  );
}

function CopyField({ label, value }: { label: string; value: string }) {
  const [feedback, setFeedback] = useState("Copy");
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setFeedback("Copied");
    } catch {
      setFeedback("Copy failed");
    }
  }
  return (
    <div>
      <div className="flex items-center justify-between gap-2 mb-1">
        <h3 className="flint-eyebrow">{label}</h3>
        <button
          type="button"
          className="flint-btn-ghost flint-btn-sm"
          onClick={() => void copy()}
          aria-label={`Copy ${label}`}
        >
          {feedback}
        </button>
      </div>
      <pre className="flint-code-block max-h-60 overflow-auto p-3 !whitespace-pre-wrap break-all">
        {value}
      </pre>
    </div>
  );
}

function EventDetail({
  event,
  ledger,
  integrity,
}: {
  event: AdminEventItem;
  ledger: LedgerStatus;
  integrity: boolean;
}) {
  const baseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const token = useGovernorStore((s) => s.adminToken);
  const epoch = useGovernorStore((s) => s.connectionEpoch);
  const { seq, payload, signature } = event;
  const detail = useQuery({
    queryKey: adminKey("eventDetail", baseUrl, epoch, seq),
    queryFn: async ({ signal }) => {
      const response = await fetchEvents(
        { baseUrl, token },
        { from_seq: seq, to_seq: seq, limit: 1, include_cbor: true },
        signal,
      );
      const full = response.events[0];
      if (!full || full.seq !== seq || full.event_hash_hex !== event.event_hash_hex)
        throw new Error("Matching event not found.");
      if (!full.cbor_hex || full.signature.hex == null) throw new Error("Incomplete event detail.");
      return full;
    },
    staleTime: Infinity,
    retry: false,
  });
  const report = ledger.report;
  return (
    <div className="ledger-stack">
      {integrity ? (
        <>
          <p className="flint-sunken p-3">
            Verification · {ledger.status}.{" "}
            {report && (
              <>
                Last successful check through #{report.last_seq} · checkpoint #
                {report.last_checkpoint_id}.
                {seq > report.last_seq
                  ? " This event is newer than that check."
                  : " This sequence was included in that check."}
              </>
            )}
          </p>
          <CopyField label="Event hash" value={event.event_hash_hex} />
          <CopyField label="Previous event hash" value={event.prev_hash_hex} />
          <CopyField label="Bound checkpoint hash" value={event.recent_checkpoint_hex} />
          {event.kind === "checkpoint" && (
            <>
              <p>
                Checkpoint #{String(payload.checkpoint_id)} covers #{String(payload.covers_seq)}
              </p>
              <CopyField label="Covered head" value={String(payload.covers_head_hash_hex)} />
              <CopyField label="State root" value={String(payload.state_root_hash_hex)} />
            </>
          )}
          <p>
            Author signature · {signature.alg} · {signature.bytes_len} B
          </p>
          {detail.data?.signature.hex != null && (
            <CopyField label="Signature" value={detail.data.signature.hex} />
          )}
        </>
      ) : (
        <>
          <CopyField label="Decoded JSON" value={JSON.stringify(payload, null, 2)} />
          {detail.data?.cbor_hex && (
            <CopyField
              label={`Canonical CBOR · ${detail.data.cbor_hex.length / 2} B`}
              value={detail.data.cbor_hex}
            />
          )}
        </>
      )}
      {detail.isPending && <p>Loading {integrity ? "signature" : "canonical CBOR"}…</p>}
      {detail.isError && (
        <div role="alert">
          Could not load event detail · {detail.error.message}{" "}
          <button
            type="button"
            className="flint-btn-secondary"
            onClick={() => void detail.refetch()}
          >
            Retry
          </button>
        </div>
      )}
    </div>
  );
}
