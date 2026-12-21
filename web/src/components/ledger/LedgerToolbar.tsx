import { useState } from "react";
import { SlidersHorizontal, X } from "lucide-react";
import type { EventKind } from "../../api/types";
import type { LedgerStatus } from "../../api/useLedgerStatus";
import { formatLedgerTime, kindGroups, parseSequence } from "../../lib/ledger";
import { useGovernorStore } from "../../store/useGovernorStore";

export function VerificationStrip({ ledger }: { ledger: LedgerStatus }) {
  const { report, head, checkedAt, status, error, health, running, verify } = ledger;
  return (
    <section className="flint-surface ledger-check flint-small" aria-label="Ledger verification">
      <div className="flex items-center gap-3">
        <span
          role="status"
          className={`flint-badge ${status === "Current" ? "flint-badge-success" : status === "Failed" ? "flint-badge-danger" : status === "Outdated" ? "flint-badge-warning" : ""}`}
        >
          {status}
        </span>
        <span>
          Head <b className="flint-code">{head === null ? "—" : "#" + head}</b>
        </span>
        <span>
          Checkpoint <b className="flint-code">{health ? "#" + health.last_checkpoint_id : "—"}</b>
        </span>
      </div>
      <button
        type="button"
        className="flint-btn-secondary flint-btn-sm"
        aria-disabled={running}
        onClick={() => void verify()}
      >
        {running ? "Verifying…" : "Verify ledger"}
      </button>
      {report && checkedAt !== null && (
        <div className="flex flex-wrap gap-x-3 text-[var(--color-text-muted)]">
          <span>
            Last verified{" "}
            <span className="flint-code">
              #{report.last_seq} · CP #{report.last_checkpoint_id}
            </span>
          </span>
          <span className="flint-code">{formatLedgerTime(checkedAt / 1000)}</span>
          {head !== null && head >= report.last_seq && (
            <span>{(head - report.last_seq).toLocaleString()} since verification</span>
          )}
        </div>
      )}
      {error && (
        <span role="alert" className="basis-full wrap-anywhere text-[var(--color-status-danger)]">
          {error}
        </span>
      )}
    </section>
  );
}

const fields = {
  author: "Author",
  proposalId: "Proposal ID",
  fromSeq: "From sequence",
  toSeq: "To sequence",
};

interface ToolbarProps {
  loaded: number;
  total?: number;
  frozenHead: number | null;
  newCount: number;
  toggleFollow: (showLatest: boolean) => void;
  lookup: (seq: number) => void;
}

export function LedgerToolbar({
  loaded,
  total,
  frozenHead,
  newCount,
  toggleFollow,
  lookup,
}: ToolbarProps) {
  const filters = useGovernorStore((s) => s.ledgerFilters);
  const update = useGovernorStore((s) => s.setLedgerFilters);
  const reset = useGovernorStore((s) => s.resetLedgerFilters);
  const [expanded, setExpanded] = useState(false);
  const [input, setInput] = useState("");
  const [invalid, setInvalid] = useState(false);
  const active = (Object.keys(fields) as (keyof typeof fields)[]).filter((k) => filters[k].trim());
  return (
    <div className="flint-surface ledger-tools">
      <div className="flex flex-wrap items-center gap-2">
        <form
          className="flex"
          onSubmit={(e) => {
            e.preventDefault();
            const seq = parseSequence(input);
            setInvalid(seq === undefined);
            if (seq !== undefined) {
              lookup(seq);
              setInput("");
            }
          }}
        >
          <input
            className="flint-input flint-input-mono w-28"
            aria-label="Go to sequence"
            aria-invalid={invalid}
            placeholder="Sequence #"
            inputMode="numeric"
            value={input}
            onChange={(e) => {
              setInput(e.target.value);
              setInvalid(false);
            }}
          />
          <button type="submit" className="flint-btn-secondary">
            Go
          </button>
        </form>
        <select
          className="flint-select min-w-0 max-sm:flex-1"
          aria-label="Filter by event kind"
          value={filters.kind}
          onChange={(e) => update({ kind: e.target.value as EventKind | "" })}
        >
          <option value="">All kinds</option>
          {Object.entries(kindGroups).map(([group, kinds]) => (
            <optgroup key={group} label={group}>
              {kinds.map((k) => (
                <option key={k} value={k}>
                  {k.replaceAll("_", " ")}
                </option>
              ))}
            </optgroup>
          ))}
        </select>
        <button
          type="button"
          aria-expanded={expanded}
          className="flint-btn-secondary"
          onClick={() => setExpanded(!expanded)}
        >
          <SlidersHorizontal size={15} />
          Filters
        </button>
        <button
          type="button"
          className="flint-btn-ghost"
          onClick={() => update({ order: filters.order === "asc" ? "desc" : "asc" })}
        >
          {filters.order === "desc" ? "Newest first" : "Oldest first"}
        </button>
        <label className="flint-label ml-auto flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            checked={frozenHead === null}
            disabled={frozenHead === null && !total}
            onChange={() => toggleFollow(false)}
          />{" "}
          Follow live
        </label>
      </div>
      {invalid && (
        <div role="alert" className="flint-small text-[var(--color-status-danger)]">
          Enter a whole sequence number from 0 to 9007199254740991.
        </div>
      )}
      {expanded && (
        <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
          {(Object.keys(fields) as (keyof typeof fields)[]).map((k) => (
            <label key={k} className="flint-small grid gap-1">
              {fields[k]}
              <input
                className="flint-input flint-input-mono min-w-0"
                inputMode={k.endsWith("Seq") ? "numeric" : "text"}
                aria-label={
                  k === "author"
                    ? "Filter by author"
                    : k === "proposalId"
                      ? "Filter by proposal ID"
                      : fields[k]
                }
                value={filters[k]}
                onChange={(e) => update({ [k]: e.target.value })}
              />
            </label>
          ))}
        </div>
      )}
      {(filters.kind || active.length > 0) && (
        <div className="flex flex-wrap items-center gap-1">
          {filters.kind && (
            <button
              type="button"
              className="flint-btn-secondary flint-btn-sm"
              aria-label={`Remove kind filter · ${filters.kind}`}
              onClick={() => update({ kind: "" })}
            >
              Kind · {filters.kind.replaceAll("_", " ")} <X size={14} />
            </button>
          )}
          {active.map((k) => (
            <button
              key={k}
              type="button"
              className="flint-btn-secondary flint-btn-sm max-w-full"
              aria-label={`Remove ${fields[k]} filter · ${filters[k]}`}
              onClick={() => update({ [k]: "" })}
            >
              <span className="truncate">
                {k === "author" && filters.exactAuthor ? "Exact author" : fields[k]} · {filters[k]}
              </span>
              <X className="shrink-0" size={14} />
            </button>
          ))}
          <button type="button" className="flint-btn-ghost flint-btn-sm" onClick={reset}>
            Reset
          </button>
        </div>
      )}
      <div className="flint-small flex flex-wrap items-center gap-x-2 text-[var(--color-text-muted)]">
        {total !== undefined && (
          <span>
            {loaded.toLocaleString()} matching {loaded === 1 ? "event" : "events"} loaded ·{" "}
            {total.toLocaleString()} {total === 1 ? "event" : "events"} in ledger
          </span>
        )}
        {frozenHead !== null && (
          <button
            type="button"
            className="flint-btn-ghost flint-btn-sm"
            onClick={() => toggleFollow(true)}
          >
            Frozen at #{frozenHead} · {newCount.toLocaleString()} new · Show latest
          </button>
        )}
      </div>
    </div>
  );
}
