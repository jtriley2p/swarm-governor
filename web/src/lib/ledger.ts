import type {
  AdminHealthResponse,
  EventKind,
  EventsResponse,
  VerificationReport,
} from "../api/types";
import type { LedgerFilters } from "../store/investigation";

export const LEDGER_PAGE_SIZE = 200;

export const kindGroups = {
  Governance: [
    "genesis",
    "proposal",
    "proposal_expired",
    "escalate",
    "emergency_pause",
    "emergency_resume",
    "register_agent",
    "rotate_agent_key",
    "human_graph_mutation",
    "checkpoint",
  ],
  Voting: ["vote", "juror_replaced"],
  Sanctions: ["expel", "lift_sanction", "reset_strikes", "suspension_lifted"],
  Execution: ["action_outcome"],
} satisfies Record<string, EventKind[]>;

export function parseSequence(value: string) {
  const raw = value.trim();
  if (!/^\d+$/.test(raw)) return undefined;
  const seq = Number(raw);
  return Number.isSafeInteger(seq) ? seq : undefined;
}

export function ledgerRange(filters: LedgerFilters, frozenHead: number | null) {
  const from_seq = parseSequence(filters.fromSeq);
  const to = parseSequence(filters.toSeq);
  const to_seq = frozenHead === null ? to : Math.min(frozenHead, to ?? frozenHead);
  const invalid =
    (filters.fromSeq.trim() && from_seq === undefined) ||
    (filters.toSeq.trim() && to === undefined);
  const error = invalid
    ? "Enter whole sequence numbers from 0 to 9007199254740991."
    : from_seq !== undefined && to !== undefined && from_seq > to
      ? "From must be at or below To."
      : null;
  return { range: { from_seq, to_seq }, error };
}

export function nextRange(
  page: EventsResponse,
  order: LedgerFilters["order"],
  range: ReturnType<typeof ledgerRange>["range"],
) {
  if (!page.has_more) return undefined;
  if (order === "desc")
    return page.next_to_seq === null ? undefined : { ...range, to_seq: page.next_to_seq };
  return page.next_from_seq === null ? undefined : { ...range, from_seq: page.next_from_seq };
}

export function verificationStatus(
  report: VerificationReport | null,
  health: AdminHealthResponse | undefined,
  current: boolean,
  running: boolean,
  error: string | null,
) {
  if (running) return "Running";
  if (error !== null || report?.verified === false) return "Failed";
  if (!report) return "Unchecked";
  if (!current || !health || report.last_seq !== health.last_seq) return "Outdated";
  if (
    report.head_hash_hex !== health.head_hash_hex ||
    report.state_root_hash_hex !== health.state_root_hash_hex
  )
    return "Failed";
  return "Current";
}

export function formatLedgerTime(seconds: number) {
  const date = new Date(seconds * 1000);
  return Number.isFinite(date.getTime())
    ? date.toISOString().slice(0, 19).replace("T", " ") + " UTC"
    : "—";
}

// A shared selection can be far outside the first cursor page. Keep filters and
// order, but expose a removable bound instead of walking an entire remote ledger.
export function selectionPage(
  seq: number | null,
  filters: LedgerFilters,
  frozenHead: number | null,
  total: number | undefined,
  lastSeq: number | undefined,
  hasMore: boolean,
) {
  if (seq === null || total === undefined || seq >= total || !hasMore || lastSeq === undefined)
    return null;
  const { range, error } = ledgerRange(filters, frozenHead);
  if (error || seq < (range.from_seq ?? 0) || seq > (range.to_seq ?? Infinity)) return null;
  const distance = filters.order === "desc" ? lastSeq - seq : seq - lastSeq;
  if (distance <= 0) return null;
  if (distance <= LEDGER_PAGE_SIZE) return "next";
  return filters.order === "desc"
    ? { ...filters, toSeq: String(Math.min(Number.MAX_SAFE_INTEGER, seq + 4)) }
    : { ...filters, fromSeq: String(Math.max(0, seq - 4)) };
}
