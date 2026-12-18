import { useEffect, useMemo, useRef } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { fetchEvents } from "../api/client";
import { ALL_EVENT_KINDS, type AdminEventItem, type EventKind } from "../api/types";
import { EventInspectorDrawer } from "../components/EventInspectorDrawer";
import { FlintIcon, FlintLoader } from "../components/FlintIcon";
import {
  formatEventKindBadge,
  formatUnixTs,
  shortHash,
  summarizeEventPayload,
} from "../lib/format";
import { useGovernorStore } from "../store/useGovernorStore";

const PAGE_SIZE = 200;
const ROW_HEIGHT = 54;

function parseOptionalInt(raw: string): number | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const n = Number.parseInt(trimmed, 10);
  return Number.isNaN(n) || n < 0 ? undefined : n;
}

export function LedgerPage() {
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);
  const connectionEpoch = useGovernorStore((s) => s.connectionEpoch);
  const filters = useGovernorStore((s) => s.ledgerFilters);
  const setLedgerFilters = useGovernorStore((s) => s.setLedgerFilters);
  const resetLedgerFilters = useGovernorStore((s) => s.resetLedgerFilters);
  const selectedEventSeq = useGovernorStore((s) => s.selectedEventSeq);
  const setSelectedEventSeq = useGovernorStore((s) => s.setSelectedEventSeq);

  const cfg = { baseUrl: adminBaseUrl, token: adminToken };
  const fromSeqBase = parseOptionalInt(filters.fromSeq);
  const toSeqBase = parseOptionalInt(filters.toSeq);

  const eventsQuery = useInfiniteQuery({
    queryKey: [
      "events",
      adminBaseUrl,
      connectionEpoch,
      filters.kind,
      filters.author,
      filters.proposalId,
      fromSeqBase ?? null,
      toSeqBase ?? null,
      filters.order,
    ],
    initialPageParam: {
      from_seq: fromSeqBase,
      to_seq: toSeqBase,
    } as { from_seq?: number; to_seq?: number },
    queryFn: ({ pageParam, signal }) =>
      fetchEvents(
        cfg,
        {
          from_seq: pageParam.from_seq,
          to_seq: pageParam.to_seq,
          kind: filters.kind || undefined,
          author: filters.author.trim() || undefined,
          proposal_id: filters.proposalId.trim() || undefined,
          limit: PAGE_SIZE,
          order: filters.order,
          include_cbor: false,
        },
        signal,
      ),
    getNextPageParam: (lastPage) => {
      if (!lastPage.has_more) return undefined;
      if (filters.order === "desc") {
        if (lastPage.next_to_seq === null) return undefined;
        return { from_seq: fromSeqBase, to_seq: lastPage.next_to_seq };
      }
      if (lastPage.next_from_seq === null) return undefined;
      return { from_seq: lastPage.next_from_seq, to_seq: toSeqBase };
    },
    retry: false,
  });

  const allEvents = useMemo(() => {
    const pages = eventsQuery.data?.pages ?? [];
    const seen = new Set<number>();
    const flat: AdminEventItem[] = [];
    for (const p of pages) {
      for (const ev of p.events) {
        if (!seen.has(ev.seq)) {
          seen.add(ev.seq);
          flat.push(ev);
        }
      }
    }
    return flat;
  }, [eventsQuery.data]);

  const totalLedgerEvents = eventsQuery.data?.pages[0]?.total_ledger_events ?? 0;

  const selectedEventSummary = useMemo(
    () => allEvents.find((e) => e.seq === selectedEventSeq) ?? null,
    [allEvents, selectedEventSeq],
  );

  const scrollParentRef = useRef<HTMLDivElement>(null);

  const rowVirtualizer = useVirtualizer({
    count: eventsQuery.hasNextPage ? allEvents.length + 1 : allEvents.length,
    getScrollElement: () => scrollParentRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 20,
  });

  const virtualItems = rowVirtualizer.getVirtualItems();

  useEffect(() => {
    const lastItem = virtualItems[virtualItems.length - 1];
    if (!lastItem) return;
    if (
      lastItem.index >= allEvents.length - 15 &&
      eventsQuery.hasNextPage &&
      !eventsQuery.isFetchingNextPage &&
      !eventsQuery.isFetchNextPageError
    ) {
      void eventsQuery.fetchNextPage();
    }
  }, [
    virtualItems,
    allEvents.length,
    eventsQuery.hasNextPage,
    eventsQuery.isFetchingNextPage,
    eventsQuery.isFetchNextPageError,
    eventsQuery.fetchNextPage,
  ]);

  const hasActiveFilters = Boolean(
    filters.kind ||
      filters.author.trim() ||
      filters.proposalId.trim() ||
      filters.fromSeq.trim() ||
      filters.toSeq.trim(),
  );

  return (
    <div className="flex h-[calc(100vh-148px)] min-h-[520px] flex-col gap-[var(--space-grid)]">
      {/* Filter Toolbar */}
      <div className="flint-surface px-[var(--component-card-padding)] py-[var(--space-4)]">
        <div className="flex flex-wrap items-center gap-[var(--space-3)]">
          <select
            aria-label="Filter by event kind"
            value={filters.kind}
            onChange={(e) => setLedgerFilters({ kind: e.target.value as EventKind | "" })}
            className="flint-select flint-input-mono"
          >
            <option value="">All kinds (17)</option>
            {ALL_EVENT_KINDS.map((k) => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </select>

          <div className="relative">
            <FlintIcon
              role="search"
              size={16}
              className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-[var(--color-text-subtle)]"
            />
            <input
              type="text"
              value={filters.author}
              onChange={(e) => setLedgerFilters({ author: e.target.value })}
              placeholder="Author"
              aria-label="Filter by author"
              className="flint-input flint-input-mono w-48 !pl-9"
            />
          </div>

          <input
            type="text"
            value={filters.proposalId}
            onChange={(e) => setLedgerFilters({ proposalId: e.target.value })}
            placeholder="Proposal ID"
            aria-label="Filter by proposal ID"
            className="flint-input flint-input-mono w-40"
          />

          <div className="flex items-center gap-[var(--space-2)]">
            <input
              type="number"
              min={0}
              value={filters.fromSeq}
              onChange={(e) => setLedgerFilters({ fromSeq: e.target.value })}
              placeholder="From seq"
              aria-label="From sequence"
              className="flint-input flint-input-mono w-28"
            />
            <span className="flint-code text-[var(--color-text-subtle)]">..</span>
            <input
              type="number"
              min={0}
              value={filters.toSeq}
              onChange={(e) => setLedgerFilters({ toSeq: e.target.value })}
              placeholder="To seq"
              aria-label="To sequence"
              className="flint-input flint-input-mono w-28"
            />
          </div>

          <button
            type="button"
            onClick={() =>
              setLedgerFilters({ order: filters.order === "desc" ? "asc" : "desc" })
            }
            className="flint-btn-secondary"
          >
            {filters.order === "desc" ? "Newest first" : "Oldest first"}
          </button>

          {hasActiveFilters && (
            <button
              type="button"
              onClick={resetLedgerFilters}
              className="flint-btn-ghost"
            >
              Reset
            </button>
          )}

          <div className="flint-code ml-auto text-[var(--color-text-subtle)]">
            {allEvents.length.toLocaleString()}
            {totalLedgerEvents > 0 ? ` / ${totalLedgerEvents.toLocaleString()}` : ""}
          </div>
        </div>
      </div>

      {/* Virtualized Table Container */}
      <div className="flint-surface flex flex-1 flex-col overflow-hidden">
        {/* Table Column Header */}
        <div className="flint-eyebrow grid grid-cols-[92px_104px_192px_192px_116px_1fr_132px] items-center gap-[var(--space-3)] border-b-2 border-[var(--color-border-subtle)] px-[var(--component-table-cell-padding-x)] py-[var(--component-table-cell-padding-y)] text-[var(--component-table-header-text)]">
          <div>Seq</div>
          <div>Time</div>
          <div>Kind</div>
          <div>Author</div>
          <div>Proposal</div>
          <div>Summary</div>
          <div className="text-right">Event hash</div>
        </div>

        {/* Scroll Viewport */}
        <div ref={scrollParentRef} className="flex-1 overflow-auto">
          {eventsQuery.isLoading ? (
            <div className="p-[var(--component-card-padding)]">
              <FlintLoader label="Loading ledger events" />
            </div>
          ) : eventsQuery.isError && allEvents.length === 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-[var(--space-3)] px-[var(--component-card-padding)] py-[var(--space-8)]">
              <div className="flex items-center gap-[var(--space-2)] text-[var(--color-status-danger)]">
                <FlintIcon role="error" size={16} />
                <span className="flint-small text-[var(--color-text-default)]">
                  Failed to load ledger events:{" "}
                  {eventsQuery.error instanceof Error
                    ? eventsQuery.error.message
                    : "request failed"}
                </span>
              </div>
              <button
                type="button"
                onClick={() => void eventsQuery.refetch()}
                className="flint-btn-secondary flint-btn-sm"
              >
                Retry
              </button>
            </div>
          ) : allEvents.length === 0 ? (
            <div className="flint-small px-[var(--component-card-padding)] py-[var(--space-10)] text-[var(--color-text-subtle)]">
              No ledger events match the active filters.
            </div>
          ) : (
            <div
              style={{
                height: `${rowVirtualizer.getTotalSize()}px`,
                width: "100%",
                position: "relative",
              }}
            >
              {virtualItems.map((virtualRow) => {
                const isLoaderRow = virtualRow.index >= allEvents.length;
                const ev = allEvents[virtualRow.index];

                if (isLoaderRow) {
                  return (
                    <div
                      key="loader-row"
                      style={{
                        position: "absolute",
                        top: 0,
                        left: 0,
                        width: "100%",
                        height: `${virtualRow.size}px`,
                        transform: `translateY(${virtualRow.start}px)`,
                      }}
                      className="flex items-center justify-center gap-[var(--space-3)] border-b-2 border-[var(--color-border-subtle)] px-[var(--component-card-padding)]"
                    >
                      {eventsQuery.isFetchNextPageError ? (
                        <>
                          <span className="flint-small text-[var(--color-status-danger)]">
                            Failed loading older events
                          </span>
                          <button
                            type="button"
                            onClick={() => void eventsQuery.fetchNextPage()}
                            className="flint-btn-secondary flint-btn-sm"
                          >
                            Retry
                          </button>
                        </>
                      ) : (
                        <FlintLoader label="Loading older events" />
                      )}
                    </div>
                  );
                }

                const badge = formatEventKindBadge(ev.kind);
                const isSelected = selectedEventSeq === ev.seq;

                return (
                  <button
                    key={ev.seq}
                    type="button"
                    onClick={() => setSelectedEventSeq(ev.seq)}
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: "100%",
                      height: `${virtualRow.size}px`,
                      transform: `translateY(${virtualRow.start}px)`,
                    }}
                    className={`flint-row-interactive grid grid-cols-[92px_104px_192px_192px_116px_1fr_132px] items-center gap-[var(--space-3)] border-b-2 border-[var(--color-border-subtle)] px-[var(--component-table-cell-padding-x)] text-left focus-visible:outline-offset-[-4px] ${
                      isSelected
                        ? "border-l-4 border-l-[var(--color-border-bright)] bg-[var(--color-bg-active)] text-[var(--color-text-default)]"
                        : "text-[var(--color-text-muted)]"
                    }`}
                  >
                    <div className="flint-code text-[var(--color-text-default)]">#{ev.seq}</div>
                    <div className="flint-code text-[var(--color-text-subtle)]">
                      {formatUnixTs(ev.timestamp)}
                    </div>
                    <div>
                      <span className={badge.className}>{badge.label}</span>
                    </div>
                    <div className="flint-code truncate text-[var(--color-text-default)]">
                      {ev.author}
                    </div>
                    <div className="flint-code truncate text-[var(--color-text-muted)]">
                      {ev.proposal_id ?? "—"}
                    </div>
                    <div className="flint-small truncate text-[var(--color-text-muted)]">
                      {summarizeEventPayload(ev)}
                    </div>
                    <div className="flint-code text-right text-[var(--color-text-subtle)]">
                      {shortHash(ev.event_hash_hex, 6, 4)}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Slide-over Inspector Drawer */}
      <EventInspectorDrawer
        eventSummary={selectedEventSummary}
        onClose={() => setSelectedEventSeq(null)}
      />
    </div>
  );
}
