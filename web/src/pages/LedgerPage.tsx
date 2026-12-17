import { useEffect, useMemo, useRef } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ArrowDownUp, Filter, Loader2, RotateCcw, Search } from "lucide-react";
import { fetchEvents } from "../api/client";
import { ALL_EVENT_KINDS, type AdminEventItem, type EventKind } from "../api/types";
import { EventInspectorDrawer } from "../components/EventInspectorDrawer";
import {
  formatEventKindBadge,
  formatUnixTs,
  shortHash,
  summarizeEventPayload,
} from "../lib/format";
import { useGovernorStore } from "../store/useGovernorStore";

const PAGE_SIZE = 200;
const ROW_HEIGHT = 42;

function parseOptionalInt(raw: string): number | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const n = Number.parseInt(trimmed, 10);
  return Number.isNaN(n) || n < 0 ? undefined : n;
}

export function LedgerPage() {
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);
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
      adminToken,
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

  // Seamless infinite pagination as user scrolls near the end of loaded rows.
  useEffect(() => {
    const lastItem = virtualItems[virtualItems.length - 1];
    if (!lastItem) return;
    if (
      lastItem.index >= allEvents.length - 15 &&
      eventsQuery.hasNextPage &&
      !eventsQuery.isFetchingNextPage
    ) {
      void eventsQuery.fetchNextPage();
    }
  }, [
    virtualItems,
    allEvents.length,
    eventsQuery.hasNextPage,
    eventsQuery.isFetchingNextPage,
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
    <div className="flex h-[calc(100vh-116px)] min-h-[520px] flex-col gap-3">
      {/* Filter Toolbar */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-1.5 text-xs font-medium text-slate-400">
            <Filter className="h-3.5 w-3.5" />
            <span>Filters</span>
          </div>

          <select
            aria-label="Filter by event kind"
            value={filters.kind}
            onChange={(e) => setLedgerFilters({ kind: e.target.value as EventKind | "" })}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            <option value="">All kinds (17)</option>
            {ALL_EVENT_KINDS.map((k) => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </select>

          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={filters.author}
              onChange={(e) => setLedgerFilters({ author: e.target.value })}
              placeholder="author (e.g. worker_1, server)"
              className="w-52 rounded-lg border border-slate-700 bg-slate-950 py-1.5 pr-2.5 pl-8 font-mono text-xs text-slate-200 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <input
            type="text"
            value={filters.proposalId}
            onChange={(e) => setLedgerFilters({ proposalId: e.target.value })}
            placeholder="proposal_id (prop-12)"
            className="w-40 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
          />

          <div className="flex items-center gap-1.5">
            <input
              type="number"
              min={0}
              value={filters.fromSeq}
              onChange={(e) => setLedgerFilters({ fromSeq: e.target.value })}
              placeholder="from_seq"
              className="w-24 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
            <span className="text-xs text-slate-600">..</span>
            <input
              type="number"
              min={0}
              value={filters.toSeq}
              onChange={(e) => setLedgerFilters({ toSeq: e.target.value })}
              placeholder="to_seq"
              className="w-24 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <button
            type="button"
            onClick={() =>
              setLedgerFilters({ order: filters.order === "desc" ? "asc" : "desc" })
            }
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-300 hover:border-slate-600 hover:text-slate-100"
            title="Toggle chronological order"
          >
            <ArrowDownUp className="h-3.5 w-3.5" />
            {filters.order === "desc" ? "Newest first" : "Oldest first"}
          </button>

          {hasActiveFilters && (
            <button
              type="button"
              onClick={resetLedgerFilters}
              className="flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            >
              <RotateCcw className="h-3 w-3" />
              Reset
            </button>
          )}

          <div className="ml-auto font-mono text-[11px] tabular-nums text-slate-400">
            Showing {allEvents.length.toLocaleString()} loaded
            {totalLedgerEvents > 0 ? ` / ${totalLedgerEvents.toLocaleString()} total` : ""}
          </div>
        </div>
      </div>

      {/* Virtualized Table Container */}
      <div className="flex flex-1 flex-col overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
        {/* Table Column Header */}
        <div className="grid grid-cols-[80px_92px_156px_170px_96px_1fr_118px] items-center gap-3 border-b border-slate-800 bg-slate-950/80 px-4 py-2 text-[11px] font-medium uppercase tracking-wider text-slate-400">
          <div>Seq</div>
          <div>Time</div>
          <div>Kind</div>
          <div>Author</div>
          <div>Proposal</div>
          <div>Summary</div>
          <div className="text-right">Event Hash</div>
        </div>

        {/* Scroll Viewport */}
        <div ref={scrollParentRef} className="flex-1 overflow-auto">
          {eventsQuery.isLoading ? (
            <div className="flex items-center gap-2 p-6 text-xs text-slate-400">
              <Loader2 className="h-4 w-4 animate-spin" />
              Loading ledger events...
            </div>
          ) : allEvents.length === 0 ? (
            <div className="p-10 text-center text-xs text-slate-500">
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
                      className="flex items-center justify-center gap-2 border-b border-slate-800/50 text-xs text-slate-400"
                    >
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      Loading older events...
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
                    className={`grid grid-cols-[80px_92px_156px_170px_96px_1fr_118px] items-center gap-3 border-b border-slate-800/50 px-4 text-left text-xs transition ${
                      isSelected
                        ? "bg-sky-500/15 text-slate-100"
                        : "hover:bg-slate-800/40 text-slate-300"
                    }`}
                  >
                    <div className="font-mono font-semibold tabular-nums text-slate-200">
                      #{ev.seq}
                    </div>
                    <div className="font-mono text-[11px] tabular-nums text-slate-400">
                      {formatUnixTs(ev.timestamp)}
                    </div>
                    <div>
                      <span
                        className={`inline-block rounded-full border px-2 py-0.5 font-mono text-[10px] font-medium ${badge.className}`}
                      >
                        {badge.label}
                      </span>
                    </div>
                    <div className="truncate font-mono text-[11px] text-slate-300">
                      {ev.author}
                    </div>
                    <div className="truncate font-mono text-[11px] text-sky-300">
                      {ev.proposal_id ?? "—"}
                    </div>
                    <div className="truncate text-[11px] text-slate-400">
                      {summarizeEventPayload(ev)}
                    </div>
                    <div className="text-right font-mono text-[11px] text-slate-500">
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
