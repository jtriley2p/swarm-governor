import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ledgerKey, ledgerQuery } from "../api/ledger";
import { useLedgerStatus } from "../api/useLedgerStatus";
import { EventInspectorDrawer } from "../components/EventInspectorDrawer";
import { FlintLoader } from "../components/FlintIcon";
import { LedgerToolbar, VerificationStrip } from "../components/ledger/LedgerToolbar";
import { SplitHandle } from "../components/ledger/SplitHandle";
import { formatEventKindBadge, summarizeEventPayload } from "../lib/format";
import { formatLedgerTime, selectionPage } from "../lib/ledger";
import { defaults } from "../store/investigation";
import { useGovernorStore } from "../store/useGovernorStore";
import "./ledger.css";

function useLedgerEvents(frozenHead: number | null) {
  const baseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const token = useGovernorStore((s) => s.adminToken);
  const epoch = useGovernorStore((s) => s.connectionEpoch);
  const filters = useGovernorStore((s) => s.ledgerFilters);
  const { options, error } = ledgerQuery({ baseUrl, token }, epoch, filters, frozenHead);
  const client = useQueryClient();
  const query = useInfiniteQuery(options);
  const events = useMemo(
    () => query.data?.pages.flatMap((page) => page.events) ?? [],
    [query.data],
  );
  const total = query.data?.pages[0]?.total_ledger_events;
  function freeze() {
    if (!total || !query.data) return null;
    // The ledger starts at genesis #0. Retain every loaded page and cap subsequent cursors too.
    const head = total - 1;
    client.setQueryData(ledgerKey(baseUrl, epoch, filters, head), query.data);
    return head;
  }
  return { query, events, total, freeze, error };
}

export function LedgerPage() {
  const ledger = useLedgerStatus();
  const filters = useGovernorStore((s) => s.ledgerFilters);
  const seq = useGovernorStore((s) => s.selectedEventSeq);
  const select = useGovernorStore((s) => s.setSelectedEventSeq);
  const jump = useGovernorStore((s) => s.jumpToSeqInspector);
  const frozenHead = useGovernorStore((s) => s.frozenHead);
  const [width, setWidth] = useState(52);
  const { query, events, total, freeze, error } = useLedgerEvents(frozenHead);
  const index = events.findIndex((ev) => ev.seq === seq);
  const split = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const restoreFocus = useRef<number | null>(null);
  const rows = useVirtualizer({
    count: events.length,
    getScrollElement: () => list.current,
    estimateSize: () => 90,
    overscan: 10,
    getItemKey: useCallback((i: number) => events[i].seq, [events]),
  });
  const items = rows.getVirtualItems();
  const last = items.at(-1)?.index ?? -1;
  const target = selectionPage(
    seq,
    filters,
    frozenHead,
    total,
    events.at(-1)?.seq,
    query.hasNextPage,
  );
  useEffect(() => {
    if (query.isFetching || query.isError || !query.hasNextPage) return;
    if (target && target !== "next") {
      useGovernorStore.setState({ ledgerFilters: target });
    } else if (target === "next" || last >= events.length - 15) {
      void query.fetchNextPage();
    }
  }, [
    last,
    events.length,
    target,
    query.hasNextPage,
    query.isFetching,
    query.isError,
    query.fetchNextPage,
  ]);

  useLayoutEffect(() => {
    rows.scrollToOffset(0);
  }, [filters, rows]);
  useLayoutEffect(() => {
    if (index >= 0) rows.scrollToIndex(index, { align: "auto" });
  }, [seq, index >= 0, rows]);
  useLayoutEffect(() => {
    if (seq !== null || restoreFocus.current === null) return;
    const previous = restoreFocus.current;
    const target = events.findIndex((ev) => ev.seq === previous);
    if (target >= 0) rows.scrollToIndex(target, { align: "auto" });
    const frame = requestAnimationFrame(() => {
      restoreFocus.current = null;
      const button = list.current?.querySelector<HTMLButtonElement>(`[data-seq="${previous}"]`);
      if (button) button.focus({ preventScroll: true });
      else document.querySelector<HTMLInputElement>(".ledger-tools form input")?.focus();
    });
    return () => cancelAnimationFrame(frame);
  }, [seq, events, rows]);

  const modal = useGovernorStore((s) => s.connectionModalOpen);
  const close = () => {
    // A direct link has no list entry to restore focus from.
    if (!history.state?.listId) restoreFocus.current = seq;
    select(null);
  };
  const newCount = frozenHead === null ? 0 : Math.max(0, (ledger.head ?? 0) - frozenHead);
  return (
    <div className="ledger-page">
      <VerificationStrip ledger={ledger} />
      <LedgerToolbar
        loaded={events.length}
        total={total}
        frozenHead={frozenHead}
        newCount={newCount}
        toggleFollow={(showLatest) => {
          if (frozenHead === null) useGovernorStore.setState({ frozenHead: freeze() });
          else {
            // A catch-up supersedes the selection before deep-link recovery can
            // narrow the new live query around a row from the frozen page.
            useGovernorStore.setState({
              frozenHead: null,
              selectedEventSeq: null,
              ledgerFilters: showLatest ? defaults.ledgerFilters : filters,
            });
            // Supersede any in-progress virtual scroll back to the inspected row.
            rows.scrollToOffset(0);
          }
        }}
        lookup={jump}
      />
      <div
        ref={split}
        className="ledger-split"
        style={{
          gridTemplateColumns:
            seq === null || modal ? "minmax(0,1fr)" : `${width}% 14px minmax(0,1fr)`,
        }}
      >
        <section className="flint-surface ledger-list" aria-label="Ledger events">
          <div className="ledger-columns flint-eyebrow" aria-hidden="true">
            <span>Sequence</span>
            <span>Date &amp; time</span>
            <span>Kind</span>
            <span>Actor</span>
            <span>Summary</span>
          </div>
          {error ? (
            <div className="p-4 flint-small" role="alert">
              {error}
            </div>
          ) : query.isPending ? (
            <div className="p-4">
              <FlintLoader label="Loading ledger events" />
            </div>
          ) : query.isError ? (
            <div role="alert" className="p-3 flint-small wrap-anywhere">
              {query.isFetchNextPageError
                ? "Could not load more events"
                : "Could not load ledger events"}{" "}
              · {query.error.message}{" "}
              <button
                type="button"
                className="flint-btn-secondary flint-btn-sm"
                onClick={() =>
                  query.isFetchNextPageError ? void query.fetchNextPage() : void query.refetch()
                }
              >
                Retry
              </button>
            </div>
          ) : (
            !events.length && (
              <p className="p-4 flint-small">No ledger events match the active filters.</p>
            )
          )}
          <div ref={list} className="ledger-scroll" data-scroll="ledger">
            <div className="relative" style={{ height: rows.getTotalSize() }}>
              {items.map((item) => {
                const ev = events[item.index];
                const badge = formatEventKindBadge(ev.kind);
                const summary = summarizeEventPayload(ev);
                return (
                  <button
                    type="button"
                    key={ev.seq}
                    data-index={item.index}
                    data-seq={ev.seq}
                    data-return={`event-${ev.seq}`}
                    ref={rows.measureElement}
                    aria-current={seq === ev.seq ? "true" : undefined}
                    onClick={() => select(ev.seq)}
                    onKeyDown={(e) => {
                      if (e.key === "Escape" && seq !== null) close();
                    }}
                    style={{ transform: `translateY(${item.start}px)` }}
                    className="ledger-row flint-row-interactive"
                  >
                    <span className="flint-code">#{ev.seq}</span>
                    <time className="flint-code">{formatLedgerTime(ev.timestamp)}</time>
                    <span className={badge.className}>{badge.label.replaceAll("_", " ")}</span>
                    <span className="flint-code truncate" title={ev.author}>
                      {ev.author}
                    </span>
                    <span className="ledger-summary flint-small" title={summary}>
                      {summary}
                    </span>
                  </button>
                );
              })}
            </div>
            {query.isFetchingNextPage && <FlintLoader label="Loading more events" />}
          </div>
        </section>
        {seq !== null && !modal && (
          <>
            <SplitHandle container={split} width={width} onResize={setWidth} />
            <EventInspectorDrawer
              seq={seq}
              event={events[index]}
              unavailable={
                error
                  ? "excluded"
                  : query.isError
                    ? "error"
                    : query.isPending || target
                      ? "loading"
                      : total !== undefined && seq < total
                        ? "excluded"
                        : "missing"
              }
              retry={() =>
                query.isFetchNextPageError ? void query.fetchNextPage() : void query.refetch()
              }
              ledger={ledger}
              previous={events[index - 1]?.seq}
              next={index >= 0 ? events[index + 1]?.seq : undefined}
              onClose={close}
              lookup={jump}
            />
          </>
        )}
      </div>
    </div>
  );
}
