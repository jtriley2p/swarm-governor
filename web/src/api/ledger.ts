import { infiniteQueryOptions } from "@tanstack/react-query";
import { LEDGER_PAGE_SIZE, ledgerRange, nextRange } from "../lib/ledger";
import type { LedgerFilters } from "../store/useGovernorStore";
import { type AdminClientConfig, fetchEvents } from "./client";
import { adminKey } from "./queries";

export function ledgerKey(
  url: string,
  epoch: number,
  filters: LedgerFilters,
  frozenHead: number | null,
) {
  return adminKey("events", url, epoch, filters, frozenHead);
}

export function ledgerQuery(
  cfg: AdminClientConfig,
  epoch: number,
  filters: LedgerFilters,
  frozenHead: number | null,
) {
  const { range, error } = ledgerRange(filters, frozenHead);
  const options = infiniteQueryOptions({
    queryKey: ledgerKey(cfg.baseUrl, epoch, filters, frozenHead),
    enabled: !error,
    initialPageParam: range,
    queryFn: async ({ pageParam, signal }) => {
      const page = await fetchEvents(
        cfg,
        {
          ...pageParam,
          kind: filters.kind || undefined,
          author: filters.author.trim() || undefined,
          exact_author: filters.exactAuthor,
          proposal_id: filters.proposalId.trim() || undefined,
          limit: LEDGER_PAGE_SIZE,
          order: filters.order,
        },
        signal,
      );
      // Older servers ignore the exact flag. Never attribute a partial match to this agent.
      if (
        filters.exactAuthor &&
        page.events.some((event) => event.author !== filters.author.trim())
      )
        throw new Error("This server did not apply the exact author filter.");
      return page;
    },
    getNextPageParam: (page) => nextRange(page, filters.order, range),
    // A pinned view ignores both commit invalidations and broad reconnect refreshes.
    staleTime: frozenHead === null ? 0 : "static",
    retry: false,
  });
  return { options, error };
}
