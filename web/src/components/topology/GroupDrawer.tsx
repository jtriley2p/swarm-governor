import { useEffect, useMemo, useRef, useState } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import {
  ArrowDownLeft,
  ArrowUpRight,
  ChevronRight,
  Flame,
  GitBranch,
  Globe,
  Loader2,
  Search,
  ShieldBan,
  Users,
  X,
  Zap,
} from "lucide-react";
import { fetchAgents } from "../../api/client";
import type { AgentSummaryItem, OrgSummaryResponse } from "../../api/types";
import {
  ALL_ACTIVE_GROUP_ID,
  computeIsolationAnalysis,
} from "../../lib/orgTopology";
import { useGovernorStore } from "../../store/useGovernorStore";

interface GroupDrawerProps {
  org: OrgSummaryResponse;
  groupId: string;
  hasChildDrawerOpen?: boolean;
  onClose: () => void;
  onSelectGroup: (groupId: string) => void;
  onSelectAgent: (agentId: string) => void;
}

type DrawerTab = "roster" | "relations";

export function GroupDrawer({
  org,
  groupId,
  hasChildDrawerOpen = false,
  onClose,
  onSelectGroup,
  onSelectAgent,
}: GroupDrawerProps) {
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);

  const [tab, setTab] = useState<DrawerTab>("roster");
  const [searchInput, setSearchInput] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [minStrikes, setMinStrikes] = useState<number | undefined>(undefined);
  const [membershipFilter, setMembershipFilter] = useState<"" | "direct" | "transitive">("");

  const isVirtual = groupId === ALL_ACTIVE_GROUP_ID;
  const group = useMemo(
    () => (isVirtual ? null : org.groups.find((g) => g.id === groupId) ?? null),
    [org.groups, groupId, isVirtual],
  );

  // Reset per-group filters when switching groups.
  useEffect(() => {
    setMembershipFilter("");
  }, [groupId]);

  // Dismiss on Escape or clicking outside the drawer (except graph nodes/controls/toolbar).
  useEffect(() => {
    if (hasChildDrawerOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as HTMLElement | null;
      if (!target) return;
      if (
        target.closest("[data-group-drawer]") ||
        target.closest("[data-agent-drawer]") ||
        target.closest("[data-graph-node]") ||
        target.closest("[data-graph-control]") ||
        target.closest("[data-topology-toolbar]")
      ) {
        return;
      }
      // Note: pane clicks inside GraphViewport are handled on click (so panning doesn't close
      // prematurely unless it's a true click); clicks anywhere outside the canvas close immediately.
      if (target.closest("[data-graph-viewport]")) return;
      onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("pointerdown", onPointerDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("pointerdown", onPointerDown);
    };
  }, [hasChildDrawerOpen, onClose]);

  useEffect(() => {
    const t = setTimeout(() => setDebouncedQuery(searchInput.trim()), 180);
    return () => clearTimeout(t);
  }, [searchInput]);

  const cfg = { baseUrl: adminBaseUrl, token: adminToken };

  const agentsQ = useInfiniteQuery({
    queryKey: [
      "agents",
      adminBaseUrl,
      adminToken,
      groupId,
      statusFilter,
      minStrikes ?? "",
      isVirtual ? "" : membershipFilter,
      debouncedQuery,
    ],
    queryFn: ({ pageParam, signal }) =>
      fetchAgents(
        cfg,
        {
          group: groupId,
          status: statusFilter || undefined,
          min_strikes: minStrikes,
          membership: isVirtual ? undefined : membershipFilter || undefined,
          q: debouncedQuery || undefined,
          cursor: pageParam ?? undefined,
          limit: 100,
        },
        signal,
      ),
    initialPageParam: null as string | null,
    getNextPageParam: (lastPage) => (lastPage.has_more ? lastPage.next_cursor : undefined),
    retry: false,
  });

  const flatAgents: AgentSummaryItem[] = useMemo(
    () => agentsQ.data?.pages.flatMap((p) => p.agents) ?? [],
    [agentsQ.data],
  );
  const totalMatched = agentsQ.data?.pages[0]?.total_matched ?? 0;

  const listParentRef = useRef<HTMLDivElement | null>(null);
  const virtualizer = useVirtualizer({
    count: flatAgents.length,
    getScrollElement: () => listParentRef.current,
    estimateSize: () => 56,
    overscan: 12,
  });

  // Relations derived from orgSummary (zero extra requests).
  const relations = useMemo(() => {
    if (isVirtual) {
      return {
        parents: [] as string[],
        children: [] as string[],
        incomingAuthority: [] as OrgSummaryResponse["authority_over"],
        outgoingAuthority: [] as OrgSummaryResponse["authority_over"],
        isolation: null as ReturnType<typeof computeIsolationAnalysis> | null,
      };
    }

    const parents = org.sub_group_of
      .filter((e) => e.child === groupId)
      .map((e) => e.parent)
      .sort();
    const children = org.sub_group_of
      .filter((e) => e.parent === groupId)
      .map((e) => e.child)
      .sort();

    const incomingAuthority = org.authority_over
      .filter((e) => e.target === groupId)
      .sort((a, b) => b.weight_raw - a.weight_raw || a.source.id.localeCompare(b.source.id));
    const outgoingAuthority = org.authority_over
      .filter((e) => e.source.kind === "group" && e.source.id === groupId)
      .sort((a, b) => b.weight_raw - a.weight_raw || a.target.localeCompare(b.target));

    const isolation = computeIsolationAnalysis(
      groupId,
      org.groups.map((g) => g.id),
      org.sub_group_of,
      org.isolated_from,
    );

    return { parents, children, incomingAuthority, outgoingAuthority, isolation };
  }, [org, groupId, isVirtual]);

  const metadataEntries = useMemo(
    () => Object.entries(group?.metadata ?? {}).sort(([a], [b]) => a.localeCompare(b)),
    [group?.metadata],
  );

  return (
    <div
      data-group-drawer="true"
      className="fixed inset-y-0 right-0 z-30 flex w-full max-w-xl flex-col border-l border-slate-800 bg-slate-950/98 shadow-2xl backdrop-blur-md"
    >
      {/* Header */}
      <div className="flex items-start justify-between gap-3 border-b border-slate-800 px-5 py-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            {isVirtual ? (
              <span className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-cyan-300">
                <Globe className="h-3 w-3" />
                Virtual Group
              </span>
            ) : (
              <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                {group?.kind ?? "group"}
              </span>
            )}
          </div>
          <h2 className="mt-1 truncate font-mono text-base font-semibold text-slate-100">
            {groupId}
          </h2>
        </div>

        <button
          type="button"
          onClick={onClose}
          className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          aria-label="Close group drawer"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Rollup Stats Strip */}
      <div className="grid grid-cols-4 gap-2 border-b border-slate-800 bg-slate-900/50 px-5 py-3 text-center">
        <div>
          <div className="font-mono text-sm font-semibold tabular-nums text-emerald-300">
            {isVirtual ? org.all_active?.active ?? org.totals.active : group?.counts.active ?? 0}
          </div>
          <div className="text-[10px] uppercase tracking-wider text-slate-500">Active</div>
        </div>
        <div>
          <div className="font-mono text-sm font-semibold tabular-nums text-amber-300">
            {isVirtual ? 0 : group?.counts.suspended ?? 0}
          </div>
          <div className="text-[10px] uppercase tracking-wider text-slate-500">Suspended</div>
        </div>
        <div>
          <div className="font-mono text-sm font-semibold tabular-nums text-rose-300">
            {isVirtual ? 0 : group?.counts.expelled ?? 0}
          </div>
          <div className="text-[10px] uppercase tracking-wider text-slate-500">Expelled</div>
        </div>
        <div>
          <div className="font-mono text-sm font-semibold tabular-nums text-sky-300">
            {isVirtual
              ? org.all_active?.active_proposal_count ?? 0
              : group?.active_proposal_count ?? 0}
          </div>
          <div className="text-[10px] uppercase tracking-wider text-slate-500">Proposals</div>
        </div>
      </div>

      {/* Lineage & Isolation Metadata (standard neutral KV rows, visible on concrete groups) */}
      {!isVirtual && relations.isolation && (
        <div className="border-b border-slate-800 bg-slate-950 px-5 py-2.5">
          <dl className="grid grid-cols-3 gap-x-4 gap-y-1 text-xs">
            <div className="flex items-baseline justify-between gap-2">
              <dt className="text-[11px] text-slate-400">Ancestors</dt>
              <dd className="font-mono text-xs font-medium tabular-nums text-slate-200">
                {relations.isolation.ancestors.size}
              </dd>
            </div>
            <div className="flex items-baseline justify-between gap-2">
              <dt className="text-[11px] text-slate-400">Descendants</dt>
              <dd className="font-mono text-xs font-medium tabular-nums text-slate-200">
                {relations.isolation.descendants.size}
              </dd>
            </div>
            <div className="flex items-baseline justify-between gap-2">
              <dt className="text-[11px] text-slate-400">Isolated</dt>
              <dd
                className="font-mono text-xs font-medium tabular-nums text-slate-200"
                title={`${relations.isolation.directlyIsolated.size} direct, ${relations.isolation.allIsolated.size} total including transitive`}
              >
                {relations.isolation.allIsolated.size}
                {relations.isolation.directlyIsolated.size > 0 && (
                  <span className="ml-1 text-[10px] text-slate-400">
                    ({relations.isolation.directlyIsolated.size} dir)
                  </span>
                )}
              </dd>
            </div>
          </dl>
        </div>
      )}

      {/* Tabs */}
      <div className="flex items-center gap-1 border-b border-slate-800 px-5 py-2">
        <button
          type="button"
          onClick={() => setTab("roster")}
          className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
            tab === "roster"
              ? "bg-slate-800 text-slate-100"
              : "text-slate-400 hover:text-slate-200"
          }`}
        >
          <Users className="h-3.5 w-3.5" />
          Agent Roster
          <span className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
            {totalMatched}
          </span>
        </button>
        {!isVirtual && (
          <button
            type="button"
            onClick={() => setTab("relations")}
            className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              tab === "relations"
                ? "bg-slate-800 text-slate-100"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Zap className="h-3.5 w-3.5 text-amber-400" />
            Authority &amp; Relations
            <span className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
              {relations.incomingAuthority.length + relations.outgoingAuthority.length}
            </span>
          </button>
        )}
      </div>

      {/* Tab Body */}
      {tab === "roster" ? (
        <div className="flex min-h-0 flex-1 flex-col">
          {/* Roster Filter Controls */}
          <div className="space-y-2 border-b border-slate-800/80 bg-slate-900/30 px-5 py-3">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
              <input
                type="text"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search agent ID or metadata KV..."
                className="w-full rounded-lg border border-slate-800 bg-slate-950 py-1.5 pl-8 pr-3 font-mono text-xs text-slate-200 placeholder-slate-500 outline-none focus:border-sky-500/60"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                aria-label="Filter by agent status"
                className="rounded-md border border-slate-800 bg-slate-950 px-2 py-1 text-xs text-slate-200 outline-none focus:border-sky-500/60"
              >
                <option value="">Status: All</option>
                <option value="active">Active</option>
                <option value="suspended">Suspended</option>
                <option value="expelled">Expelled</option>
              </select>

              <select
                value={minStrikes ?? ""}
                onChange={(e) =>
                  setMinStrikes(e.target.value ? Number(e.target.value) : undefined)
                }
                aria-label="Filter by minimum strikes"
                className="rounded-md border border-slate-800 bg-slate-950 px-2 py-1 text-xs text-slate-200 outline-none focus:border-sky-500/60"
              >
                <option value="">Strikes: Any</option>
                <option value="1">Strikes ≥ 1</option>
                <option value="2">Strikes ≥ 2</option>
                <option value="3">Strikes ≥ 3</option>
              </select>

              {!isVirtual && (
                <select
                  value={membershipFilter}
                  onChange={(e) =>
                    setMembershipFilter(
                      e.target.value as "" | "direct" | "transitive",
                    )
                  }
                  aria-label="Filter by membership type"
                  className="rounded-md border border-slate-800 bg-slate-950 px-2 py-1 text-xs text-slate-200 outline-none focus:border-sky-500/60"
                >
                  <option value="">Membership: Direct + Transitive</option>
                  <option value="direct">Direct (MemberOf) only</option>
                  <option value="transitive">Transitive (SubGroupOf) only</option>
                </select>
              )}
            </div>
          </div>

          {/* Virtualized Agent List */}
          <div ref={listParentRef} className="min-h-0 flex-1 overflow-y-auto px-3 py-2">
            {agentsQ.isLoading ? (
              <div className="flex items-center justify-center gap-2 py-12 text-xs text-slate-400">
                <Loader2 className="h-4 w-4 animate-spin text-sky-400" />
                Loading roster...
              </div>
            ) : agentsQ.isError ? (
              <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
                {agentsQ.error instanceof Error
                  ? agentsQ.error.message
                  : "Failed to load agents"}
              </div>
            ) : flatAgents.length === 0 ? (
              <div className="py-12 text-center text-xs text-slate-500">
                No agents match the current filters in{" "}
                <span className="font-mono text-slate-300">{groupId}</span>.
              </div>
            ) : (
              <>
                <div
                  style={{
                    height: `${virtualizer.getTotalSize()}px`,
                    width: "100%",
                    position: "relative",
                  }}
                >
                  {virtualizer.getVirtualItems().map((vRow) => {
                    const agent = flatAgents[vRow.index];
                    if (!agent) return null;
                    const isDirect = !isVirtual && agent.direct_groups.includes(groupId);
                    return (
                      <div
                        key={agent.id}
                        style={{
                          position: "absolute",
                          top: 0,
                          left: 0,
                          width: "100%",
                          height: `${vRow.size}px`,
                          transform: `translateY(${vRow.start}px)`,
                        }}
                        className="py-0.5"
                      >
                        <button
                          type="button"
                          onClick={() => onSelectAgent(agent.id)}
                          className="group flex h-full w-full items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-900/60 px-3 text-left transition hover:border-sky-500/45 hover:bg-slate-900"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2">
                              <StatusDot status={agent.status} />
                              <span className="truncate font-mono text-xs font-medium text-slate-100 group-hover:text-sky-200">
                                {agent.id}
                              </span>
                              {!isVirtual && (
                                <span
                                  className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase ${
                                    isDirect
                                      ? "bg-sky-500/15 text-sky-300 border border-sky-500/30"
                                      : "bg-indigo-500/15 text-indigo-300 border border-indigo-500/30"
                                  }`}
                                >
                                  {isDirect ? "direct" : "transitive"}
                                </span>
                              )}
                            </div>
                            <div className="mt-0.5 flex items-center gap-2 font-mono text-[10px] text-slate-500">
                              <span>{agent.pubkey_alg}</span>
                              <span>·</span>
                              <span>
                                esc {agent.escalation_count_in_window}/
                                {agent.escalation_max_count}
                              </span>
                              {agent.effective_groups.length > 1 && (
                                <>
                                  <span>·</span>
                                  <span>{agent.effective_groups.length} groups</span>
                                </>
                              )}
                            </div>
                          </div>

                          <div className="flex shrink-0 items-center gap-2">
                            {agent.strikes > 0 && (
                              <span className="inline-flex items-center gap-0.5 rounded-full border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-200">
                                <Flame className="h-2.5 w-2.5" />
                                {agent.strikes}
                              </span>
                            )}
                            <ChevronRight className="h-3.5 w-3.5 text-slate-600 group-hover:text-sky-400" />
                          </div>
                        </button>
                      </div>
                    );
                  })}
                </div>

                {agentsQ.hasNextPage && (
                  <div className="py-3 text-center">
                    <button
                      type="button"
                      onClick={() => void agentsQ.fetchNextPage()}
                      disabled={agentsQ.isFetchingNextPage}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-50"
                    >
                      {agentsQ.isFetchingNextPage && (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      )}
                      Load more ({flatAgents.length} / {totalMatched})
                    </button>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      ) : (
        <div className="min-h-0 flex-1 space-y-5 overflow-y-auto p-5 text-xs">
          {/* Incoming AuthorityOver */}
          <section>
            <div className="mb-2 flex items-center gap-1.5 font-semibold text-slate-200">
              <ArrowDownLeft className="h-3.5 w-3.5 text-amber-400" />
              Incoming AuthorityOver ({relations.incomingAuthority.length})
            </div>
            {relations.incomingAuthority.length === 0 ? (
              <div className="rounded-lg border border-slate-800/80 bg-slate-900/40 px-3 py-2 text-slate-500">
                No direct AuthorityOver edges target this group.
              </div>
            ) : (
              <div className="space-y-1.5">
                {relations.incomingAuthority.map((edge, idx) => (
                  <button
                    key={`in-${edge.source.kind}-${edge.source.id}-${edge.scope ?? "any"}-${idx}`}
                    type="button"
                    onClick={() => {
                      if (edge.source.kind === "agent") onSelectAgent(edge.source.id);
                      else onSelectGroup(edge.source.id);
                    }}
                    className="flex w-full items-center justify-between rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2 text-left hover:border-amber-500/45 hover:bg-slate-900"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[9px] uppercase ${
                          edge.source.kind === "agent"
                            ? "bg-amber-500/20 text-amber-200"
                            : "bg-indigo-500/20 text-indigo-200"
                        }`}
                      >
                        {edge.source.kind}
                      </span>
                      <span className="truncate font-mono text-slate-200">
                        {edge.source.id}
                      </span>
                    </div>
                    <div className="flex shrink-0 items-center gap-2 font-mono">
                      <span className="text-amber-300 font-semibold">{edge.weight}×</span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                        {edge.scope ?? "any scope"}
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>

          {/* Outgoing AuthorityOver */}
          <section>
            <div className="mb-2 flex items-center gap-1.5 font-semibold text-slate-200">
              <ArrowUpRight className="h-3.5 w-3.5 text-amber-400" />
              Outgoing AuthorityOver ({relations.outgoingAuthority.length})
            </div>
            {relations.outgoingAuthority.length === 0 ? (
              <div className="rounded-lg border border-slate-800/80 bg-slate-900/40 px-3 py-2 text-slate-500">
                This group grants no outgoing AuthorityOver edges.
              </div>
            ) : (
              <div className="space-y-1.5">
                {relations.outgoingAuthority.map((edge, idx) => (
                  <button
                    key={`out-${edge.target}-${edge.scope ?? "any"}-${idx}`}
                    type="button"
                    onClick={() => onSelectGroup(edge.target)}
                    className="flex w-full items-center justify-between rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2 text-left hover:border-amber-500/45 hover:bg-slate-900"
                  >
                    <span className="truncate font-mono text-slate-200">
                      → {edge.target}
                    </span>
                    <div className="flex shrink-0 items-center gap-2 font-mono">
                      <span className="text-amber-300 font-semibold">{edge.weight}×</span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                        {edge.scope ?? "any scope"}
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>

          {/* Hierarchy (SubGroupOf) */}
          <section>
            <div className="mb-2 flex items-center gap-1.5 font-semibold text-slate-200">
              <GitBranch className="h-3.5 w-3.5 text-sky-400" />
              Hierarchy (SubGroupOf)
            </div>
            <div className="grid grid-cols-2 gap-2.5">
              <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-2.5">
                <div className="mb-1.5 text-[10px] uppercase tracking-wider text-slate-500">
                  Ancestors ({relations.isolation?.ancestors.size ?? relations.parents.length})
                </div>
                {(relations.isolation?.ancestors.size ?? 0) === 0 ? (
                  <div className="text-slate-500">Root tier</div>
                ) : (
                  <div className="flex flex-wrap gap-1">
                    {Array.from(relations.isolation!.ancestors)
                      .sort()
                      .map((p) => {
                        const isDirect = relations.parents.includes(p);
                        return (
                          <button
                            key={p}
                            type="button"
                            onClick={() => onSelectGroup(p)}
                            className="inline-flex items-center gap-1 rounded border border-indigo-500/35 bg-indigo-500/10 px-1.5 py-0.5 font-mono text-[11px] text-indigo-200 hover:bg-indigo-500/20"
                          >
                            {p}
                            {!isDirect && (
                              <span className="text-[9px] text-indigo-300/70">trans</span>
                            )}
                          </button>
                        );
                      })}
                  </div>
                )}
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-2.5">
                <div className="mb-1.5 text-[10px] uppercase tracking-wider text-slate-500">
                  Descendants ({relations.isolation?.descendants.size ?? relations.children.length})
                </div>
                {(relations.isolation?.descendants.size ?? 0) === 0 ? (
                  <div className="text-slate-500">Leaf group</div>
                ) : (
                  <div className="flex flex-wrap gap-1">
                    {Array.from(relations.isolation!.descendants)
                      .sort()
                      .map((c) => {
                        const isDirect = relations.children.includes(c);
                        return (
                          <button
                            key={c}
                            type="button"
                            onClick={() => onSelectGroup(c)}
                            className="inline-flex items-center gap-1 rounded border border-cyan-500/35 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[11px] text-cyan-200 hover:bg-cyan-500/20"
                          >
                            {c}
                            {!isDirect && (
                              <span className="text-[9px] text-cyan-300/70">trans</span>
                            )}
                          </button>
                        );
                      })}
                  </div>
                )}
              </div>
            </div>
          </section>

          {/* Isolation Firewalls */}
          {relations.isolation && (
            <section>
              <div className="mb-2 flex items-center gap-1.5 font-semibold text-slate-200">
                <ShieldBan className="h-3.5 w-3.5 text-slate-400" />
                Isolated Groups ({relations.isolation.allIsolated.size})
              </div>
              {relations.isolation.allIsolated.size === 0 ? (
                <div className="rounded-lg border border-slate-800/80 bg-slate-900/40 px-3 py-2 text-slate-500">
                  No direct or transitive IsolatedFrom constraints apply to this group.
                </div>
              ) : (
                <div className="space-y-1.5">
                  {Array.from(relations.isolation.allIsolated)
                    .sort()
                    .map((isoGid) => {
                      const isDirect = relations.isolation!.directlyIsolated.has(isoGid);
                      return (
                        <button
                          key={isoGid}
                          type="button"
                          onClick={() => onSelectGroup(isoGid)}
                          className="flex w-full items-center justify-between rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2 text-left hover:border-slate-700 hover:bg-slate-900"
                        >
                          <div className="flex items-center gap-2">
                            <ShieldBan className="h-3.5 w-3.5 text-slate-400" />
                            <span className="font-mono text-slate-200">{isoGid}</span>
                          </div>
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                            {isDirect ? "direct" : "transitive"}
                          </span>
                        </button>
                      );
                    })}
                </div>
              )}
            </section>
          )}

          {/* Group Metadata KV */}
          <section>
            <div className="mb-2 font-semibold text-slate-200">
              Metadata ({metadataEntries.length})
            </div>
            {metadataEntries.length === 0 ? (
              <div className="rounded-lg border border-slate-800/80 bg-slate-900/40 px-3 py-2 text-slate-500">
                No metadata key-value pairs attached.
              </div>
            ) : (
              <div className="overflow-hidden rounded-lg border border-slate-800">
                <table className="w-full text-left font-mono text-[11px]">
                  <tbody className="divide-y divide-slate-800/80">
                    {metadataEntries.map(([k, v]) => (
                      <tr key={k} className="bg-slate-900/40">
                        <td className="w-1/3 px-3 py-1.5 text-slate-400">{k}</td>
                        <td className="px-3 py-1.5 text-slate-200 break-all">{v}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}

function StatusDot({ status }: { status: "active" | "suspended" | "expelled" }) {
  const cls =
    status === "active"
      ? "bg-emerald-400"
      : status === "suspended"
        ? "bg-amber-400"
        : "bg-rose-500";
  return <span className={`h-2 w-2 shrink-0 rounded-full ${cls}`} title={status} />;
}
