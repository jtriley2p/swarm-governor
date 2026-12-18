import { useEffect, useMemo, useRef, useState } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { fetchAgents } from "../../api/client";
import type { AgentSummaryItem, OrgSummaryResponse } from "../../api/types";
import { ALL_ACTIVE_GROUP_ID, computeIsolationAnalysis } from "../../lib/orgTopology";
import { useGovernorStore } from "../../store/useGovernorStore";
import { FlintIcon, FlintLoader } from "../FlintIcon";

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
  const connectionEpoch = useGovernorStore((s) => s.connectionEpoch);

  const [tab, setTab] = useState<DrawerTab>("roster");
  const [searchInput, setSearchInput] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [minStrikes, setMinStrikes] = useState<number | undefined>(undefined);
  const [membershipFilter, setMembershipFilter] = useState<"" | "direct" | "transitive">("");

  const isVirtual = groupId === ALL_ACTIVE_GROUP_ID;
  const effectiveTab: DrawerTab = isVirtual ? "roster" : tab;
  const group = useMemo(
    () => (isVirtual ? null : org.groups.find((g) => g.id === groupId) ?? null),
    [org.groups, groupId, isVirtual],
  );

  useEffect(() => {
    setMembershipFilter("");
    if (isVirtual) {
      setTab("roster");
    }
  }, [groupId, isVirtual]);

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
      connectionEpoch,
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
    estimateSize: () => 72,
    overscan: 12,
  });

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
      className="flint-overlay flint-drawer-enter fixed inset-y-0 right-0 z-30 flex w-full max-w-xl flex-col border-y-0 border-r-0"
    >
      {/* Header */}
      <div className="flex items-start justify-between gap-[var(--space-3)] border-b-2 border-[var(--color-border-default)] px-[var(--component-card-padding)] py-[var(--component-card-header-padding-y)]">
        <div className="min-w-0">
          <div className="flex items-center gap-[var(--space-2)]">
            <span className="flint-badge">
              {isVirtual ? "Virtual group" : group?.kind ?? "Group"}
            </span>
          </div>
          <h2 className="flint-title mt-1 truncate font-mono text-[var(--color-text-default)]">
            {groupId}
          </h2>
        </div>

        <button
          type="button"
          onClick={onClose}
          className="flint-icon-btn"
          aria-label="Close group drawer"
        >
          <FlintIcon role="close" size={20} />
        </button>
      </div>

      {/* Rollup Stats Strip */}
      <div className="flint-sunken grid grid-cols-4 divide-x-2 divide-[var(--color-border-subtle)] border-b-2 border-[var(--color-border-default)] py-[var(--space-3)] text-center">
        <div>
          <div className="flint-heading font-mono tabular-nums text-[var(--color-status-success)]">
            {isVirtual ? org.all_active?.active ?? org.totals.active : group?.counts.active ?? 0}
          </div>
          <div className="flint-eyebrow text-[var(--color-text-subtle)]">Active</div>
        </div>
        <div>
          <div className="flint-heading font-mono tabular-nums text-[var(--color-status-warning)]">
            {isVirtual ? 0 : group?.counts.suspended ?? 0}
          </div>
          <div className="flint-eyebrow text-[var(--color-text-subtle)]">Suspended</div>
        </div>
        <div>
          <div className="flint-heading font-mono tabular-nums text-[var(--color-status-danger)]">
            {isVirtual ? 0 : group?.counts.expelled ?? 0}
          </div>
          <div className="flint-eyebrow text-[var(--color-text-subtle)]">Expelled</div>
        </div>
        <div>
          <div className="flint-heading font-mono tabular-nums text-[var(--color-text-default)]">
            {isVirtual
              ? org.all_active?.active_proposal_count ?? 0
              : group?.active_proposal_count ?? 0}
          </div>
          <div className="flint-eyebrow text-[var(--color-text-subtle)]">Proposals</div>
        </div>
      </div>

      {/* Lineage & Isolation Metadata */}
      {!isVirtual && relations.isolation && (
        <div className="border-b-2 border-[var(--color-border-default)] px-[var(--component-card-padding)] py-[var(--space-3)]">
          <dl className="grid grid-cols-3 gap-[var(--space-4)]">
            <div className="flex items-baseline justify-between gap-[var(--space-2)]">
              <dt className="flint-eyebrow text-[var(--color-text-subtle)]">Ancestors</dt>
              <dd className="flint-code text-[var(--color-text-default)]">
                {relations.isolation.ancestors.size}
              </dd>
            </div>
            <div className="flex items-baseline justify-between gap-[var(--space-2)]">
              <dt className="flint-eyebrow text-[var(--color-text-subtle)]">Descendants</dt>
              <dd className="flint-code text-[var(--color-text-default)]">
                {relations.isolation.descendants.size}
              </dd>
            </div>
            <div className="flex items-baseline justify-between gap-[var(--space-2)]">
              <dt className="flint-eyebrow text-[var(--color-text-subtle)]">Isolated</dt>
              <dd
                className="flint-code text-[var(--color-text-default)]"
                title={`${relations.isolation.directlyIsolated.size} direct, ${relations.isolation.allIsolated.size} total`}
              >
                {relations.isolation.allIsolated.size}
                {relations.isolation.directlyIsolated.size > 0 && (
                  <span className="ml-1 text-[var(--color-text-subtle)]">
                    ({relations.isolation.directlyIsolated.size} dir)
                  </span>
                )}
              </dd>
            </div>
          </dl>
        </div>
      )}

      {/* Tabs */}
      <div className="flex items-center gap-[var(--space-1)] border-b-2 border-[var(--color-border-default)] px-[var(--component-card-padding)]">
        <button
          type="button"
          data-active={effectiveTab === "roster"}
          onClick={() => setTab("roster")}
          className="flint-tab"
        >
          <span>Agent roster</span>
          <span className="flint-code text-[var(--color-text-subtle)]">{totalMatched}</span>
        </button>
        {!isVirtual && (
          <button
            type="button"
            data-active={effectiveTab === "relations"}
            onClick={() => setTab("relations")}
            className="flint-tab"
          >
            <span>Authority &amp; relations</span>
            <span className="flint-code text-[var(--color-text-subtle)]">
              {relations.incomingAuthority.length + relations.outgoingAuthority.length}
            </span>
          </button>
        )}
      </div>

      {/* Tab Body */}
      {effectiveTab === "roster" ? (
        <div key="roster" className="flint-view-enter flex min-h-0 flex-1 flex-col">
          {/* Roster Filter Controls */}
          <div className="flex flex-col gap-[var(--space-3)] border-b-2 border-[var(--color-border-default)] px-[var(--component-card-padding)] py-[var(--space-4)]">
            <div className="relative">
              <FlintIcon
                role="search"
                size={16}
                className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-[var(--color-text-subtle)]"
              />
              <input
                type="text"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search agent ID or metadata"
                className="flint-input flint-input-mono w-full !pl-9"
              />
            </div>

            <div className="flex flex-wrap items-center gap-[var(--space-2)]">
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                aria-label="Filter by agent status"
                className="flint-select"
              >
                <option value="">Status: all</option>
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
                className="flint-select"
              >
                <option value="">Strikes: any</option>
                <option value="1">Strikes ≥ 1</option>
                <option value="2">Strikes ≥ 2</option>
                <option value="3">Strikes ≥ 3</option>
              </select>

              {!isVirtual && (
                <select
                  value={membershipFilter}
                  onChange={(e) =>
                    setMembershipFilter(e.target.value as "" | "direct" | "transitive")
                  }
                  aria-label="Filter by membership type"
                  className="flint-select"
                >
                  <option value="">Membership: all</option>
                  <option value="direct">Direct only</option>
                  <option value="transitive">Transitive only</option>
                </select>
              )}
            </div>
          </div>

          {/* Virtualized Agent List */}
          <div ref={listParentRef} className="min-h-0 flex-1 overflow-y-auto">
            {agentsQ.isLoading ? (
              <div className="p-[var(--component-card-padding)]">
                <FlintLoader label="Loading roster" />
              </div>
            ) : agentsQ.isError ? (
              <div className="m-[var(--component-card-padding)] flex items-center gap-[var(--space-2)] border-2 border-[var(--color-status-danger)] bg-[var(--color-status-danger-tint)] p-[var(--space-3)]">
                <FlintIcon role="error" size={16} className="text-[var(--color-status-danger)]" />
                <span className="flint-small text-[var(--color-text-default)]">
                  {agentsQ.error instanceof Error
                    ? agentsQ.error.message
                    : "Failed to load agents."}
                </span>
              </div>
            ) : flatAgents.length === 0 ? (
              <div className="flint-small px-[var(--component-card-padding)] py-[var(--space-8)] text-[var(--color-text-subtle)]">
                No agents match in{" "}
                <span className="flint-code text-[var(--color-text-default)]">{groupId}</span>.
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
                      >
                        <button
                          type="button"
                          onClick={() => onSelectAgent(agent.id)}
                          className="group flint-row-interactive flex h-full w-full items-center justify-between gap-[var(--space-3)] border-b-2 border-[var(--color-border-default)] px-[var(--component-card-padding)] text-left focus-visible:outline-offset-[-4px]"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-[var(--space-2)]">
                              <StatusSquare status={agent.status} />
                              <span className="flint-code truncate text-[var(--color-text-default)]">
                                {agent.id}
                              </span>
                              {!isVirtual && (
                                <span
                                  className={
                                    isDirect ? "flint-badge flint-badge-bright" : "flint-badge"
                                  }
                                >
                                  {isDirect ? "Direct" : "Transitive"}
                                </span>
                              )}
                            </div>
                            <div className="flint-code mt-0.5 flex items-center gap-[var(--space-2)] text-[var(--color-text-subtle)]">
                              <span>{agent.pubkey_alg}</span>
                              <span>·</span>
                              <span>
                                esc {agent.escalation_count_in_window}/{agent.escalation_max_count}
                              </span>
                              {agent.effective_groups.length > 1 && (
                                <>
                                  <span>·</span>
                                  <span>{agent.effective_groups.length} groups</span>
                                </>
                              )}
                            </div>
                          </div>

                          <div className="flex shrink-0 items-center gap-[var(--space-2)]">
                            {agent.strikes > 0 && (
                              <span className="flint-badge flint-badge-warning">
                                {agent.strikes} str
                              </span>
                            )}
                            <FlintIcon
                              role="right"
                              size={16}
                              className="flint-chevron-shift text-[var(--color-text-subtle)]"
                            />
                          </div>
                        </button>
                      </div>
                    );
                  })}
                </div>

                {agentsQ.hasNextPage && (
                  <div className="p-[var(--space-4)] text-center">
                    <button
                      type="button"
                      onClick={() => void agentsQ.fetchNextPage()}
                      disabled={agentsQ.isFetchingNextPage}
                      className="flint-btn-secondary"
                    >
                      {agentsQ.isFetchingNextPage && <FlintLoader />}
                      Load more ({flatAgents.length} / {totalMatched})
                    </button>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      ) : (
        <div
          key="relations"
          className="flint-view-enter min-h-0 flex-1 divide-y-2 divide-[var(--color-border-default)] overflow-y-auto"
        >
          {/* Incoming AuthorityOver */}
          <section className="flex flex-col gap-[var(--space-3)] p-[var(--component-card-padding)]">
            <div className="flex items-center justify-between">
              <h3 className="flint-eyebrow text-[var(--color-text-subtle)]">
                Incoming authority
              </h3>
              <span className="flint-code text-[var(--color-text-subtle)]">
                {relations.incomingAuthority.length}
              </span>
            </div>
            {relations.incomingAuthority.length === 0 ? (
              <div className="flint-small text-[var(--color-text-subtle)]">
                No incoming authority edges.
              </div>
            ) : (
              <div className="flex flex-col gap-[var(--space-2)]">
                {relations.incomingAuthority.map((edge, idx) => (
                  <button
                    key={`in-${edge.source.kind}-${edge.source.id}-${edge.scope ?? "any"}-${idx}`}
                    type="button"
                    onClick={() => {
                      if (edge.source.kind === "agent") onSelectAgent(edge.source.id);
                      else onSelectGroup(edge.source.id);
                    }}
                    className="flint-sunken flint-row-interactive flex w-full items-center justify-between gap-[var(--space-3)] px-[var(--space-3)] py-[var(--space-2)] text-left"
                  >
                    <div className="flex min-w-0 items-center gap-[var(--space-2)]">
                      <span
                        className={
                          edge.source.kind === "agent"
                            ? "flint-badge flint-badge-warning"
                            : "flint-badge"
                        }
                      >
                        {edge.source.kind}
                      </span>
                      <span className="flint-code truncate text-[var(--color-text-default)]">
                        {edge.source.id}
                      </span>
                    </div>
                    <div className="flint-code flex shrink-0 items-center gap-[var(--space-2)]">
                      <span className="text-[var(--color-status-warning)]">{edge.weight}×</span>
                      <span className="text-[var(--color-text-subtle)]">
                        {edge.scope ?? "any"}
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>

          {/* Outgoing AuthorityOver */}
          <section className="flex flex-col gap-[var(--space-3)] p-[var(--component-card-padding)]">
            <div className="flex items-center justify-between">
              <h3 className="flint-eyebrow text-[var(--color-text-subtle)]">
                Outgoing authority
              </h3>
              <span className="flint-code text-[var(--color-text-subtle)]">
                {relations.outgoingAuthority.length}
              </span>
            </div>
            {relations.outgoingAuthority.length === 0 ? (
              <div className="flint-small text-[var(--color-text-subtle)]">
                No outgoing authority edges.
              </div>
            ) : (
              <div className="flex flex-col gap-[var(--space-2)]">
                {relations.outgoingAuthority.map((edge, idx) => (
                  <button
                    key={`out-${edge.target}-${edge.scope ?? "any"}-${idx}`}
                    type="button"
                    onClick={() => onSelectGroup(edge.target)}
                    className="flint-sunken flint-row-interactive flex w-full items-center justify-between gap-[var(--space-3)] px-[var(--space-3)] py-[var(--space-2)] text-left"
                  >
                    <span className="flint-code truncate text-[var(--color-text-default)]">
                      → {edge.target}
                    </span>
                    <div className="flint-code flex shrink-0 items-center gap-[var(--space-2)]">
                      <span className="text-[var(--color-status-warning)]">{edge.weight}×</span>
                      <span className="text-[var(--color-text-subtle)]">
                        {edge.scope ?? "any"}
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>

          {/* Membership */}
          <section className="flex flex-col gap-[var(--space-3)] p-[var(--component-card-padding)]">
            <h3 className="flint-eyebrow text-[var(--color-text-subtle)]">Membership</h3>
            <div className="grid grid-cols-2 gap-[var(--space-3)]">
              <div className="flint-sunken p-[var(--space-3)]">
                <div className="flint-eyebrow mb-[var(--space-2)] text-[var(--color-text-subtle)]">
                  Ancestors ({relations.isolation?.ancestors.size ?? relations.parents.length})
                </div>
                {(relations.isolation?.ancestors.size ?? 0) === 0 ? (
                  <div className="flint-small text-[var(--color-text-subtle)]">Root tier</div>
                ) : (
                  <div className="flex flex-wrap gap-[var(--space-1)]">
                    {Array.from(relations.isolation!.ancestors)
                      .sort()
                      .map((p) => {
                        const isDirect = relations.parents.includes(p);
                        return (
                          <button
                            key={p}
                            type="button"
                            onClick={() => onSelectGroup(p)}
                            className="flint-badge hover:border-[var(--color-border-bright)] hover:text-[var(--color-text-default)]"
                          >
                            {p}
                            {!isDirect && <span>· trans</span>}
                          </button>
                        );
                      })}
                  </div>
                )}
              </div>
              <div className="flint-sunken p-[var(--space-3)]">
                <div className="flint-eyebrow mb-[var(--space-2)] text-[var(--color-text-subtle)]">
                  Descendants ({relations.isolation?.descendants.size ?? relations.children.length})
                </div>
                {(relations.isolation?.descendants.size ?? 0) === 0 ? (
                  <div className="flint-small text-[var(--color-text-subtle)]">Leaf group</div>
                ) : (
                  <div className="flex flex-wrap gap-[var(--space-1)]">
                    {Array.from(relations.isolation!.descendants)
                      .sort()
                      .map((c) => {
                        const isDirect = relations.children.includes(c);
                        return (
                          <button
                            key={c}
                            type="button"
                            onClick={() => onSelectGroup(c)}
                            className="flint-badge hover:border-[var(--color-border-bright)] hover:text-[var(--color-text-default)]"
                          >
                            {c}
                            {!isDirect && <span>· trans</span>}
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
            <section className="flex flex-col gap-[var(--space-3)] p-[var(--component-card-padding)]">
              <div className="flex items-center justify-between">
                <h3 className="flint-eyebrow text-[var(--color-text-subtle)]">
                  Isolated groups
                </h3>
                <span className="flint-code text-[var(--color-text-subtle)]">
                  {relations.isolation.allIsolated.size}
                </span>
              </div>
              {relations.isolation.allIsolated.size === 0 ? (
                <div className="flint-small text-[var(--color-text-subtle)]">
                  No isolation constraints.
                </div>
              ) : (
                <div className="flex flex-col gap-[var(--space-2)]">
                  {Array.from(relations.isolation.allIsolated)
                    .sort()
                    .map((isoGid) => {
                      const isDirect = relations.isolation!.directlyIsolated.has(isoGid);
                      return (
                        <button
                          key={isoGid}
                          type="button"
                          onClick={() => onSelectGroup(isoGid)}
                          className="flint-sunken flint-row-interactive flex w-full items-center justify-between px-[var(--space-3)] py-[var(--space-2)] text-left"
                        >
                          <span className="flint-code text-[var(--color-text-default)]">
                            {isoGid}
                          </span>
                          <span
                            className={
                              isDirect ? "flint-badge flint-badge-danger" : "flint-badge"
                            }
                          >
                            {isDirect ? "Direct" : "Transitive"}
                          </span>
                        </button>
                      );
                    })}
                </div>
              )}
            </section>
          )}

          {/* Group Metadata KV */}
          <section className="flex flex-col gap-[var(--space-3)] p-[var(--component-card-padding)]">
            <div className="flex items-center justify-between">
              <h3 className="flint-eyebrow text-[var(--color-text-subtle)]">Metadata</h3>
              <span className="flint-code text-[var(--color-text-subtle)]">
                {metadataEntries.length}
              </span>
            </div>
            {metadataEntries.length === 0 ? (
              <div className="flint-small text-[var(--color-text-subtle)]">No metadata.</div>
            ) : (
              <table className="flint-sunken w-full text-left">
                <tbody className="divide-y-2 divide-[var(--color-border-subtle)]">
                  {metadataEntries.map(([k, v]) => (
                    <tr key={k}>
                      <td className="flint-code w-1/3 px-[var(--space-3)] py-[var(--space-2)] text-[var(--color-text-subtle)]">
                        {k}
                      </td>
                      <td className="flint-code break-all px-[var(--space-3)] py-[var(--space-2)] text-[var(--color-text-default)]">
                        {v}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </div>
      )}
    </div>
  );
}

function StatusSquare({ status }: { status: "active" | "suspended" | "expelled" }) {
  const cls =
    status === "active"
      ? "bg-[var(--color-status-success)]"
      : status === "suspended"
        ? "bg-[var(--color-status-warning)]"
        : "bg-[var(--color-status-danger)]";
  return <span className={`inline-block h-2 w-2 shrink-0 ${cls}`} title={status} />;
}
