import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { fetchOrgSummary } from "../api/client";
import type { GroupKind, OrgSummaryResponse } from "../api/types";
import { FlintIcon, FlintLoader } from "../components/FlintIcon";
import {
  GraphViewport,
  type GraphViewportEdge,
  type GraphViewportHandle,
  type GraphViewportNode,
} from "../components/graph/GraphViewport";
import { AgentInspectorDrawer } from "../components/topology/AgentInspectorDrawer";
import { GroupDrawer } from "../components/topology/GroupDrawer";
import { OrgGroupCard, type FocusRole } from "../components/topology/OrgGroupNode";
import {
  ALL_ACTIVE_GROUP_ID,
  ALL_ACTIVE_NODE_HEIGHT,
  ALL_ACTIVE_NODE_WIDTH,
  GROUP_NODE_HEIGHT,
  GROUP_NODE_WIDTH,
  aggregateAgentOverrides,
  canonicalPairKey,
  computeIsolationAnalysis,
  computeOrgDagLayout,
  consolidateGroupAuthorityEdges,
  createLiveForceSimulation,
  filterAuthorityEdges,
  type LayoutFocusEdge,
  type LiveForceSimulation,
} from "../lib/orgTopology";
import { useGovernorStore } from "../store/useGovernorStore";

const MINIMAP_COLORS: Record<GroupKind | "virtual", string> = {
  council: "var(--color-chart-1)",
  pod: "var(--color-chart-2)",
  role: "var(--color-chart-3)",
  jury_pool: "var(--color-chart-4)",
  virtual: "var(--color-border-strong)",
};

export function TopologyPage() {
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);
  const topology = useGovernorStore((s) => s.topology);
  const setTopologyState = useGovernorStore((s) => s.setTopologyState);
  const selectedGroupId = useGovernorStore((s) => s.selectedGroupId);
  const setSelectedGroupId = useGovernorStore((s) => s.setSelectedGroupId);
  const selectedAgentId = useGovernorStore((s) => s.selectedAgentId);
  const setSelectedAgentId = useGovernorStore((s) => s.setSelectedAgentId);

  const viewportRef = useRef<GraphViewportHandle | null>(null);
  const forceSimRef = useRef<LiveForceSimulation | null>(null);
  const hasFitOnceRef = useRef(false);
  const hasDraggedRef = useRef(false);

  const [hasDraggedNodes, setHasDraggedNodes] = useState(false);
  const [layoutNonce, setLayoutNonce] = useState(0);
  const [layoutBusy, setLayoutBusy] = useState(false);
  const [groupJumpQuery, setGroupJumpQuery] = useState("");
  const [jumpDropdownOpen, setJumpDropdownOpen] = useState(false);

  const cfg = { baseUrl: adminBaseUrl, token: adminToken };

  const orgQ = useQuery({
    queryKey: ["orgSummary", adminBaseUrl, adminToken],
    queryFn: ({ signal }) => fetchOrgSummary(cfg, signal),
    retry: false,
  });

  const org: OrgSummaryResponse | undefined = orgQ.data;

  const filteredAuthority = useMemo(
    () => (org ? filterAuthorityEdges(org.authority_over, "__all__") : []),
    [org],
  );

  const agentOverridesByTarget = useMemo(
    () => aggregateAgentOverrides(filteredAuthority),
    [filteredAuthority],
  );

  const totalAgentOverrides = useMemo(() => {
    let total = 0;
    for (const entry of agentOverridesByTarget.values()) total += entry.count;
    return total;
  }, [agentOverridesByTarget]);

  const consolidatedGroupAuth = useMemo(
    () =>
      org ? consolidateGroupAuthorityEdges(filteredAuthority, org.sub_group_of) : [],
    [org, filteredAuthority],
  );

  const concreteGroupIds = useMemo(
    () => (org ? org.groups.map((g) => g.id) : []),
    [org],
  );

  const focusTargetGroup =
    selectedGroupId &&
    selectedGroupId !== ALL_ACTIVE_GROUP_ID &&
    concreteGroupIds.includes(selectedGroupId)
      ? selectedGroupId
      : null;

  const isolationAnalysis = useMemo(() => {
    if (!org || !focusTargetGroup) return null;
    return computeIsolationAnalysis(
      focusTargetGroup,
      concreteGroupIds,
      org.sub_group_of,
      org.isolated_from,
    );
  }, [org, focusTargetGroup, concreteGroupIds]);

  const structuralKey = useMemo(() => {
    if (!org) return "";
    const gIds = org.groups
      .map((g) => g.id)
      .sort()
      .join(",");
    const sg = org.sub_group_of
      .map((e) => `${e.child}->${e.parent}`)
      .sort()
      .join(",");
    const auth =
      topology.layoutMode === "force" || topology.layoutFocusEdge === "authority"
        ? org.authority_over
            .filter((e) => e.source.kind === "group")
            .map((e) => `${e.source.id}->${e.target}`)
            .sort()
            .join(",")
        : "";
    const iso =
      topology.layoutMode === "force" || topology.layoutFocusEdge === "isolation"
        ? org.isolated_from
            .map(([a, b]) => `${a}<>${b}`)
            .sort()
            .join(",")
        : "";
    return `${layoutNonce}|${topology.layoutMode}|${topology.layoutFocusEdge}|${topology.showAllActiveNode ? "1" : "0"}|${gIds}|${sg}|${auth}|${iso}`;
  }, [org, topology.layoutMode, topology.layoutFocusEdge, topology.showAllActiveNode, layoutNonce]);

  useEffect(() => {
    if (!org) return;
    let cancelled = false;
    hasDraggedRef.current = false;
    setHasDraggedNodes(false);

    forceSimRef.current?.stop();
    forceSimRef.current = null;

    const animateMs = hasFitOnceRef.current ? 240 : 0;

    if (topology.layoutMode === "force") {
      const sim = createLiveForceSimulation(
        org.groups,
        org.sub_group_of,
        org.authority_over,
        org.isolated_from,
        topology.showAllActiveNode,
        topology.layoutFocusEdge,
      );
      forceSimRef.current = sim;
      viewportRef.current?.setPositions(sim.getPositions(), animateMs);
      setLayoutBusy(false);

      const unsub = sim.onTick((pos) => {
        viewportRef.current?.setPositions(pos, 0);
      });

      requestAnimationFrame(() => {
        if (!cancelled) {
          viewportRef.current?.fitToContent(hasFitOnceRef.current ? 260 : 0);
          hasFitOnceRef.current = true;
        }
      });

      return () => {
        cancelled = true;
        unsub();
        sim.stop();
        if (forceSimRef.current === sim) forceSimRef.current = null;
      };
    }

    setLayoutBusy(true);
    void computeOrgDagLayout(
      org.groups,
      org.sub_group_of,
      topology.layoutMode,
      topology.showAllActiveNode,
      {
        focusEdge: topology.layoutFocusEdge,
        authorityOver: org.authority_over,
        isolatedFrom: org.isolated_from,
      },
    )
      .then((nextPositions) => {
        if (cancelled) return;
        viewportRef.current?.setPositions(nextPositions, animateMs);
        setLayoutBusy(false);
        requestAnimationFrame(() => {
          if (!cancelled) {
            viewportRef.current?.fitToContent(hasFitOnceRef.current ? 260 : 0);
            hasFitOnceRef.current = true;
          }
        });
      })
      .catch(() => {
        if (!cancelled) setLayoutBusy(false);
      });

    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [structuralKey]);

  const viewportNodes: GraphViewportNode[] = useMemo(() => {
    if (!org) return [];
    const list: GraphViewportNode[] = [];

    if (topology.showAllActiveNode) {
      list.push({
        id: ALL_ACTIVE_GROUP_ID,
        width: ALL_ACTIVE_NODE_WIDTH,
        height: ALL_ACTIVE_NODE_HEIGHT,
        minimapColor: MINIMAP_COLORS.virtual,
        content: (
          <OrgGroupCard
            group={null}
            isVirtualAllActive
            allActiveCount={org.all_active?.active ?? org.totals.active}
            allActiveProposals={org.all_active?.active_proposal_count ?? 0}
            selected={selectedGroupId === ALL_ACTIVE_GROUP_ID}
            focusRole={isolationAnalysis ? "dimmed" : "none"}
            showAuthorityLayer={topology.showAuthorityLayer}
            agentOverrides={null}
          />
        ),
      });
    }

    for (const group of org.groups) {
      let focusRole: FocusRole = "none";
      if (isolationAnalysis) {
        if (group.id === isolationAnalysis.selectedGroupId) focusRole = "selected";
        else if (isolationAnalysis.ancestors.has(group.id)) focusRole = "ancestor";
        else if (isolationAnalysis.descendants.has(group.id)) focusRole = "descendant";
        else if (isolationAnalysis.directlyIsolated.has(group.id)) focusRole = "direct_isolated";
        else if (isolationAnalysis.transitivelyIsolated.has(group.id))
          focusRole = "transitive_isolated";
        else focusRole = "dimmed";
      }

      list.push({
        id: group.id,
        width: GROUP_NODE_WIDTH,
        height: GROUP_NODE_HEIGHT,
        minimapColor: MINIMAP_COLORS[group.kind] ?? "var(--color-border-strong)",
        content: (
          <OrgGroupCard
            group={group}
            selected={selectedGroupId === group.id}
            focusRole={focusRole}
            showAuthorityLayer={topology.showAuthorityLayer}
            agentOverrides={agentOverridesByTarget.get(group.id) ?? null}
          />
        ),
      });
    }

    return list;
  }, [
    org,
    topology.showAllActiveNode,
    topology.showAuthorityLayer,
    selectedGroupId,
    isolationAnalysis,
    agentOverridesByTarget,
  ]);

  const viewportEdges: GraphViewportEdge[] = useMemo(() => {
    if (!org) return [];
    const list: GraphViewportEdge[] = [];
    const groupSet = new Set(concreteGroupIds);
    const layeredDir = topology.layoutMode === "force" ? null : topology.layoutMode;
    const hierarchyLayeredDir =
      topology.layoutFocusEdge === "hierarchy" ? layeredDir : null;
    const authorityLayeredDir =
      topology.layoutFocusEdge === "authority" ? layeredDir : null;

    // 1. Hierarchy (`SubGroupOf`) edges: parent -> child.
    if (topology.showHierarchyLayer) {
      const mutedByAuthority =
        topology.showAuthorityLayer && topology.muteHierarchyOnAuthority;
      for (const sg of org.sub_group_of) {
        if (!groupSet.has(sg.parent) || !groupSet.has(sg.child)) continue;
        const inLineage =
          isolationAnalysis !== null &&
          isolationAnalysis.lineage.has(sg.parent) &&
          isolationAnalysis.lineage.has(sg.child);
        const dimmed = isolationAnalysis !== null && !inLineage;
        list.push({
          id: `sg:${sg.parent}->${sg.child}`,
          source: sg.parent,
          target: sg.child,
          stroke: inLineage ? "var(--color-border-bright)" : "var(--color-border-strong)",
          strokeWidth: inLineage ? 3 : 2,
          opacity: dimmed ? 0.14 : mutedByAuthority ? 0.28 : inLineage ? 1 : 0.85,
          markerEndId: inLineage ? "gv-arrow-hierarchy-hi" : "gv-arrow-hierarchy",
          layeredDirection: hierarchyLayeredDir,
        });
      }
    }

    // 2. Authority (`AuthorityOver`) Group -> Group edges.
    if (topology.showAuthorityLayer) {
      for (const item of consolidatedGroupAuth) {
        if (!groupSet.has(item.source) || !groupSet.has(item.target)) continue;
        const dimmed =
          isolationAnalysis !== null &&
          !isolationAnalysis.lineage.has(item.source) &&
          !isolationAnalysis.lineage.has(item.target);
        const hasExactScope = item.edges.some(
          (e) => e.matchKind === "exact" || e.matchKind === "all",
        );

        list.push({
          id: item.id,
          source: item.source,
          target: item.target,
          stroke: "var(--color-chart-2)",
          strokeWidth: 2,
          strokeDasharray: hasExactScope ? undefined : "4 4",
          opacity: dimmed ? 0.16 : hasExactScope ? 0.96 : 0.78,
          markerEndId: "gv-arrow-authority",
          layeredDirection:
            authorityLayeredDir && !item.hasReverse ? authorityLayeredDir : null,
          bowPx: item.hasReverse
            ? 54
            : !authorityLayeredDir && item.overlapsSubGroup
              ? 44
              : 0,
          labelOpacity: dimmed ? 0.2 : 1,
          label: (
            <div className="flex flex-col items-center gap-1">
              {item.edges.slice(0, 3).map((e, idx) => (
                <span
                  key={`${e.scope ?? "any"}-${e.weight}-${idx}`}
                  className={`whitespace-nowrap border-2 bg-[var(--color-bg-overlay)] px-2 py-0.5 font-mono text-[11px] ${
                    e.matchKind === "global_fallback"
                      ? "border-[var(--color-border-default)] text-[var(--color-text-muted)]"
                      : "border-[var(--color-chart-2)] text-[var(--color-text-default)]"
                  }`}
                >
                  {e.weight}×{" "}
                  <span className="text-[var(--color-text-subtle)]">
                    {e.scope ? `· ${e.scope}` : "· any"}
                  </span>
                </span>
              ))}
              {item.edges.length > 3 && (
                <span className="border-2 border-[var(--color-border-default)] bg-[var(--color-bg-overlay)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--color-text-muted)]">
                  +{item.edges.length - 3}
                </span>
              )}
            </div>
          ),
        });
      }
    }

    // 3. Isolation (`IsolatedFrom`) dashed firewall edges.
    if (topology.showIsolationLayer || isolationAnalysis !== null) {
      const showLabelsByDefault = org.isolated_from.length <= 8;
      for (const [a, b] of org.isolated_from) {
        if (!groupSet.has(a) || !groupSet.has(b)) continue;
        const pairKey = canonicalPairKey(a, b);
        const implicated = isolationAnalysis?.implicatedPairKeys.has(pairKey) ?? false;
        if (!topology.showIsolationLayer && !implicated) continue;
        const dimmed = isolationAnalysis !== null && !implicated;
        list.push({
          id: `iso:${a}<->${b}`,
          source: a,
          target: b,
          stroke: "var(--color-status-danger)",
          strokeWidth: implicated ? 3 : 2,
          strokeDasharray: "6 6",
          opacity: dimmed ? 0.14 : implicated ? 1 : 0.78,
          bowPx: -34,
          animated: implicated,
          labelOpacity: dimmed ? 0.15 : 1,
          label:
            showLabelsByDefault || implicated ? (
              <span
                className={
                  implicated
                    ? "flint-badge flint-badge-danger"
                    : "flint-badge border-[var(--color-status-danger)] bg-[var(--color-bg-overlay)] text-[var(--color-status-danger)]"
                }
              >
                Isolated
              </span>
            ) : undefined,
        });
      }
    }

    return list;
  }, [
    org,
    concreteGroupIds,
    topology.layoutMode,
    topology.layoutFocusEdge,
    topology.showHierarchyLayer,
    topology.muteHierarchyOnAuthority,
    topology.showAuthorityLayer,
    topology.showIsolationLayer,
    consolidatedGroupAuth,
    isolationAnalysis,
  ]);

  const handleDragStart = useCallback((id: string, x: number, y: number) => {
    if (!hasDraggedRef.current) {
      hasDraggedRef.current = true;
      setHasDraggedNodes(true);
    }
    forceSimRef.current?.startDrag(id, x, y);
  }, []);

  const handleDragMove = useCallback((id: string, x: number, y: number) => {
    forceSimRef.current?.dragTo(id, x, y);
  }, []);

  const handleDragEnd = useCallback((id: string) => {
    forceSimRef.current?.endDrag(id);
  }, []);

  const handleFocusGroupOnCanvas = useCallback(
    (groupId: string) => {
      setSelectedGroupId(groupId);
      setJumpDropdownOpen(false);
      setGroupJumpQuery("");
      viewportRef.current?.focusNode(groupId, 260);
    },
    [setSelectedGroupId],
  );

  const matchingJumpGroups = useMemo(() => {
    if (!org) return [];
    const q = groupJumpQuery.trim().toLowerCase();
    const list: { id: string; kind: string; active: number }[] = org.groups.map((g) => ({
      id: g.id,
      kind: g.kind,
      active: g.counts.active,
    }));
    if (topology.showAllActiveNode) {
      list.unshift({
        id: ALL_ACTIVE_GROUP_ID,
        kind: "virtual",
        active: org.all_active?.active ?? org.totals.active,
      });
    }
    if (!q) return list.slice(0, 12);
    return list
      .filter((g) => g.id.toLowerCase().includes(q) || g.kind.toLowerCase().includes(q))
      .slice(0, 12);
  }, [org, groupJumpQuery, topology.showAllActiveNode]);

  return (
    <div className="flex flex-col gap-[var(--space-grid)]">
      {/* Control Toolbar */}
      <div
        data-topology-toolbar="true"
        className="flint-surface flex flex-wrap items-center justify-between gap-[var(--space-3)] px-[var(--component-card-padding)] py-[var(--space-3)]"
      >
        {/* Left: Edge Layers & Scope Filter */}
        <div className="flex flex-wrap items-center gap-[var(--space-2)]">
          {/* Hierarchy Layer Toggle */}
          <div className="flex items-center">
            <button
              type="button"
              onClick={() =>
                setTopologyState({ showHierarchyLayer: !topology.showHierarchyLayer })
              }
              className={`flint-btn-secondary ${
                topology.showHierarchyLayer
                  ? "!border-[var(--color-border-bright)] !bg-[var(--color-bg-active)]"
                  : "!text-[var(--color-text-muted)]"
              }`}
            >
              Membership
            </button>
            {topology.showHierarchyLayer && topology.showAuthorityLayer && (
              <button
                type="button"
                onClick={() =>
                  setTopologyState({
                    muteHierarchyOnAuthority: !topology.muteHierarchyOnAuthority,
                  })
                }
                className={`flint-btn-secondary -ml-[2px] ${
                  topology.muteHierarchyOnAuthority
                    ? "!border-[var(--color-border-bright)] !bg-[var(--color-bg-active)]"
                    : "!text-[var(--color-text-muted)]"
                }`}
              >
                {topology.muteHierarchyOnAuthority ? "Muted" : "Mute"}
              </button>
            )}
          </div>

          {/* Authority Layer Toggle */}
          <button
            type="button"
            onClick={() =>
              setTopologyState({ showAuthorityLayer: !topology.showAuthorityLayer })
            }
            className={`flint-btn-secondary ${
              topology.showAuthorityLayer
                ? "!border-[var(--color-border-bright)] !bg-[var(--color-bg-active)]"
                : "!text-[var(--color-text-muted)]"
            }`}
          >
            <span>Authority</span>
            <span className="flint-code text-[var(--color-text-subtle)]">
              {filteredAuthority.length}
            </span>
          </button>

          {/* Isolation Layer Toggle */}
          <button
            type="button"
            onClick={() =>
              setTopologyState({ showIsolationLayer: !topology.showIsolationLayer })
            }
            className={`flint-btn-secondary ${
              topology.showIsolationLayer
                ? "!border-[var(--color-status-danger)] !bg-[var(--color-status-danger-tint)] !text-[var(--color-status-danger)]"
                : "!text-[var(--color-text-muted)]"
            }`}
          >
            <span>Isolation</span>
            <span className="flint-code">{org?.isolated_from.length ?? 0}</span>
          </button>

          {/* Virtual all_active Toggle */}
          <button
            type="button"
            onClick={() =>
              setTopologyState({ showAllActiveNode: !topology.showAllActiveNode })
            }
            className={`flint-btn-secondary ${
              topology.showAllActiveNode
                ? "!border-[var(--color-border-bright)] !bg-[var(--color-bg-active)]"
                : "!text-[var(--color-text-muted)]"
            }`}
          >
            <span className="flint-code">all_active</span>
          </button>
        </div>

        {/* Right: Quick Jump + Layout Mode + Reset + Fit */}
        <div className="flex flex-wrap items-center gap-[var(--space-2)]">
          <div className="relative">
            <FlintIcon
              role="search"
              size={16}
              className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-[var(--color-text-subtle)]"
            />
            <input
              type="text"
              value={groupJumpQuery}
              onFocus={() => setJumpDropdownOpen(true)}
              onBlur={() => setTimeout(() => setJumpDropdownOpen(false), 160)}
              onChange={(e) => {
                setGroupJumpQuery(e.target.value);
                setJumpDropdownOpen(true);
              }}
              placeholder="Jump to group"
              className="flint-input flint-input-mono w-48 !pl-9"
            />
            {jumpDropdownOpen && matchingJumpGroups.length > 0 && (
              <div className="flint-overlay flint-dropdown-enter absolute right-0 z-30 mt-1 max-h-64 w-64 overflow-y-auto">
                {matchingJumpGroups.map((g) => (
                  <button
                    key={g.id}
                    type="button"
                    onMouseDown={(e) => {
                      e.preventDefault();
                      handleFocusGroupOnCanvas(g.id);
                    }}
                    className="flint-row-interactive flex h-8 w-full items-center justify-between gap-[var(--space-2)] border-b-2 border-[var(--color-border-default)] px-[var(--space-3)] text-left last:border-b-0 focus-visible:outline-offset-[-4px]"
                  >
                    <span className="flint-code truncate text-[var(--color-text-default)]">
                      {g.id}
                    </span>
                    <span className="flint-eyebrow shrink-0 text-[var(--color-text-subtle)]">
                      {g.kind} · {g.active}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Layout Focus Edge Toggle */}
          <div className="flex items-center gap-[var(--space-2)]">
            <span className="flint-eyebrow text-[var(--color-text-subtle)]">Order by</span>
            <div className="flex items-center" role="group" aria-label="Layout edge focus">
              {(
                [
                  { focus: "hierarchy", label: "Membership" },
                  { focus: "authority", label: "Authority" },
                  { focus: "isolation", label: "Isolation" },
                ] as const satisfies readonly { focus: LayoutFocusEdge; label: string }[]
              ).map(({ focus, label }, idx) => (
                <button
                  key={focus}
                  type="button"
                  onClick={() => {
                    const layerPatch =
                      focus === "hierarchy"
                        ? { showHierarchyLayer: true }
                        : focus === "authority"
                          ? { showAuthorityLayer: true }
                          : { showIsolationLayer: true };
                    setTopologyState({ layoutFocusEdge: focus, ...layerPatch });
                  }}
                  className={`flint-btn-secondary ${idx > 0 ? "-ml-[2px]" : ""} ${
                    topology.layoutFocusEdge === focus
                      ? "z-10 !border-[var(--color-border-bright)] !bg-[var(--color-bg-active)]"
                      : "!text-[var(--color-text-muted)]"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {/* Layout Mode Segmented Controls */}
          <div className="flex items-center">
            {(
              [
                { mode: "force", label: "Force" },
                { mode: "TB", label: "TB" },
                { mode: "LR", label: "LR" },
              ] as const
            ).map(({ mode, label }, idx) => (
              <button
                key={mode}
                type="button"
                onClick={() => setTopologyState({ layoutMode: mode })}
                className={`flint-btn-secondary ${idx > 0 ? "-ml-[2px]" : ""} ${
                  topology.layoutMode === mode
                    ? "z-10 !border-[var(--color-border-bright)] !bg-[var(--color-bg-active)]"
                    : "!text-[var(--color-text-muted)]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {hasDraggedNodes && (
            <button
              type="button"
              onClick={() => setLayoutNonce((n) => n + 1)}
              className="flint-btn-secondary"
            >
              Reset
            </button>
          )}

          <button
            type="button"
            onClick={() => viewportRef.current?.fitToContent(240)}
            className="flint-btn-secondary"
          >
            Fit
          </button>
        </div>
      </div>

      {/* Main Graph Canvas */}
      <div className="flint-surface relative h-[calc(100vh-232px)] min-h-[540px] w-full overflow-hidden">
        {orgQ.isLoading ? (
          <div className="flex h-full items-center justify-center bg-[var(--color-bg-sunken)]">
            <FlintLoader label="Loading org graph" />
          </div>
        ) : orgQ.isError ? (
          <div className="flex h-full flex-col items-center justify-center gap-[var(--space-2)] bg-[var(--color-bg-sunken)] px-[var(--space-6)] text-center">
            <FlintIcon role="error" size={20} className="text-[var(--color-status-danger)]" />
            <div className="flint-heading text-[var(--color-text-default)]">
              Unable to load org graph
            </div>
            <div className="flint-code max-w-md text-[var(--color-text-muted)]">
              {orgQ.error instanceof Error ? orgQ.error.message : "Request failed"}
            </div>
          </div>
        ) : org && org.groups.length === 0 && !topology.showAllActiveNode ? (
          <div className="flint-small flex h-full items-center justify-center bg-[var(--color-bg-sunken)] text-[var(--color-text-subtle)]">
            No groups defined.
          </div>
        ) : (
          <GraphViewport
            ref={viewportRef}
            nodes={viewportNodes}
            edges={viewportEdges}
            onNodeClick={(id) => setSelectedGroupId(id)}
            onPaneClick={() => setSelectedGroupId(null)}
            onDragStart={handleDragStart}
            onDragMove={handleDragMove}
            onDragEnd={handleDragEnd}
          >
            {/* Layout Busy Indicator */}
            {layoutBusy && (
              <div className="flint-overlay flint-dropdown-enter pointer-events-none absolute right-4 top-4 z-20 px-[var(--space-3)] py-[var(--space-2)]">
                <FlintLoader label="Computing layout" />
              </div>
            )}

            {/* Floating Legend */}
            {org && (
              <div
                data-graph-control="legend"
                className="pointer-events-none absolute bottom-4 left-16 z-20 flex flex-wrap items-center gap-[var(--space-2)]"
              >
                <div className="flint-overlay pointer-events-auto flex flex-wrap items-center gap-[var(--space-4)] px-[var(--space-3)] py-[var(--space-2)]">
                  <span className="flint-eyebrow flex items-center gap-1.5 text-[var(--color-text-muted)]">
                    <span
                      className="inline-block h-2 w-2"
                      style={{ backgroundColor: "var(--color-chart-1)" }}
                    />
                    Council
                  </span>
                  <span className="flint-eyebrow flex items-center gap-1.5 text-[var(--color-text-muted)]">
                    <span
                      className="inline-block h-2 w-2"
                      style={{ backgroundColor: "var(--color-chart-2)" }}
                    />
                    Pod
                  </span>
                  <span className="flint-eyebrow flex items-center gap-1.5 text-[var(--color-text-muted)]">
                    <span
                      className="inline-block h-2 w-2"
                      style={{ backgroundColor: "var(--color-chart-3)" }}
                    />
                    Role
                  </span>
                  <span className="flint-eyebrow flex items-center gap-1.5 text-[var(--color-text-muted)]">
                    <span
                      className="inline-block h-2 w-2"
                      style={{ backgroundColor: "var(--color-chart-4)" }}
                    />
                    JuryPool
                  </span>
                  <span className="h-3 w-[2px] bg-[var(--color-border-default)]" />
                  <span className="flint-code text-[var(--color-text-subtle)]">
                    {org.totals.groups} groups · {org.totals.active}/{org.totals.agents} active
                  </span>
                </div>

                {topology.showAuthorityLayer && totalAgentOverrides > 0 && (
                  <div className="flint-overlay pointer-events-auto flex items-center gap-[var(--space-2)] border-[var(--color-chart-2)] px-[var(--space-3)] py-[var(--space-2)]">
                    <span className="flint-code text-[var(--color-text-default)]">
                      {totalAgentOverrides} agent override
                      {totalAgentOverrides === 1 ? "" : "s"}
                    </span>
                    <span className="flint-code text-[var(--color-text-subtle)]">
                      / {agentOverridesByTarget.size} target
                      {agentOverridesByTarget.size === 1 ? "" : "s"}
                    </span>
                  </div>
                )}
              </div>
            )}
          </GraphViewport>
        )}
      </div>

      {/* Drill-Down Drawers */}
      {selectedGroupId && org && (
        <GroupDrawer
          org={org}
          groupId={selectedGroupId}
          hasChildDrawerOpen={selectedAgentId !== null}
          onClose={() => setSelectedGroupId(null)}
          onSelectGroup={(nextGid) => handleFocusGroupOnCanvas(nextGid)}
          onSelectAgent={(agentId) => setSelectedAgentId(agentId)}
        />
      )}

      {selectedAgentId && (
        <AgentInspectorDrawer
          agentId={selectedAgentId}
          hasParentGroupDrawer={selectedGroupId !== null}
          onClose={() => setSelectedAgentId(null)}
          onSelectGroup={(gid) => {
            setSelectedAgentId(null);
            handleFocusGroupOnCanvas(gid);
          }}
        />
      )}
    </div>
  );
}
