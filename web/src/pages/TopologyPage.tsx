import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowDownUp,
  ArrowLeftRight,
  Eye,
  EyeOff,
  GitBranch,
  Globe,
  Loader2,
  Maximize2,
  Orbit,
  RotateCcw,
  Search,
  ShieldBan,
  Zap,
} from "lucide-react";
import { fetchOrgSummary } from "../api/client";
import type { GroupKind, OrgSummaryResponse } from "../api/types";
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
  collectAvailableScopes,
  computeIsolationAnalysis,
  computeOrgDagLayout,
  consolidateGroupAuthorityEdges,
  createLiveForceSimulation,
  filterAuthorityEdges,
  type LiveForceSimulation,
} from "../lib/orgTopology";
import { useGovernorStore } from "../store/useGovernorStore";

const MINIMAP_COLORS: Record<GroupKind | "virtual", string> = {
  council: "#6366f1",
  pod: "#0ea5e9",
  role: "#f59e0b",
  jury_pool: "#10b981",
  virtual: "#06b6d4",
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

  const availableScopes = useMemo(() => collectAvailableScopes(org), [org]);

  const actionsByScope = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const act of org?.actions ?? []) {
      const key = act.scope?.trim() || "__unscoped__";
      const list = map.get(key);
      if (list) list.push(act.action_type);
      else map.set(key, [act.action_type]);
    }
    return map;
  }, [org?.actions]);

  const filteredAuthority = useMemo(
    () => (org ? filterAuthorityEdges(org.authority_over, topology.authorityScopeFilter) : []),
    [org, topology.authorityScopeFilter],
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

  // Structural layout key: live count/proposal updates never re-trigger layout or reset drags.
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
      topology.layoutMode === "force"
        ? org.authority_over
            .filter((e) => e.source.kind === "group")
            .map((e) => `${e.source.id}->${e.target}`)
            .sort()
            .join(",")
        : "";
    const iso =
      topology.layoutMode === "force"
        ? org.isolated_from
            .map(([a, b]) => `${a}<>${b}`)
            .sort()
            .join(",")
        : "";
    return `${layoutNonce}|${topology.layoutMode}|${topology.showAllActiveNode ? "1" : "0"}|${gIds}|${sg}|${auth}|${iso}`;
  }, [org, topology.layoutMode, topology.showAllActiveNode, layoutNonce]);

  useEffect(() => {
    if (!org) return;
    let cancelled = false;
    hasDraggedRef.current = false;
    setHasDraggedNodes(false);

    // Tear down any previous live force simulation.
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
    // Intentionally depend on structuralKey so live stat ticks keep nodes anchored in place.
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
        minimapColor: MINIMAP_COLORS[group.kind] ?? "#64748b",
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
          stroke: inLineage ? "#38bdf8" : "#64748b",
          strokeWidth: inLineage ? 2.4 : 1.75,
          opacity: dimmed ? 0.14 : mutedByAuthority ? 0.24 : inLineage ? 0.96 : 0.78,
          markerEndId: inLineage ? "gv-arrow-hierarchy-hi" : "gv-arrow-hierarchy",
          layeredDirection: layeredDir,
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
          stroke: "#f59e0b",
          strokeWidth: 2,
          strokeDasharray: hasExactScope ? undefined : "5 3",
          opacity: dimmed ? 0.16 : hasExactScope ? 0.92 : 0.72,
          markerEndId: "gv-arrow-authority",
          bowPx: item.hasReverse ? 54 : item.overlapsSubGroup ? 44 : 0,
          labelOpacity: dimmed ? 0.2 : 1,
          label: (
            <div className="flex flex-col items-center gap-0.5">
              {item.edges.slice(0, 3).map((e, idx) => (
                <span
                  key={`${e.scope ?? "any"}-${e.weight}-${idx}`}
                  className={`whitespace-nowrap rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-semibold shadow-sm ${
                    e.matchKind === "global_fallback"
                      ? "border-amber-500/35 bg-slate-950/95 text-amber-200/85"
                      : "border-amber-400/55 bg-slate-950/95 text-amber-200"
                  }`}
                >
                  {e.weight}×{" "}
                  <span className="font-normal text-amber-300/75">
                    {e.scope ? `· ${e.scope}` : "· any"}
                  </span>
                </span>
              ))}
              {item.edges.length > 3 && (
                <span className="rounded bg-slate-950/95 px-1.5 py-0.5 font-mono text-[9px] text-amber-300">
                  +{item.edges.length - 3} more
                </span>
              )}
            </div>
          ),
        });
      }
    }

    // 3. Isolation (`IsolatedFrom`) red dashed firewall edges.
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
          stroke: implicated ? "#fb7185" : "#f43f5e",
          strokeWidth: implicated ? 2.6 : 1.9,
          strokeDasharray: "6 4",
          opacity: dimmed ? 0.14 : implicated ? 0.98 : 0.72,
          bowPx: -34,
          labelOpacity: dimmed ? 0.15 : 1,
          label:
            showLabelsByDefault || implicated ? (
              <span
                className={`whitespace-nowrap rounded-full border px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wider shadow-sm ${
                  implicated
                    ? "border-rose-400/70 bg-rose-950/95 text-rose-200"
                    : "border-rose-500/40 bg-slate-950/95 text-rose-300/90"
                }`}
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
    <div className="space-y-3">
      {/* Control Toolbar */}
      <div
        data-topology-toolbar="true"
        className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-slate-800 bg-slate-900/75 px-3.5 py-2.5"
      >
        {/* Left: Edge Layers & Scope Filter */}
        <div className="flex flex-wrap items-center gap-2">
          {/* Hierarchy Layer Toggle */}
          <div className="flex items-center overflow-hidden rounded-lg border border-slate-800 bg-slate-950/70">
            <button
              type="button"
              onClick={() =>
                setTopologyState({ showHierarchyLayer: !topology.showHierarchyLayer })
              }
              className={`flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium transition ${
                topology.showHierarchyLayer
                  ? "bg-slate-800 text-slate-100"
                  : "text-slate-400 hover:text-slate-200"
              }`}
              title="Toggle SubGroupOf hierarchy edges"
            >
              <GitBranch className="h-3.5 w-3.5 text-sky-400" />
              Hierarchy
            </button>
            {topology.showHierarchyLayer && topology.showAuthorityLayer && (
              <button
                type="button"
                onClick={() =>
                  setTopologyState({
                    muteHierarchyOnAuthority: !topology.muteHierarchyOnAuthority,
                  })
                }
                className={`flex items-center gap-1 border-l border-slate-800 px-2 py-1.5 text-[11px] transition ${
                  topology.muteHierarchyOnAuthority
                    ? "bg-amber-500/15 text-amber-200"
                    : "text-slate-400 hover:text-slate-200"
                }`}
                title="Dim SubGroupOf edges while inspecting AuthorityOver weights"
              >
                {topology.muteHierarchyOnAuthority ? (
                  <EyeOff className="h-3 w-3" />
                ) : (
                  <Eye className="h-3 w-3" />
                )}
                Mute
              </button>
            )}
          </div>

          {/* Authority Layer + Action Scope Dropdown */}
          <div className="flex items-center overflow-hidden rounded-lg border border-slate-800 bg-slate-950/70">
            <button
              type="button"
              onClick={() =>
                setTopologyState({ showAuthorityLayer: !topology.showAuthorityLayer })
              }
              className={`flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium transition ${
                topology.showAuthorityLayer
                  ? "bg-amber-500/15 text-amber-200"
                  : "text-slate-400 hover:text-slate-200"
              }`}
              title="Toggle AuthorityOver edges and Agent -> Group override badges"
            >
              <Zap className="h-3.5 w-3.5 text-amber-400" />
              Authority
              <span className="font-mono text-[10px] opacity-75">
                ({filteredAuthority.length})
              </span>
            </button>
            {topology.showAuthorityLayer && (
              <select
                value={topology.authorityScopeFilter}
                onChange={(e) => setTopologyState({ authorityScopeFilter: e.target.value })}
                aria-label="Filter AuthorityOver edges by action scope"
                className="border-l border-slate-800 bg-slate-950 px-2.5 py-1.5 font-mono text-[11px] text-amber-200 outline-none hover:bg-slate-900"
              >
                <option value="__all__">scope: all</option>
                <option value="__unscoped__">scope: unscoped (global)</option>
                {availableScopes.map((sc) => {
                  const acts = actionsByScope.get(sc) ?? [];
                  return (
                    <option key={sc} value={sc}>
                      scope: {sc}
                      {acts.length > 0 ? ` (${acts.join(", ")})` : ""}
                    </option>
                  );
                })}
              </select>
            )}
          </div>

          {/* Isolation Layer Toggle */}
          <button
            type="button"
            onClick={() =>
              setTopologyState({ showIsolationLayer: !topology.showIsolationLayer })
            }
            className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
              topology.showIsolationLayer
                ? "border-rose-500/40 bg-rose-500/15 text-rose-200"
                : "border-slate-800 bg-slate-950/70 text-slate-400 hover:text-slate-200"
            }`}
            title="Toggle IsolatedFrom firewall edges"
          >
            <ShieldBan className="h-3.5 w-3.5 text-rose-400" />
            Isolation
            <span className="font-mono text-[10px] opacity-75">
              ({org?.isolated_from.length ?? 0})
            </span>
          </button>

          {/* Virtual all_active Badge Toggle */}
          <button
            type="button"
            onClick={() =>
              setTopologyState({ showAllActiveNode: !topology.showAllActiveNode })
            }
            className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
              topology.showAllActiveNode
                ? "border-cyan-500/40 bg-cyan-500/10 text-cyan-200"
                : "border-slate-800 bg-slate-950/70 text-slate-400 hover:text-slate-200"
            }`}
            title="Show/hide the virtual all_active group card"
          >
            <Globe className="h-3.5 w-3.5 text-cyan-400" />
            all_active
          </button>
        </div>

        {/* Right: Quick Group Jump + Layout Mode + Reset + Fit */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              value={groupJumpQuery}
              onFocus={() => setJumpDropdownOpen(true)}
              onBlur={() => setTimeout(() => setJumpDropdownOpen(false), 160)}
              onChange={(e) => {
                setGroupJumpQuery(e.target.value);
                setJumpDropdownOpen(true);
              }}
              placeholder="Jump to group..."
              className="w-44 rounded-lg border border-slate-800 bg-slate-950 py-1.5 pl-8 pr-2.5 font-mono text-xs text-slate-200 placeholder-slate-500 outline-none focus:border-sky-500/60"
            />
            {jumpDropdownOpen && matchingJumpGroups.length > 0 && (
              <div className="absolute right-0 z-30 mt-1 max-h-64 w-64 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950 p-1 shadow-xl">
                {matchingJumpGroups.map((g) => (
                  <button
                    key={g.id}
                    type="button"
                    onMouseDown={(e) => {
                      e.preventDefault();
                      handleFocusGroupOnCanvas(g.id);
                    }}
                    className="flex w-full items-center justify-between rounded-md px-2.5 py-1.5 text-left text-xs hover:bg-slate-800"
                  >
                    <span className="truncate font-mono text-slate-200">{g.id}</span>
                    <span className="ml-2 shrink-0 rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                      {g.kind} · {g.active}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Layout Mode Toggle (Force / Layered TB / Layered LR) */}
          <div className="flex items-center overflow-hidden rounded-lg border border-slate-800 bg-slate-950/70">
            <button
              type="button"
              onClick={() => setTopologyState({ layoutMode: "force" })}
              className={`flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium ${
                topology.layoutMode === "force"
                  ? "bg-sky-500/20 text-sky-200"
                  : "text-slate-400 hover:text-slate-200"
              }`}
              title="Interactive semantic force-directed layout (live physics on drag)"
            >
              <Orbit className="h-3.5 w-3.5" />
              Force
            </button>
            <button
              type="button"
              onClick={() => setTopologyState({ layoutMode: "TB" })}
              className={`flex items-center gap-1 border-l border-slate-800 px-2.5 py-1.5 text-xs font-medium ${
                topology.layoutMode === "TB"
                  ? "bg-slate-800 text-slate-100"
                  : "text-slate-400 hover:text-slate-200"
              }`}
              title="Top-Down layered ELK layout"
            >
              <ArrowDownUp className="h-3.5 w-3.5" />
              TB
            </button>
            <button
              type="button"
              onClick={() => setTopologyState({ layoutMode: "LR" })}
              className={`flex items-center gap-1 border-l border-slate-800 px-2.5 py-1.5 text-xs font-medium ${
                topology.layoutMode === "LR"
                  ? "bg-slate-800 text-slate-100"
                  : "text-slate-400 hover:text-slate-200"
              }`}
              title="Left-to-Right layered ELK layout"
            >
              <ArrowLeftRight className="h-3.5 w-3.5" />
              LR
            </button>
          </div>

          {hasDraggedNodes && (
            <button
              type="button"
              onClick={() => setLayoutNonce((n) => n + 1)}
              className="flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800 hover:text-slate-100"
              title="Reset dragged positions and re-run layout"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset
            </button>
          )}

          <button
            type="button"
            onClick={() => viewportRef.current?.fitToContent(240)}
            className="flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800 hover:text-slate-100"
            title="Fit graph to viewport"
          >
            <Maximize2 className="h-3.5 w-3.5" />
            Fit
          </button>
        </div>
      </div>

      {/* Main Graph Canvas */}
      <div className="relative h-[calc(100vh-210px)] min-h-[540px] w-full overflow-hidden rounded-xl border border-slate-800 bg-slate-950">
        {orgQ.isLoading ? (
          <div className="flex h-full items-center justify-center gap-2 text-sm text-slate-400">
            <Loader2 className="h-5 w-5 animate-spin text-sky-400" />
            Loading OrgGraph summary...
          </div>
        ) : orgQ.isError ? (
          <div className="flex h-full flex-col items-center justify-center gap-2 px-6 text-center">
            <AlertTriangle className="h-6 w-6 text-rose-400" />
            <div className="text-sm font-medium text-slate-200">
              Unable to load OrgGraph summary
            </div>
            <div className="max-w-md font-mono text-xs text-slate-400">
              {orgQ.error instanceof Error ? orgQ.error.message : "Request failed"}
            </div>
          </div>
        ) : org && org.groups.length === 0 && !topology.showAllActiveNode ? (
          <div className="flex h-full flex-col items-center justify-center gap-2 text-sm text-slate-400">
            No concrete groups defined in OrgGraph.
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
              <div className="pointer-events-none absolute right-3 top-3 z-20 flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-950/90 px-2.5 py-1 text-[11px] text-slate-300">
                <Loader2 className="h-3.5 w-3.5 animate-spin text-sky-400" />
                ELK layout...
              </div>
            )}

            {/* Floating Legend & Agent Override Summary */}
            {org && (
              <div
                data-graph-control="legend"
                className="pointer-events-none absolute bottom-3 left-14 z-20 flex flex-wrap items-center gap-2"
              >
                <div className="pointer-events-auto flex flex-wrap items-center gap-3 rounded-lg border border-slate-800/90 bg-slate-950/90 px-3 py-1.5 text-[11px] text-slate-300">
                  <span className="flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-indigo-500" />
                    Council
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-sky-500" />
                    Pod
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-amber-500" />
                    Role
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-emerald-500" />
                    JuryPool
                  </span>
                  <span className="h-3 w-px bg-slate-800" />
                  <span className="font-mono text-[10px] text-slate-400">
                    {org.totals.groups} groups · {org.totals.active}/{org.totals.agents} active
                  </span>
                </div>

                {topology.showAuthorityLayer && totalAgentOverrides > 0 && (
                  <div className="pointer-events-auto flex items-center gap-1.5 rounded-lg border border-amber-500/35 bg-slate-950/90 px-2.5 py-1.5 text-[11px] text-amber-200">
                    <Zap className="h-3.5 w-3.5 text-amber-400" />
                    <span className="font-mono">
                      {totalAgentOverrides} Agent→Group override
                      {totalAgentOverrides === 1 ? "" : "s"}
                    </span>
                    <span className="text-slate-400">
                      across {agentOverridesByTarget.size} target
                      {agentOverridesByTarget.size === 1 ? "" : "s"}
                    </span>
                  </div>
                )}
              </div>
            )}
          </GraphViewport>
        )}
      </div>

      {/* Drill-Down Drawers (No Canvas Explosion) */}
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
