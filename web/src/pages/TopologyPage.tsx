import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Background,
  BackgroundVariant,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type Edge,
  type NodeTypes,
  type EdgeTypes,
} from "@xyflow/react";
import {
  AlertTriangle,
  ArrowDownUp,
  ArrowLeftRight,
  Crosshair,
  Eye,
  EyeOff,
  GitBranch,
  Globe,
  Loader2,
  Maximize2,
  Search,
  ShieldAlert,
  ShieldBan,
  Zap,
} from "lucide-react";
import { fetchOrgSummary } from "../api/client";
import type { GroupKind, OrgSummaryResponse } from "../api/types";
import { AgentInspectorDrawer } from "../components/topology/AgentInspectorDrawer";
import { GroupDrawer } from "../components/topology/GroupDrawer";
import {
  OrgGroupNode,
  type FocusRole,
  type OrgGroupFlowNode,
  type OrgGroupNodeData,
} from "../components/topology/OrgGroupNode";
import {
  AuthorityEdge,
  HierarchyEdge,
  IsolationEdge,
  type AuthorityFlowEdge,
  type HierarchyFlowEdge,
  type IsolationFlowEdge,
} from "../components/topology/TopologyEdges";
import {
  ALL_ACTIVE_GROUP_ID,
  aggregateAgentOverrides,
  canonicalPairKey,
  collectAvailableScopes,
  computeIsolationAnalysis,
  computeOrgDagLayout,
  consolidateGroupAuthorityEdges,
  filterAuthorityEdges,
  type PositionedGroupNode,
} from "../lib/orgTopology";
import { useGovernorStore } from "../store/useGovernorStore";

const NODE_TYPES: NodeTypes = {
  orgGroup: OrgGroupNode,
};

const EDGE_TYPES: EdgeTypes = {
  hierarchy: HierarchyEdge,
  authority: AuthorityEdge,
  isolation: IsolationEdge,
};

const MINIMAP_COLORS: Record<GroupKind | "virtual", string> = {
  council: "#6366f1",
  pod: "#0ea5e9",
  role: "#f59e0b",
  jury_pool: "#10b981",
  virtual: "#06b6d4",
};

export function TopologyPage() {
  return (
    <ReactFlowProvider>
      <TopologyWorkspace />
    </ReactFlowProvider>
  );
}

function TopologyWorkspace() {
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);
  const topology = useGovernorStore((s) => s.topology);
  const setTopologyState = useGovernorStore((s) => s.setTopologyState);
  const selectedGroupId = useGovernorStore((s) => s.selectedGroupId);
  const setSelectedGroupId = useGovernorStore((s) => s.setSelectedGroupId);
  const selectedAgentId = useGovernorStore((s) => s.selectedAgentId);
  const setSelectedAgentId = useGovernorStore((s) => s.setSelectedAgentId);

  const reactFlow = useReactFlow();
  const [positions, setPositions] = useState<Map<string, PositionedGroupNode>>(new Map());
  const [layoutBusy, setLayoutBusy] = useState(false);
  const [groupJumpQuery, setGroupJumpQuery] = useState("");
  const [jumpDropdownOpen, setJumpDropdownOpen] = useState(false);
  const hasFitOnceRef = useRef(false);

  const cfg = { baseUrl: adminBaseUrl, token: adminToken };

  const orgQ = useQuery({
    queryKey: ["orgSummary", adminBaseUrl, adminToken],
    queryFn: ({ signal }) => fetchOrgSummary(cfg, signal),
    retry: false,
  });

  const org: OrgSummaryResponse | undefined = orgQ.data;

  // Compute structural layout key so live count/proposal updates never re-trigger ELK layout jitter.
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
    return `${topology.layoutDirection}|${topology.showAllActiveNode ? "1" : "0"}|${gIds}|${sg}`;
  }, [org, topology.layoutDirection, topology.showAllActiveNode]);

  useEffect(() => {
    if (!org) return;
    let cancelled = false;
    setLayoutBusy(true);
    void computeOrgDagLayout(
      org.groups,
      org.sub_group_of,
      topology.layoutDirection,
      topology.showAllActiveNode,
    )
      .then((nextPositions) => {
        if (cancelled) return;
        setPositions(nextPositions);
        setLayoutBusy(false);
        requestAnimationFrame(() => {
          if (!cancelled) {
            void reactFlow.fitView({ padding: 0.18, duration: hasFitOnceRef.current ? 240 : 0 });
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
    topology.isolationFocusMode &&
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

  const isolatedCountByGroup = useMemo(() => {
    const counts = new Map<string, number>();
    for (const [a, b] of org?.isolated_from ?? []) {
      counts.set(a, (counts.get(a) ?? 0) + 1);
      counts.set(b, (counts.get(b) ?? 0) + 1);
    }
    return counts;
  }, [org?.isolated_from]);

  const flowNodes: OrgGroupFlowNode[] = useMemo(() => {
    if (!org) return [];
    const nodes: OrgGroupFlowNode[] = [];

    if (topology.showAllActiveNode) {
      const pos = positions.get(ALL_ACTIVE_GROUP_ID) ?? { x: 0, y: -150 };
      nodes.push({
        id: ALL_ACTIVE_GROUP_ID,
        type: "orgGroup",
        position: { x: pos.x, y: pos.y },
        data: {
          group: null,
          isVirtualAllActive: true,
          allActiveCount: org.all_active?.active ?? org.totals.active,
          allActiveProposals: org.all_active?.active_proposal_count ?? 0,
          direction: topology.layoutDirection,
          selected: selectedGroupId === ALL_ACTIVE_GROUP_ID,
          focusRole: isolationAnalysis ? "dimmed" : "none",
          showAuthorityLayer: topology.showAuthorityLayer,
          agentOverrides: null,
          isolatedCount: 0,
        },
      });
    }

    for (const group of org.groups) {
      const pos = positions.get(group.id) ?? { x: 0, y: 0 };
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

      nodes.push({
        id: group.id,
        type: "orgGroup",
        position: { x: pos.x, y: pos.y },
        data: {
          group,
          direction: topology.layoutDirection,
          selected: selectedGroupId === group.id,
          focusRole,
          showAuthorityLayer: topology.showAuthorityLayer,
          agentOverrides: agentOverridesByTarget.get(group.id) ?? null,
          isolatedCount: isolatedCountByGroup.get(group.id) ?? 0,
        },
      });
    }

    return nodes;
  }, [
    org,
    positions,
    topology.showAllActiveNode,
    topology.layoutDirection,
    topology.showAuthorityLayer,
    selectedGroupId,
    isolationAnalysis,
    agentOverridesByTarget,
    isolatedCountByGroup,
  ]);

  const flowEdges: Edge[] = useMemo(() => {
    if (!org) return [];
    const edges: Edge[] = [];
    const isTB = topology.layoutDirection === "TB";
    const srcHandle = isTB ? "s-bottom" : "s-right";
    const tgtHandle = isTB ? "t-top" : "t-left";
    const groupSet = new Set(concreteGroupIds);

    // 1. Hierarchy (`SubGroupOf`) edges: oriented parent -> child matching ELK flow.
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
        const edge: HierarchyFlowEdge = {
          id: `sg:${sg.parent}->${sg.child}`,
          type: "hierarchy",
          source: sg.parent,
          target: sg.child,
          sourceHandle: srcHandle,
          targetHandle: tgtHandle,
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 14,
            height: 14,
            color: inLineage ? "#38bdf8" : "#64748b",
          },
          data: {
            muted: mutedByAuthority,
            highlighted: inLineage,
            dimmed,
          },
        };
        edges.push(edge);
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
        const edge: AuthorityFlowEdge = {
          id: item.id,
          type: "authority",
          source: item.source,
          target: item.target,
          sourceHandle: isTB ? "s-right" : "s-bottom",
          targetHandle: isTB ? "t-left" : "t-top",
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 15,
            height: 15,
            color: "#f59e0b",
          },
          data: {
            edges: item.edges,
            hasReverse: item.hasReverse,
            overlapsSubGroup: item.overlapsSubGroup,
            dimmed,
          },
        };
        edges.push(edge);
      }
    }

    // 3. Isolation (`IsolatedFrom`) red dashed firewall edges.
    if (topology.showIsolationLayer || topology.isolationFocusMode) {
      const showLabelsByDefault = org.isolated_from.length <= 8;
      for (const [a, b] of org.isolated_from) {
        if (!groupSet.has(a) || !groupSet.has(b)) continue;
        const pairKey = canonicalPairKey(a, b);
        const implicated = isolationAnalysis?.implicatedPairKeys.has(pairKey) ?? false;
        const dimmed = isolationAnalysis !== null && !implicated;
        const edge: IsolationFlowEdge = {
          id: `iso:${a}<->${b}`,
          type: "isolation",
          source: a,
          target: b,
          sourceHandle: isTB ? "s-right" : "s-bottom",
          targetHandle: isTB ? "t-left" : "t-top",
          data: {
            implicated,
            dimmed,
            showLabel: showLabelsByDefault || implicated,
          },
        };
        edges.push(edge);
      }
    }

    return edges;
  }, [
    org,
    concreteGroupIds,
    topology.layoutDirection,
    topology.showHierarchyLayer,
    topology.muteHierarchyOnAuthority,
    topology.showAuthorityLayer,
    topology.showIsolationLayer,
    topology.isolationFocusMode,
    consolidatedGroupAuth,
    isolationAnalysis,
  ]);

  const handleFocusGroupOnCanvas = useCallback(
    (groupId: string) => {
      setSelectedGroupId(groupId);
      setJumpDropdownOpen(false);
      setGroupJumpQuery("");
      const pos = positions.get(groupId);
      if (pos) {
        void reactFlow.setCenter(pos.x + pos.width / 2, pos.y + pos.height / 2, {
          zoom: 1.05,
          duration: 280,
        });
      }
    },
    [positions, reactFlow, setSelectedGroupId],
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
      <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-slate-800 bg-slate-900/75 px-3.5 py-2.5">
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

          {/* Isolation Layer + Focus Mode */}
          <div className="flex items-center overflow-hidden rounded-lg border border-slate-800 bg-slate-950/70">
            <button
              type="button"
              onClick={() =>
                setTopologyState({ showIsolationLayer: !topology.showIsolationLayer })
              }
              className={`flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium transition ${
                topology.showIsolationLayer
                  ? "bg-rose-500/15 text-rose-200"
                  : "text-slate-400 hover:text-slate-200"
              }`}
              title="Toggle IsolatedFrom firewall edges"
            >
              <ShieldBan className="h-3.5 w-3.5 text-rose-400" />
              Isolation
              <span className="font-mono text-[10px] opacity-75">
                ({org?.isolated_from.length ?? 0})
              </span>
            </button>
            <button
              type="button"
              onClick={() =>
                setTopologyState({ isolationFocusMode: !topology.isolationFocusMode })
              }
              className={`flex items-center gap-1 border-l border-slate-800 px-2.5 py-1.5 text-xs font-medium transition ${
                topology.isolationFocusMode
                  ? "bg-rose-500 text-slate-950 font-semibold"
                  : "text-slate-300 hover:bg-slate-900 hover:text-rose-200"
              }`}
              title="Isolation Focus Mode: selecting any group highlights its transitive ancestors/descendants and flags every isolated group"
            >
              <Crosshair className="h-3.5 w-3.5" />
              Focus Mode
            </button>
          </div>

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

        {/* Right: Quick Group Jump + Layout Direction + Fit */}
        <div className="flex flex-wrap items-center gap-2">
          {/* Quick Group Search / Jump */}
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

          {/* Layout Direction Toggle */}
          <div className="flex items-center overflow-hidden rounded-lg border border-slate-800 bg-slate-950/70">
            <button
              type="button"
              onClick={() => setTopologyState({ layoutDirection: "TB" })}
              className={`flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium ${
                topology.layoutDirection === "TB"
                  ? "bg-slate-800 text-slate-100"
                  : "text-slate-400 hover:text-slate-200"
              }`}
              title="Top-Down layered layout"
            >
              <ArrowDownUp className="h-3.5 w-3.5" />
              TB
            </button>
            <button
              type="button"
              onClick={() => setTopologyState({ layoutDirection: "LR" })}
              className={`flex items-center gap-1 border-l border-slate-800 px-2.5 py-1.5 text-xs font-medium ${
                topology.layoutDirection === "LR"
                  ? "bg-slate-800 text-slate-100"
                  : "text-slate-400 hover:text-slate-200"
              }`}
              title="Left-to-Right layered layout"
            >
              <ArrowLeftRight className="h-3.5 w-3.5" />
              LR
            </button>
          </div>

          <button
            type="button"
            onClick={() => void reactFlow.fitView({ padding: 0.18, duration: 240 })}
            className="flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800 hover:text-slate-100"
            title="Fit DAG to viewport"
          >
            <Maximize2 className="h-3.5 w-3.5" />
            Fit
          </button>
        </div>
      </div>

      {/* Isolation Focus Contextual Banner */}
      {topology.isolationFocusMode && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-100">
          <div className="flex flex-wrap items-center gap-2">
            <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
            {isolationAnalysis ? (
              <span>
                <span className="font-semibold">Isolation Focus:</span>{" "}
                <span className="font-mono text-sky-200">{isolationAnalysis.selectedGroupId}</span>{" "}
                has{" "}
                <span className="font-mono text-indigo-200">
                  {isolationAnalysis.ancestors.size} ancestor
                  {isolationAnalysis.ancestors.size === 1 ? "" : "s"}
                </span>
                ,{" "}
                <span className="font-mono text-cyan-200">
                  {isolationAnalysis.descendants.size} descendant
                  {isolationAnalysis.descendants.size === 1 ? "" : "s"}
                </span>
                , and{" "}
                <span className="font-mono font-semibold text-rose-200">
                  {isolationAnalysis.allIsolated.size} isolated group
                  {isolationAnalysis.allIsolated.size === 1 ? "" : "s"}
                </span>{" "}
                ({isolationAnalysis.directlyIsolated.size} direct).
              </span>
            ) : (
              <span>
                <span className="font-semibold">Isolation Focus Mode active:</span> click any
                concrete group node to highlight its transitive lineage and inspect all groups
                isolated from it.
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={() => setTopologyState({ isolationFocusMode: false })}
            className="rounded border border-rose-400/40 bg-rose-950/60 px-2 py-0.5 text-[11px] text-rose-200 hover:bg-rose-900/60"
          >
            Exit Focus
          </button>
        </div>
      )}

      {/* Main DAG Canvas */}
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
          <ReactFlow
            nodes={flowNodes}
            edges={flowEdges}
            nodeTypes={NODE_TYPES}
            edgeTypes={EDGE_TYPES}
            onNodeClick={(_evt, node) => {
              setSelectedGroupId(node.id);
            }}
            onPaneClick={() => {
              if (!topology.isolationFocusMode) {
                setSelectedGroupId(null);
              }
            }}
            minZoom={0.2}
            maxZoom={2}
            nodesDraggable={false}
            nodesConnectable={false}
            proOptions={{ hideAttribution: true }}
            className="dark"
          >
            <Background
              variant={BackgroundVariant.Dots}
              gap={20}
              size={1}
              color="#1e293b"
            />
            <Controls showInteractive={false} />
            <MiniMap
              pannable
              zoomable
              nodeColor={(node) => {
                const data = node.data as OrgGroupNodeData | undefined;
                if (data?.isVirtualAllActive || !data?.group) return MINIMAP_COLORS.virtual;
                return MINIMAP_COLORS[data.group.kind] ?? "#64748b";
              }}
              maskColor="rgba(2, 6, 23, 0.72)"
            />
          </ReactFlow>
        )}

        {/* Layout Busy Indicator */}
        {layoutBusy && (
          <div className="pointer-events-none absolute right-3 top-3 flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-950/90 px-2.5 py-1 text-[11px] text-slate-300">
            <Loader2 className="h-3.5 w-3.5 animate-spin text-sky-400" />
            ELK layout...
          </div>
        )}

        {/* Floating Legend & Agent Override Summary */}
        {org && (
          <div className="pointer-events-none absolute bottom-3 left-14 z-10 flex flex-wrap items-center gap-2">
            <div className="pointer-events-auto flex flex-wrap items-center gap-3 rounded-lg border border-slate-800/90 bg-slate-950/90 px-3 py-1.5 text-[11px] text-slate-300 backdrop-blur-sm">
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
              <div className="pointer-events-auto flex items-center gap-1.5 rounded-lg border border-amber-500/35 bg-slate-950/90 px-2.5 py-1.5 text-[11px] text-amber-200 backdrop-blur-sm">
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
      </div>

      {/* Drill-Down Drawers (No Canvas Explosion) */}
      {selectedGroupId && org && (
        <GroupDrawer
          org={org}
          groupId={selectedGroupId}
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
