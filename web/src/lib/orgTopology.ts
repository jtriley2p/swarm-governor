import ELK from "elkjs/lib/elk.bundled.js";
import type { AuthorityEdgeSummary, GroupSummary, OrgSummaryResponse } from "../api/types";

export const ALL_ACTIVE_GROUP_ID = "all_active";
export const GROUP_NODE_WIDTH = 264;
export const GROUP_NODE_HEIGHT = 128;
export const ALL_ACTIVE_NODE_WIDTH = 264;
export const ALL_ACTIVE_NODE_HEIGHT = 104;

export type LayoutDirection = "TB" | "LR";
export type AuthorityScopeFilter = "__all__" | "__unscoped__" | (string & {});

export interface IsolationAnalysis {
  selectedGroupId: string;
  /** Strict transitive parents (excluding selectedGroupId). */
  ancestors: Set<string>;
  /** Strict transitive children (excluding selectedGroupId). */
  descendants: Set<string>;
  /** selectedGroupId + ancestors + descendants. */
  lineage: Set<string>;
  /** Groups with a direct `IsolatedFrom` edge touching `selectedGroupId`. */
  directlyIsolated: Set<string>;
  /**
   * Every concrete group `X` constitutionally forbidden from sharing an agent with
   * `selectedGroupId`: i.e. some ancestor (incl. self) of `selectedGroupId` is isolated
   * from some ancestor (incl. self) of `X`.
   */
  transitivelyIsolated: Set<string>;
  /** Union of directlyIsolated and transitivelyIsolated. */
  allIsolated: Set<string>;
  /** `IsolatedFrom` pairs implicated in isolation with `selectedGroupId` or its lineage. */
  implicatedPairKeys: Set<string>;
}

export interface FilteredAuthorityEdge extends AuthorityEdgeSummary {
  matchKind: "exact" | "global_fallback" | "all";
}

export interface AggregatedAgentOverrides {
  target: string;
  count: number;
  maxWeight: string;
  maxWeightRaw: number;
  edges: FilteredAuthorityEdge[];
}

export interface ConsolidatedGroupAuthorityEdge {
  id: string;
  source: string;
  target: string;
  edges: FilteredAuthorityEdge[];
  hasReverse: boolean;
  overlapsSubGroup: boolean;
}

export interface PositionedGroupNode {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
  isVirtual?: boolean;
}

export function canonicalPairKey(a: string, b: string): string {
  return a < b ? `${a}\u0000${b}` : `${b}\u0000${a}`;
}

/**
 * Returns `groupId` and all of its transitive `SubGroupOf` parent groups.
 */
export function computeGroupAncestors(
  groupId: string,
  subGroupOf: { child: string; parent: string }[],
): Set<string> {
  const parentsMap = new Map<string, string[]>();
  for (const edge of subGroupOf) {
    const list = parentsMap.get(edge.child);
    if (list) list.push(edge.parent);
    else parentsMap.set(edge.child, [edge.parent]);
  }

  const visited = new Set<string>([groupId]);
  const queue: string[] = [groupId];
  while (queue.length > 0) {
    const curr = queue.shift()!;
    const parents = parentsMap.get(curr);
    if (!parents) continue;
    for (const p of parents) {
      if (!visited.has(p)) {
        visited.add(p);
        queue.push(p);
      }
    }
  }
  return visited;
}

/**
 * Returns `groupId` and all of its transitive `SubGroupOf` child groups.
 */
export function computeGroupDescendants(
  groupId: string,
  subGroupOf: { child: string; parent: string }[],
): Set<string> {
  const childrenMap = new Map<string, string[]>();
  for (const edge of subGroupOf) {
    const list = childrenMap.get(edge.parent);
    if (list) list.push(edge.child);
    else childrenMap.set(edge.parent, [edge.child]);
  }

  const visited = new Set<string>([groupId]);
  const queue: string[] = [groupId];
  while (queue.length > 0) {
    const curr = queue.shift()!;
    const children = childrenMap.get(curr);
    if (!children) continue;
    for (const c of children) {
      if (!visited.has(c)) {
        visited.add(c);
        queue.push(c);
      }
    }
  }
  return visited;
}

/**
 * Computes full constitutional Isolation Focus context for `selectedGroupId`, matching
 * `governor-core::OrgGraph::validate` transitive disjointness semantics.
 */
export function computeIsolationAnalysis(
  selectedGroupId: string,
  allGroupIds: string[],
  subGroupOf: { child: string; parent: string }[],
  isolatedFrom: [string, string][],
): IsolationAnalysis {
  const ancWithSelf = computeGroupAncestors(selectedGroupId, subGroupOf);
  const descWithSelf = computeGroupDescendants(selectedGroupId, subGroupOf);

  const ancestors = new Set<string>();
  for (const g of ancWithSelf) {
    if (g !== selectedGroupId) ancestors.add(g);
  }
  const descendants = new Set<string>();
  for (const g of descWithSelf) {
    if (g !== selectedGroupId) descendants.add(g);
  }
  const lineage = new Set<string>([selectedGroupId, ...ancestors, ...descendants]);

  const directlyIsolated = new Set<string>();
  const implicatedPairKeys = new Set<string>();

  for (const [a, b] of isolatedFrom) {
    if (a === selectedGroupId) {
      directlyIsolated.add(b);
      implicatedPairKeys.add(canonicalPairKey(a, b));
    } else if (b === selectedGroupId) {
      directlyIsolated.add(a);
      implicatedPairKeys.add(canonicalPairKey(a, b));
    } else if (ancWithSelf.has(a) || ancWithSelf.has(b) || descWithSelf.has(a) || descWithSelf.has(b)) {
      implicatedPairKeys.add(canonicalPairKey(a, b));
    }
  }

  // Build lookup of every concrete group's ancestors (incl. self) to find all mutually-exclusive groups.
  const transitivelyIsolated = new Set<string>();
  const allAncestorsByGroup = new Map<string, Set<string>>();
  for (const gid of allGroupIds) {
    allAncestorsByGroup.set(gid, computeGroupAncestors(gid, subGroupOf));
  }

  for (const gid of allGroupIds) {
    if (gid === selectedGroupId) continue;
    const otherAnc = allAncestorsByGroup.get(gid) ?? new Set([gid]);
    for (const [a, b] of isolatedFrom) {
      const conflict =
        (ancWithSelf.has(a) && otherAnc.has(b)) || (ancWithSelf.has(b) && otherAnc.has(a));
      if (conflict) {
        transitivelyIsolated.add(gid);
        implicatedPairKeys.add(canonicalPairKey(a, b));
        break;
      }
    }
  }

  const allIsolated = new Set<string>([...directlyIsolated, ...transitivelyIsolated]);

  return {
    selectedGroupId,
    ancestors,
    descendants,
    lineage,
    directlyIsolated,
    transitivelyIsolated,
    allIsolated,
    implicatedPairKeys,
  };
}

/**
 * Filters `AuthorityOver` edges matching `AuthorityOverWeightResolver` semantics:
 * - `"__all__"`: every edge.
 * - `"__unscoped__"`: only global edges with `scope === null`.
 * - Specific scope `s`: edges with `scope === s` (`exact`) OR `scope === null` (`global_fallback`).
 */
export function filterAuthorityEdges(
  edges: AuthorityEdgeSummary[],
  scopeFilter: AuthorityScopeFilter,
): FilteredAuthorityEdge[] {
  if (scopeFilter === "__all__") {
    return edges.map((e) => ({ ...e, matchKind: "all" }));
  }
  if (scopeFilter === "__unscoped__") {
    return edges
      .filter((e) => e.scope === null)
      .map((e) => ({ ...e, matchKind: "exact" }));
  }
  return edges
    .filter((e) => e.scope === null || e.scope === scopeFilter)
    .map((e) => ({
      ...e,
      matchKind: e.scope === scopeFilter ? "exact" : "global_fallback",
    }));
}

/**
 * Aggregates `Agent -> Group` authority overrides by target group so the canvas displays
 * compact, zero-hairball override badges while preserving exact weights.
 */
export function aggregateAgentOverrides(
  edges: FilteredAuthorityEdge[],
): Map<string, AggregatedAgentOverrides> {
  const map = new Map<string, AggregatedAgentOverrides>();
  for (const edge of edges) {
    if (edge.source.kind !== "agent") continue;
    const existing = map.get(edge.target);
    if (!existing) {
      map.set(edge.target, {
        target: edge.target,
        count: 1,
        maxWeight: edge.weight,
        maxWeightRaw: edge.weight_raw,
        edges: [edge],
      });
    } else {
      existing.count += 1;
      existing.edges.push(edge);
      if (edge.weight_raw > existing.maxWeightRaw) {
        existing.maxWeightRaw = edge.weight_raw;
        existing.maxWeight = edge.weight;
      }
    }
  }
  for (const entry of map.values()) {
    entry.edges.sort(
      (a, b) =>
        b.weight_raw - a.weight_raw ||
        a.source.id.localeCompare(b.source.id) ||
        (a.scope ?? "").localeCompare(b.scope ?? ""),
    );
  }
  return map;
}

/**
 * Consolidates parallel `Group -> Group` authority edges sharing the same `(source, target)`
 * pair so labels stack cleanly without overlapping on the canvas.
 */
export function consolidateGroupAuthorityEdges(
  edges: FilteredAuthorityEdge[],
  subGroupOf: { child: string; parent: string }[],
): ConsolidatedGroupAuthorityEdge[] {
  const subGroupPairs = new Set<string>();
  for (const sg of subGroupOf) {
    subGroupPairs.add(`${sg.parent}->${sg.child}`);
    subGroupPairs.add(`${sg.child}->${sg.parent}`);
  }

  const byPair = new Map<string, FilteredAuthorityEdge[]>();
  for (const edge of edges) {
    if (edge.source.kind !== "group") continue;
    const key = `${edge.source.id}->${edge.target}`;
    const list = byPair.get(key);
    if (list) list.push(edge);
    else byPair.set(key, [edge]);
  }

  const sortedKeys = Array.from(byPair.keys()).sort();
  return sortedKeys.map((key) => {
    const list = byPair.get(key)!;
    list.sort(
      (a, b) =>
        b.weight_raw - a.weight_raw ||
        (a.scope ?? "").localeCompare(b.scope ?? ""),
    );
    const source = list[0].source.id;
    const target = list[0].target;
    const reverseKey = `${target}->${source}`;
    return {
      id: `auth:${source}->${target}`,
      source,
      target,
      edges: list,
      hasReverse: byPair.has(reverseKey),
      overlapsSubGroup: subGroupPairs.has(key),
    };
  });
}

/**
 * Collects all distinct scopes from both `Constitution.actions` (`org.action_scopes`) and
 * any scopes present on `AuthorityOver` edges, sorted deterministically.
 */
export function collectAvailableScopes(org: OrgSummaryResponse | undefined): string[] {
  if (!org) return [];
  const scopes = new Set<string>();
  for (const sc of org.action_scopes ?? []) {
    if (sc.trim()) scopes.add(sc.trim());
  }
  for (const edge of org.authority_over) {
    if (edge.scope && edge.scope.trim()) {
      scopes.add(edge.scope.trim());
    }
  }
  return Array.from(scopes).sort((a, b) => a.localeCompare(b));
}

const elk = new ELK();

/**
 * Computes a deterministic layered DAG layout over `SubGroupOf` edges using ELK.
 *
 * Hierarchy edges are oriented `parent -> child` in ELK so parent tiers sit cleanly
 * above (TB) or to the left of (LR) child subgroups. Nodes and edges are sorted by ID
 * before layout to guarantee stability across refreshes and future time-travel scrubs.
 */
export async function computeOrgDagLayout(
  groups: GroupSummary[],
  subGroupOf: { child: string; parent: string }[],
  direction: LayoutDirection,
  includeAllActive: boolean,
): Promise<Map<string, PositionedGroupNode>> {
  const sortedGroups = [...groups].sort((a, b) => a.id.localeCompare(b.id));
  const groupIdSet = new Set(sortedGroups.map((g) => g.id));

  const validSubEdges = subGroupOf
    .filter((e) => groupIdSet.has(e.child) && groupIdSet.has(e.parent))
    .sort((a, b) => a.parent.localeCompare(b.parent) || a.child.localeCompare(b.child));

  const positions = new Map<string, PositionedGroupNode>();

  if (sortedGroups.length > 0) {
    const graph = {
      id: "org-root",
      layoutOptions: {
        "elk.algorithm": "layered",
        "elk.direction": direction === "TB" ? "DOWN" : "RIGHT",
        "elk.edgeRouting": "ORTHOGONAL",
        "elk.layered.nodePlacement.strategy": "NETWORK_SIMPLEX",
        "elk.layered.considerModelOrder.strategy": "NODES_AND_EDGES",
        "elk.layered.crossingMinimization.semiInteractive": "true",
        "elk.spacing.nodeNode": "64",
        "elk.spacing.componentComponent": "80",
        "elk.layered.spacing.nodeNodeBetweenLayers": direction === "TB" ? "96" : "120",
        "elk.layered.spacing.edgeNodeBetweenLayers": "36",
        "elk.padding": "[top=24,left=24,bottom=24,right=24]",
      },
      children: sortedGroups.map((g) => ({
        id: g.id,
        width: GROUP_NODE_WIDTH,
        height: GROUP_NODE_HEIGHT,
      })),
      edges: validSubEdges.map((e, idx) => ({
        id: `sg-${idx}-${e.parent}-${e.child}`,
        sources: [e.parent],
        targets: [e.child],
      })),
    };

    const laidOut = await elk.layout(graph);
    for (const child of laidOut.children ?? []) {
      positions.set(child.id, {
        id: child.id,
        x: Math.round(child.x ?? 0),
        y: Math.round(child.y ?? 0),
        width: GROUP_NODE_WIDTH,
        height: GROUP_NODE_HEIGHT,
      });
    }
  }

  if (includeAllActive) {
    if (positions.size === 0) {
      positions.set(ALL_ACTIVE_GROUP_ID, {
        id: ALL_ACTIVE_GROUP_ID,
        x: 24,
        y: 24,
        width: ALL_ACTIVE_NODE_WIDTH,
        height: ALL_ACTIVE_NODE_HEIGHT,
        isVirtual: true,
      });
    } else {
      let minX = Infinity;
      let maxX = -Infinity;
      let minY = Infinity;
      let maxY = -Infinity;
      for (const pos of positions.values()) {
        minX = Math.min(minX, pos.x);
        maxX = Math.max(maxX, pos.x + pos.width);
        minY = Math.min(minY, pos.y);
        maxY = Math.max(maxY, pos.y + pos.height);
      }

      if (direction === "TB") {
        const centerX = Math.round((minX + maxX) / 2 - ALL_ACTIVE_NODE_WIDTH / 2);
        positions.set(ALL_ACTIVE_GROUP_ID, {
          id: ALL_ACTIVE_GROUP_ID,
          x: centerX,
          y: Math.round(minY - ALL_ACTIVE_NODE_HEIGHT - 56),
          width: ALL_ACTIVE_NODE_WIDTH,
          height: ALL_ACTIVE_NODE_HEIGHT,
          isVirtual: true,
        });
      } else {
        const centerY = Math.round((minY + maxY) / 2 - ALL_ACTIVE_NODE_HEIGHT / 2);
        positions.set(ALL_ACTIVE_GROUP_ID, {
          id: ALL_ACTIVE_GROUP_ID,
          x: Math.round(minX - ALL_ACTIVE_NODE_WIDTH - 72),
          y: centerY,
          width: ALL_ACTIVE_NODE_WIDTH,
          height: ALL_ACTIVE_NODE_HEIGHT,
          isVirtual: true,
        });
      }
    }
  }

  return positions;
}
