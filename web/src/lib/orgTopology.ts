import {
  forceCenter,
  forceLink,
  forceManyBody,
  forceSimulation,
  forceY,
  type SimulationLinkDatum,
  type SimulationNodeDatum,
} from "d3-force";
import ELK from "elkjs/lib/elk.bundled.js";
import type { AuthorityEdgeSummary, GroupSummary, OrgSummaryResponse } from "../api/types";

export const ALL_ACTIVE_GROUP_ID = "all_active";
export const GROUP_NODE_WIDTH = 284;
export const GROUP_NODE_HEIGHT = 148;
export const ALL_ACTIVE_NODE_WIDTH = 284;
export const ALL_ACTIVE_NODE_HEIGHT = 114;

export type LayoutDirection = "TB" | "LR";
export type LayoutMode = "force" | LayoutDirection;
export type LayoutFocusEdge = "hierarchy" | "authority" | "isolation";
export type AuthorityScopeFilter = "__all__" | "__unscoped__" | (string & {});

export interface DagLayoutOptions {
  focusEdge?: LayoutFocusEdge;
  authorityOver?: AuthorityEdgeSummary[];
  isolatedFrom?: [string, string][];
}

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

function computeIsolationPartitionLayout(
  sortedGroups: GroupSummary[],
  validSubEdges: { child: string; parent: string }[],
  isolatedFrom: [string, string][],
  direction: LayoutDirection,
): Map<string, PositionedGroupNode> {
  const positions = new Map<string, PositionedGroupNode>();
  if (sortedGroups.length === 0) return positions;

  const groupIdSet = new Set(sortedGroups.map((g) => g.id));
  const conflicts = new Map<string, Set<string>>();
  for (const g of sortedGroups) conflicts.set(g.id, new Set());

  const sortedIso = [...isolatedFrom]
    .filter(([a, b]) => groupIdSet.has(a) && groupIdSet.has(b))
    .sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));

  for (const [a, b] of sortedIso) {
    const descA = computeGroupDescendants(a, validSubEdges);
    const descB = computeGroupDescendants(b, validSubEdges);
    for (const ga of descA) {
      for (const gb of descB) {
        if (ga === gb) continue;
        conflicts.get(ga)?.add(gb);
        conflicts.get(gb)?.add(ga);
      }
    }
  }

  const conflicted = sortedGroups
    .filter((g) => (conflicts.get(g.id)?.size ?? 0) > 0)
    .sort(
      (a, b) =>
        (conflicts.get(b.id)?.size ?? 0) - (conflicts.get(a.id)?.size ?? 0) ||
        a.id.localeCompare(b.id),
    );
  const neutral = sortedGroups
    .filter((g) => (conflicts.get(g.id)?.size ?? 0) === 0)
    .sort((a, b) => a.id.localeCompare(b.id));

  const colorOf = new Map<string, number>();
  const lanes: string[][] = [];

  for (const g of conflicted) {
    const used = new Set<number>();
    for (const neighbor of conflicts.get(g.id) ?? []) {
      const c = colorOf.get(neighbor);
      if (c !== undefined) used.add(c);
    }
    let laneIdx = 0;
    while (used.has(laneIdx)) laneIdx += 1;
    colorOf.set(g.id, laneIdx);
    if (!lanes[laneIdx]) lanes[laneIdx] = [];
    lanes[laneIdx].push(g.id);
  }

  for (const lane of lanes) {
    lane.sort((a, b) => a.localeCompare(b));
  }
  if (neutral.length > 0) {
    lanes.push(neutral.map((g) => g.id));
  }

  const intraGapX = 56;
  const intraGapY = 48;
  const laneGapY = 148;
  const laneGapX = 160;

  if (direction === "TB") {
    let cursorY = 24;
    for (const lane of lanes) {
      const totalW =
        lane.length * GROUP_NODE_WIDTH + Math.max(0, lane.length - 1) * intraGapX;
      let cursorX = Math.round(-totalW / 2);
      for (const gid of lane) {
        positions.set(gid, {
          id: gid,
          x: cursorX,
          y: cursorY,
          width: GROUP_NODE_WIDTH,
          height: GROUP_NODE_HEIGHT,
        });
        cursorX += GROUP_NODE_WIDTH + intraGapX;
      }
      cursorY += GROUP_NODE_HEIGHT + laneGapY;
    }
  } else {
    let cursorX = 24;
    for (const lane of lanes) {
      const totalH =
        lane.length * GROUP_NODE_HEIGHT + Math.max(0, lane.length - 1) * intraGapY;
      let cursorY = Math.round(-totalH / 2);
      for (const gid of lane) {
        positions.set(gid, {
          id: gid,
          x: cursorX,
          y: cursorY,
          width: GROUP_NODE_WIDTH,
          height: GROUP_NODE_HEIGHT,
        });
        cursorY += GROUP_NODE_HEIGHT + intraGapY;
      }
      cursorX += GROUP_NODE_WIDTH + laneGapX;
    }
  }

  return positions;
}

/**
 * Computes a deterministic layered DAG layout over the focused edge layer (`hierarchy`,
 * `authority`, or conflict-partitioned `isolation` lanes).
 *
 * Nodes and edges are sorted by ID before layout to guarantee stability across refreshes.
 */
export async function computeOrgDagLayout(
  groups: GroupSummary[],
  subGroupOf: { child: string; parent: string }[],
  direction: LayoutDirection,
  includeAllActive: boolean,
  options?: DagLayoutOptions,
): Promise<Map<string, PositionedGroupNode>> {
  const focusEdge: LayoutFocusEdge = options?.focusEdge ?? "hierarchy";
  const sortedGroups = [...groups].sort((a, b) => a.id.localeCompare(b.id));
  const groupIdSet = new Set(sortedGroups.map((g) => g.id));

  const validSubEdges = subGroupOf
    .filter((e) => groupIdSet.has(e.child) && groupIdSet.has(e.parent))
    .sort((a, b) => a.parent.localeCompare(b.parent) || a.child.localeCompare(b.child));

  const positions = new Map<string, PositionedGroupNode>();

  if (sortedGroups.length > 0 && focusEdge === "isolation") {
    const partitioned = computeIsolationPartitionLayout(
      sortedGroups,
      validSubEdges,
      options?.isolatedFrom ?? [],
      direction,
    );
    for (const [id, pos] of partitioned.entries()) {
      positions.set(id, pos);
    }
  } else if (sortedGroups.length > 0) {
    let elkEdges: { id: string; sources: string[]; targets: string[] }[];

    if (focusEdge === "authority") {
      const seen = new Set<string>();
      const validAuth = (options?.authorityOver ?? [])
        .filter(
          (e) =>
            e.source.kind === "group" &&
            groupIdSet.has(e.source.id) &&
            groupIdSet.has(e.target) &&
            e.source.id !== e.target,
        )
        .sort(
          (a, b) =>
            a.source.id.localeCompare(b.source.id) || a.target.localeCompare(b.target),
        );
      elkEdges = [];
      for (const e of validAuth) {
        const key = `${e.source.id}->${e.target}`;
        if (seen.has(key)) continue;
        seen.add(key);
        elkEdges.push({
          id: `auth-${elkEdges.length}-${e.source.id}-${e.target}`,
          sources: [e.source.id],
          targets: [e.target],
        });
      }
    } else {
      elkEdges = validSubEdges.map((e, idx) => ({
        id: `sg-${idx}-${e.parent}-${e.child}`,
        sources: [e.parent],
        targets: [e.child],
      }));
    }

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
        "elk.layered.spacing.nodeNodeBetweenLayers": direction === "TB" ? "104" : "128",
        "elk.layered.spacing.edgeNodeBetweenLayers": "36",
        "elk.padding": "[top=24,left=24,bottom=24,right=24]",
      },
      children: sortedGroups.map((g) => ({
        id: g.id,
        width: GROUP_NODE_WIDTH,
        height: GROUP_NODE_HEIGHT,
      })),
      edges: elkEdges,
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

interface ForceGroupSimNode extends SimulationNodeDatum {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
  depth: number;
}

interface ForceGroupSimLink extends SimulationLinkDatum<ForceGroupSimNode> {
  source: string | ForceGroupSimNode;
  target: string | ForceGroupSimNode;
  kind: "subgroup" | "authority";
}

function hashStringToUnit(str: string): number {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return (h % 10_000) / 10_000;
}

/**
 * Computes longest-path depth from root ancestors in the `SubGroupOf` DAG.
 * Root groups have depth 0; children sit below their deepest parent.
 */
function computeDagDepths(
  groupIds: string[],
  subGroupOf: { child: string; parent: string }[],
): Map<string, number> {
  const parentsMap = new Map<string, string[]>();
  for (const e of subGroupOf) {
    const list = parentsMap.get(e.child);
    if (list) list.push(e.parent);
    else parentsMap.set(e.child, [e.parent]);
  }
  const memo = new Map<string, number>();
  const visiting = new Set<string>();

  const depthOf = (gid: string): number => {
    const cached = memo.get(gid);
    if (cached !== undefined) return cached;
    if (visiting.has(gid)) return 0;
    visiting.add(gid);
    const parents = parentsMap.get(gid) ?? [];
    let best = 0;
    for (const p of parents) {
      best = Math.max(best, depthOf(p) + 1);
    }
    visiting.delete(gid);
    memo.set(gid, best);
    return best;
  };

  for (const gid of groupIds) depthOf(gid);
  return memo;
}

/**
 * Resolves rectangular AABB overlaps between nodes with generous padding so cards never collide.
 * Respects pinned/dragged nodes (`fx != null || fy != null`) by shifting the unpinned neighbor instead.
 */
function separateRectOverlaps(
  nodes: ForceGroupSimNode[],
  padX: number,
  padY: number,
  strength: number,
) {
  for (let i = 0; i < nodes.length; i++) {
    const a = nodes[i];
    const aPinned = a.fx != null || a.fy != null;
    for (let j = i + 1; j < nodes.length; j++) {
      const b = nodes[j];
      const bPinned = b.fx != null || b.fy != null;
      if (aPinned && bPinned) continue;

      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const minX = (a.width + b.width) / 2 + padX;
      const minY = (a.height + b.height) / 2 + padY;
      const overlapX = minX - Math.abs(dx);
      const overlapY = minY - Math.abs(dy);

      if (overlapX > 0 && overlapY > 0) {
        if (overlapX < overlapY) {
          const dir = dx >= 0 ? 1 : -1;
          const totalPush = overlapX * strength;
          if (aPinned) {
            b.x += totalPush * dir;
          } else if (bPinned) {
            a.x -= totalPush * dir;
          } else {
            a.x -= (totalPush / 2) * dir;
            b.x += (totalPush / 2) * dir;
          }
        } else {
          const dir = dy >= 0 ? 1 : -1;
          const totalPush = overlapY * strength;
          if (aPinned) {
            b.y += totalPush * dir;
          } else if (bPinned) {
            a.y -= totalPush * dir;
          } else {
            a.y -= (totalPush / 2) * dir;
            b.y += (totalPush / 2) * dir;
          }
        }
      }
    }
  }
}

export interface LiveForceSimulation {
  /** Snapshot of current top-left node rectangles. */
  getPositions: () => Map<string, PositionedGroupNode>;
  /** Begin dragging a node (sets `fx`/`fy` and reheats physics). */
  startDrag: (id: string, topLeftX: number, topLeftY: number) => void;
  /** Update dragged node position while physics react live around it. */
  dragTo: (id: string, topLeftX: number, topLeftY: number) => void;
  /** Release dragged node and let the simulation smoothly cool down. */
  endDrag: (id: string) => void;
  /** Subscribe to live animation-frame ticks. Returns unsubscribe function. */
  onTick: (listener: (positions: Map<string, PositionedGroupNode>) => void) => () => void;
  /** Re-run deterministic layout from initial equilibrium. */
  stop: () => void;
}

/**
 * Builds a deterministic semantic `d3-force` simulation pre-settled to equilibrium,
 * with live interactive drag support (`startDrag` / `dragTo` / `endDrag`) so dragging
 * a group pulls connected pods and repels isolated clusters smoothly at 60fps.
 */
export function createLiveForceSimulation(
  groups: GroupSummary[],
  subGroupOf: { child: string; parent: string }[],
  authorityOver: AuthorityEdgeSummary[],
  isolatedFrom: [string, string][],
  includeAllActive: boolean,
  focusEdge: LayoutFocusEdge = "hierarchy",
): LiveForceSimulation {
  const sortedGroups = [...groups].sort((a, b) => a.id.localeCompare(b.id));
  const groupIdSet = new Set(sortedGroups.map((g) => g.id));

  const depthEdges =
    focusEdge === "authority"
      ? authorityOver
          .filter(
            (e) =>
              e.source.kind === "group" &&
              groupIdSet.has(e.source.id) &&
              groupIdSet.has(e.target) &&
              e.source.id !== e.target,
          )
          .map((e) => ({ parent: e.source.id, child: e.target }))
      : subGroupOf;

  const depths = computeDagDepths(
    sortedGroups.map((g) => g.id),
    depthEdges,
  );

  const n = sortedGroups.length;
  const initRadius = Math.max(220, n * 48);
  const simNodes: ForceGroupSimNode[] = sortedGroups.map((g, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(1, n) - Math.PI / 2;
    const jitter = (hashStringToUnit(g.id) - 0.5) * 32;
    const depth = depths.get(g.id) ?? 0;
    return {
      id: g.id,
      x: Math.cos(angle) * initRadius + jitter,
      y: Math.sin(angle) * initRadius * 0.72 + depth * 110,
      width: GROUP_NODE_WIDTH,
      height: GROUP_NODE_HEIGHT,
      depth,
    };
  });

  const nodeById = new Map(simNodes.map((nd) => [nd.id, nd]));
  const simLinks: ForceGroupSimLink[] = [];
  const seenLinkKeys = new Set<string>();

  const validSubEdges = subGroupOf
    .filter((e) => groupIdSet.has(e.parent) && groupIdSet.has(e.child))
    .sort((a, b) => a.parent.localeCompare(b.parent) || a.child.localeCompare(b.child));

  for (const e of validSubEdges) {
    const key = `sg:${e.parent}->${e.child}`;
    if (seenLinkKeys.has(key)) continue;
    seenLinkKeys.add(key);
    simLinks.push({ source: e.parent, target: e.child, kind: "subgroup" });
  }

  const validGroupAuth = authorityOver
    .filter(
      (e) =>
        e.source.kind === "group" &&
        groupIdSet.has(e.source.id) &&
        groupIdSet.has(e.target) &&
        e.source.id !== e.target,
    )
    .sort((a, b) => a.source.id.localeCompare(b.source.id) || a.target.localeCompare(b.target));

  for (const e of validGroupAuth) {
    const key = `auth:${e.source.id}->${e.target}`;
    if (seenLinkKeys.has(key)) continue;
    seenLinkKeys.add(key);
    simLinks.push({ source: e.source.id, target: e.target, kind: "authority" });
  }

  // Expand each IsolatedFrom(a, b) to transitive descendants so whole isolated clusters separate.
  const isolatedRepulsionPairs: [ForceGroupSimNode, ForceGroupSimNode, number][] = [];
  const seenIsoPairs = new Set<string>();
  const sortedIso = [...isolatedFrom]
    .filter(([a, b]) => groupIdSet.has(a) && groupIdSet.has(b))
    .sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));

  for (const [a, b] of sortedIso) {
    const descA = computeGroupDescendants(a, validSubEdges);
    const descB = computeGroupDescendants(b, validSubEdges);
    for (const ga of descA) {
      for (const gb of descB) {
        if (ga === gb) continue;
        const pairKey = canonicalPairKey(ga, gb);
        if (seenIsoPairs.has(pairKey)) continue;
        seenIsoPairs.add(pairKey);
        const na = nodeById.get(ga);
        const nb = nodeById.get(gb);
        if (na && nb) {
          const isDirect = (ga === a && gb === b) || (ga === b && gb === a);
          const isoScale = focusEdge === "isolation" ? 1.28 : 1;
          isolatedRepulsionPairs.push([
            na,
            nb,
            Math.round((isDirect ? 520 : 440) * isoScale),
          ]);
        }
      }
    }
  }

  const avgDepth =
    simNodes.reduce((sum, nd) => sum + nd.depth, 0) / Math.max(1, simNodes.length);

  const applyCustomForces = (alpha: number) => {
    for (const [na, nb, targetDist] of isolatedRepulsionPairs) {
      const aPinned = na.fx != null || na.fy != null;
      const bPinned = nb.fx != null || nb.fy != null;
      if (aPinned && bPinned) continue;

      let dx = nb.x - na.x;
      let dy = nb.y - na.y;
      let dist = Math.hypot(dx, dy);
      if (dist < 1) {
        dx = 1;
        dy = 0.25;
        dist = Math.hypot(dx, dy);
      }
      if (dist < targetDist) {
        const isoForceGain = focusEdge === "isolation" ? 38 : 26;
        const push = ((targetDist - dist) / targetDist) * isoForceGain * Math.max(alpha, 0.12);
        const ux = dx / dist;
        const uy = dy / dist;
        if (aPinned) {
          nb.x += ux * push * 1.5;
          nb.y += uy * push * 1.5;
        } else if (bPinned) {
          na.x -= ux * push * 1.5;
          na.y -= uy * push * 1.5;
        } else {
          na.x -= ux * push;
          na.y -= uy * push;
          nb.x += ux * push;
          nb.y += uy * push;
        }
      }
    }
    separateRectOverlaps(simNodes, 56, 48, 0.78);
  };

  const simulation = forceSimulation<ForceGroupSimNode>(simNodes)
    .force(
      "link",
      forceLink<ForceGroupSimNode, ForceGroupSimLink>(simLinks)
        .id((d) => d.id)
        .distance((l) => {
          if (focusEdge === "authority") return l.kind === "authority" ? 245 : 320;
          if (focusEdge === "isolation") return 280;
          return l.kind === "subgroup" ? 245 : 310;
        })
        .strength((l) => {
          if (focusEdge === "authority") return l.kind === "authority" ? 0.62 : 0.16;
          if (focusEdge === "isolation") return l.kind === "subgroup" ? 0.24 : 0.12;
          return l.kind === "subgroup" ? 0.58 : 0.24;
        }),
    )
    .force("charge", forceManyBody<ForceGroupSimNode>().strength(-1050).distanceMax(1000))
    .force(
      "depthY",
      forceY<ForceGroupSimNode>((d) => (d.depth - avgDepth) * 185).strength(
        focusEdge === "isolation" ? 0.025 : 0.085,
      ),
    )
    .force("center", forceCenter(0, 0).strength(0.04))
    .velocityDecay(0.42)
    .stop();

  // Pre-settle synchronously so initial render is deterministic with zero explosion.
  if (simNodes.length > 0) {
    for (let tick = 0; tick < 300; tick++) {
      simulation.tick();
      applyCustomForces(simulation.alpha());
    }
    for (let pass = 0; pass < 24; pass++) {
      separateRectOverlaps(simNodes, 52, 44, 1.0);
    }
    for (const nd of simNodes) {
      nd.vx = 0;
      nd.vy = 0;
    }
  }

  let virtualAllActivePos: PositionedGroupNode | null = null;
  if (includeAllActive) {
    if (simNodes.length === 0) {
      virtualAllActivePos = {
        id: ALL_ACTIVE_GROUP_ID,
        x: 0,
        y: 0,
        width: ALL_ACTIVE_NODE_WIDTH,
        height: ALL_ACTIVE_NODE_HEIGHT,
        isVirtual: true,
      };
    } else {
      let minX = Infinity;
      let maxX = -Infinity;
      let minY = Infinity;
      for (const nd of simNodes) {
        const x = nd.x - nd.width / 2;
        const y = nd.y - nd.height / 2;
        minX = Math.min(minX, x);
        maxX = Math.max(maxX, x + nd.width);
        minY = Math.min(minY, y);
      }
      virtualAllActivePos = {
        id: ALL_ACTIVE_GROUP_ID,
        x: Math.round((minX + maxX) / 2 - ALL_ACTIVE_NODE_WIDTH / 2),
        y: Math.round(minY - ALL_ACTIVE_NODE_HEIGHT - 64),
        width: ALL_ACTIVE_NODE_WIDTH,
        height: ALL_ACTIVE_NODE_HEIGHT,
        isVirtual: true,
      };
    }
  }

  const getPositions = (): Map<string, PositionedGroupNode> => {
    const out = new Map<string, PositionedGroupNode>();
    for (const nd of simNodes) {
      out.set(nd.id, {
        id: nd.id,
        x: Math.round(nd.x - nd.width / 2),
        y: Math.round(nd.y - nd.height / 2),
        width: nd.width,
        height: nd.height,
      });
    }
    if (virtualAllActivePos) {
      out.set(ALL_ACTIVE_GROUP_ID, { ...virtualAllActivePos });
    }
    return out;
  };

  const listeners = new Set<(positions: Map<string, PositionedGroupNode>) => void>();
  const emitPositions = () => {
    if (listeners.size === 0) return;
    const snap = getPositions();
    for (const cb of listeners) cb(snap);
  };

  simulation.on("tick", () => {
    applyCustomForces(simulation.alpha());
    emitPositions();
  });

  return {
    getPositions,
    startDrag(id, topLeftX, topLeftY) {
      if (id === ALL_ACTIVE_GROUP_ID && virtualAllActivePos) {
        virtualAllActivePos = { ...virtualAllActivePos, x: topLeftX, y: topLeftY };
        emitPositions();
        return;
      }
      const nd = nodeById.get(id);
      if (!nd) return;
      nd.fx = topLeftX + nd.width / 2;
      nd.fy = topLeftY + nd.height / 2;
      nd.x = nd.fx;
      nd.y = nd.fy;
      simulation.alphaTarget(0.28).restart();
    },
    dragTo(id, topLeftX, topLeftY) {
      if (id === ALL_ACTIVE_GROUP_ID && virtualAllActivePos) {
        virtualAllActivePos = { ...virtualAllActivePos, x: topLeftX, y: topLeftY };
        emitPositions();
        return;
      }
      const nd = nodeById.get(id);
      if (!nd) return;
      nd.fx = topLeftX + nd.width / 2;
      nd.fy = topLeftY + nd.height / 2;
      nd.x = nd.fx;
      nd.y = nd.fy;
      if (simulation.alpha() < 0.08) {
        simulation.alpha(0.18).restart();
      }
      emitPositions();
    },
    endDrag(id) {
      if (id === ALL_ACTIVE_GROUP_ID) return;
      const nd = nodeById.get(id);
      if (!nd) return;
      nd.fx = null;
      nd.fy = null;
      simulation.alphaTarget(0);
    },
    onTick(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    stop() {
      simulation.stop();
      listeners.clear();
    },
  };
}

/**
 * Synchronous deterministic semantic force-directed layout snapshot over concrete `Group` nodes.
 */
export function computeForceOrgLayout(
  groups: GroupSummary[],
  subGroupOf: { child: string; parent: string }[],
  authorityOver: AuthorityEdgeSummary[],
  isolatedFrom: [string, string][],
  includeAllActive: boolean,
  focusEdge: LayoutFocusEdge = "hierarchy",
): Map<string, PositionedGroupNode> {
  const sim = createLiveForceSimulation(
    groups,
    subGroupOf,
    authorityOver,
    isolatedFrom,
    includeAllActive,
    focusEdge,
  );
  const pos = sim.getPositions();
  sim.stop();
  return pos;
}

export interface RectBox {
  x: number;
  y: number;
  width: number;
  height: number;
}

export type RectSide = "top" | "bottom" | "left" | "right";

/**
 * Computes the exact point on `fromRect`'s perimeter along the segment from `fromRect`'s center
 * toward `toRect`'s center, along with which side of the rectangle it exits.
 */
export function computeRectIntersection(
  fromRect: RectBox,
  toRect: RectBox,
): { x: number; y: number; side: RectSide } {
  const cx = fromRect.x + fromRect.width / 2;
  const cy = fromRect.y + fromRect.height / 2;
  const tx = toRect.x + toRect.width / 2;
  const ty = toRect.y + toRect.height / 2;

  const dx = tx - cx;
  const dy = ty - cy;
  const hw = fromRect.width / 2;
  const hh = fromRect.height / 2;

  if (Math.abs(dx) < 0.001 && Math.abs(dy) < 0.001) {
    return { x: cx, y: cy + hh, side: "bottom" };
  }

  const scaleX = Math.abs(dx) > 0.001 ? hw / Math.abs(dx) : Infinity;
  const scaleY = Math.abs(dy) > 0.001 ? hh / Math.abs(dy) : Infinity;

  if (scaleX < scaleY) {
    const side: RectSide = dx >= 0 ? "right" : "left";
    return {
      x: cx + (dx >= 0 ? hw : -hw),
      y: cy + dy * scaleX,
      side,
    };
  }
  const side: RectSide = dy >= 0 ? "bottom" : "top";
  return {
    x: cx + dx * scaleY,
    y: cy + (dy >= 0 ? hh : -hh),
    side,
  };
}

export interface EdgePathGeometry {
  path: string;
  labelX: number;
  labelY: number;
}

function sideNormal(side: RectSide): [number, number] {
  switch (side) {
    case "top":
      return [0, -1];
    case "bottom":
      return [0, 1];
    case "left":
      return [-1, 0];
    case "right":
      return [1, 0];
  }
}

/**
 * Computes a smooth cubic bezier curve between the closest perimeter points of two rects.
 */
export function computeFloatingBezierPath(
  sourceRect: RectBox,
  targetRect: RectBox,
  padTarget = 4,
): EdgePathGeometry {
  const s = computeRectIntersection(sourceRect, targetRect);
  const tRaw = computeRectIntersection(targetRect, sourceRect);
  const [tnx, tny] = sideNormal(tRaw.side);
  const tx = tRaw.x + tnx * padTarget;
  const ty = tRaw.y + tny * padTarget;

  const dist = Math.hypot(tx - s.x, ty - s.y);
  const ctrl = Math.min(84, Math.max(28, dist * 0.28));
  const [snx, sny] = sideNormal(s.side);
  const c1x = s.x + snx * ctrl;
  const c1y = s.y + sny * ctrl;
  const c2x = tx + tnx * ctrl;
  const c2y = ty + tny * ctrl;

  const labelX = 0.125 * s.x + 0.375 * c1x + 0.375 * c2x + 0.125 * tx;
  const labelY = 0.125 * s.y + 0.375 * c1y + 0.375 * c2y + 0.125 * ty;

  return {
    path: `M ${s.x.toFixed(1)} ${s.y.toFixed(1)} C ${c1x.toFixed(1)} ${c1y.toFixed(1)}, ${c2x.toFixed(1)} ${c2y.toFixed(1)}, ${tx.toFixed(1)} ${ty.toFixed(1)}`,
    labelX,
    labelY,
  };
}

/**
 * Computes a clean directional cubic bezier between standard hierarchy faces (`TB` or `LR`).
 */
export function computeLayeredHierarchyPath(
  sourceRect: RectBox,
  targetRect: RectBox,
  direction: LayoutDirection,
  padTarget = 4,
): EdgePathGeometry {
  if (direction === "TB") {
    const sx = sourceRect.x + sourceRect.width / 2;
    const sy = sourceRect.y + sourceRect.height;
    const tx = targetRect.x + targetRect.width / 2;
    const ty = targetRect.y - padTarget;
    const midY = (sy + ty) / 2;
    return {
      path: `M ${sx.toFixed(1)} ${sy.toFixed(1)} C ${sx.toFixed(1)} ${midY.toFixed(1)}, ${tx.toFixed(1)} ${midY.toFixed(1)}, ${tx.toFixed(1)} ${ty.toFixed(1)}`,
      labelX: (sx + tx) / 2,
      labelY: midY,
    };
  }
  const sx = sourceRect.x + sourceRect.width;
  const sy = sourceRect.y + sourceRect.height / 2;
  const tx = targetRect.x - padTarget;
  const ty = targetRect.y + targetRect.height / 2;
  const midX = (sx + tx) / 2;
  return {
    path: `M ${sx.toFixed(1)} ${sy.toFixed(1)} C ${midX.toFixed(1)} ${sy.toFixed(1)}, ${midX.toFixed(1)} ${ty.toFixed(1)}, ${tx.toFixed(1)} ${ty.toFixed(1)}`,
    labelX: midX,
    labelY: (sy + ty) / 2,
  };
}

/**
 * Computes a bowed quadratic bezier between the closest perimeter points of two rects,
 * offsetting laterally so parallel/overlapping authority or isolation edges never collide.
 */
export function computeBowedEdgePath(
  sourceRect: RectBox,
  targetRect: RectBox,
  bowPx: number,
  padTarget = 4,
): EdgePathGeometry {
  const s = computeRectIntersection(sourceRect, targetRect);
  const tRaw = computeRectIntersection(targetRect, sourceRect);
  const [tnx, tny] = sideNormal(tRaw.side);
  const tx = tRaw.x + tnx * padTarget;
  const ty = tRaw.y + tny * padTarget;

  const dx = tx - s.x;
  const dy = ty - s.y;
  const len = Math.hypot(dx, dy) || 1;
  const nx = -dy / len;
  const ny = dx / len;
  const cx = (s.x + tx) / 2 + nx * bowPx;
  const cy = (s.y + ty) / 2 + ny * bowPx;

  const labelX = 0.25 * s.x + 0.5 * cx + 0.25 * tx;
  const labelY = 0.25 * s.y + 0.5 * cy + 0.25 * ty;

  return {
    path: `M ${s.x.toFixed(1)} ${s.y.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)}, ${tx.toFixed(1)} ${ty.toFixed(1)}`,
    labelX,
    labelY,
  };
}
