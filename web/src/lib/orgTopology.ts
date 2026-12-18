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

export const CONTAINER_HEADER_HEIGHT = 76;
export const CONTAINER_PAD_X = 24;
export const CONTAINER_PAD_BOTTOM = 24;
export const CONTAINER_PAD_TOP = CONTAINER_HEADER_HEIGHT + 24;

export const ZONE_HEADER_HEIGHT = 44;
export const ZONE_PAD_X = 24;
export const ZONE_PAD_BOTTOM = 24;
export const ZONE_PAD_TOP = ZONE_HEADER_HEIGHT + 24;

export type LayoutDirection = "TB" | "LR";
export type LayoutMode = "force" | LayoutDirection;
export type LayoutFocusEdge = "hierarchy" | "authority" | "isolation";
export type TopologyFrameMode = "edges" | "membership" | "isolation";
export type AuthorityScopeFilter = "__all__" | "__unscoped__" | (string & {});

export interface DagLayoutOptions {
  focusEdge?: LayoutFocusEdge;
  authorityOver?: AuthorityEdgeSummary[];
  isolatedFrom?: [string, string][];
}

export interface MembershipContainment {
  /** Primary parent for each contained child group (tree spine of the SubGroupOf DAG). */
  primaryParentByChild: Map<string, string>;
  /** Sorted primary children for each parent container group. */
  childrenByParent: Map<string, string[]>;
  /** Group IDs that act as compound containers (have >= 1 primary child). */
  containerIds: Set<string>;
  /** Containment nesting depth (0 = top-level root/standalone, 1 = child of root, etc.). */
  depthByGroup: Map<string, number>;
  /** Secondary SubGroupOf edges for multi-parent DAG children (drawn as dashed fallback edges). */
  overflowSubGroupEdges: { child: string; parent: string }[];
}

export interface IsolationZoneDescriptor {
  id: string;
  label: string;
  isUnconstrained: boolean;
  groupIds: string[];
  isolatedFromZoneIds: string[];
}

export interface PositionedZoneFrame {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
  descriptor: IsolationZoneDescriptor;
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

export function extractMembershipContainment(
  groups: GroupSummary[],
  subGroupOf: { child: string; parent: string }[],
): MembershipContainment {
  const sortedGroups = [...groups].sort((a, b) => a.id.localeCompare(b.id));
  const groupIdSet = new Set(sortedGroups.map((g) => g.id));
  const validSubEdges = subGroupOf
    .filter((e) => groupIdSet.has(e.child) && groupIdSet.has(e.parent) && e.child !== e.parent)
    .sort((a, b) => a.parent.localeCompare(b.parent) || a.child.localeCompare(b.child));

  const dagDepths = computeDagDepths(
    sortedGroups.map((g) => g.id),
    validSubEdges,
  );

  const parentsByChild = new Map<string, string[]>();
  for (const e of validSubEdges) {
    const list = parentsByChild.get(e.child);
    if (list) {
      if (!list.includes(e.parent)) list.push(e.parent);
    } else {
      parentsByChild.set(e.child, [e.parent]);
    }
  }

  const primaryParentByChild = new Map<string, string>();
  const childrenByParent = new Map<string, string[]>();
  const overflowSubGroupEdges: { child: string; parent: string }[] = [];

  const createsCycle = (child: string, candidateParent: string): boolean => {
    let cur: string | undefined = candidateParent;
    const seen = new Set<string>();
    while (cur !== undefined && !seen.has(cur)) {
      if (cur === child) return true;
      seen.add(cur);
      cur = primaryParentByChild.get(cur);
    }
    return false;
  };

  // Process children in deterministic sorted order and skip any parent edge that would
  // introduce a containment cycle (routing back-edges to `overflowSubGroupEdges` instead).
  const sortedChildren = Array.from(parentsByChild.keys()).sort((a, b) => a.localeCompare(b));
  for (const child of sortedChildren) {
    const parents = parentsByChild.get(child)!;
    // Pick deepest acyclic parent (tie-broken alphabetically) as primary container parent.
    const sortedParents = [...parents].sort(
      (a, b) => (dagDepths.get(b) ?? 0) - (dagDepths.get(a) ?? 0) || a.localeCompare(b),
    );
    let primary: string | null = null;
    for (const candidate of sortedParents) {
      if (primary === null && !createsCycle(child, candidate)) {
        primary = candidate;
        primaryParentByChild.set(child, primary);
        const list = childrenByParent.get(primary);
        if (list) list.push(child);
        else childrenByParent.set(primary, [child]);
      } else {
        overflowSubGroupEdges.push({ child, parent: candidate });
      }
    }
  }

  overflowSubGroupEdges.sort(
    (a, b) => a.parent.localeCompare(b.parent) || a.child.localeCompare(b.child),
  );

  for (const list of childrenByParent.values()) {
    list.sort((a, b) => a.localeCompare(b));
  }

  const containerIds = new Set<string>(childrenByParent.keys());
  const depthByGroup = new Map<string, number>();

  const computeTreeDepth = (gid: string, seen = new Set<string>()): number => {
    const cached = depthByGroup.get(gid);
    if (cached !== undefined) return cached;
    const p = primaryParentByChild.get(gid);
    if (!p || seen.has(gid)) {
      depthByGroup.set(gid, 0);
      return 0;
    }
    seen.add(gid);
    const d = computeTreeDepth(p, seen) + 1;
    depthByGroup.set(gid, d);
    return d;
  };
  for (const g of sortedGroups) computeTreeDepth(g.id);

  return {
    primaryParentByChild,
    childrenByParent,
    containerIds,
    depthByGroup,
    overflowSubGroupEdges,
  };
}

export function computeIsolationZoneDescriptors(
  groups: GroupSummary[],
  subGroupOf: { child: string; parent: string }[],
  isolatedFrom: [string, string][],
): IsolationZoneDescriptor[] {
  const sortedGroups = [...groups].sort((a, b) => a.id.localeCompare(b.id));
  if (sortedGroups.length === 0) return [];

  const groupIdSet = new Set(sortedGroups.map((g) => g.id));
  const validSubEdges = subGroupOf
    .filter((e) => groupIdSet.has(e.child) && groupIdSet.has(e.parent) && e.child !== e.parent)
    .sort((a, b) => a.parent.localeCompare(b.parent) || a.child.localeCompare(b.child));

  const conflicts = new Map<string, Set<string>>();
  for (const g of sortedGroups) conflicts.set(g.id, new Set());

  const sortedIso = [...isolatedFrom]
    .filter(([a, b]) => groupIdSet.has(a) && groupIdSet.has(b) && a !== b)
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

  const zoneLetter = (idx: number) =>
    idx < 26 ? String.fromCharCode(65 + idx) : String(idx + 1);

  const zones: IsolationZoneDescriptor[] = lanes.map((memberIds, idx) => {
    const sortedMembers = [...memberIds].sort((a, b) => a.localeCompare(b));
    const isolatedZoneIdSet = new Set<string>();
    for (const gid of sortedMembers) {
      for (const other of conflicts.get(gid) ?? []) {
        const otherLane = colorOf.get(other);
        if (otherLane !== undefined && otherLane !== idx) {
          isolatedZoneIdSet.add(`zone-${otherLane}`);
        }
      }
    }
    return {
      id: `zone-${idx}`,
      label: `Zone ${zoneLetter(idx)}`,
      isUnconstrained: false,
      groupIds: sortedMembers,
      isolatedFromZoneIds: Array.from(isolatedZoneIdSet).sort(),
    };
  });

  if (neutral.length > 0) {
    zones.push({
      id: "zone-unconstrained",
      label: "Unconstrained",
      isUnconstrained: true,
      groupIds: neutral.map((g) => g.id),
      isolatedFromZoneIds: [],
    });
  }

  return zones;
}

function placeAllActiveNode(
  positions: Map<string, PositionedGroupNode>,
  direction: LayoutDirection,
  extraBounds?: RectBox[],
) {
  if (positions.size === 0 && (!extraBounds || extraBounds.length === 0)) {
    positions.set(ALL_ACTIVE_GROUP_ID, {
      id: ALL_ACTIVE_GROUP_ID,
      x: 24,
      y: 24,
      width: ALL_ACTIVE_NODE_WIDTH,
      height: ALL_ACTIVE_NODE_HEIGHT,
      isVirtual: true,
    });
    return;
  }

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
  for (const box of extraBounds ?? []) {
    minX = Math.min(minX, box.x);
    maxX = Math.max(maxX, box.x + box.width);
    minY = Math.min(minY, box.y);
    maxY = Math.max(maxY, box.y + box.height);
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

interface ElkCompoundNode {
  id: string;
  width?: number;
  height?: number;
  layoutOptions?: Record<string, string>;
  children?: ElkCompoundNode[];
  x?: number;
  y?: number;
}

/**
 * Computes a deterministic ELK compound layout where parent `SubGroupOf` groups physically
 * enclose their child groups as nested Flint container frames.
 */
export async function computeMembershipCompoundLayout(
  groups: GroupSummary[],
  subGroupOf: { child: string; parent: string }[],
  direction: LayoutDirection,
  includeAllActive: boolean,
  authorityOver: AuthorityEdgeSummary[] = [],
): Promise<Map<string, PositionedGroupNode>> {
  const sortedGroups = [...groups].sort((a, b) => a.id.localeCompare(b.id));
  const groupIdSet = new Set(sortedGroups.map((g) => g.id));
  const containment = extractMembershipContainment(sortedGroups, subGroupOf);
  const positions = new Map<string, PositionedGroupNode>();

  if (sortedGroups.length > 0) {
    const buildNode = (gid: string, seen = new Set<string>()): ElkCompoundNode => {
      if (seen.has(gid)) {
        return {
          id: gid,
          width: GROUP_NODE_WIDTH,
          height: GROUP_NODE_HEIGHT,
        };
      }
      const nextSeen = new Set(seen);
      nextSeen.add(gid);
      const children = (containment.childrenByParent.get(gid) ?? []).filter(
        (c) => !nextSeen.has(c),
      );
      if (children.length === 0) {
        return {
          id: gid,
          width: GROUP_NODE_WIDTH,
          height: GROUP_NODE_HEIGHT,
        };
      }
      return {
        id: gid,
        layoutOptions: {
          "elk.algorithm": "layered",
          "elk.direction": direction === "TB" ? "DOWN" : "RIGHT",
          "elk.padding": `[top=${CONTAINER_PAD_TOP},left=${CONTAINER_PAD_X},bottom=${CONTAINER_PAD_BOTTOM},right=${CONTAINER_PAD_X}]`,
          "elk.spacing.nodeNode": "36",
          "elk.spacing.componentComponent": "36",
          "elk.nodeSize.constraints": "MINIMUM_SIZE",
          "elk.nodeSize.minimum": `(${GROUP_NODE_WIDTH + CONTAINER_PAD_X * 2},${CONTAINER_PAD_TOP + GROUP_NODE_HEIGHT + CONTAINER_PAD_BOTTOM})`,
        },
        children: children.map((c) => buildNode(c, nextSeen)),
      };
    };

    const roots = sortedGroups
      .filter((g) => !containment.primaryParentByChild.has(g.id))
      .map((g) => buildNode(g.id));

    // Include root-to-root authority edges only as soft ordering hints (never ancestor-descendant).
    const rootOf = (gid: string): string => {
      let cur = gid;
      const seen = new Set<string>();
      while (containment.primaryParentByChild.has(cur) && !seen.has(cur)) {
        seen.add(cur);
        cur = containment.primaryParentByChild.get(cur)!;
      }
      return cur;
    };

    const seenHints = new Set<string>();
    const hintEdges: { id: string; sources: string[]; targets: string[] }[] = [];
    for (const e of authorityOver) {
      if (e.source.kind !== "group") continue;
      if (!groupIdSet.has(e.source.id) || !groupIdSet.has(e.target)) continue;
      const rSrc = rootOf(e.source.id);
      const rTgt = rootOf(e.target);
      if (rSrc === rTgt) continue;
      const key = `${rSrc}->${rTgt}`;
      if (seenHints.has(key)) continue;
      seenHints.add(key);
      hintEdges.push({ id: `hint-${hintEdges.length}`, sources: [rSrc], targets: [rTgt] });
    }

    const graph = {
      id: "org-compound-root",
      layoutOptions: {
        "elk.algorithm": "layered",
        "elk.hierarchyHandling": "INCLUDE_CHILDREN",
        "elk.direction": direction === "TB" ? "DOWN" : "RIGHT",
        "elk.layered.considerModelOrder.strategy": "NODES_AND_EDGES",
        "elk.spacing.nodeNode": "64",
        "elk.spacing.componentComponent": "72",
        "elk.layered.spacing.nodeNodeBetweenLayers": direction === "TB" ? "96" : "112",
        "elk.padding": "[top=24,left=24,bottom=24,right=24]",
      },
      children: roots,
      edges: hintEdges,
    };

    const laidOut = (await elk.layout(graph)) as ElkCompoundNode;
    const flatten = (node: ElkCompoundNode, offsetX: number, offsetY: number) => {
      const absX = Math.round(offsetX + (node.x ?? 0));
      const absY = Math.round(offsetY + (node.y ?? 0));
      const w = Math.round(node.width ?? GROUP_NODE_WIDTH);
      const h = Math.round(node.height ?? GROUP_NODE_HEIGHT);
      positions.set(node.id, {
        id: node.id,
        x: absX,
        y: absY,
        width: w,
        height: h,
      });
      for (const child of node.children ?? []) {
        flatten(child, absX, absY);
      }
    };
    for (const rootChild of laidOut.children ?? []) {
      flatten(rootChild, 0, 0);
    }
  }

  if (includeAllActive) {
    placeAllActiveNode(positions, direction);
  }

  return positions;
}

/**
 * Computes a deterministic Isolation Zone framed layout where conflicting clusters sit inside
 * separate mutually exclusive zone frames separated by wide firewall channels.
 */
export function computeIsolationZonesLayout(
  groups: GroupSummary[],
  subGroupOf: { child: string; parent: string }[],
  isolatedFrom: [string, string][],
  direction: LayoutDirection,
  includeAllActive: boolean,
): {
  positions: Map<string, PositionedGroupNode>;
  zones: PositionedZoneFrame[];
} {
  const descriptors = computeIsolationZoneDescriptors(groups, subGroupOf, isolatedFrom);
  const positions = new Map<string, PositionedGroupNode>();
  const zones: PositionedZoneFrame[] = [];

  const innerGapX = 32;
  const innerGapY = 28;
  const channelY = 92;
  const channelX = 104;

  // Compute each zone's internal local card layout first.
  const measured = descriptors.map((desc) => {
    const count = desc.groupIds.length;
    const cols =
      direction === "TB"
        ? Math.min(count, count > 4 ? 3 : count)
        : count > 3
          ? 2
          : 1;
    const rows = Math.max(1, Math.ceil(count / Math.max(1, cols)));
    const innerW = cols * GROUP_NODE_WIDTH + Math.max(0, cols - 1) * innerGapX;
    const innerH = rows * GROUP_NODE_HEIGHT + Math.max(0, rows - 1) * innerGapY;
    const width = innerW + ZONE_PAD_X * 2;
    const height = innerH + ZONE_PAD_TOP + ZONE_PAD_BOTTOM;
    return { desc, cols, width, height };
  });

  if (direction === "TB") {
    let cursorY = 24;
    for (const item of measured) {
      const zoneX = Math.round(-item.width / 2);
      const zoneY = cursorY;
      zones.push({
        id: item.desc.id,
        x: zoneX,
        y: zoneY,
        width: item.width,
        height: item.height,
        descriptor: item.desc,
      });
      item.desc.groupIds.forEach((gid, idx) => {
        const col = idx % item.cols;
        const row = Math.floor(idx / item.cols);
        positions.set(gid, {
          id: gid,
          x: zoneX + ZONE_PAD_X + col * (GROUP_NODE_WIDTH + innerGapX),
          y: zoneY + ZONE_PAD_TOP + row * (GROUP_NODE_HEIGHT + innerGapY),
          width: GROUP_NODE_WIDTH,
          height: GROUP_NODE_HEIGHT,
        });
      });
      cursorY += item.height + channelY;
    }
  } else {
    let cursorX = 24;
    for (const item of measured) {
      const zoneX = cursorX;
      const zoneY = Math.round(-item.height / 2);
      zones.push({
        id: item.desc.id,
        x: zoneX,
        y: zoneY,
        width: item.width,
        height: item.height,
        descriptor: item.desc,
      });
      item.desc.groupIds.forEach((gid, idx) => {
        const col = idx % item.cols;
        const row = Math.floor(idx / item.cols);
        positions.set(gid, {
          id: gid,
          x: zoneX + ZONE_PAD_X + col * (GROUP_NODE_WIDTH + innerGapX),
          y: zoneY + ZONE_PAD_TOP + row * (GROUP_NODE_HEIGHT + innerGapY),
          width: GROUP_NODE_WIDTH,
          height: GROUP_NODE_HEIGHT,
        });
      });
      cursorX += item.width + channelX;
    }
  }

  if (includeAllActive) {
    placeAllActiveNode(positions, direction, zones);
  }

  return { positions, zones };
}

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
    .filter((e) => groupIdSet.has(e.child) && groupIdSet.has(e.parent) && e.child !== e.parent)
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
    placeAllActiveNode(positions, direction);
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
  /** Snapshot of backdrop zone frames (non-empty in isolation frame mode). */
  getZoneFrames?: () => PositionedZoneFrame[];
  /** Begin dragging a node (sets `fx`/`fy` and reheats physics). */
  startDrag: (id: string, topLeftX: number, topLeftY: number) => void;
  /** Update dragged node position while physics react live around it. */
  dragTo: (id: string, topLeftX: number, topLeftY: number) => void;
  /** Release dragged node and let the simulation smoothly cool down. */
  endDrag: (id: string) => void;
  /** Subscribe to live animation-frame ticks. Returns unsubscribe function. */
  onTick: (
    listener: (
      positions: Map<string, PositionedGroupNode>,
      zones?: PositionedZoneFrame[],
    ) => void,
  ) => () => void;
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

  const validSubEdges = subGroupOf
    .filter((e) => groupIdSet.has(e.parent) && groupIdSet.has(e.child) && e.parent !== e.child)
    .sort((a, b) => a.parent.localeCompare(b.parent) || a.child.localeCompare(b.child));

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
      : validSubEdges;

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
    .filter(([a, b]) => groupIdSet.has(a) && groupIdSet.has(b) && a !== b)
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
 * Live macro-body force simulation for `Frame: Membership` mode.
 * Each top-level containment tree is packed cleanly bottom-up and simulated as a non-overlapping
 * rigid compound body that reacts to `AuthorityOver` links and `IsolatedFrom` repulsion.
 */
export function createMembershipCompoundForceSimulation(
  groups: GroupSummary[],
  subGroupOf: { child: string; parent: string }[],
  authorityOver: AuthorityEdgeSummary[],
  isolatedFrom: [string, string][],
  includeAllActive: boolean,
): LiveForceSimulation {
  const sortedGroups = [...groups].sort((a, b) => a.id.localeCompare(b.id));
  const groupIdSet = new Set(sortedGroups.map((g) => g.id));
  const containment = extractMembershipContainment(sortedGroups, subGroupOf);

  // Recursively measure and pack each subtree relative to its own top-left (0, 0).
  interface LocalSubtree {
    rootId: string;
    width: number;
    height: number;
    offsets: Map<string, { dx: number; dy: number; width: number; height: number }>;
  }

  const packSubtree = (gid: string, seen = new Set<string>()): LocalSubtree => {
    const offsets = new Map<string, { dx: number; dy: number; width: number; height: number }>();
    if (seen.has(gid)) {
      offsets.set(gid, { dx: 0, dy: 0, width: GROUP_NODE_WIDTH, height: GROUP_NODE_HEIGHT });
      return { rootId: gid, width: GROUP_NODE_WIDTH, height: GROUP_NODE_HEIGHT, offsets };
    }
    const nextSeen = new Set(seen);
    nextSeen.add(gid);
    const children = (containment.childrenByParent.get(gid) ?? []).filter(
      (c) => !nextSeen.has(c),
    );
    if (children.length === 0) {
      offsets.set(gid, { dx: 0, dy: 0, width: GROUP_NODE_WIDTH, height: GROUP_NODE_HEIGHT });
      return { rootId: gid, width: GROUP_NODE_WIDTH, height: GROUP_NODE_HEIGHT, offsets };
    }

    const packedChildren = children.map((c) => packSubtree(c, nextSeen));
    const childGap = 32;
    const cols = packedChildren.length > 3 ? 2 : packedChildren.length;
    const rowHeights: number[] = [];
    const colWidths: number[] = [];

    packedChildren.forEach((child, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      colWidths[col] = Math.max(colWidths[col] ?? 0, child.width);
      rowHeights[row] = Math.max(rowHeights[row] ?? 0, child.height);
    });

    const innerW =
      colWidths.reduce((s, w) => s + w, 0) + Math.max(0, colWidths.length - 1) * childGap;
    const innerH =
      rowHeights.reduce((s, h) => s + h, 0) + Math.max(0, rowHeights.length - 1) * childGap;
    const width = Math.max(GROUP_NODE_WIDTH + CONTAINER_PAD_X * 2, innerW + CONTAINER_PAD_X * 2);
    const height = CONTAINER_PAD_TOP + innerH + CONTAINER_PAD_BOTTOM;

    offsets.set(gid, { dx: 0, dy: 0, width, height });

    packedChildren.forEach((child, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      const cellX =
        CONTAINER_PAD_X +
        colWidths.slice(0, col).reduce((s, w) => s + w + childGap, 0);
      const cellY =
        CONTAINER_PAD_TOP +
        rowHeights.slice(0, row).reduce((s, h) => s + h + childGap, 0);
      for (const [subId, off] of child.offsets.entries()) {
        offsets.set(subId, {
          dx: cellX + off.dx,
          dy: cellY + off.dy,
          width: off.width,
          height: off.height,
        });
      }
    });

    return { rootId: gid, width, height, offsets };
  };

  const rootIds = sortedGroups
    .filter((g) => !containment.primaryParentByChild.has(g.id))
    .map((g) => g.id);
  const subtrees = rootIds.map((id) => packSubtree(id));
  const subtreeByRoot = new Map(subtrees.map((s) => [s.rootId, s]));
  const rootByGroupId = new Map<string, string>();
  for (const st of subtrees) {
    for (const gid of st.offsets.keys()) rootByGroupId.set(gid, st.rootId);
  }

  const n = subtrees.length;
  const initRadius = Math.max(280, n * 95);
  const simNodes: ForceGroupSimNode[] = subtrees.map((st, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(1, n) - Math.PI / 2;
    const jitter = (hashStringToUnit(st.rootId) - 0.5) * 24;
    return {
      id: st.rootId,
      x: Math.cos(angle) * initRadius + jitter,
      y: Math.sin(angle) * initRadius * 0.72,
      width: st.width,
      height: st.height,
      depth: 0,
    };
  });

  const nodeById = new Map(simNodes.map((nd) => [nd.id, nd]));
  const simLinks: ForceGroupSimLink[] = [];
  const seenLinks = new Set<string>();
  for (const e of authorityOver) {
    if (e.source.kind !== "group") continue;
    if (!groupIdSet.has(e.source.id) || !groupIdSet.has(e.target)) continue;
    const rA = rootByGroupId.get(e.source.id);
    const rB = rootByGroupId.get(e.target);
    if (!rA || !rB || rA === rB) continue;
    const key = `${rA}->${rB}`;
    if (seenLinks.has(key)) continue;
    seenLinks.add(key);
    simLinks.push({ source: rA, target: rB, kind: "authority" });
  }

  const isoPairs: [ForceGroupSimNode, ForceGroupSimNode, number][] = [];
  const seenIso = new Set<string>();
  for (const [a, b] of isolatedFrom) {
    const rA = rootByGroupId.get(a);
    const rB = rootByGroupId.get(b);
    if (!rA || !rB || rA === rB) continue;
    const key = canonicalPairKey(rA, rB);
    if (seenIso.has(key)) continue;
    seenIso.add(key);
    const nA = nodeById.get(rA);
    const nB = nodeById.get(rB);
    if (nA && nB) {
      const targetDist = Math.hypot((nA.width + nB.width) / 2, (nA.height + nB.height) / 2) + 180;
      isoPairs.push([nA, nB, targetDist]);
    }
  }

  const applyCustomForces = (alpha: number) => {
    for (const [na, nb, targetDist] of isoPairs) {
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
        const push = ((targetDist - dist) / targetDist) * 30 * Math.max(alpha, 0.12);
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
    separateRectOverlaps(simNodes, 64, 56, 0.82);
  };

  const simulation = forceSimulation<ForceGroupSimNode>(simNodes)
    .force(
      "link",
      forceLink<ForceGroupSimNode, ForceGroupSimLink>(simLinks)
        .id((d) => d.id)
        .distance(380)
        .strength(0.24),
    )
    .force("charge", forceManyBody<ForceGroupSimNode>().strength(-1400).distanceMax(1400))
    .force("center", forceCenter(0, 0).strength(0.05))
    .velocityDecay(0.45)
    .stop();

  if (simNodes.length > 0) {
    for (let tick = 0; tick < 260; tick++) {
      simulation.tick();
      applyCustomForces(simulation.alpha());
    }
    for (let pass = 0; pass < 24; pass++) {
      separateRectOverlaps(simNodes, 60, 52, 1.0);
    }
    for (const nd of simNodes) {
      nd.vx = 0;
      nd.vy = 0;
    }
  }

  let virtualAllActivePos: PositionedGroupNode | null = null;
  if (includeAllActive) {
    const tmp = new Map<string, PositionedGroupNode>();
    for (const nd of simNodes) {
      tmp.set(nd.id, {
        id: nd.id,
        x: Math.round(nd.x - nd.width / 2),
        y: Math.round(nd.y - nd.height / 2),
        width: nd.width,
        height: nd.height,
      });
    }
    placeAllActiveNode(tmp, "TB");
    virtualAllActivePos = tmp.get(ALL_ACTIVE_GROUP_ID) ?? null;
  }

  const getPositions = (): Map<string, PositionedGroupNode> => {
    const out = new Map<string, PositionedGroupNode>();
    for (const nd of simNodes) {
      const st = subtreeByRoot.get(nd.id);
      if (!st) continue;
      const rootX = Math.round(nd.x - nd.width / 2);
      const rootY = Math.round(nd.y - nd.height / 2);
      for (const [gid, off] of st.offsets.entries()) {
        out.set(gid, {
          id: gid,
          x: rootX + off.dx,
          y: rootY + off.dy,
          width: off.width,
          height: off.height,
        });
      }
    }
    if (virtualAllActivePos) {
      out.set(ALL_ACTIVE_GROUP_ID, { ...virtualAllActivePos });
    }
    return out;
  };

  const listeners = new Set<
    (positions: Map<string, PositionedGroupNode>, zones?: PositionedZoneFrame[]) => void
  >();
  const emit = () => {
    if (listeners.size === 0) return;
    const snap = getPositions();
    for (const cb of listeners) cb(snap);
  };

  simulation.on("tick", () => {
    applyCustomForces(simulation.alpha());
    emit();
  });

  const pinGroupNode = (id: string, topLeftX: number, topLeftY: number, isStart: boolean) => {
    if (id === ALL_ACTIVE_GROUP_ID && virtualAllActivePos) {
      virtualAllActivePos = { ...virtualAllActivePos, x: topLeftX, y: topLeftY };
      emit();
      return;
    }
    const rootId = rootByGroupId.get(id);
    if (!rootId) return;
    const st = subtreeByRoot.get(rootId);
    const nd = nodeById.get(rootId);
    const off = st?.offsets.get(id);
    if (!st || !nd || !off) return;
    const rootTopLeftX = topLeftX - off.dx;
    const rootTopLeftY = topLeftY - off.dy;
    nd.fx = rootTopLeftX + nd.width / 2;
    nd.fy = rootTopLeftY + nd.height / 2;
    nd.x = nd.fx;
    nd.y = nd.fy;
    if (isStart) {
      simulation.alphaTarget(0.24).restart();
    } else if (simulation.alpha() < 0.08) {
      simulation.alpha(0.16).restart();
    }
    emit();
  };

  return {
    getPositions,
    startDrag: (id, x, y) => pinGroupNode(id, x, y, true),
    dragTo: (id, x, y) => pinGroupNode(id, x, y, false),
    endDrag(id) {
      if (id === ALL_ACTIVE_GROUP_ID) return;
      const rootId = rootByGroupId.get(id);
      if (!rootId) return;
      const nd = nodeById.get(rootId);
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
 * Live macro-body force simulation for `Frame: Isolation` mode.
 * Each Isolation Zone is simulated as a non-overlapping framed cluster whose members stay
 * cleanly inside their zone walls while opposing zones strongly repel across firewall channels.
 */
export function createIsolationZonesForceSimulation(
  groups: GroupSummary[],
  subGroupOf: { child: string; parent: string }[],
  authorityOver: AuthorityEdgeSummary[],
  isolatedFrom: [string, string][],
  includeAllActive: boolean,
): LiveForceSimulation {
  const descriptors = computeIsolationZoneDescriptors(groups, subGroupOf, isolatedFrom);
  const innerGapX = 32;
  const innerGapY = 28;

  interface PackedZone {
    desc: IsolationZoneDescriptor;
    width: number;
    height: number;
    offsets: Map<string, { dx: number; dy: number }>;
  }

  const packedZones: PackedZone[] = descriptors.map((desc) => {
    const count = desc.groupIds.length;
    const cols = count > 2 ? 2 : Math.max(1, count);
    const rows = Math.max(1, Math.ceil(count / cols));
    const innerW = cols * GROUP_NODE_WIDTH + Math.max(0, cols - 1) * innerGapX;
    const innerH = rows * GROUP_NODE_HEIGHT + Math.max(0, rows - 1) * innerGapY;
    const offsets = new Map<string, { dx: number; dy: number }>();
    desc.groupIds.forEach((gid, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      offsets.set(gid, {
        dx: ZONE_PAD_X + col * (GROUP_NODE_WIDTH + innerGapX),
        dy: ZONE_PAD_TOP + row * (GROUP_NODE_HEIGHT + innerGapY),
      });
    });
    return {
      desc,
      width: innerW + ZONE_PAD_X * 2,
      height: innerH + ZONE_PAD_TOP + ZONE_PAD_BOTTOM,
      offsets,
    };
  });

  const zoneById = new Map(packedZones.map((z) => [z.desc.id, z]));
  const zoneIdByGroupId = new Map<string, string>();
  for (const z of packedZones) {
    for (const gid of z.desc.groupIds) zoneIdByGroupId.set(gid, z.desc.id);
  }

  const n = packedZones.length;
  const initRadius = Math.max(300, n * 130);
  const simNodes: ForceGroupSimNode[] = packedZones.map((z, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(1, n) - Math.PI / 2;
    return {
      id: z.desc.id,
      x: Math.cos(angle) * initRadius,
      y: Math.sin(angle) * initRadius * 0.78,
      width: z.width,
      height: z.height,
      depth: 0,
    };
  });

  const nodeById = new Map(simNodes.map((nd) => [nd.id, nd]));
  const simLinks: ForceGroupSimLink[] = [];
  const seenLinks = new Set<string>();
  for (const e of authorityOver) {
    if (e.source.kind !== "group") continue;
    const zA = zoneIdByGroupId.get(e.source.id);
    const zB = zoneIdByGroupId.get(e.target);
    if (!zA || !zB || zA === zB) continue;
    const key = canonicalPairKey(zA, zB);
    if (seenLinks.has(key)) continue;
    seenLinks.add(key);
    simLinks.push({ source: zA, target: zB, kind: "authority" });
  }

  const isoPairs: [ForceGroupSimNode, ForceGroupSimNode, number][] = [];
  const seenIso = new Set<string>();
  for (const z of packedZones) {
    for (const otherId of z.desc.isolatedFromZoneIds) {
      const key = canonicalPairKey(z.desc.id, otherId);
      if (seenIso.has(key)) continue;
      seenIso.add(key);
      const nA = nodeById.get(z.desc.id);
      const nB = nodeById.get(otherId);
      if (nA && nB) {
        const targetDist = Math.hypot((nA.width + nB.width) / 2, (nA.height + nB.height) / 2) + 200;
        isoPairs.push([nA, nB, targetDist]);
      }
    }
  }

  const applyCustomForces = (alpha: number) => {
    for (const [na, nb, targetDist] of isoPairs) {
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
        const push = ((targetDist - dist) / targetDist) * 34 * Math.max(alpha, 0.12);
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
    separateRectOverlaps(simNodes, 84, 72, 0.85);
  };

  const simulation = forceSimulation<ForceGroupSimNode>(simNodes)
    .force(
      "link",
      forceLink<ForceGroupSimNode, ForceGroupSimLink>(simLinks)
        .id((d) => d.id)
        .distance(460)
        .strength(0.12),
    )
    .force("charge", forceManyBody<ForceGroupSimNode>().strength(-1500).distanceMax(1600))
    .force("center", forceCenter(0, 0).strength(0.05))
    .velocityDecay(0.45)
    .stop();

  if (simNodes.length > 0) {
    for (let tick = 0; tick < 240; tick++) {
      simulation.tick();
      applyCustomForces(simulation.alpha());
    }
    for (let pass = 0; pass < 24; pass++) {
      separateRectOverlaps(simNodes, 80, 68, 1.0);
    }
    for (const nd of simNodes) {
      nd.vx = 0;
      nd.vy = 0;
    }
  }

  const getZoneFrames = (): PositionedZoneFrame[] =>
    simNodes.map((nd) => {
      const z = zoneById.get(nd.id)!;
      return {
        id: z.desc.id,
        x: Math.round(nd.x - nd.width / 2),
        y: Math.round(nd.y - nd.height / 2),
        width: nd.width,
        height: nd.height,
        descriptor: z.desc,
      };
    });

  let virtualAllActivePos: PositionedGroupNode | null = null;
  if (includeAllActive) {
    const tmp = new Map<string, PositionedGroupNode>();
    placeAllActiveNode(tmp, "TB", getZoneFrames());
    virtualAllActivePos = tmp.get(ALL_ACTIVE_GROUP_ID) ?? null;
  }

  const getPositions = (): Map<string, PositionedGroupNode> => {
    const out = new Map<string, PositionedGroupNode>();
    for (const nd of simNodes) {
      const z = zoneById.get(nd.id);
      if (!z) continue;
      const zx = Math.round(nd.x - nd.width / 2);
      const zy = Math.round(nd.y - nd.height / 2);
      for (const [gid, off] of z.offsets.entries()) {
        out.set(gid, {
          id: gid,
          x: zx + off.dx,
          y: zy + off.dy,
          width: GROUP_NODE_WIDTH,
          height: GROUP_NODE_HEIGHT,
        });
      }
    }
    if (virtualAllActivePos) {
      out.set(ALL_ACTIVE_GROUP_ID, { ...virtualAllActivePos });
    }
    return out;
  };

  const listeners = new Set<
    (positions: Map<string, PositionedGroupNode>, zones?: PositionedZoneFrame[]) => void
  >();
  const emit = () => {
    if (listeners.size === 0) return;
    const snap = getPositions();
    const zSnap = getZoneFrames();
    for (const cb of listeners) cb(snap, zSnap);
  };

  simulation.on("tick", () => {
    applyCustomForces(simulation.alpha());
    emit();
  });

  const pinNode = (id: string, topLeftX: number, topLeftY: number, isStart: boolean) => {
    if (id === ALL_ACTIVE_GROUP_ID && virtualAllActivePos) {
      virtualAllActivePos = { ...virtualAllActivePos, x: topLeftX, y: topLeftY };
      emit();
      return;
    }
    const zId = zoneIdByGroupId.get(id);
    if (!zId) return;
    const z = zoneById.get(zId);
    const nd = nodeById.get(zId);
    const off = z?.offsets.get(id);
    if (!z || !nd || !off) return;
    const zx = topLeftX - off.dx;
    const zy = topLeftY - off.dy;
    nd.fx = zx + nd.width / 2;
    nd.fy = zy + nd.height / 2;
    nd.x = nd.fx;
    nd.y = nd.fy;
    if (isStart) {
      simulation.alphaTarget(0.24).restart();
    } else if (simulation.alpha() < 0.08) {
      simulation.alpha(0.16).restart();
    }
    emit();
  };

  return {
    getPositions,
    getZoneFrames,
    startDrag: (id, x, y) => pinNode(id, x, y, true),
    dragTo: (id, x, y) => pinNode(id, x, y, false),
    endDrag(id) {
      if (id === ALL_ACTIVE_GROUP_ID) return;
      const zId = zoneIdByGroupId.get(id);
      if (!zId) return;
      const nd = nodeById.get(zId);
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
 * Returns true if `outer` strictly encloses `inner`'s center and dimensions (compound containment).
 */
export function rectEncloses(outer: RectBox, inner: RectBox): boolean {
  return (
    inner.x >= outer.x - 1 &&
    inner.y >= outer.y - 1 &&
    inner.x + inner.width <= outer.x + outer.width + 1 &&
    inner.y + inner.height <= outer.y + outer.height + 1 &&
    outer.width * outer.height > inner.width * inner.height + 1
  );
}

/**
 * Computes an architectural callout curve when one node physically encloses the other
 * (e.g. an `AuthorityOver` edge from a parent container to its nested child group).
 */
export function computeNestedContainmentEdgePath(
  sourceRect: RectBox,
  targetRect: RectBox,
  padTarget = 4,
): EdgePathGeometry {
  if (rectEncloses(sourceRect, targetRect)) {
    const sx = targetRect.x + targetRect.width / 2;
    const sy = sourceRect.y + CONTAINER_HEADER_HEIGHT;
    const tx = sx;
    const ty = targetRect.y - padTarget;
    const midY = (sy + ty) / 2;
    return {
      path: `M ${sx.toFixed(1)} ${sy.toFixed(1)} L ${tx.toFixed(1)} ${ty.toFixed(1)}`,
      labelX: sx,
      labelY: midY,
    };
  }
  const sx = sourceRect.x + sourceRect.width / 2;
  const sy = sourceRect.y;
  const tx = sx;
  const ty = targetRect.y + CONTAINER_HEADER_HEIGHT + padTarget;
  const midY = (sy + ty) / 2;
  return {
    path: `M ${sx.toFixed(1)} ${sy.toFixed(1)} L ${tx.toFixed(1)} ${ty.toFixed(1)}`,
    labelX: sx,
    labelY: midY,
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
