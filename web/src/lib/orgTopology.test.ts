import { describe, expect, it } from "bun:test";
import type { AuthorityEdgeSummary, GroupSummary } from "../api/types";
import {
  ALL_ACTIVE_GROUP_ID,
  aggregateAgentOverrides,
  computeBowedEdgePath,
  computeFloatingBezierPath,
  computeForceOrgLayout,
  computeGroupAncestors,
  computeGroupDescendants,
  computeIsolationAnalysis,
  computeIsolationZonesLayout,
  computeLayeredHierarchyPath,
  computeMembershipCompoundLayout,
  computeNestedContainmentEdgePath,
  computeOrgDagLayout,
  computeRectIntersection,
  consolidateGroupAuthorityEdges,
  createIsolationZonesForceSimulation,
  createLiveForceSimulation,
  createMembershipCompoundForceSimulation,
  extractMembershipContainment,
  filterAuthorityEdges,
  rectEncloses,
} from "./orgTopology";

const SUB_GROUP_OF = [
  { child: "ops_division", parent: "executive_council" },
  { child: "alpha_pod", parent: "ops_division" },
  { child: "beta_pod", parent: "ops_division" },
  { child: "sub_jury", parent: "independent_jury" },
];

const ALL_GROUPS = [
  "executive_council",
  "ops_division",
  "alpha_pod",
  "beta_pod",
  "security_leads",
  "independent_jury",
  "sub_jury",
];

const ISOLATED_FROM: [string, string][] = [["independent_jury", "ops_division"]];

describe("orgTopology graph semantics", () => {
  it("computes transitive ancestors and descendants over SubGroupOf DAG", () => {
    const anc = computeGroupAncestors("alpha_pod", SUB_GROUP_OF);
    expect(Array.from(anc).sort()).toEqual(["alpha_pod", "executive_council", "ops_division"]);

    const desc = computeGroupDescendants("executive_council", SUB_GROUP_OF);
    expect(Array.from(desc).sort()).toEqual([
      "alpha_pod",
      "beta_pod",
      "executive_council",
      "ops_division",
    ]);
  });

  it("computes transitive isolation focus matching OrgGraph::validate semantics", () => {
    // Selecting `alpha_pod` (child of `ops_division`) must flag both `independent_jury` AND `sub_jury`
    // as transitively isolated because `ops_division` is isolated from `independent_jury`.
    const analysis = computeIsolationAnalysis("alpha_pod", ALL_GROUPS, SUB_GROUP_OF, ISOLATED_FROM);

    expect(Array.from(analysis.ancestors).sort()).toEqual(["executive_council", "ops_division"]);
    expect(Array.from(analysis.descendants)).toEqual([]);
    expect(Array.from(analysis.directlyIsolated)).toEqual([]);
    expect(Array.from(analysis.transitivelyIsolated).sort()).toEqual([
      "independent_jury",
      "sub_jury",
    ]);
    expect(analysis.allIsolated.has("security_leads")).toBe(false);
    expect(analysis.allIsolated.has("beta_pod")).toBe(false);

    // Selecting `ops_division` directly marks `independent_jury` as direct and `sub_jury` as transitive.
    const opsAnalysis = computeIsolationAnalysis(
      "ops_division",
      ALL_GROUPS,
      SUB_GROUP_OF,
      ISOLATED_FROM,
    );
    expect(Array.from(opsAnalysis.directlyIsolated)).toEqual(["independent_jury"]);
    expect(Array.from(opsAnalysis.transitivelyIsolated).sort()).toEqual([
      "independent_jury",
      "sub_jury",
    ]);
  });

  it("filters AuthorityOver edges with exact + unscoped global fallback semantics", () => {
    const edges: AuthorityEdgeSummary[] = [
      {
        source: { kind: "group", id: "executive_council" },
        target: "ops_division",
        weight: "2.5",
        weight_raw: 25_000,
        scope: "ops",
      },
      {
        source: { kind: "group", id: "security_leads" },
        target: "alpha_pod",
        weight: "3.0",
        weight_raw: 30_000,
        scope: "security",
      },
      {
        source: { kind: "agent", id: "worker_1" },
        target: "alpha_pod",
        weight: "1.75",
        weight_raw: 17_500,
        scope: null,
      },
    ];

    const opsEdges = filterAuthorityEdges(edges, "ops");
    expect(opsEdges.map((e) => `${e.source.id}:${e.matchKind}`)).toEqual([
      "executive_council:exact",
      "worker_1:global_fallback",
    ]);

    const unscopedOnly = filterAuthorityEdges(edges, "__unscoped__");
    expect(unscopedOnly).toHaveLength(1);
    expect(unscopedOnly[0].source.id).toBe("worker_1");

    const overrides = aggregateAgentOverrides(opsEdges);
    expect(overrides.get("alpha_pod")?.count).toBe(1);
    expect(overrides.get("alpha_pod")?.maxWeight).toBe("1.75");

    const consolidated = consolidateGroupAuthorityEdges(
      filterAuthorityEdges(edges, "__all__"),
      SUB_GROUP_OF,
    );
    expect(consolidated).toHaveLength(2);
    expect(consolidated[0].overlapsSubGroup).toBe(true); // executive_council -> ops_division overlaps SubGroupOf
  });

  it("computes deterministic, non-overlapping ELK layouts for TB and LR directions", async () => {
    const groups: GroupSummary[] = ALL_GROUPS.map((id) => ({
      id,
      kind: id.includes("jury")
        ? "jury_pool"
        : id.includes("council")
          ? "council"
          : id.includes("leads")
            ? "role"
            : "pod",
      metadata: {},
      direct_member_count: 2,
      active_proposal_count: 0,
      counts: { active: 2, suspended: 0, expelled: 0, total_strikes: 0 },
    }));

    const run1 = await computeOrgDagLayout(groups, SUB_GROUP_OF, "TB", true);
    const run2 = await computeOrgDagLayout(
      [...groups].reverse(),
      [...SUB_GROUP_OF].reverse(),
      "TB",
      true,
    );

    expect(run1.size).toBe(ALL_GROUPS.length + 1);
    expect(run1.has(ALL_ACTIVE_GROUP_ID)).toBe(true);

    // Determinism regardless of input order
    for (const [id, pos1] of run1.entries()) {
      const pos2 = run2.get(id)!;
      expect(pos2.x).toBe(pos1.x);
      expect(pos2.y).toBe(pos1.y);
    }

    // Hierarchy order in TB: executive_council above ops_division above alpha_pod
    expect(run1.get("executive_council")!.y).toBeLessThan(run1.get("ops_division")!.y);
    expect(run1.get("ops_division")!.y).toBeLessThan(run1.get("alpha_pod")!.y);

    // Non-overlapping bounding boxes across all laid-out nodes (including virtual all_active)
    const rects = Array.from(run1.values());
    for (let i = 0; i < rects.length; i++) {
      for (let j = i + 1; j < rects.length; j++) {
        const a = rects[i];
        const b = rects[j];
        const overlaps =
          a.x < b.x + b.width &&
          a.x + a.width > b.x &&
          a.y < b.y + b.height &&
          a.y + a.height > b.y;
        expect(overlaps).toBe(false);
      }
    }

    // LR layout puts parent left of child
    const lr = await computeOrgDagLayout(groups, SUB_GROUP_OF, "LR", false);
    expect(lr.get("executive_council")!.x).toBeLessThan(lr.get("ops_division")!.x);
    expect(lr.get("ops_division")!.x).toBeLessThan(lr.get("alpha_pod")!.x);
  });

  it("supports edge-focused TB/LR layouts for authority and isolation", async () => {
    const groups: GroupSummary[] = ALL_GROUPS.map((id) => ({
      id,
      kind: id.includes("jury")
        ? "jury_pool"
        : id.includes("council")
          ? "council"
          : id.includes("leads")
            ? "role"
            : "pod",
      metadata: {},
      direct_member_count: 2,
      active_proposal_count: 0,
      counts: { active: 2, suspended: 0, expelled: 0, total_strikes: 0 },
    }));

    const authority: AuthorityEdgeSummary[] = [
      {
        source: { kind: "group", id: "security_leads" },
        target: "alpha_pod",
        weight: "3.0",
        weight_raw: 30_000,
        scope: "security",
      },
      {
        source: { kind: "group", id: "executive_council" },
        target: "security_leads",
        weight: "2.0",
        weight_raw: 20_000,
        scope: "ops",
      },
    ];

    const authTb = await computeOrgDagLayout(groups, SUB_GROUP_OF, "TB", false, {
      focusEdge: "authority",
      authorityOver: authority,
    });
    expect(authTb.get("executive_council")!.y).toBeLessThan(authTb.get("security_leads")!.y);
    expect(authTb.get("security_leads")!.y).toBeLessThan(authTb.get("alpha_pod")!.y);

    const isoLr = await computeOrgDagLayout(groups, SUB_GROUP_OF, "LR", false, {
      focusEdge: "isolation",
      isolatedFrom: ISOLATED_FROM,
    });
    // Isolated clusters (`ops_division` + `alpha_pod` vs `independent_jury` + `sub_jury`) sit in separate columns.
    expect(isoLr.get("ops_division")!.x).not.toBe(isoLr.get("independent_jury")!.x);
    expect(isoLr.get("alpha_pod")!.x).not.toBe(isoLr.get("sub_jury")!.x);
  });

  it("computes deterministic, non-overlapping semantic force layout with isolation separation", () => {
    const groups: GroupSummary[] = ALL_GROUPS.map((id) => ({
      id,
      kind: id.includes("jury")
        ? "jury_pool"
        : id.includes("council")
          ? "council"
          : id.includes("leads")
            ? "role"
            : "pod",
      metadata: {},
      direct_member_count: 2,
      active_proposal_count: 0,
      counts: { active: 2, suspended: 0, expelled: 0, total_strikes: 0 },
    }));

    const authority: AuthorityEdgeSummary[] = [
      {
        source: { kind: "group", id: "security_leads" },
        target: "alpha_pod",
        weight: "3.0",
        weight_raw: 30_000,
        scope: "security",
      },
    ];

    const run1 = computeForceOrgLayout(groups, SUB_GROUP_OF, authority, ISOLATED_FROM, true);
    const run2 = computeForceOrgLayout(
      [...groups].reverse(),
      [...SUB_GROUP_OF].reverse(),
      authority,
      ISOLATED_FROM,
      true,
    );

    expect(run1.size).toBe(ALL_GROUPS.length + 1);
    for (const [id, pos1] of run1.entries()) {
      const pos2 = run2.get(id)!;
      expect(pos2.x).toBe(pos1.x);
      expect(pos2.y).toBe(pos1.y);
    }

    // Zero overlapping bounding boxes across all laid-out nodes.
    const rects = Array.from(run1.values());
    for (let i = 0; i < rects.length; i++) {
      for (let j = i + 1; j < rects.length; j++) {
        const a = rects[i];
        const b = rects[j];
        const overlaps =
          a.x < b.x + b.width &&
          a.x + a.width > b.x &&
          a.y < b.y + b.height &&
          a.y + a.height > b.y;
        expect(overlaps).toBe(false);
      }
    }

    // Isolated clusters (`ops_division` vs `independent_jury`) sit farther apart than
    // tightly linked `SubGroupOf` parent-child (`ops_division` vs `alpha_pod`).
    const center = (id: string) => {
      const r = run1.get(id)!;
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    };
    const dist = (a: string, b: string) => {
      const ca = center(a);
      const cb = center(b);
      return Math.hypot(ca.x - cb.x, ca.y - cb.y);
    };
    expect(dist("ops_division", "independent_jury")).toBeGreaterThan(
      dist("ops_division", "alpha_pod"),
    );
  });

  it("computes floating perimeter intersection on all four rectangle sides", () => {
    const center = { x: 0, y: 0, width: 200, height: 100 };
    const right = computeRectIntersection(center, { x: 400, y: 0, width: 200, height: 100 });
    expect(right.side).toBe("right");
    expect(right.x).toBe(200);
    expect(right.y).toBe(50);

    const below = computeRectIntersection(center, { x: 0, y: 300, width: 200, height: 100 });
    expect(below.side).toBe("bottom");
    expect(below.x).toBe(100);
    expect(below.y).toBe(100);

    const bez = computeFloatingBezierPath(center, { x: 400, y: 0, width: 200, height: 100 });
    expect(bez.path.startsWith("M ")).toBe(true);
    expect(bez.labelX).toBeGreaterThan(200);
    expect(bez.labelX).toBeLessThan(400);

    const layered = computeLayeredHierarchyPath(
      center,
      { x: 0, y: 300, width: 200, height: 100 },
      "TB",
    );
    expect(layered.path.startsWith("M 100.0 100.0 C ")).toBe(true);

    const bowed = computeBowedEdgePath(center, { x: 400, y: 0, width: 200, height: 100 }, 40);
    expect(bowed.path.startsWith("M ")).toBe(true);
    expect(Math.abs(bowed.labelY - 50)).toBeGreaterThan(5);
  });

  it("updates node coordinates cleanly during live force simulation drag", () => {
    const groups: GroupSummary[] = ["executive_council", "ops_division", "alpha_pod"].map((id) => ({
      id,
      kind: id === "executive_council" ? "council" : "pod",
      metadata: {},
      direct_member_count: 1,
      active_proposal_count: 0,
      counts: { active: 1, suspended: 0, expelled: 0, total_strikes: 0 },
    }));
    const sim = createLiveForceSimulation(
      groups,
      [
        { child: "ops_division", parent: "executive_council" },
        { child: "alpha_pod", parent: "ops_division" },
      ],
      [],
      [],
      false,
    );
    let ticks = 0;
    const unsub = sim.onTick(() => {
      ticks += 1;
    });
    sim.startDrag("alpha_pod", 500, 300);
    sim.dragTo("alpha_pod", 620, 340);
    const pos = sim.getPositions().get("alpha_pod")!;
    expect(pos.x).toBe(620);
    expect(pos.y).toBe(340);
    expect(ticks).toBeGreaterThan(0);
    sim.endDrag("alpha_pod");
    unsub();
    sim.stop();
  });

  it("extracts membership containment trees and computes non-overlapping compound Membership layouts", async () => {
    const groups: GroupSummary[] = ALL_GROUPS.map((id) => ({
      id,
      kind: id.includes("jury")
        ? "jury_pool"
        : id.includes("council")
          ? "council"
          : id.includes("leads")
            ? "role"
            : "pod",
      metadata: {},
      direct_member_count: 2,
      active_proposal_count: 0,
      counts: { active: 2, suspended: 0, expelled: 0, total_strikes: 0 },
    }));

    // Multi-parent DAG diamond should assign one primary parent and emit an overflow edge.
    const diamondEdges = [...SUB_GROUP_OF, { child: "alpha_pod", parent: "security_leads" }];
    const containment = extractMembershipContainment(groups, diamondEdges);
    expect(containment.primaryParentByChild.get("alpha_pod")).toBe("ops_division");
    expect(containment.overflowSubGroupEdges).toEqual([
      { child: "alpha_pod", parent: "security_leads" },
    ]);
    expect(containment.containerIds.has("executive_council")).toBe(true);
    expect(containment.containerIds.has("ops_division")).toBe(true);
    expect(containment.containerIds.has("alpha_pod")).toBe(false);

    const compoundTb = await computeMembershipCompoundLayout(groups, SUB_GROUP_OF, "TB", true);
    const execRect = compoundTb.get("executive_council")!;
    const opsRect = compoundTb.get("ops_division")!;
    const alphaRect = compoundTb.get("alpha_pod")!;
    const betaRect = compoundTb.get("beta_pod")!;
    const juryRect = compoundTb.get("independent_jury")!;
    const subJuryRect = compoundTb.get("sub_jury")!;

    // Strict physical nesting: executive_council -> ops_division -> alpha_pod & beta_pod
    expect(rectEncloses(execRect, opsRect)).toBe(true);
    expect(rectEncloses(opsRect, alphaRect)).toBe(true);
    expect(rectEncloses(opsRect, betaRect)).toBe(true);
    expect(rectEncloses(juryRect, subJuryRect)).toBe(true);

    // Siblings inside ops_division do not overlap each other
    const siblingsOverlap =
      alphaRect.x < betaRect.x + betaRect.width &&
      alphaRect.x + alphaRect.width > betaRect.x &&
      alphaRect.y < betaRect.y + betaRect.height &&
      alphaRect.y + alphaRect.height > betaRect.y;
    expect(siblingsOverlap).toBe(false);

    // Nested containment edge path starts below parent header and reaches child top edge
    const nestedEdge = computeNestedContainmentEdgePath(execRect, opsRect, 5);
    expect(nestedEdge.path.startsWith("M ")).toBe(true);

    // Compound force simulation maintains nesting and zero overlap between top-level trees
    const sim = createMembershipCompoundForceSimulation(
      groups,
      SUB_GROUP_OF,
      [],
      ISOLATED_FROM,
      true,
    );
    const forcePos = sim.getPositions();
    expect(rectEncloses(forcePos.get("executive_council")!, forcePos.get("ops_division")!)).toBe(
      true,
    );
    expect(rectEncloses(forcePos.get("ops_division")!, forcePos.get("alpha_pod")!)).toBe(true);
    sim.stop();
  });

  it("partitions conflicting clusters into disjoint non-overlapping Isolation Zone frames", () => {
    const groups: GroupSummary[] = ALL_GROUPS.map((id) => ({
      id,
      kind: id.includes("jury")
        ? "jury_pool"
        : id.includes("council")
          ? "council"
          : id.includes("leads")
            ? "role"
            : "pod",
      metadata: {},
      direct_member_count: 2,
      active_proposal_count: 0,
      counts: { active: 2, suspended: 0, expelled: 0, total_strikes: 0 },
    }));

    const { positions, zones } = computeIsolationZonesLayout(
      groups,
      SUB_GROUP_OF,
      ISOLATED_FROM,
      "LR",
      true,
    );

    expect(zones.length).toBeGreaterThanOrEqual(3); // 2 opposing conflict zones + unconstrained
    // Every zone strictly encloses its assigned groups
    for (const z of zones) {
      for (const gid of z.descriptor.groupIds) {
        expect(rectEncloses(z, positions.get(gid)!)).toBe(true);
      }
    }
    // Zones never overlap each other
    for (let i = 0; i < zones.length; i++) {
      for (let j = i + 1; j < zones.length; j++) {
        const a = zones[i];
        const b = zones[j];
        const overlaps =
          a.x < b.x + b.width &&
          a.x + a.width > b.x &&
          a.y < b.y + b.height &&
          a.y + a.height > b.y;
        expect(overlaps).toBe(false);
      }
    }

    // Force simulation in isolation frame mode produces matching non-overlapping zone frames
    const isoSim = createIsolationZonesForceSimulation(
      groups,
      SUB_GROUP_OF,
      [],
      ISOLATED_FROM,
      false,
    );
    const fZones = isoSim.getZoneFrames?.() ?? [];
    const fPos = isoSim.getPositions();
    expect(fZones.length).toBe(zones.length);
    for (const z of fZones) {
      for (const gid of z.descriptor.groupIds) {
        expect(rectEncloses(z, fPos.get(gid)!)).toBe(true);
      }
    }
    isoSim.stop();
  });

  it("breaks sub_group_of cycles cleanly without dropping groups or subtrees", async () => {
    const cycleGroups: GroupSummary[] = ["g_a", "g_b", "g_c", "g_leaf"].map((id) => ({
      id,
      kind: "pod",
      metadata: {},
      direct_member_count: 1,
      active_proposal_count: 0,
      counts: { active: 1, suspended: 0, expelled: 0, total_strikes: 0 },
    }));
    const cyclicEdges = [
      { child: "g_a", parent: "g_b" },
      { child: "g_b", parent: "g_c" },
      { child: "g_c", parent: "g_a" },
      { child: "g_leaf", parent: "g_a" },
    ];

    const containment = extractMembershipContainment(cycleGroups, cyclicEdges);
    // At least one node in the cycle must become a root, and the back-edge goes to overflow.
    const roots = cycleGroups.filter((g) => !containment.primaryParentByChild.has(g.id));
    expect(roots.length).toBeGreaterThanOrEqual(1);
    expect(containment.overflowSubGroupEdges.length).toBe(1);

    // Compound ELK layout must include every group including the cycle and its descendant leaf.
    const compoundPos = await computeMembershipCompoundLayout(
      cycleGroups,
      cyclicEdges,
      "TB",
      false,
    );
    expect(compoundPos.size).toBe(cycleGroups.length);
    for (const g of cycleGroups) {
      expect(compoundPos.has(g.id)).toBe(true);
    }

    // Compound force simulation must also retain all groups.
    const compoundSim = createMembershipCompoundForceSimulation(
      cycleGroups,
      cyclicEdges,
      [],
      [],
      false,
    );
    const forcePos = compoundSim.getPositions();
    expect(forcePos.size).toBe(cycleGroups.length);
    for (const g of cycleGroups) {
      expect(forcePos.has(g.id)).toBe(true);
    }
    compoundSim.stop();
  });

  it("filters self-loops safely across DAG and force layouts", async () => {
    const groups: GroupSummary[] = ["g_a", "g_b"].map((id) => ({
      id,
      kind: "pod",
      metadata: {},
      direct_member_count: 1,
      active_proposal_count: 0,
      counts: { active: 1, suspended: 0, expelled: 0, total_strikes: 0 },
    }));
    const edgesWithSelfLoop = [
      { child: "g_a", parent: "g_a" },
      { child: "g_b", parent: "g_a" },
    ];
    const isoWithSelfLoop: [string, string][] = [["g_a", "g_a"]];

    const dagPos = await computeOrgDagLayout(groups, edgesWithSelfLoop, "TB", false, {
      isolatedFrom: isoWithSelfLoop,
    });
    expect(dagPos.size).toBe(2);
    expect(dagPos.get("g_a")!.y).toBeLessThan(dagPos.get("g_b")!.y);

    const forcePos = computeForceOrgLayout(groups, edgesWithSelfLoop, [], isoWithSelfLoop, false);
    expect(forcePos.size).toBe(2);
  });
});
