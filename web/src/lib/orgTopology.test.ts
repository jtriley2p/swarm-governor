import { describe, expect, it } from "bun:test";
import type { AuthorityEdgeSummary, GroupSummary } from "../api/types";
import {
  ALL_ACTIVE_GROUP_ID,
  aggregateAgentOverrides,
  computeGroupAncestors,
  computeGroupDescendants,
  computeIsolationAnalysis,
  computeOrgDagLayout,
  consolidateGroupAuthorityEdges,
  filterAuthorityEdges,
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
    const analysis = computeIsolationAnalysis(
      "alpha_pod",
      ALL_GROUPS,
      SUB_GROUP_OF,
      ISOLATED_FROM,
    );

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
    const run2 = await computeOrgDagLayout([...groups].reverse(), [...SUB_GROUP_OF].reverse(), "TB", true);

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
});
