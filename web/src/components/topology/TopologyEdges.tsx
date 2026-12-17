import { memo } from "react";
import {
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  getSmoothStepPath,
  type Edge,
  type EdgeProps,
} from "@xyflow/react";
import type { FilteredAuthorityEdge } from "../../lib/orgTopology";

export interface HierarchyEdgeData extends Record<string, unknown> {
  muted: boolean;
  highlighted: boolean;
  dimmed: boolean;
}

export interface AuthorityEdgeData extends Record<string, unknown> {
  edges: FilteredAuthorityEdge[];
  hasReverse: boolean;
  overlapsSubGroup: boolean;
  dimmed: boolean;
}

export interface IsolationEdgeData extends Record<string, unknown> {
  implicated: boolean;
  dimmed: boolean;
  showLabel: boolean;
}

export type HierarchyFlowEdge = Edge<HierarchyEdgeData, "hierarchy">;
export type AuthorityFlowEdge = Edge<AuthorityEdgeData, "authority">;
export type IsolationFlowEdge = Edge<IsolationEdgeData, "isolation">;

/**
 * Computes a quadratic bezier path bowed perpendicularly away from the straight segment
 * connecting `(sx, sy)` and `(tx, ty)` so overlapping authority/isolation edges never collide
 * with `SubGroupOf` paths or reverse-direction edges.
 */
function computeBowedQuadraticPath(
  sx: number,
  sy: number,
  tx: number,
  ty: number,
  offsetPx: number,
): [string, number, number] {
  const dx = tx - sx;
  const dy = ty - sy;
  const len = Math.hypot(dx, dy) || 1;
  const nx = -dy / len;
  const ny = dx / len;
  const mx = (sx + tx) / 2;
  const my = (sy + ty) / 2;
  const cx = mx + nx * offsetPx;
  const cy = my + ny * offsetPx;
  // Exact midpoint of quadratic Bezier at t=0.5: 0.25*S + 0.5*C + 0.25*T
  const labelX = 0.25 * sx + 0.5 * cx + 0.25 * tx;
  const labelY = 0.25 * sy + 0.5 * cy + 0.25 * ty;
  return [`M ${sx} ${sy} Q ${cx} ${cy} ${tx} ${ty}`, labelX, labelY];
}

function HierarchyEdgeComponent({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
  markerEnd,
}: EdgeProps<HierarchyFlowEdge>) {
  const [edgePath] = getSmoothStepPath({
    sourceX,
    sourceY,
    targetX,
    targetY,
    sourcePosition,
    targetPosition,
    borderRadius: 12,
  });

  const highlighted = data?.highlighted ?? false;
  const muted = data?.muted ?? false;
  const dimmed = data?.dimmed ?? false;

  const stroke = highlighted ? "#38bdf8" : "#64748b";
  const strokeWidth = highlighted ? 2.4 : 1.6;
  const opacity = dimmed ? 0.14 : muted ? 0.26 : highlighted ? 0.95 : 0.72;

  return (
    <BaseEdge
      id={id}
      path={edgePath}
      markerEnd={markerEnd}
      style={{
        stroke,
        strokeWidth,
        opacity,
        transition: "opacity 150ms ease, stroke 150ms ease",
      }}
    />
  );
}

function AuthorityEdgeComponent({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
  markerEnd,
}: EdgeProps<AuthorityFlowEdge>) {
  const edges = data?.edges ?? [];
  const hasReverse = data?.hasReverse ?? false;
  const overlapsSubGroup = data?.overlapsSubGroup ?? false;
  const dimmed = data?.dimmed ?? false;

  let edgePath: string;
  let labelX: number;
  let labelY: number;

  if (overlapsSubGroup || hasReverse) {
    const bow = hasReverse ? 54 : 46;
    [edgePath, labelX, labelY] = computeBowedQuadraticPath(
      sourceX,
      sourceY,
      targetX,
      targetY,
      bow,
    );
  } else {
    [edgePath, labelX, labelY] = getBezierPath({
      sourceX,
      sourceY,
      targetX,
      targetY,
      sourcePosition,
      targetPosition,
      curvature: 0.28,
    });
  }

  const hasExactScope = edges.some((e) => e.matchKind === "exact" || e.matchKind === "all");
  const opacity = dimmed ? 0.16 : hasExactScope ? 0.92 : 0.72;

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        style={{
          stroke: "#f59e0b",
          strokeWidth: 2,
          strokeDasharray: hasExactScope ? undefined : "5 3",
          opacity,
          transition: "opacity 150ms ease",
        }}
      />
      <EdgeLabelRenderer>
        <div
          style={{
            position: "absolute",
            transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
            pointerEvents: "none",
            opacity: dimmed ? 0.2 : 1,
          }}
          className="nodrag nopan flex flex-col items-center gap-0.5"
        >
          {edges.slice(0, 3).map((e, idx) => (
            <span
              key={`${e.scope ?? "any"}-${e.weight}-${idx}`}
              className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-semibold shadow-sm backdrop-blur-xs ${
                e.matchKind === "global_fallback"
                  ? "border-amber-500/35 bg-slate-950/90 text-amber-200/85"
                  : "border-amber-400/55 bg-slate-950/95 text-amber-200"
              }`}
            >
              {e.weight}×{" "}
              <span className="font-normal text-amber-300/75">
                {e.scope ? `· ${e.scope}` : "· any"}
              </span>
            </span>
          ))}
          {edges.length > 3 && (
            <span className="rounded bg-slate-950/95 px-1.5 py-0.5 font-mono text-[9px] text-amber-300">
              +{edges.length - 3} more
            </span>
          )}
        </div>
      </EdgeLabelRenderer>
    </>
  );
}

function IsolationEdgeComponent({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  data,
}: EdgeProps<IsolationFlowEdge>) {
  const implicated = data?.implicated ?? false;
  const dimmed = data?.dimmed ?? false;
  const showLabel = data?.showLabel ?? false;

  const [edgePath, labelX, labelY] = computeBowedQuadraticPath(
    sourceX,
    sourceY,
    targetX,
    targetY,
    -44,
  );

  const opacity = dimmed ? 0.14 : implicated ? 0.98 : 0.72;

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        style={{
          stroke: implicated ? "#fb7185" : "#f43f5e",
          strokeWidth: implicated ? 2.6 : 1.9,
          strokeDasharray: "6 4",
          opacity,
          transition: "opacity 150ms ease, stroke-width 150ms ease",
        }}
      />
      {(showLabel || implicated) && (
        <EdgeLabelRenderer>
          <div
            style={{
              position: "absolute",
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
              pointerEvents: "none",
              opacity: dimmed ? 0.15 : 1,
            }}
            className="nodrag nopan"
          >
            <span
              className={`rounded-full border px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wider shadow-sm ${
                implicated
                  ? "border-rose-400/70 bg-rose-950/95 text-rose-200"
                  : "border-rose-500/40 bg-slate-950/90 text-rose-300/90"
              }`}
            >
              Isolated
            </span>
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

export const HierarchyEdge = memo(HierarchyEdgeComponent);
export const AuthorityEdge = memo(AuthorityEdgeComponent);
export const IsolationEdge = memo(IsolationEdgeComponent);
