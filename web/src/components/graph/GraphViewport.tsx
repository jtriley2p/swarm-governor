import {
  forwardRef,
  useCallback,
  useEffect,
  useImperativeHandle,
  useLayoutEffect,
  useRef,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from "react";
import { select } from "d3-selection";
import { zoom, zoomIdentity, type ZoomBehavior, type ZoomTransform } from "d3-zoom";
import {
  computeBowedEdgePath,
  computeFloatingBezierPath,
  computeLayeredHierarchyPath,
  type EdgePathGeometry,
  type LayoutDirection,
  type PositionedGroupNode,
} from "../../lib/orgTopology";

export interface GraphViewportNode {
  id: string;
  width: number;
  height: number;
  minimapColor: string;
  content: ReactNode;
}

export interface GraphViewportEdge {
  id: string;
  source: string;
  target: string;
  stroke: string;
  strokeWidth: number;
  strokeDasharray?: string;
  opacity: number;
  markerEndId?: string;
  bowPx?: number;
  layeredDirection?: LayoutDirection | null;
  label?: ReactNode;
  labelOpacity?: number;
  animated?: boolean;
}

export interface GraphViewportHandle {
  /** Imperatively update node/edge/minimap positions in the DOM (0 React re-renders). */
  setPositions: (positions: Map<string, PositionedGroupNode>, animateMs?: number) => void;
  /** Fit all currently positioned nodes into the viewport. */
  fitToContent: (durationMs?: number) => void;
  /** Center viewport smoothly on a specific node ID. */
  focusNode: (id: string, durationMs?: number) => void;
  /** Read current world coordinates of all nodes. */
  getPositions: () => Map<string, PositionedGroupNode>;
}

interface GraphViewportProps {
  nodes: GraphViewportNode[];
  edges: GraphViewportEdge[];
  onNodeClick?: (id: string) => void;
  onPaneClick?: () => void;
  onDragStart?: (id: string, x: number, y: number) => void;
  onDragMove?: (id: string, x: number, y: number) => void;
  onDragEnd?: (id: string, x: number, y: number) => void;
  showMinimap?: boolean;
  children?: ReactNode;
}

const MIN_ZOOM = 0.2;
const MAX_ZOOM = 2.2;
const MINIMAP_W = 184;
const MINIMAP_H = 122;
const MINIMAP_PAD = 12;

export const GraphViewport = forwardRef<GraphViewportHandle, GraphViewportProps>(
  function GraphViewport(
    {
      nodes,
      edges,
      onNodeClick,
      onPaneClick,
      onDragStart,
      onDragMove,
      onDragEnd,
      showMinimap = true,
      children,
    },
    ref,
  ) {
    const containerRef = useRef<HTMLDivElement | null>(null);
    const gridRef = useRef<HTMLDivElement | null>(null);
    const worldRef = useRef<HTMLDivElement | null>(null);

    const nodeElMapRef = useRef<Map<string, HTMLDivElement>>(new Map());
    const edgePathMapRef = useRef<Map<string, SVGPathElement>>(new Map());
    const edgeLabelMapRef = useRef<Map<string, HTMLDivElement>>(new Map());
    const minimapRectMapRef = useRef<Map<string, SVGRectElement>>(new Map());
    const minimapViewportRef = useRef<SVGRectElement | null>(null);

    const positionsRef = useRef<Map<string, PositionedGroupNode>>(new Map());
    const targetPositionsRef = useRef<Map<string, PositionedGroupNode>>(new Map());
    const zoomBehaviorRef = useRef<ZoomBehavior<HTMLDivElement, unknown> | null>(null);
    const zoomTransformRef = useRef<ZoomTransform>(zoomIdentity);
    const animFrameRef = useRef<number | null>(null);
    const zoomAnimFrameRef = useRef<number | null>(null);

    const edgesRef = useRef(edges);
    edgesRef.current = edges;
    const nodesRef = useRef(nodes);
    nodesRef.current = nodes;

    const dragStateRef = useRef<{
      id: string;
      pointerId: number;
      startClientX: number;
      startClientY: number;
      startNodeX: number;
      startNodeY: number;
      moved: boolean;
    } | null>(null);

    const syncMinimap = useCallback(() => {
      const container = containerRef.current;
      const posMap = positionsRef.current;
      if (!container || posMap.size === 0) return;

      let minX = Infinity;
      let minY = Infinity;
      let maxX = -Infinity;
      let maxY = -Infinity;
      for (const p of posMap.values()) {
        minX = Math.min(minX, p.x);
        minY = Math.min(minY, p.y);
        maxX = Math.max(maxX, p.x + p.width);
        maxY = Math.max(maxY, p.y + p.height);
      }

      const contentW = Math.max(1, maxX - minX);
      const contentH = Math.max(1, maxY - minY);
      const scale = Math.min(
        (MINIMAP_W - MINIMAP_PAD * 2) / contentW,
        (MINIMAP_H - MINIMAP_PAD * 2) / contentH,
      );
      const offsetX = (MINIMAP_W - contentW * scale) / 2 - minX * scale;
      const offsetY = (MINIMAP_H - contentH * scale) / 2 - minY * scale;

      for (const [id, rectEl] of minimapRectMapRef.current.entries()) {
        const p = posMap.get(id);
        if (!p) continue;
        rectEl.setAttribute("x", (p.x * scale + offsetX).toFixed(1));
        rectEl.setAttribute("y", (p.y * scale + offsetY).toFixed(1));
        rectEl.setAttribute("width", Math.max(4, p.width * scale).toFixed(1));
        rectEl.setAttribute("height", Math.max(3, p.height * scale).toFixed(1));
      }

      const vpEl = minimapViewportRef.current;
      if (vpEl) {
        const t = zoomTransformRef.current;
        const rect = container.getBoundingClientRect();
        const vx = -t.x / t.k;
        const vy = -t.y / t.k;
        const vw = rect.width / t.k;
        const vh = rect.height / t.k;
        vpEl.setAttribute("x", (vx * scale + offsetX).toFixed(1));
        vpEl.setAttribute("y", (vy * scale + offsetY).toFixed(1));
        vpEl.setAttribute("width", Math.max(6, vw * scale).toFixed(1));
        vpEl.setAttribute("height", Math.max(6, vh * scale).toFixed(1));
      }
    }, []);

    const syncDomPositions = useCallback(() => {
      const posMap = positionsRef.current;

      for (const [id, el] of nodeElMapRef.current.entries()) {
        const p = posMap.get(id);
        if (!p) continue;
        el.style.transform = `translate3d(${p.x}px, ${p.y}px, 0)`;
      }

      for (const edge of edgesRef.current) {
        const src = posMap.get(edge.source);
        const tgt = posMap.get(edge.target);
        const pathEl = edgePathMapRef.current.get(edge.id);
        if (!src || !tgt || !pathEl) continue;

        const padTarget = edge.markerEndId ? 5 : 1;
        let geom: EdgePathGeometry;
        if (edge.layeredDirection) {
          geom = computeLayeredHierarchyPath(src, tgt, edge.layeredDirection, padTarget);
        } else if (edge.bowPx && edge.bowPx !== 0) {
          geom = computeBowedEdgePath(src, tgt, edge.bowPx, padTarget);
        } else {
          geom = computeFloatingBezierPath(src, tgt, padTarget);
        }

        pathEl.setAttribute("d", geom.path);

        const labelEl = edgeLabelMapRef.current.get(edge.id);
        if (labelEl) {
          labelEl.style.transform = `translate3d(${geom.labelX.toFixed(1)}px, ${geom.labelY.toFixed(1)}px, 0) translate(-50%, -50%)`;
        }
      }

      syncMinimap();
    }, [syncMinimap]);

    const applyZoomTransformToDom = useCallback(
      (t: ZoomTransform) => {
        zoomTransformRef.current = t;
        if (worldRef.current) {
          worldRef.current.style.transform = `translate3d(${t.x}px, ${t.y}px, 0) scale(${t.k})`;
        }
        if (gridRef.current) {
          const step = Math.max(8, 20 * t.k);
          gridRef.current.style.backgroundSize = `${step}px ${step}px`;
          gridRef.current.style.backgroundPosition = `${t.x}px ${t.y}px`;
        }
        syncMinimap();
      },
      [syncMinimap],
    );

    const animateZoomTo = useCallback(
      (target: ZoomTransform, durationMs = 240) => {
        const el = containerRef.current;
        const zb = zoomBehaviorRef.current;
        if (!el || !zb) return;

        if (zoomAnimFrameRef.current !== null) {
          cancelAnimationFrame(zoomAnimFrameRef.current);
          zoomAnimFrameRef.current = null;
        }

        if (durationMs <= 0) {
          select(el).call(zb.transform, target);
          return;
        }

        const start = zoomTransformRef.current;
        const t0 = performance.now();
        const step = (now: number) => {
          const raw = Math.min(1, (now - t0) / durationMs);
          const ease = 1 - Math.pow(1 - raw, 3);
          const next = zoomIdentity
            .translate(start.x + (target.x - start.x) * ease, start.y + (target.y - start.y) * ease)
            .scale(start.k + (target.k - start.k) * ease);
          select(el).call(zb.transform, next);
          if (raw < 1) {
            zoomAnimFrameRef.current = requestAnimationFrame(step);
          } else {
            zoomAnimFrameRef.current = null;
          }
        };
        zoomAnimFrameRef.current = requestAnimationFrame(step);
      },
      [],
    );

    const fitToContent = useCallback(
      (durationMs = 240) => {
        const el = containerRef.current;
        const posMap =
          targetPositionsRef.current.size > 0
            ? targetPositionsRef.current
            : positionsRef.current;
        if (!el || posMap.size === 0) return;

        const rect = el.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) return;

        let minX = Infinity;
        let minY = Infinity;
        let maxX = -Infinity;
        let maxY = -Infinity;
        for (const p of posMap.values()) {
          minX = Math.min(minX, p.x);
          minY = Math.min(minY, p.y);
          maxX = Math.max(maxX, p.x + p.width);
          maxY = Math.max(maxY, p.y + p.height);
        }

        const contentW = Math.max(1, maxX - minX);
        const contentH = Math.max(1, maxY - minY);
        const padding = 0.14;
        const availW = rect.width * (1 - padding * 2);
        const availH = rect.height * (1 - padding * 2);
        const k = Math.min(1.15, Math.max(MIN_ZOOM, Math.min(availW / contentW, availH / contentH)));
        const tx = rect.width / 2 - ((minX + maxX) / 2) * k;
        const ty = rect.height / 2 - ((minY + maxY) / 2) * k;

        animateZoomTo(zoomIdentity.translate(tx, ty).scale(k), durationMs);
      },
      [animateZoomTo],
    );

    const focusNode = useCallback(
      (id: string, durationMs = 260) => {
        const el = containerRef.current;
        const p = targetPositionsRef.current.get(id) ?? positionsRef.current.get(id);
        if (!el || !p) return;
        const rect = el.getBoundingClientRect();
        const k = Math.max(zoomTransformRef.current.k, 1.0);
        const cx = p.x + p.width / 2;
        const cy = p.y + p.height / 2;
        const tx = rect.width / 2 - cx * k;
        const ty = rect.height / 2 - cy * k;
        animateZoomTo(zoomIdentity.translate(tx, ty).scale(k), durationMs);
      },
      [animateZoomTo],
    );

    const setPositions = useCallback(
      (nextPositions: Map<string, PositionedGroupNode>, animateMs = 0) => {
        if (animFrameRef.current !== null) {
          cancelAnimationFrame(animFrameRef.current);
          animFrameRef.current = null;
        }

        const targetSnap = new Map(nextPositions);
        targetPositionsRef.current = targetSnap;

        const prevPositions = positionsRef.current;
        const canAnimate = animateMs > 0 && prevPositions.size > 0;

        if (!canAnimate) {
          positionsRef.current = targetSnap;
          syncDomPositions();
          return;
        }

        const startSnap = new Map(prevPositions);
        const t0 = performance.now();

        const step = (now: number) => {
          const raw = Math.min(1, (now - t0) / animateMs);
          const ease = 1 - Math.pow(1 - raw, 3);
          const blended = new Map<string, PositionedGroupNode>();
          for (const [id, tgt] of targetSnap.entries()) {
            const src = startSnap.get(id);
            if (!src) {
              blended.set(id, tgt);
            } else {
              blended.set(id, {
                ...tgt,
                x: src.x + (tgt.x - src.x) * ease,
                y: src.y + (tgt.y - src.y) * ease,
              });
            }
          }
          positionsRef.current = blended;
          syncDomPositions();
          if (raw < 1) {
            animFrameRef.current = requestAnimationFrame(step);
          } else {
            positionsRef.current = targetSnap;
            syncDomPositions();
            animFrameRef.current = null;
          }
        };
        animFrameRef.current = requestAnimationFrame(step);
      },
      [syncDomPositions],
    );

    useImperativeHandle(
      ref,
      () => ({
        setPositions,
        fitToContent,
        focusNode,
        getPositions: () => new Map(positionsRef.current),
      }),
      [setPositions, fitToContent, focusNode],
    );

    useEffect(() => {
      const el = containerRef.current;
      if (!el) return;

      const zb = zoom<HTMLDivElement, unknown>()
        .scaleExtent([MIN_ZOOM, MAX_ZOOM])
        .clickDistance(5)
        .filter((event: Event) => {
          const target = event.target as HTMLElement | null;
          if (target?.closest("[data-graph-control]")) return false;
          if (event.type === "wheel") return true;
          if (target?.closest("[data-graph-node]")) return false;
          if ("button" in event && (event as MouseEvent).button !== 0) return false;
          return true;
        })
        .on("zoom", (event) => {
          applyZoomTransformToDom(event.transform as ZoomTransform);
        });

      zoomBehaviorRef.current = zb;
      const sel = select(el);
      sel.call(zb).on("dblclick.zoom", null);

      return () => {
        sel.on(".zoom", null);
        if (animFrameRef.current !== null) cancelAnimationFrame(animFrameRef.current);
        if (zoomAnimFrameRef.current !== null) cancelAnimationFrame(zoomAnimFrameRef.current);
      };
    }, [applyZoomTransformToDom]);

    useLayoutEffect(() => {
      syncDomPositions();
    }, [nodes, edges, syncDomPositions]);

    const handleNodePointerDown = useCallback(
      (id: string, e: ReactPointerEvent<HTMLDivElement>) => {
        if (e.button !== 0) return;
        e.stopPropagation();
        const pos = positionsRef.current.get(id);
        if (!pos) return;

        e.currentTarget.setPointerCapture(e.pointerId);
        dragStateRef.current = {
          id,
          pointerId: e.pointerId,
          startClientX: e.clientX,
          startClientY: e.clientY,
          startNodeX: pos.x,
          startNodeY: pos.y,
          moved: false,
        };
      },
      [],
    );

    const handleNodePointerMove = useCallback(
      (id: string, e: ReactPointerEvent<HTMLDivElement>) => {
        const drag = dragStateRef.current;
        if (!drag || drag.id !== id || drag.pointerId !== e.pointerId) return;

        const dxScreen = e.clientX - drag.startClientX;
        const dyScreen = e.clientY - drag.startClientY;

        if (!drag.moved) {
          if (Math.hypot(dxScreen, dyScreen) < 4) return;
          drag.moved = true;
          e.currentTarget.style.zIndex = "30";
          e.currentTarget.style.cursor = "grabbing";
          onDragStart?.(id, drag.startNodeX, drag.startNodeY);
        }

        const k = zoomTransformRef.current.k || 1;
        const nextX = drag.startNodeX + dxScreen / k;
        const nextY = drag.startNodeY + dyScreen / k;

        const cur = positionsRef.current.get(id);
        if (cur) {
          const updated = { ...cur, x: nextX, y: nextY };
          positionsRef.current.set(id, updated);
          targetPositionsRef.current.set(id, updated);
          syncDomPositions();
        }
        onDragMove?.(id, nextX, nextY);
      },
      [onDragStart, onDragMove, syncDomPositions],
    );

    const handleNodePointerUp = useCallback(
      (id: string, e: ReactPointerEvent<HTMLDivElement>) => {
        const drag = dragStateRef.current;
        if (!drag || drag.id !== id || drag.pointerId !== e.pointerId) return;
        dragStateRef.current = null;

        if (e.currentTarget.hasPointerCapture(e.pointerId)) {
          e.currentTarget.releasePointerCapture(e.pointerId);
        }
        e.currentTarget.style.zIndex = "";
        e.currentTarget.style.cursor = "";

        if (!drag.moved) {
          onNodeClick?.(id);
        } else {
          const cur = positionsRef.current.get(id);
          onDragEnd?.(id, cur?.x ?? drag.startNodeX, cur?.y ?? drag.startNodeY);
        }
      },
      [onNodeClick, onDragEnd],
    );

    const zoomBy = useCallback(
      (factor: number) => {
        const el = containerRef.current;
        if (!el) return;
        const rect = el.getBoundingClientRect();
        const t = zoomTransformRef.current;
        const nextK = Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, t.k * factor));
        const cx = rect.width / 2;
        const cy = rect.height / 2;
        const worldX = (cx - t.x) / t.k;
        const worldY = (cy - t.y) / t.k;
        const nextTx = cx - worldX * nextK;
        const nextTy = cy - worldY * nextK;
        animateZoomTo(zoomIdentity.translate(nextTx, nextTy).scale(nextK), 160);
      },
      [animateZoomTo],
    );

    return (
      <div
        ref={containerRef}
        data-graph-viewport="true"
        onClick={(e) => {
          const target = e.target as HTMLElement | null;
          if (!target?.closest("[data-graph-node]") && !target?.closest("[data-graph-control]")) {
            onPaneClick?.();
          }
        }}
        className="relative h-full w-full cursor-grab select-none overflow-hidden bg-[var(--color-bg-sunken)] active:cursor-grabbing"
      >
        {/* Synchronized Flint Grid */}
        <div
          ref={gridRef}
          className="pointer-events-none absolute inset-0"
          style={{
            backgroundImage:
              "radial-gradient(circle, var(--color-border-subtle) var(--space-pattern-dot), transparent var(--space-pattern-dot))",
            backgroundSize: "var(--space-pattern-step) var(--space-pattern-step)",
          }}
        />

        {/* Transformed World Container */}
        <div
          ref={worldRef}
          className="absolute left-0 top-0 origin-top-left will-change-transform"
        >
          {/* SVG Edge Layer */}
          <svg
            className="pointer-events-none absolute left-0 top-0 overflow-visible"
            width={1}
            height={1}
          >
            <defs>
              <marker
                id="gv-arrow-hierarchy"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                orient="auto-start-reverse"
              >
                <polyline
                  points="2,1.5 8,5 2,8.5"
                  fill="none"
                  stroke="var(--color-border-strong)"
                  strokeWidth="1.75"
                  strokeLinecap="square"
                  strokeLinejoin="miter"
                />
              </marker>
              <marker
                id="gv-arrow-hierarchy-hi"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="7.5"
                markerHeight="7.5"
                orient="auto-start-reverse"
              >
                <polyline
                  points="2,1.5 8,5 2,8.5"
                  fill="none"
                  stroke="var(--color-border-bright)"
                  strokeWidth="2"
                  strokeLinecap="square"
                  strokeLinejoin="miter"
                />
              </marker>
              <marker
                id="gv-arrow-authority"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="7.5"
                markerHeight="7.5"
                orient="auto-start-reverse"
              >
                <polyline
                  points="2,1.5 8,5 2,8.5"
                  fill="none"
                  stroke="var(--color-chart-2)"
                  strokeWidth="1.75"
                  strokeLinecap="square"
                  strokeLinejoin="miter"
                />
              </marker>
            </defs>
            {edges.map((edge) => (
              <path
                key={edge.id}
                ref={(el) => {
                  if (el) edgePathMapRef.current.set(edge.id, el);
                  else edgePathMapRef.current.delete(edge.id);
                }}
                fill="none"
                stroke={edge.stroke}
                strokeWidth={edge.strokeWidth}
                strokeDasharray={edge.strokeDasharray}
                strokeLinecap="square"
                strokeLinejoin="miter"
                opacity={edge.opacity}
                markerEnd={edge.markerEndId ? `url(#${edge.markerEndId})` : undefined}
                className={edge.animated ? "flint-edge-flow" : undefined}
                style={{
                  transition: "opacity 180ms cubic-bezier(0.2, 0, 0, 1), stroke 180ms cubic-bezier(0.2, 0, 0, 1)",
                }}
              />
            ))}
          </svg>

          {/* HTML Node Layer */}
          {nodes.map((node) => (
            <div
              key={node.id}
              data-graph-node={node.id}
              ref={(el) => {
                if (el) nodeElMapRef.current.set(node.id, el);
                else nodeElMapRef.current.delete(node.id);
              }}
              onPointerDown={(e) => handleNodePointerDown(node.id, e)}
              onPointerMove={(e) => handleNodePointerMove(node.id, e)}
              onPointerUp={(e) => handleNodePointerUp(node.id, e)}
              onPointerCancel={(e) => handleNodePointerUp(node.id, e)}
              style={{ width: node.width, touchAction: "none" }}
              className="absolute left-0 top-0 cursor-grab will-change-transform"
            >
              {node.content}
            </div>
          ))}

          {/* HTML Edge Label Layer */}
          {edges.map((edge) =>
            edge.label ? (
              <div
                key={`lbl-${edge.id}`}
                ref={(el) => {
                  if (el) edgeLabelMapRef.current.set(edge.id, el);
                  else edgeLabelMapRef.current.delete(edge.id);
                }}
                style={{
                  opacity: edge.labelOpacity ?? 1,
                  transition: "opacity 180ms cubic-bezier(0.2, 0, 0, 1)",
                }}
                className="pointer-events-none absolute left-0 top-0 z-10 will-change-transform"
              >
                {edge.label}
              </div>
            ) : null,
          )}
        </div>

        {/* Floating Zoom Controls (bottom-left) */}
        <div
          data-graph-control="zoom"
          className="flint-overlay absolute bottom-4 left-4 z-20 flex flex-col"
        >
          <button
            type="button"
            onClick={() => zoomBy(1.25)}
            className="flint-row-interactive flex h-8 w-8 items-center justify-center border-b-2 border-[var(--color-border-default)] font-mono text-[15px] text-[var(--color-text-default)]"
            title="Zoom in"
            aria-label="Zoom in"
          >
            +
          </button>
          <button
            type="button"
            onClick={() => zoomBy(0.8)}
            className="flint-row-interactive flex h-8 w-8 items-center justify-center border-b-2 border-[var(--color-border-default)] font-mono text-[15px] text-[var(--color-text-default)]"
            title="Zoom out"
            aria-label="Zoom out"
          >
            −
          </button>
          <button
            type="button"
            onClick={() => fitToContent(220)}
            className="flint-row-interactive flex h-8 w-8 items-center justify-center font-mono text-[11px] text-[var(--color-text-default)]"
            title="Fit view"
            aria-label="Fit view"
          >
            <svg
              viewBox="0 0 16 16"
              width="14"
              height="14"
              aria-hidden="true"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="square"
              strokeLinejoin="miter"
            >
              <polyline points="2,6 2,2 6,2" />
              <polyline points="10,2 14,2 14,6" />
              <polyline points="14,10 14,14 10,14" />
              <polyline points="6,14 2,14 2,10" />
            </svg>
          </button>
        </div>

        {/* Compact Live SVG MiniMap (bottom-right) */}
        {showMinimap && nodes.length > 0 && (
          <div
            data-graph-control="minimap"
            className="flint-overlay pointer-events-none absolute bottom-4 right-4 z-20"
          >
            <svg width={MINIMAP_W} height={MINIMAP_H}>
              {nodes.map((n) => (
                <rect
                  key={`mm-${n.id}`}
                  ref={(el) => {
                    if (el) minimapRectMapRef.current.set(n.id, el);
                    else minimapRectMapRef.current.delete(n.id);
                  }}
                  rx={0}
                  fill={n.minimapColor}
                  fillOpacity={0.9}
                />
              ))}
              <rect
                ref={minimapViewportRef}
                fill="var(--color-bg-active)"
                stroke="var(--color-border-bright)"
                strokeOpacity={0.85}
                strokeWidth={1.5}
                rx={0}
              />
            </svg>
          </div>
        )}

        {children}
      </div>
    );
  },
);
