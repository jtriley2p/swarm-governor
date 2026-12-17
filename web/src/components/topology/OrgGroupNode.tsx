import { memo } from "react";
import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import {
  AlertTriangle,
  BadgeCheck,
  Boxes,
  Flame,
  Globe,
  Landmark,
  Scale,
  ShieldAlert,
  Sparkles,
  Zap,
} from "lucide-react";
import type { GroupKind, GroupSummary } from "../../api/types";
import type { AggregatedAgentOverrides, LayoutDirection } from "../../lib/orgTopology";

export type FocusRole =
  | "none"
  | "selected"
  | "ancestor"
  | "descendant"
  | "direct_isolated"
  | "transitive_isolated"
  | "dimmed";

export interface OrgGroupNodeData extends Record<string, unknown> {
  group: GroupSummary | null;
  isVirtualAllActive?: boolean;
  allActiveCount?: number;
  allActiveProposals?: number;
  direction: LayoutDirection;
  selected: boolean;
  focusRole: FocusRole;
  showAuthorityLayer: boolean;
  agentOverrides: AggregatedAgentOverrides | null;
  isolatedCount: number;
}

export type OrgGroupFlowNode = Node<OrgGroupNodeData, "orgGroup">;

const KIND_STYLES: Record<
  GroupKind,
  {
    label: string;
    icon: typeof Boxes;
    badgeCls: string;
    accentBar: string;
    borderCls: string;
  }
> = {
  council: {
    label: "Council",
    icon: Landmark,
    badgeCls: "border-indigo-500/40 bg-indigo-500/15 text-indigo-300",
    accentBar: "bg-indigo-500",
    borderCls: "border-indigo-500/35 hover:border-indigo-400/70",
  },
  pod: {
    label: "Pod",
    icon: Boxes,
    badgeCls: "border-sky-500/40 bg-sky-500/15 text-sky-300",
    accentBar: "bg-sky-500",
    borderCls: "border-sky-500/35 hover:border-sky-400/70",
  },
  role: {
    label: "Role",
    icon: BadgeCheck,
    badgeCls: "border-amber-500/40 bg-amber-500/15 text-amber-300",
    accentBar: "bg-amber-500",
    borderCls: "border-amber-500/35 hover:border-amber-400/70",
  },
  jury_pool: {
    label: "JuryPool",
    icon: Scale,
    badgeCls: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
    accentBar: "bg-emerald-500",
    borderCls: "border-emerald-500/35 hover:border-emerald-400/70",
  },
};

function strikeHeatStyle(strikes: number): {
  cls: string;
  label: string;
} | null {
  if (strikes <= 0) return null;
  if (strikes >= 6) {
    return {
      cls: "border-rose-500/50 bg-rose-500/20 text-rose-200",
      label: `${strikes} strikes`,
    };
  }
  if (strikes >= 3) {
    return {
      cls: "border-orange-500/45 bg-orange-500/15 text-orange-200",
      label: `${strikes} strikes`,
    };
  }
  return {
    cls: "border-amber-500/40 bg-amber-500/15 text-amber-200",
    label: `${strikes} ${strikes === 1 ? "strike" : "strikes"}`,
  };
}

function OrgGroupNodeComponent({ data }: NodeProps<OrgGroupFlowNode>) {
  const {
    group,
    isVirtualAllActive,
    allActiveCount = 0,
    allActiveProposals = 0,
    selected,
    focusRole,
    showAuthorityLayer,
    agentOverrides,
  } = data;

  const focusContainerCls = (() => {
    switch (focusRole) {
      case "selected":
        return "ring-2 ring-sky-400 shadow-lg shadow-sky-500/20 opacity-100";
      case "ancestor":
        return "ring-2 ring-indigo-400/80 shadow-md shadow-indigo-500/15 opacity-100";
      case "descendant":
        return "ring-2 ring-cyan-400/80 shadow-md shadow-cyan-500/15 opacity-100";
      case "direct_isolated":
      case "transitive_isolated":
        return "ring-2 ring-rose-500/85 border-dashed opacity-70 hover:opacity-100 shadow-md shadow-rose-500/20";
      case "dimmed":
        return "opacity-30 hover:opacity-80";
      default:
        return selected
          ? "ring-2 ring-sky-400/90 shadow-lg shadow-sky-500/20"
          : "opacity-100";
    }
  })();

  if (isVirtualAllActive || !group) {
    return (
      <div
        className={`relative w-[264px] cursor-pointer rounded-xl border border-dashed border-cyan-500/50 bg-slate-900/95 px-3.5 py-2.5 text-slate-100 transition-all ${focusContainerCls}`}
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-cyan-500/40 bg-cyan-500/15 text-cyan-300">
              <Globe className="h-3.5 w-3.5" />
            </div>
            <div className="min-w-0">
              <div className="truncate font-mono text-xs font-semibold text-cyan-200">
                all_active
              </div>
              <div className="text-[10px] uppercase tracking-wider text-slate-400">
                Virtual Group
              </div>
            </div>
          </div>

          {allActiveProposals > 0 && (
            <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-sky-500/40 bg-sky-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-sky-200">
              <Sparkles className="h-2.5 w-2.5" />
              {allActiveProposals} active
            </span>
          )}
        </div>

        <div className="mt-2.5 flex items-center justify-between rounded-lg border border-slate-800/90 bg-slate-950/70 px-2.5 py-1.5 text-[11px]">
          <span className="text-slate-400">Matches all active agents</span>
          <span className="font-mono font-semibold tabular-nums text-emerald-300">
            {allActiveCount}
          </span>
        </div>

        <Handle type="source" position={Position.Bottom} id="bottom" className="!opacity-0 !w-2 !h-2" />
        <Handle type="source" position={Position.Right} id="right" className="!opacity-0 !w-2 !h-2" />
      </div>
    );
  }

  const kindStyle = KIND_STYLES[group.kind] ?? KIND_STYLES.pod;
  const KindIcon = kindStyle.icon;
  const strikeHeat = strikeHeatStyle(group.counts.total_strikes);
  const activeProposals = group.active_proposal_count ?? 0;

  return (
    <div
      className={`relative w-[264px] cursor-pointer overflow-hidden rounded-xl border bg-slate-900/95 text-slate-100 shadow-lg shadow-slate-950/60 transition-all ${kindStyle.borderCls} ${focusContainerCls}`}
    >
      {/* Top accent strip */}
      <div className={`h-1 w-full ${kindStyle.accentBar}`} />

      {/* Handles for TB / LR & lateral authority/isolation connections */}
      <Handle
        type="target"
        position={Position.Top}
        id="t-top"
        className="!h-2 !w-2 !border-slate-900 !bg-slate-500/80"
      />
      <Handle
        type="source"
        position={Position.Bottom}
        id="s-bottom"
        className="!h-2 !w-2 !border-slate-900 !bg-slate-500/80"
      />
      <Handle
        type="target"
        position={Position.Left}
        id="t-left"
        className="!h-2 !w-2 !border-slate-900 !bg-slate-500/80"
      />
      <Handle
        type="source"
        position={Position.Right}
        id="s-right"
        className="!h-2 !w-2 !border-slate-900 !bg-slate-500/80"
      />

      <div className="p-3">
        {/* Header Row */}
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5">
              <span
                className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${kindStyle.badgeCls}`}
              >
                <KindIcon className="h-3 w-3" />
                {kindStyle.label}
              </span>
              {focusRole === "ancestor" && (
                <span className="rounded bg-indigo-500/20 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-indigo-200">
                  Ancestor
                </span>
              )}
              {focusRole === "descendant" && (
                <span className="rounded bg-cyan-500/20 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-cyan-200">
                  Descendant
                </span>
              )}
              {(focusRole === "direct_isolated" || focusRole === "transitive_isolated") && (
                <span className="inline-flex items-center gap-0.5 rounded bg-rose-500/25 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-rose-200">
                  <ShieldAlert className="h-2.5 w-2.5" />
                  {focusRole === "direct_isolated" ? "Isolated" : "Trans. Isolated"}
                </span>
              )}
            </div>
            <div
              className="mt-1 truncate font-mono text-xs font-semibold text-slate-100"
              title={group.id}
            >
              {group.id}
            </div>
          </div>

          {activeProposals > 0 && (
            <span
              className="inline-flex shrink-0 items-center gap-1 rounded-full border border-sky-500/40 bg-sky-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-sky-200"
              title={`${activeProposals} pending proposal(s) targeting ${group.id}`}
            >
              <Sparkles className="h-2.5 w-2.5 text-sky-400" />
              {activeProposals}
            </span>
          )}
        </div>

        {/* Rollup Counts Bar */}
        <div className="mt-2.5 grid grid-cols-3 gap-1.5 rounded-lg border border-slate-800/90 bg-slate-950/70 p-1.5 text-center">
          <div>
            <div className="font-mono text-xs font-semibold tabular-nums text-emerald-300">
              {group.counts.active}
            </div>
            <div className="text-[9px] uppercase tracking-wider text-slate-500">Active</div>
          </div>
          <div className="border-x border-slate-800/80">
            <div
              className={`font-mono text-xs font-semibold tabular-nums ${
                group.counts.suspended > 0 ? "text-amber-300" : "text-slate-500"
              }`}
            >
              {group.counts.suspended}
            </div>
            <div className="text-[9px] uppercase tracking-wider text-slate-500">Susp</div>
          </div>
          <div>
            <div
              className={`font-mono text-xs font-semibold tabular-nums ${
                group.counts.expelled > 0 ? "text-rose-300" : "text-slate-500"
              }`}
            >
              {group.counts.expelled}
            </div>
            <div className="text-[9px] uppercase tracking-wider text-slate-500">Expel</div>
          </div>
        </div>

        {/* Footer Badges: direct members, strike heat, agent authority overrides */}
        <div className="mt-2 flex flex-wrap items-center justify-between gap-1.5 text-[10px]">
          <span className="font-mono text-slate-400">
            direct <span className="text-slate-200">{group.direct_member_count}</span>
          </span>

          <div className="flex flex-wrap items-center gap-1">
            {strikeHeat && (
              <span
                className={`inline-flex items-center gap-0.5 rounded-full border px-1.5 py-0.5 font-mono font-medium ${strikeHeat.cls}`}
                title={`Total strikes across effective members: ${group.counts.total_strikes}`}
              >
                <Flame className="h-2.5 w-2.5" />
                {strikeHeat.label}
              </span>
            )}

            {showAuthorityLayer && agentOverrides && agentOverrides.count > 0 && (
              <span
                className="inline-flex items-center gap-0.5 rounded-full border border-amber-500/45 bg-amber-500/15 px-1.5 py-0.5 font-mono font-medium text-amber-200"
                title={`${agentOverrides.count} direct Agent -> Group authority override(s) targeting ${group.id} (max weight ${agentOverrides.maxWeight})`}
              >
                <Zap className="h-2.5 w-2.5 text-amber-400" />
                {agentOverrides.count} ag · ≤{agentOverrides.maxWeight}
              </span>
            )}

            {focusRole === "direct_isolated" && (
              <AlertTriangle className="h-3 w-3 text-rose-400" />
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export const OrgGroupNode = memo(OrgGroupNodeComponent);
