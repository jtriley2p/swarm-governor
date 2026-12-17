import { memo } from "react";
import type { GroupKind, GroupSummary } from "../../api/types";
import type {
  AggregatedAgentOverrides,
  IsolationZoneDescriptor,
} from "../../lib/orgTopology";
import { FlintIcon } from "../FlintIcon";

export type FocusRole =
  | "none"
  | "selected"
  | "ancestor"
  | "descendant"
  | "direct_isolated"
  | "transitive_isolated"
  | "dimmed";

export interface OrgGroupCardProps {
  group: GroupSummary | null;
  isVirtualAllActive?: boolean;
  allActiveCount?: number;
  allActiveProposals?: number;
  selected: boolean;
  focusRole: FocusRole;
  showAuthorityLayer: boolean;
  agentOverrides: AggregatedAgentOverrides | null;
}

export interface OrgGroupContainerProps {
  group: GroupSummary;
  depth: number;
  childCount: number;
  selected: boolean;
  focusRole: FocusRole;
  showAuthorityLayer: boolean;
  agentOverrides: AggregatedAgentOverrides | null;
}

export type ZoneFocusState = "none" | "contains_selected" | "opposing_selected" | "dimmed";

export interface IsolationZoneFrameProps {
  descriptor: IsolationZoneDescriptor;
  opposingLabels: string[];
  activeAgents: number;
  focusState: ZoneFocusState;
}

const KIND_META: Record<
  GroupKind,
  {
    label: string;
    accentColor: string;
  }
> = {
  council: {
    label: "Council",
    accentColor: "var(--color-chart-1)",
  },
  pod: {
    label: "Pod",
    accentColor: "var(--color-chart-2)",
  },
  role: {
    label: "Role",
    accentColor: "var(--color-chart-3)",
  },
  jury_pool: {
    label: "JuryPool",
    accentColor: "var(--color-chart-4)",
  },
};

function strikeHeatLabel(strikes: number): {
  badgeCls: string;
  label: string;
} | null {
  if (strikes <= 0) return null;
  if (strikes >= 6) {
    return {
      badgeCls: "flint-badge flint-badge-danger",
      label: `${strikes} strikes`,
    };
  }
  return {
    badgeCls: "flint-badge flint-badge-warning",
    label: `${strikes} ${strikes === 1 ? "strike" : "strikes"}`,
  };
}

function getFocusClasses(focusRole: FocusRole, selected: boolean): string {
  switch (focusRole) {
    case "selected":
      return "!border-[var(--color-border-bright)] outline-2 outline-[var(--color-border-bright)] opacity-100";
    case "ancestor":
    case "descendant":
      return "!border-[var(--color-border-bright)] opacity-100";
    case "direct_isolated":
    case "transitive_isolated":
      return "!border-dashed !border-[var(--color-status-danger)] opacity-85 hover:opacity-100";
    case "dimmed":
      return "opacity-30 hover:opacity-85";
    default:
      return selected
        ? "!border-[var(--color-border-bright)] outline-2 outline-[var(--color-border-bright)] opacity-100"
        : "hover:border-[var(--color-border-strong)] opacity-100";
  }
}

function OrgGroupCardComponent({
  group,
  isVirtualAllActive,
  allActiveCount = 0,
  allActiveProposals = 0,
  selected,
  focusRole,
  showAuthorityLayer,
  agentOverrides,
}: OrgGroupCardProps) {
  const focusContainerCls = getFocusClasses(focusRole, selected);
  const selectedBg =
    focusRole === "selected" || (focusRole === "none" && selected)
      ? "bg-[var(--color-bg-overlay)]"
      : "bg-[var(--color-bg-surface)]";

  if (isVirtualAllActive || !group) {
    return (
      <div
        className={`relative h-full w-full border-2 border-dashed border-[var(--color-border-strong)] ${selectedBg} p-[var(--space-3)] text-[var(--color-text-default)] transition-[border-color,background-color,opacity] duration-150 ${focusContainerCls}`}
      >
        <div className="flex items-start justify-between gap-[var(--space-2)]">
          <div className="min-w-0">
            <div className="flint-eyebrow text-[var(--color-text-subtle)]">Virtual group</div>
            <div className="flint-code mt-0.5 truncate text-[var(--color-text-default)]">
              all_active
            </div>
          </div>

          {allActiveProposals > 0 && (
            <span className="flint-badge flint-badge-bright shrink-0">
              {allActiveProposals} active
            </span>
          )}
        </div>

        <div className="flint-sunken mt-[var(--space-2)] flex items-center justify-between px-[var(--space-2)] py-[var(--space-1)]">
          <span className="flint-eyebrow text-[var(--color-text-subtle)]">Active agents</span>
          <span className="flint-code text-[var(--color-status-success)]">{allActiveCount}</span>
        </div>
      </div>
    );
  }

  const kindMeta = KIND_META[group.kind] ?? KIND_META.pod;
  const strikeHeat = strikeHeatLabel(group.counts.total_strikes);
  const activeProposals = group.active_proposal_count ?? 0;

  return (
    <div
      className={`relative h-full w-full overflow-hidden border-2 border-[var(--color-border-default)] ${selectedBg} text-[var(--color-text-default)] transition-[border-color,background-color,opacity] duration-150 ${focusContainerCls}`}
    >
      {/* Top 4px data-color bar */}
      <div className="h-1 w-full" style={{ backgroundColor: kindMeta.accentColor }} />

      <div className="p-[var(--space-3)]">
        {/* Header Row */}
        <div className="flex items-start justify-between gap-[var(--space-2)]">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-[var(--space-1)]">
              <span className="inline-flex items-center gap-1.5">
                <span
                  className="inline-block h-2 w-2 shrink-0"
                  style={{ backgroundColor: kindMeta.accentColor }}
                  aria-hidden="true"
                />
                <span className="flint-eyebrow text-[var(--color-text-subtle)]">
                  {kindMeta.label}
                </span>
              </span>
              {focusRole === "ancestor" && (
                <span className="flint-badge flint-badge-bright">Ancestor</span>
              )}
              {focusRole === "descendant" && (
                <span className="flint-badge flint-badge-bright">Descendant</span>
              )}
              {(focusRole === "direct_isolated" || focusRole === "transitive_isolated") && (
                <span className="flint-badge flint-badge-danger">
                  {focusRole === "direct_isolated" ? "Isolated" : "Trans. iso"}
                </span>
              )}
            </div>
            <div
              className="flint-code mt-1 truncate text-[var(--color-text-default)]"
              title={group.id}
            >
              {group.id}
            </div>
          </div>

          {activeProposals > 0 && (
            <span
              className="flint-badge flint-badge-bright shrink-0"
              title={`${activeProposals} pending proposal(s) targeting ${group.id}`}
            >
              {activeProposals} prop
            </span>
          )}
        </div>

        {/* Rollup Counts Bar */}
        <div className="flint-sunken mt-[var(--space-2)] grid grid-cols-3 divide-x-2 divide-[var(--color-border-subtle)] py-[var(--space-1)] text-center">
          <div>
            <div className="flint-code text-[var(--color-status-success)]">
              {group.counts.active}
            </div>
            <div className="flint-eyebrow text-[var(--color-text-subtle)]">Act</div>
          </div>
          <div>
            <div
              className={`flint-code ${
                group.counts.suspended > 0
                  ? "text-[var(--color-status-warning)]"
                  : "text-[var(--color-text-subtle)]"
              }`}
            >
              {group.counts.suspended}
            </div>
            <div className="flint-eyebrow text-[var(--color-text-subtle)]">Susp</div>
          </div>
          <div>
            <div
              className={`flint-code ${
                group.counts.expelled > 0
                  ? "text-[var(--color-status-danger)]"
                  : "text-[var(--color-text-subtle)]"
              }`}
            >
              {group.counts.expelled}
            </div>
            <div className="flint-eyebrow text-[var(--color-text-subtle)]">Exp</div>
          </div>
        </div>

        {/* Footer Badges */}
        <div className="mt-[var(--space-2)] flex flex-wrap items-center justify-between gap-[var(--space-1)]">
          <span className="flint-code text-[var(--color-text-subtle)]">
            direct{" "}
            <span className="text-[var(--color-text-default)]">{group.direct_member_count}</span>
          </span>

          <div className="flex flex-wrap items-center gap-[var(--space-1)]">
            {strikeHeat && (
              <span
                className={strikeHeat.badgeCls}
                title={`Total strikes: ${group.counts.total_strikes}`}
              >
                {strikeHeat.label}
              </span>
            )}

            {showAuthorityLayer && agentOverrides && agentOverrides.count > 0 && (
              <span
                className="flint-badge flint-badge-warning"
                title={`${agentOverrides.count} Agent -> Group override(s), max ${agentOverrides.maxWeight}`}
              >
                {agentOverrides.count} ag · ≤{agentOverrides.maxWeight}
              </span>
            )}

            {focusRole === "direct_isolated" && (
              <FlintIcon role="warning" size={16} className="text-[var(--color-status-danger)]" />
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function OrgGroupContainerComponent({
  group,
  depth,
  childCount,
  selected,
  focusRole,
  showAuthorityLayer,
  agentOverrides,
}: OrgGroupContainerProps) {
  const kindMeta = KIND_META[group.kind] ?? KIND_META.pod;
  const strikeHeat = strikeHeatLabel(group.counts.total_strikes);
  const activeProposals = group.active_proposal_count ?? 0;
  const focusCls = getFocusClasses(focusRole, selected);
  const surfaceBg =
    depth === 0 ? "bg-[var(--color-bg-canvas)]" : "bg-[var(--color-bg-surface)]";

  return (
    <div
      className={`relative flex h-full w-full flex-col border-2 border-[var(--color-border-default)] ${surfaceBg} text-[var(--color-text-default)] transition-[border-color,background-color,opacity] duration-150 ${focusCls}`}
    >
      {/* Top 4px data-color bar */}
      <div className="h-1 w-full shrink-0" style={{ backgroundColor: kindMeta.accentColor }} />

      {/* Container Header Strip (72px + 4px top bar = 76px CONTAINER_HEADER_HEIGHT) */}
      <div className="flex h-[72px] shrink-0 items-center justify-between gap-[var(--space-3)] border-b-2 border-[var(--color-border-subtle)] px-[var(--space-4)]">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-[var(--space-2)]">
            <span className="inline-flex items-center gap-1.5">
              <span
                className="inline-block h-2 w-2 shrink-0"
                style={{ backgroundColor: kindMeta.accentColor }}
                aria-hidden="true"
              />
              <span className="flint-eyebrow text-[var(--color-text-subtle)]">
                {kindMeta.label}
              </span>
            </span>
            <span className="flint-eyebrow text-[var(--color-text-subtle)]">
              · {childCount} {childCount === 1 ? "subgroup" : "subgroups"}
            </span>
            {focusRole === "ancestor" && (
              <span className="flint-badge flint-badge-bright">Ancestor</span>
            )}
            {focusRole === "descendant" && (
              <span className="flint-badge flint-badge-bright">Descendant</span>
            )}
            {(focusRole === "direct_isolated" || focusRole === "transitive_isolated") && (
              <span className="flint-badge flint-badge-danger">
                {focusRole === "direct_isolated" ? "Isolated" : "Trans. iso"}
              </span>
            )}
          </div>
          <div
            className="flint-heading mt-0.5 truncate font-mono text-[var(--color-text-default)]"
            title={group.id}
          >
            {group.id}
          </div>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-[var(--space-2)]">
          <span className="flint-code text-[var(--color-status-success)]" title="Effective active">
            {group.counts.active} act
          </span>
          {group.counts.suspended > 0 && (
            <span className="flint-code text-[var(--color-status-warning)]">
              {group.counts.suspended} susp
            </span>
          )}
          {group.counts.expelled > 0 && (
            <span className="flint-code text-[var(--color-status-danger)]">
              {group.counts.expelled} exp
            </span>
          )}
          <span className="flint-code text-[var(--color-text-subtle)]">
            dir {group.direct_member_count}
          </span>
          {activeProposals > 0 && (
            <span className="flint-badge flint-badge-bright">{activeProposals} prop</span>
          )}
          {strikeHeat && <span className={strikeHeat.badgeCls}>{strikeHeat.label}</span>}
          {showAuthorityLayer && agentOverrides && agentOverrides.count > 0 && (
            <span className="flint-badge flint-badge-warning">
              {agentOverrides.count} ag · ≤{agentOverrides.maxWeight}
            </span>
          )}
        </div>
      </div>
    </div>
  );
}

function IsolationZoneFrameComponent({
  descriptor,
  opposingLabels,
  activeAgents,
  focusState,
}: IsolationZoneFrameProps) {
  const borderCls = descriptor.isUnconstrained
    ? focusState === "contains_selected"
      ? "border-[var(--color-border-bright)]"
      : "border-[var(--color-border-default)]"
    : focusState === "contains_selected"
      ? "border-[var(--color-border-bright)]"
      : "border-[var(--color-status-danger)]";

  const opacityCls = focusState === "dimmed" ? "opacity-35" : "opacity-100";

  return (
    <div
      className={`flint-view-enter flex h-full w-full flex-col border-2 border-dashed bg-[var(--color-bg-canvas)] transition-[border-color,opacity] duration-150 ${borderCls} ${opacityCls}`}
    >
      <div
        className={`flex h-[44px] shrink-0 items-center justify-between gap-[var(--space-3)] border-b-2 border-dashed px-[var(--space-4)] ${
          descriptor.isUnconstrained
            ? "border-[var(--color-border-default)] bg-[var(--color-bg-surface)]"
            : "border-[var(--color-status-danger)] bg-[var(--color-status-danger-tint)]"
        }`}
      >
        <div className="flex min-w-0 items-center gap-[var(--space-2)]">
          <span
            className={`inline-block h-2 w-2 shrink-0 ${
              descriptor.isUnconstrained
                ? "bg-[var(--color-border-strong)]"
                : "bg-[var(--color-status-danger)]"
            }`}
            aria-hidden="true"
          />
          <span
            className={`flint-eyebrow ${
              descriptor.isUnconstrained
                ? "text-[var(--color-text-muted)]"
                : "text-[var(--color-status-danger)]"
            }`}
          >
            {descriptor.label}
          </span>
          {opposingLabels.length > 0 && (
            <span className="flint-code truncate text-[var(--color-text-subtle)]">
              ⊥ {opposingLabels.join(", ")}
            </span>
          )}
          {focusState === "opposing_selected" && (
            <span className="flint-badge flint-badge-danger">Isolated</span>
          )}
        </div>

        <div className="flint-code shrink-0 text-[var(--color-text-subtle)]">
          {descriptor.groupIds.length}{" "}
          {descriptor.groupIds.length === 1 ? "group" : "groups"} · {activeAgents} act
        </div>
      </div>
    </div>
  );
}

export const OrgGroupCard = memo(OrgGroupCardComponent);
export const OrgGroupContainer = memo(OrgGroupContainerComponent);
export const IsolationZoneFrame = memo(IsolationZoneFrameComponent);
