import { memo } from "react";
import type { GroupKind, GroupSummary } from "../../api/types";
import type { AggregatedAgentOverrides } from "../../lib/orgTopology";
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
  const focusContainerCls = (() => {
    switch (focusRole) {
      case "selected":
        return "!border-[var(--color-border-bright)] bg-[var(--color-bg-overlay)] outline-2 outline-[var(--color-border-bright)] opacity-100";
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
          ? "!border-[var(--color-border-bright)] bg-[var(--color-bg-overlay)] outline-2 outline-[var(--color-border-bright)] opacity-100"
          : "hover:border-[var(--color-border-strong)] opacity-100";
    }
  })();

  if (isVirtualAllActive || !group) {
    return (
      <div
        className={`relative w-[284px] border-2 border-dashed border-[var(--color-border-strong)] bg-[var(--color-bg-surface)] p-[var(--space-3)] text-[var(--color-text-default)] transition-[border-color,background-color,opacity] duration-150 ${focusContainerCls}`}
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
      className={`relative w-[284px] border-2 border-[var(--color-border-default)] bg-[var(--color-bg-surface)] text-[var(--color-text-default)] transition-[border-color,background-color,opacity] duration-150 ${focusContainerCls}`}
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
            direct <span className="text-[var(--color-text-default)]">{group.direct_member_count}</span>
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

export const OrgGroupCard = memo(OrgGroupCardComponent);
