import { ChevronRight } from "lucide-react";
import type { ProposalSummary } from "../../api/types";
import { formatProposalOutcome, formatUnixDateTime } from "../../lib/format";
import {
  actionLabel,
  awaitingVotes,
  IMMINENT_SECONDS,
  reserveLabel,
  timerLabel,
} from "../../lib/overview";
import { useGovernorStore } from "../../store/useGovernorStore";

interface RowProps {
  proposal: ProposalSummary;
  now: number;
  paused: boolean;
}

export function ProposalRow({
  proposal: p,
  now,
  paused,
  open,
  onToggle,
}: RowProps & { open: boolean; onToggle: () => void }) {
  const history = useGovernorStore((s) => s.jumpToProposalLedger);
  const active = p.leaves.filter((l) => l.stage_idx === p.active_stage);
  const juries = active.filter((l) => l.sortition && awaitingVotes(p, l));
  const pending = p.status === "pending";
  const outcome = pending ? null : formatProposalOutcome(p.outcome);
  return (
    <article className="proposal-row">
      <div className="proposal-main flint-row-interactive">
        <button
          type="button"
          className="proposal-toggle"
          data-return={`expand-${p.id}`}
          aria-expanded={open}
          onClick={onToggle}
        >
          <span className="proposal-title">
            <ChevronRight size={16} aria-hidden="true" className={open ? "rotate-90" : ""} />
            <span>
              <span className="flint-label">{actionLabel(p.action_type)}</span>
              <span className="flint-code block muted">{p.id}</span>
            </span>
          </span>
          <span className="flint-code">
            <span className="md:sr-only">Stage </span>
            {p.active_stage + 1}/{p.total_stages}
          </span>
          <span className="proposal-votes flint-code">
            {active.length
              ? active.map((l, i) => (
                  <span key={l.sub_policy_id} title={l.sub_policy_id}>
                    {i > 0 && " · "}
                    <span className="sr-only">{l.sub_policy_id} </span>
                    {l.ballot_count}/{l.eligible_count}
                  </span>
                ))
              : "—"}{" "}
            votes
            {juries.map((l) => (
              <span
                key={l.sub_policy_id}
                className={`block ${l.sortition?.remaining_reserve_count === 0 ? "warn" : "muted"}`}
              >
                {juries.length > 1 && `${l.sub_policy_id} · `}
                {reserveLabel(l.sortition?.remaining_reserve_count ?? null)}
              </span>
            ))}
          </span>
          {outcome ? (
            <span className={`flint-label ${outcome.isPassed ? "" : "warn"}`}>{outcome.label}</span>
          ) : (
            <span
              title={paused ? "Stage timer paused" : formatUnixDateTime(p.stage_expires_at)}
              className={`flint-code ${!paused && p.stage_expires_at - now <= IMMINENT_SECONDS ? "warn" : ""}`}
            >
              {timerLabel(p.stage_expires_at, now, paused)}
              {!paused && now < p.stage_expires_at && <span className="md:hidden"> left</span>}
            </span>
          )}
        </button>
        <button
          type="button"
          className="overview-link"
          aria-label={`History for ${p.id}`}
          data-return={`proposal-${p.id}`}
          onClick={() => history(p.id)}
        >
          History
        </button>
      </div>
      {open && <ProposalDetails proposal={p} now={now} paused={paused} />}
    </article>
  );
}

export function ProposalDetails({ proposal: p, now, paused }: RowProps) {
  return (
    <div className="proposal-detail flint-sunken flint-small">
      <p>
        Proposed by {p.proposer} · {formatUnixDateTime(p.created_at)} · {p.action_type}
      </p>
      {p.status === "resolved" && <p>Resolved {formatUnixDateTime(p.resolved_at)}</p>}
      <div>
        <h4 className="flint-eyebrow muted">Parameters</h4>
        <pre className="flint-code whitespace-pre-wrap">{JSON.stringify(p.params, null, 2)}</pre>
      </div>
      {p.leaves.map((leaf) => {
        const jury = leaf.sortition;
        const awaiting = awaitingVotes(p, leaf);
        return (
          <section className="policy-detail" key={leaf.sub_policy_id}>
            <h4 className="flint-label">
              Stage {leaf.stage_idx + 1} · {leaf.sub_policy_id}{" "}
              {leaf.rule_kind && `· ${leaf.rule_kind}`}{" "}
              {leaf.target_group && `· ${leaf.target_group}`}
            </h4>
            <p className="flint-code">
              {leaf.ballot_count}/{leaf.eligible_count} votes · Weight {leaf.cast_weight}/
              {leaf.total_weight} · {formatProposalOutcome(leaf.outcome).label}
            </p>
            {leaf.tally_summary && (
              <pre className="flint-code muted whitespace-pre-wrap">
                {JSON.stringify(leaf.tally_summary, null, 2)}
              </pre>
            )}
            {jury && (
              <>
                <p className="mt-2">
                  Jurors {jury.seated_jurors.length}/{jury.k ?? leaf.eligible_count} ·{" "}
                  {jury.ever_seated_count} ever seated ·{" "}
                  {reserveLabel(jury.remaining_reserve_count)}
                </p>
                <ul className="flex flex-wrap gap-2 mt-1">
                  {jury.seated_jurors.map((j) => (
                    <li key={j.agent_id} className="flint-code flint-surface px-2 py-1">
                      {j.agent_id}{" "}
                      {j.agent_status && j.agent_status !== "active" && `(${j.agent_status})`}
                      <span
                        className={`block ${awaiting && !j.has_voted && !paused && j.replace_at - now <= 15 ? "warn" : "muted"}`}
                      >
                        {j.has_voted
                          ? "Voted"
                          : awaiting
                            ? `Replacement · ${timerLabel(j.replace_at, now, paused)}`
                            : "No vote"}
                      </span>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </section>
        );
      })}
    </div>
  );
}
