import { Component, createRef } from "react";
import type { ProposalSummary } from "../../api/types";
import { useGovernorStore } from "../../store/useGovernorStore";
import { ProposalRow } from "./ProposalRow";

interface Props {
  proposals: ProposalSummary[];
  expanded: string[];
  missing: string[];
  restoring: boolean;
  onToggle: (id: string) => void;
  now: number;
  paused: boolean;
}

interface Anchor {
  loadMore: boolean;
  row: HTMLElement;
  top: number;
  focus: HTMLElement | null;
}

// A live deadline reorder can move even the focused DOM node. Measure before
// React mutates the list, then compensate only for the remaining displacement.
export class ProposalList extends Component<Props, object, Anchor | null> {
  private list = createRef<HTMLDivElement>();

  getSnapshotBeforeUpdate(prev: Props): Anchor | null {
    const list = this.list.current;
    if (!list || prev.proposals === this.props.proposals) return null;
    const header = document.querySelector("header")?.getBoundingClientRect().bottom ?? 0;
    const focus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const focused = focus?.closest<HTMLElement>(".proposal-row");
    const visible = (row: HTMLElement) => {
      const rect = row.getBoundingClientRect();
      return rect.bottom > header && rect.top < window.innerHeight;
    };
    const loadMore = focus?.id === "load-proposals";
    const row =
      focused && visible(focused)
        ? focused
        : window.scrollY > 0 || loadMore
          ? Array.from(list.querySelectorAll<HTMLElement>(".proposal-row")).find(visible)
          : null;
    return row
      ? {
          row,
          loadMore,
          top: row.getBoundingClientRect().top,
          focus: row === focused ? focus : null,
        }
      : null;
  }

  componentDidUpdate(prev: Props, _state: unknown, anchor?: Anchor | null) {
    if (!anchor?.row.isConnected) return;
    if (anchor.focus?.isConnected && document.activeElement === document.body)
      anchor.focus.focus({ preventScroll: true });
    window.scrollBy(0, anchor.row.getBoundingClientRect().top - anchor.top);
    if (anchor.loadMore && this.props.proposals.length > prev.proposals.length) {
      this.list.current
        ?.querySelectorAll<HTMLButtonElement>(".proposal-toggle")
        [prev.proposals.length]?.focus({ preventScroll: true });
    }
  }

  render() {
    const { proposals, now, paused, missing, restoring } = this.props;
    return (
      <div ref={this.list}>
        {restoring ? (
          <p className="overview-note" role="status">
            Locating expanded proposals…
          </p>
        ) : (
          missing.map((id) => (
            <div className="overview-note flex-wrap" role="status" key={`missing-${id}`}>
              {id} was not found in the loaded results.
              <button
                type="button"
                className="overview-link"
                onClick={() => useGovernorStore.getState().jumpToProposalLedger(id)}
              >
                History
              </button>
              <button
                type="button"
                className="overview-link"
                onClick={() => this.props.onToggle(id)}
              >
                Dismiss
              </button>
            </div>
          ))
        )}
        {proposals.map((p) => (
          <ProposalRow
            open={this.props.expanded.includes(p.id)}
            onToggle={() => this.props.onToggle(p.id)}
            key={p.id}
            proposal={p}
            now={now}
            paused={paused}
          />
        ))}
      </div>
    );
  }
}
