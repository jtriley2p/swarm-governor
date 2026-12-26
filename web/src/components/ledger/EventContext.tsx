import { useQuery } from "@tanstack/react-query";
import { fetchAlerts, fetchEffects, fetchEvents } from "../../api/client";
import { adminKey } from "../../api/queries";
import type { AdminEventItem } from "../../api/types";
import { summarizeEventPayload } from "../../lib/format";
import { useGovernorStore } from "../../store/useGovernorStore";

export function EventContext({
  event,
  lookup,
}: {
  event: AdminEventItem;
  lookup: (seq: number) => void;
}) {
  const baseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const token = useGovernorStore((s) => s.adminToken);
  const epoch = useGovernorStore((s) => s.connectionEpoch);
  const history = useGovernorStore((s) => s.jumpToProposalLedger);
  const cfg = { baseUrl, token };
  const proposal = event.proposal_id;
  // Only permanent failures emit a proposal alert tied to this exact event.
  // Scheduler alerts can carry the same ledger head for unrelated work.
  const checkFailure =
    !proposal && event.kind === "action_outcome" && event.payload.status === "permanent_failure";
  const unread = useGovernorStore((s) => s.unreadAlerts);
  const alerts = useQuery({
    queryKey: adminKey("alerts", baseUrl, epoch),
    queryFn: ({ signal }) => fetchAlerts(cfg, 100, signal),
    enabled: checkFailure,
    retry: false,
  });
  const linked = checkFailure
    ? [...unread, ...(alerts.data?.alerts ?? [])].find(
        (a) => a.seq === event.seq && a.code === "action_permanent_failure" && a.proposal_id,
      )?.proposal_id
    : null;
  const historyId = proposal ?? linked;
  const preceding = useQuery({
    queryKey: adminKey("eventDetail", baseUrl, epoch, "preceding", event.seq, proposal),
    queryFn: ({ signal }) =>
      fetchEvents(
        cfg,
        { to_seq: event.seq - 1, proposal_id: proposal ?? undefined, order: "desc", limit: 5 },
        signal,
      ),
    enabled: event.seq > 0,
    staleTime: Infinity,
    retry: false,
  });
  const effects = useQuery({
    queryKey: adminKey("effects", baseUrl, epoch),
    queryFn: ({ signal }) => fetchEffects(cfg, signal),
    retry: false,
  });
  const pending = effects.data?.pending_effects.filter(
    (e) =>
      e.resolving_seq === event.seq ||
      (proposal && e.proposal_id === proposal) ||
      e.command_id === event.payload.command_id,
  );
  const outcome = effects.data?.recent_outcomes.find(
    (e) => e.command_id === event.payload.command_id,
  );
  return (
    <div className="ledger-stack flint-small">
      {historyId ? (
        <button type="button" className="flint-btn-secondary" onClick={() => history(historyId)}>
          Full proposal history · {historyId}
          {linked && " (linked by alert)"}
        </button>
      ) : checkFailure && alerts.isError ? (
        <button type="button" className="flint-btn-secondary" onClick={() => void alerts.refetch()}>
          Alert links unavailable · Retry
        </button>
      ) : checkFailure && alerts.isPending ? (
        <p>Checking failure alerts…</p>
      ) : (
        <p>No proposal linked to this event.</p>
      )}
      <h3 className="flint-eyebrow">
        {proposal ? "Preceding proposal events" : "Preceding ledger events"} · up to 5
      </h3>
      {event.seq === 0 || preceding.data?.events.length === 0 ? (
        <p>No preceding events.</p>
      ) : preceding.isError ? (
        <button
          type="button"
          className="flint-btn-secondary"
          onClick={() => void preceding.refetch()}
        >
          History unavailable · Retry
        </button>
      ) : preceding.isPending ? (
        <p>Loading history…</p>
      ) : (
        preceding.data.events.map((ev) => (
          <button
            type="button"
            key={ev.seq}
            className="flint-sunken p-3 text-left flint-row-interactive"
            onClick={() => lookup(ev.seq)}
          >
            <span className="flint-code">
              #{ev.seq} · {ev.kind.replaceAll("_", " ")} · {ev.author}
            </span>
            <span className="block mt-1">{summarizeEventPayload(ev)}</span>
          </button>
        ))
      )}
      <h3 className="flint-eyebrow">Linked delivery</h3>
      {effects.isError ? (
        <button
          type="button"
          className="flint-btn-secondary"
          onClick={() => void effects.refetch()}
        >
          Delivery unavailable · Retry
        </button>
      ) : effects.isPending ? (
        <p>Loading delivery…</p>
      ) : (
        <>
          {pending?.map((e) => (
            <button
              key={e.command_id}
              type="button"
              className="flint-sunken p-3 text-left flint-row-interactive"
              onClick={() => lookup(e.resolving_seq)}
            >
              {e.action_type} · {e.in_flight ? "In flight" : "Queued"} · Resolved at #
              {e.resolving_seq}
              <span className="flint-code block mt-1">{e.command_id}</span>
            </button>
          ))}
          {outcome && (
            <p>
              Command {outcome.command_id} · {outcome.status} at #{outcome.seq}
            </p>
          )}
          {!pending?.length && !outcome && (
            <p>No link found in queued effects or recent outcomes.</p>
          )}
        </>
      )}
    </div>
  );
}
