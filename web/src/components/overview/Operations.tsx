import type { EffectsResponse, RevocationsResponse } from "../../api/types";
import { formatUnixTs, shortHash } from "../../lib/format";
import { activitySummary, actionLabel } from "../../lib/overview";
import { useGovernorStore } from "../../store/useGovernorStore";
import { StreamIndicator } from "../StreamIndicator";

export function EventLink({ seq }: { seq: number }) {
  const inspect = useGovernorStore((s) => s.jumpToSeqInspector);
  return (
    <button type="button" className="overview-link" onClick={() => inspect(seq)}>
      #{seq}
    </button>
  );
}

export function Activity() {
  const entries = useGovernorStore((s) => s.recentStreamFeed);
  const status = useGovernorStore((s) => s.streamStatus);
  return (
    <section className="flint-surface">
      <div className="overview-heading">
        <h2 className="flint-heading">Activity</h2>
        <StreamIndicator />
      </div>
      <div className="overview-items" data-scroll="activity">
        {!entries.length && (
          <p>
            {status === "live"
              ? "Waiting for events."
              : status === "connecting"
                ? "Connecting to stream…"
                : "Live updates unavailable."}
          </p>
        )}
        {entries.map((entry) => {
          const { text, seq } = activitySummary(entry.message);
          return (
            <div key={entry.id}>
              <div>
                {text}
                <span className="flint-code muted block">
                  {formatUnixTs(entry.receivedAt / 1000)}
                  {entry.message.type === "effect_status" && " · Resolving event"}
                </span>
              </div>
              <EventLink seq={seq} />
            </div>
          );
        })}
      </div>
    </section>
  );
}

export function Delivery({ data, failed }: { data?: EffectsResponse; failed: boolean }) {
  return (
    <section className="flint-surface">
      <div className="overview-heading">
        <h2 className="flint-heading">Delivery</h2>
        {data && <span className="muted flint-code">{data.pending_effects.length} queued</span>}
      </div>
      {!data ? (
        <p className="overview-note">{failed ? "Delivery unavailable." : "Loading delivery…"}</p>
      ) : (
        <>
          <div className="overview-items" data-scroll="queued">
            {data.pending_effects.length === 0 && <p>No queued effects.</p>}
            {data.pending_effects.map((e) => (
              <div key={e.command_id}>
                <div>
                  {actionLabel(e.action_type)} · {e.in_flight ? "Dispatching" : "Queued"}
                  <span className="block flint-code muted">
                    {e.handler_id} · {shortHash(e.command_id, 8, 4)}
                  </span>
                </div>
                <EventLink seq={e.resolving_seq} />
              </div>
            ))}
          </div>
          <h3 className="flint-eyebrow muted flint-sunken px-4 py-2">Recent outcomes</h3>
          <div className="overview-items" data-scroll="outcomes">
            {data.recent_outcomes.length === 0 && <p>No recent outcomes.</p>}
            {data.recent_outcomes.map((o) => (
              <div key={o.seq}>
                <div>
                  {o.status === "succeeded" ? (
                    "Succeeded"
                  ) : (
                    <span className="danger">Permanent failure</span>
                  )}{" "}
                  · <span className="flint-code">{shortHash(o.command_id, 8, 4)}</span>
                  {o.detail && <p className="muted">{o.detail}</p>}
                </div>
                <EventLink seq={o.seq} />
              </div>
            ))}
          </div>
        </>
      )}
    </section>
  );
}

export function Revocations({ data, failed }: { data?: RevocationsResponse; failed: boolean }) {
  return (
    <section className="flint-surface">
      <div className="overview-heading">
        <h2 className="flint-heading">Revocations</h2>
        {data && (
          <span className="muted flint-code">
            {data.revocations.length} / {data.total}
          </span>
        )}
      </div>
      <div className="overview-items" data-scroll="revocations">
        {!data ? (
          <p>{failed ? "Revocations unavailable." : "Loading revocations…"}</p>
        ) : !data.revocations.length ? (
          <p>No revocations.</p>
        ) : (
          data.revocations.map((r) => (
            <div key={r.revoked_seq}>
              <div>
                {r.agent_id} · {formatUnixTs(r.timestamp)}
                <span className="muted block flint-code">
                  {r.pubkey_alg} · {shortHash(r.pubkey_hex, 8, 4)}
                </span>
              </div>
              <EventLink seq={r.revoked_seq} />
            </div>
          ))
        )}
      </div>
    </section>
  );
}
