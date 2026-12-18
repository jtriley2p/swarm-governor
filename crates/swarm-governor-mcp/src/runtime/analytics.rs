use super::*;

/// Rebuilt on replay. Index final resolutions, juror responses and swaps. A proposal
/// opened in the window is either still pending or also resolved in the window.
#[derive(Clone)]
pub(crate) struct AnalyticsEvent {
    timestamp: i64,
    pub id: ProposalId,
    pub resolved: bool,
    pub response_secs: Option<i64>,
    pub replacement: Option<JurorReplacementReason>,
}

impl AnalyticsEvent {
    pub(super) fn from_event(before: &State, event: &Event, resolved: bool) -> Option<Self> {
        let mut response_secs = None;
        let (id, replacement) = if event.command.kind == EventKind::JurorReplaced {
            let payload: JurorReplacedPayload = from_cbor(event.command.payload.as_slice()).ok()?;
            (payload.proposal_id, Some(payload.reason))
        } else if event.command.kind == EventKind::Vote {
            let vote: swarm_governor_core::payloads::VotePayload =
                from_cbor(event.command.payload.as_slice()).ok()?;
            // Resume shifts even previously voted seats. Capture elapsed active
            // time at the vote, before a later pause could change that value.
            if let EventAuthor::Agent(agent) = &event.command.author
                && let Some(p) = before.pending_proposals.get(&vote.proposal_id)
            {
                let leaf = match &vote.sub_policy_id {
                    Some(id) => p.leaves.get(id),
                    None => p
                        .active_leaves()
                        .map(|(_, leaf)| leaf)
                        .find(|l| l.weights.contains_key(agent)),
                };
                response_secs = leaf
                    .and_then(|l| l.sortition.as_ref())
                    .and_then(|s| s.seat_assigned_at.get(agent))
                    .map(|t| event.timestamp.saturating_sub(*t));
            }
            if !resolved && response_secs.is_none() {
                return None;
            }
            (vote.proposal_id, None)
        } else if resolved {
            (extract_event_proposal_id(event)?, None)
        } else {
            return None;
        };
        Some(Self {
            timestamp: event.timestamp,
            id,
            resolved,
            response_secs,
            replacement,
        })
    }
}

// Match the longest dashboard window. Evict relative to ledger time so
// replay and live commits treat the same history identically.
pub(crate) const HISTORY_SECS: i64 = 7 * 24 * 3600;

#[derive(Default)]
pub(super) struct Timeline(VecDeque<Arc<AnalyticsEvent>>);

impl Timeline {
    pub(super) fn record(&mut self, timestamp: i64, entry: Option<AnalyticsEvent>) {
        let cutoff = timestamp.saturating_sub(HISTORY_SECS);
        while self.0.front().is_some_and(|e| e.timestamp <= cutoff) {
            self.0.pop_front();
        }
        if let Some(entry) = entry {
            self.0.push_back(Arc::new(entry));
        }
    }
}

impl GovernorRuntime {
    /// Take the timeline lock before state, as in commit. Release both before aggregation.
    pub(crate) fn analytics_window(
        &self,
        seconds: i64,
    ) -> (Arc<State>, i64, Vec<Arc<AnalyticsEvent>>) {
        let timeline = self.analytics.read().unwrap();
        let state = self.state_snapshot();
        let start = unix_now_secs().max(state.last_timestamp) - seconds + 1;
        let first = timeline.0.partition_point(|event| event.timestamp < start);
        let events = timeline.0.range(first..).cloned().collect();
        (state, start, events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_exactly_the_longest_window() {
        let mut timeline = Timeline::default();
        for timestamp in [0, 1, HISTORY_SECS] {
            timeline.record(
                timestamp,
                Some(AnalyticsEvent {
                    timestamp,
                    id: ProposalId::from_seq(timestamp as u64),
                    resolved: true,
                    response_secs: None,
                    replacement: None,
                }),
            );
        }
        assert_eq!(timeline.0.len(), 2);
        assert_eq!(timeline.0.front().unwrap().timestamp, 1);
        timeline.record(2 * HISTORY_SECS, None);
        assert!(timeline.0.is_empty());
    }
}
