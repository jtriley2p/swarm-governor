//! Read-only dashboard statistics from one published state and its replayable timeline.
use super::*;
use serde::Serialize;
use swarm_governor_core::{
    JurorReplacementReason, LeafState, PolicyOutcome, ResolvedOutcome, State,
};

#[derive(Default, Deserialize)]
pub(super) enum Window {
    #[serde(rename = "1h")]
    Hour,
    #[default]
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
}

#[derive(Deserialize)]
pub(super) struct AnalyticsQuery {
    #[serde(default)]
    window: Window,
    action_type: Option<String>,
}

#[derive(Default, Serialize)]
struct Bucket<'a> {
    start: i64,
    opened: usize,
    resolved: usize,
    passed: usize,
    // Keep the newest five links for each series, independent of archive ordering.
    #[serde(skip)]
    links: BTreeMap<u64, &'a ProposalId>,
    #[serde(skip)]
    decisions: BTreeMap<u64, &'a ProposalId>,
}

fn remember<'a>(entries: &mut BTreeMap<u64, &'a ProposalId>, seq: u64, id: &'a ProposalId) {
    entries.insert(seq, id);
    if entries.len() > 5 {
        entries.pop_first();
    }
}

#[derive(Default)]
struct Participation {
    seats: usize,
    ballots: usize,
    eligible_weight: u128,
    cast_weight: u128,
}

impl Participation {
    fn add(&mut self, leaf: &LeafState) {
        self.seats += leaf.weights.len();
        self.ballots += leaf.ballots.len();
        self.eligible_weight += leaf.weights.values().map(|w| w.as_u128()).sum::<u128>();
        self.cast_weight += leaf
            .ballots
            .values()
            .map(|b| b.weight.as_u128())
            .sum::<u128>();
    }
}

fn percentile(sorted: &[i64], percent: usize) -> Option<i64> {
    let rank = (sorted.len() * percent).div_ceil(100);
    sorted.get(rank.checked_sub(1)?).copied()
}

pub(super) async fn admin_analytics(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Query(query): Query<AnalyticsQuery>,
) -> McpResult<Json<JsonValue>> {
    tokio::task::spawn_blocking(move || {
        let (step, count) = match query.window {
            Window::Hour => (300, 12),
            Window::Day => (3600, 24),
            Window::Week => (crate::runtime::HISTORY_SECS / 14, 14),
        };
        // Include the current second. Every bucket is [start, start + step).
        let (state, start, events) = runtime.analytics_window(step * count);
        summarize(
            &state,
            &events,
            query.action_type.as_deref(),
            start,
            step,
            count,
        )
    })
    .await
    .map_err(|e| McpError::Storage(format!("analytics task failed: {e}")))?
}

fn summarize(
    state: &State,
    events: &[Arc<crate::runtime::AnalyticsEvent>],
    action: Option<&str>,
    start: i64,
    step: i64,
    count: i64,
) -> McpResult<Json<JsonValue>> {
    let constitution = state.constitution()?;
    let matches = |p: &ProposalState| action.is_none_or(|a| a == p.action_type.as_str());
    let mut buckets: Vec<Bucket> = (0..count)
        .map(|i| Bucket {
            start: start + i * step,
            ..Default::default()
        })
        .collect();
    let mut groups = BTreeMap::<&GroupId, Participation>::new();
    let mut failures = BTreeMap::<&str, usize>::new();
    let mut durations = Vec::new();
    let mut responses = Vec::new();
    let mut silent = 0;
    let mut sanctioned = 0;
    let mut pending = 0;
    let mut juries = 0;
    let mut unvoted = 0;
    let mut depleted = 0;
    let mut pools = BTreeMap::new();
    let mut attention = BTreeMap::new();

    for event in events {
        let Some(p) = state.proposal(&event.id).filter(|p| matches(p)) else {
            continue;
        };
        match event.replacement {
            Some(JurorReplacementReason::SilentTimeout) => {
                silent += 1;
                continue;
            }
            Some(JurorReplacementReason::VoterSanctioned) => {
                sanctioned += 1;
                continue;
            }
            None => {}
        }
        responses.extend(event.response_secs);
        if !event.resolved {
            continue;
        }
        let ProposalStatus::Resolved {
            outcome,
            resolved_at,
            resolved_seq,
        } = &p.status
        else {
            continue;
        };
        let bucket = &mut buckets[((resolved_at - start) / step) as usize];
        bucket.resolved += 1;
        remember(&mut bucket.decisions, *resolved_seq, &p.id);
        match outcome {
            ResolvedOutcome::Passed => bucket.passed += 1,
            ResolvedOutcome::Failed(f) => *failures.entry(&f.code).or_default() += 1,
        }
        durations.push(resolved_at.saturating_sub(p.created_at));
        record_open(&mut buckets, start, step, p);
        let spec = &constitution.actions[&p.action_type];
        for (id, leaf) in &p.leaves {
            if let Some(policy) = spec.policy.find_stage_leaf(leaf.stage_idx, id) {
                groups.entry(policy.target_group()).or_default().add(leaf);
            }
        }
    }

    for p in state.pending_proposals.values().filter(|p| matches(p)) {
        pending += 1;
        record_open(&mut buckets, start, step, p);
        let spec = &constitution.actions[&p.action_type];
        let mut no_reserve = false;
        let mut remaining = 0;
        for (id, leaf) in p
            .active_leaves()
            .filter(|(_, leaf)| leaf.outcome == PolicyOutcome::Pending)
        {
            remaining += leaf.weights.len() - leaf.ballots.len();
            let Some(sort) = &leaf.sortition else {
                continue;
            };
            let Some(policy) = spec.policy.find_stage_leaf(leaf.stage_idx, id) else {
                continue;
            };
            juries += 1;
            unvoted += leaf.weights.len() - leaf.ballots.len();
            let group = policy.target_group();
            let pool = pools
                .entry(group)
                .or_insert_with(|| state.org_graph.active_members_of_group(group));
            if !pool.iter().any(|agent| {
                !p.excluded_voters.contains(agent) && !sort.ever_seated.contains(agent)
            }) {
                depleted += 1;
                no_reserve = true;
            }
        }
        attention.insert(
            (!no_reserve, p.stage_expires_at, p.created_seq),
            json!({
                "id":p.id, "action_type":p.action_type, "expires_at":p.stage_expires_at,
                "stage":p.active_stage+1,"unvoted":remaining,"no_reserve":no_reserve
            }),
        );
        if attention.len() > 8 {
            attention.pop_last();
        }
    }
    durations.sort_unstable();
    responses.sort_unstable();
    let participation: Vec<_> = groups.into_iter().map(|(group,g)| json!({
        "group":group,"seats":g.seats,"ballots":g.ballots,
        "eligible_weight":format_scaled_u128(g.eligible_weight),"cast_weight":format_scaled_u128(g.cast_weight),
    })).collect();
    let series: Vec<_> = buckets
        .into_iter()
        .map(|b| {
            let mut point = json!(b);
            point["opened_ids"] = json!(b.links.values().rev().collect::<Vec<_>>());
            point["resolved_ids"] = json!(b.decisions.values().rev().collect::<Vec<_>>());
            point
        })
        .collect();
    Ok(Json(json!({
        "last_seq":state.last_seq, "server_time":start+step*count-1,"paused_at":state.paused_at,
        "actions":constitution.actions.keys().collect::<Vec<_>>(),
        "bucket_secs":step, "buckets":series,"pending":pending,
        "failures":failures,"p50_secs":percentile(&durations,50),"p95_secs":percentile(&durations,95),
        "participation":participation, "attention":attention.into_values().collect::<Vec<_>>(),
        "jury":{"active":juries,"unvoted":unvoted,"no_reserve":depleted,"silent":silent,
            "sanctioned":sanctioned,"response_p50_secs":percentile(&responses,50),"responses":responses.len()}
    })))
}

fn record_open<'a>(buckets: &mut [Bucket<'a>], start: i64, step: i64, p: &'a ProposalState) {
    if p.created_at >= start {
        let bucket = &mut buckets[((p.created_at - start) / step) as usize];
        bucket.opened += 1;
        remember(&mut bucket.links, p.created_seq, &p.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_includes_immediate_resolutions() {
        assert_eq!(percentile(&[], 95), None);
        let sample: Vec<_> = (0..20).collect();
        assert_eq!(percentile(&sample, 50), Some(9));
        assert_eq!(percentile(&sample, 95), Some(18));
        assert_eq!(percentile(&[0], 50), Some(0));
    }
}
