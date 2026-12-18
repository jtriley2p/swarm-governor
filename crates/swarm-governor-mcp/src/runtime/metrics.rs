use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use swarm_governor_core::{GovernanceMode, State};

/// Lock-free operational counters maintained by [`crate::GovernorRuntime`].
#[derive(Debug, Default)]
pub struct RuntimeMetrics {
    pub(crate) commits_total: AtomicU64,
    pub(crate) commit_errors_total: AtomicU64,
    pub(crate) commit_duration_us_total: AtomicU64,
    pub(crate) auth_success_total: AtomicU64,
    pub(crate) auth_failures_total: AtomicU64,
    pub(crate) mcp_requests_total: AtomicU64,
    pub(crate) webhook_dispatches_succeeded_total: AtomicU64,
    pub(crate) webhook_dispatches_failed_total: AtomicU64,
    pub(crate) scheduler_ticks_total: AtomicU64,
    pub(crate) scheduler_tick_failures_total: AtomicU64,
}

/// Point-in-time snapshot of [`RuntimeMetrics`] counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeMetricsSnapshot {
    /// Total events durably committed to the ledger since server start.
    pub commits_total: u64,
    /// Total failed command commit attempts since server start.
    pub commit_errors_total: u64,
    /// Cumulative commit pipeline latency in microseconds since server start.
    pub commit_duration_us_total: u64,
    /// Total successful agent cryptographic session handshakes since server start.
    pub auth_success_total: u64,
    /// Total rejected agent authentication handshakes since server start.
    pub auth_failures_total: u64,
    /// Total agent MCP JSON-RPC requests handled since server start.
    pub mcp_requests_total: u64,
    /// Total action effect dispatches that succeeded since server start.
    pub webhook_dispatches_succeeded_total: u64,
    /// Total action effect dispatches that terminated with permanent failure since server start.
    pub webhook_dispatches_failed_total: u64,
    /// Total background scheduler ticks executed since server start.
    pub scheduler_ticks_total: u64,
    /// Total non-stale scheduler action failures since server start.
    pub scheduler_tick_failures_total: u64,
}

impl RuntimeMetrics {
    /// Capture an atomic snapshot of all operational counters.
    pub fn snapshot(&self) -> RuntimeMetricsSnapshot {
        RuntimeMetricsSnapshot {
            commits_total: self.commits_total.load(Ordering::Relaxed),
            commit_errors_total: self.commit_errors_total.load(Ordering::Relaxed),
            commit_duration_us_total: self.commit_duration_us_total.load(Ordering::Relaxed),
            auth_success_total: self.auth_success_total.load(Ordering::Relaxed),
            auth_failures_total: self.auth_failures_total.load(Ordering::Relaxed),
            mcp_requests_total: self.mcp_requests_total.load(Ordering::Relaxed),
            webhook_dispatches_succeeded_total: self
                .webhook_dispatches_succeeded_total
                .load(Ordering::Relaxed),
            webhook_dispatches_failed_total: self
                .webhook_dispatches_failed_total
                .load(Ordering::Relaxed),
            scheduler_ticks_total: self.scheduler_ticks_total.load(Ordering::Relaxed),
            scheduler_tick_failures_total: self
                .scheduler_tick_failures_total
                .load(Ordering::Relaxed),
        }
    }

    pub(crate) fn record_commit_ok(&self, duration_us: u64) {
        self.commits_total.fetch_add(1, Ordering::Relaxed);
        self.commit_duration_us_total
            .fetch_add(duration_us, Ordering::Relaxed);
    }

    pub(crate) fn record_commit_err(&self) {
        self.commit_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_auth_ok(&self) {
        self.auth_success_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_auth_err(&self) {
        self.auth_failures_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_mcp_request(&self) {
        self.mcp_requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_dispatch_ok(&self) {
        self.webhook_dispatches_succeeded_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_dispatch_failed(&self) {
        self.webhook_dispatches_failed_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_scheduler_tick(&self, failures: usize) {
        self.scheduler_ticks_total.fetch_add(1, Ordering::Relaxed);
        if failures > 0 {
            self.scheduler_tick_failures_total
                .fetch_add(failures as u64, Ordering::Relaxed);
        }
    }

    /// Render runtime counters and live state gauges in Prometheus text exposition format (`0.0.4`).
    pub fn render_prometheus(
        &self,
        state: &State,
        in_flight_dispatches: usize,
        active_sse_streams: usize,
    ) -> String {
        let s = self.snapshot();
        let paused = u8::from(state.mode == GovernanceMode::Paused);
        let commit_duration_secs = (s.commit_duration_us_total as f64) / 1_000_000.0;

        let mut out = String::with_capacity(2048);
        let _ = writeln!(
            out,
            "# HELP governor_governance_paused Whether governance is currently paused (1 = paused, 0 = active).\n\
             # TYPE governor_governance_paused gauge\n\
             governor_governance_paused {paused}\n\
             # HELP governor_last_seq Highest committed ledger sequence number.\n\
             # TYPE governor_last_seq gauge\n\
             governor_last_seq {}\n\
             # HELP governor_last_checkpoint_id Highest committed checkpoint identifier.\n\
             # TYPE governor_last_checkpoint_id gauge\n\
             governor_last_checkpoint_id {}\n\
             # HELP governor_agents_total Total agents in the organization graph.\n\
             # TYPE governor_agents_total gauge\n\
             governor_agents_total {}\n\
             # HELP governor_pending_proposals Current number of open proposals.\n\
             # TYPE governor_pending_proposals gauge\n\
             governor_pending_proposals {}\n\
             # HELP governor_resolved_proposals Total resolved proposals in state.\n\
             # TYPE governor_resolved_proposals gauge\n\
             governor_resolved_proposals {}\n\
             # HELP governor_pending_effects Unacknowledged outbox effects awaiting completion.\n\
             # TYPE governor_pending_effects gauge\n\
             governor_pending_effects {}\n\
             # HELP governor_in_flight_dispatches Action effect dispatches currently executing.\n\
             # TYPE governor_in_flight_dispatches gauge\n\
             governor_in_flight_dispatches {in_flight_dispatches}\n\
             # HELP governor_active_sse_streams Active admin SSE stream connections.\n\
             # TYPE governor_active_sse_streams gauge\n\
             governor_active_sse_streams {active_sse_streams}\n\
             # HELP governor_commits_total Total events durably committed since startup.\n\
             # TYPE governor_commits_total counter\n\
             governor_commits_total {}\n\
             # HELP governor_commit_errors_total Total rejected or failed commit attempts since startup.\n\
             # TYPE governor_commit_errors_total counter\n\
             governor_commit_errors_total {}\n\
             # HELP governor_commit_duration_seconds_total Cumulative event commit pipeline duration in seconds.\n\
             # TYPE governor_commit_duration_seconds_total counter\n\
             governor_commit_duration_seconds_total {commit_duration_secs:.6}\n\
             # HELP governor_auth_success_total Total successful agent session handshakes.\n\
             # TYPE governor_auth_success_total counter\n\
             governor_auth_success_total {}\n\
             # HELP governor_auth_failures_total Total rejected agent authentication attempts.\n\
             # TYPE governor_auth_failures_total counter\n\
             governor_auth_failures_total {}\n\
             # HELP governor_mcp_requests_total Total authenticated agent MCP requests processed.\n\
             # TYPE governor_mcp_requests_total counter\n\
             governor_mcp_requests_total {}\n\
             # HELP governor_webhook_dispatches_succeeded_total Total action dispatches that succeeded.\n\
             # TYPE governor_webhook_dispatches_succeeded_total counter\n\
             governor_webhook_dispatches_succeeded_total {}\n\
             # HELP governor_webhook_dispatches_failed_total Total action dispatches that ended in permanent failure.\n\
             # TYPE governor_webhook_dispatches_failed_total counter\n\
             governor_webhook_dispatches_failed_total {}\n\
             # HELP governor_scheduler_ticks_total Total background scheduler ticks completed.\n\
             # TYPE governor_scheduler_ticks_total counter\n\
             governor_scheduler_ticks_total {}\n\
             # HELP governor_scheduler_tick_failures_total Total scheduler tick action failures.\n\
             # TYPE governor_scheduler_tick_failures_total counter\n\
             governor_scheduler_tick_failures_total {}",
            state.last_seq,
            state.last_checkpoint_id,
            state.org_graph.agents.len(),
            state.pending_proposals.len(),
            state.resolved_proposals_len(),
            state.pending_effects.len(),
            s.commits_total,
            s.commit_errors_total,
            s.auth_success_total,
            s.auth_failures_total,
            s.mcp_requests_total,
            s.webhook_dispatches_succeeded_total,
            s.webhook_dispatches_failed_total,
            s.scheduler_ticks_total,
            s.scheduler_tick_failures_total,
        );
        out
    }
}
