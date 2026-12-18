use super::*;

/// Maximum pending auth challenges held in memory to prevent unauthenticated memory DoS.
const MAX_PENDING_CHALLENGES: usize = 1024;
/// Bounded FIFO of concurrent pending challenges per agent (prevents unauthenticated
/// challenge-eviction DoS against legitimate in-flight handshakes).
const MAX_CHALLENGES_PER_AGENT: usize = 8;
/// Sliding window duration for unauthenticated `/auth/challenge` rate limiting.
const AUTH_CHALLENGE_RATE_WINDOW_SECS: i64 = 60;
/// Maximum `/auth/challenge` requests per `agent_id` within `AUTH_CHALLENGE_RATE_WINDOW_SECS`.
const MAX_CHALLENGES_PER_AGENT_WINDOW: usize = 32;
/// Maximum `/auth/challenge` requests per client IP within `AUTH_CHALLENGE_RATE_WINDOW_SECS`.
const MAX_CHALLENGES_PER_IP_WINDOW: usize = 128;
/// Cap on tracked rate-limit buckets to prevent unbounded memory growth.
const MAX_RATE_LIMIT_BUCKETS: usize = 4096;
/// Maximum byte length accepted for `agent_id` on unauthenticated auth endpoints.
pub const MAX_AUTH_AGENT_ID_LEN: usize = 256;
/// Maximum concurrent sessions kept per agent (oldest evicted first).
const MAX_SESSIONS_PER_AGENT: usize = 8;
/// Default authenticated MCP session lifetime in seconds (24 hours).
const SESSION_TTL_SECS: i64 = 86_400;

/// Outstanding session handshake challenge.
#[derive(Debug, Clone)]
struct PendingChallenge {
    agent_id: AgentId,
    client_ip: Option<String>,
    challenge: Hash,
    expires_at: i64,
    seq: u64,
}

/// Authenticated per-agent MCP session entry returned on handshake verification.
#[derive(Debug, Clone)]
pub struct AgentSession {
    /// Newly minted opaque bearer token (stored hashed inside the session table).
    pub session_token: String,
    /// Authenticated agent identifier bound to this session.
    pub agent_id: AgentId,
    /// Unix timestamp (seconds) when the session was issued.
    pub created_at: i64,
    /// Snapshot of the agent's verifying key at handshake time (used to detect key rotation).
    pub pubkey_snapshot: PublicKey,
}

/// Internal session record keyed by `BLAKE3(token)` so raw bearer tokens are neither
/// stored in nor looked up directly in `BTreeMap` nodes.
#[derive(Debug, Clone)]
struct StoredSession {
    agent_id: AgentId,
    created_at: i64,
    pubkey_snapshot: PublicKey,
    needs_rehandshake: bool,
}

fn session_token_digest(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

#[derive(Default)]
pub(super) struct SessionManager {
    challenges: BTreeMap<String, PendingChallenge>,
    challenge_seq: u64,
    /// Per-(client_ip, agent_id) challenge rate windows keyed by fixed-size BLAKE3 digest
    /// so one unauthenticated IP cannot lock out another IP or amplify memory via oversized IDs.
    agent_challenge_rates: BTreeMap<[u8; 32], VecDeque<i64>>,
    ip_challenge_rates: BTreeMap<String, VecDeque<i64>>,
    sessions: BTreeMap<[u8; 32], StoredSession>,
}

fn check_rate_bucket<K: Ord + Clone>(
    map: &mut BTreeMap<K, VecDeque<i64>>,
    key: K,
    now: i64,
    max_per_window: usize,
) -> bool {
    let cutoff = now.saturating_sub(AUTH_CHALLENGE_RATE_WINDOW_SECS);
    if map.len() >= MAX_RATE_LIMIT_BUCKETS && !map.contains_key(&key) {
        map.retain(|_, q| q.back().is_some_and(|&ts| ts > cutoff));
        if map.len() >= MAX_RATE_LIMIT_BUCKETS {
            // Evict the bucket with the oldest last-activity timestamp rather than the
            // lexicographically smallest key.
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, q)| q.back().copied().unwrap_or(i64::MIN))
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
    }
    let queue = map.entry(key).or_default();
    while queue.front().is_some_and(|&ts| ts <= cutoff) {
        queue.pop_front();
    }
    if queue.len() >= max_per_window {
        return false;
    }
    queue.push_back(now);
    true
}

fn challenge_rate_bucket_key(ip_scope: &str, agent_id: &AgentId) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"governor.auth_challenge_rate.v1\0");
    hasher.update(&(ip_scope.len() as u64).to_le_bytes());
    hasher.update(ip_scope.as_bytes());
    hasher.update(&(agent_id.as_str().len() as u64).to_le_bytes());
    hasher.update(agent_id.as_str().as_bytes());
    *hasher.finalize().as_bytes()
}

impl SessionManager {
    fn check_challenge_rate_limit(
        &mut self,
        agent_id: &AgentId,
        client_ip: Option<&str>,
        now: i64,
    ) -> McpResult<()> {
        if let Some(ip) = client_ip
            && !check_rate_bucket(
                &mut self.ip_challenge_rates,
                ip.to_owned(),
                now,
                MAX_CHALLENGES_PER_IP_WINDOW,
            )
        {
            return Err(McpError::RateLimited(
                "too many auth challenge requests from client IP; retry later".into(),
            ));
        }
        let ip_scope = client_ip.unwrap_or("");
        let bucket_key = challenge_rate_bucket_key(ip_scope, agent_id);
        if !check_rate_bucket(
            &mut self.agent_challenge_rates,
            bucket_key,
            now,
            MAX_CHALLENGES_PER_AGENT_WINDOW,
        ) {
            return Err(McpError::RateLimited(
                "too many auth challenge requests for agent; retry later".into(),
            ));
        }
        Ok(())
    }

    fn issue_challenge(
        &mut self,
        agent_id: AgentId,
        client_ip: Option<&str>,
        store_challenge: bool,
        now: i64,
    ) -> McpResult<(String, Hash, i64)> {
        let challenge_id = hex::encode(random_bytes::<16>()?);
        let challenge = random_bytes::<32>()?;
        let expires_at = now.saturating_add(120);

        if !store_challenge {
            return Ok((challenge_id, challenge, expires_at));
        }

        self.challenges.retain(|_, c| c.expires_at > now);

        let ip_owned = client_ip.map(ToOwned::to_owned);
        // Enforce a bounded FIFO per `(client_ip, agent_id)` so one unauthenticated IP
        // cannot evict another IP's in-flight challenge for the same `agent_id`.
        while self
            .challenges
            .values()
            .filter(|c| c.agent_id == agent_id && c.client_ip == ip_owned)
            .count()
            >= MAX_CHALLENGES_PER_AGENT
        {
            let Some(oldest_key) = self
                .challenges
                .iter()
                .filter(|(_, c)| c.agent_id == agent_id && c.client_ip == ip_owned)
                .min_by_key(|(_, c)| c.seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.challenges.remove(&oldest_key);
        }

        if self.challenges.len() >= MAX_PENDING_CHALLENGES
            && let Some(oldest_key) = self
                .challenges
                .iter()
                .min_by_key(|(_, c)| c.seq)
                .map(|(k, _)| k.clone())
        {
            self.challenges.remove(&oldest_key);
        }

        self.challenge_seq = self.challenge_seq.wrapping_add(1);
        let seq = self.challenge_seq;
        self.challenges.insert(
            challenge_id.clone(),
            PendingChallenge {
                agent_id,
                client_ip: ip_owned,
                challenge,
                expires_at,
                seq,
            },
        );
        Ok((challenge_id, challenge, expires_at))
    }

    fn take_pending_challenge(
        &mut self,
        agent_id: &AgentId,
        challenge_id: &str,
        now: i64,
    ) -> McpResult<PendingChallenge> {
        let pending = self
            .challenges
            .remove(challenge_id)
            .ok_or_else(|| McpError::Auth("authentication failed".into()))?;
        if pending.expires_at < now || &pending.agent_id != agent_id {
            return Err(McpError::Auth("authentication failed".into()));
        }
        Ok(pending)
    }

    fn create_verified_session(
        &mut self,
        agent_id: &AgentId,
        pubkey_snapshot: PublicKey,
        now: i64,
    ) -> McpResult<AgentSession> {
        // Prune expired sessions and stale pre-rotation sessions for this agent.
        self.sessions.retain(|_, s| {
            now.saturating_sub(s.created_at) <= SESSION_TTL_SECS
                && !(&s.agent_id == agent_id && s.needs_rehandshake)
        });
        // Enforce bounded concurrent sessions per agent.
        while self
            .sessions
            .values()
            .filter(|s| &s.agent_id == agent_id)
            .count()
            >= MAX_SESSIONS_PER_AGENT
        {
            let Some(oldest_tok) = self
                .sessions
                .iter()
                .filter(|(_, s)| &s.agent_id == agent_id)
                .min_by_key(|(_, s)| s.created_at)
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.sessions.remove(&oldest_tok);
        }

        let session_token = hex::encode(random_bytes::<32>()?);
        let token_key = session_token_digest(&session_token);
        let stored = StoredSession {
            agent_id: agent_id.clone(),
            created_at: now,
            pubkey_snapshot: pubkey_snapshot.clone(),
            needs_rehandshake: false,
        };
        self.sessions.insert(token_key, stored);
        Ok(AgentSession {
            session_token,
            agent_id: agent_id.clone(),
            created_at: now,
            pubkey_snapshot,
        })
    }

    fn validate_session(&self, state: &State, token: &str, now: i64) -> McpResult<AgentId> {
        let token_key = session_token_digest(token);
        let session = self
            .sessions
            .get(&token_key)
            .ok_or_else(|| McpError::Auth("invalid or terminated MCP session token".into()))?;
        if now.saturating_sub(session.created_at) > SESSION_TTL_SECS {
            return Err(McpError::Auth(
                "MCP session expired; re-authenticate".into(),
            ));
        }
        let agent = state
            .org_graph
            .agents
            .get(&session.agent_id)
            .ok_or_else(|| McpError::Forbidden("agent no longer exists".into()))?;
        if agent.status.is_expelled() {
            return Err(McpError::Expelled(format!(
                "agent `{}` is permanently expelled",
                session.agent_id
            )));
        }
        if session.needs_rehandshake || agent.pubkey != session.pubkey_snapshot {
            return Err(McpError::RehandshakeRequired(
                "agent key rotated; session re-handshake required".into(),
            ));
        }
        Ok(session.agent_id.clone())
    }

    pub(super) fn revoke_agent_sessions(&mut self, agent_id: &AgentId) -> usize {
        let before = self.sessions.len();
        self.sessions.retain(|_, s| &s.agent_id != agent_id);
        self.challenges.retain(|_, c| &c.agent_id != agent_id);
        before - self.sessions.len()
    }

    pub(super) fn force_rehandshake_agent(&mut self, agent_id: &AgentId) -> usize {
        let mut count = 0;
        for session in self.sessions.values_mut() {
            if &session.agent_id == agent_id && !session.needs_rehandshake {
                session.needs_rehandshake = true;
                count += 1;
            }
        }
        count
    }

    fn active_session_count(&self, agent_id: &AgentId) -> usize {
        self.sessions
            .values()
            .filter(|s| &s.agent_id == agent_id && !s.needs_rehandshake)
            .count()
    }
}

impl GovernorRuntime {
    /// Count active (non-rehandshake-flagged) MCP sessions currently open for `agent_id`.
    pub fn active_session_count(&self, agent_id: &AgentId) -> usize {
        self.sessions.read().unwrap().active_session_count(agent_id)
    }

    // -----------------------------------------------------------------------
    // Authenticated Per-Agent Session Handshake
    // -----------------------------------------------------------------------

    /// Issue a 32-byte auth challenge for `agent_id` without a client IP scope.
    pub fn issue_auth_challenge(
        &self,
        agent_id: AgentId,
        now: i64,
    ) -> McpResult<(String, Hash, i64)> {
        self.issue_auth_challenge_with_ip(agent_id, None, now)
    }

    /// Issue a rate-limited 32-byte auth challenge for `agent_id`, returning a uniform response
    /// even for unknown/expelled agents to prevent unauthenticated enumeration.
    pub fn issue_auth_challenge_with_ip(
        &self,
        agent_id: AgentId,
        client_ip: Option<&str>,
        now: i64,
    ) -> McpResult<(String, Hash, i64)> {
        if agent_id.as_str().is_empty() || agent_id.as_str().len() > MAX_AUTH_AGENT_ID_LEN {
            return Err(McpError::Protocol(format!(
                "agent_id must be 1..={MAX_AUTH_AGENT_ID_LEN} bytes"
            )));
        }
        let st = self.state_snapshot();
        // Return uniform challenge responses regardless of whether `agent_id` is unknown,
        // active, suspended, or expelled to prevent unauthenticated agent enumeration.
        // Unknown agent IDs are NOT stored in `challenges` so they cannot consume capacity.
        let is_known_agent = st.org_graph.agents.contains_key(&agent_id);
        let mut sessions = self.sessions.write().unwrap();
        sessions.check_challenge_rate_limit(&agent_id, client_ip, now)?;
        sessions.issue_challenge(agent_id, client_ip, is_known_agent, now)
    }

    /// Returns `true` if `challenge_id` currently exists in the pending challenge map.
    pub fn has_pending_challenge(&self, challenge_id: &str) -> bool {
        self.sessions
            .read()
            .unwrap()
            .challenges
            .contains_key(challenge_id)
    }

    /// Consume `challenge_id`, verify `signature` off the async executor against the agent's live
    /// verifying key, and issue a session token with `(last_nonce, agent_checkpoint)`.
    pub async fn verify_auth_challenge(
        &self,
        agent_id: &AgentId,
        challenge_id: &str,
        signature: &[u8],
        now: i64,
    ) -> McpResult<(AgentSession, u64, AgentCheckpointHeader)> {
        let res = self
            .verify_auth_challenge_inner(agent_id, challenge_id, signature, now)
            .await;
        match &res {
            Ok(_) => self.metrics.record_auth_ok(),
            Err(_) => self.metrics.record_auth_err(),
        }
        res
    }

    async fn verify_auth_challenge_inner(
        &self,
        agent_id: &AgentId,
        challenge_id: &str,
        signature: &[u8],
        now: i64,
    ) -> McpResult<(AgentSession, u64, AgentCheckpointHeader)> {
        // 1. Pop the pending challenge under a brief write lock and release immediately.
        let pending = {
            let mut sessions = self.sessions.write().unwrap();
            sessions.take_pending_challenge(agent_id, challenge_id, now)?
        };

        // 2. Snapshot agent key without holding `self.sessions`.
        let st = self.state_snapshot();
        let agent = st
            .org_graph
            .agents
            .get(agent_id)
            .ok_or_else(|| McpError::Auth("authentication failed".into()))?;
        let pubkey = agent.pubkey.clone();
        let was_expelled = agent.status.is_expelled();

        // 3. Execute CPU-intensive PQC/ECDSA signature verification on a blocking worker thread
        //    with ZERO locks held, preventing authenticated `/mcp` reader starvation.
        let engine = Arc::clone(&self.engine);
        let aid_owned = agent_id.clone();
        let sig_owned = signature.to_vec();
        let pubkey_verify = pubkey.clone();
        let challenge = pending.challenge;
        let verify_res = tokio::task::spawn_blocking(move || {
            verify_session_auth_with_engine(
                &engine,
                &aid_owned,
                challenge,
                &sig_owned,
                &pubkey_verify,
            )
        })
        .await
        .map_err(|_| McpError::Auth("authentication failed".into()))?;
        if verify_res.is_err() {
            // Return uniform error message matching unknown/expired/mismatch challenge paths so
            // `/auth/verify` cannot be used as an unauthenticated agent enumeration oracle.
            return Err(McpError::Auth("authentication failed".into()));
        }

        // 4. Only disclose expulsion AFTER cryptographic proof of key possession.
        if was_expelled {
            return Err(McpError::Expelled(format!(
                "agent `{agent_id}` is permanently expelled"
            )));
        }

        // 5. Re-check live state for concurrent expel/rotation WHILE holding `self.sessions.write()`
        //    so a concurrent `Expel` / `RotateAgentKey` cannot race and leave an orphaned session.
        let (session, last_nonce) = {
            let mut sessions = self.sessions.write().unwrap();
            let st_after = self.state_snapshot();
            let agent_after = st_after
                .org_graph
                .agents
                .get(agent_id)
                .ok_or_else(|| McpError::Auth("authentication failed".into()))?;
            if agent_after.status.is_expelled() {
                return Err(McpError::Expelled(format!(
                    "agent `{agent_id}` is permanently expelled"
                )));
            }
            if agent_after.pubkey != pubkey {
                return Err(McpError::RehandshakeRequired(
                    "agent key rotated during handshake; retry authentication".into(),
                ));
            }
            let session = sessions.create_verified_session(agent_id, pubkey, now)?;
            let last_nonce = st_after.last_nonce(&EventAuthor::Agent(agent_id.clone()));
            (session, last_nonce)
        };
        let cp = self.agent_checkpoint_header();
        Ok((session, last_nonce, cp))
    }

    /// Validate an opaque session bearer `token` against TTL, expulsion, and key-rotation state,
    /// returning the bound [`AgentId`].
    pub fn authenticate_session(&self, token: &str) -> McpResult<AgentId> {
        let st = self.state_snapshot();
        self.sessions
            .read()
            .unwrap()
            .validate_session(&st, token, unix_now_secs())
    }

    /// Look up the [`AgentId`] associated with `token` without re-validating TTL or key rotation.
    pub fn session_agent_id(&self, token: &str) -> Option<AgentId> {
        let key = session_token_digest(token);
        self.sessions
            .read()
            .unwrap()
            .sessions
            .get(&key)
            .map(|s| s.agent_id.clone())
    }
}
