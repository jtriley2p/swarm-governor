//! Persistent append-only SQLite WAL event store, audit alert/CRL persistence,
//! crash-recovery replay, and full linear hash-chain verification (`governor verify`).

use std::path::Path;
use std::sync::Mutex;

use governor_core::payloads::{JurorReplacedPayload, ProposalExpiredPayload, VotePayload};
use governor_core::{
    Event, EventKind, GovernorEngine, Hash, ProposalId, State, event_hash, from_cbor,
    to_canonical_cbor,
};
use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OpenFlags, params, params_from_iter};
use serde::{Deserialize, Serialize};

use crate::error::{McpError, McpResult};
use crate::keys::RevocationReceipt;

/// Extract the associated `ProposalId` for ledger events that create or reference a proposal.
pub fn extract_event_proposal_id(event: &Event) -> Option<ProposalId> {
    match event.command.kind {
        EventKind::Proposal => Some(ProposalId::from_seq(event.seq)),
        EventKind::Vote => from_cbor::<VotePayload>(event.command.payload.as_slice())
            .ok()
            .map(|p| p.proposal_id),
        EventKind::ProposalExpired => {
            from_cbor::<ProposalExpiredPayload>(event.command.payload.as_slice())
                .ok()
                .map(|p| p.proposal_id)
        }
        EventKind::JurorReplaced => {
            from_cbor::<JurorReplacedPayload>(event.command.payload.as_slice())
                .ok()
                .map(|p| p.proposal_id)
        }
        _ => None,
    }
}

/// Filter & pagination parameters for `EventStore::query_events`.
#[derive(Debug, Clone, Default)]
pub struct EventQuery {
    pub from_seq: Option<u64>,
    pub to_seq: Option<u64>,
    pub kind: Option<String>,
    pub author: Option<String>,
    pub proposal_id: Option<String>,
    pub limit: usize,
    pub descending: bool,
}

/// Single page of filtered ledger events with total count and pagination flag.
#[derive(Debug, Clone)]
pub struct EventQueryResult {
    pub events: Vec<(Event, Hash)>,
    pub total_ledger_events: usize,
    pub has_more: bool,
}

/// Persisted operational alert raised for human operators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredHumanAlert {
    pub id: i64,
    pub code: String,
    pub message: String,
    pub proposal_id: Option<ProposalId>,
    pub seq: u64,
    pub created_at: i64,
}

/// Summary produced by full linear hash-chain verification (`governor verify`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub verified: bool,
    pub event_count: usize,
    pub last_seq: u64,
    pub head_hash_hex: String,
    pub state_root_hash_hex: String,
    pub last_checkpoint_id: u64,
    pub agent_count: usize,
    pub proposal_count: usize,
    pub pending_effects_count: usize,
}

/// Thread-safe persistent SQLite WAL append-only ledger.
pub struct EventStore {
    conn: Mutex<Connection>,
}

impl EventStore {
    /// Open or create a persistent SQLite WAL ledger at `path`.
    pub fn open(path: impl AsRef<Path>) -> McpResult<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        Self::init_connection(conn)
    }

    /// Open an in-memory SQLite ledger (for fast tests).
    pub fn open_in_memory() -> McpResult<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init_connection(conn)
    }

    fn init_connection(conn: Connection) -> McpResult<Self> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS events (
                seq         INTEGER PRIMARY KEY,
                event_hash  BLOB    NOT NULL,
                prev_hash   BLOB    NOT NULL,
                timestamp   INTEGER NOT NULL,
                kind        TEXT    NOT NULL,
                author      TEXT    NOT NULL,
                cbor        BLOB    NOT NULL
            );

            CREATE TABLE IF NOT EXISTS human_alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                code        TEXT    NOT NULL,
                message     TEXT    NOT NULL,
                proposal_id TEXT,
                seq         INTEGER NOT NULL,
                created_at  INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS revocation_receipts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id    TEXT    NOT NULL,
                revoked_seq INTEGER NOT NULL,
                timestamp   INTEGER NOT NULL,
                json        TEXT    NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind, seq);
            CREATE INDEX IF NOT EXISTS idx_events_author ON events(author, seq);
            CREATE INDEX IF NOT EXISTS idx_alerts_seq ON human_alerts(seq);
            CREATE INDEX IF NOT EXISTS idx_revocations_seq ON revocation_receipts(revoked_seq);
            ",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Durably append a sequenced `Event` into the append-only ledger.
    ///
    /// Fails if `event.seq` already exists or does not match `prev_count` (append-only enforcement).
    pub fn append_event(&self, event: &Event) -> McpResult<Hash> {
        let cbor = to_canonical_cbor(event)?;
        let ev_hash = event_hash(event)?;
        let kind_str = serde_json::to_string(&event.command.kind)?;
        let author_str = event.command.author.to_string();

        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        let expected_seq: u64 = tx.query_row(
            "SELECT COALESCE(MAX(seq) + 1, 0) FROM events",
            [],
            |row| row.get::<_, i64>(0),
        )? as u64;

        if event.seq != expected_seq {
            return Err(McpError::Storage(format!(
                "append-only sequence mismatch: ledger expects seq {expected_seq}, got {}",
                event.seq
            )));
        }

        tx.execute(
            "INSERT INTO events (seq, event_hash, prev_hash, timestamp, kind, author, cbor)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                event.seq as i64,
                ev_hash.as_slice(),
                event.prev_hash.as_slice(),
                event.timestamp,
                kind_str.trim_matches('"'),
                author_str,
                cbor,
            ],
        )?;

        tx.commit()?;
        Ok(ev_hash)
    }

    /// Load all persisted events in strict ascending `seq` order.
    pub fn load_all_events(&self) -> McpResult<Vec<Event>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT cbor FROM events ORDER BY seq ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        let mut events = Vec::new();
        for row in rows {
            let bytes = row?;
            let ev: Event = from_cbor(&bytes)?;
            events.push(ev);
        }
        Ok(events)
    }

    /// Number of events currently persisted in the ledger.
    pub fn event_count(&self) -> McpResult<usize> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        Ok(count as usize)
    }

    /// Load up to `limit` persisted events strictly after `after_seq` in ascending `seq` order
    /// (used for SSE `Last-Event-ID` / `?after_seq=` catch-up).
    pub fn load_events_after(&self, after_seq: u64, limit: usize) -> McpResult<Vec<(Event, Hash)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT event_hash, cbor FROM events WHERE seq > ?1 ORDER BY seq ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_seq as i64, limit as i64], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (hash_vec, cbor) = row?;
            let ev: Event = from_cbor(&cbor)?;
            let ev_hash: Hash = hash_vec
                .try_into()
                .map_err(|_| McpError::Storage("corrupt event_hash length in ledger".into()))?;
            out.push((ev, ev_hash));
        }
        Ok(out)
    }

    /// Load up to `limit` most recent events matching a specific `kind` (newest first).
    pub fn load_recent_events_by_kind(&self, kind: &str, limit: usize) -> McpResult<Vec<Event>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT cbor FROM events WHERE kind = ?1 ORDER BY seq DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![kind, limit as i64], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row?;
            out.push(from_cbor(&bytes)?);
        }
        Ok(out)
    }

    /// Load all events matching a specific `kind` in ascending `seq` order (indexed on `idx_events_kind`).
    pub fn load_events_by_kind_asc(&self, kind: &str) -> McpResult<Vec<Event>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT cbor FROM events WHERE kind = ?1 ORDER BY seq ASC")?;
        let rows = stmt.query_map(params![kind], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row?;
            out.push(from_cbor(&bytes)?);
        }
        Ok(out)
    }

    /// Server-side filtered, paginated ledger query for `GET /admin/events`.
    pub fn query_events(&self, query: &EventQuery) -> McpResult<EventQueryResult> {
        let limit = query.limit.clamp(1, 1000);
        let conn = self.conn.lock().unwrap();
        let total_ledger_events: usize =
            conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get::<_, i64>(0))? as usize;

        let mut clauses: Vec<String> = Vec::new();
        let mut sql_params: Vec<SqlValue> = Vec::new();

        // If filtering by `proposal_id` of the form `prop-<N>`, no event prior to seq N can reference it.
        let inferred_min_seq = query
            .proposal_id
            .as_deref()
            .and_then(|pid| pid.trim().strip_prefix("prop-"))
            .and_then(|s| s.parse::<u64>().ok());
        let effective_from_seq = match (query.from_seq, inferred_min_seq) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        if let Some(from_seq) = effective_from_seq {
            sql_params.push(SqlValue::Integer(from_seq as i64));
            clauses.push(format!("seq >= ?{}", sql_params.len()));
        }
        if let Some(to_seq) = query.to_seq {
            sql_params.push(SqlValue::Integer(to_seq as i64));
            clauses.push(format!("seq <= ?{}", sql_params.len()));
        }
        if let Some(ref kind) = query.kind
            && !kind.trim().is_empty()
        {
            sql_params.push(SqlValue::Text(kind.trim().to_ascii_lowercase()));
            clauses.push(format!("kind = ?{}", sql_params.len()));
        }
        if let Some(ref author) = query.author
            && !author.trim().is_empty()
        {
            let escaped = author
                .trim()
                .to_ascii_lowercase()
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            sql_params.push(SqlValue::Text(format!("%{escaped}%")));
            clauses.push(format!("LOWER(author) LIKE ?{} ESCAPE '\\'", sql_params.len()));
        }

        // When filtering by `proposal_id`, restrict SQL scan to proposal-bearing event kinds
        // unless the caller already filtered by a specific `kind`.
        let prop_filter = query
            .proposal_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if prop_filter.is_some() && query.kind.as_deref().map(str::trim).unwrap_or("").is_empty() {
            clauses.push(
                "kind IN ('proposal', 'vote', 'proposal_expired', 'juror_replaced')".to_owned(),
            );
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let order_sql = if query.descending { "DESC" } else { "ASC" };

        // If there's no payload-level `proposal_id` filter, apply LIMIT directly in SQL (`limit + 1`
        // to detect `has_more` with zero extra COUNT query).
        let sql = if prop_filter.is_none() {
            sql_params.push(SqlValue::Integer((limit + 1) as i64));
            format!(
                "SELECT event_hash, cbor FROM events {where_sql} ORDER BY seq {order_sql} LIMIT ?{}",
                sql_params.len()
            )
        } else {
            format!("SELECT event_hash, cbor FROM events {where_sql} ORDER BY seq {order_sql}")
        };

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(sql_params.iter()), |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;

        let mut events = Vec::with_capacity(limit.min(256));
        let mut has_more = false;
        for row in rows {
            let (hash_vec, cbor) = row?;
            let ev: Event = from_cbor(&cbor)?;
            if let Some(target_pid) = prop_filter {
                let matched = extract_event_proposal_id(&ev)
                    .is_some_and(|pid| pid.as_str() == target_pid);
                if !matched {
                    continue;
                }
            }
            if events.len() >= limit {
                has_more = true;
                break;
            }
            let ev_hash: Hash = hash_vec
                .try_into()
                .map_err(|_| McpError::Storage("corrupt event_hash length in ledger".into()))?;
            events.push((ev, ev_hash));
        }

        Ok(EventQueryResult {
            events,
            total_ledger_events,
            has_more,
        })
    }

    /// Crash-recovery replay: loads every persisted event from Genesis #0 and replays them
    /// through [`GovernorEngine::verify_event_chain`], verifying plugin manifest compatibility,
    /// every `prev_hash`, PQC signature, and governance invariant.
    pub fn replay_state(&self, engine: &GovernorEngine) -> McpResult<(State, Vec<Event>)> {
        let events = self.load_all_events()?;
        if events.is_empty() {
            return Ok((State::uninitialized(), events));
        }
        let state = engine.verify_event_chain(&events)?;
        Ok((state, events))
    }

    /// Record a human operational alert.
    pub fn record_alert(
        &self,
        code: &str,
        message: &str,
        proposal_id: Option<&ProposalId>,
        seq: u64,
        created_at: i64,
    ) -> McpResult<i64> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO human_alerts (code, message, proposal_id, seq, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                code,
                message,
                proposal_id.map(ProposalId::as_str),
                seq as i64,
                created_at
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// List recent human alerts (newest first).
    pub fn list_alerts(&self, limit: usize) -> McpResult<Vec<StoredHumanAlert>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, code, message, proposal_id, seq, created_at
             FROM human_alerts
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let pid: Option<String> = row.get(3)?;
            Ok(StoredHumanAlert {
                id: row.get(0)?,
                code: row.get(1)?,
                message: row.get(2)?,
                proposal_id: pid.map(ProposalId::new),
                seq: row.get::<_, i64>(4)? as u64,
                created_at: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// List human alerts strictly after ledger sequence `after_seq` (oldest first, for SSE catch-up).
    pub fn list_alerts_after_seq(&self, after_seq: u64, limit: usize) -> McpResult<Vec<StoredHumanAlert>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, code, message, proposal_id, seq, created_at
             FROM human_alerts
             WHERE seq > ?1
             ORDER BY seq ASC, id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_seq as i64, limit as i64], |row| {
            let pid: Option<String> = row.get(3)?;
            Ok(StoredHumanAlert {
                id: row.get(0)?,
                code: row.get(1)?,
                message: row.get(2)?,
                proposal_id: pid.map(ProposalId::new),
                seq: row.get::<_, i64>(4)? as u64,
                created_at: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Persist a server-signed `RevocationReceipt` / CRL entry on `Expel`.
    pub fn record_revocation_receipt(&self, receipt: &RevocationReceipt) -> McpResult<()> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(receipt)?;
        conn.execute(
            "INSERT INTO revocation_receipts (agent_id, revoked_seq, timestamp, json)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                receipt.agent_id.as_str(),
                receipt.revoked_seq as i64,
                receipt.timestamp,
                json,
            ],
        )?;
        Ok(())
    }

    /// List all persisted revocation receipts / CRL entries.
    pub fn list_revocation_receipts(&self) -> McpResult<Vec<RevocationReceipt>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT json FROM revocation_receipts ORDER BY id ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    /// List revocation receipts strictly after ledger sequence `after_seq` (for SSE catch-up).
    pub fn list_revocations_after_seq(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> McpResult<Vec<RevocationReceipt>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT json FROM revocation_receipts
             WHERE revoked_seq > ?1
             ORDER BY revoked_seq ASC, id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_seq as i64, limit as i64], |row| {
            row.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    /// Full linear hash-chain + plugin manifest + PQC signature + state-root verification (`governor verify`).
    pub fn verify_ledger(&self, engine: &GovernorEngine) -> McpResult<VerificationReport> {
        let events = self.load_all_events()?;
        let state = engine.verify_event_chain(&events)?;
        let state_root = state.state_root_hash()?;
        Ok(VerificationReport {
            verified: true,
            event_count: events.len(),
            last_seq: state.last_seq,
            head_hash_hex: hex::encode(state.head_hash.0),
            state_root_hash_hex: hex::encode(state_root),
            last_checkpoint_id: state.last_checkpoint_id,
            agent_count: state.org_graph.agents.len(),
            proposal_count: state.proposal_count(),
            pending_effects_count: state.pending_effects.len(),
        })
    }
}
