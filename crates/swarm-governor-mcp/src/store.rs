//! Persistent append-only SQLite WAL ledger ([`EventStore`]), audit tables, and offline verification.
//!
//! Stores canonical CBOR events in `events` alongside atomic side tables (`human_alerts`,
//! `revocation_receipts`, and `staged_outcomes` for crash-safe action dispatch), supports
//! read-only inspection via [`EventStore::open_read_only`], filtered pagination via
//! [`EventStore::query_events`], and full chain/column/signature auditing via
//! [`EventStore::verify_ledger`].

use std::path::Path;
use std::sync::Mutex;

use rusqlite::types::Value as SqlValue;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, TransactionBehavior, params, params_from_iter,
};
use serde::{Deserialize, Serialize};
use swarm_governor_core::CommandId;
use swarm_governor_core::payloads::{
    ActionOutcomePayload, JurorReplacedPayload, ProposalExpiredPayload, VotePayload,
};
use swarm_governor_core::{
    AgentId, Event, EventKind, GovernorEngine, Hash, ProposalId, State, ZERO_HASH, event_hash,
    from_cbor, to_canonical_cbor,
};

use crate::error::{McpError, McpResult};
use crate::keys::RevocationReceipt;

fn u64_to_sql_i64(val: u64, field: &str) -> McpResult<i64> {
    i64::try_from(val).map_err(|_| {
        McpError::Protocol(format!("integer `{field}` ({val}) exceeds SQLite i64::MAX"))
    })
}

fn usize_to_sql_i64(val: usize, field: &str) -> McpResult<i64> {
    i64::try_from(val).map_err(|_| {
        McpError::Protocol(format!("integer `{field}` ({val}) exceeds SQLite i64::MAX"))
    })
}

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
    /// Optional inclusive lower bound on `events.seq`.
    pub from_seq: Option<u64>,
    /// Optional inclusive upper bound on `events.seq`.
    pub to_seq: Option<u64>,
    /// Optional exact `EventKind` snake_case filter.
    pub kind: Option<String>,
    /// Optional case-insensitive substring match against `events.author` (ignored if `author_exact` is set).
    pub author: Option<String>,
    /// Exact SQL `author = ?` match (uses `idx_events_author` and avoids substring collisions).
    pub author_exact: Option<String>,
    /// Optional exact `ProposalId` filter (uses `idx_events_proposal_id` when available).
    pub proposal_id: Option<String>,
    /// Page size (clamped to `1..=1000`).
    pub limit: usize,
    /// When `true`, orders results newest-first (`seq DESC`); otherwise ascending (`seq ASC`).
    pub descending: bool,
}

/// Single page of filtered ledger events with total count and pagination flag.
#[derive(Debug, Clone)]
pub struct EventQueryResult {
    /// Matched `(Event, event_hash)` pairs for this page.
    pub events: Vec<(Event, Hash)>,
    /// Total number of events currently persisted in `events`.
    pub total_ledger_events: usize,
    /// `true` if additional matching events exist beyond this page.
    pub has_more: bool,
}

/// Input record for inserting a `human_alerts` row atomically alongside a committed ledger event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewHumanAlert {
    /// Machine-readable alert code.
    pub code: String,
    /// Human-readable alert message.
    pub message: String,
    /// Related proposal ID, if any.
    pub proposal_id: Option<ProposalId>,
    /// Associated ledger sequence number.
    pub seq: u64,
    /// Unix timestamp (seconds) when the alert was raised.
    pub created_at: i64,
}

/// Persisted operational alert raised for human operators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredHumanAlert {
    /// Auto-incrementing SQLite row ID (used for SSE alert cursoring).
    pub id: i64,
    /// Machine-readable alert code.
    pub code: String,
    /// Human-readable alert message.
    pub message: String,
    /// Related proposal ID, if any.
    pub proposal_id: Option<ProposalId>,
    /// Associated ledger sequence number.
    pub seq: u64,
    /// Unix timestamp (seconds) when the alert was raised.
    pub created_at: i64,
}

/// Summary produced by full linear hash-chain verification (`governor verify`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    /// Always `true` when [`EventStore::verify_ledger`] returns `Ok`.
    pub verified: bool,
    /// Total number of verified events from Genesis `#0`.
    pub event_count: usize,
    /// Sequence number of the verified chain tip.
    pub last_seq: u64,
    /// Hex-encoded `event_hash` of the chain tip.
    pub head_hash_hex: String,
    /// Hex-encoded deterministic [`State::state_root_hash`] at the chain tip.
    pub state_root_hash_hex: String,
    /// Highest committed checkpoint ID in the verified ledger.
    pub last_checkpoint_id: u64,
    /// Number of agents in `OrgGraph` after replay.
    pub agent_count: usize,
    /// Total proposals (pending + archived) after replay.
    pub proposal_count: usize,
    /// Unacknowledged outbox effects remaining after replay.
    pub pending_effects_count: usize,
}

/// Current SQLite ledger schema version tracked via `PRAGMA user_version`.
pub const LEDGER_SCHEMA_VERSION: u32 = 2;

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
            let existed = parent.exists();
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            if !existed {
                use std::os::unix::fs::PermissionsExt;
                if let Err(e) =
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                {
                    tracing::warn!(path = %parent.display(), error = %e, "failed setting 0700 on ledger parent directory");
                }
            }
        }
        #[cfg(unix)]
        if !path.exists() {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path);
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
                tracing::warn!(path = %path.display(), error = %e, "failed setting 0600 on ledger database");
            }
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = path.as_os_str().to_os_string();
                sidecar.push(suffix);
                let sidecar_path = Path::new(&sidecar);
                if sidecar_path.exists()
                    && let Err(e) = std::fs::set_permissions(
                        sidecar_path,
                        std::fs::Permissions::from_mode(0o600),
                    )
                {
                    tracing::warn!(path = %sidecar_path.display(), error = %e, "failed setting 0600 on SQLite sidecar");
                }
            }
        }
        Self::init_connection(conn)
    }

    /// Open an existing SQLite ledger strictly in read-only mode (never creates a new file or
    /// acquires write locks — safe for `governor verify` against a live server or typo paths).
    pub fn open_read_only(path: impl AsRef<Path>) -> McpResult<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(McpError::Storage(format!(
                "ledger database does not exist at {}",
                path.display()
            )));
        }
        // Restrict the ledger itself. Connection-wide query_only would also prevent
        // VACUUM INTO from writing a separate snapshot for governor backup.
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Open an in-memory SQLite ledger (for fast tests).
    pub fn open_in_memory() -> McpResult<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init_connection(conn)
    }

    fn has_proposal_id_column(conn: &Connection) -> McpResult<bool> {
        let mut stmt = conn.prepare("PRAGMA table_info(events)")?;
        let names = stmt.query_map([], |row| row.get::<_, String>(1))?;
        for n in names {
            if n? == "proposal_id" {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn init_connection(mut conn: Connection) -> McpResult<Self> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS staged_outcomes (
                command_id BLOB PRIMARY KEY NOT NULL,
                payload BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                seq         INTEGER PRIMARY KEY,
                event_hash  BLOB    NOT NULL,
                prev_hash   BLOB    NOT NULL,
                timestamp   INTEGER NOT NULL,
                kind        TEXT    NOT NULL,
                author      TEXT    NOT NULL,
                proposal_id TEXT,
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

        // Atomic online migration for pre-existing ledgers created before `events.proposal_id` existed.
        {
            let current_version: u32 =
                conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            if current_version > LEDGER_SCHEMA_VERSION {
                return Err(McpError::Storage(format!(
                    "ledger schema version {current_version} is newer than supported version {LEDGER_SCHEMA_VERSION}; upgrade governor before opening"
                )));
            }
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if !Self::has_proposal_id_column(&tx)? {
                tx.execute_batch("ALTER TABLE events ADD COLUMN proposal_id TEXT;")?;
                let rows: Vec<(i64, Vec<u8>)> = {
                    let mut stmt = tx.prepare(
                        "SELECT seq, cbor FROM events
                         WHERE kind IN ('proposal', 'vote', 'proposal_expired', 'juror_replaced')",
                    )?;
                    let mapped = stmt.query_map([], |row| {
                        Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
                    })?;
                    let mut out = Vec::new();
                    for r in mapped {
                        out.push(r?);
                    }
                    out
                };
                for (seq, cbor) in rows {
                    let ev: Event = from_cbor(&cbor).map_err(|e| {
                        McpError::Storage(format!(
                            "corrupt CBOR event at seq {seq} during proposal_id migration: {e}"
                        ))
                    })?;
                    if let Some(pid) = extract_event_proposal_id(&ev) {
                        tx.execute(
                            "UPDATE events SET proposal_id = ?1 WHERE seq = ?2",
                            params![pid.as_str(), seq],
                        )?;
                    }
                }
            }
            tx.execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_events_proposal_id ON events(proposal_id, seq);",
            )?;
            tx.execute_batch(&format!("PRAGMA user_version = {LEDGER_SCHEMA_VERSION};"))?;
            tx.commit()?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Durably append a sequenced `Event` into the append-only ledger.
    ///
    /// Fails if `event.seq` already exists or does not match `prev_count` (append-only enforcement).
    pub fn append_event(&self, event: &Event) -> McpResult<Hash> {
        let (ev_hash, _) = self.append_event_atomic(event, &[], &[])?;
        Ok(ev_hash)
    }

    /// Durably append a sequenced `Event` together with any derived `human_alerts` and
    /// pre-signed `RevocationReceipt`s in a **single atomic SQLite transaction**.
    pub fn append_event_atomic(
        &self,
        event: &Event,
        alerts: &[NewHumanAlert],
        revocations: &[RevocationReceipt],
    ) -> McpResult<(Hash, Vec<StoredHumanAlert>)> {
        let cbor = to_canonical_cbor(event)?;
        let ev_hash = event_hash(event)?;
        let kind_str = serde_json::to_string(&event.command.kind)?;
        let author_str = event.command.author.to_string();
        let proposal_id = extract_event_proposal_id(event);
        let event_seq_i64 = u64_to_sql_i64(event.seq, "event.seq")?;

        // Pre-serialize revocation receipts and validate integer bounds before starting the DB transaction.
        let mut serialized_revocations = Vec::with_capacity(revocations.len());
        for receipt in revocations {
            let rev_seq_i64 = u64_to_sql_i64(receipt.revoked_seq, "revoked_seq")?;
            serialized_revocations.push((receipt, rev_seq_i64, serde_json::to_string(receipt)?));
        }
        let mut alert_seqs = Vec::with_capacity(alerts.len());
        for alert in alerts {
            alert_seqs.push(u64_to_sql_i64(alert.seq, "alert.seq")?);
        }

        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let tip: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT seq, event_hash FROM events ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;

        let (expected_seq, expected_prev_hash) = match tip {
            None => (0u64, ZERO_HASH),
            Some((last_seq_i64, last_hash_vec)) => {
                let last_seq = u64::try_from(last_seq_i64).map_err(|_| {
                    McpError::Storage(format!("negative tip seq {last_seq_i64} in ledger"))
                })?;
                let next_seq = last_seq
                    .checked_add(1)
                    .ok_or_else(|| McpError::Storage("ledger sequence counter overflow".into()))?;
                let last_hash: Hash = last_hash_vec.try_into().map_err(|_| {
                    McpError::Storage("corrupt tip event_hash length in ledger".into())
                })?;
                (next_seq, last_hash)
            }
        };

        if event.seq != expected_seq {
            return Err(McpError::Storage(format!(
                "append-only sequence mismatch: ledger expects seq {expected_seq}, got {}",
                event.seq
            )));
        }
        if event.prev_hash != expected_prev_hash {
            return Err(McpError::Storage(format!(
                "append-only prev_hash mismatch at seq {}",
                event.seq
            )));
        }

        tx.execute(
            "INSERT INTO events (seq, event_hash, prev_hash, timestamp, kind, author, proposal_id, cbor)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                event_seq_i64,
                ev_hash.as_slice(),
                event.prev_hash.as_slice(),
                event.timestamp,
                kind_str.trim_matches('"'),
                author_str,
                proposal_id.as_ref().map(|p| p.as_str()),
                cbor,
            ],
        )?;

        let mut stored_alerts = Vec::with_capacity(alerts.len());
        for (alert, alert_seq_i64) in alerts.iter().zip(alert_seqs) {
            tx.execute(
                "INSERT INTO human_alerts (code, message, proposal_id, seq, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    alert.code.as_str(),
                    alert.message.as_str(),
                    alert.proposal_id.as_ref().map(|p| p.as_str()),
                    alert_seq_i64,
                    alert.created_at,
                ],
            )?;
            let id = tx.last_insert_rowid();
            stored_alerts.push(StoredHumanAlert {
                id,
                code: alert.code.clone(),
                message: alert.message.clone(),
                proposal_id: alert.proposal_id.clone(),
                seq: alert.seq,
                created_at: alert.created_at,
            });
        }

        for (receipt, rev_seq_i64, json) in &serialized_revocations {
            tx.execute(
                "INSERT INTO revocation_receipts (agent_id, revoked_seq, timestamp, json)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    receipt.agent_id.as_str(),
                    *rev_seq_i64,
                    receipt.timestamp,
                    json.as_str(),
                ],
            )?;
        }

        if event.command.kind == EventKind::ActionOutcome {
            let payload: ActionOutcomePayload = from_cbor(event.command.payload.as_slice())?;
            tx.execute(
                "DELETE FROM staged_outcomes WHERE command_id = ?1",
                [payload.command_id.0],
            )?;
        }
        tx.commit()?;
        Ok((ev_hash, stored_alerts))
    }

    /// Idempotently backfill a missing `human_alerts` row during crash-recovery replay.
    pub fn ensure_alert_exists(&self, alert: &NewHumanAlert) -> McpResult<()> {
        let alert_seq_i64 = u64_to_sql_i64(alert.seq, "alert.seq")?;
        let conn = self.conn.lock().unwrap();
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM human_alerts
                    WHERE seq = ?1
                      AND code = ?2
                      AND COALESCE(proposal_id, '') = COALESCE(?3, '')
                      AND message = ?4
                )",
                params![
                    alert_seq_i64,
                    alert.code.as_str(),
                    alert.proposal_id.as_ref().map(|p| p.as_str()),
                    alert.message.as_str(),
                ],
                |row| row.get::<_, i64>(0),
            )
            .map(|v| v != 0)?;
        if !exists {
            conn.execute(
                "INSERT INTO human_alerts (code, message, proposal_id, seq, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    alert.code.as_str(),
                    alert.message.as_str(),
                    alert.proposal_id.as_ref().map(|p| p.as_str()),
                    alert_seq_i64,
                    alert.created_at,
                ],
            )?;
        }
        Ok(())
    }

    /// Idempotently backfill a missing `revocation_receipts` row during crash-recovery replay.
    pub fn ensure_revocation_receipt_exists(&self, receipt: &RevocationReceipt) -> McpResult<()> {
        let rev_seq_i64 = u64_to_sql_i64(receipt.revoked_seq, "revoked_seq")?;
        let conn = self.conn.lock().unwrap();
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM revocation_receipts
                    WHERE agent_id = ?1 AND revoked_seq = ?2
                )",
                params![receipt.agent_id.as_str(), rev_seq_i64],
                |row| row.get::<_, i64>(0),
            )
            .map(|v| v != 0)?;
        if !exists {
            let json = serde_json::to_string(receipt)?;
            conn.execute(
                "INSERT INTO revocation_receipts (agent_id, revoked_seq, timestamp, json)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    receipt.agent_id.as_str(),
                    rev_seq_i64,
                    receipt.timestamp,
                    json,
                ],
            )?;
        }
        Ok(())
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

    pub(crate) fn staged_outcome(&self, id: CommandId) -> McpResult<Option<ActionOutcomePayload>> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT payload FROM staged_outcomes WHERE command_id = ?1",
                [id.0],
                |row| row.get(0),
            )
            .optional()?;
        let payload: Option<ActionOutcomePayload> = bytes.as_deref().map(from_cbor).transpose()?;
        if payload.as_ref().is_some_and(|p| p.command_id != id) {
            return Err(McpError::Storage("staged outcome identity mismatch".into()));
        }
        Ok(payload)
    }

    pub(crate) fn stage_outcome(&self, payload: &ActionOutcomePayload) -> McpResult<()> {
        let bytes = to_canonical_cbor(payload)?;
        self.conn.lock().unwrap().execute(
            "INSERT INTO staged_outcomes (command_id, payload) VALUES (?1, ?2)",
            params![payload.command_id.0, bytes],
        )?;
        Ok(())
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
        let after_seq_i64 = u64_to_sql_i64(after_seq, "after_seq")?;
        let limit_i64 = usize_to_sql_i64(limit, "limit")?;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT event_hash, cbor FROM events WHERE seq > ?1 ORDER BY seq ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_seq_i64, limit_i64], |row| {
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
        let limit_i64 = usize_to_sql_i64(limit, "limit")?;
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT cbor FROM events WHERE kind = ?1 ORDER BY seq DESC LIMIT ?2")?;
        let rows = stmt.query_map(params![kind, limit_i64], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row?;
            out.push(from_cbor(&bytes)?);
        }
        Ok(out)
    }

    /// Load a paginated page of events matching a specific `kind` (ascending or descending `seq`),
    /// returning `(events, total_matching, has_more)`.
    pub fn load_events_by_kind_paginated(
        &self,
        kind: &str,
        limit: usize,
        offset: usize,
        descending: bool,
    ) -> McpResult<(Vec<Event>, usize, bool)> {
        let limit = limit.clamp(1, 1000);
        let limit_plus_one = usize_to_sql_i64(limit + 1, "limit")?;
        let offset_i64 = usize_to_sql_i64(offset, "offset")?;
        let conn = self.conn.lock().unwrap();
        let total: usize = conn.query_row(
            "SELECT COUNT(*) FROM events WHERE kind = ?1",
            params![kind],
            |r| r.get::<_, i64>(0),
        )? as usize;
        let order = if descending { "DESC" } else { "ASC" };
        let sql = format!(
            "SELECT cbor FROM events WHERE kind = ?1 ORDER BY seq {order} LIMIT ?2 OFFSET ?3"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![kind, limit_plus_one, offset_i64], |row| {
            row.get::<_, Vec<u8>>(0)
        })?;
        let mut out = Vec::with_capacity(limit.min(256));
        let mut has_more = false;
        for row in rows {
            let bytes = row?;
            if out.len() >= limit {
                has_more = true;
                break;
            }
            out.push(from_cbor(&bytes)?);
        }
        Ok((out, total, has_more))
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
        let from_seq_i64 = query
            .from_seq
            .map(|v| u64_to_sql_i64(v, "from_seq"))
            .transpose()?;
        let to_seq_i64 = query
            .to_seq
            .map(|v| u64_to_sql_i64(v, "to_seq"))
            .transpose()?;

        let conn = self.conn.lock().unwrap();
        let has_pid_col = Self::has_proposal_id_column(&conn)?;
        let total_ledger_events: usize =
            conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get::<_, i64>(0))? as usize;

        let mut clauses: Vec<String> = Vec::new();
        let mut sql_params: Vec<SqlValue> = Vec::new();

        // If filtering by `proposal_id` of the form `prop-<N>`, no event prior to seq N can reference it.
        let inferred_min_seq = query
            .proposal_id
            .as_deref()
            .and_then(|pid| pid.trim().strip_prefix("prop-"))
            .and_then(|s| s.parse::<u64>().ok())
            .and_then(|v| i64::try_from(v).ok());
        let effective_from_seq = match (from_seq_i64, inferred_min_seq) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        if let Some(from_seq) = effective_from_seq {
            sql_params.push(SqlValue::Integer(from_seq));
            clauses.push(format!("seq >= ?{}", sql_params.len()));
        }
        if let Some(to_seq) = to_seq_i64 {
            sql_params.push(SqlValue::Integer(to_seq));
            clauses.push(format!("seq <= ?{}", sql_params.len()));
        }
        if let Some(ref kind) = query.kind
            && !kind.trim().is_empty()
        {
            sql_params.push(SqlValue::Text(kind.trim().to_ascii_lowercase()));
            clauses.push(format!("kind = ?{}", sql_params.len()));
        }
        if let Some(ref author_exact) = query.author_exact
            && !author_exact.trim().is_empty()
        {
            sql_params.push(SqlValue::Text(author_exact.trim().to_owned()));
            clauses.push(format!("author = ?{}", sql_params.len()));
        } else if let Some(ref author) = query.author
            && !author.trim().is_empty()
        {
            let escaped = author
                .trim()
                .to_ascii_lowercase()
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            sql_params.push(SqlValue::Text(format!("%{escaped}%")));
            clauses.push(format!(
                "LOWER(author) LIKE ?{} ESCAPE '\\'",
                sql_params.len()
            ));
        }

        let prop_filter = query
            .proposal_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let use_indexed_pid = prop_filter.is_some() && has_pid_col;
        if let Some(pid) = prop_filter {
            if use_indexed_pid {
                sql_params.push(SqlValue::Text(pid.to_owned()));
                clauses.push(format!("proposal_id = ?{}", sql_params.len()));
            } else if query
                .kind
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            {
                clauses.push(
                    "kind IN ('proposal', 'vote', 'proposal_expired', 'juror_replaced')".to_owned(),
                );
            }
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let order_sql = if query.descending { "DESC" } else { "ASC" };

        // Apply LIMIT directly in SQL whenever `proposal_id` is indexed (or absent).
        let sql = if prop_filter.is_none() || use_indexed_pid {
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
            if !use_indexed_pid && let Some(target_pid) = prop_filter {
                let matched =
                    extract_event_proposal_id(&ev).is_some_and(|pid| pid.as_str() == target_pid);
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

    /// A reserve alert belongs to a proposal and leaf, even after restart or a later tick.
    pub(crate) fn record_reserve_alert(
        &self,
        proposal_id: &ProposalId,
        message: &str,
        seq: u64,
        now: i64,
    ) -> McpResult<Option<i64>> {
        let conn = self.conn.lock().unwrap();
        let inserted = conn.execute(
            "INSERT INTO human_alerts (code, message, proposal_id, seq, created_at)
             SELECT 'sortition_reserve_exhausted', ?1, ?2, ?3, ?4
             WHERE NOT EXISTS (
                SELECT 1 FROM human_alerts WHERE code = 'sortition_reserve_exhausted'
                AND message = ?1 AND proposal_id = ?2
             )",
            params![
                message,
                proposal_id.as_str(),
                u64_to_sql_i64(seq, "seq")?,
                now
            ],
        )?;
        Ok((inserted > 0).then(|| conn.last_insert_rowid()))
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
        let seq_i64 = u64_to_sql_i64(seq, "seq")?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO human_alerts (code, message, proposal_id, seq, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                code,
                message,
                proposal_id.map(ProposalId::as_str),
                seq_i64,
                created_at
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// List recent human alerts (newest first).
    pub fn list_alerts(&self, limit: usize) -> McpResult<Vec<StoredHumanAlert>> {
        Ok(self.alert_page(limit)?.0)
    }

    pub(crate) fn alert_page(&self, limit: usize) -> McpResult<(Vec<StoredHumanAlert>, usize)> {
        let limit_i64 = usize_to_sql_i64(limit, "limit")?;
        let conn = self.conn.lock().unwrap();
        let total: i64 =
            conn.query_row("SELECT COUNT(*) FROM human_alerts", [], |row| row.get(0))?;
        let total =
            usize::try_from(total).map_err(|_| McpError::Storage("invalid alert count".into()))?;
        let mut stmt = conn.prepare(
            "SELECT id, code, message, proposal_id, seq, created_at
             FROM human_alerts
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit_i64], |row| {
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
        Ok((out, total))
    }

    /// List human alerts strictly after `after_id` (oldest first, for composite SSE cursor catch-up).
    pub fn list_alerts_after_id(
        &self,
        after_id: i64,
        limit: usize,
    ) -> McpResult<Vec<StoredHumanAlert>> {
        let limit_i64 = usize_to_sql_i64(limit, "limit")?;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, code, message, proposal_id, seq, created_at
             FROM human_alerts
             WHERE id > ?1
             ORDER BY id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_id, limit_i64], |row| {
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

    /// Return the highest persisted `human_alerts.id` (or `0` if empty).
    pub fn latest_alert_id(&self) -> McpResult<i64> {
        let conn = self.conn.lock().unwrap();
        let id: i64 = conn.query_row("SELECT COALESCE(MAX(id), 0) FROM human_alerts", [], |r| {
            r.get(0)
        })?;
        Ok(id)
    }

    /// Return the highest persisted `human_alerts.id` whose `seq <= max_seq` (or `0` if none).
    /// Bounding by `max_seq` prevents concurrent higher-seq commits from advancing an SSE
    /// snapshot watermark past events not yet delivered on the live channel.
    pub fn latest_alert_id_up_to_seq(&self, max_seq: u64) -> McpResult<i64> {
        let max_seq_i64 = u64_to_sql_i64(max_seq, "max_seq")?;
        let conn = self.conn.lock().unwrap();
        let id: i64 = conn.query_row(
            "SELECT COALESCE(MAX(id), 0) FROM human_alerts WHERE seq <= ?1",
            params![max_seq_i64],
            |r| r.get(0),
        )?;
        Ok(id)
    }

    /// Return the highest persisted `revocation_receipts.revoked_seq` (or `0` if empty).
    pub fn latest_revocation_seq(&self) -> McpResult<u64> {
        let conn = self.conn.lock().unwrap();
        let seq: i64 = conn.query_row(
            "SELECT COALESCE(MAX(revoked_seq), 0) FROM revocation_receipts",
            [],
            |r| r.get(0),
        )?;
        Ok(seq.max(0) as u64)
    }

    /// Return the highest persisted `revocation_receipts.revoked_seq <= max_seq` (or `0` if none).
    pub fn latest_revocation_seq_up_to_seq(&self, max_seq: u64) -> McpResult<u64> {
        let max_seq_i64 = u64_to_sql_i64(max_seq, "max_seq")?;
        let conn = self.conn.lock().unwrap();
        let seq: i64 = conn.query_row(
            "SELECT COALESCE(MAX(revoked_seq), 0) FROM revocation_receipts WHERE revoked_seq <= ?1",
            params![max_seq_i64],
            |r| r.get(0),
        )?;
        Ok(seq.max(0) as u64)
    }

    /// List human alerts strictly after ledger sequence `after_seq` (oldest first, for SSE catch-up).
    pub fn list_alerts_after_seq(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> McpResult<Vec<StoredHumanAlert>> {
        let after_seq_i64 = u64_to_sql_i64(after_seq, "after_seq")?;
        let limit_i64 = usize_to_sql_i64(limit, "limit")?;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, code, message, proposal_id, seq, created_at
             FROM human_alerts
             WHERE seq > ?1
             ORDER BY seq ASC, id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_seq_i64, limit_i64], |row| {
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
        let rev_seq_i64 = u64_to_sql_i64(receipt.revoked_seq, "revoked_seq")?;
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(receipt)?;
        conn.execute(
            "INSERT INTO revocation_receipts (agent_id, revoked_seq, timestamp, json)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                receipt.agent_id.as_str(),
                rev_seq_i64,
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

    /// Fetch the latest server-signed `RevocationReceipt` for `agent_id`, if any.
    pub fn latest_revocation_receipt_for_agent(
        &self,
        agent_id: &AgentId,
    ) -> McpResult<Option<RevocationReceipt>> {
        let conn = self.conn.lock().unwrap();
        let json_opt: Option<String> = conn
            .query_row(
                "SELECT json FROM revocation_receipts WHERE agent_id = ?1 ORDER BY revoked_seq DESC, id DESC LIMIT 1",
                params![agent_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        match json_opt {
            Some(j) => Ok(Some(serde_json::from_str(&j)?)),
            None => Ok(None),
        }
    }

    /// List a paginated slice of persisted revocation receipts, returning
    /// `(receipts, total_count, has_more)`.
    pub fn list_revocation_receipts_paginated(
        &self,
        limit: usize,
        offset: usize,
        descending: bool,
    ) -> McpResult<(Vec<RevocationReceipt>, usize, bool)> {
        let limit = limit.clamp(1, 1000);
        let limit_plus_one = usize_to_sql_i64(limit + 1, "limit")?;
        let offset_i64 = usize_to_sql_i64(offset, "offset")?;
        let conn = self.conn.lock().unwrap();
        let total: usize = conn.query_row("SELECT COUNT(*) FROM revocation_receipts", [], |r| {
            r.get::<_, i64>(0)
        })? as usize;
        let order = if descending { "DESC" } else { "ASC" };
        let sql =
            format!("SELECT json FROM revocation_receipts ORDER BY id {order} LIMIT ?1 OFFSET ?2");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![limit_plus_one, offset_i64], |row| {
            row.get::<_, String>(0)
        })?;
        let mut out = Vec::with_capacity(limit.min(256));
        let mut has_more = false;
        for r in rows {
            let json = r?;
            if out.len() >= limit {
                has_more = true;
                break;
            }
            out.push(serde_json::from_str(&json)?);
        }
        Ok((out, total, has_more))
    }

    /// List revocation receipts strictly after ledger sequence `after_seq` (for SSE catch-up).
    pub fn list_revocations_after_seq(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> McpResult<Vec<RevocationReceipt>> {
        let after_seq_i64 = u64_to_sql_i64(after_seq, "after_seq")?;
        let limit_i64 = usize_to_sql_i64(limit, "limit")?;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT json FROM revocation_receipts
             WHERE revoked_seq > ?1
             ORDER BY revoked_seq ASC, id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_seq_i64, limit_i64], |row| {
            row.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    /// Read the current SQLite `PRAGMA user_version` schema version.
    pub fn schema_version(&self) -> McpResult<u32> {
        let conn = self.conn.lock().unwrap();
        let ver: u32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        Ok(ver)
    }

    /// Flush and truncate the SQLite WAL journal into the main database file (called during
    /// graceful shutdown).
    pub fn checkpoint_wal(&self) -> McpResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    /// Create a consistent, self-contained online snapshot of the ledger at `dest` using SQLite
    /// `VACUUM INTO`. Fails if `dest` already exists.
    pub fn backup_to(&self, dest: impl AsRef<Path>) -> McpResult<()> {
        let dest = dest.as_ref();
        if dest.exists() {
            return Err(McpError::Storage(format!(
                "backup destination already exists: {}",
                dest.display()
            )));
        }
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let dest_str = dest.to_str().ok_or_else(|| {
            McpError::Storage("backup destination path must be valid UTF-8".into())
        })?;
        {
            let conn = self.conn.lock().unwrap();
            conn.execute("VACUUM INTO ?1", params![dest_str])?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o600)) {
                tracing::warn!(path = %dest.display(), error = %e, "failed setting 0600 on ledger backup");
            }
        }
        Ok(())
    }

    /// Full linear hash-chain + plugin manifest + PQC signature + SQL column consistency +
    /// state-root verification (`governor verify`).
    pub fn verify_ledger(&self, engine: &GovernorEngine) -> McpResult<VerificationReport> {
        let events = {
            let conn = self.conn.lock().unwrap();
            let has_pid_col = Self::has_proposal_id_column(&conn)?;
            let sql = if has_pid_col {
                "SELECT seq, event_hash, prev_hash, timestamp, kind, author, proposal_id, cbor
                 FROM events
                 ORDER BY seq ASC"
            } else {
                "SELECT seq, event_hash, prev_hash, timestamp, kind, author, NULL, cbor
                 FROM events
                 ORDER BY seq ASC"
            };
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                ))
            })?;
            let mut decoded = Vec::new();
            for row in rows {
                let (
                    col_seq,
                    col_event_hash,
                    col_prev_hash,
                    col_ts,
                    col_kind,
                    col_author,
                    col_pid,
                    cbor,
                ) = row?;
                let ev: Event = from_cbor(&cbor)?;
                let recomputed_hash = event_hash(&ev)?;
                let expected_kind = serde_json::to_string(&ev.command.kind)?;
                let expected_kind = expected_kind.trim_matches('"');
                let expected_author = ev.command.author.to_string();

                let col_seq_u64 = u64::try_from(col_seq).map_err(|_| {
                    McpError::Storage(format!("negative SQL seq column {col_seq} in events table"))
                })?;
                if col_seq_u64 != ev.seq {
                    return Err(McpError::Storage(format!(
                        "ledger SQL column mismatch: seq column {col_seq_u64} != CBOR event.seq {}",
                        ev.seq
                    )));
                }
                if col_event_hash.as_slice() != recomputed_hash.as_slice() {
                    return Err(McpError::Storage(format!(
                        "ledger SQL column mismatch at seq {}: event_hash column does not match recomputed event_hash",
                        ev.seq
                    )));
                }
                if col_prev_hash.as_slice() != ev.prev_hash.as_slice() {
                    return Err(McpError::Storage(format!(
                        "ledger SQL column mismatch at seq {}: prev_hash column does not match CBOR event.prev_hash",
                        ev.seq
                    )));
                }
                if col_ts != ev.timestamp {
                    return Err(McpError::Storage(format!(
                        "ledger SQL column mismatch at seq {}: timestamp column {col_ts} != CBOR event.timestamp {}",
                        ev.seq, ev.timestamp
                    )));
                }
                if col_kind != expected_kind {
                    return Err(McpError::Storage(format!(
                        "ledger SQL column mismatch at seq {}: kind column `{col_kind}` != CBOR kind `{expected_kind}`",
                        ev.seq
                    )));
                }
                if col_author != expected_author {
                    return Err(McpError::Storage(format!(
                        "ledger SQL column mismatch at seq {}: author column `{col_author}` != CBOR author `{expected_author}`",
                        ev.seq
                    )));
                }
                if has_pid_col {
                    let expected_pid = extract_event_proposal_id(&ev).map(|p| p.0);
                    if col_pid != expected_pid {
                        return Err(McpError::Storage(format!(
                            "ledger SQL column mismatch at seq {}: proposal_id column `{col_pid:?}` != CBOR `{expected_pid:?}`",
                            ev.seq
                        )));
                    }
                }
                decoded.push(ev);
            }
            decoded
        };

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
