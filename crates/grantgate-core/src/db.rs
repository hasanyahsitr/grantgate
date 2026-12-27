//! SQLite connection setup and migration runner (`WAL` + `busy_timeout=5000`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{params, Connection};
use thiserror::Error;

use crate::MIGRATION_0001_INITIAL;

pub const BUSY_TIMEOUT_MS: u64 = 5000;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("failed to create database directory: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Formats UTC timestamp with fixed-width milliseconds so lexical SQLite comparisons are exact.
pub fn format_utc_ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn now_utc_ts() -> String {
    format_utc_ts(Utc::now())
}

#[derive(Clone)]
pub struct Database {
    path: PathBuf,
    audit_write_lock: Arc<Mutex<()>>,
}

impl Database {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DbError> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let db = Self {
            path: path_buf,
            audit_write_lock: Arc::new(Mutex::new(())),
        };
        db.run_migrations()?;
        Ok(db)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn audit_write_lock(&self) -> &Arc<Mutex<()>> {
        &self.audit_write_lock
    }

    /// Opens a fresh SQLite connection configured with `WAL`, `busy_timeout=5000`,
    /// `foreign_keys=ON`, and `synchronous=NORMAL`.
    pub fn connect(&self) -> Result<Connection, DbError> {
        let conn = Connection::open(&self.path)?;
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = NORMAL;",
        )?;
        Ok(conn)
    }

    /// Returns `(journal_mode, busy_timeout_ms, foreign_keys)` for runtime verification.
    pub fn inspect_pragmas(&self) -> Result<(String, i64, i64), DbError> {
        let conn = self.connect()?;
        let journal_mode: String = conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
        let busy_timeout: i64 = conn.query_row("PRAGMA busy_timeout;", [], |r| r.get(0))?;
        let foreign_keys: i64 = conn.query_row("PRAGMA foreign_keys;", [], |r| r.get(0))?;
        Ok((journal_mode, busy_timeout, foreign_keys))
    }

    fn run_migrations(&self) -> Result<(), DbError> {
        let mut conn = self.connect()?;
        conn.execute_batch(MIGRATION_0001_INITIAL)?;
        let already_applied: i64 = conn.query_row(
            "SELECT COUNT(*) FROM schema_migrations WHERE version = 1",
            [],
            |row| row.get(0),
        )?;
        if already_applied == 0 {
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?1)",
                params![now_utc_ts()],
            )?;
        }
        // Use a dedicated connection. Rebuilding the parent table must not cascade to approvals.
        conn.pragma_update(None, "foreign_keys", false)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let applied: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=2)",
            [],
            |r| r.get(0),
        )?;
        if !applied {
            tx.execute_batch(include_str!("../migrations/0002_antigravity.sql"))?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(DbError::Sqlite(rusqlite::Error::InvalidQuery));
            }
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (2, ?1)",
                params![now_utc_ts()],
            )?;
        }
        tx.execute_batch(include_str!("../migrations/0003_repositories.sql"))?;
        tx.commit()?;
        Ok(())
    }
}
