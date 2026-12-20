//! Normalized, JSON-blob-free SQLite WAL schema and `profile_name` verification guard.

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior};

use crate::domain::EpochSecs;

/// Current SQLite schema version stored in `meta.schema_version`.
pub const SCHEMA_VERSION: &str = "1";

const SCHEMA_SQL: &str = concat!(
    "CREATE TABLE IF NOT EXISTS meta (",
    "  key TEXT PRIMARY KEY,",
    "  value TEXT NOT NULL",
    ");",
    "CREATE TABLE IF NOT EXISTS accounts (",
    "  account_id TEXT PRIMARY KEY,",
    "  email TEXT NOT NULL,",
    "  last_history_id INTEGER,",
    "  last_sync_epoch INTEGER,",
    "  last_metadata_sync_epoch INTEGER",
    ");",
    "CREATE TABLE IF NOT EXISTS account_labels (",
    "  account_id TEXT NOT NULL,",
    "  label_id TEXT NOT NULL,",
    "  label_name TEXT NOT NULL,",
    "  is_user INTEGER NOT NULL,",
    "  bg_color TEXT,",
    "  text_color TEXT,",
    "  label_list_visibility TEXT,",
    "  message_list_visibility TEXT,",
    "  PRIMARY KEY (account_id, label_id)",
    ");",
    "CREATE INDEX IF NOT EXISTS idx_account_labels_name ON account_labels(account_id, label_name);",
    "CREATE TABLE IF NOT EXISTS messages (",
    "  account_id TEXT NOT NULL,",
    "  message_id TEXT NOT NULL,",
    "  thread_id TEXT NOT NULL,",
    "  history_id INTEGER,",
    "  internal_date_epoch INTEGER NOT NULL,",
    "  sender TEXT,",
    "  delivered_to TEXT,",
    "  list_id TEXT,",
    "  has_list_unsubscribe INTEGER NOT NULL,",
    "  calendar_token TEXT,",
    "  subject TEXT NOT NULL,",
    "  snippet TEXT NOT NULL,",
    "  updated_at_epoch INTEGER NOT NULL,",
    "  PRIMARY KEY (account_id, message_id)",
    ");",
    "CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(account_id, thread_id);",
    "CREATE TABLE IF NOT EXISTS message_labels (",
    "  account_id TEXT NOT NULL,",
    "  message_id TEXT NOT NULL,",
    "  label_name TEXT NOT NULL,",
    "  PRIMARY KEY (account_id, message_id, label_name)",
    ");",
    "CREATE TABLE IF NOT EXISTS message_recipients (",
    "  account_id TEXT NOT NULL,",
    "  message_id TEXT NOT NULL,",
    "  address TEXT NOT NULL,",
    "  PRIMARY KEY (account_id, message_id, address)",
    ");",
    "CREATE TABLE IF NOT EXISTS feedback_events (",
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,",
    "  account_id TEXT NOT NULL,",
    "  message_id TEXT NOT NULL,",
    "  history_id INTEGER NOT NULL,",
    "  event_type TEXT NOT NULL,",
    "  detail TEXT NOT NULL,",
    "  observed_at_epoch INTEGER NOT NULL,",
    "  UNIQUE (account_id, message_id, history_id, event_type, detail)",
    ");",
    "CREATE TABLE IF NOT EXISTS runs (",
    "  run_id TEXT PRIMARY KEY,",
    "  command TEXT NOT NULL,",
    "  started_at_epoch INTEGER NOT NULL,",
    "  finished_at_epoch INTEGER",
    ");",
    "CREATE TABLE IF NOT EXISTS mutations (",
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,",
    "  run_id TEXT NOT NULL,",
    "  account_id TEXT NOT NULL,",
    "  message_id TEXT NOT NULL,",
    "  sweep TEXT NOT NULL,",
    "  action_kind TEXT NOT NULL,",
    "  status TEXT NOT NULL,",
    "  reason TEXT NOT NULL,",
    "  recorded_at_epoch INTEGER NOT NULL,",
    "  reverts_mutation_id INTEGER,",
    "  FOREIGN KEY (run_id) REFERENCES runs(run_id)",
    ");",
    "CREATE INDEX IF NOT EXISTS idx_mutations_run ON mutations(run_id);",
    "CREATE INDEX IF NOT EXISTS idx_mutations_status ON mutations(status, account_id, message_id);",
    "CREATE TABLE IF NOT EXISTS mutation_labels (",
    "  mutation_id INTEGER NOT NULL,",
    "  direction TEXT NOT NULL,",
    "  label_name TEXT NOT NULL,",
    "  PRIMARY KEY (mutation_id, direction, label_name),",
    "  FOREIGN KEY (mutation_id) REFERENCES mutations(id) ON DELETE CASCADE",
    ");",
    "CREATE TABLE IF NOT EXISTS mutation_sources (",
    "  mutation_id INTEGER NOT NULL,",
    "  sweep TEXT NOT NULL,",
    "  action_kind TEXT NOT NULL,",
    "  PRIMARY KEY (mutation_id, sweep, action_kind),",
    "  FOREIGN KEY (mutation_id) REFERENCES mutations(id) ON DELETE CASCADE",
    ");",
);

/// Returns current UTC wall-clock timestamp as [`EpochSecs`].
#[must_use]
pub fn now_epoch_secs() -> EpochSecs {
    EpochSecs::from_secs(Timestamp::now().as_second())
}

/// Applies WAL, foreign-key, and busy-timeout pragmas to `connection`.
///
/// # Errors
///
/// Propagates SQLite pragma execution errors.
pub fn configure_connection(
    connection: &Connection,
    read_only: bool,
) -> Result<(), rusqlite::Error> {
    connection.pragma_update(None, "foreign_keys", "ON")?;
    connection.pragma_update(None, "busy_timeout", 5_000i64)?;
    if !read_only {
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "NORMAL")?;
    }
    Ok(())
}

/// Initializes schema tables and verifies `meta.profile_name` matches `expected_profile`.
///
/// # Errors
///
/// Returns an error if SQLite initialization fails or the database belongs to a different profile.
pub fn initialize_and_verify_profile(
    connection: &mut Connection,
    expected_profile: &str,
) -> Result<(), String> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("failed to start SQLite schema transaction: {error}"))?;
    transaction
        .execute_batch(SCHEMA_SQL)
        .map_err(|error| format!("failed to initialize SQLite schema: {error}"))?;
    verify_profile_name(&transaction, expected_profile, true)?;
    transaction
        .commit()
        .map_err(|error| format!("failed to commit SQLite schema initialization: {error}"))?;
    Ok(())
}

/// Checks `meta.profile_name` on an existing database (and seeds it when `seed_if_missing` is `true`).
///
/// # Errors
///
/// Returns an error if `meta.profile_name` disagrees with `expected_profile`.
pub fn verify_profile_name(
    connection: &Connection,
    expected_profile: &str,
    seed_if_missing: bool,
) -> Result<(), String> {
    let stored_profile: Option<String> = connection
        .query_row(
            "SELECT value FROM meta WHERE key = 'profile_name'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| format!("failed to read meta.profile_name: {error}"))?;

    match stored_profile {
        Some(existing) if existing != expected_profile => {
            return Err(format!(
                "state database belongs to profile `{existing}`, refusing to open for `{expected_profile}`"
            ));
        }
        None if seed_if_missing => {
            connection
                .execute(
                    "INSERT INTO meta (key, value) VALUES ('profile_name', ?1)",
                    [expected_profile],
                )
                .map_err(|error| format!("failed to seed meta.profile_name: {error}"))?;
            connection
                .execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?1)",
                    [SCHEMA_VERSION],
                )
                .map_err(|error| format!("failed to seed meta.schema_version: {error}"))?;
            return Ok(());
        }
        None => {
            return Err(format!(
                "state database is missing required `meta.profile_name` (expected `{expected_profile}`)"
            ));
        }
        Some(_) => {}
    }

    let stored_version: Option<String> = connection
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| format!("failed to read meta.schema_version: {error}"))?;
    if stored_version.as_deref() != Some(SCHEMA_VERSION) {
        return Err(format!(
            "unsupported state database schema_version `{}` (expected `{SCHEMA_VERSION}`)",
            stored_version.unwrap_or_else(|| "<missing>".to_owned())
        ));
    }
    Ok(())
}
