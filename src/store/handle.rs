//! Capability-split store handles: cold-start-safe [`ReadOnlyStore`] vs. exclusive [`LockedTxnStore`].

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};
use rustix::fd::{AsFd as _, OwnedFd};
use thiserror::Error;

use crate::domain::{
    AccountConfig, AccountId, AccountStatusRow, EpochSecs, FeedbackEvent, LiveLabel, MessageId,
    MessageMeta, MutationStatus, RecordedMutation, RevertKey, RunSummary, ScopedMessageId,
    ValidatedMutation,
};

use super::confinement::{
    PrivateFileRead, check_regular_file_no_follow, ensure_confined_dir, open_confined_dir_readonly,
    open_or_create_private_rw, read_optional_private, write_atomic_private,
};
use super::history::{
    CachedMessageRow, apply_committed_label_deltas, delete_messages, get_history_cursor,
    list_account_statuses, load_account_labels, load_all_messages, load_feedback_events,
    load_message, record_feedback_events, replace_account_labels, update_history_cursor,
    upsert_accounts, upsert_messages,
};
use super::ledger::{
    count_pending_mutations, finish_run, list_recent_runs, load_message_mutations,
    load_pending_mutations, load_promoted_message_ids, load_reverted_keys, load_run_mutations,
    record_pending_mutations, start_run, update_mutation_statuses,
};
use super::lock::AdvisoryLock;
use super::schema::{configure_connection, initialize_and_verify_profile, verify_profile_name};

const DB_FILE_NAME: &str = "state.db";
const HEARTBEAT_FILE_NAME: &str = "heartbeat.json";

/// Error raised by `Store` confinement, lock acquisition, or SQLite persistence operations.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct StoreError(String);

impl StoreError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Cold-start-safe operational snapshot returned for `minbox status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreStatusSnapshot {
    /// `true` if `state.db` exists on disk.
    pub database_exists: bool,
    /// Per-account sync cursors and cache counts.
    pub accounts: Vec<AccountStatusRow>,
    /// Count of lingering `pending` mutations requiring `minbox reconcile`.
    pub pending_mutations: usize,
    /// Most recent run summaries.
    pub recent_runs: Vec<RunSummary>,
    /// Raw heartbeat JSON bytes if `heartbeat.json` exists (decoded by `Codec::heartbeat`).
    pub heartbeat_bytes: Option<Vec<u8>>,
}

/// Read-only handle into `<state_dir>/state.db` that supports cold starts before DB creation.
pub struct ReadOnlyStore {
    state_dir: PathBuf,
    connection: Option<Connection>,
}

impl ReadOnlyStore {
    /// Opens `<state_dir>/state.db` read-only if present, returning an empty view on cold start.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `state.db` exists but fails profile verification or SQLite open.
    pub fn open_or_empty(state_dir: &Path, expected_profile: &str) -> Result<Self, StoreError> {
        if open_confined_dir_readonly(state_dir)
            .map_err(StoreError::new)?
            .is_none()
        {
            return Ok(Self {
                state_dir: state_dir.to_path_buf(),
                connection: None,
            });
        }
        let db_path = state_dir.join(DB_FILE_NAME);
        if !check_regular_file_no_follow(&db_path).map_err(StoreError::new)? {
            return Ok(Self {
                state_dir: state_dir.to_path_buf(),
                connection: None,
            });
        }
        let connection = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|error| {
            StoreError::new(format!(
                "cannot open read-only `{}`: {error}",
                db_path.display()
            ))
        })?;
        configure_connection(&connection, true)
            .map_err(|error| StoreError::new(format!("cannot configure read-only DB: {error}")))?;
        verify_profile_name(&connection, expected_profile, false).map_err(StoreError::new)?;
        Ok(Self {
            state_dir: state_dir.to_path_buf(),
            connection: Some(connection),
        })
    }

    /// Reads an operational status snapshot without acquiring a writer lock or mutating disk.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if SQLite or heartbeat reads fail.
    pub fn status_snapshot(&self, run_limit: usize) -> Result<StoreStatusSnapshot, StoreError> {
        let heartbeat_bytes = match read_optional_private(&self.state_dir.join(HEARTBEAT_FILE_NAME))
            .map_err(StoreError::new)?
        {
            PrivateFileRead::Missing => None,
            PrivateFileRead::Present(bytes) => Some(bytes),
        };
        let Some(connection) = &self.connection else {
            return Ok(StoreStatusSnapshot {
                database_exists: false,
                accounts: Vec::new(),
                pending_mutations: 0,
                recent_runs: Vec::new(),
                heartbeat_bytes,
            });
        };
        let snapshot = connection.unchecked_transaction().map_err(|error| {
            StoreError::new(format!("failed to start WAL read snapshot: {error}"))
        })?;
        let accounts = list_account_statuses(&snapshot).map_err(StoreError::new)?;
        let pending_mutations = count_pending_mutations(&snapshot).map_err(StoreError::new)?;
        let recent_runs = list_recent_runs(&snapshot, run_limit).map_err(StoreError::new)?;
        Ok(StoreStatusSnapshot {
            database_exists: true,
            accounts,
            pending_mutations,
            recent_runs,
            heartbeat_bytes,
        })
    }

    /// Loads all cached [`MessageMeta`] rows (empty on cold start).
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_all_messages(&self) -> Result<Vec<MessageMeta>, StoreError> {
        let Some(connection) = &self.connection else {
            return Ok(Vec::new());
        };
        load_all_messages(connection).map_err(StoreError::new)
    }

    /// Loads all recorded [`FeedbackEvent`] rows (empty on cold start).
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_feedback_events(&self) -> Result<Vec<FeedbackEvent>, StoreError> {
        let Some(connection) = &self.connection else {
            return Ok(Vec::new());
        };
        load_feedback_events(connection).map_err(StoreError::new)
    }

    /// Loads all reverted decision keys (empty on cold start).
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_reverted_keys(&self) -> Result<BTreeSet<RevertKey>, StoreError> {
        let Some(connection) = &self.connection else {
            return Ok(BTreeSet::new());
        };
        load_reverted_keys(connection).map_err(StoreError::new)
    }

    /// Loads previously promoted [`ScopedMessageId`]s for `sweep` (empty on cold start).
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_promoted_message_ids(
        &self,
        sweep: &str,
    ) -> Result<BTreeSet<ScopedMessageId>, StoreError> {
        let Some(connection) = &self.connection else {
            return Ok(BTreeSet::new());
        };
        load_promoted_message_ids(connection, sweep).map_err(StoreError::new)
    }

    /// Loads recorded mutations for `run_id` without acquiring a writer lock (empty on cold start).
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_run_mutations(
        &self,
        run_id: &str,
        status_filter: Option<MutationStatus>,
    ) -> Result<Vec<RecordedMutation>, StoreError> {
        let Some(connection) = &self.connection else {
            return Ok(Vec::new());
        };
        load_run_mutations(connection, run_id, status_filter).map_err(StoreError::new)
    }

    /// Loads lingering `pending` mutations without acquiring a writer lock (empty on cold start).
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_pending_mutations(&self) -> Result<Vec<RecordedMutation>, StoreError> {
        let Some(connection) = &self.connection else {
            return Ok(Vec::new());
        };
        load_pending_mutations(connection).map_err(StoreError::new)
    }
}

/// Exclusive read-write handle protected by an advisory lock and `0o700`/`0o600` confinement.
///
/// Field drop order is critical: `connection` MUST drop (closing SQLite and running WAL cleanup)
/// before `_lock` releases `state.lock`.
pub struct LockedTxnStore {
    connection: Connection,
    _lock: AdvisoryLock,
    dir_fd: OwnedFd,
    state_dir: PathBuf,
}

impl LockedTxnStore {
    /// Creates `<state_dir>` if needed, acquires the exclusive advisory lock, opens WAL SQLite,
    /// and verifies `meta.profile_name` matches `expected_profile`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if confinement, lock acquisition, SQLite open, or profile verification fails.
    pub fn open(state_dir: &Path, expected_profile: &str) -> Result<Self, StoreError> {
        let dir_fd = ensure_confined_dir(state_dir).map_err(StoreError::new)?;
        let lock = AdvisoryLock::try_acquire(dir_fd.as_fd(), state_dir).map_err(StoreError::new)?;
        let _confined_db = open_or_create_private_rw(dir_fd.as_fd(), state_dir, DB_FILE_NAME)
            .map_err(StoreError::new)?;
        let db_path = state_dir.join(DB_FILE_NAME);
        let mut connection = Connection::open(&db_path).map_err(|error| {
            StoreError::new(format!("cannot open `{}`: {error}", db_path.display()))
        })?;
        configure_connection(&connection, false)
            .map_err(|error| StoreError::new(format!("cannot configure SQLite WAL: {error}")))?;
        initialize_and_verify_profile(&mut connection, expected_profile)
            .map_err(StoreError::new)?;
        Ok(Self {
            connection,
            _lock: lock,
            dir_fd,
            state_dir: state_dir.to_path_buf(),
        })
    }

    /// Upserts profile account rows.
    ///
    /// # Errors
    ///
    /// Propagates SQLite write errors.
    pub fn upsert_accounts(&self, accounts: &[AccountConfig]) -> Result<(), StoreError> {
        upsert_accounts(&self.connection, accounts).map_err(StoreError::new)
    }

    /// Inserts a new run record.
    ///
    /// # Errors
    ///
    /// Propagates SQLite write errors.
    pub fn start_run(
        &self,
        run_id: &str,
        command: &str,
        started_at: EpochSecs,
    ) -> Result<(), StoreError> {
        start_run(&self.connection, run_id, command, started_at).map_err(StoreError::new)
    }

    /// Marks `run_id` finished.
    ///
    /// # Errors
    ///
    /// Propagates SQLite write errors.
    pub fn finish_run(&self, run_id: &str, finished_at: EpochSecs) -> Result<(), StoreError> {
        finish_run(&self.connection, run_id, finished_at).map_err(StoreError::new)
    }

    /// Writes `pending` mutations ahead of Gmail RPC execution alongside optional
    /// `reverts_mutation_id` source references, returning their ledger row IDs.
    ///
    /// # Errors
    ///
    /// Propagates SQLite transaction errors.
    pub fn record_pending_mutations(
        &mut self,
        run_id: &str,
        mutations: &[ValidatedMutation],
        reverts_mutation_ids: &[Option<i64>],
        recorded_at: EpochSecs,
    ) -> Result<Vec<i64>, StoreError> {
        record_pending_mutations(
            &mut self.connection,
            run_id,
            mutations,
            reverts_mutation_ids,
            recorded_at,
        )
        .map_err(StoreError::new)
    }

    /// Transitions ledger mutation rows to `status`.
    ///
    /// # Errors
    ///
    /// Propagates SQLite transaction errors.
    pub fn update_mutation_statuses(
        &mut self,
        mutation_ids: &[i64],
        status: MutationStatus,
    ) -> Result<(), StoreError> {
        update_mutation_statuses(&mut self.connection, mutation_ids, status)
            .map_err(StoreError::new)
    }

    /// Loads mutations for `run_id`.
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_run_mutations(
        &self,
        run_id: &str,
        status_filter: Option<MutationStatus>,
    ) -> Result<Vec<RecordedMutation>, StoreError> {
        load_run_mutations(&self.connection, run_id, status_filter).map_err(StoreError::new)
    }

    /// Loads all lingering `pending` mutations.
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_pending_mutations(&self) -> Result<Vec<RecordedMutation>, StoreError> {
        load_pending_mutations(&self.connection).map_err(StoreError::new)
    }

    /// Loads `pending` and `applied` mutations for one message (self-echo + auto-reconcile).
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_message_mutations(
        &self,
        target: &ScopedMessageId,
    ) -> Result<Vec<RecordedMutation>, StoreError> {
        load_message_mutations(&self.connection, target).map_err(StoreError::new)
    }

    /// Counts lingering `pending` mutations.
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn count_pending_mutations(&self) -> Result<usize, StoreError> {
        count_pending_mutations(&self.connection).map_err(StoreError::new)
    }

    /// Reads the persisted `last_history_id` cursor for `account`.
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn get_history_cursor(&self, account: &AccountId) -> Result<Option<u64>, StoreError> {
        get_history_cursor(&self.connection, account).map_err(StoreError::new)
    }

    /// Persists a new `historyId` cursor for `account`.
    ///
    /// # Errors
    ///
    /// Propagates SQLite write errors.
    pub fn update_history_cursor(
        &self,
        account: &AccountId,
        history_id: Option<u64>,
        synced_at: EpochSecs,
    ) -> Result<(), StoreError> {
        update_history_cursor(&self.connection, account, history_id, synced_at)
            .map_err(StoreError::new)
    }

    /// Replaces cached labels for `account`.
    ///
    /// # Errors
    ///
    /// Propagates SQLite transaction errors.
    pub fn replace_account_labels(
        &mut self,
        account: &AccountId,
        labels: &[LiveLabel],
        synced_at: EpochSecs,
    ) -> Result<(), StoreError> {
        replace_account_labels(&mut self.connection, account, labels, synced_at)
            .map_err(StoreError::new)
    }

    /// Loads cached labels for `account`.
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_account_labels(&self, account: &AccountId) -> Result<Vec<LiveLabel>, StoreError> {
        load_account_labels(&self.connection, account).map_err(StoreError::new)
    }

    /// Loads one cached message if present.
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_message(
        &self,
        account: &AccountId,
        message_id: &MessageId,
    ) -> Result<Option<CachedMessageRow>, StoreError> {
        load_message(&self.connection, account, message_id).map_err(StoreError::new)
    }

    /// Upserts normalized message metadata rows.
    ///
    /// # Errors
    ///
    /// Propagates SQLite transaction errors.
    pub fn upsert_messages(
        &mut self,
        messages: &[MessageMeta],
        updated_at: EpochSecs,
    ) -> Result<usize, StoreError> {
        upsert_messages(&mut self.connection, messages, updated_at).map_err(StoreError::new)
    }

    /// Deletes permanently expunged messages (`messagesDeleted`) from the local SQLite cache.
    ///
    /// # Errors
    ///
    /// Propagates SQLite transaction errors.
    pub fn delete_messages(
        &mut self,
        account: &AccountId,
        message_ids: &[MessageId],
    ) -> Result<usize, StoreError> {
        delete_messages(&mut self.connection, account, message_ids).map_err(StoreError::new)
    }

    /// Applies committed label deltas to cached `message_labels` rows in SQLite.
    ///
    /// # Errors
    ///
    /// Propagates SQLite transaction errors.
    pub fn apply_committed_label_deltas(
        &mut self,
        mutations: &[&ValidatedMutation],
    ) -> Result<(), StoreError> {
        apply_committed_label_deltas(&mut self.connection, mutations).map_err(StoreError::new)
    }

    /// Records deduplicated causal feedback events.
    ///
    /// # Errors
    ///
    /// Propagates SQLite transaction errors.
    pub fn record_feedback_events(
        &mut self,
        events: &[FeedbackEvent],
    ) -> Result<usize, StoreError> {
        record_feedback_events(&mut self.connection, events).map_err(StoreError::new)
    }

    /// Loads all recorded causal [`FeedbackEvent`] rows.
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_feedback_events(&self) -> Result<Vec<FeedbackEvent>, StoreError> {
        load_feedback_events(&self.connection).map_err(StoreError::new)
    }

    /// Loads all reverted decision keys so sweeps never re-apply user-reverted mutations.
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_reverted_keys(&self) -> Result<BTreeSet<RevertKey>, StoreError> {
        load_reverted_keys(&self.connection).map_err(StoreError::new)
    }

    /// Loads previously promoted [`ScopedMessageId`]s for `sweep`.
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_promoted_message_ids(
        &self,
        sweep: &str,
    ) -> Result<BTreeSet<ScopedMessageId>, StoreError> {
        load_promoted_message_ids(&self.connection, sweep).map_err(StoreError::new)
    }

    /// Loads all cached [`MessageMeta`] rows across the profile.
    ///
    /// # Errors
    ///
    /// Propagates SQLite query errors.
    pub fn load_all_messages(&self) -> Result<Vec<MessageMeta>, StoreError> {
        load_all_messages(&self.connection).map_err(StoreError::new)
    }

    /// Atomically writes pre-encoded heartbeat bytes (`0o600`, `O_NOFOLLOW`, `fsync`).
    ///
    /// # Errors
    ///
    /// Propagates POSIX confinement write errors.
    pub fn write_heartbeat_bytes(&self, bytes: &[u8]) -> Result<(), StoreError> {
        let _ = write_atomic_private(
            self.dir_fd.as_fd(),
            &self.state_dir,
            HEARTBEAT_FILE_NAME,
            bytes,
        )
        .map_err(StoreError::new)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use tempfile::tempdir;

    use crate::domain::{ActionKind, LabelName};

    use super::*;

    #[test]
    fn read_only_store_opens_cleanly_on_cold_start() {
        let dir = tempdir().unwrap();
        let reader = ReadOnlyStore::open_or_empty(dir.path(), "corp").unwrap();
        let snapshot = reader.status_snapshot(5).unwrap();

        assert!(!snapshot.database_exists);
        assert_eq!(snapshot.pending_mutations, 0);
        assert_eq!(snapshot.recent_runs, Vec::new());
    }

    #[test]
    fn locked_store_rejects_mismatched_profile_name() {
        let dir = tempdir().unwrap();
        let writer = LockedTxnStore::open(dir.path(), "corp").unwrap();
        drop(writer);

        let mismatch = LockedTxnStore::open(dir.path(), "personal");
        assert!(mismatch.is_err());
    }

    #[test]
    fn write_ahead_ledger_records_pending_and_promotes_to_applied() {
        let dir = tempdir().unwrap();
        let mut store = LockedTxnStore::open(dir.path(), "corp").unwrap();
        let now = EpochSecs::from_secs(1_700_000_000);
        store.start_run("run-1", "sweep", now).unwrap();

        let mutation = ValidatedMutation::new(
            ScopedMessageId {
                account: AccountId::parse("corp").unwrap(),
                id: MessageId::parse("msg-42").unwrap(),
            },
            BTreeSet::from([LabelName::parse("@/done").unwrap()]),
            BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
            "calendar_dedup".to_owned(),
            ActionKind::Close,
            "superseded".to_owned(),
        )
        .unwrap();
        let ids = store
            .record_pending_mutations("run-1", &[mutation], &[None], now)
            .unwrap();
        let pending_before = store.count_pending_mutations().unwrap();

        store
            .update_mutation_statuses(&ids, MutationStatus::Applied)
            .unwrap();
        store.finish_run("run-1", now).unwrap();

        let applied = store
            .load_run_mutations("run-1", Some(MutationStatus::Applied))
            .unwrap();
        assert_eq!(pending_before, 1);
        assert_eq!(applied.len(), 1);
        assert_eq!(store.count_pending_mutations().unwrap(), 0);
    }

    #[test]
    fn composed_mutation_sources_preserve_per_sweep_promotion_and_revert_tracking() {
        let dir = tempdir().unwrap();
        let mut store = LockedTxnStore::open(dir.path(), "corp").unwrap();
        let now = EpochSecs::from_secs(1_700_000_000);
        let account = AccountId::parse("corp").unwrap();
        let message_id = MessageId::parse("msg-99").unwrap();
        let target = ScopedMessageId {
            account: account.clone(),
            id: message_id.clone(),
        };

        store.start_run("run-composed", "sweep", now).unwrap();
        let composed = ValidatedMutation::with_sources(
            target.clone(),
            BTreeSet::from([
                LabelName::parse("INBOX").unwrap(),
                LabelName::parse("@/todo").unwrap(),
                LabelName::parse("topic/dev").unwrap(),
            ]),
            BTreeSet::new(),
            "thread_continuity+resolver:tracker".to_owned(),
            ActionKind::Promote,
            vec![
                crate::domain::MutationSource {
                    sweep: "thread_continuity".to_owned(),
                    action_kind: ActionKind::Tag,
                },
                crate::domain::MutationSource {
                    sweep: "resolver:tracker".to_owned(),
                    action_kind: ActionKind::Promote,
                },
            ],
            "combined".to_owned(),
        )
        .unwrap();
        let row_ids = store
            .record_pending_mutations("run-composed", &[composed], &[None], now)
            .unwrap();
        store
            .update_mutation_statuses(&row_ids, MutationStatus::Applied)
            .unwrap();

        let promoted = store.load_promoted_message_ids("resolver:tracker").unwrap();
        store
            .update_mutation_statuses(&row_ids, MutationStatus::Reverted)
            .unwrap();
        let reverted = store.load_reverted_keys().unwrap();

        assert!(promoted.contains(&target));
        assert!(reverted.contains(&RevertKey {
            account: account.clone(),
            message_id: message_id.clone(),
            sweep: "thread_continuity".to_owned(),
            action_kind: ActionKind::Tag,
        }));
        assert!(reverted.contains(&RevertKey {
            account,
            message_id,
            sweep: "resolver:tracker".to_owned(),
            action_kind: ActionKind::Promote,
        }));
    }

    #[test]
    fn read_only_store_reads_populated_wal_and_rejects_profile_mismatch() {
        let dir = tempdir().unwrap();
        let mut writer = LockedTxnStore::open(dir.path(), "corp").unwrap();
        let now = EpochSecs::from_secs(1_700_000_000);
        let account = AccountId::parse("corp").unwrap();
        let target = ScopedMessageId {
            account: account.clone(),
            id: MessageId::parse("msg-wal").unwrap(),
        };
        writer
            .upsert_accounts(&[AccountConfig {
                id: account.clone(),
                email: crate::domain::EmailAddress::parse("me@example.com").unwrap(),
                aliases: vec![],
            }])
            .unwrap();
        writer
            .upsert_messages(
                &[MessageMeta {
                    account,
                    id: target.id.clone(),
                    thread_id: crate::domain::ThreadId::parse("thr-wal").unwrap(),
                    history_id: Some(12),
                    internal_date: now,
                    from: None,
                    to: vec![],
                    delivered_to: None,
                    list_id: None,
                    has_list_unsubscribe: false,
                    calendar_token: None,
                    subject: "WAL read".to_owned(),
                    snippet: String::new(),
                    label_names: BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
                }],
                now,
            )
            .unwrap();
        writer.start_run("run-wal", "sweep", now).unwrap();
        let mutation = ValidatedMutation::new(
            target,
            BTreeSet::from([LabelName::parse("@/done").unwrap()]),
            BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
            "docs_comments".to_owned(),
            ActionKind::Close,
            "resolved".to_owned(),
        )
        .unwrap();
        let _ = writer
            .record_pending_mutations("run-wal", &[mutation], &[None], now)
            .unwrap();

        let reader = ReadOnlyStore::open_or_empty(dir.path(), "corp").unwrap();
        let snapshot = reader.status_snapshot(10).unwrap();
        let mismatch = ReadOnlyStore::open_or_empty(dir.path(), "personal");

        assert!(snapshot.database_exists);
        assert_eq!(snapshot.pending_mutations, 1);
        assert_eq!(reader.load_all_messages().unwrap().len(), 1);
        assert!(mismatch.is_err());
    }
}
