//! Write-ahead mutation ledger (`pending -> applied/reverted/failed`), self-echo lookup, and run history.

use std::collections::BTreeSet;

use rusqlite::{Connection, params};

use crate::domain::{
    AccountId, ActionKind, EpochSecs, LabelName, MessageId, MutationStatus, RecordedMutation,
    RevertKey, RunSummary, ScopedMessageId, ValidatedMutation,
};

const DIR_ADD: &str = "add";
const DIR_REMOVE: &str = "remove";
const INSERT_MUTATION_LABEL_SQL: &str =
    "INSERT INTO mutation_labels (mutation_id, direction, label_name) VALUES (?1, ?2, ?3)";

/// Inserts a new run header row.
///
/// # Errors
///
/// Propagates SQLite insertion errors.
pub fn start_run(
    connection: &Connection,
    run_id: &str,
    command: &str,
    started_at: EpochSecs,
) -> Result<(), String> {
    connection
        .execute(
            "INSERT INTO runs (run_id, command, started_at_epoch) VALUES (?1, ?2, ?3)",
            params![run_id, command, started_at.as_i64()],
        )
        .map_err(|error| format!("failed to insert run `{run_id}`: {error}"))?;
    Ok(())
}

/// Marks a run finished at `finished_at`.
///
/// # Errors
///
/// Propagates SQLite update errors.
pub fn finish_run(
    connection: &Connection,
    run_id: &str,
    finished_at: EpochSecs,
) -> Result<(), String> {
    connection
        .execute(
            "UPDATE runs SET finished_at_epoch = ?1 WHERE run_id = ?2",
            params![finished_at.as_i64(), run_id],
        )
        .map_err(|error| format!("failed to finalize run `{run_id}`: {error}"))?;
    Ok(())
}

/// Records a batch of [`ValidatedMutation`] rows in `pending` state ahead of Gmail RPC execution,
/// alongside optional `reverts_mutation_id` source references (for [`ActionKind::Undo`] recovery).
///
/// # Errors
///
/// Returns an error if lengths mismatch or the SQLite transaction cannot be committed.
pub fn record_pending_mutations(
    connection: &mut Connection,
    run_id: &str,
    mutations: &[ValidatedMutation],
    reverts_mutation_ids: &[Option<i64>],
    recorded_at: EpochSecs,
) -> Result<Vec<i64>, String> {
    if mutations.len() != reverts_mutation_ids.len() {
        return Err("reverts_mutation_ids length mismatch".to_owned());
    }
    let transaction = connection
        .transaction()
        .map_err(|error| format!("failed to start pending mutation transaction: {error}"))?;
    let mut ids = Vec::with_capacity(mutations.len());
    for (mutation, &reverts_id) in mutations.iter().zip(reverts_mutation_ids) {
        transaction
            .execute(
                concat!(
                    "INSERT INTO mutations ",
                    "(run_id, account_id, message_id, sweep, action_kind, status, reason, recorded_at_epoch, reverts_mutation_id) ",
                    "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
                ),
                params![
                    run_id,
                    mutation.target().account.as_str(),
                    mutation.target().id.as_str(),
                    mutation.sweep(),
                    mutation.action_kind().as_str(),
                    MutationStatus::Pending.as_str(),
                    mutation.reason(),
                    recorded_at.as_i64(),
                    reverts_id,
                ],
            )
            .map_err(|error| format!("failed to insert pending mutation: {error}"))?;
        let row_id = transaction.last_insert_rowid();
        for label in mutation.add_labels() {
            transaction
                .execute(
                    INSERT_MUTATION_LABEL_SQL,
                    params![row_id, DIR_ADD, label.as_str()],
                )
                .map_err(|error| format!("failed to insert mutation add label: {error}"))?;
        }
        for label in mutation.remove_labels() {
            transaction
                .execute(
                    INSERT_MUTATION_LABEL_SQL,
                    params![row_id, DIR_REMOVE, label.as_str()],
                )
                .map_err(|error| format!("failed to insert mutation remove label: {error}"))?;
        }
        for source in mutation.sources() {
            transaction
                .execute(
                    "INSERT OR IGNORE INTO mutation_sources (mutation_id, sweep, action_kind) VALUES (?1, ?2, ?3)",
                    params![row_id, source.sweep.as_str(), source.action_kind.as_str()],
                )
                .map_err(|error| format!("failed to insert mutation source: {error}"))?;
        }
        ids.push(row_id);
    }
    transaction
        .commit()
        .map_err(|error| format!("failed to commit pending mutations: {error}"))?;
    Ok(ids)
}

/// Updates the status of specific mutation row IDs (`applied`, `reverted`, or `failed`).
///
/// # Errors
///
/// Propagates SQLite update errors.
pub fn update_mutation_statuses(
    connection: &mut Connection,
    mutation_ids: &[i64],
    status: MutationStatus,
) -> Result<(), String> {
    if mutation_ids.is_empty() {
        return Ok(());
    }
    let transaction = connection
        .transaction()
        .map_err(|error| format!("failed to start status update transaction: {error}"))?;
    for &row_id in mutation_ids {
        transaction
            .execute(
                "UPDATE mutations SET status = ?1 WHERE id = ?2",
                params![status.as_str(), row_id],
            )
            .map_err(|error| format!("failed to update mutation #{row_id}: {error}"))?;
    }
    transaction
        .commit()
        .map_err(|error| format!("failed to commit mutation status updates: {error}"))?;
    Ok(())
}

/// Loads all mutations recorded under `run_id` (optionally filtered by status).
///
/// # Errors
///
/// Returns an error if SQLite queries or stored identifiers are malformed.
pub fn load_run_mutations(
    connection: &Connection,
    run_id: &str,
    status_filter: Option<MutationStatus>,
) -> Result<Vec<RecordedMutation>, String> {
    let mut statement = connection
        .prepare(concat!(
            "SELECT id, run_id, account_id, message_id, sweep, action_kind, status, reason, recorded_at_epoch, reverts_mutation_id ",
            "FROM mutations WHERE run_id = ?1 ORDER BY id ASC"
        ))
        .map_err(|error| format!("failed to prepare run mutations query: {error}"))?;

    let rows = statement
        .query_map([run_id], map_mutation_row)
        .map_err(|error| format!("failed to query mutations for `{run_id}`: {error}"))?;
    collect_and_hydrate(connection, rows, status_filter)
}

/// Loads all lingering `pending` mutations across all runs.
///
/// # Errors
///
/// Returns an error if SQLite queries fail.
pub fn load_pending_mutations(connection: &Connection) -> Result<Vec<RecordedMutation>, String> {
    let mut statement = connection
        .prepare(concat!(
            "SELECT id, run_id, account_id, message_id, sweep, action_kind, status, reason, recorded_at_epoch, reverts_mutation_id ",
            "FROM mutations WHERE status = 'pending' ORDER BY id ASC"
        ))
        .map_err(|error| format!("failed to prepare pending mutations query: {error}"))?;

    let rows = statement
        .query_map([], map_mutation_row)
        .map_err(|error| format!("failed to query pending mutations: {error}"))?;
    collect_and_hydrate(connection, rows, Some(MutationStatus::Pending))
}

/// Loads `pending` and `applied` mutations for one `target` message to suppress self-echoes and
/// auto-promote matching `pending -> applied` rows during `Engine::sync`.
///
/// # Errors
///
/// Returns an error if SQLite queries fail.
pub fn load_message_mutations(
    connection: &Connection,
    target: &ScopedMessageId,
) -> Result<Vec<RecordedMutation>, String> {
    let mut statement = connection
        .prepare(concat!(
            "SELECT id, run_id, account_id, message_id, sweep, action_kind, status, reason, recorded_at_epoch, reverts_mutation_id ",
            "FROM mutations WHERE account_id = ?1 AND message_id = ?2 ",
            "AND status IN ('pending', 'applied') ORDER BY id DESC"
        ))
        .map_err(|error| format!("failed to prepare message mutations query: {error}"))?;

    let rows = statement
        .query_map(
            params![target.account.as_str(), target.id.as_str()],
            map_mutation_row,
        )
        .map_err(|error| format!("failed to query message mutations: {error}"))?;
    collect_and_hydrate(connection, rows, None)
}

/// Returns the count of currently `pending` mutation rows.
///
/// # Errors
///
/// Propagates SQLite query errors.
pub fn count_pending_mutations(connection: &Connection) -> Result<usize, String> {
    let raw: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM mutations WHERE status = 'pending'",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("failed to count pending mutations: {error}"))?;
    Ok(usize::try_from(raw).unwrap_or(0))
}

/// Loads all previously reverted `(account, message_id, sweep, action_kind)` keys so sweeps do
/// not re-apply user-reverted decisions.
///
/// # Errors
///
/// Propagates SQLite query or identifier decoding errors.
pub fn load_reverted_keys(connection: &Connection) -> Result<BTreeSet<RevertKey>, String> {
    let mut statement = connection
        .prepare(concat!(
            "SELECT DISTINCT m.account_id AS account_id, m.message_id AS message_id, ",
            "  COALESCE(s.sweep, m.sweep) AS sweep, ",
            "  COALESCE(s.action_kind, m.action_kind) AS action_kind ",
            "FROM mutations m LEFT JOIN mutation_sources s ON s.mutation_id = m.id ",
            "WHERE m.status = 'reverted'"
        ))
        .map_err(|error| format!("failed to prepare reverted keys query: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>("account_id")?,
                row.get::<_, String>("message_id")?,
                row.get::<_, String>("sweep")?,
                row.get::<_, String>("action_kind")?,
            ))
        })
        .map_err(|error| format!("failed to query reverted keys: {error}"))?;

    let mut keys = BTreeSet::new();
    for row_result in rows {
        let (raw_account, raw_message, sweep, raw_action) =
            row_result.map_err(|error| format!("failed to decode reverted key: {error}"))?;
        let account = AccountId::parse(&raw_account).map_err(|error| error.to_string())?;
        let message_id = MessageId::parse(&raw_message).map_err(|error| error.to_string())?;
        let action_kind = ActionKind::parse(&raw_action)
            .ok_or_else(|| format!("corrupt action_kind `{raw_action}` in reverted ledger row"))?;
        keys.insert(RevertKey {
            account,
            message_id,
            sweep,
            action_kind,
        });
    }
    Ok(keys)
}

/// Loads all [`ScopedMessageId`]s previously promoted by `sweep` (`pending` or `applied`) so
/// at-most-once promotion sweeps never re-promote an already handled message.
///
/// # Errors
///
/// Propagates SQLite query or identifier decoding errors.
pub fn load_promoted_message_ids(
    connection: &Connection,
    sweep: &str,
) -> Result<BTreeSet<ScopedMessageId>, String> {
    let mut statement = connection
        .prepare(concat!(
            "SELECT DISTINCT m.account_id AS account_id, m.message_id AS message_id ",
            "FROM mutations m LEFT JOIN mutation_sources s ON s.mutation_id = m.id ",
            "WHERE m.status IN ('pending', 'applied') ",
            "  AND COALESCE(s.sweep, m.sweep) = ?1 ",
            "  AND COALESCE(s.action_kind, m.action_kind) = 'promote'"
        ))
        .map_err(|error| format!("failed to prepare promoted ids query: {error}"))?;
    let rows = statement
        .query_map([sweep], |row| {
            Ok((
                row.get::<_, String>("account_id")?,
                row.get::<_, String>("message_id")?,
            ))
        })
        .map_err(|error| format!("failed to query promoted ids for `{sweep}`: {error}"))?;

    let mut promoted = BTreeSet::new();
    for row_result in rows {
        let (raw_account, raw_message) =
            row_result.map_err(|error| format!("failed to decode promoted id: {error}"))?;
        promoted.insert(ScopedMessageId {
            account: AccountId::parse(&raw_account).map_err(|error| error.to_string())?,
            id: MessageId::parse(&raw_message).map_err(|error| error.to_string())?,
        });
    }
    Ok(promoted)
}

/// Lists up to `limit` most recent runs with per-status mutation counts for `minbox status`.
///
/// # Errors
///
/// Propagates SQLite query errors.
pub fn list_recent_runs(connection: &Connection, limit: usize) -> Result<Vec<RunSummary>, String> {
    let limit_i64 = i64::try_from(limit).unwrap_or(20);
    let mut statement = connection
        .prepare(concat!(
            "SELECT r.run_id AS run_id, r.command AS command, ",
            "  r.started_at_epoch AS started_at_epoch, r.finished_at_epoch AS finished_at_epoch, ",
            "  COALESCE(SUM(CASE WHEN m.status = 'applied' THEN 1 ELSE 0 END), 0) AS applied_count, ",
            "  COALESCE(SUM(CASE WHEN m.status = 'pending' THEN 1 ELSE 0 END), 0) AS pending_count, ",
            "  COALESCE(SUM(CASE WHEN m.status = 'failed' THEN 1 ELSE 0 END), 0) AS failed_count, ",
            "  COALESCE(SUM(CASE WHEN m.status = 'reverted' THEN 1 ELSE 0 END), 0) AS reverted_count ",
            "FROM runs r LEFT JOIN mutations m ON r.run_id = m.run_id ",
            "GROUP BY r.run_id ORDER BY r.started_at_epoch DESC, r.rowid DESC LIMIT ?1"
        ))
        .map_err(|error| format!("failed to prepare recent runs query: {error}"))?;

    let rows = statement
        .query_map([limit_i64], |row| {
            let finished: Option<i64> = row.get("finished_at_epoch")?;
            let applied: i64 = row.get("applied_count")?;
            let pending: i64 = row.get("pending_count")?;
            let failed: i64 = row.get("failed_count")?;
            let reverted: i64 = row.get("reverted_count")?;
            Ok(RunSummary {
                run_id: row.get("run_id")?,
                command: row.get("command")?,
                started_at: EpochSecs::from_secs(row.get("started_at_epoch")?),
                finished_at: finished.map(EpochSecs::from_secs),
                applied_count: usize::try_from(applied).unwrap_or(0),
                pending_count: usize::try_from(pending).unwrap_or(0),
                failed_count: usize::try_from(failed).unwrap_or(0),
                reverted_count: usize::try_from(reverted).unwrap_or(0),
            })
        })
        .map_err(|error| format!("failed to query recent runs: {error}"))?;

    let mut summaries = Vec::new();
    for item in rows {
        summaries.push(item.map_err(|error| format!("failed to decode run summary: {error}"))?);
    }
    Ok(summaries)
}

struct RawMutationRow {
    id: i64,
    run_id: String,
    account_id: String,
    message_id: String,
    sweep: String,
    action_kind: String,
    status: String,
    reason: String,
    recorded_at_epoch: i64,
    reverts_mutation_id: Option<i64>,
}

fn map_mutation_row(row: &rusqlite::Row<'_>) -> Result<RawMutationRow, rusqlite::Error> {
    Ok(RawMutationRow {
        id: row.get("id")?,
        run_id: row.get("run_id")?,
        account_id: row.get("account_id")?,
        message_id: row.get("message_id")?,
        sweep: row.get("sweep")?,
        action_kind: row.get("action_kind")?,
        status: row.get("status")?,
        reason: row.get("reason")?,
        recorded_at_epoch: row.get("recorded_at_epoch")?,
        reverts_mutation_id: row.get("reverts_mutation_id")?,
    })
}

fn collect_and_hydrate(
    connection: &Connection,
    rows: impl Iterator<Item = Result<RawMutationRow, rusqlite::Error>>,
    status_filter: Option<MutationStatus>,
) -> Result<Vec<RecordedMutation>, String> {
    let mut records = Vec::new();
    for raw_result in rows {
        let raw = raw_result.map_err(|error| format!("failed to decode mutation row: {error}"))?;
        let status = MutationStatus::parse(&raw.status)
            .ok_or_else(|| format!("corrupt mutation status `{}` in ledger", raw.status))?;
        if status_filter.is_some_and(|wanted| wanted != status) {
            continue;
        }
        let action_kind = ActionKind::parse(&raw.action_kind)
            .ok_or_else(|| format!("corrupt action_kind `{}` in ledger", raw.action_kind))?;
        let account = AccountId::parse(&raw.account_id).map_err(|error| error.to_string())?;
        let id = MessageId::parse(&raw.message_id).map_err(|error| error.to_string())?;
        let labels = load_mutation_labels(connection, raw.id)?;
        records.push(RecordedMutation {
            id: raw.id,
            run_id: raw.run_id,
            target: ScopedMessageId { account, id },
            sweep: raw.sweep,
            action_kind,
            status,
            add_labels: labels.add_labels,
            remove_labels: labels.remove_labels,
            reverts_mutation_id: raw.reverts_mutation_id,
            reason: raw.reason,
            recorded_at: EpochSecs::from_secs(raw.recorded_at_epoch),
        });
    }
    Ok(records)
}

struct MutationLabels {
    add_labels: BTreeSet<LabelName>,
    remove_labels: BTreeSet<LabelName>,
}

fn load_mutation_labels(
    connection: &Connection,
    mutation_id: i64,
) -> Result<MutationLabels, String> {
    let mut statement = connection
        .prepare("SELECT direction, label_name FROM mutation_labels WHERE mutation_id = ?1")
        .map_err(|error| format!("failed to prepare mutation_labels query: {error}"))?;
    let rows = statement
        .query_map([mutation_id], |row| {
            Ok((
                row.get::<_, String>("direction")?,
                row.get::<_, String>("label_name")?,
            ))
        })
        .map_err(|error| format!("failed to query mutation_labels: {error}"))?;

    let mut add_labels = BTreeSet::new();
    let mut remove_labels = BTreeSet::new();
    for row_result in rows {
        let (direction, raw_label) =
            row_result.map_err(|error| format!("failed to decode mutation label: {error}"))?;
        let label = LabelName::parse(&raw_label).map_err(|error| error.to_string())?;
        if direction == DIR_ADD {
            add_labels.insert(label);
        } else if direction == DIR_REMOVE {
            remove_labels.insert(label);
        } else {
            return Err(format!(
                "corrupt mutation_labels direction `{direction}` for mutation #{mutation_id}"
            ));
        }
    }
    Ok(MutationLabels {
        add_labels,
        remove_labels,
    })
}
