//! Transactional write-ahead label mutation execution, lazy `ensure_labels`, `undo`, and `reconcile`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crate::codec::encode_heartbeat;
use crate::domain::{
    AccountId, AccountLabelId, BatchOutcome, CancelToken, LabelName, LabelSpec, LiveLabel,
    MailboxTransport, MessageId, MessageMeta, MutationStatus, ProfileConfig, ReconcileOutcome,
    RecordedMutation, RunHeartbeat, ScopedMessageId, TransportError, UndoOutcome, UndoPlan,
    ValidatedMutation, plan_undo_mutation,
};
use crate::store::{LockedTxnStore, ReadOnlyStore, now_epoch_secs};

const MAX_RATE_LIMIT_RETRIES: usize = 3;
const INITIAL_BACKOFF: Duration = Duration::from_secs(2);
const BACKOFF_POLL_SLICE: Duration = Duration::from_millis(50);
const TX_BATCH_CHUNK_SIZE: usize = 100;
static RUN_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Outcome of executing a batch of [`ValidatedMutation`]s write-ahead.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TxApplyOutcome {
    /// Mutations confirmed applied on Gmail.
    pub applied: usize,
    /// Mutations permanently rejected by Gmail (`failed`).
    pub failed: usize,
    /// Mutations left in `pending` state due to uncertain transport outcomes.
    pub pending: usize,
    /// Labels lazily created before execution.
    pub created_labels: Vec<LabelName>,
    /// Non-fatal per-message diagnostics.
    pub warnings: Vec<String>,
}

/// Filters scoping `minbox undo` to specific accounts, messages, or sweeps.
#[derive(Debug, Clone, Default)]
pub struct UndoFilter {
    /// Optional account filter.
    pub account: Option<AccountId>,
    /// Optional single message ID filter.
    pub message_id: Option<MessageId>,
    /// Optional sweep name filter.
    pub sweep: Option<String>,
    /// Bypass drift checks and strip conflicting `@/` statuses.
    pub force: bool,
    /// Preview planned reverts without mutating Gmail or SQLite.
    pub dry_run: bool,
}

/// Generates a monotonic UTC run identifier suitable for `runs.run_id`.
#[must_use]
pub fn make_run_id(command: &str) -> String {
    let now = now_epoch_secs().as_i64();
    let sequence = RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("{command}-{now}-{}-{sequence}", std::process::id())
}

/// Ensures every user label referenced by `mutations` exists on its target account (creating
/// missing labels parents-first via `LabelAdmin`) and executes all mutations grouped by
/// `(AccountId, sorted_add_ids, sorted_remove_ids)` write-ahead in SQLite.
///
/// # Errors
///
/// Returns a descriptive error on store failure, fatal auth error, or signal cancellation.
pub fn apply_mutations_write_ahead(
    profile: &ProfileConfig,
    store: &mut LockedTxnStore,
    transport: &dyn MailboxTransport,
    run_id: &str,
    mutations: &[ValidatedMutation],
    cancel: &CancelToken,
) -> Result<TxApplyOutcome, String> {
    let reverts = vec![None; mutations.len()];
    apply_mutations_with_reverts(
        profile, store, transport, run_id, mutations, &reverts, cancel,
    )
}

/// Previews `minbox undo --dry-run` strictly read-only via [`ReadOnlyStore`].
///
/// # Errors
///
/// Returns an error if read-only store queries, transport lookups, or cancellation fails.
pub fn undo_run_dry_run(
    reader: &ReadOnlyStore,
    transport: &dyn MailboxTransport,
    target_run_id: &str,
    filter: &UndoFilter,
    cancel: &CancelToken,
) -> Result<UndoOutcome, String> {
    let candidates = reader
        .load_run_mutations(target_run_id, Some(MutationStatus::Applied))
        .map_err(|error| error.to_string())?;
    let matching: Vec<RecordedMutation> = candidates
        .into_iter()
        .filter(|row| matches_undo_filter(row, filter))
        .collect();

    let mut outcome = UndoOutcome {
        target_run_id: target_run_id.to_owned(),
        ..UndoOutcome::default()
    };
    if matching.is_empty() {
        return Ok(outcome);
    }
    let live_by_scoped = fetch_live_meta_readonly(transport, &matching, cancel)?;
    let planned = plan_undo_entries(&matching, &live_by_scoped, filter, &mut outcome);
    outcome.reverted = planned.inverse_mutations.len();
    Ok(outcome)
}

/// Reverts `applied` mutations from `target_run_id`, checking live Gmail labels for drift unless
/// `filter.force` is set.
///
/// # Errors
///
/// Returns an error if the store, transport, or cancellation fails.
pub fn undo_run(
    profile: &ProfileConfig,
    store: &mut LockedTxnStore,
    transport: &dyn MailboxTransport,
    target_run_id: &str,
    filter: &UndoFilter,
    cancel: &CancelToken,
) -> Result<UndoOutcome, String> {
    let candidates = store
        .load_run_mutations(target_run_id, Some(MutationStatus::Applied))
        .map_err(|error| error.to_string())?;
    let matching: Vec<RecordedMutation> = candidates
        .into_iter()
        .filter(|row| matches_undo_filter(row, filter))
        .collect();

    let mut outcome = UndoOutcome {
        target_run_id: target_run_id.to_owned(),
        ..UndoOutcome::default()
    };
    if matching.is_empty() {
        return Ok(outcome);
    }

    let live_by_scoped = fetch_live_meta_for_rows(store, transport, &matching, cancel)?;
    let planned = plan_undo_entries(&matching, &live_by_scoped, filter, &mut outcome);
    let inverse_mutations = planned.inverse_mutations;
    let source_row_ids = planned.source_row_ids;

    if filter.dry_run {
        outcome.reverted = inverse_mutations.len();
        return Ok(outcome);
    }
    if inverse_mutations.is_empty() {
        return Ok(outcome);
    }

    let undo_run_id = make_run_id("undo");
    let now = now_epoch_secs();
    store
        .start_run(&undo_run_id, "undo", now)
        .map_err(|error| error.to_string())?;
    let reverts: Vec<Option<i64>> = source_row_ids.into_iter().map(Some).collect();
    let tx_outcome = match apply_mutations_with_reverts(
        profile,
        store,
        transport,
        &undo_run_id,
        &inverse_mutations,
        &reverts,
        cancel,
    ) {
        Ok(result) => result,
        Err(error) => {
            let _ = store.finish_run(&undo_run_id, now_epoch_secs());
            let _ = write_profile_heartbeat(profile, store, &undo_run_id, "undo", false, 0);
            return Err(error);
        }
    };

    let finished_at = now_epoch_secs();
    store
        .finish_run(&undo_run_id, finished_at)
        .map_err(|error| error.to_string())?;
    write_profile_heartbeat(
        profile,
        store,
        &undo_run_id,
        "undo",
        tx_outcome.failed == 0 && tx_outcome.pending == 0,
        tx_outcome.applied,
    )?;

    outcome.undo_run_id = undo_run_id;
    outcome.reverted = tx_outcome.applied;
    outcome.failed_or_pending = tx_outcome.failed + tx_outcome.pending;
    outcome.notes.extend(tx_outcome.warnings);
    Ok(outcome)
}

/// Previews `minbox reconcile --dry-run` strictly read-only via [`ReadOnlyStore`].
///
/// # Errors
///
/// Returns an error on store, transport, or cancellation failures.
pub fn reconcile_pending_dry_run(
    reader: &ReadOnlyStore,
    transport: &dyn MailboxTransport,
    cancel: &CancelToken,
) -> Result<ReconcileOutcome, String> {
    let pending_rows = reader
        .load_pending_mutations()
        .map_err(|error| error.to_string())?;
    let mut outcome = ReconcileOutcome {
        inspected: pending_rows.len(),
        dry_run: true,
        ..ReconcileOutcome::default()
    };
    if pending_rows.is_empty() {
        return Ok(outcome);
    }
    let live_by_scoped = fetch_live_meta_readonly(transport, &pending_rows, cancel)?;
    for row in &pending_rows {
        match live_by_scoped.get(&row.target) {
            Some(meta) if mutation_state_matches_live(row, &meta.label_names) => {
                outcome.promoted_applied += 1;
            }
            _ => {
                outcome.marked_failed += 1;
            }
        }
    }
    Ok(outcome)
}

/// Reconciles lingering `pending` ledger mutations against live Gmail labels, promoting matches
/// to `applied` and non-matches (or expunged messages) to `failed`.
///
/// # Errors
///
/// Returns an error on store, transport, or cancellation failures.
pub fn reconcile_pending(
    profile: &ProfileConfig,
    store: &mut LockedTxnStore,
    transport: &dyn MailboxTransport,
    dry_run: bool,
    cancel: &CancelToken,
) -> Result<ReconcileOutcome, String> {
    let pending_rows = store
        .load_pending_mutations()
        .map_err(|error| error.to_string())?;
    let mut outcome = ReconcileOutcome {
        inspected: pending_rows.len(),
        dry_run,
        ..ReconcileOutcome::default()
    };
    if pending_rows.is_empty() {
        return Ok(outcome);
    }

    let live_by_scoped = fetch_live_meta_for_rows(store, transport, &pending_rows, cancel)?;
    let mut applied_ids = Vec::new();
    let mut reverted_source_ids = Vec::new();
    let mut failed_ids = Vec::new();
    let mut expunged_by_account: BTreeMap<AccountId, Vec<MessageId>> = BTreeMap::new();
    let mut refreshed_metas = Vec::new();

    for row in &pending_rows {
        let Some(live_meta) = live_by_scoped.get(&row.target) else {
            failed_ids.push(row.id);
            expunged_by_account
                .entry(row.target.account.clone())
                .or_default()
                .push(row.target.id.clone());
            continue;
        };
        refreshed_metas.push(live_meta.clone());
        if mutation_state_matches_live(row, &live_meta.label_names) {
            applied_ids.push(row.id);
            if let Some(source_id) = row.reverts_mutation_id {
                reverted_source_ids.push(source_id);
            }
        } else {
            failed_ids.push(row.id);
        }
    }

    outcome.promoted_applied = applied_ids.len();
    outcome.marked_failed = failed_ids.len();

    if !dry_run {
        let run_id = make_run_id("reconcile");
        let started_at = now_epoch_secs();
        store
            .start_run(&run_id, "reconcile", started_at)
            .map_err(|error| error.to_string())?;
        store
            .update_mutation_statuses(&applied_ids, MutationStatus::Applied)
            .map_err(|error| error.to_string())?;
        store
            .update_mutation_statuses(&reverted_source_ids, MutationStatus::Reverted)
            .map_err(|error| error.to_string())?;
        store
            .update_mutation_statuses(&failed_ids, MutationStatus::Failed)
            .map_err(|error| error.to_string())?;
        if !refreshed_metas.is_empty() {
            let _ = store
                .upsert_messages(&refreshed_metas, now_epoch_secs())
                .map_err(|error| error.to_string())?;
        }
        for (account, deleted_ids) in expunged_by_account {
            let _ = store
                .delete_messages(&account, &deleted_ids)
                .map_err(|error| error.to_string())?;
        }
        store
            .finish_run(&run_id, now_epoch_secs())
            .map_err(|error| error.to_string())?;
        write_profile_heartbeat(
            profile,
            store,
            &run_id,
            "reconcile",
            outcome.still_pending == 0,
            outcome.promoted_applied,
        )?;
    }

    Ok(outcome)
}

/// Returns `true` when `live_labels` reflects the post-state of `recorded` (all `add_labels`
/// present and all `remove_labels` absent).
#[must_use]
pub fn mutation_state_matches_live(
    recorded: &RecordedMutation,
    live_labels: &BTreeSet<LabelName>,
) -> bool {
    let all_added = recorded
        .add_labels
        .iter()
        .all(|label| live_labels.contains(label));
    let all_removed = recorded
        .remove_labels
        .iter()
        .all(|label| !live_labels.contains(label));
    all_added && all_removed
}

/// Encodes and atomically writes `heartbeat.json` under the profile's confined state directory.
///
/// # Errors
///
/// Returns an error if encoding or atomic write fails.
pub fn write_profile_heartbeat(
    profile: &ProfileConfig,
    store: &LockedTxnStore,
    run_id: &str,
    command: &str,
    ok: bool,
    applied_count: usize,
) -> Result<(), String> {
    let pending_count = store
        .count_pending_mutations()
        .map_err(|error| error.to_string())?;
    let heartbeat = RunHeartbeat {
        profile_name: profile.profile_name.clone(),
        last_run_id: run_id.to_owned(),
        command: command.to_owned(),
        finished_at: now_epoch_secs(),
        ok,
        applied_count,
        pending_count,
    };
    let bytes = encode_heartbeat(&heartbeat).map_err(|error| error.to_string())?;
    store
        .write_heartbeat_bytes(&bytes)
        .map_err(|error| error.to_string())
}

struct PlannedUndoEntries {
    inverse_mutations: Vec<ValidatedMutation>,
    source_row_ids: Vec<i64>,
}

fn apply_mutations_with_reverts(
    profile: &ProfileConfig,
    store: &mut LockedTxnStore,
    transport: &dyn MailboxTransport,
    run_id: &str,
    mutations: &[ValidatedMutation],
    reverts_mutation_ids: &[Option<i64>],
    cancel: &CancelToken,
) -> Result<TxApplyOutcome, String> {
    let mut outcome = TxApplyOutcome::default();
    if mutations.is_empty() {
        return Ok(outcome);
    }

    let label_maps = ensure_labels_for_mutations(
        profile,
        store,
        transport,
        mutations,
        cancel,
        &mut outcome.created_labels,
    )?;

    let mut grouped: BTreeMap<BatchGroupKey, Vec<PlannedChunkEntry<'_>>> = BTreeMap::new();
    for (mutation, &reverts_id) in mutations.iter().zip(reverts_mutation_ids) {
        let account = &mutation.target().account;
        let name_to_id = label_maps.get(account).ok_or_else(|| {
            format!("missing label map for account `{account}` after ensure_labels")
        })?;
        let add_ids = resolve_required_label_ids(mutation.add_labels(), name_to_id)?;
        let remove_ids = resolve_optional_label_ids(mutation.remove_labels(), name_to_id)?;
        if add_ids.is_empty() && remove_ids.is_empty() {
            continue;
        }
        grouped
            .entry(BatchGroupKey {
                account: account.clone(),
                add_ids,
                remove_ids,
            })
            .or_default()
            .push(PlannedChunkEntry {
                mutation,
                reverts_id,
            });
    }

    for (group_key, entries) in grouped {
        for chunk in entries.chunks(TX_BATCH_CHUNK_SIZE) {
            cancel.check().map_err(|error| error.to_string())?;
            let chunk_mutations: Vec<ValidatedMutation> =
                chunk.iter().map(|entry| entry.mutation.clone()).collect();
            let chunk_reverts: Vec<Option<i64>> =
                chunk.iter().map(|entry| entry.reverts_id).collect();
            let row_ids = store
                .record_pending_mutations(
                    run_id,
                    &chunk_mutations,
                    &chunk_reverts,
                    now_epoch_secs(),
                )
                .map_err(|error| error.to_string())?;

            let pending_entries: Vec<PendingEntry<'_>> = chunk
                .iter()
                .zip(row_ids)
                .map(|(planned, row_id)| PendingEntry {
                    row_id,
                    reverts_id: planned.reverts_id,
                    mutation: planned.mutation,
                })
                .collect();
            let message_ids: Vec<MessageId> = pending_entries
                .iter()
                .map(|entry| entry.mutation.target().id.clone())
                .collect();
            let batch_outcome = call_batch_modify_with_backoff(
                transport,
                &group_key.account,
                &message_ids,
                &group_key.add_ids,
                &group_key.remove_ids,
                cancel,
            )?;
            record_batch_outcome(store, &pending_entries, &batch_outcome, &mut outcome)?;
        }
    }

    Ok(outcome)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct BatchGroupKey {
    account: AccountId,
    add_ids: Vec<AccountLabelId>,
    remove_ids: Vec<AccountLabelId>,
}

struct PlannedChunkEntry<'a> {
    mutation: &'a ValidatedMutation,
    reverts_id: Option<i64>,
}

struct PendingEntry<'a> {
    row_id: i64,
    reverts_id: Option<i64>,
    mutation: &'a ValidatedMutation,
}

fn ensure_labels_for_mutations(
    profile: &ProfileConfig,
    store: &mut LockedTxnStore,
    transport: &dyn MailboxTransport,
    mutations: &[ValidatedMutation],
    cancel: &CancelToken,
    created_labels: &mut Vec<LabelName>,
) -> Result<BTreeMap<AccountId, BTreeMap<LabelName, AccountLabelId>>, String> {
    let mut needed_by_account: BTreeMap<AccountId, BTreeSet<LabelName>> = BTreeMap::new();
    for mutation in mutations {
        let entry = needed_by_account
            .entry(mutation.target().account.clone())
            .or_default();
        // Only create missing labels that are being ADDED; never recreate deleted labels listed
        // solely in `remove_labels`.
        for label in mutation.add_labels() {
            if !label.is_system() {
                entry.insert(label.clone());
            }
        }
    }

    let mut maps = BTreeMap::new();
    for (account, needed_names) in needed_by_account {
        let mut live = store
            .load_account_labels(&account)
            .map_err(|error| error.to_string())?;
        if live.is_empty() {
            live = transport
                .list_labels(&account, cancel)
                .map_err(|error| error.to_string())?;
            store
                .replace_account_labels(&account, &live, now_epoch_secs())
                .map_err(|error| error.to_string())?;
        }

        let mut existing: BTreeMap<LabelName, AccountLabelId> = live
            .iter()
            .map(|label| (label.name.clone(), label.id.clone()))
            .collect();

        let mut missing = compute_missing_labels(&needed_names, &existing);
        if !missing.is_empty() {
            // Refresh live labels from Gmail before creating anything so externally created labels
            // never cause HTTP 409 conflicts.
            live = transport
                .list_labels(&account, cancel)
                .map_err(|error| error.to_string())?;
            store
                .replace_account_labels(&account, &live, now_epoch_secs())
                .map_err(|error| error.to_string())?;
            existing = live
                .iter()
                .map(|label| (label.name.clone(), label.id.clone()))
                .collect();
            missing = compute_missing_labels(&needed_names, &existing);
        }

        if !missing.is_empty() {
            for label_name in missing {
                let spec = profile
                    .vocab
                    .get(&label_name)
                    .cloned()
                    .unwrap_or_else(|| LabelSpec {
                        name: label_name.clone(),
                        scope_note: String::new(),
                        color: None,
                        label_list_visibility: None,
                        message_list_visibility: None,
                        implies: Vec::new(),
                        renamed_from: None,
                        lazy: true,
                    });
                let created = transport
                    .create_label(&account, &spec, cancel)
                    .map_err(|error| error.to_string())?;
                existing.insert(created.name.clone(), created.id.clone());
                live.push(created);
                created_labels.push(label_name);
                store
                    .replace_account_labels(&account, &live, now_epoch_secs())
                    .map_err(|error| error.to_string())?;
            }
        }
        maps.insert(account, existing);
    }
    Ok(maps)
}

fn compute_missing_labels(
    needed_names: &BTreeSet<LabelName>,
    existing: &BTreeMap<LabelName, AccountLabelId>,
) -> Vec<LabelName> {
    let mut missing = Vec::new();
    for name in needed_names {
        for ancestor in name.ancestors() {
            if !existing.contains_key(&ancestor) && !missing.contains(&ancestor) {
                missing.push(ancestor);
            }
        }
        if !existing.contains_key(name) && !missing.contains(name) {
            missing.push(name.clone());
        }
    }
    missing.sort_by(|left, right| {
        left.depth()
            .cmp(&right.depth())
            .then_with(|| left.cmp(right))
    });
    missing
}

fn resolve_required_label_ids(
    names: &BTreeSet<LabelName>,
    name_to_id: &BTreeMap<LabelName, AccountLabelId>,
) -> Result<Vec<AccountLabelId>, String> {
    let mut ids = Vec::with_capacity(names.len());
    for name in names {
        if name.is_system() {
            ids.push(AccountLabelId::parse(name.as_str()).map_err(|error| error.to_string())?);
        } else if let Some(id) = name_to_id.get(name) {
            ids.push(id.clone());
        } else {
            return Err(format!("unresolved label `{name}` after ensure_labels"));
        }
    }
    ids.sort();
    Ok(ids)
}

fn resolve_optional_label_ids(
    names: &BTreeSet<LabelName>,
    name_to_id: &BTreeMap<LabelName, AccountLabelId>,
) -> Result<Vec<AccountLabelId>, String> {
    let mut ids = Vec::with_capacity(names.len());
    for name in names {
        if name.is_system() {
            ids.push(AccountLabelId::parse(name.as_str()).map_err(|error| error.to_string())?);
        } else if let Some(id) = name_to_id.get(name) {
            ids.push(id.clone());
        }
    }
    ids.sort();
    Ok(ids)
}

fn call_batch_modify_with_backoff(
    transport: &dyn MailboxTransport,
    account: &AccountId,
    message_ids: &[MessageId],
    add_ids: &[AccountLabelId],
    remove_ids: &[AccountLabelId],
    cancel: &CancelToken,
) -> Result<BatchOutcome, String> {
    let mut backoff = INITIAL_BACKOFF;
    let mut attempt = 0usize;
    loop {
        cancel.check().map_err(|error| error.to_string())?;
        match transport.batch_modify(account, message_ids, add_ids, remove_ids, cancel) {
            Ok(outcome) => return Ok(outcome),
            Err(TransportError::RateLimited { retry_after, .. })
                if attempt < MAX_RATE_LIMIT_RETRIES =>
            {
                let delay = retry_after.unwrap_or(backoff);
                sleep_interruptible(delay, cancel)?;
                backoff = backoff.saturating_mul(2);
                attempt += 1;
            }
            Err(TransportError::Uncertain(detail)) => {
                if cancel.is_cancelled() {
                    return Err(detail);
                }
                return Ok(BatchOutcome {
                    committed: Vec::new(),
                    rejected: Vec::new(),
                    uncertain: message_ids.to_vec(),
                });
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}

fn sleep_interruptible(duration: Duration, cancel: &CancelToken) -> Result<(), String> {
    let mut remaining = duration;
    while !remaining.is_zero() {
        cancel.check().map_err(|error| error.to_string())?;
        let slice = remaining.min(BACKOFF_POLL_SLICE);
        thread::sleep(slice);
        remaining = remaining.saturating_sub(slice);
    }
    Ok(())
}

fn record_batch_outcome(
    store: &mut LockedTxnStore,
    entries: &[PendingEntry<'_>],
    batch_outcome: &BatchOutcome,
    summary: &mut TxApplyOutcome,
) -> Result<(), String> {
    let entry_by_message: BTreeMap<&MessageId, &PendingEntry<'_>> = entries
        .iter()
        .map(|entry| (&entry.mutation.target().id, entry))
        .collect();

    let mut committed_row_ids = Vec::new();
    let mut reverted_source_ids = Vec::new();
    let mut committed_mutations = Vec::new();
    for id in &batch_outcome.committed {
        if let Some(entry) = entry_by_message.get(id) {
            committed_row_ids.push(entry.row_id);
            committed_mutations.push(entry.mutation);
            if let Some(source_id) = entry.reverts_id {
                reverted_source_ids.push(source_id);
            }
        }
    }
    let failed_row_ids: Vec<i64> = batch_outcome
        .rejected
        .iter()
        .filter_map(|(id, detail)| {
            summary.warnings.push(format!("rejected {id}: {detail}"));
            entry_by_message.get(id).map(|entry| entry.row_id)
        })
        .collect();

    store
        .update_mutation_statuses(&committed_row_ids, MutationStatus::Applied)
        .map_err(|error| error.to_string())?;
    store
        .update_mutation_statuses(&reverted_source_ids, MutationStatus::Reverted)
        .map_err(|error| error.to_string())?;
    store
        .apply_committed_label_deltas(&committed_mutations)
        .map_err(|error| error.to_string())?;
    store
        .update_mutation_statuses(&failed_row_ids, MutationStatus::Failed)
        .map_err(|error| error.to_string())?;

    summary.applied += committed_row_ids.len();
    summary.failed += failed_row_ids.len();
    summary.pending += batch_outcome.uncertain.len();
    Ok(())
}

fn plan_undo_entries(
    matching: &[RecordedMutation],
    live_by_scoped: &BTreeMap<ScopedMessageId, MessageMeta>,
    filter: &UndoFilter,
    outcome: &mut UndoOutcome,
) -> PlannedUndoEntries {
    let mut inverse_mutations = Vec::new();
    let mut source_row_ids = Vec::new();
    for recorded in matching {
        let Some(live_meta) = live_by_scoped.get(&recorded.target) else {
            outcome.skipped += 1;
            outcome.notes.push(format!(
                "skipped {}: message not found on Gmail",
                recorded.target.id
            ));
            continue;
        };
        match plan_undo_mutation(recorded, &live_meta.label_names, filter.force) {
            Ok(UndoPlan::Apply(inverse)) => {
                inverse_mutations.push(inverse);
                source_row_ids.push(recorded.id);
            }
            Ok(UndoPlan::Skip(reason)) => {
                outcome.skipped += 1;
                outcome
                    .notes
                    .push(format!("skipped {}: {reason}", recorded.target.id));
            }
            Err(error) => {
                outcome.skipped += 1;
                outcome.notes.push(format!(
                    "skipped {}: inverse invariant failed ({error})",
                    recorded.target.id
                ));
            }
        }
    }
    PlannedUndoEntries {
        inverse_mutations,
        source_row_ids,
    }
}

fn matches_undo_filter(row: &RecordedMutation, filter: &UndoFilter) -> bool {
    if let Some(account) = &filter.account
        && &row.target.account != account
    {
        return false;
    }
    if let Some(message_id) = &filter.message_id
        && &row.target.id != message_id
    {
        return false;
    }
    if let Some(sweep) = &filter.sweep
        && row.sweep != *sweep
    {
        return false;
    }
    true
}

fn fetch_live_meta_for_rows(
    store: &mut LockedTxnStore,
    transport: &dyn MailboxTransport,
    rows: &[RecordedMutation],
    cancel: &CancelToken,
) -> Result<BTreeMap<ScopedMessageId, MessageMeta>, String> {
    let ids_by_account = group_row_message_ids(rows);
    let mut live_by_message = BTreeMap::new();
    for (account, message_ids) in ids_by_account {
        let labels = load_or_fetch_labels(store, transport, &account, cancel)?;
        let fetched = transport
            .fetch_metadata(&account, &message_ids, &labels, cancel)
            .map_err(|error| error.to_string())?;
        for meta in fetched {
            live_by_message.insert(meta.scoped_id(), meta);
        }
    }
    Ok(live_by_message)
}

fn fetch_live_meta_readonly(
    transport: &dyn MailboxTransport,
    rows: &[RecordedMutation],
    cancel: &CancelToken,
) -> Result<BTreeMap<ScopedMessageId, MessageMeta>, String> {
    let ids_by_account = group_row_message_ids(rows);
    let mut live_by_message = BTreeMap::new();
    for (account, message_ids) in ids_by_account {
        let labels = transport
            .list_labels(&account, cancel)
            .map_err(|error| error.to_string())?;
        let fetched = transport
            .fetch_metadata(&account, &message_ids, &labels, cancel)
            .map_err(|error| error.to_string())?;
        for meta in fetched {
            live_by_message.insert(meta.scoped_id(), meta);
        }
    }
    Ok(live_by_message)
}

fn group_row_message_ids(rows: &[RecordedMutation]) -> BTreeMap<AccountId, Vec<MessageId>> {
    let mut ids_by_account: BTreeMap<AccountId, Vec<MessageId>> = BTreeMap::new();
    for row in rows {
        let list = ids_by_account
            .entry(row.target.account.clone())
            .or_default();
        if !list.contains(&row.target.id) {
            list.push(row.target.id.clone());
        }
    }
    ids_by_account
}

fn load_or_fetch_labels(
    store: &mut LockedTxnStore,
    transport: &dyn MailboxTransport,
    account: &AccountId,
    cancel: &CancelToken,
) -> Result<Vec<LiveLabel>, String> {
    let cached = store
        .load_account_labels(account)
        .map_err(|error| error.to_string())?;
    if !cached.is_empty() {
        return Ok(cached);
    }
    let live = transport
        .list_labels(account, cancel)
        .map_err(|error| error.to_string())?;
    store
        .replace_account_labels(account, &live, now_epoch_secs())
        .map_err(|error| error.to_string())?;
    Ok(live)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use crate::adapter::fake::{FakeMailboxTransport, InjectedFault};
    use crate::domain::{
        AccountConfig, ActionKind, AiPolicy, EmailAddress, EpochSecs, FacetVocab, MessageBody,
        MessageFull, MessageMeta, ScopedMessageId, SweepSettings, ThreadId, TransportKind,
    };

    use super::*;

    fn sample_profile() -> ProfileConfig {
        ProfileConfig {
            profile_name: "corp".to_owned(),
            state_dir: None,
            transport: TransportKind::Gog {
                bin: None,
                disabled_commands: vec![],
            },
            ai_policy: AiPolicy::Off,
            enable_direct_trash: false,
            accounts: vec![AccountConfig {
                id: AccountId::parse("corp").unwrap(),
                email: EmailAddress::parse("me@example.com").unwrap(),
                aliases: vec![],
            }],
            vocab: FacetVocab::builtin_default(),
            rules: vec![],
            tests: vec![],
            sweeps: SweepSettings::default(),
            resolvers: vec![],
        }
    }

    fn seed_inbox_message(transport: &FakeMailboxTransport, account: &AccountId, id: &str) {
        transport.seed_message(MessageFull {
            meta: MessageMeta {
                account: account.clone(),
                id: MessageId::parse(id).unwrap(),
                thread_id: ThreadId::parse("thr-1").unwrap(),
                history_id: Some(10),
                internal_date: EpochSecs::from_secs(1_700_000_000),
                from: Some(EmailAddress::parse("sender@example.com").unwrap()),
                to: vec![],
                delivered_to: None,
                list_id: None,
                has_list_unsubscribe: false,
                calendar_token: None,
                subject: "Update".to_owned(),
                snippet: "Body".to_owned(),
                label_names: BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
            },
            body: MessageBody::default(),
        });
    }

    #[test]
    fn ensure_labels_creates_missing_parents_and_reconcile_recovers_uncertain_commit() {
        let dir = tempdir().unwrap();
        let mut store = LockedTxnStore::open(dir.path(), "corp").unwrap();
        let profile = sample_profile();
        let account = AccountId::parse("corp").unwrap();
        let transport = FakeMailboxTransport::new();
        seed_inbox_message(&transport, &account, "msg-1");
        transport.push_fault(InjectedFault::CommitThenUncertain);

        store
            .start_run("run-crash", "sweep", now_epoch_secs())
            .unwrap();
        let mutation = ValidatedMutation::new(
            ScopedMessageId {
                account,
                id: MessageId::parse("msg-1").unwrap(),
            },
            BTreeSet::from([LabelName::parse("@/done").unwrap()]),
            BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
            "calendar_dedup".to_owned(),
            ActionKind::Close,
            "superseded".to_owned(),
        )
        .unwrap();
        let cancel = CancelToken::new();
        let tx_outcome = apply_mutations_write_ahead(
            &profile,
            &mut store,
            &transport,
            "run-crash",
            &[mutation],
            &cancel,
        )
        .unwrap();

        let rec_outcome =
            reconcile_pending(&profile, &mut store, &transport, false, &cancel).unwrap();

        assert_eq!(tx_outcome.pending, 1);
        assert_eq!(tx_outcome.created_labels.len(), 2);
        assert_eq!(rec_outcome.promoted_applied, 1);
        assert_eq!(store.count_pending_mutations().unwrap(), 0);
    }

    #[test]
    fn undo_reverts_applied_mutation_and_marks_original_reverted() {
        let dir = tempdir().unwrap();
        let mut store = LockedTxnStore::open(dir.path(), "corp").unwrap();
        let profile = sample_profile();
        let account = AccountId::parse("corp").unwrap();
        let transport = FakeMailboxTransport::new();
        seed_inbox_message(&transport, &account, "msg-2");

        let cancel = CancelToken::new();
        store.start_run("run-1", "sweep", now_epoch_secs()).unwrap();
        let mutation = ValidatedMutation::new(
            ScopedMessageId {
                account: account.clone(),
                id: MessageId::parse("msg-2").unwrap(),
            },
            BTreeSet::from([LabelName::parse("@/done").unwrap()]),
            BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
            "docs_resolved".to_owned(),
            ActionKind::Close,
            "resolved".to_owned(),
        )
        .unwrap();
        let _ = apply_mutations_write_ahead(
            &profile,
            &mut store,
            &transport,
            "run-1",
            &[mutation],
            &cancel,
        )
        .unwrap();

        let undo = undo_run(
            &profile,
            &mut store,
            &transport,
            "run-1",
            &UndoFilter::default(),
            &cancel,
        )
        .unwrap();

        assert_eq!(undo.reverted, 1);
        assert_eq!(
            transport.message_labels(&account, &MessageId::parse("msg-2").unwrap()),
            vec!["INBOX".to_owned()]
        );
    }
}
