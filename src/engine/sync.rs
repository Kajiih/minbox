//! Incremental `history.list` synchronization, self-echo suppression, `pending` auto-promotion, and feedback capture.

use std::collections::BTreeSet;
use std::time::Duration;

use crate::domain::{
    AccountId, AccountSyncOutcome, CancelToken, EpochSecs, FeedbackEvent, FeedbackEventType,
    LabelName, MailboxTransport, MessageId, MessageMeta, MutationStatus, ProfileConfig,
    RecordedMutation, SyncMode, SyncOutcome, TransportError,
};
use crate::store::{LockedTxnStore, now_epoch_secs};

use super::tx::{make_run_id, mutation_state_matches_live, write_profile_heartbeat};

const DEFAULT_BACKFILL_MAX_RESULTS: usize = 500;
const MAX_HISTORY_PAGES: usize = 20;
const FLAG_REFRESH_CAP: usize = 50;
const SECONDS_PER_DAY: u64 = 86_400;

/// Synchronizes labels, incremental history (or bounded window backfill), message metadata, and
/// self-echo-filtered user feedback for every account in `profile`.
///
/// # Errors
///
/// Returns an error on store, fatal transport, or signal cancellation failures.
pub fn sync_profile(
    profile: &ProfileConfig,
    store: &mut LockedTxnStore,
    transport: &dyn MailboxTransport,
    backfill_window: Option<&str>,
    cancel: &CancelToken,
) -> Result<SyncOutcome, String> {
    let run_id = make_run_id("sync");
    let started_at = now_epoch_secs();
    store
        .upsert_accounts(&profile.accounts)
        .map_err(|error| error.to_string())?;
    store
        .start_run(&run_id, "sync", started_at)
        .map_err(|error| error.to_string())?;

    let mut accounts_out = Vec::with_capacity(profile.accounts.len());
    for account_config in &profile.accounts {
        cancel.check().map_err(|error| error.to_string())?;
        let summary = sync_single_account(
            store,
            transport,
            &account_config.id,
            backfill_window,
            profile.sweeps.window,
            cancel,
        )?;
        accounts_out.push(summary);
    }

    let finished_at = now_epoch_secs();
    store
        .finish_run(&run_id, finished_at)
        .map_err(|error| error.to_string())?;
    write_profile_heartbeat(profile, store, &run_id, "sync", true, 0)?;

    Ok(SyncOutcome {
        run_id,
        accounts: accounts_out,
    })
}

fn sync_single_account(
    store: &mut LockedTxnStore,
    transport: &dyn MailboxTransport,
    account: &AccountId,
    backfill_window: Option<&str>,
    default_window: Duration,
    cancel: &CancelToken,
) -> Result<AccountSyncOutcome, String> {
    let now = now_epoch_secs();
    let live_labels = transport
        .list_labels(account, cancel)
        .map_err(|error| error.to_string())?;
    store
        .replace_account_labels(account, &live_labels, now)
        .map_err(|error| error.to_string())?;

    let existing_cursor = store
        .get_history_cursor(account)
        .map_err(|error| error.to_string())?;
    let day_count = (default_window.as_secs() / SECONDS_PER_DAY).max(1);
    let fallback_query = match backfill_window {
        Some(window) => {
            validate_backfill_window(window)?;
            format!("newer_than:{window}")
        }
        None => format!("newer_than:{day_count}d"),
    };

    let changed = fetch_changed_message_ids(
        transport,
        account,
        existing_cursor,
        backfill_window.is_some(),
        &fallback_query,
        cancel,
    )?;
    let mode = changed.mode;
    let mut latest_hid = changed.latest_history_id;
    let mut changed_ids = changed.message_ids;
    if !changed.deleted_ids.is_empty() {
        let _ = store
            .delete_messages(account, &changed.deleted_ids)
            .map_err(|error| error.to_string())?;
    }
    if mode == SyncMode::IncrementalHistory
        && !transport.capabilities().supports_history_label_deltas
    {
        append_flag_refresh_ids(store, account, &mut changed_ids)?;
    }

    let fetched = if changed_ids.is_empty() {
        Vec::new()
    } else {
        transport
            .fetch_metadata(account, &changed_ids, &live_labels, cancel)
            .map_err(|error| error.to_string())?
    };

    let delta_summary = collect_sync_deltas(
        store,
        account,
        mode,
        existing_cursor,
        &mut latest_hid,
        &fetched,
        now,
    )?;

    store
        .update_mutation_statuses(&delta_summary.promoted_ids, MutationStatus::Applied)
        .map_err(|error| error.to_string())?;
    store
        .update_mutation_statuses(&delta_summary.reverted_source_ids, MutationStatus::Reverted)
        .map_err(|error| error.to_string())?;
    let messages_upserted = store
        .upsert_messages(&fetched, now)
        .map_err(|error| error.to_string())?;
    let feedback_events_recorded = store
        .record_feedback_events(&delta_summary.feedback_events)
        .map_err(|error| error.to_string())?;
    store
        .update_history_cursor(account, latest_hid, now)
        .map_err(|error| error.to_string())?;

    Ok(AccountSyncOutcome {
        account: account.clone(),
        mode,
        labels_synced: live_labels.len(),
        messages_upserted,
        feedback_events_recorded,
        pending_auto_promoted: delta_summary.promoted_ids.len(),
        latest_history_id: latest_hid,
    })
}

struct SyncDeltaSummary {
    feedback_events: Vec<FeedbackEvent>,
    promoted_ids: Vec<i64>,
    reverted_source_ids: Vec<i64>,
}

fn collect_sync_deltas(
    store: &LockedTxnStore,
    account: &AccountId,
    mode: SyncMode,
    existing_cursor: Option<u64>,
    latest_hid: &mut Option<u64>,
    fetched: &[MessageMeta],
    now: EpochSecs,
) -> Result<SyncDeltaSummary, String> {
    let mut feedback_events = Vec::new();
    let mut promoted_ids = Vec::new();
    let mut reverted_source_ids = Vec::new();

    for message in fetched {
        // In IncrementalHistory mode, advance latest_hid strictly from history pages so an
        // unpaginated history.list page never leapfrogs intermediate records via a later message edit.
        if mode != SyncMode::IncrementalHistory
            && let Some(hid) = message.history_id
        {
            *latest_hid = Some(latest_hid.map_or(hid, |current| current.max(hid)));
        }
        let prior = store
            .load_message(account, &message.id)
            .map_err(|error| error.to_string())?
            .map(|row| row.meta);
        let ledger_rows = store
            .load_message_mutations(&message.scoped_id())
            .map_err(|error| error.to_string())?;

        for row in &ledger_rows {
            if row.status == MutationStatus::Pending
                && mutation_state_matches_live(row, &message.label_names)
            {
                promoted_ids.push(row.id);
                if let Some(source_id) = row.reverts_mutation_id {
                    reverted_source_ids.push(source_id);
                }
            }
        }

        let event_hid = message
            .history_id
            .or(*latest_hid)
            .or(existing_cursor)
            .unwrap_or(0);
        feedback_events.extend(derive_filtered_feedback(
            prior.as_ref(),
            message,
            &ledger_rows,
            event_hid,
            now,
        ));
    }
    Ok(SyncDeltaSummary {
        feedback_events,
        promoted_ids,
        reverted_source_ids,
    })
}

struct ChangedMessagesBatch {
    mode: SyncMode,
    latest_history_id: Option<u64>,
    message_ids: Vec<MessageId>,
    deleted_ids: Vec<MessageId>,
}

fn validate_backfill_window(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    let unit = trimmed.as_bytes().last().copied();
    let digits = trimmed
        .len()
        .checked_sub(1)
        .map_or("", |end| &trimmed[..end]);
    let valid_unit = matches!(unit, Some(b'd' | b'm' | b'y'));
    let valid_digits = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && digits.parse::<u32>().is_ok_and(|value| value > 0);
    if !valid_unit || !valid_digits {
        return Err(format!(
            "invalid `--backfill` window `{raw}`: expected positive `<N>d`, `<N>m`, or `<N>y` (e.g., `14d`)"
        ));
    }
    Ok(())
}

fn append_flag_refresh_ids(
    store: &LockedTxnStore,
    account: &AccountId,
    changed_ids: &mut Vec<MessageId>,
) -> Result<(), String> {
    let mut added = 0usize;
    let pending = store
        .load_pending_mutations()
        .map_err(|error| error.to_string())?;
    for row in pending {
        if &row.target.account == account && !changed_ids.contains(&row.target.id) {
            changed_ids.push(row.target.id);
            added += 1;
        }
    }
    if added >= FLAG_REFRESH_CAP {
        return Ok(());
    }
    let cached = store
        .load_all_messages()
        .map_err(|error| error.to_string())?;
    for message in cached {
        if added >= FLAG_REFRESH_CAP {
            break;
        }
        if &message.account == account && message.in_inbox() && !changed_ids.contains(&message.id) {
            changed_ids.push(message.id);
            added += 1;
        }
    }
    Ok(())
}

fn fetch_changed_message_ids(
    transport: &dyn MailboxTransport,
    account: &AccountId,
    existing_cursor: Option<u64>,
    force_backfill: bool,
    fallback_query: &str,
    cancel: &CancelToken,
) -> Result<ChangedMessagesBatch, String> {
    if !force_backfill && let Some(initial_cursor) = existing_cursor {
        let mut cursor = initial_cursor;
        let mut ids = Vec::new();
        let mut deleted_ids = Vec::new();
        for _ in 0..MAX_HISTORY_PAGES {
            cancel.check().map_err(|error| error.to_string())?;
            match transport.fetch_history(account, cursor, cancel) {
                Ok(page) => {
                    for delta in page.deltas {
                        if delta.permanently_deleted {
                            if !deleted_ids.contains(&delta.message_id) {
                                deleted_ids.push(delta.message_id);
                            }
                        } else if !ids.contains(&delta.message_id) {
                            ids.push(delta.message_id);
                        }
                    }
                    let Some(next_hid) = page.latest_history_id else {
                        break;
                    };
                    if next_hid <= cursor {
                        break;
                    }
                    cursor = next_hid;
                }
                Err(TransportError::CursorExpired) if cursor == initial_cursor => {
                    let search = transport
                        .search_ids(
                            account,
                            fallback_query,
                            DEFAULT_BACKFILL_MAX_RESULTS,
                            cancel,
                        )
                        .map_err(|error| error.to_string())?;
                    return Ok(ChangedMessagesBatch {
                        mode: SyncMode::CursorExpiredFallback,
                        latest_history_id: None,
                        message_ids: search.message_ids,
                        deleted_ids: Vec::new(),
                    });
                }
                Err(error) => return Err(error.to_string()),
            }
        }
        ids.retain(|id| !deleted_ids.contains(id));
        return Ok(ChangedMessagesBatch {
            mode: SyncMode::IncrementalHistory,
            latest_history_id: Some(cursor),
            message_ids: ids,
            deleted_ids,
        });
    }

    let search = transport
        .search_ids(
            account,
            fallback_query,
            DEFAULT_BACKFILL_MAX_RESULTS,
            cancel,
        )
        .map_err(|error| error.to_string())?;
    Ok(ChangedMessagesBatch {
        mode: SyncMode::WindowBackfill,
        latest_history_id: existing_cursor,
        message_ids: search.message_ids,
        deleted_ids: Vec::new(),
    })
}

fn derive_filtered_feedback(
    prior: Option<&MessageMeta>,
    updated: &MessageMeta,
    ledger_rows: &[RecordedMutation],
    history_id: u64,
    observed_at: EpochSecs,
) -> Vec<FeedbackEvent> {
    let mut events = Vec::new();
    let Some(previous) = prior else {
        let initial_type = if updated.is_sent() {
            FeedbackEventType::Replied
        } else {
            FeedbackEventType::Arrived
        };
        events.push(make_feedback(
            updated,
            history_id,
            initial_type,
            String::new(),
            observed_at,
        ));
        return events;
    };

    if previous.is_unread() && !updated.is_unread() {
        events.push(make_feedback(
            updated,
            history_id,
            FeedbackEventType::Read,
            String::new(),
            observed_at,
        ));
    }
    if !previous.is_starred() && updated.is_starred() {
        events.push(make_feedback(
            updated,
            history_id,
            FeedbackEventType::Starred,
            String::new(),
            observed_at,
        ));
    }
    if !previous.is_trash_or_spam() && updated.is_trash_or_spam() {
        let trash_kind = if previous.is_unread() && updated.is_unread() {
            FeedbackEventType::TrashedUnread
        } else {
            FeedbackEventType::TrashedAfterRead
        };
        events.push(make_feedback(
            updated,
            history_id,
            trash_kind,
            String::new(),
            observed_at,
        ));
    }

    let auto_added: BTreeSet<&LabelName> = ledger_rows
        .iter()
        .flat_map(|row| row.add_labels.iter())
        .collect();
    // `ledger_rows` is ordered newest-first (`ORDER BY id DESC`), so inspect only the most recent
    // `INBOX`-mutating ledger row to distinguish a user rescue from an automated promotion.
    let latest_inbox_mutation = ledger_rows.iter().find(|row| {
        row.add_labels.iter().any(|label| label.as_str() == "INBOX")
            || row
                .remove_labels
                .iter()
                .any(|label| label.as_str() == "INBOX")
    });
    let latest_was_auto_archive = latest_inbox_mutation.is_some_and(|row| {
        row.remove_labels
            .iter()
            .any(|label| label.as_str() == "INBOX")
    });

    if !previous.in_inbox() && updated.in_inbox() && latest_was_auto_archive {
        events.push(make_feedback(
            updated,
            history_id,
            FeedbackEventType::RescuedInbox,
            "rescued_after_auto_archive".to_owned(),
            observed_at,
        ));
    }

    for added_label in updated.label_names.difference(&previous.label_names) {
        if added_label.is_system() || auto_added.contains(added_label) {
            continue;
        }
        events.push(make_feedback(
            updated,
            history_id,
            FeedbackEventType::ManualLabel,
            added_label.as_str().to_owned(),
            observed_at,
        ));
    }

    events
}

fn make_feedback(
    message: &MessageMeta,
    history_id: u64,
    event_type: FeedbackEventType,
    detail: String,
    observed_at: EpochSecs,
) -> FeedbackEvent {
    FeedbackEvent {
        account: message.account.clone(),
        message_id: message.id.clone(),
        history_id,
        event_type,
        detail,
        observed_at,
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use crate::adapter::fake::{FakeMailboxTransport, InjectedFault};
    use crate::domain::{
        AccountConfig, ActionKind, AiPolicy, EmailAddress, FacetVocab, HistoryDelta, HistoryPage,
        MessageBody, MessageFull, ScopedMessageId, SweepSettings, ThreadId, TransportKind,
        ValidatedMutation,
    };

    use super::*;

    fn test_profile() -> ProfileConfig {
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

    fn make_message(account: &AccountId, id: &str, labels: &[&str], hid: u64) -> MessageFull {
        MessageFull {
            meta: MessageMeta {
                account: account.clone(),
                id: MessageId::parse(id).unwrap(),
                thread_id: ThreadId::parse("thr-1").unwrap(),
                history_id: Some(hid),
                internal_date: EpochSecs::from_secs(1_700_000_000),
                from: Some(EmailAddress::parse("sender@example.com").unwrap()),
                to: vec![],
                delivered_to: None,
                list_id: None,
                has_list_unsubscribe: false,
                calendar_token: None,
                subject: "Sync test".to_owned(),
                snippet: "Snippet".to_owned(),
                label_names: labels
                    .iter()
                    .map(|raw| LabelName::parse(raw).unwrap())
                    .collect(),
            },
            body: MessageBody::default(),
        }
    }

    #[test]
    fn sync_suppresses_self_echoes_and_auto_promotes_matching_pending_rows() {
        let dir = tempdir().unwrap();
        let mut store = LockedTxnStore::open(dir.path(), "corp").unwrap();
        let profile = test_profile();
        let account = AccountId::parse("corp").unwrap();
        let transport = FakeMailboxTransport::new();
        let cancel = CancelToken::new();

        transport.seed_message(make_message(&account, "msg-1", &["INBOX"], 100));
        let _ = sync_profile(&profile, &mut store, &transport, None, &cancel).unwrap();

        // Record a pending mutation `@/done -INBOX`, then reflect it live in Gmail history.
        store
            .start_run("run-pending", "sweep", now_epoch_secs())
            .unwrap();
        let mutation = ValidatedMutation::new(
            ScopedMessageId {
                account: account.clone(),
                id: MessageId::parse("msg-1").unwrap(),
            },
            BTreeSet::from([LabelName::parse("@/done").unwrap()]),
            BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
            "calendar_dedup".to_owned(),
            ActionKind::Close,
            "superseded".to_owned(),
        )
        .unwrap();
        let _ = store
            .record_pending_mutations("run-pending", &[mutation], &[None], now_epoch_secs())
            .unwrap();
        transport.seed_message(make_message(&account, "msg-1", &["@/done"], 105));
        transport.push_history(
            &account,
            HistoryPage {
                latest_history_id: Some(105),
                deltas: vec![HistoryDelta {
                    message_id: MessageId::parse("msg-1").unwrap(),
                    labels_added: vec![],
                    labels_removed: vec![],
                    permanently_deleted: false,
                }],
            },
        );

        let second = sync_profile(&profile, &mut store, &transport, None, &cancel).unwrap();
        assert_eq!(second.accounts[0].pending_auto_promoted, 1);
        assert_eq!(second.accounts[0].feedback_events_recorded, 0);
        assert_eq!(store.count_pending_mutations().unwrap(), 0);
    }

    #[test]
    fn sync_recovers_from_expired_history_cursor_via_window_fallback() {
        let dir = tempdir().unwrap();
        let mut store = LockedTxnStore::open(dir.path(), "corp").unwrap();
        let profile = test_profile();
        let account = AccountId::parse("corp").unwrap();
        let transport = FakeMailboxTransport::new();
        let cancel = CancelToken::new();

        transport.seed_message(make_message(&account, "msg-9", &["INBOX"], 200));
        let _ = sync_profile(&profile, &mut store, &transport, None, &cancel).unwrap();

        transport.push_fault(InjectedFault::ExpireHistory);
        let recovered = sync_profile(&profile, &mut store, &transport, None, &cancel).unwrap();
        assert_eq!(recovered.accounts[0].mode, SyncMode::CursorExpiredFallback);
        assert_eq!(recovered.accounts[0].messages_upserted, 1);
    }
}
