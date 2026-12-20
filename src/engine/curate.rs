//! Layer 2A deterministic sweep orchestration (two-phase fetch, 2-pass resolvers, compose, write-ahead commit).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::adapter::spawn_resolver;
use crate::codec::{IcsParseOutcome, parse_ics_event};
use crate::domain::{
    AccountId, CancelToken, ExternalItemState, ExternalStateResolver, FeedbackEvent,
    LABEL_STATUS_FYI, LiveLabel, MailboxTransport, MessageBody, MessageFull, MessageId,
    MessageMeta, PlannedMutationSummary, ProfileConfig, ResolverSpec, RevertKey, ScopedMessageId,
    SweepKind, SweepOutcome, TransportError, ValidatedMutation,
};
use crate::store::{LockedTxnStore, ReadOnlyStore, now_epoch_secs};
use crate::sweep::{
    ResolverPlanContext, compose_mutations, extract_item_id, is_doc_comment_message,
    needs_full_calendar, plan_archive_read, plan_calendar_dedup, plan_docs_resolved,
    plan_historical_alert_queries, plan_resolver_actions, plan_thread_continuity,
    resolver_sweep_name,
};

use super::sync::sync_profile;
use super::tx::{apply_mutations_write_ahead, make_run_id, write_profile_heartbeat};

const SWEEP_SLICE_MAX_RESULTS: usize = 500;
const SECONDS_PER_DAY: u64 = 86_400;

/// Runs enabled Layer 2A deterministic sweeps against `transport`, executing write-ahead commits
/// against `store`.
///
/// # Errors
///
/// Returns a descriptive error on policy violation, sync/store failure, transport error, or cancel.
pub fn sweep_live(
    profile: &ProfileConfig,
    store: &mut LockedTxnStore,
    transport: &dyn MailboxTransport,
    cancel: &CancelToken,
) -> Result<SweepOutcome, String> {
    sweep_live_with_resolvers(profile, store, transport, spawn_resolver, cancel)
}

/// Runs enabled Layer 2A sweeps in read-only `--dry-run` mode using [`ReadOnlyStore::open_or_empty`].
///
/// # Errors
///
/// Returns a descriptive error on policy violation, store/transport failure, or cancel.
pub fn sweep_dry_run(
    profile: &ProfileConfig,
    reader: &ReadOnlyStore,
    transport: &dyn MailboxTransport,
    cancel: &CancelToken,
) -> Result<SweepOutcome, String> {
    sweep_dry_run_with_resolvers(profile, reader, transport, spawn_resolver, cancel)
}

fn sweep_live_with_resolvers<F>(
    profile: &ProfileConfig,
    store: &mut LockedTxnStore,
    transport: &dyn MailboxTransport,
    mut resolver_factory: F,
    cancel: &CancelToken,
) -> Result<SweepOutcome, String>
where
    F: FnMut(&ResolverSpec, &CancelToken) -> Result<Box<dyn ExternalStateResolver>, TransportError>,
{
    let _ = profile
        .authorize_ai(transport.ai_eligibility())
        .map_err(|error| error.to_string())?;
    let _sync = sync_profile(profile, store, transport, None, cancel)?;

    let reverted = store
        .load_reverted_keys()
        .map_err(|error| error.to_string())?;
    let cached_messages = store
        .load_all_messages()
        .map_err(|error| error.to_string())?;
    let feedback = store
        .load_feedback_events()
        .map_err(|error| error.to_string())?;
    let promoted_by_sweep = load_promoted_by_resolver_locked(profile, store)?;
    let synced_labels = load_cached_labels_by_account(profile, store)?;

    let planned = plan_all_sweeps(
        profile,
        transport,
        Some(synced_labels),
        &cached_messages,
        &feedback,
        &reverted,
        &promoted_by_sweep,
        &mut resolver_factory,
        cancel,
    )?;

    let run_id = make_run_id("sweep");
    let started_at = now_epoch_secs();
    store
        .start_run(&run_id, "sweep", started_at)
        .map_err(|error| error.to_string())?;
    let tx_outcome = match apply_mutations_write_ahead(
        profile,
        store,
        transport,
        &run_id,
        &planned.mutations,
        cancel,
    ) {
        Ok(result) => result,
        Err(error) => {
            let _ = store.finish_run(&run_id, now_epoch_secs());
            let _ = write_profile_heartbeat(profile, store, &run_id, "sweep", false, 0);
            return Err(error);
        }
    };
    store
        .finish_run(&run_id, now_epoch_secs())
        .map_err(|error| error.to_string())?;
    write_profile_heartbeat(
        profile,
        store,
        &run_id,
        "sweep",
        tx_outcome.failed == 0 && tx_outcome.pending == 0,
        tx_outcome.applied,
    )?;

    let mut warnings = planned.warnings;
    warnings.extend(tx_outcome.warnings);

    Ok(SweepOutcome {
        run_id,
        dry_run: false,
        planned: planned.mutations.len(),
        applied: tx_outcome.applied,
        failed: tx_outcome.failed,
        pending: tx_outcome.pending,
        created_labels: tx_outcome.created_labels,
        counts_by_sweep: planned.counts_by_sweep,
        planned_mutations: Vec::new(),
        warnings,
    })
}

fn sweep_dry_run_with_resolvers<F>(
    profile: &ProfileConfig,
    reader: &ReadOnlyStore,
    transport: &dyn MailboxTransport,
    mut resolver_factory: F,
    cancel: &CancelToken,
) -> Result<SweepOutcome, String>
where
    F: FnMut(&ResolverSpec, &CancelToken) -> Result<Box<dyn ExternalStateResolver>, TransportError>,
{
    let _ = profile
        .authorize_ai(transport.ai_eligibility())
        .map_err(|error| error.to_string())?;
    let reverted = reader
        .load_reverted_keys()
        .map_err(|error| error.to_string())?;
    let cached_messages = reader
        .load_all_messages()
        .map_err(|error| error.to_string())?;
    let feedback = reader
        .load_feedback_events()
        .map_err(|error| error.to_string())?;
    let promoted_by_sweep = load_promoted_by_resolver_readonly(profile, reader)?;

    let planned = plan_all_sweeps(
        profile,
        transport,
        None,
        &cached_messages,
        &feedback,
        &reverted,
        &promoted_by_sweep,
        &mut resolver_factory,
        cancel,
    )?;
    let planned_mutations = planned
        .mutations
        .iter()
        .map(|mutation| PlannedMutationSummary {
            account: mutation.target().account.clone(),
            message_id: mutation.target().id.clone(),
            sweep: mutation.sweep().to_owned(),
            add_labels: mutation.add_labels().iter().cloned().collect(),
            remove_labels: mutation.remove_labels().iter().cloned().collect(),
            reason: mutation.reason().to_owned(),
        })
        .collect();

    Ok(SweepOutcome {
        run_id: "dry-run".to_owned(),
        dry_run: true,
        planned: planned.mutations.len(),
        applied: 0,
        failed: 0,
        pending: 0,
        created_labels: Vec::new(),
        counts_by_sweep: planned.counts_by_sweep,
        planned_mutations,
        warnings: planned.warnings,
    })
}

struct PlannedSweepBatch {
    mutations: Vec<ValidatedMutation>,
    counts_by_sweep: BTreeMap<String, usize>,
    warnings: Vec<String>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "sweep planner coordinates profile config, transport, pre-fetched labels, cached history, and feedback"
)]
fn plan_all_sweeps<F>(
    profile: &ProfileConfig,
    transport: &dyn MailboxTransport,
    preloaded_labels: Option<BTreeMap<AccountId, Vec<LiveLabel>>>,
    cached_messages: &[MessageMeta],
    feedback: &[FeedbackEvent],
    reverted: &BTreeSet<RevertKey>,
    promoted_by_sweep: &BTreeMap<String, BTreeSet<ScopedMessageId>>,
    resolver_factory: &mut F,
    cancel: &CancelToken,
) -> Result<PlannedSweepBatch, String>
where
    F: FnMut(&ResolverSpec, &CancelToken) -> Result<Box<dyn ExternalStateResolver>, TransportError>,
{
    let now = now_epoch_secs();
    let window = profile.sweeps.window;
    let my_handles = collect_owner_handles(profile);
    let labels_by_account = match preloaded_labels {
        Some(map) => map,
        None => fetch_labels_by_account(profile, transport, cancel)?,
    };

    let mut warnings = Vec::new();
    let mut candidates = Vec::new();

    collect_inbox_and_thread_candidates(
        profile,
        transport,
        &labels_by_account,
        cached_messages,
        feedback,
        now,
        window,
        reverted,
        cancel,
        &mut candidates,
        &mut warnings,
    )?;

    if profile.sweeps.enabled.contains(&SweepKind::CalendarDedup) {
        let cal_full = fetch_calendar_candidates(
            profile,
            transport,
            &labels_by_account,
            window,
            cancel,
            &mut warnings,
        )?;
        candidates.extend(plan_calendar_dedup(&cal_full, reverted));
    }

    if profile.sweeps.enabled.contains(&SweepKind::DocsResolved)
        && !profile.sweeps.doc_comment_senders.is_empty()
    {
        let docs_full = fetch_doc_comment_candidates(
            profile,
            transport,
            &labels_by_account,
            window,
            cancel,
            &mut warnings,
        )?;
        candidates.extend(plan_docs_resolved(
            &docs_full,
            &profile.sweeps.doc_comment_senders,
            &my_handles,
            reverted,
        ));
    }

    if profile.sweeps.enabled.contains(&SweepKind::Resolvers) {
        collect_resolver_candidates(
            profile,
            transport,
            &labels_by_account,
            window,
            &my_handles,
            promoted_by_sweep,
            reverted,
            resolver_factory,
            cancel,
            &mut candidates,
            &mut warnings,
        )?;
    }

    let composed = compose_mutations(candidates);
    warnings.extend(composed.warnings);

    let mut counts_by_sweep = BTreeMap::new();
    for mutation in &composed.mutations {
        *counts_by_sweep
            .entry(mutation.sweep().to_owned())
            .or_insert(0) += 1;
    }

    Ok(PlannedSweepBatch {
        mutations: composed.mutations,
        counts_by_sweep,
        warnings,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "inbox and thread sweeps share one live metadata fetch pass with cached historical donors"
)]
fn collect_inbox_and_thread_candidates(
    profile: &ProfileConfig,
    transport: &dyn MailboxTransport,
    labels_by_account: &BTreeMap<AccountId, Vec<LiveLabel>>,
    cached_messages: &[MessageMeta],
    feedback: &[FeedbackEvent],
    now: crate::domain::EpochSecs,
    window: Duration,
    reverted: &BTreeSet<RevertKey>,
    cancel: &CancelToken,
    candidates: &mut Vec<ValidatedMutation>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let run_archive = profile.sweeps.enabled.contains(&SweepKind::ArchiveRead);
    let run_thread = profile
        .sweeps
        .enabled
        .contains(&SweepKind::ThreadContinuity);
    if !run_archive && !run_thread {
        return Ok(());
    }
    let slice = fetch_inbox_and_thread_slices(
        profile,
        transport,
        labels_by_account,
        cached_messages,
        window,
        cancel,
        warnings,
    )?;
    if run_archive {
        // Feed only live `in:inbox` metadata to `archive_read` so stale SQLite rows never
        // re-archive messages already archived externally.
        candidates.extend(plan_archive_read(
            &slice.live_inbox,
            feedback,
            now,
            profile.sweeps.archive_read_age,
            reverted,
        ));
    }
    if run_thread {
        // Use cached history strictly as read-only thread donors; only mutate freshly fetched
        // live messages so stale SQLite rows are never targeted after external edits.
        let live_targets: BTreeSet<ScopedMessageId> = slice
            .live_inbox
            .iter()
            .map(MessageMeta::scoped_id)
            .collect();
        let thread_mutations = plan_thread_continuity(&slice.merged_with_history, reverted)
            .into_iter()
            .filter(|mutation| live_targets.contains(mutation.target()));
        candidates.extend(thread_mutations);
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "coordinates resolver loop across profile specs, transport, and sweep state"
)]
fn collect_resolver_candidates<F>(
    profile: &ProfileConfig,
    transport: &dyn MailboxTransport,
    labels_by_account: &BTreeMap<AccountId, Vec<LiveLabel>>,
    window: Duration,
    my_handles: &[String],
    promoted_by_sweep: &BTreeMap<String, BTreeSet<ScopedMessageId>>,
    reverted: &BTreeSet<RevertKey>,
    resolver_factory: &mut F,
    cancel: &CancelToken,
    candidates: &mut Vec<ValidatedMutation>,
    warnings: &mut Vec<String>,
) -> Result<(), String>
where
    F: FnMut(&ResolverSpec, &CancelToken) -> Result<Box<dyn ExternalStateResolver>, TransportError>,
{
    for spec in &profile.resolvers {
        cancel.check().map_err(|error| error.to_string())?;
        let sweep_name = resolver_sweep_name(spec);
        let empty_promoted = BTreeSet::new();
        let promoted_ids = promoted_by_sweep
            .get(&sweep_name)
            .unwrap_or(&empty_promoted);
        let resolver_mutations = run_single_resolver_sweep(
            profile,
            spec,
            transport,
            labels_by_account,
            window,
            my_handles,
            promoted_ids,
            reverted,
            resolver_factory,
            cancel,
            warnings,
        )?;
        candidates.extend(resolver_mutations);
    }
    Ok(())
}

struct InboxSliceBundle {
    live_inbox: Vec<MessageMeta>,
    merged_with_history: Vec<MessageMeta>,
}

fn fetch_inbox_and_thread_slices(
    profile: &ProfileConfig,
    transport: &dyn MailboxTransport,
    labels_by_account: &BTreeMap<AccountId, Vec<LiveLabel>>,
    cached_messages: &[MessageMeta],
    window: Duration,
    cancel: &CancelToken,
    warnings: &mut Vec<String>,
) -> Result<InboxSliceBundle, String> {
    let mut merged: BTreeMap<ScopedMessageId, MessageMeta> = cached_messages
        .iter()
        .map(|meta| (meta.scoped_id(), meta.clone()))
        .collect();
    let mut live_inbox = Vec::new();
    let query = format!("in:inbox (is:read OR {})", newer_than_clause(window));

    for account in &profile.accounts {
        cancel.check().map_err(|error| error.to_string())?;
        let page = transport
            .search_ids(&account.id, &query, SWEEP_SLICE_MAX_RESULTS, cancel)
            .map_err(|error| error.to_string())?;
        if page.truncated {
            warnings.push(format!(
                "inbox slice truncated at {SWEEP_SLICE_MAX_RESULTS} messages for account `{}`",
                account.id
            ));
        }
        if page.message_ids.is_empty() {
            continue;
        }
        let labels = labels_by_account
            .get(&account.id)
            .map_or(&[][..], Vec::as_slice);
        let metas = transport
            .fetch_metadata(&account.id, &page.message_ids, labels, cancel)
            .map_err(|error| error.to_string())?;
        for meta in metas {
            merged.insert(meta.scoped_id(), meta.clone());
            live_inbox.push(meta);
        }
    }

    Ok(InboxSliceBundle {
        live_inbox,
        merged_with_history: merged.into_values().collect(),
    })
}

fn fetch_calendar_candidates(
    profile: &ProfileConfig,
    transport: &dyn MailboxTransport,
    labels_by_account: &BTreeMap<AccountId, Vec<LiveLabel>>,
    window: Duration,
    cancel: &CancelToken,
    warnings: &mut Vec<String>,
) -> Result<Vec<MessageFull>, String> {
    let query = format!(
        "in:inbox (label:kind/calendar OR filename:ics) {}",
        newer_than_clause(window)
    );
    let mut full_messages = Vec::new();

    for account in &profile.accounts {
        cancel.check().map_err(|error| error.to_string())?;
        let page = transport
            .search_ids(&account.id, &query, SWEEP_SLICE_MAX_RESULTS, cancel)
            .map_err(|error| error.to_string())?;
        if page.truncated {
            warnings.push(format!(
                "calendar slice truncated at {SWEEP_SLICE_MAX_RESULTS} messages for account `{}`",
                account.id
            ));
        }
        if page.message_ids.is_empty() {
            continue;
        }
        let labels = labels_by_account
            .get(&account.id)
            .map_or(&[][..], Vec::as_slice);
        let metas = transport
            .fetch_metadata(&account.id, &page.message_ids, labels, cancel)
            .map_err(|error| error.to_string())?;
        let full_ids: Vec<MessageId> = metas
            .into_iter()
            .filter(needs_full_calendar)
            .map(|meta| meta.id)
            .collect();
        if full_ids.is_empty() {
            continue;
        }
        let mut fetched = transport
            .fetch_full(&account.id, &full_ids, labels, cancel)
            .map_err(|error| error.to_string())?;
        for full in &mut fetched {
            hydrate_ics_attachment_if_needed(transport, full, cancel, warnings)?;
        }
        full_messages.extend(fetched);
    }

    Ok(full_messages)
}

fn hydrate_ics_attachment_if_needed(
    transport: &dyn MailboxTransport,
    full: &mut MessageFull,
    cancel: &CancelToken,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if full.body.ics.is_some()
        || full.body.ics_parse_failed_closed
        || full.body.ics_attachment_ids.is_empty()
    {
        return Ok(());
    }
    let attachment_ids = full.body.ics_attachment_ids.clone();
    let mut parsed_event = None;
    for attachment_id in &attachment_ids {
        let bytes = match transport.fetch_attachment(
            &full.meta.account,
            &full.meta.id,
            attachment_id,
            cancel,
        ) {
            Ok(bytes) => bytes,
            Err(error @ TransportError::AuthRequired(_)) => return Err(error.to_string()),
            Err(error) => {
                if cancel.is_cancelled() {
                    return Err(error.to_string());
                }
                full.body.ics = None;
                full.body.ics_parse_failed_closed = true;
                warnings.push(format!(
                    "calendar attachment fetch failed for {}/{}: {error}",
                    full.meta.account, full.meta.id
                ));
                return Ok(());
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        match parse_ics_event(&text) {
            IcsParseOutcome::Event(event) => {
                if let Some(existing) = &parsed_event {
                    if existing != &event {
                        full.body.ics = None;
                        full.body.ics_parse_failed_closed = true;
                        return Ok(());
                    }
                } else {
                    parsed_event = Some(event);
                }
            }
            IcsParseOutcome::FailedClosed => {
                full.body.ics = None;
                full.body.ics_parse_failed_closed = true;
                return Ok(());
            }
            IcsParseOutcome::NoEvent => {}
        }
    }
    full.body.ics = parsed_event;
    Ok(())
}

fn load_cached_labels_by_account(
    profile: &ProfileConfig,
    store: &LockedTxnStore,
) -> Result<BTreeMap<AccountId, Vec<LiveLabel>>, String> {
    let mut labels = BTreeMap::new();
    for account in &profile.accounts {
        let rows = store
            .load_account_labels(&account.id)
            .map_err(|error| error.to_string())?;
        labels.insert(account.id.clone(), rows);
    }
    Ok(labels)
}

fn fetch_labels_by_account(
    profile: &ProfileConfig,
    transport: &dyn MailboxTransport,
    cancel: &CancelToken,
) -> Result<BTreeMap<AccountId, Vec<LiveLabel>>, String> {
    let mut labels_by_account = BTreeMap::new();
    for account in &profile.accounts {
        cancel.check().map_err(|error| error.to_string())?;
        let live = transport
            .list_labels(&account.id, cancel)
            .map_err(|error| error.to_string())?;
        labels_by_account.insert(account.id.clone(), live);
    }
    Ok(labels_by_account)
}

fn fetch_doc_comment_candidates(
    profile: &ProfileConfig,
    transport: &dyn MailboxTransport,
    labels_by_account: &BTreeMap<AccountId, Vec<LiveLabel>>,
    window: Duration,
    cancel: &CancelToken,
    warnings: &mut Vec<String>,
) -> Result<Vec<MessageFull>, String> {
    let sender_clauses: Vec<String> = profile
        .sweeps
        .doc_comment_senders
        .iter()
        .map(|sender| format!("from:{}", sender.as_str()))
        .collect();
    let sender_group = if sender_clauses.len() == 1 {
        sender_clauses[0].clone()
    } else {
        format!("({})", sender_clauses.join(" OR "))
    };
    let query = format!("in:inbox {sender_group} {}", newer_than_clause(window));
    let mut full_messages = Vec::new();

    for account in &profile.accounts {
        cancel.check().map_err(|error| error.to_string())?;
        let page = transport
            .search_ids(&account.id, &query, SWEEP_SLICE_MAX_RESULTS, cancel)
            .map_err(|error| error.to_string())?;
        if page.truncated {
            warnings.push(format!(
                "docs slice truncated at {SWEEP_SLICE_MAX_RESULTS} messages for account `{}`",
                account.id
            ));
        }
        if page.message_ids.is_empty() {
            continue;
        }
        let labels = labels_by_account
            .get(&account.id)
            .map_or(&[][..], Vec::as_slice);
        let metas = transport
            .fetch_metadata(&account.id, &page.message_ids, labels, cancel)
            .map_err(|error| error.to_string())?;
        let full_ids: Vec<MessageId> = metas
            .into_iter()
            .filter(|meta| is_doc_comment_message(meta, &profile.sweeps.doc_comment_senders))
            .map(|meta| meta.id)
            .collect();
        if full_ids.is_empty() {
            continue;
        }
        let fetched = transport
            .fetch_full(&account.id, &full_ids, labels, cancel)
            .map_err(|error| error.to_string())?;
        full_messages.extend(fetched);
    }

    Ok(full_messages)
}

#[expect(
    clippy::too_many_arguments,
    reason = "two-pass resolver orchestration coordinates transport, resolver factory, and borrowed sweep state"
)]
fn run_single_resolver_sweep<F>(
    profile: &ProfileConfig,
    spec: &ResolverSpec,
    transport: &dyn MailboxTransport,
    labels_by_account: &BTreeMap<AccountId, Vec<LiveLabel>>,
    window: Duration,
    my_handles: &[String],
    promoted_ids: &BTreeSet<ScopedMessageId>,
    reverted: &BTreeSet<RevertKey>,
    resolver_factory: &mut F,
    cancel: &CancelToken,
    warnings: &mut Vec<String>,
) -> Result<Vec<ValidatedMutation>, String>
where
    F: FnMut(&ResolverSpec, &CancelToken) -> Result<Box<dyn ExternalStateResolver>, TransportError>,
{
    let scoped_query = format!("({}) {}", spec.query, newer_than_clause(window));
    let mut metas = Vec::new();
    let mut unique_item_ids = BTreeSet::new();

    for account in &profile.accounts {
        cancel.check().map_err(|error| error.to_string())?;
        let page = transport
            .search_ids(&account.id, &scoped_query, SWEEP_SLICE_MAX_RESULTS, cancel)
            .map_err(|error| error.to_string())?;
        if page.truncated {
            warnings.push(format!(
                "resolver `{}` slice truncated at {SWEEP_SLICE_MAX_RESULTS} messages for account `{}`",
                spec.name, account.id
            ));
        }
        if page.message_ids.is_empty() {
            continue;
        }
        let labels = labels_by_account
            .get(&account.id)
            .map_or(&[][..], Vec::as_slice);
        let fetched_metas = transport
            .fetch_metadata(&account.id, &page.message_ids, labels, cancel)
            .map_err(|error| error.to_string())?;
        for meta in fetched_metas {
            if let Some(item_id) = extract_item_id(spec, &meta.subject) {
                unique_item_ids.insert(item_id);
                metas.push(meta);
            }
        }
    }

    if unique_item_ids.is_empty() {
        return Ok(Vec::new());
    }

    let item_ids: Vec<String> = unique_item_ids.into_iter().collect();
    let mut resolver = resolver_factory(spec, cancel).map_err(|error| error.to_string())?;
    let states = resolver
        .resolve_batch(&item_ids, cancel)
        .map_err(|error| error.to_string())?;

    // Pass 1: Unbounded All-Mail security-alert guard for ClosedOther items.
    let alert_queries = plan_historical_alert_queries(spec, &metas, &states);
    let mut security_blocked_ids = BTreeSet::new();
    for query_plan in alert_queries {
        cancel.check().map_err(|error| error.to_string())?;
        let hit_page = transport
            .search_ids(&query_plan.account, &query_plan.query, 1, cancel)
            .map_err(|error| error.to_string())?;
        if !hit_page.message_ids.is_empty() {
            security_blocked_ids.insert((query_plan.account, query_plan.item_id));
        }
    }

    // Targeted Phase 2: fetch full bodies ONLY for unread `@/fyi` Open (not assigned_to_me) items.
    let mut full_ids_by_account: BTreeMap<AccountId, Vec<MessageId>> = BTreeMap::new();
    for meta in &metas {
        if needs_full_for_resolver_mention(meta, spec, &states, promoted_ids) {
            full_ids_by_account
                .entry(meta.account.clone())
                .or_default()
                .push(meta.id.clone());
        }
    }

    let mut bodies_by_scoped: BTreeMap<ScopedMessageId, MessageBody> = BTreeMap::new();
    for (account, ids) in full_ids_by_account {
        cancel.check().map_err(|error| error.to_string())?;
        let labels = labels_by_account
            .get(&account)
            .map_or(&[][..], Vec::as_slice);
        let full_batch = transport
            .fetch_full(&account, &ids, labels, cancel)
            .map_err(|error| error.to_string())?;
        for full in full_batch {
            bodies_by_scoped.insert(full.meta.scoped_id(), full.body);
        }
    }

    let combined: Vec<MessageFull> = metas
        .into_iter()
        .map(|meta| {
            let body = bodies_by_scoped
                .remove(&meta.scoped_id())
                .unwrap_or_default();
            MessageFull { meta, body }
        })
        .collect();

    let context = ResolverPlanContext {
        spec,
        my_handles,
        states: &states,
        security_blocked_ids: &security_blocked_ids,
        promoted_ids,
        reverted,
    };
    Ok(plan_resolver_actions(&combined, &context))
}

fn needs_full_for_resolver_mention(
    meta: &MessageMeta,
    spec: &ResolverSpec,
    states: &BTreeMap<String, ExternalItemState>,
    promoted_ids: &BTreeSet<ScopedMessageId>,
) -> bool {
    if meta.in_inbox()
        || !meta.is_unread()
        || !meta.has_label_str(LABEL_STATUS_FYI)
        || promoted_ids.contains(&meta.scoped_id())
    {
        return false;
    }
    let Some(item_id) = extract_item_id(spec, &meta.subject) else {
        return false;
    };
    matches!(
        states.get(&item_id),
        Some(ExternalItemState::Open {
            assigned_to_me: false,
            ..
        })
    )
}

fn newer_than_clause(window: Duration) -> String {
    let day_count = (window.as_secs() / SECONDS_PER_DAY).max(1);
    format!("newer_than:{day_count}d")
}

fn collect_owner_handles(profile: &ProfileConfig) -> Vec<String> {
    let mut handles = BTreeSet::new();
    for account in &profile.accounts {
        for address in std::iter::once(&account.email).chain(account.aliases.iter()) {
            if let Some((local, _)) = address.as_str().split_once('@') {
                let base = local.split('+').next().unwrap_or(local);
                if !base.is_empty() {
                    handles.insert(base.to_owned());
                }
            }
        }
    }
    handles.into_iter().collect()
}

fn load_promoted_by_resolver_locked(
    profile: &ProfileConfig,
    store: &LockedTxnStore,
) -> Result<BTreeMap<String, BTreeSet<ScopedMessageId>>, String> {
    let mut promoted = BTreeMap::new();
    for spec in &profile.resolvers {
        let sweep_name = resolver_sweep_name(spec);
        let ids = store
            .load_promoted_message_ids(&sweep_name)
            .map_err(|error| error.to_string())?;
        promoted.insert(sweep_name, ids);
    }
    Ok(promoted)
}

fn load_promoted_by_resolver_readonly(
    profile: &ProfileConfig,
    reader: &ReadOnlyStore,
) -> Result<BTreeMap<String, BTreeSet<ScopedMessageId>>, String> {
    let mut promoted = BTreeMap::new();
    for spec in &profile.resolvers {
        let sweep_name = resolver_sweep_name(spec);
        let ids = reader
            .load_promoted_message_ids(&sweep_name)
            .map_err(|error| error.to_string())?;
        promoted.insert(sweep_name, ids);
    }
    Ok(promoted)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tempfile::tempdir;

    use crate::adapter::fake::{FakeMailboxTransport, FakeResolver};
    use crate::domain::{
        AccountConfig, AiPolicy, CompiledPattern, EmailAddress, EpochSecs, FacetVocab, LabelName,
        SweepSettings, ThreadId, TransportKind,
    };

    use super::*;

    #[test]
    fn dry_run_sweep_works_on_cold_start_and_live_sweep_commits_write_ahead() {
        let dir = tempdir().unwrap();
        let account = AccountId::parse("corp").unwrap();
        let profile = ProfileConfig {
            profile_name: "corp".to_owned(),
            state_dir: None,
            transport: TransportKind::Gog {
                bin: None,
                disabled_commands: vec![],
            },
            ai_policy: AiPolicy::Off,
            enable_direct_trash: false,
            accounts: vec![AccountConfig {
                id: account.clone(),
                email: EmailAddress::parse("alice@example.com").unwrap(),
                aliases: vec![],
            }],
            vocab: FacetVocab::builtin_default(),
            rules: vec![],
            tests: vec![],
            sweeps: SweepSettings {
                enabled: BTreeSet::from([SweepKind::Resolvers, SweepKind::ArchiveRead]),
                archive_read_age: Duration::from_hours(48),
                window: Duration::from_hours(14 * 24),
                doc_comment_senders: vec![],
            },
            resolvers: vec![ResolverSpec {
                name: "tracker".to_owned(),
                argv: vec!["/bin/true".to_owned()],
                query: "label:topic/dev".to_owned(),
                id_pattern: CompiledPattern::new(r"\[#(\d{4,})\]").unwrap(),
                comment_header_pattern: None,
                footer_markers: vec![],
                muted_senders: vec![],
                muted_subaddress_tokens: vec![],
                self_senders: vec![],
                security_senders: vec![],
                security_alert_labels: vec![],
                timeout: Duration::from_secs(5),
            }],
        };

        let transport = FakeMailboxTransport::new();
        transport.seed_message(MessageFull {
            meta: MessageMeta {
                account: account.clone(),
                id: MessageId::parse("msg-1").unwrap(),
                thread_id: ThreadId::parse("thr-1").unwrap(),
                history_id: Some(10),
                internal_date: EpochSecs::from_secs(1_700_000_000),
                from: Some(EmailAddress::parse("bot@example.com").unwrap()),
                to: vec![],
                delivered_to: None,
                list_id: None,
                has_list_unsubscribe: false,
                calendar_token: None,
                subject: "Issue [#99999] fixed".to_owned(),
                snippet: String::new(),
                label_names: BTreeSet::from([
                    LabelName::parse("INBOX").unwrap(),
                    LabelName::parse("UNREAD").unwrap(),
                ]),
            },
            body: MessageBody::default(),
        });

        let make_fake_resolver = |_spec: &ResolverSpec, _cancel: &CancelToken| {
            let mut fake = FakeResolver::new();
            fake.insert("99999", ExternalItemState::ClosedFixed);
            Ok(Box::new(fake) as Box<dyn ExternalStateResolver>)
        };

        let cancel = CancelToken::new();
        let reader = ReadOnlyStore::open_or_empty(dir.path(), "corp").unwrap();
        let dry = sweep_dry_run_with_resolvers(
            &profile,
            &reader,
            &transport,
            make_fake_resolver,
            &cancel,
        )
        .unwrap();

        let mut store = LockedTxnStore::open(dir.path(), "corp").unwrap();
        let live = sweep_live_with_resolvers(
            &profile,
            &mut store,
            &transport,
            make_fake_resolver,
            &cancel,
        )
        .unwrap();

        assert_eq!(dry.planned, 1);
        assert_eq!(dry.applied, 0);
        assert_eq!(live.applied, 1);
        assert_eq!(
            transport.message_labels(&account, &MessageId::parse("msg-1").unwrap()),
            vec!["@/done".to_owned(), "UNREAD".to_owned()]
        );
    }

    #[test]
    fn calendar_sweep_hydrates_external_ics_attachment_to_supersede_old_revision() {
        let dir = tempdir().unwrap();
        let account = AccountId::parse("corp").unwrap();
        let profile = ProfileConfig {
            profile_name: "corp".to_owned(),
            state_dir: None,
            transport: TransportKind::Gog {
                bin: None,
                disabled_commands: vec![],
            },
            ai_policy: AiPolicy::Off,
            enable_direct_trash: false,
            accounts: vec![AccountConfig {
                id: account.clone(),
                email: EmailAddress::parse("alice@example.com").unwrap(),
                aliases: vec![],
            }],
            vocab: FacetVocab::builtin_default(),
            rules: vec![],
            tests: vec![],
            sweeps: SweepSettings {
                enabled: BTreeSet::from([SweepKind::CalendarDedup]),
                archive_read_age: Duration::from_hours(48),
                window: Duration::from_hours(14 * 24),
                doc_comment_senders: vec![],
            },
            resolvers: vec![],
        };

        let transport = FakeMailboxTransport::new();
        let make_cal_stub = |id: &str, attachment_id: &str| MessageFull {
            meta: MessageMeta {
                account: account.clone(),
                id: MessageId::parse(id).unwrap(),
                thread_id: ThreadId::parse("thr-cal").unwrap(),
                history_id: Some(10),
                internal_date: EpochSecs::from_secs(1_700_000_000),
                from: None,
                to: vec![],
                delivered_to: None,
                list_id: None,
                has_list_unsubscribe: false,
                calendar_token: Some(
                    crate::domain::CalendarNotificationToken::TimeOrRecurrenceUpdated,
                ),
                subject: "Weekly Sync".to_owned(),
                snippet: String::new(),
                label_names: BTreeSet::from([
                    LabelName::parse("INBOX").unwrap(),
                    LabelName::parse("kind/calendar").unwrap(),
                ]),
            },
            body: MessageBody {
                plain_text: String::new(),
                ics: None,
                ics_attachment_ids: vec![attachment_id.to_owned()],
                ics_parse_failed_closed: false,
            },
        };
        transport.seed_message(make_cal_stub("cal-old", "att-old"));
        transport.seed_message(make_cal_stub("cal-new", "att-new"));
        transport.seed_attachment(
            &account,
            &MessageId::parse("cal-old").unwrap(),
            "att-old",
            concat!(
                "BEGIN:VCALENDAR\r\n",
                "METHOD:REQUEST\r\n",
                "BEGIN:VEVENT\r\n",
                "UID:shared-uid@google.com\r\n",
                "SEQUENCE:1\r\n",
                "END:VEVENT\r\n",
                "END:VCALENDAR\r\n",
            )
            .as_bytes()
            .to_vec(),
        );
        transport.seed_attachment(
            &account,
            &MessageId::parse("cal-new").unwrap(),
            "att-new",
            concat!(
                "BEGIN:VCALENDAR\r\n",
                "METHOD:REQUEST\r\n",
                "BEGIN:VEVENT\r\n",
                "UID:shared-uid@google.com\r\n",
                "SEQUENCE:2\r\n",
                "END:VEVENT\r\n",
                "END:VCALENDAR\r\n",
            )
            .as_bytes()
            .to_vec(),
        );

        let reader = ReadOnlyStore::open_or_empty(dir.path(), "corp").unwrap();
        let outcome = sweep_dry_run(&profile, &reader, &transport, &CancelToken::new()).unwrap();
        assert_eq!(outcome.planned, 1);
        assert_eq!(outcome.counts_by_sweep.get("calendar_dedup"), Some(&1));
    }
}
