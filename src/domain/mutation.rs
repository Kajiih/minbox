//! Validated non-destructive label mutations, ledger records, undo planning, and feedback events.

use std::collections::BTreeSet;
use std::fmt;

use super::error::DomainError;
use super::message::{AccountId, EpochSecs, MessageId, MessageMeta, ScopedMessageId};
use super::vocab::{LABEL_STATUS_READ_LATER, LABEL_STATUS_TODO, LABEL_STATUS_WAITING, LabelName};

/// Semantic kind of automated mutation recorded in the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionKind {
    /// Archive and transition a resolved/superseded item to `@/done`.
    Close,
    /// Promote an actionable item back to `INBOX` + `@/todo`.
    Promote,
    /// Add orthogonal `circle/` or `topic/` labels without changing `@/` status.
    Tag,
    /// Archive a read ephemeral item to `@/done`.
    Archive,
    /// Inverse mutation created by `minbox undo`.
    Undo,
}

impl ActionKind {
    /// Returns the canonical `snake_case` wire/SQLite representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Close => "close",
            Self::Promote => "promote",
            Self::Tag => "tag",
            Self::Archive => "archive",
            Self::Undo => "undo",
        }
    }

    /// Parses a stored [`ActionKind`] string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "close" => Some(Self::Close),
            "promote" => Some(Self::Promote),
            "tag" => Some(Self::Tag),
            "archive" => Some(Self::Archive),
            "undo" => Some(Self::Undo),
            _ => None,
        }
    }
}

impl fmt::Display for ActionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle state of a write-ahead ledger mutation row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MutationStatus {
    /// Written ahead to SQLite before Gmail RPC completed; outcome unknown on crash.
    Pending,
    /// Confirmed committed on Gmail.
    Applied,
    /// Confirmed reversed by `minbox undo`.
    Reverted,
    /// Permanently rejected by Gmail (`400`/`404`) or confirmed absent during `reconcile`.
    Failed,
}

impl MutationStatus {
    /// Returns the canonical SQLite status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applied => "applied",
            Self::Reverted => "reverted",
            Self::Failed => "failed",
        }
    }

    /// Parses a stored [`MutationStatus`] string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "applied" => Some(Self::Applied),
            "reverted" => Some(Self::Reverted),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

impl fmt::Display for MutationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Originating `(sweep, action_kind)` attribution preserved across composed mutations so revert
/// memory and at-most-once promotion tracking stay accurate per individual sweep.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MutationSource {
    /// Originating sweep identifier.
    pub sweep: String,
    /// Semantic action kind performed by that sweep.
    pub action_kind: ActionKind,
}

/// Validated non-destructive Gmail label mutation invariant.
///
/// Enforces:
/// - Never adds `TRASH` or `SPAM`.
/// - Never removes `UNREAD` (automated sweeps never fabricate a "read" signal).
/// - Non-empty and disjoint (`add ∩ remove == ∅`).
/// - At most one `@/` status label in `add`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedMutation {
    target: ScopedMessageId,
    add_labels: BTreeSet<LabelName>,
    remove_labels: BTreeSet<LabelName>,
    sweep: String,
    action_kind: ActionKind,
    sources: Vec<MutationSource>,
    reason: String,
}

impl ValidatedMutation {
    /// Constructs a [`ValidatedMutation`] after enforcing every non-destructive and single-status
    /// invariant.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidMutation`] if any safety invariant is violated.
    pub fn new(
        target: ScopedMessageId,
        add_labels: BTreeSet<LabelName>,
        remove_labels: BTreeSet<LabelName>,
        sweep: String,
        action_kind: ActionKind,
        reason: String,
    ) -> Result<Self, DomainError> {
        let sources = vec![MutationSource {
            sweep: sweep.clone(),
            action_kind,
        }];
        Self::with_sources(
            target,
            add_labels,
            remove_labels,
            sweep,
            action_kind,
            sources,
            reason,
        )
    }

    /// Constructs a validated inverse mutation for `minbox undo`.
    ///
    /// Preserves all non-destructive safety invariants (no `TRASH`/`SPAM` additions, no `UNREAD`
    /// removals, disjoint non-empty label sets) while permitting restoration of multiple `@/`
    /// status labels that were originally stripped together by a status-cleanup transition.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidMutation`] if any non-destructive invariant is violated.
    pub fn new_undo(
        target: ScopedMessageId,
        add_labels: BTreeSet<LabelName>,
        remove_labels: BTreeSet<LabelName>,
        sweep: String,
        reason: String,
    ) -> Result<Self, DomainError> {
        Self::validate_non_destructive(&add_labels, &remove_labels)?;
        Ok(Self::finish_validated(
            target,
            add_labels,
            remove_labels,
            sweep,
            ActionKind::Undo,
            Vec::new(),
            reason,
        ))
    }

    /// Constructs a composed [`ValidatedMutation`] carrying explicit per-sweep [`MutationSource`]
    /// attributions.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidMutation`] if any safety invariant is violated.
    pub fn with_sources(
        target: ScopedMessageId,
        add_labels: BTreeSet<LabelName>,
        remove_labels: BTreeSet<LabelName>,
        sweep: String,
        action_kind: ActionKind,
        sources: Vec<MutationSource>,
        reason: String,
    ) -> Result<Self, DomainError> {
        Self::validate_non_destructive(&add_labels, &remove_labels)?;
        let added_statuses = add_labels.iter().filter(|label| label.is_status()).count();
        if added_statuses > 1 {
            return Err(DomainError::InvalidMutation(
                "mutation may add at most one `@/` status label".to_owned(),
            ));
        }
        Ok(Self::finish_validated(
            target,
            add_labels,
            remove_labels,
            sweep,
            action_kind,
            sources,
            reason,
        ))
    }

    /// Returns the account-scoped target message ID.
    #[must_use]
    pub const fn target(&self) -> &ScopedMessageId {
        &self.target
    }

    /// Returns canonical label names to add.
    #[must_use]
    pub const fn add_labels(&self) -> &BTreeSet<LabelName> {
        &self.add_labels
    }

    /// Returns canonical label names to remove.
    #[must_use]
    pub const fn remove_labels(&self) -> &BTreeSet<LabelName> {
        &self.remove_labels
    }

    /// Returns the originating sweep name.
    #[must_use]
    pub fn sweep(&self) -> &str {
        &self.sweep
    }

    /// Returns the semantic [`ActionKind`].
    #[must_use]
    pub const fn action_kind(&self) -> ActionKind {
        self.action_kind
    }

    /// Returns all originating `(sweep, action_kind)` attributions (one or more when composed).
    #[must_use]
    pub fn sources(&self) -> &[MutationSource] {
        &self.sources
    }

    /// Returns the human-readable audit rationale.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    fn validate_non_destructive(
        add_labels: &BTreeSet<LabelName>,
        remove_labels: &BTreeSet<LabelName>,
    ) -> Result<(), DomainError> {
        if add_labels.is_empty() && remove_labels.is_empty() {
            return Err(DomainError::InvalidMutation(
                "mutation must add or remove at least one label".to_owned(),
            ));
        }
        if add_labels.iter().any(LabelName::is_trash_or_spam) {
            return Err(DomainError::InvalidMutation(
                "automated mutation must never add TRASH or SPAM".to_owned(),
            ));
        }
        if remove_labels.iter().any(|label| label.as_str() == "UNREAD") {
            return Err(DomainError::InvalidMutation(
                "automated mutation must never remove UNREAD".to_owned(),
            ));
        }
        if let Some(overlap) = add_labels.intersection(remove_labels).next() {
            return Err(DomainError::InvalidMutation(format!(
                "label `{overlap}` appears in both add and remove sets"
            )));
        }
        Ok(())
    }

    fn finish_validated(
        target: ScopedMessageId,
        add_labels: BTreeSet<LabelName>,
        remove_labels: BTreeSet<LabelName>,
        sweep: String,
        action_kind: ActionKind,
        sources: Vec<MutationSource>,
        reason: String,
    ) -> Self {
        let normalized_sources = if sources.is_empty() {
            vec![MutationSource {
                sweep: sweep.clone(),
                action_kind,
            }]
        } else {
            sources
        };
        Self {
            target,
            add_labels,
            remove_labels,
            sweep,
            action_kind,
            sources: normalized_sources,
            reason,
        }
    }
}

/// Persisted ledger mutation row returned from SQLite for `undo`, `reconcile`, and `status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedMutation {
    /// SQLite row ID.
    pub id: i64,
    /// Owning run ID.
    pub run_id: String,
    /// Account-scoped target message.
    pub target: ScopedMessageId,
    /// Originating sweep identifier.
    pub sweep: String,
    /// Action kind.
    pub action_kind: ActionKind,
    /// Ledger lifecycle status.
    pub status: MutationStatus,
    /// Labels added by this mutation.
    pub add_labels: BTreeSet<LabelName>,
    /// Labels removed by this mutation.
    pub remove_labels: BTreeSet<LabelName>,
    /// Optional source mutation ID reverted by an [`ActionKind::Undo`] row.
    pub reverts_mutation_id: Option<i64>,
    /// Human-readable audit rationale.
    pub reason: String,
    /// Recording timestamp.
    pub recorded_at: EpochSecs,
}

/// Planned inverse mutation for `minbox undo`, or a skip explanation when live labels drifted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoPlan {
    /// Safe to execute this inverse mutation.
    Apply(ValidatedMutation),
    /// Skipped because live labels drifted (unless `--force` is passed).
    Skip(String),
}

/// Computes the inverse [`UndoPlan`] for `recorded` against `live_labels`, guarding against
/// `TRASH`/`SPAM` and `@/` status drift unless `force` is `true`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidMutation`] only if the inverse cannot satisfy non-destructive
/// invariants (for example, if a corrupted row had `UNREAD` in `add_labels`).
pub fn plan_undo_mutation(
    recorded: &RecordedMutation,
    live_labels: &BTreeSet<LabelName>,
    force: bool,
) -> Result<UndoPlan, DomainError> {
    let mut inverse_add = recorded.remove_labels.clone();
    let mut inverse_remove = recorded.add_labels.clone();

    let restored_statuses: BTreeSet<LabelName> = inverse_add
        .iter()
        .filter(|label| label.is_status())
        .cloned()
        .collect();
    let expected_present: BTreeSet<LabelName> = inverse_remove
        .iter()
        .filter(|label| label.is_status())
        .cloned()
        .collect();
    let remaining_statuses: Vec<LabelName> = live_labels
        .iter()
        .filter(|label| label.is_status() && !expected_present.contains(*label))
        .cloned()
        .collect();
    let touches_status_or_inbox = !restored_statuses.is_empty()
        || !expected_present.is_empty()
        || inverse_add.iter().any(|label| label.as_str() == "INBOX");

    if !force {
        let discarded: Vec<&str> = live_labels
            .iter()
            .filter(|label| label.is_trash_or_spam())
            .map(LabelName::as_str)
            .collect();
        if !discarded.is_empty() {
            return Ok(UndoPlan::Skip(format!(
                "message is in {discarded:?} (pass --force to revert anyway)"
            )));
        }
        if touches_status_or_inbox {
            if !remaining_statuses.is_empty() {
                let names: Vec<&str> = remaining_statuses.iter().map(LabelName::as_str).collect();
                return Ok(UndoPlan::Skip(format!(
                    "live status drifted to {names:?} (pass --force to strip conflicting status)"
                )));
            }
            let missing: Vec<&str> = expected_present
                .iter()
                .filter(|label| !live_labels.contains(*label))
                .map(LabelName::as_str)
                .collect();
            if !missing.is_empty() {
                return Ok(UndoPlan::Skip(format!(
                    "expected status {missing:?} already removed (pass --force to restore anyway)"
                )));
            }
        }
    } else if touches_status_or_inbox {
        for drifted in remaining_statuses {
            if !restored_statuses.contains(&drifted) {
                inverse_remove.insert(drifted);
            }
        }
    }

    // Remove no-op overlap if force stripping collided with restored labels.
    inverse_add.retain(|label| !inverse_remove.contains(label));
    if inverse_add.is_empty() && inverse_remove.is_empty() {
        return Ok(UndoPlan::Skip("inverse mutation is a no-op".to_owned()));
    }
    let mutation = ValidatedMutation::new_undo(
        recorded.target.clone(),
        inverse_add,
        inverse_remove,
        recorded.sweep.clone(),
        format!("undo run {} mutation #{}", recorded.run_id, recorded.id),
    )?;
    Ok(UndoPlan::Apply(mutation))
}

/// Per-message outcome returned by `GmailWrite::batch_modify`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatchOutcome {
    /// Messages confirmed modified by Gmail.
    pub committed: Vec<MessageId>,
    /// Messages permanently rejected by Gmail (`400`/`404`) with error detail.
    pub rejected: Vec<(MessageId, String)>,
    /// Messages whose outcome is uncertain (`5xx`/timeout/`SIGTERM`); remain `pending`.
    pub uncertain: Vec<MessageId>,
}

/// Compact operational heartbeat written atomically alongside `state.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunHeartbeat {
    /// Owning profile name.
    pub profile_name: String,
    /// Last run identifier.
    pub last_run_id: String,
    /// Command that produced this heartbeat (`sync`, `sweep`, `undo`, `reconcile`).
    pub command: String,
    /// UTC epoch seconds of run completion.
    pub finished_at: EpochSecs,
    /// Whether the run completed without unrecovered errors.
    pub ok: bool,
    /// Mutations committed during the run.
    pub applied_count: usize,
    /// Mutations still lingering in `pending` state after the run.
    pub pending_count: usize,
}

/// High-level run record stored in the `runs` table for `minbox status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSummary {
    /// Unique run identifier.
    pub run_id: String,
    /// Command name (`sweep`, `sync`, `undo`, `reconcile`).
    pub command: String,
    /// UTC epoch seconds when the run started.
    pub started_at: EpochSecs,
    /// UTC epoch seconds when the run finished (`None` if crashed mid-run).
    pub finished_at: Option<EpochSecs>,
    /// Applied mutations in this run.
    pub applied_count: usize,
    /// Pending mutations in this run.
    pub pending_count: usize,
    /// Failed mutations in this run.
    pub failed_count: usize,
    /// Reverted mutations in this run.
    pub reverted_count: usize,
}

/// Causal user feedback signal inferred from `history.list` transitions (excluding self-echoes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FeedbackEventType {
    /// New incoming message arrived.
    Arrived,
    /// User read a previously unread message.
    Read,
    /// User sent/replied in the mailbox.
    Replied,
    /// User starred a message.
    Starred,
    /// User moved a previously auto-archived message back into `INBOX`.
    RescuedInbox,
    /// User manually applied a user label not applied by `minbox`.
    ManualLabel,
    /// User trashed an unread message.
    TrashedUnread,
    /// User trashed a read message.
    TrashedAfterRead,
}

impl FeedbackEventType {
    /// Returns the canonical `snake_case` SQLite value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Arrived => "arrived",
            Self::Read => "read",
            Self::Replied => "replied",
            Self::Starred => "starred",
            Self::RescuedInbox => "rescued_inbox",
            Self::ManualLabel => "manual_label",
            Self::TrashedUnread => "trashed_unread",
            Self::TrashedAfterRead => "trashed_after_read",
        }
    }

    /// Parses a stored `snake_case` [`FeedbackEventType`] string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "arrived" => Some(Self::Arrived),
            "read" => Some(Self::Read),
            "replied" => Some(Self::Replied),
            "starred" => Some(Self::Starred),
            "rescued_inbox" => Some(Self::RescuedInbox),
            "manual_label" => Some(Self::ManualLabel),
            "trashed_unread" => Some(Self::TrashedUnread),
            "trashed_after_read" => Some(Self::TrashedAfterRead),
            _ => None,
        }
    }
}

/// One causal feedback observation recorded during `Engine::sync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedbackEvent {
    /// Owning account identifier.
    pub account: AccountId,
    /// Target message ID.
    pub message_id: MessageId,
    /// Mailbox `historyId` at which the transition was observed.
    pub history_id: u64,
    /// Event category.
    pub event_type: FeedbackEventType,
    /// Optional structured detail (e.g., manually applied label name).
    pub detail: String,
    /// Observation timestamp.
    pub observed_at: EpochSecs,
}

/// Per-account sync status row reported by `minbox status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountStatusRow {
    /// Account identifier.
    pub account: AccountId,
    /// Account email address.
    pub email: String,
    /// Latest persisted Gmail `historyId`.
    pub last_history_id: Option<u64>,
    /// Timestamp of last completed sync.
    pub last_sync_at: Option<EpochSecs>,
    /// Cached messages in SQLite.
    pub cached_messages: usize,
    /// Cached user labels in SQLite.
    pub cached_user_labels: usize,
}

/// Complete read-only operational status snapshot for `minbox status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusSnapshot {
    /// Owning profile name.
    pub profile_name: String,
    /// `true` if `state.db` exists on disk.
    pub database_exists: bool,
    /// Per-account sync cursors and cache counts.
    pub accounts: Vec<AccountStatusRow>,
    /// Count of lingering `pending` mutations requiring `minbox reconcile`.
    pub pending_mutations: usize,
    /// Most recent run summaries.
    pub recent_runs: Vec<RunSummary>,
    /// Decoded last heartbeat if present on disk.
    pub heartbeat: Option<RunHeartbeat>,
}

/// Synchronization mode executed for one account in `Engine::sync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    /// Incremental Gmail `history.list` synchronization.
    IncrementalHistory,
    /// Full-window resync triggered by an expired `startHistoryId`.
    CursorExpiredFallback,
    /// Initial or explicit bounded-window backfill search.
    WindowBackfill,
}

impl SyncMode {
    /// Returns the canonical `snake_case` wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IncrementalHistory => "incremental_history",
            Self::CursorExpiredFallback => "cursor_expired_fallback",
            Self::WindowBackfill => "window_backfill",
        }
    }
}

impl fmt::Display for SyncMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-account summary emitted by `Engine::sync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSyncOutcome {
    /// Account identifier.
    pub account: AccountId,
    /// Sync mode executed.
    pub mode: SyncMode,
    /// Count of refreshed Gmail labels.
    pub labels_synced: usize,
    /// Count of message metadata rows upserted.
    pub messages_upserted: usize,
    /// Count of causal user feedback events recorded (excluding self-echoes).
    pub feedback_events_recorded: usize,
    /// Count of lingering `pending` ledger mutations auto-promoted to `applied`.
    pub pending_auto_promoted: usize,
    /// Persisted Gmail `historyId` cursor after sync.
    pub latest_history_id: Option<u64>,
}

/// Overall outcome returned by `Engine::sync`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncOutcome {
    /// Run identifier recorded in `runs`.
    pub run_id: String,
    /// Per-account synchronization results.
    pub accounts: Vec<AccountSyncOutcome>,
}

/// Outcome of `minbox undo`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UndoOutcome {
    /// Original run identifier targeted for undo.
    pub target_run_id: String,
    /// Undo run identifier (empty on dry-run).
    pub undo_run_id: String,
    /// Mutations reverted (or planned on dry-run).
    pub reverted: usize,
    /// Mutations skipped due to drift checks or no-op inverse.
    pub skipped: usize,
    /// Mutations failed or left pending during revert.
    pub failed_or_pending: usize,
    /// Per-message skip or failure notes.
    pub notes: Vec<String>,
}

/// Outcome of `minbox reconcile`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReconcileOutcome {
    /// Total `pending` rows inspected.
    pub inspected: usize,
    /// Rows confirmed present on Gmail and promoted `pending -> applied`.
    pub promoted_applied: usize,
    /// Rows confirmed absent on Gmail and marked `pending -> failed`.
    pub marked_failed: usize,
    /// Rows that could not be resolved (fetch failure or missing message).
    pub still_pending: usize,
    /// Whether `--dry-run` prevented SQLite updates.
    pub dry_run: bool,
}

/// Execution counts emitted by `minbox rules apply`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RulesApplySummary {
    /// Labels renamed in place.
    pub labels_renamed: usize,
    /// Labels updated in place (color/visibility).
    pub labels_updated: usize,
    /// Labels created parents-first.
    pub labels_created: usize,
    /// Labels deleted children-first.
    pub labels_deleted: usize,
    /// Filters created.
    pub filters_created: usize,
    /// Filters deleted.
    pub filters_deleted: usize,
    /// Whether `--dry-run` skipped remote mutations.
    pub dry_run: bool,
}

/// Live blast-radius preview row for one compiled filter in `minbox rules simulate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesSimulateRow {
    /// Target account.
    pub account: AccountId,
    /// Source rule IDs contributing to this filter.
    pub rule_ids: Vec<String>,
    /// Gmail query executed for preview.
    pub query: String,
    /// Matched live message count (capped at preview limit).
    pub matched_count: usize,
    /// `true` if live hits exceeded the preview limit.
    pub truncated: bool,
    /// Sample matched subjects (redacted).
    pub sample_subjects: Vec<String>,
}

/// Key identifying a previously reverted automated decision so sweeps do not re-apply it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RevertKey {
    /// Owning account identifier.
    pub account: AccountId,
    /// Target message identifier.
    pub message_id: MessageId,
    /// Sweep identifier.
    pub sweep: String,
    /// Semantic action kind that was reverted.
    pub action_kind: ActionKind,
}

/// Explicit status-protection policy declared by each sweep (replaces vague provenance heuristics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusPolicy {
    /// Never overwrite user-curated `@/waiting` or `@/read-later`.
    pub protect_curated: bool,
    /// Whether to skip messages already marked `@/todo`.
    pub protect_todo: bool,
}

impl StatusPolicy {
    /// Returns `true` when `labels` permits an automated status transition under this policy.
    #[must_use]
    pub fn allows_transition(self, labels: &BTreeSet<LabelName>) -> bool {
        if self.protect_curated && labels.iter().any(is_curated_status) {
            return false;
        }
        if self.protect_todo && labels.iter().any(is_todo_status) {
            return false;
        }
        true
    }
}

/// Plans a single-valued `@/` status transition for `message`, stripping any conflicting `@/`
/// statuses and optionally adding or removing `INBOX`. Returns `None` if already in target state.
#[must_use]
pub fn plan_status_transition(
    message: &MessageMeta,
    next_status: &LabelName,
    add_inbox: bool,
    remove_inbox: bool,
    sweep: &str,
    action_kind: ActionKind,
    reason: String,
) -> Option<ValidatedMutation> {
    let mut add_labels = BTreeSet::new();
    let mut remove_labels = BTreeSet::new();

    if !message.label_names.contains(next_status) {
        add_labels.insert(next_status.clone());
    }
    for existing in &message.label_names {
        if existing.is_status() && existing != next_status {
            remove_labels.insert(existing.clone());
        }
    }
    if let Ok(inbox) = LabelName::parse("INBOX") {
        if add_inbox && !message.in_inbox() {
            add_labels.insert(inbox);
        } else if remove_inbox && message.in_inbox() {
            remove_labels.insert(inbox);
        }
    }

    if add_labels.is_empty() && remove_labels.is_empty() {
        return None;
    }
    ValidatedMutation::new(
        message.scoped_id(),
        add_labels,
        remove_labels,
        sweep.to_owned(),
        action_kind,
        reason,
    )
    .ok()
}

/// Closed external state returned by an NDJSON v1 `ExternalStateResolver`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalItemState {
    /// Item is currently open.
    Open {
        /// `true` when the item is assigned to the mailbox owner.
        assigned_to_me: bool,
        /// Optional priority label (e.g., `P0`, `P1`).
        priority: String,
    },
    /// Item is closed as fixed/verified (safe to close even for security-alert issues).
    ClosedFixed,
    /// Item is closed without a fix (`OBSOLETE`/`DUPLICATE`/`WONT_FIX`; blocked on security alerts).
    ClosedOther,
    /// External resolver returned missing or unrecognized status (fail closed).
    Unknown,
}

/// Compact summary of one planned mutation surfaced in `sweep --dry-run` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedMutationSummary {
    /// Target account identifier.
    pub account: AccountId,
    /// Target Gmail message ID.
    pub message_id: MessageId,
    /// Originating sweep identifier.
    pub sweep: String,
    /// Labels to add.
    pub add_labels: Vec<LabelName>,
    /// Labels to remove.
    pub remove_labels: Vec<LabelName>,
    /// Human-readable audit rationale.
    pub reason: String,
}

/// Outcome of `minbox sweep`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SweepOutcome {
    /// Run identifier (`dry-run` when `--dry-run`).
    pub run_id: String,
    /// Whether `--dry-run` skipped remote writes.
    pub dry_run: bool,
    /// Total planned mutations after composition.
    pub planned: usize,
    /// Mutations committed to Gmail.
    pub applied: usize,
    /// Mutations permanently rejected.
    pub failed: usize,
    /// Mutations left pending.
    pub pending: usize,
    /// Labels lazily created before execution.
    pub created_labels: Vec<LabelName>,
    /// Per-sweep action counts.
    pub counts_by_sweep: std::collections::BTreeMap<String, usize>,
    /// Concrete planned mutations (populated on `--dry-run` for operator inspection).
    pub planned_mutations: Vec<PlannedMutationSummary>,
    /// Non-fatal warnings (conflicts, truncated slices, resolver warnings).
    pub warnings: Vec<String>,
}

/// Match dimension for a proposed Layer 1 rule in `minbox audit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuleMatcherKind {
    /// Exact sender (`from`).
    From,
    /// Mailing list identifier (`list`).
    List,
}

impl RuleMatcherKind {
    /// Returns the TOML match-field key name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::From => "from",
            Self::List => "list",
        }
    }
}

impl fmt::Display for RuleMatcherKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Candidate Layer 1 TOML rule proposed by `minbox audit` (never auto-written).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleProposal {
    /// Target account identifier.
    pub account: AccountId,
    /// Match dimension (`from` or `list`).
    pub matcher_kind: RuleMatcherKind,
    /// Match value.
    pub matcher_value: String,
    /// Supporting message count in local cache.
    pub match_count: usize,
    /// Observed read fraction (`0..=100` integer percent).
    pub read_percent: u8,
    /// Ready-to-paste TOML snippet for declarative Git configuration.
    pub toml_snippet: String,
}

/// TaxoAdapt diagnostic classification for one label's message volume share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LabelDensityStatus {
    /// Zero cached messages carry this label.
    Empty,
    /// Non-empty share below the 5% TaxoAdapt sparsity floor.
    Below5Pct,
    /// Share at or above 5%.
    Healthy,
}

impl LabelDensityStatus {
    /// Returns the canonical `snake_case` wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Below5Pct => "below_5pct",
            Self::Healthy => "healthy",
        }
    }
}

/// Per-label TaxoAdapt health metrics reported by `minbox audit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelDensityRow {
    /// Label name.
    pub label: LabelName,
    /// Count of cached messages carrying this label.
    pub message_count: usize,
    /// Share of cached account messages in basis points (`0..=10_000`).
    pub share_bps: u32,
    /// Diagnostic status (`empty`, `below_5pct`, or `healthy`).
    pub status: LabelDensityStatus,
}

/// Complete read-only weekly audit report returned by `minbox audit`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditReport {
    /// Total cached messages analyzed across profile accounts.
    pub total_messages_analyzed: usize,
    /// Active non-system user labels observed.
    pub active_user_label_count: usize,
    /// Share of active inbox/non-sent messages carrying zero user labels (basis points).
    pub unmapped_density_bps: u32,
    /// Copy-pasteable deterministic Layer 1 rule candidates.
    pub rule_proposals: Vec<RuleProposal>,
    /// Declared Layer 1 rules with zero cached hits (excluding `untestable_offline` rules).
    pub dead_rule_ids: Vec<String>,
    /// Per-label TaxoAdapt density rows.
    pub label_densities: Vec<LabelDensityRow>,
    /// High-level taxonomy health warnings.
    pub warnings: Vec<String>,
}

/// Returns `true` for user-curated `@/` statuses (`@/waiting`, `@/waiting/*`, `@/read-later`,
/// `@/read-later/*`) that automated sweeps never override.
#[must_use]
pub fn is_curated_status(label: &LabelName) -> bool {
    let name = label.as_str();
    matches!(name, LABEL_STATUS_WAITING | LABEL_STATUS_READ_LATER)
        || name.starts_with("@/waiting/")
        || name.starts_with("@/read-later/")
}

/// Returns `true` if `label` is `@/todo`.
#[must_use]
pub fn is_todo_status(label: &LabelName) -> bool {
    label.as_str() == LABEL_STATUS_TODO
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_target() -> ScopedMessageId {
        ScopedMessageId {
            account: AccountId::parse("corp").unwrap(),
            id: MessageId::parse("msg-1").unwrap(),
        }
    }

    #[test]
    fn validated_mutation_forbids_trash_unread_removal_and_multi_status() {
        let trash = ValidatedMutation::new(
            sample_target(),
            BTreeSet::from([LabelName::parse("TRASH").unwrap()]),
            BTreeSet::new(),
            "sweep".to_owned(),
            ActionKind::Close,
            "bad".to_owned(),
        );
        let mark_read = ValidatedMutation::new(
            sample_target(),
            BTreeSet::from([LabelName::parse("@/done").unwrap()]),
            BTreeSet::from([LabelName::parse("UNREAD").unwrap()]),
            "sweep".to_owned(),
            ActionKind::Close,
            "bad".to_owned(),
        );
        let dual_status = ValidatedMutation::new(
            sample_target(),
            BTreeSet::from([
                LabelName::parse("@/done").unwrap(),
                LabelName::parse("@/todo").unwrap(),
            ]),
            BTreeSet::new(),
            "sweep".to_owned(),
            ActionKind::Close,
            "bad".to_owned(),
        );

        assert!(trash.is_err());
        assert!(mark_read.is_err());
        assert!(dual_status.is_err());
    }

    #[test]
    fn undo_plan_blocks_drifted_status_without_force_and_strips_with_force() {
        let recorded = RecordedMutation {
            id: 7,
            run_id: "run-1".to_owned(),
            target: sample_target(),
            sweep: "calendar_dedup".to_owned(),
            action_kind: ActionKind::Close,
            status: MutationStatus::Applied,
            add_labels: BTreeSet::from([LabelName::parse("@/done").unwrap()]),
            remove_labels: BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
            reverts_mutation_id: None,
            reason: "superseded".to_owned(),
            recorded_at: EpochSecs::from_secs(100),
        };
        let drifted_live = BTreeSet::from([
            LabelName::parse("@/done").unwrap(),
            LabelName::parse("@/waiting").unwrap(),
        ]);

        let safe_plan = plan_undo_mutation(&recorded, &drifted_live, false).unwrap();
        let forced_plan = plan_undo_mutation(&recorded, &drifted_live, true).unwrap();

        assert!(matches!(safe_plan, UndoPlan::Skip(_)));
        assert!(matches!(
            forced_plan,
            UndoPlan::Apply(ref mutation)
                if mutation.remove_labels().contains(&LabelName::parse("@/waiting").unwrap())
                    && mutation.add_labels().contains(&LabelName::parse("INBOX").unwrap())
        ));
    }

    #[test]
    fn undo_constructor_allows_multi_status_cleanup_while_blocking_trash() {
        let multi_remove = ValidatedMutation::new_undo(
            sample_target(),
            BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
            BTreeSet::from([
                LabelName::parse("@/done").unwrap(),
                LabelName::parse("@/waiting").unwrap(),
            ]),
            "undo:run-1".to_owned(),
            "forced cleanup".to_owned(),
        );
        let trash_add = ValidatedMutation::new_undo(
            sample_target(),
            BTreeSet::from([LabelName::parse("TRASH").unwrap()]),
            BTreeSet::new(),
            "undo:run-1".to_owned(),
            "forbidden".to_owned(),
        );

        assert!(multi_remove.is_ok());
        assert!(trash_add.is_err());
    }
}
