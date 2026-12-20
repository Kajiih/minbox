//! Split mailbox transport ports, capability flags, and 5-variant transport errors.

use std::collections::BTreeMap;
use std::time::Duration;

use thiserror::Error;

use super::cancel::CancelToken;
use super::config::AiEligibility;
use super::message::{AccountId, HistoryPage, LiveLabel, MessageFull, MessageId, MessageMeta};
use super::mutation::{BatchOutcome, ExternalItemState};
use super::rule::CompiledFilter;
use super::vocab::{AccountLabelId, LabelSpec};

/// Mutually exclusive transport failure taxonomy governing write-ahead ledger transitions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransportError {
    /// Definitive client rejection (`400`/`404` invalid argument or missing entity).
    #[error("transport rejected request permanently: {0}")]
    RejectedPermanent(String),

    /// Authentication or OAuth scope error (`401`/`403`); aborts without corrupting `pending` state.
    #[error("transport authentication required: {0}")]
    AuthRequired(String),

    /// Quota or rate limit (`429` or `403 rateLimitExceeded`); caller may retry with backoff.
    #[error("transport rate limited (retry_after={retry_after:?}): {detail}")]
    RateLimited {
        /// Optional server-supplied retry delay.
        retry_after: Option<Duration>,
        /// Diagnostic error text.
        detail: String,
    },

    /// Stored `startHistoryId` expired (`HTTP 404` on `history.list`); triggers full-window resync.
    #[error("history cursor expired; full-window resync required")]
    CursorExpired,

    /// Uncertain network, `5xx`, timeout, EOF, `SIGTERM`, or malformed output; leave rows `pending`.
    #[error("uncertain transport outcome: {0}")]
    Uncertain(String),
}

/// Optional Gmail transport capabilities queried by `Compile::diff` and `Engine::sync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "transport capability matrix reflects independent Gmail API endpoints supported by each CLI"
)]
pub struct TransportCapabilities {
    /// Transport supports setting label `color` (`backgroundColor` + `textColor`).
    pub supports_label_color: bool,
    /// Transport supports setting `labelListVisibility` and `messageListVisibility`.
    pub supports_label_visibility: bool,
    /// Transport supports in-place label rename (`update_label` with new `name`).
    pub supports_label_rename: bool,
    /// Transport supports deleting user labels.
    pub supports_label_delete: bool,
    /// Transport supports creating and deleting Gmail filters.
    pub supports_filter_crud: bool,
    /// Transport returns per-record `labelsAdded`/`labelsRemoved` in `history.list`.
    pub supports_history_label_deltas: bool,
    /// Transport accepts structured filter fields (`--from`/`--to`/`--subject`) vs. `--query` only.
    pub supports_structured_filter_criteria: bool,
}

/// Result of one Gmail search slice query.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SearchPage {
    /// Matching Gmail message IDs in search order.
    pub message_ids: Vec<MessageId>,
    /// `true` when Gmail reported `nextPageToken` or hit the slice cap.
    pub truncated: bool,
}

/// Read-only Gmail operations (2–60 quota units).
pub trait GmailRead {
    /// Returns the transport's Workspace AI Tools Addendum eligibility tier.
    fn ai_eligibility(&self) -> AiEligibility;

    /// Returns declared optional transport capabilities.
    fn capabilities(&self) -> TransportCapabilities;

    /// Searches message IDs matching `query` up to `max_results`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on subprocess or API failure.
    fn search_ids(
        &self,
        account: &AccountId,
        query: &str,
        max_results: usize,
        cancel: &CancelToken,
    ) -> Result<SearchPage, TransportError>;

    /// Fetches `format=metadata` (20 units/msg) for `message_ids`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on subprocess or API failure.
    fn fetch_metadata(
        &self,
        account: &AccountId,
        message_ids: &[MessageId],
        labels: &[LiveLabel],
        cancel: &CancelToken,
    ) -> Result<Vec<MessageMeta>, TransportError>;

    /// Fetches `format=full` (60 units/msg) for `message_ids`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on subprocess or API failure.
    fn fetch_full(
        &self,
        account: &AccountId,
        message_ids: &[MessageId],
        labels: &[LiveLabel],
        cancel: &CancelToken,
    ) -> Result<Vec<MessageFull>, TransportError>;

    /// Fetches raw bytes for an external message attachment (e.g., `invite.ics`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on subprocess or API failure.
    fn fetch_attachment(
        &self,
        account: &AccountId,
        message_id: &MessageId,
        attachment_id: &str,
        cancel: &CancelToken,
    ) -> Result<Vec<u8>, TransportError>;

    /// Fetches incremental mailbox changes since `start_history_id` (2 units/call).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::CursorExpired`] on expired `startHistoryId`, or other
    /// [`TransportError`] variants on failure.
    fn fetch_history(
        &self,
        account: &AccountId,
        start_history_id: u64,
        cancel: &CancelToken,
    ) -> Result<HistoryPage, TransportError>;
}

/// Non-destructive message label mutations (`messages.batchModify`, 50 units/call).
pub trait GmailWrite {
    /// Applies one grouped `(add_ids, remove_ids)` batch modification across `message_ids`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] when the transport fails before per-message attribution.
    fn batch_modify(
        &self,
        account: &AccountId,
        message_ids: &[MessageId],
        add_ids: &[AccountLabelId],
        remove_ids: &[AccountLabelId],
        cancel: &CancelToken,
    ) -> Result<BatchOutcome, TransportError>;
}

/// Gmail label administration (list, create, update/rename, delete).
pub trait LabelAdmin {
    /// Lists all live system and user labels for `account`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on failure.
    fn list_labels(
        &self,
        account: &AccountId,
        cancel: &CancelToken,
    ) -> Result<Vec<LiveLabel>, TransportError>;

    /// Creates a new user label from `spec` and returns the created [`LiveLabel`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on failure.
    fn create_label(
        &self,
        account: &AccountId,
        spec: &LabelSpec,
        cancel: &CancelToken,
    ) -> Result<LiveLabel, TransportError>;

    /// Updates an existing label in place (rename, color, and/or visibility).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on failure.
    fn update_label(
        &self,
        account: &AccountId,
        label_id: &AccountLabelId,
        spec: &LabelSpec,
        cancel: &CancelToken,
    ) -> Result<LiveLabel, TransportError>;

    /// Deletes a user label by account-local ID.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on failure.
    fn delete_label(
        &self,
        account: &AccountId,
        label_id: &AccountLabelId,
        cancel: &CancelToken,
    ) -> Result<(), TransportError>;
}

/// Live Gmail filter entry paired with its server-assigned filter ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveFilter {
    /// Server-assigned Gmail filter ID (used solely for deletion).
    pub id: String,
    /// Canonicalized server-ID-free filter criteria and action.
    pub filter: CompiledFilter,
}

/// Gmail Layer 1 filter CRUD (deliberately omits `update_filter`; Gmail has only create/delete).
pub trait FilterCrud {
    /// Lists and canonicalizes all live Gmail filters for `account`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on failure.
    fn list_filters(
        &self,
        account: &AccountId,
        labels: &[LiveLabel],
        cancel: &CancelToken,
    ) -> Result<Vec<LiveFilter>, TransportError>;

    /// Creates one Gmail filter and returns its server-assigned ID.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on failure.
    fn create_filter(
        &self,
        account: &AccountId,
        filter: &CompiledFilter,
        labels: &[LiveLabel],
        cancel: &CancelToken,
    ) -> Result<String, TransportError>;

    /// Deletes one Gmail filter by server-assigned ID.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on failure.
    fn delete_filter(
        &self,
        account: &AccountId,
        filter_id: &str,
        cancel: &CancelToken,
    ) -> Result<(), TransportError>;
}

/// Full mailbox transport supertrait implemented by `Adapter::gog`, `Adapter::gmail_cli`, and test fakes.
pub trait MailboxTransport: GmailRead + GmailWrite + LabelAdmin + FilterCrud {}

impl<T: GmailRead + GmailWrite + LabelAdmin + FilterCrud> MailboxTransport for T {}

/// External state lookup port (e.g., persistent NDJSON v1 `minbox-issues-resolver`).
pub trait ExternalStateResolver {
    /// Resolves current states for a batch of external item IDs.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if the resolver process crashes, times out, or speaks invalid protocol.
    fn resolve_batch(
        &mut self,
        item_ids: &[String],
        cancel: &CancelToken,
    ) -> Result<BTreeMap<String, ExternalItemState>, TransportError>;
}
