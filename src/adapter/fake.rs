//! Deterministic in-memory fake [`MailboxTransport`] for multi-account engine and failure-mode tests.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use crate::domain::{
    AccountId, AccountLabelId, AiEligibility, BatchOutcome, CancelToken, CompiledFilter,
    ExternalItemState, ExternalStateResolver, FilterCrud, GmailRead, GmailWrite, HistoryPage,
    LabelAdmin, LabelSpec, LiveFilter, LiveLabel, MessageFull, MessageId, MessageMeta, SearchPage,
    TransportCapabilities, TransportError,
};

/// Scriptable fault injected into [`FakeMailboxTransport`] to exercise crash/retry recovery paths.
#[derive(Debug, Clone)]
pub enum InjectedFault {
    /// Fail the next `fetch_history` with [`TransportError::CursorExpired`].
    ExpireHistory,
    /// Fail the next `batch_modify` with [`TransportError::Uncertain`] after mutating Gmail (simulates crash after RPC).
    CommitThenUncertain,
}

/// Thread-safe in-memory mailbox transport simulating multi-account labels, filters, messages, and history.
#[derive(Debug, Default)]
pub struct FakeMailboxTransport {
    state: Mutex<FakeState>,
}

#[derive(Debug, Default)]
struct FakeState {
    next_id: usize,
    labels: BTreeMap<AccountId, Vec<LiveLabel>>,
    filters: BTreeMap<AccountId, Vec<LiveFilter>>,
    messages: BTreeMap<(AccountId, MessageId), MessageFull>,
    attachments: BTreeMap<(AccountId, MessageId, String), Vec<u8>>,
    history_pages: BTreeMap<AccountId, VecDeque<HistoryPage>>,
    faults: VecDeque<InjectedFault>,
}

impl FakeMailboxTransport {
    /// Creates an empty fake transport.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds a label for `account`.
    pub fn seed_label(&self, account: &AccountId, label: LiveLabel) {
        let mut guard = self.state.lock().unwrap();
        guard.labels.entry(account.clone()).or_default().push(label);
    }

    /// Seeds an attachment byte payload returned by `fetch_attachment`.
    pub fn seed_attachment(
        &self,
        account: &AccountId,
        message_id: &MessageId,
        attachment_id: &str,
        bytes: Vec<u8>,
    ) {
        let mut guard = self.state.lock().unwrap();
        guard.attachments.insert(
            (
                account.clone(),
                message_id.clone(),
                attachment_id.to_owned(),
            ),
            bytes,
        );
    }

    /// Seeds a full message for `account`.
    pub fn seed_message(&self, message: MessageFull) {
        let mut guard = self.state.lock().unwrap();
        let key = (message.meta.account.clone(), message.meta.id.clone());
        guard.messages.insert(key, message);
    }

    /// Enqueues a [`HistoryPage`] returned by the next `fetch_history` call for `account`.
    pub fn push_history(&self, account: &AccountId, page: HistoryPage) {
        let mut guard = self.state.lock().unwrap();
        guard
            .history_pages
            .entry(account.clone())
            .or_default()
            .push_back(page);
    }

    /// Enqueues an [`InjectedFault`].
    pub fn push_fault(&self, fault: InjectedFault) {
        let mut guard = self.state.lock().unwrap();
        guard.faults.push_back(fault);
    }

    /// Returns a snapshot of live labels currently stored on `(account, message_id)`.
    #[must_use]
    pub fn message_labels(&self, account: &AccountId, message_id: &MessageId) -> Vec<String> {
        let guard = self.state.lock().unwrap();
        guard
            .messages
            .get(&(account.clone(), message_id.clone()))
            .map_or_default(|full| {
                full.meta
                    .label_names
                    .iter()
                    .map(|label| label.as_str().to_owned())
                    .collect()
            })
    }
}

impl GmailRead for FakeMailboxTransport {
    fn ai_eligibility(&self) -> AiEligibility {
        AiEligibility::InternalExempt
    }

    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            supports_label_color: true,
            supports_label_visibility: true,
            supports_label_rename: true,
            supports_label_delete: true,
            supports_filter_crud: true,
            supports_history_label_deltas: true,
            supports_structured_filter_criteria: true,
        }
    }

    fn search_ids(
        &self,
        account: &AccountId,
        query: &str,
        max_results: usize,
        _cancel: &CancelToken,
    ) -> Result<SearchPage, TransportError> {
        let lower_query = query.to_ascii_lowercase();
        let require_inbox = lower_query.contains("in:inbox");
        let require_read = lower_query.contains("is:read") && !lower_query.contains(" or ");
        let mut ids: Vec<MessageId> = {
            let guard = self.state.lock().unwrap();
            guard
                .messages
                .iter()
                .filter(|((acct, _), full)| {
                    if acct != account {
                        return false;
                    }
                    if require_inbox && !full.meta.in_inbox() {
                        return false;
                    }
                    if require_read && full.meta.is_unread() {
                        return false;
                    }
                    true
                })
                .map(|((_, id), _)| id.clone())
                .collect()
        };
        let truncated = ids.len() > max_results;
        ids.truncate(max_results);
        Ok(SearchPage {
            message_ids: ids,
            truncated,
        })
    }

    fn fetch_metadata(
        &self,
        account: &AccountId,
        message_ids: &[MessageId],
        _labels: &[LiveLabel],
        _cancel: &CancelToken,
    ) -> Result<Vec<MessageMeta>, TransportError> {
        let guard = self.state.lock().unwrap();
        Ok(message_ids
            .iter()
            .filter_map(|id| guard.messages.get(&(account.clone(), id.clone())))
            .map(|full| full.meta.clone())
            .collect())
    }

    fn fetch_full(
        &self,
        account: &AccountId,
        message_ids: &[MessageId],
        _labels: &[LiveLabel],
        _cancel: &CancelToken,
    ) -> Result<Vec<MessageFull>, TransportError> {
        let guard = self.state.lock().unwrap();
        Ok(message_ids
            .iter()
            .filter_map(|id| guard.messages.get(&(account.clone(), id.clone())).cloned())
            .collect())
    }

    fn fetch_attachment(
        &self,
        account: &AccountId,
        message_id: &MessageId,
        attachment_id: &str,
        _cancel: &CancelToken,
    ) -> Result<Vec<u8>, TransportError> {
        let guard = self.state.lock().unwrap();
        Ok(guard
            .attachments
            .get(&(
                account.clone(),
                message_id.clone(),
                attachment_id.to_owned(),
            ))
            .cloned()
            .unwrap_or_default())
    }

    fn fetch_history(
        &self,
        account: &AccountId,
        _start_history_id: u64,
        _cancel: &CancelToken,
    ) -> Result<HistoryPage, TransportError> {
        let mut guard = self.state.lock().unwrap();
        if matches!(guard.faults.front(), Some(InjectedFault::ExpireHistory)) {
            let _ = guard.faults.pop_front();
            return Err(TransportError::CursorExpired);
        }
        Ok(guard
            .history_pages
            .get_mut(account)
            .and_then(VecDeque::pop_front)
            .unwrap_or(HistoryPage {
                latest_history_id: None,
                deltas: Vec::new(),
            }))
    }
}

impl GmailWrite for FakeMailboxTransport {
    fn batch_modify(
        &self,
        account: &AccountId,
        message_ids: &[MessageId],
        add_ids: &[AccountLabelId],
        remove_ids: &[AccountLabelId],
        _cancel: &CancelToken,
    ) -> Result<BatchOutcome, TransportError> {
        let mut guard = self.state.lock().unwrap();

        let id_to_name: BTreeMap<String, crate::domain::LabelName> = guard
            .labels
            .get(account)
            .into_iter()
            .flatten()
            .map(|label| (label.id.as_str().to_owned(), label.name.clone()))
            .collect();

        for message_id in message_ids {
            if let Some(full) = guard
                .messages
                .get_mut(&(account.clone(), message_id.clone()))
            {
                for add_id in add_ids {
                    if let Some(name) = id_to_name.get(add_id.as_str()) {
                        full.meta.label_names.insert(name.clone());
                    } else if let Ok(system) = crate::domain::LabelName::parse(add_id.as_str()) {
                        full.meta.label_names.insert(system);
                    }
                }
                for rem_id in remove_ids {
                    if let Some(name) = id_to_name.get(rem_id.as_str()) {
                        full.meta.label_names.remove(name);
                    } else if let Ok(system) = crate::domain::LabelName::parse(rem_id.as_str()) {
                        full.meta.label_names.remove(&system);
                    }
                }
            }
        }

        let uncertain = matches!(
            guard.faults.front(),
            Some(InjectedFault::CommitThenUncertain)
        );
        if uncertain {
            let _ = guard.faults.pop_front();
        }
        drop(guard);

        if uncertain {
            return Ok(BatchOutcome {
                committed: Vec::new(),
                rejected: Vec::new(),
                uncertain: message_ids.to_vec(),
            });
        }

        Ok(BatchOutcome {
            committed: message_ids.to_vec(),
            rejected: Vec::new(),
            uncertain: Vec::new(),
        })
    }
}

impl LabelAdmin for FakeMailboxTransport {
    fn list_labels(
        &self,
        account: &AccountId,
        _cancel: &CancelToken,
    ) -> Result<Vec<LiveLabel>, TransportError> {
        let guard = self.state.lock().unwrap();
        Ok(guard.labels.get(account).cloned().unwrap_or_default())
    }

    fn create_label(
        &self,
        account: &AccountId,
        spec: &LabelSpec,
        _cancel: &CancelToken,
    ) -> Result<LiveLabel, TransportError> {
        let mut guard = self.state.lock().unwrap();
        guard.next_id += 1;
        let label = LiveLabel {
            id: AccountLabelId::parse(&format!("Label_{}", guard.next_id)).unwrap(),
            name: spec.name.clone(),
            is_user: true,
            color: spec.color.clone(),
            label_list_visibility: spec.label_list_visibility,
            message_list_visibility: spec.message_list_visibility,
        };
        guard
            .labels
            .entry(account.clone())
            .or_default()
            .push(label.clone());
        drop(guard);
        Ok(label)
    }

    fn update_label(
        &self,
        account: &AccountId,
        label_id: &AccountLabelId,
        spec: &LabelSpec,
        _cancel: &CancelToken,
    ) -> Result<LiveLabel, TransportError> {
        let mut guard = self.state.lock().unwrap();
        let entry = guard
            .labels
            .entry(account.clone())
            .or_default()
            .iter_mut()
            .find(|label| &label.id == label_id)
            .ok_or_else(|| TransportError::RejectedPermanent("label not found".to_owned()))?;
        entry.name = spec.name.clone();
        entry.color = spec.color.clone();
        entry.label_list_visibility = spec.label_list_visibility;
        entry.message_list_visibility = spec.message_list_visibility;
        let updated = entry.clone();
        drop(guard);
        Ok(updated)
    }

    fn delete_label(
        &self,
        account: &AccountId,
        label_id: &AccountLabelId,
        _cancel: &CancelToken,
    ) -> Result<(), TransportError> {
        self.state
            .lock()
            .unwrap()
            .labels
            .entry(account.clone())
            .or_default()
            .retain(|label| &label.id != label_id);
        Ok(())
    }
}

impl FilterCrud for FakeMailboxTransport {
    fn list_filters(
        &self,
        account: &AccountId,
        _labels: &[LiveLabel],
        _cancel: &CancelToken,
    ) -> Result<Vec<LiveFilter>, TransportError> {
        let guard = self.state.lock().unwrap();
        Ok(guard.filters.get(account).cloned().unwrap_or_default())
    }

    fn create_filter(
        &self,
        account: &AccountId,
        filter: &CompiledFilter,
        _labels: &[LiveLabel],
        _cancel: &CancelToken,
    ) -> Result<String, TransportError> {
        let mut guard = self.state.lock().unwrap();
        guard.next_id += 1;
        let id = format!("flt_{}", guard.next_id);
        guard
            .filters
            .entry(account.clone())
            .or_default()
            .push(LiveFilter {
                id: id.clone(),
                filter: filter.clone(),
            });
        drop(guard);
        Ok(id)
    }

    fn delete_filter(
        &self,
        account: &AccountId,
        filter_id: &str,
        _cancel: &CancelToken,
    ) -> Result<(), TransportError> {
        self.state
            .lock()
            .unwrap()
            .filters
            .entry(account.clone())
            .or_default()
            .retain(|entry| entry.id != filter_id);
        Ok(())
    }
}

/// Deterministic in-memory [`ExternalStateResolver`] fake for testing 2-pass resolver curation.
#[derive(Debug, Default)]
pub struct FakeResolver {
    states: BTreeMap<String, ExternalItemState>,
}

impl FakeResolver {
    /// Creates an empty fake resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds the state for one external item ID.
    pub fn insert(&mut self, item_id: impl Into<String>, state: ExternalItemState) {
        self.states.insert(item_id.into(), state);
    }
}

impl ExternalStateResolver for FakeResolver {
    fn resolve_batch(
        &mut self,
        item_ids: &[String],
        _cancel: &CancelToken,
    ) -> Result<BTreeMap<String, ExternalItemState>, TransportError> {
        let mut resolved = BTreeMap::new();
        for item_id in item_ids {
            let state = self
                .states
                .get(item_id)
                .cloned()
                .unwrap_or(ExternalItemState::Unknown);
            resolved.insert(item_id.clone(), state);
        }
        Ok(resolved)
    }
}
