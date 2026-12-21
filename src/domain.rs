//! Pure, serialization-free, I/O-free domain values, invariants, configuration, and ports.

omnicoach_arch::architecture_component!(Domain);

mod cancel;
mod config;
mod error;
mod message;
mod mutation;
mod pattern;
mod ports;
mod rule;
mod vocab;

pub use self::cancel::CancelToken;
pub use self::config::{
    AccountConfig, AiEligibility, AiPolicy, ProfileConfig, ResolverSpec, SweepKind, SweepSettings,
    TransportKind,
};
pub use self::error::DomainError;
pub use self::message::{
    AccountId, CalendarNotificationToken, EmailAddress, EpochSecs, HistoryDelta, HistoryPage,
    IcsEvent, IcsMethod, LiveLabel, MessageBody, MessageFull, MessageId, MessageMeta,
    ScopedMessageId, ThreadId,
};
pub use self::mutation::{
    AccountStatusRow, AccountSyncOutcome, ActionKind, AuditReport, BatchOutcome, ExternalItemState,
    FeedbackEvent, FeedbackEventType, LabelDensityRow, LabelDensityStatus, MutationSource,
    MutationStatus, PlannedMutationSummary, ReconcileOutcome, RecordedMutation, RevertKey,
    RuleMatcherKind, RuleProposal, RulesApplySummary, RulesSimulateRow, RunHeartbeat, RunSummary,
    StatusPolicy, StatusSnapshot, SweepOutcome, SyncMode, SyncOutcome, UndoOutcome, UndoPlan,
    ValidatedMutation, is_curated_status, is_todo_status, plan_status_transition,
    plan_undo_mutation,
};
pub use self::pattern::{CompiledPattern, contains_handle_mention};
pub use self::ports::{
    ExternalStateResolver, FilterCrud, GmailRead, GmailWrite, LabelAdmin, LiveFilter,
    MailboxTransport, SearchPage, TransportCapabilities, TransportError,
};
pub use self::rule::{
    AccountScope, CompiledAction, CompiledCriteria, CompiledFilter, FilterAction, FilterAtom,
    FilterDelivery, FilterExpr, GMAIL_MAX_AST_NODES, GMAIL_MAX_FILTERS,
    GMAIL_MAX_FORWARDING_FILTERS, GMAIL_MAX_QUERY_CHARS, GMAIL_MAX_TOKEN_CHARS, GmailCategory,
    ImportanceAction, RuleSpec, RuleTestCase, SizeComparison,
};
pub use self::vocab::{
    AccountLabelId, FacetVocab, LABEL_STATUS_DONE, LABEL_STATUS_FYI, LABEL_STATUS_TODO, LabelColor,
    LabelListVisibility, LabelName, LabelSpec, MessageListVisibility,
};
