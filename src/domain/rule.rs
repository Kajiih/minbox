//! Declarative Layer 1 filter AST, compiled Gmail filter representation, and offline test specs.

use std::collections::BTreeSet;

use super::error::DomainError;
use super::message::{AccountId, CalendarNotificationToken, EmailAddress};
use super::vocab::LabelName;

/// Gmail hard ceiling on total filters per mailbox.
pub const GMAIL_MAX_FILTERS: usize = 1_000;
/// Gmail hard ceiling on forwarding filters per mailbox.
pub const GMAIL_MAX_FORWARDING_FILTERS: usize = 20;
/// Conservative combined character ceiling across all criteria fields of one Gmail filter.
pub const GMAIL_MAX_QUERY_CHARS: usize = 1_200;
/// Conservative AST node ceiling per compiled Gmail filter (matching `gmailctl`'s 20-node cap).
pub const GMAIL_MAX_AST_NODES: usize = 20;
/// Maximum length of a single unsplit search token inside a Gmail filter.
pub const GMAIL_MAX_TOKEN_CHARS: usize = 120;

/// Closed Gmail inbox category vocabulary (`category:<name>` <-> `CATEGORY_<SYSTEM>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GmailCategory {
    /// Primary tab (`category:primary`, Gmail system label `CATEGORY_PERSONAL`).
    Primary,
    /// Social tab (`category:social`, `CATEGORY_SOCIAL`).
    Social,
    /// Promotions tab (`category:promotions`, `CATEGORY_PROMOTIONS`).
    Promotions,
    /// Updates tab (`category:updates`, `CATEGORY_UPDATES`).
    Updates,
    /// Forums tab (`category:forums`, `CATEGORY_FORUMS`).
    Forums,
}

impl GmailCategory {
    /// Parses a Gmail category name (case-insensitively, accepting `"personal"` as an alias for
    /// [`Self::Primary`]).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidConfig`] for unrecognized category strings.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "primary" | "personal" => Ok(Self::Primary),
            "social" => Ok(Self::Social),
            "promotions" => Ok(Self::Promotions),
            "updates" => Ok(Self::Updates),
            "forums" => Ok(Self::Forums),
            other => Err(DomainError::InvalidConfig(format!(
                "unknown Gmail category `{other}`; expected one of primary, social, promotions, updates, forums"
            ))),
        }
    }

    /// Returns the Gmail filter search operator value (`category:<str>`).
    #[must_use]
    pub const fn as_query_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Social => "social",
            Self::Promotions => "promotions",
            Self::Updates => "updates",
            Self::Forums => "forums",
        }
    }

    /// Returns the corresponding Gmail system label name (`CATEGORY_*`).
    #[must_use]
    pub const fn as_system_label_str(self) -> &'static str {
        match self {
            Self::Primary => "CATEGORY_PERSONAL",
            Self::Social => "CATEGORY_SOCIAL",
            Self::Promotions => "CATEGORY_PROMOTIONS",
            Self::Updates => "CATEGORY_UPDATES",
            Self::Forums => "CATEGORY_FORUMS",
        }
    }
}

/// Comparison direction for Gmail `size` criteria.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SizeComparison {
    /// Message is larger than `bytes`.
    Larger,
    /// Message is smaller than `bytes`.
    Smaller,
}

/// Strongly typed atomic filter predicate.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilterAtom {
    /// Matches `From:` address or domain (`from:...`).
    From(String),
    /// Matches `To:` / `Cc:` / `Bcc:` (`to:...`).
    To(String),
    /// Matches `Cc:` (`cc:...`).
    Cc(String),
    /// Matches `Subject:` (`subject:...`).
    Subject(String),
    /// Matches `List-Id:` mailing list (`list:...`).
    List(String),
    /// Matches free-text body/header words (`has:` in gmailctl parlance).
    HasWords(String),
    /// Matches one of Gmail's 18 indexed `header:X-Google-Calendar-Notification:<token>` values.
    CalendarNotification(CalendarNotificationToken),
    /// Matches messages with attachments (`has:attachment`).
    HasAttachment,
    /// Excludes chat messages from filter matches.
    ExcludeChats,
    /// Matches message RFC 822 byte size.
    Size {
        /// Threshold in bytes.
        bytes: u64,
        /// Direction (`larger` or `smaller`).
        comparison: SizeComparison,
    },
    /// Matches a Gmail category (`category:...`).
    Category(GmailCategory),
    /// Verbatim Gmail query escape hatch (requires `untestable_offline = true`).
    RawQuery(String),
}

/// Boolean filter expression AST.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilterExpr {
    /// Single atomic predicate.
    Atom(FilterAtom),
    /// Logical negation (`NOT`).
    Not(Box<Self>),
    /// Logical conjunction (`AND`).
    And(Vec<Self>),
    /// Logical disjunction (`OR`).
    Or(Vec<Self>),
}

impl FilterExpr {
    /// Returns `true` if any descendant atom is [`FilterAtom::RawQuery`].
    #[must_use]
    pub fn contains_raw_query(&self) -> bool {
        match self {
            Self::Atom(FilterAtom::RawQuery(_)) => true,
            Self::Atom(_) => false,
            Self::Not(inner) => inner.contains_raw_query(),
            Self::And(items) | Self::Or(items) => items.iter().any(Self::contains_raw_query),
        }
    }

    /// Counts leaf atoms in this expression tree.
    #[must_use]
    pub fn atom_count(&self) -> usize {
        match self {
            Self::Atom(_) => 1,
            Self::Not(inner) => inner.atom_count(),
            Self::And(items) | Self::Or(items) => items.iter().map(Self::atom_count).sum(),
        }
    }
}

/// Account applicability scope for a declarative [`RuleSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountScope {
    /// Applies to every account declared in the profile (`"*"`).
    All,
    /// Applies only to the listed accounts.
    Only(Vec<AccountId>),
}

impl AccountScope {
    /// Returns `true` if this rule applies to `account`.
    #[must_use]
    pub fn matches(&self, account: &AccountId) -> bool {
        match self {
            Self::All => true,
            Self::Only(list) => list.contains(account),
        }
    }
}

/// Mutually exclusive mailbox delivery disposition for a Layer 1 filter rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FilterDelivery {
    /// Leave incoming messages in `INBOX`.
    #[default]
    KeepInInbox,
    /// Archive incoming messages out of `INBOX` (`removeLabelIds: ["INBOX"]`).
    Archive,
    /// Move incoming messages directly to `TRASH` (requires `enable_direct_trash = true`).
    Trash,
}

/// Mutually exclusive Gmail importance marker action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImportanceAction {
    /// Do not modify `IMPORTANT`.
    #[default]
    Unchanged,
    /// Always mark `IMPORTANT`.
    MarkImportant,
    /// Never mark `IMPORTANT` (`removeLabelIds: ["IMPORTANT"]`).
    NeverImportant,
}

/// Declarative actions attached to a Layer 1 [`RuleSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FilterAction {
    /// User labels to apply (compiled into separate filters when `len > 1`).
    pub add_labels: Vec<LabelName>,
    /// Mailbox disposition (`KeepInInbox`, `Archive`, or `Trash`).
    pub delivery: FilterDelivery,
    /// Importance disposition (`Unchanged`, `MarkImportant`, or `NeverImportant`).
    pub importance: ImportanceAction,
    /// Mark matching message read (`removeLabelIds: ["UNREAD"]`).
    pub mark_read: bool,
    /// Star matching message (`addLabelIds: ["STARRED"]`).
    pub star: bool,
    /// Never send matching message to spam (`removeLabelIds: ["SPAM"]`).
    pub never_spam: bool,
    /// Forward matching message to a verified email address.
    pub forward: Option<EmailAddress>,
}

/// One declarative Layer 1 rule parsed from TOML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSpec {
    /// Stable rule identifier (unique within the resolved profile).
    pub id: String,
    /// Short human explanation for diffs and audits.
    pub description: String,
    /// Target accounts within the profile.
    pub accounts: AccountScope,
    /// Filter match expression.
    pub expr: FilterExpr,
    /// IDs of earlier/other rules whose match expressions are negated and AND-ed onto this rule.
    pub exclude_rules: Vec<String>,
    /// Actions performed when matched.
    pub action: FilterAction,
    /// Explicit acknowledgment required when `expr` contains [`FilterAtom::RawQuery`].
    pub untestable_offline: bool,
}

/// Canonical Gmail API filter criteria ready for deterministic diffing and API creation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CompiledCriteria {
    /// Dedicated `from` field.
    pub from: Option<String>,
    /// Dedicated `to` field.
    pub to: Option<String>,
    /// Dedicated `subject` field.
    pub subject: Option<String>,
    /// General Gmail search `query` field.
    pub query: Option<String>,
    /// General Gmail `negatedQuery` field.
    pub negated_query: Option<String>,
    /// Require attachment (`hasAttachment`).
    pub has_attachment: bool,
    /// Exclude chats (`excludeChats`).
    pub exclude_chats: bool,
    /// Optional RFC 822 size threshold in bytes.
    pub size: Option<u64>,
    /// Size comparison direction when `size` is `Some`.
    pub size_comparison: Option<SizeComparison>,
}

const EXCLUDE_CHATS_TERM: &str = "-is:chat";

impl CompiledCriteria {
    /// Estimates combined serialized character length across all populated criteria fields.
    #[must_use]
    pub const fn combined_char_len(&self) -> usize {
        let mut total = 0usize;
        if let Some(value) = &self.from {
            total += "from:(".len() + value.len() + 1;
        }
        if let Some(value) = &self.to {
            total += " to:(".len() + value.len() + 1;
        }
        if let Some(value) = &self.subject {
            total += " subject:(".len() + value.len() + 1;
        }
        if let Some(value) = &self.query {
            total += 1 + value.len();
        }
        if let Some(value) = &self.negated_query {
            total += " -{}".len() + value.len();
        }
        if self.has_attachment {
            total += " has:attachment".len();
        }
        if self.exclude_chats {
            total += " -is:chat".len();
        }
        if self.size.is_some() {
            total += " larger:1000000000".len();
        }
        total
    }

    /// Renders all populated criteria fields as a single Gmail search query string (used by live
    /// blast-radius simulation).
    #[must_use]
    pub fn to_search_query(&self) -> String {
        let mut parts = Vec::new();
        if let Some(from) = &self.from {
            parts.push(format!("from:({from})"));
        }
        if let Some(to) = &self.to {
            parts.push(format!("to:({to})"));
        }
        if let Some(subject) = &self.subject {
            parts.push(format!("subject:({subject})"));
        }
        if let Some(query) = &self.query {
            let trimmed = query.trim();
            if !trimmed.is_empty() {
                parts.push(format!("({trimmed})"));
            }
        }
        if let Some(negated) = &self.negated_query {
            parts.push(format!("-({negated})"));
        }
        if self.has_attachment {
            parts.push("has:attachment".to_owned());
        }
        if self.exclude_chats {
            parts.push(EXCLUDE_CHATS_TERM.to_owned());
        }
        if let (Some(bytes), Some(comparison)) = (self.size, self.size_comparison) {
            let operator = match comparison {
                SizeComparison::Larger => "larger",
                SizeComparison::Smaller => "smaller",
            };
            parts.push(format!("{operator}:{bytes}"));
        }
        parts.join(" ")
    }

    /// Folds fields unsupported as standalone CLI flags by minimal transports (`negated_query`,
    /// `exclude_chats`, `size`) into `query` while preserving native `from`/`to`/`subject`/`has_attachment`.
    #[must_use]
    pub fn fold_unsupported_structured_fields(&self) -> Self {
        let mut appended = Vec::new();
        if let Some(negated) = &self.negated_query
            && !negated.trim().is_empty()
        {
            appended.push(format!("-({})", negated.trim()));
        }
        if self.exclude_chats {
            appended.push(EXCLUDE_CHATS_TERM.to_owned());
        }
        if let (Some(bytes), Some(comparison)) = (self.size, self.size_comparison) {
            let operator = match comparison {
                SizeComparison::Larger => "larger",
                SizeComparison::Smaller => "smaller",
            };
            appended.push(format!("{operator}:{bytes}"));
        }
        let mut extra = Vec::new();
        if let Some(query) = &self.query
            && !query.trim().is_empty()
        {
            let trimmed = query.trim();
            if appended.is_empty() {
                extra.push(trimmed.to_owned());
            } else {
                extra.push(format!("({trimmed})"));
            }
        }
        extra.extend(appended);
        Self {
            from: self.from.clone(),
            to: self.to.clone(),
            subject: self.subject.clone(),
            query: (!extra.is_empty()).then(|| extra.join(" ")),
            negated_query: None,
            has_attachment: self.has_attachment,
            exclude_chats: false,
            size: None,
            size_comparison: None,
        }
    }
}

/// Canonical Gmail API filter action (at most one user label in `add_labels`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CompiledAction {
    /// Canonical label names to add (at most 1 user label + optional system labels).
    pub add_labels: BTreeSet<LabelName>,
    /// Canonical system label names to remove (`INBOX`, `UNREAD`, `IMPORTANT`, `SPAM`).
    pub remove_labels: BTreeSet<LabelName>,
    /// Optional verified forwarding address.
    pub forward: Option<EmailAddress>,
}

/// One compiled, server-ID-free Gmail filter produced from one or more declarative rules.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompiledFilter {
    /// Canonical Gmail criteria.
    pub criteria: CompiledCriteria,
    /// Canonical Gmail action.
    pub action: CompiledAction,
    /// Contributing rule IDs for traceability and audit diffs.
    pub source_rule_ids: Vec<String>,
}

/// Declarative offline test case verifying Layer 1 rule matching and expected actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTestCase {
    /// Human-readable test name.
    pub name: String,
    /// Optional target account (defaults to the first profile account when omitted).
    pub account: Option<AccountId>,
    /// Synthetic `From:` address.
    pub from: Option<String>,
    /// Synthetic `To:` addresses.
    pub to: Vec<String>,
    /// Synthetic `Cc:` addresses.
    pub cc: Vec<String>,
    /// Synthetic `Subject:` line.
    pub subject: String,
    /// Synthetic `List-Id:` header value.
    pub list_id: Option<String>,
    /// Synthetic `X-Google-Calendar-Notification` token.
    pub calendar_token: Option<CalendarNotificationToken>,
    /// Synthetic `has:attachment` flag.
    pub has_attachment: bool,
    /// Synthetic Gmail category (e.g. `promotions`).
    pub category: Option<GmailCategory>,
    /// Optional synthetic RFC 822 message size in bytes for `size` rule tests.
    pub size_bytes: Option<u64>,
    /// Synthetic body/snippet text for `has_words` evaluation.
    pub body: String,
    /// Expected user labels applied by all matching rules.
    pub expect_labels: BTreeSet<LabelName>,
    /// Expected `archive` flag (if asserted).
    pub expect_archive: Option<bool>,
    /// Expected `trash` flag (if asserted).
    pub expect_trash: Option<bool>,
    /// Expected `mark_read` flag (if asserted).
    pub expect_mark_read: Option<bool>,
    /// Optional exact set of expected matching rule IDs.
    pub expect_rules: Option<BTreeSet<String>>,
}
