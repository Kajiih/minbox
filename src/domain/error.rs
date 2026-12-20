//! Pure domain validation, compilation, and policy errors.

use thiserror::Error;

/// Domain invariant, validation, or compilation error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    /// Label name violates canonical Gmail or facet naming rules.
    #[error("invalid label name `{name}`: {reason}")]
    InvalidLabelName {
        /// Rejected label string.
        name: String,
        /// Explanation of the violated invariant.
        reason: String,
    },

    /// Label color hex is not in Gmail's 102-color palette.
    #[error("invalid Gmail label color `{hex}`: must be one of Gmail's 102 allowed hex colors")]
    InvalidColor {
        /// Rejected color string.
        hex: String,
    },

    /// Scope note exceeds the 120-character SKOS limit.
    #[error("scope_note for `{label}` has {len} chars, exceeding the {limit}-char limit")]
    ScopeNoteTooLong {
        /// Label owning the note.
        label: String,
        /// Actual Unicode scalar length.
        len: usize,
        /// Maximum allowed length.
        limit: usize,
    },

    /// Account identifier is empty or malformed.
    #[error("invalid account id `{value}`: {reason}")]
    InvalidAccountId {
        /// Rejected identifier.
        value: String,
        /// Reason for rejection.
        reason: String,
    },

    /// Email address is malformed.
    #[error("invalid email address `{value}`: {reason}")]
    InvalidEmailAddress {
        /// Rejected address.
        value: String,
        /// Reason for rejection.
        reason: String,
    },

    /// Regular expression uses unsupported PCRE lookarounds or has invalid syntax.
    #[error("invalid regex pattern `{pattern}`: {reason}")]
    InvalidRegex {
        /// Rejected regular expression source.
        pattern: String,
        /// Explanation or compiler message.
        reason: String,
    },

    /// Vocabulary invariant violation (missing `implies` target, rename cycle, etc.).
    #[error("vocabulary invariant violation: {0}")]
    InvalidVocab(String),

    /// Declarative rule or profile configuration invariant violation.
    #[error("configuration invariant violation: {0}")]
    InvalidConfig(String),

    /// Rule graph cycle or invalid `exclude_rules` reference.
    #[error("rule exclusion error in `{rule_id}`: {reason}")]
    RuleExclusion {
        /// Rule containing the invalid exclusion.
        rule_id: String,
        /// Explanation of the cycle or unsupported target.
        reason: String,
    },

    /// Compiled filter query or single token exceeds Gmail's hard ceilings.
    #[error("filter query limit exceeded for rule `{rule_id}`: {reason}")]
    QueryLimitExceeded {
        /// Rule that exceeded the ceiling.
        rule_id: String,
        /// Measured size vs. budget.
        reason: String,
    },

    /// Compiled filter count exceeds Gmail's mailbox or forwarding filter ceiling.
    #[error("filter budget exceeded for account `{account}`: {count} > {limit} ({kind})")]
    FilterBudgetExceeded {
        /// Account exceeding the budget.
        account: String,
        /// Compiled filter count.
        count: usize,
        /// Maximum allowed count.
        limit: usize,
        /// Budget category (`total` or `forwarding`).
        kind: &'static str,
    },

    /// AI policy violates the transport's Workspace AI Tools Addendum eligibility.
    #[error("AI policy `{policy}` is forbidden under transport eligibility `{eligibility}`")]
    AiPolicyForbidden {
        /// Configured AI policy.
        policy: &'static str,
        /// Transport eligibility tier.
        eligibility: &'static str,
    },

    /// Planned label mutation violates safety or single-status invariants.
    #[error("invalid label mutation: {0}")]
    InvalidMutation(String),

    /// Cooperative cancellation was triggered before completion.
    #[error("operation interrupted by signal")]
    Cancelled,
}
