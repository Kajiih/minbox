//! Resolved profile configuration and unforgeable Workspace AI Tools Addendum grant.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use super::error::DomainError;
use super::message::{AccountId, EmailAddress};
use super::pattern::CompiledPattern;
use super::rule::{AccountScope, FilterDelivery, RuleSpec, RuleTestCase};
use super::vocab::{FacetVocab, LabelName};

const DEFAULT_ARCHIVE_READ_AGE: Duration = Duration::from_hours(48);
const DEFAULT_SWEEP_WINDOW: Duration = Duration::from_hours(14 * 24);

/// Transport backend selected for a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportKind {
    /// Standalone `gogcli` (`gog`) binary for personal Gmail accounts (`NonAiOnly`).
    Gog {
        /// Optional explicit executable path (falls back to `PATH` lookup).
        bin: Option<PathBuf>,
        /// Additional disabled commands merged onto baked non-destructive defaults.
        disabled_commands: Vec<String>,
    },
    /// Workspace `gmail` CLI transport (`InternalExempt`).
    GmailCli {
        /// Path to the `gmail` executable.
        bin: PathBuf,
        /// Stream concurrency (`-c`).
        concurrency: usize,
    },
}

/// Workspace AI Tools Addendum (Nov 2026 / Feb 2027) eligibility tier of a transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiEligibility {
    /// Direct REST / `gog` CLI: strictly deterministic, zero AI/LLM access permitted.
    NonAiOnly,
    /// Eligible internal Workspace project (`InternalExempt` under Addendum §1).
    InternalExempt,
}

impl AiEligibility {
    /// Returns a stable human-readable identifier for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NonAiOnly => "non_ai_only",
            Self::InternalExempt => "internal_exempt",
        }
    }
}

/// User-configured AI classification policy (always `Off` in v0.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AiPolicy {
    /// Deterministic rules and sweeps only; zero LLM reads.
    #[default]
    Off,
    /// Read-only suggestion mode (post-v0.1).
    SuggestOnly,
    /// Additive `topic/` labeling only (post-v0.1).
    AdditiveTopicOnly,
}

impl AiPolicy {
    /// Returns a stable human-readable identifier for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::SuggestOnly => "suggest_only",
            Self::AdditiveTopicOnly => "additive_topic_only",
        }
    }
}

/// Unforgeable token proving that [`ProfileConfig::ai_policy`] is allowed under the transport's
/// [`AiEligibility`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiGrant {
    policy: AiPolicy,
}

/// One Gmail account configured inside a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountConfig {
    /// Stable lowercase account slug/identifier.
    pub id: AccountId,
    /// Primary Gmail address for this account.
    pub email: EmailAddress,
    /// Optional alias addresses belonging to the same mailbox.
    pub aliases: Vec<EmailAddress>,
}

/// Deterministic Layer 2A sweep identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SweepKind {
    /// Supersede older Calendar event revisions sharing `(UID, RECURRENCE-ID)`.
    CalendarDedup,
    /// Mark purely resolved document comment notifications `@/done`.
    DocsResolved,
    /// Archive read ephemeral inbox mail after the configured holdback duration.
    ArchiveRead,
    /// Propagate `circle/` and `topic/` tags across active threads.
    ThreadContinuity,
    /// Run configured external NDJSON state resolvers.
    Resolvers,
}

/// Layer 2A deterministic sweep settings for a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepSettings {
    /// Set of enabled deterministic sweeps.
    pub enabled: BTreeSet<SweepKind>,
    /// Elapsed read duration before `ArchiveRead` archives an ephemeral inbox item.
    pub archive_read_age: Duration,
    /// Rolling search window duration for live sweeps.
    pub window: Duration,
    /// Comment-notification senders scoped for `DocsResolved` (excludes Drive share notices).
    pub doc_comment_senders: Vec<EmailAddress>,
}

impl Default for SweepSettings {
    fn default() -> Self {
        Self {
            enabled: BTreeSet::from([
                SweepKind::CalendarDedup,
                SweepKind::DocsResolved,
                SweepKind::ArchiveRead,
                SweepKind::ThreadContinuity,
                SweepKind::Resolvers,
            ]),
            archive_read_age: DEFAULT_ARCHIVE_READ_AGE,
            window: DEFAULT_SWEEP_WINDOW,
            doc_comment_senders: Vec::new(),
        }
    }
}

/// Declarative configuration for one external NDJSON v1 state resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverSpec {
    /// Resolver name (used as sweep sub-identifier in ledger/logs).
    pub name: String,
    /// Direct argv executed without a shell.
    pub argv: Vec<String>,
    /// Gmail search query scoping messages for this resolver.
    pub query: String,
    /// Validated regex whose capture group 1 extracts the external item ID from `Subject:`.
    pub id_pattern: CompiledPattern,
    /// Optional regex locating unquoted comment headers in message body.
    pub comment_header_pattern: Option<CompiledPattern>,
    /// Substring markers truncating comment footers.
    pub footer_markers: Vec<String>,
    /// Exact muted sender addresses skipped from promotion.
    pub muted_senders: Vec<EmailAddress>,
    /// Subaddress tokens (after `+` or in local part) skipped from promotion.
    pub muted_subaddress_tokens: Vec<String>,
    /// Self-authored sender echoes skipped from promotion.
    pub self_senders: Vec<EmailAddress>,
    /// Protected security-alert senders blocking non-`ClosedFixed` closure.
    pub security_senders: Vec<EmailAddress>,
    /// Protected security-alert labels blocking non-`ClosedFixed` closure.
    pub security_alert_labels: Vec<LabelName>,
    /// Subprocess request timeout.
    pub timeout: Duration,
}

/// Complete resolved and validated profile configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileConfig {
    /// Profile name verified against `meta.profile_name` in `state.db`.
    pub profile_name: String,
    /// Optional explicit state directory overriding XDG discovery.
    pub state_dir: Option<PathBuf>,
    /// Mailbox transport backend.
    pub transport: TransportKind,
    /// Configured AI policy (`Off` by default).
    pub ai_policy: AiPolicy,
    /// Explicit opt-in required before any Layer 1 rule may emit [`FilterDelivery::Trash`].
    pub enable_direct_trash: bool,
    /// Accounts managed by this profile (at least one).
    pub accounts: Vec<AccountConfig>,
    /// Validated 4-facet taxonomy vocabulary.
    pub vocab: FacetVocab,
    /// Declarative Layer 1 filter rules.
    pub rules: Vec<RuleSpec>,
    /// Declarative offline unit tests for `minbox rules test`.
    pub tests: Vec<RuleTestCase>,
    /// Layer 2A sweep configuration.
    pub sweeps: SweepSettings,
    /// External NDJSON state resolvers.
    pub resolvers: Vec<ResolverSpec>,
}

impl ProfileConfig {
    /// Validates cross-field profile invariants (non-empty accounts, unique IDs, known labels,
    /// direct-trash gate, `RawQuery` opt-in, and AI eligibility).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if any invariant is violated.
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_profile_name(&self.profile_name)?;
        if self.accounts.is_empty() {
            return Err(DomainError::InvalidConfig(
                "profile must declare at least one [[accounts]] entry".to_owned(),
            ));
        }
        if let TransportKind::GmailCli { bin, concurrency } = &self.transport {
            if bin.as_os_str().is_empty() {
                return Err(DomainError::InvalidConfig(
                    "transport.bin must not be empty for gmail_cli".to_owned(),
                ));
            }
            if *concurrency == 0 {
                return Err(DomainError::InvalidConfig(
                    "transport.concurrency must be >= 1".to_owned(),
                ));
            }
            if self.accounts.len() > 1 {
                return Err(DomainError::InvalidConfig(
                    "transport `gmail_cli` operates on a single mailbox and cannot declare multiple [[accounts]]"
                        .to_owned(),
                ));
            }
        }
        if self.sweeps.window.is_zero() {
            return Err(DomainError::InvalidConfig(
                "sweeps.window must be > 0".to_owned(),
            ));
        }
        let mut account_ids = BTreeSet::new();
        for account in &self.accounts {
            if !account_ids.insert(&account.id) {
                return Err(DomainError::InvalidConfig(format!(
                    "duplicate account id `{}`",
                    account.id
                )));
            }
        }

        let mut rule_ids = BTreeSet::new();
        for rule in &self.rules {
            self.validate_rule(rule, &account_ids, &mut rule_ids)?;
        }
        self.validate_tests(&account_ids)?;
        self.validate_resolvers()?;

        let _ = self.authorize_ai(self.transport_ai_eligibility())?;
        Ok(())
    }

    /// Returns the default [`AiEligibility`] implied by this profile's [`TransportKind`].
    #[must_use]
    pub const fn transport_ai_eligibility(&self) -> AiEligibility {
        match self.transport {
            TransportKind::Gog { .. } => AiEligibility::NonAiOnly,
            TransportKind::GmailCli { .. } => AiEligibility::InternalExempt,
        }
    }

    /// Authorizes AI access against `eligibility`, failing closed when disallowed.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::AiPolicyForbidden`] if `ai_policy != Off` under [`AiEligibility::NonAiOnly`].
    pub const fn authorize_ai(
        &self,
        eligibility: AiEligibility,
    ) -> Result<Option<AiGrant>, DomainError> {
        match (self.ai_policy, eligibility) {
            (AiPolicy::Off, _) => Ok(None),
            (policy, AiEligibility::NonAiOnly) => Err(DomainError::AiPolicyForbidden {
                policy: policy.as_str(),
                eligibility: eligibility.as_str(),
            }),
            (policy, AiEligibility::InternalExempt) => Ok(Some(AiGrant { policy })),
        }
    }

    fn validate_rule<'a>(
        &self,
        rule: &'a RuleSpec,
        account_ids: &BTreeSet<&AccountId>,
        seen_rule_ids: &mut BTreeSet<&'a str>,
    ) -> Result<(), DomainError> {
        if rule.id.trim().is_empty() {
            return Err(DomainError::InvalidConfig(
                "rule id must not be empty".to_owned(),
            ));
        }
        if !seen_rule_ids.insert(rule.id.as_str()) {
            return Err(DomainError::InvalidConfig(format!(
                "duplicate rule id `{}`",
                rule.id
            )));
        }
        if rule.action.delivery == FilterDelivery::Trash && !self.enable_direct_trash {
            return Err(DomainError::InvalidConfig(format!(
                "rule `{}` sets trash = true, but profile has enable_direct_trash = false",
                rule.id
            )));
        }
        if rule.expr.contains_raw_query() && !rule.untestable_offline {
            return Err(DomainError::InvalidConfig(format!(
                "rule `{}` uses raw_query without explicit `untestable_offline = true`",
                rule.id
            )));
        }
        let mut status_count = 0usize;
        for label in &rule.action.add_labels {
            if label.is_system() {
                return Err(DomainError::InvalidConfig(format!(
                    "rule `{}` cannot place system label `{label}` in `add_labels`; use typed action fields (`archive`, `trash`, `star`, `mark_important`, `mark_read`)",
                    rule.id
                )));
            }
            if !self.vocab.contains(label) {
                return Err(DomainError::InvalidConfig(format!(
                    "rule `{}` references undeclared label `{label}`",
                    rule.id
                )));
            }
            if label.is_status() {
                status_count += 1;
            }
        }
        if status_count > 1 {
            return Err(DomainError::InvalidConfig(format!(
                "rule `{}` adds {status_count} `@/` status labels; at most one status label is allowed",
                rule.id
            )));
        }
        if let AccountScope::Only(scoped) = &rule.accounts {
            for account in scoped {
                if !account_ids.contains(account) {
                    return Err(DomainError::InvalidConfig(format!(
                        "rule `{}` targets unknown account `{account}`",
                        rule.id
                    )));
                }
            }
        }
        Ok(())
    }

    fn validate_tests(&self, account_ids: &BTreeSet<&AccountId>) -> Result<(), DomainError> {
        let mut seen_names = BTreeSet::new();
        for case in &self.tests {
            if case.name.trim().is_empty() {
                return Err(DomainError::InvalidConfig(
                    "test case `name` must not be empty".to_owned(),
                ));
            }
            if !seen_names.insert(case.name.as_str()) {
                return Err(DomainError::InvalidConfig(format!(
                    "duplicate test case name `{}`",
                    case.name
                )));
            }
            if let Some(account) = &case.account
                && !account_ids.contains(account)
            {
                return Err(DomainError::InvalidConfig(format!(
                    "test case `{}` targets unknown account `{account}`",
                    case.name
                )));
            }
        }
        Ok(())
    }

    fn validate_resolvers(&self) -> Result<(), DomainError> {
        let mut seen_names = BTreeSet::new();
        for resolver in &self.resolvers {
            if resolver.name.trim().is_empty() {
                return Err(DomainError::InvalidConfig(
                    "resolver `name` must not be empty".to_owned(),
                ));
            }
            if !seen_names.insert(resolver.name.as_str()) {
                return Err(DomainError::InvalidConfig(format!(
                    "duplicate resolver name `{}`",
                    resolver.name
                )));
            }
            if resolver
                .argv
                .first()
                .is_none_or(|program| program.trim().is_empty())
            {
                return Err(DomainError::InvalidConfig(format!(
                    "resolver `{}` must declare a non-empty executable argv[0]",
                    resolver.name
                )));
            }
            if resolver.query.trim().is_empty() {
                return Err(DomainError::InvalidConfig(format!(
                    "resolver `{}` must declare a non-empty `query`",
                    resolver.name
                )));
            }
            if resolver.timeout.is_zero() {
                return Err(DomainError::InvalidConfig(format!(
                    "resolver `{}` timeout must be > 0",
                    resolver.name
                )));
            }
            for token in &resolver.muted_subaddress_tokens {
                if token.trim().is_empty() {
                    return Err(DomainError::InvalidConfig(format!(
                        "resolver `{}` contains an empty `muted_subaddress_tokens` entry",
                        resolver.name
                    )));
                }
            }
            for label in &resolver.security_alert_labels {
                if !self.vocab.contains(label) {
                    return Err(DomainError::InvalidConfig(format!(
                        "resolver `{}` security_alert_labels references undeclared label `{label}`",
                        resolver.name
                    )));
                }
            }
        }
        Ok(())
    }
}

fn validate_profile_name(raw: &str) -> Result<(), DomainError> {
    let valid_chars = raw
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if raw.is_empty() || raw == "." || raw == ".." || !valid_chars {
        return Err(DomainError::InvalidConfig(format!(
            "invalid profile_name `{raw}`: must be a single path-safe ASCII token (`[A-Za-z0-9._-]`, not `.` or `..`)"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_profile(transport: TransportKind, ai_policy: AiPolicy) -> ProfileConfig {
        ProfileConfig {
            profile_name: "test".to_owned(),
            state_dir: None,
            transport,
            ai_policy,
            enable_direct_trash: false,
            accounts: vec![AccountConfig {
                id: AccountId::parse("main").unwrap(),
                email: EmailAddress::parse("user@example.com").unwrap(),
                aliases: vec![],
            }],
            vocab: FacetVocab::builtin_default(),
            rules: vec![],
            tests: vec![],
            sweeps: SweepSettings::default(),
            resolvers: vec![],
        }
    }

    #[test]
    fn ai_grant_blocks_gog_when_ai_enabled() {
        let gog_ai = minimal_profile(
            TransportKind::Gog {
                bin: None,
                disabled_commands: vec![],
            },
            AiPolicy::SuggestOnly,
        );
        assert!(matches!(
            gog_ai.validate(),
            Err(DomainError::AiPolicyForbidden { .. })
        ));
    }

    #[test]
    fn ai_grant_allows_off_on_gog_and_additive_on_internal_exempt() {
        let gog_off = minimal_profile(
            TransportKind::Gog {
                bin: None,
                disabled_commands: vec![],
            },
            AiPolicy::Off,
        );
        let corp_ai = minimal_profile(
            TransportKind::GmailCli {
                bin: PathBuf::from("/usr/bin/gmail"),
                concurrency: 8,
            },
            AiPolicy::AdditiveTopicOnly,
        );

        assert_eq!(
            gog_off.authorize_ai(AiEligibility::NonAiOnly).unwrap(),
            None
        );
        assert_eq!(
            corp_ai
                .authorize_ai(AiEligibility::InternalExempt)
                .unwrap()
                .map(|grant| grant.policy),
            Some(AiPolicy::AdditiveTopicOnly)
        );
    }

    #[test]
    fn rejects_system_labels_like_trash_in_rule_add_labels() {
        let mut profile = minimal_profile(
            TransportKind::Gog {
                bin: None,
                disabled_commands: vec![],
            },
            AiPolicy::Off,
        );
        profile.rules.push(RuleSpec {
            id: "sneaky_trash".to_owned(),
            description: "Should fail".to_owned(),
            accounts: AccountScope::All,
            expr: crate::domain::FilterExpr::Atom(crate::domain::FilterAtom::From(
                "spam@example.com".to_owned(),
            )),
            exclude_rules: vec![],
            action: crate::domain::FilterAction {
                add_labels: vec![LabelName::parse("TRASH").unwrap()],
                ..crate::domain::FilterAction::default()
            },
            untestable_offline: false,
        });
        assert!(matches!(
            profile.validate(),
            Err(DomainError::InvalidConfig(_))
        ));
    }
}
