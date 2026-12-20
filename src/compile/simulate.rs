//! Offline Layer 1 rule test runner and `implies` saved-search query builder.

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::{
    AccountId, DomainError, FacetVocab, FilterAtom, FilterDelivery, FilterExpr, LabelName,
    MessageMeta, ProfileConfig, RuleTestCase, SizeComparison,
};

use super::simplify::{SimplifiedRule, simplify_rules, simplify_rules_for_account};

/// One failing assertion recorded by [`run_offline_tests`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTestFailure {
    /// Name of the failing [`RuleTestCase`].
    pub test_name: String,
    /// Human-readable mismatch explanation.
    pub detail: String,
}

/// Summary report emitted by [`run_offline_tests`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTestReport {
    /// Total declarative test cases evaluated.
    pub total_tests: usize,
    /// Count of passing tests.
    pub passed: usize,
    /// Failures encountered across all tests.
    pub failures: Vec<RuleTestFailure>,
    /// Rules skipped during offline evaluation because `untestable_offline = true`.
    pub skipped_untestable_rules: Vec<String>,
    /// Compiled filter counts per profile account verified during `rules test`.
    pub account_filter_counts: Vec<(AccountId, usize)>,
}

impl RuleTestReport {
    /// Returns `true` when every test case passed.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.failures.is_empty()
    }
}

/// One expanded Gmail saved-search query row generated from `implies` edges in [`FacetVocab`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImpliedQueryRow {
    /// Parent/umbrella label being queried.
    pub label: LabelName,
    /// Child labels transitively implying `label`.
    pub implied_by: Vec<LabelName>,
    /// Ready-to-paste Gmail search query covering `label` and all implying descendants.
    pub query: String,
}

/// Evaluates all declarative `[[tests]]` in `config` against compiled, simplified Layer 1 rules.
///
/// # Errors
///
/// Returns [`DomainError`] if rule simplification or profile compilation fails.
pub fn run_offline_tests(config: &ProfileConfig) -> Result<RuleTestReport, DomainError> {
    let default_account = config
        .accounts
        .first()
        .map(|account| &account.id)
        .ok_or_else(|| {
            DomainError::InvalidConfig(
                "profile must declare at least one [[accounts]] entry".to_owned(),
            )
        })?;
    let mut simplified_by_account: BTreeMap<&AccountId, Vec<SimplifiedRule>> = BTreeMap::new();
    let mut account_filter_counts = Vec::with_capacity(config.accounts.len());
    for account in &config.accounts {
        let plan = super::split::compile_account_filters(config, &account.id)?;
        account_filter_counts.push((account.id.clone(), plan.filters.len()));
        simplified_by_account.insert(
            &account.id,
            simplify_rules_for_account(&config.rules, &account.id)?,
        );
    }

    let global_simplified = simplify_rules(&config.rules)?;
    let skipped_untestable_rules: Vec<String> = global_simplified
        .iter()
        .filter(|rule| rule.untestable_offline || rule.expr.contains_raw_query())
        .map(|rule| rule.id.clone())
        .collect();

    let mut failures = Vec::new();
    for case in &config.tests {
        let account = case.account.as_ref().unwrap_or(default_account);
        let rules = simplified_by_account
            .get(account)
            .map_or(&[][..], Vec::as_slice);
        if let Some(failure) = evaluate_single_case(case, account, rules) {
            failures.push(failure);
        }
    }

    let total_tests = config.tests.len();
    let passed = total_tests.saturating_sub(failures.len());
    Ok(RuleTestReport {
        total_tests,
        passed,
        failures,
        skipped_untestable_rules,
        account_filter_counts,
    })
}

/// Builds deterministic Gmail saved-search queries for every label targeted by at least one
/// `implies` edge in `vocab`.
#[must_use]
pub fn build_implied_queries(vocab: &FacetVocab) -> Vec<ImpliedQueryRow> {
    let mut rows = Vec::new();
    for spec in vocab.iter() {
        let expanded = vocab.expand_implied_by(&spec.name);
        if expanded.len() <= 1 {
            continue;
        }
        let implied_by: Vec<LabelName> = expanded
            .into_iter()
            .filter(|label| label != &spec.name)
            .collect();
        rows.push(ImpliedQueryRow {
            label: spec.name.clone(),
            implied_by,
            query: vocab.implied_query(&spec.name),
        });
    }
    rows
}

/// Counts offline hits per Layer 1 rule ID across cached [`MessageMeta`] rows (skipping
/// `untestable_offline` rules and `raw_query` expressions).
///
/// # Errors
///
/// Returns [`DomainError`] if rule simplification fails.
pub fn count_rule_hits_on_messages(
    config: &ProfileConfig,
    messages: &[MessageMeta],
) -> Result<BTreeMap<String, usize>, DomainError> {
    let mut per_account_rules: BTreeMap<&AccountId, Vec<SimplifiedRule>> = BTreeMap::new();
    for account in &config.accounts {
        per_account_rules.insert(
            &account.id,
            simplify_rules_for_account(&config.rules, &account.id)?,
        );
    }
    let simplified = simplify_rules(&config.rules)?;
    let mut hits = BTreeMap::new();
    for rule in &simplified {
        if rule.untestable_offline || !expr_supported_on_meta(&rule.expr) {
            continue;
        }
        let count = messages
            .iter()
            .filter(|message| {
                per_account_rules
                    .get(&message.account)
                    .and_then(|rules| rules.iter().find(|candidate| candidate.id == rule.id))
                    .is_some_and(|scoped_rule| matches_meta_expr(message, &scoped_rule.expr))
            })
            .count();
        hits.insert(rule.id.clone(), count);
    }
    Ok(hits)
}

/// Returns `true` if `message` is already matched by any offline-evaluable Layer 1 rule scoped to
/// its account (used by `Audit::propose` to suppress redundant rule proposals).
#[must_use]
pub fn message_matches_any_rule(config: &ProfileConfig, message: &MessageMeta) -> bool {
    let Ok(rules) = simplify_rules_for_account(&config.rules, &message.account) else {
        return false;
    };
    rules.iter().any(|rule| {
        !rule.untestable_offline
            && expr_supported_on_meta(&rule.expr)
            && matches_meta_expr(message, &rule.expr)
    })
}

fn evaluate_single_case(
    case: &RuleTestCase,
    account: &AccountId,
    rules: &[SimplifiedRule],
) -> Option<RuleTestFailure> {
    let mut matched_rule_ids = BTreeSet::new();
    let mut actual_labels = BTreeSet::new();
    let mut actual_archive = false;
    let mut actual_trash = false;
    let mut actual_mark_read = false;

    for rule in rules {
        if !rule.accounts.matches(account)
            || rule.untestable_offline
            || rule.expr.contains_raw_query()
            || (expr_contains_size(&rule.expr) && case.size_bytes.is_none())
        {
            continue;
        }
        if matches_expr(case, &rule.expr) {
            matched_rule_ids.insert(rule.id.clone());
            for label in &rule.action.add_labels {
                if !label.is_system() {
                    actual_labels.insert(label.clone());
                }
            }
            actual_archive |= rule.action.delivery == FilterDelivery::Archive;
            actual_trash |= rule.action.delivery == FilterDelivery::Trash;
            actual_mark_read |= rule.action.mark_read;
        }
    }

    let mut mismatches = Vec::new();
    if actual_labels != case.expect_labels {
        mismatches.push(format!(
            "labels mismatch: expected {:?}, got {:?}",
            label_strings(&case.expect_labels),
            label_strings(&actual_labels)
        ));
    }
    if let Some(expected) = case.expect_archive
        && actual_archive != expected
    {
        mismatches.push(format!(
            "archive mismatch: expected {expected}, got {actual_archive}"
        ));
    }
    if let Some(expected) = case.expect_trash
        && actual_trash != expected
    {
        mismatches.push(format!(
            "trash mismatch: expected {expected}, got {actual_trash}"
        ));
    }
    if let Some(expected) = case.expect_mark_read
        && actual_mark_read != expected
    {
        mismatches.push(format!(
            "mark_read mismatch: expected {expected}, got {actual_mark_read}"
        ));
    }
    if let Some(expected_rules) = &case.expect_rules
        && &matched_rule_ids != expected_rules
    {
        mismatches.push(format!(
            "matched rules mismatch: expected {expected_rules:?}, got {matched_rule_ids:?}"
        ));
    }

    if mismatches.is_empty() {
        None
    } else {
        Some(RuleTestFailure {
            test_name: case.name.clone(),
            detail: mismatches.join("; "),
        })
    }
}

fn label_strings(labels: &BTreeSet<LabelName>) -> Vec<&str> {
    labels.iter().map(LabelName::as_str).collect()
}

fn matches_expr(case: &RuleTestCase, expr: &FilterExpr) -> bool {
    match expr {
        FilterExpr::Atom(atom) => matches_atom(case, atom),
        FilterExpr::Not(inner) => !matches_expr(case, inner),
        FilterExpr::And(items) => items.iter().all(|item| matches_expr(case, item)),
        FilterExpr::Or(items) => items.iter().any(|item| matches_expr(case, item)),
    }
}

fn matches_atom(case: &RuleTestCase, atom: &FilterAtom) -> bool {
    match atom {
        FilterAtom::From(needle) => case
            .from
            .as_deref()
            .is_some_and(|sender| address_matches(sender, needle)),
        FilterAtom::To(needle) => case
            .to
            .iter()
            .chain(case.cc.iter())
            .any(|addr| address_matches(addr, needle)),
        FilterAtom::Cc(needle) => case.cc.iter().any(|addr| address_matches(addr, needle)),
        FilterAtom::Subject(needle) => contains_case_insensitive(&case.subject, needle),
        FilterAtom::List(needle) => case
            .list_id
            .as_deref()
            .is_some_and(|list_id| contains_case_insensitive(list_id, needle)),
        FilterAtom::HasWords(needle) => {
            contains_case_insensitive(&case.subject, needle)
                || contains_case_insensitive(&case.body, needle)
        }
        FilterAtom::CalendarNotification(expected) => case.calendar_token == Some(*expected),
        FilterAtom::HasAttachment => case.has_attachment,
        FilterAtom::ExcludeChats => true,
        FilterAtom::Category(expected) => case.category == Some(*expected),
        FilterAtom::Size { bytes, comparison } => {
            case.size_bytes.is_some_and(|actual| match comparison {
                SizeComparison::Larger => actual > *bytes,
                SizeComparison::Smaller => actual < *bytes,
            })
        }
        FilterAtom::RawQuery(_) => false,
    }
}

fn expr_contains_size(expr: &FilterExpr) -> bool {
    match expr {
        FilterExpr::Atom(FilterAtom::Size { .. }) => true,
        FilterExpr::Atom(_) => false,
        FilterExpr::Not(inner) => expr_contains_size(inner),
        FilterExpr::And(items) | FilterExpr::Or(items) => items.iter().any(expr_contains_size),
    }
}

fn expr_supported_on_meta(expr: &FilterExpr) -> bool {
    match expr {
        FilterExpr::Atom(atom) => !matches!(
            atom,
            FilterAtom::Cc(_)
                | FilterAtom::HasAttachment
                | FilterAtom::Size { .. }
                | FilterAtom::RawQuery(_)
        ),
        FilterExpr::Not(inner) => expr_supported_on_meta(inner),
        FilterExpr::And(items) | FilterExpr::Or(items) => items.iter().all(expr_supported_on_meta),
    }
}

fn matches_meta_expr(message: &MessageMeta, expr: &FilterExpr) -> bool {
    match expr {
        FilterExpr::Atom(atom) => matches_meta_atom(message, atom),
        FilterExpr::Not(inner) => !matches_meta_expr(message, inner),
        FilterExpr::And(items) => items.iter().all(|item| matches_meta_expr(message, item)),
        FilterExpr::Or(items) => items.iter().any(|item| matches_meta_expr(message, item)),
    }
}

fn matches_meta_atom(message: &MessageMeta, atom: &FilterAtom) -> bool {
    match atom {
        FilterAtom::From(needle) => message
            .from
            .as_ref()
            .is_some_and(|sender| address_matches(sender.as_str(), needle)),
        FilterAtom::To(needle) => message
            .to
            .iter()
            .chain(message.delivered_to.iter())
            .any(|address| address_matches(address.as_str(), needle)),
        FilterAtom::Cc(_)
        | FilterAtom::HasAttachment
        | FilterAtom::Size { .. }
        | FilterAtom::RawQuery(_) => false,
        FilterAtom::Subject(needle) => contains_case_insensitive(&message.subject, needle),
        FilterAtom::List(needle) => message
            .list_id
            .as_deref()
            .is_some_and(|list_id| contains_case_insensitive(list_id, needle)),
        FilterAtom::HasWords(needle) => {
            contains_case_insensitive(&message.subject, needle)
                || contains_case_insensitive(&message.snippet, needle)
        }
        FilterAtom::CalendarNotification(expected) => message.calendar_token == Some(*expected),
        FilterAtom::ExcludeChats => true,
        FilterAtom::Category(expected) => message.has_label_str(expected.as_system_label_str()),
    }
}

fn address_matches(haystack: &str, needle: &str) -> bool {
    let actual = haystack.trim().to_ascii_lowercase();
    let pattern = needle.trim().to_ascii_lowercase();
    if pattern.starts_with('@') {
        actual.ends_with(&pattern)
    } else if pattern.contains('@') {
        actual == pattern
    } else {
        actual == pattern
            || actual.ends_with(&format!("@{pattern}"))
            || actual.ends_with(&format!(".{pattern}"))
            || actual.starts_with(&format!("{pattern}@"))
            || actual.starts_with(&format!("{pattern}+"))
    }
}

fn contains_case_insensitive(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use crate::domain::{
        AccountConfig, AccountScope, AiPolicy, CalendarNotificationToken, EmailAddress,
        FilterAction, LabelSpec, RuleSpec, SweepSettings, TransportKind,
    };

    use super::*;

    fn make_cal_test_case(
        name: &str,
        token: CalendarNotificationToken,
        expect_labels: &[&str],
        expect_archive: bool,
        expect_rule: &str,
    ) -> RuleTestCase {
        RuleTestCase {
            name: name.to_owned(),
            account: None,
            from: Some("calendar-notification@google.com".to_owned()),
            to: vec!["me@example.com".to_owned()],
            cc: vec![],
            subject: "Accepted: Weekly Sync".to_owned(),
            list_id: None,
            calendar_token: Some(token),
            has_attachment: false,
            category: None,
            size_bytes: None,
            body: String::new(),
            expect_labels: expect_labels
                .iter()
                .map(|raw| LabelName::parse(raw).unwrap())
                .collect(),
            expect_archive: Some(expect_archive),
            expect_trash: None,
            expect_mark_read: None,
            expect_rules: Some(BTreeSet::from([expect_rule.to_owned()])),
        }
    }

    #[test]
    fn offline_tests_evaluate_exclude_rules_and_calendar_tokens() {
        let vocab = FacetVocab::builtin_default();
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
                id: AccountId::parse("corp").unwrap(),
                email: EmailAddress::parse("me@example.com").unwrap(),
                aliases: vec![],
            }],
            vocab,
            rules: vec![
                RuleSpec {
                    id: "cal_rsvp_with_note".to_owned(),
                    description: "Keep RSVPs with personal notes".to_owned(),
                    accounts: AccountScope::All,
                    expr: FilterExpr::Atom(FilterAtom::CalendarNotification(
                        CalendarNotificationToken::RsvpWithNote,
                    )),
                    exclude_rules: vec![],
                    action: FilterAction {
                        add_labels: vec![LabelName::parse("kind/calendar").unwrap()],
                        ..FilterAction::default()
                    },
                    untestable_offline: false,
                },
                RuleSpec {
                    id: "cal_rsvp_auto_done".to_owned(),
                    description: "Archive calendar notifications unless RSVP has a personal note"
                        .to_owned(),
                    accounts: AccountScope::All,
                    expr: FilterExpr::Atom(FilterAtom::From(
                        "calendar-notification@google.com".to_owned(),
                    )),
                    exclude_rules: vec!["cal_rsvp_with_note".to_owned()],
                    action: FilterAction {
                        add_labels: vec![
                            LabelName::parse("kind/calendar").unwrap(),
                            LabelName::parse("@/done").unwrap(),
                        ],
                        delivery: FilterDelivery::Archive,
                        ..FilterAction::default()
                    },
                    untestable_offline: false,
                },
            ],
            tests: vec![
                make_cal_test_case(
                    "accepted_rsvp_archives",
                    CalendarNotificationToken::RsvpAccepted,
                    &["kind/calendar", "@/done"],
                    true,
                    "cal_rsvp_auto_done",
                ),
                make_cal_test_case(
                    "rsvp_with_note_stays_in_inbox",
                    CalendarNotificationToken::RsvpWithNote,
                    &["kind/calendar"],
                    false,
                    "cal_rsvp_with_note",
                ),
            ],
            sweeps: SweepSettings::default(),
            resolvers: vec![],
        };

        let report = run_offline_tests(&profile).unwrap();
        assert!(report.is_ok());
        assert_eq!(report.passed, 2);
        assert_eq!(report.total_tests, 2);
    }

    #[test]
    fn builds_implied_queries_only_for_umbrella_labels() {
        let platform = LabelName::parse("topic/platform").unwrap();
        let evals = LabelName::parse("topic/evals").unwrap();
        let vocab = FacetVocab::from_specs([
            LabelSpec {
                name: platform.clone(),
                scope_note: "Platform".to_owned(),
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
                implies: vec![],
                renamed_from: None,
                lazy: true,
            },
            LabelSpec {
                name: evals,
                scope_note: "Evals".to_owned(),
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
                implies: vec![platform],
                renamed_from: None,
                lazy: true,
            },
        ])
        .unwrap();

        let rows = build_implied_queries(&vocab);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].label.as_str(), "topic/platform");
        assert_eq!(rows[0].query, "(label:topic/evals OR label:topic/platform)");
    }

    #[test]
    fn address_matches_rfc5233_subaddressed_local_parts_without_prefix_leaks() {
        assert!(address_matches("tracker+alice@example.com", "tracker"));
        assert!(address_matches("tracker@example.com", "tracker"));
        assert!(!address_matches("my-tracker+alice@example.com", "tracker"));
        assert!(!address_matches("tracker2+alice@example.com", "tracker"));
    }
}
