//! Budget-aware Layer 1 Gmail filter compiler (`<= 1,200` chars, `<= 20` AST nodes, `1` user label).

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::{
    AccountId, CompiledAction, CompiledCriteria, CompiledFilter, DomainError, FilterAction,
    FilterAtom, FilterDelivery, FilterExpr, GMAIL_MAX_AST_NODES, GMAIL_MAX_FILTERS,
    GMAIL_MAX_FORWARDING_FILTERS, GMAIL_MAX_QUERY_CHARS, ImportanceAction, LabelName,
    ProfileConfig, SizeComparison,
};

use super::simplify::{SimplifiedRule, normalize_expr, simplify_rules_for_account};

const OR_SEPARATOR: &str = " OR ";

/// Compiled deterministic filter set for a single account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledAccountPlan {
    /// Target account identifier.
    pub account: AccountId,
    /// Canonical, deduplicated compiled Gmail filters.
    pub filters: Vec<CompiledFilter>,
}

/// Compiles all declarative rules matching `account` into Gmail-compliant filters respecting
/// character (`<= 1,200`), AST node (`<= 20`), single-user-label, and mailbox (`<= 1,000` total,
/// `<= 20` forwarding) budgets.
///
/// # Errors
///
/// Returns [`DomainError`] if simplification fails, an unsplittable clause exceeds Gmail limits,
/// or the compiled filter count breaches Gmail's mailbox or forwarding ceilings.
pub fn compile_account_filters(
    config: &ProfileConfig,
    account: &AccountId,
) -> Result<CompiledAccountPlan, DomainError> {
    let simplified = simplify_rules_for_account(&config.rules, account)?;
    let mut compiled = Vec::new();
    for rule in simplified {
        compiled.extend(compile_single_rule(&rule)?);
    }

    let mut merged: BTreeMap<(CompiledCriteria, CompiledAction), BTreeSet<String>> =
        BTreeMap::new();
    for filter in compiled {
        merged
            .entry((filter.criteria, filter.action))
            .or_default()
            .extend(filter.source_rule_ids);
    }
    let deduplicated: Vec<CompiledFilter> = merged
        .into_iter()
        .map(|((criteria, action), rule_ids)| CompiledFilter {
            criteria,
            action,
            source_rule_ids: rule_ids.into_iter().collect(),
        })
        .collect();
    enforce_mailbox_budgets(account, &deduplicated)?;
    Ok(CompiledAccountPlan {
        account: account.clone(),
        filters: deduplicated,
    })
}

fn compile_single_rule(rule: &SimplifiedRule) -> Result<Vec<CompiledFilter>, DomainError> {
    let actions = split_actions(&rule.action)?;
    if actions.is_empty() {
        return Ok(Vec::new());
    }
    let expr_chunks = split_expr_to_budget(&rule.id, &rule.expr)?;
    let mut filters = Vec::with_capacity(expr_chunks.len() * actions.len());
    for chunk in &expr_chunks {
        let criteria = render_criteria(&rule.id, chunk)?;
        for action in &actions {
            filters.push(CompiledFilter {
                criteria: criteria.clone(),
                action: action.clone(),
                source_rule_ids: vec![rule.id.clone()],
            });
        }
    }
    Ok(filters)
}

fn split_actions(action: &FilterAction) -> Result<Vec<CompiledAction>, DomainError> {
    let mut primary = CompiledAction {
        add_labels: BTreeSet::new(),
        remove_labels: BTreeSet::new(),
        forward: action.forward.clone(),
    };
    match action.delivery {
        FilterDelivery::KeepInInbox => {}
        FilterDelivery::Archive => {
            primary.remove_labels.insert(LabelName::parse("INBOX")?);
        }
        FilterDelivery::Trash => {
            primary.add_labels.insert(LabelName::parse("TRASH")?);
        }
    }
    match action.importance {
        ImportanceAction::Unchanged => {}
        ImportanceAction::MarkImportant => {
            primary.add_labels.insert(LabelName::parse("IMPORTANT")?);
        }
        ImportanceAction::NeverImportant => {
            primary.remove_labels.insert(LabelName::parse("IMPORTANT")?);
        }
    }
    if action.mark_read {
        primary.remove_labels.insert(LabelName::parse("UNREAD")?);
    }
    if action.never_spam {
        primary.remove_labels.insert(LabelName::parse("SPAM")?);
    }
    if action.star {
        primary.add_labels.insert(LabelName::parse("STARRED")?);
    }

    let mut user_labels = BTreeSet::new();
    for label in &action.add_labels {
        if label.is_system() {
            primary.add_labels.insert(label.clone());
        } else {
            user_labels.insert(label.clone());
        }
    }

    let mut user_labels_iter = user_labels.into_iter();
    if let Some(first_user_label) = user_labels_iter.next() {
        primary.add_labels.insert(first_user_label);
    }
    if primary.add_labels.is_empty()
        && primary.remove_labels.is_empty()
        && primary.forward.is_none()
    {
        return Ok(Vec::new());
    }

    let mut split = vec![primary];
    for extra_label in user_labels_iter {
        let mut secondary = CompiledAction::default();
        secondary.add_labels.insert(extra_label);
        split.push(secondary);
    }
    Ok(split)
}

fn split_expr_to_budget(rule_id: &str, expr: &FilterExpr) -> Result<Vec<FilterExpr>, DomainError> {
    let normalized = normalize_expr(expr.clone());
    if fits_budget(rule_id, &normalized)? {
        return Ok(vec![normalized]);
    }
    match normalized {
        FilterExpr::Or(children) => split_or_group(rule_id, children),
        FilterExpr::And(children) => split_and_over_largest_or(rule_id, children),
        other => Err(DomainError::QueryLimitExceeded {
            rule_id: rule_id.to_owned(),
            reason: format!(
                "unsplittable expression ({} atoms) exceeds Gmail budget ({GMAIL_MAX_QUERY_CHARS} chars / {GMAIL_MAX_AST_NODES} nodes)",
                other.atom_count()
            ),
        }),
    }
}

fn split_or_group(
    rule_id: &str,
    children: Vec<FilterExpr>,
) -> Result<Vec<FilterExpr>, DomainError> {
    let mut chunks = Vec::new();
    let mut current: Vec<FilterExpr> = Vec::new();
    for child in children {
        if !fits_budget(rule_id, &child)? {
            flush_or_chunk(&mut chunks, &mut current);
            chunks.extend(split_expr_to_budget(rule_id, &child)?);
            continue;
        }
        let mut candidate = current.clone();
        candidate.push(child.clone());
        let candidate_expr = wrap_or(candidate);
        if !current.is_empty() && !fits_budget(rule_id, &candidate_expr)? {
            flush_or_chunk(&mut chunks, &mut current);
        }
        current.push(child);
    }
    flush_or_chunk(&mut chunks, &mut current);
    Ok(chunks)
}

fn split_and_over_largest_or(
    rule_id: &str,
    mut children: Vec<FilterExpr>,
) -> Result<Vec<FilterExpr>, DomainError> {
    let largest_or_index = children
        .iter()
        .enumerate()
        .filter_map(|(index, item)| match item {
            FilterExpr::Or(branches) if branches.len() > 1 => Some((index, item.atom_count())),
            _ => None,
        })
        .max_by_key(|&(_, count)| count)
        .map(|(index, _)| index);

    let Some(split_index) = largest_or_index else {
        return Err(DomainError::QueryLimitExceeded {
            rule_id: rule_id.to_owned(),
            reason: format!(
                "conjunction has no splittable `or` branch and exceeds Gmail budget ({GMAIL_MAX_QUERY_CHARS} chars / {GMAIL_MAX_AST_NODES} nodes)"
            ),
        });
    };

    let FilterExpr::Or(branches) = children.remove(split_index) else {
        return Ok(vec![FilterExpr::And(children)]);
    };
    let midpoint = branches.len() / 2;
    let (left_branches, right_branches) = branches.split_at(midpoint);

    let mut left_and = children.clone();
    left_and.push(wrap_or(left_branches.to_vec()));
    let mut right_and = children;
    right_and.push(wrap_or(right_branches.to_vec()));

    let mut out = split_expr_to_budget(rule_id, &FilterExpr::And(left_and))?;
    out.extend(split_expr_to_budget(rule_id, &FilterExpr::And(right_and))?);
    Ok(out)
}

fn flush_or_chunk(chunks: &mut Vec<FilterExpr>, current: &mut Vec<FilterExpr>) {
    if !current.is_empty() {
        let drained = std::mem::take(current);
        chunks.push(wrap_or(drained));
    }
}

fn wrap_or(mut items: Vec<FilterExpr>) -> FilterExpr {
    if items.len() == 1 {
        items.swap_remove(0)
    } else {
        FilterExpr::Or(items)
    }
}

fn fits_budget(rule_id: &str, expr: &FilterExpr) -> Result<bool, DomainError> {
    if rendered_node_count(expr) > GMAIL_MAX_AST_NODES {
        return Ok(false);
    }
    let rendered = render_criteria(rule_id, expr)?;
    Ok(rendered.combined_char_len() <= GMAIL_MAX_QUERY_CHARS)
}

fn rendered_node_count(expr: &FilterExpr) -> usize {
    match expr {
        FilterExpr::Atom(_) => 1,
        FilterExpr::Not(inner) => rendered_node_count(inner),
        FilterExpr::Or(items) => {
            if try_homogenous_query_group(items).is_some() {
                1
            } else {
                items.iter().map(rendered_node_count).sum()
            }
        }
        FilterExpr::And(items) => items.iter().map(rendered_node_count).sum(),
    }
}

fn render_criteria(rule_id: &str, expr: &FilterExpr) -> Result<CompiledCriteria, DomainError> {
    let mut criteria = CompiledCriteria::default();
    let mut query_parts = Vec::new();
    let conjuncts = match expr {
        FilterExpr::And(items) => items.as_slice(),
        single => std::slice::from_ref(single),
    };

    for item in conjuncts {
        place_top_level_conjunct(item, &mut criteria, &mut query_parts);
    }

    if !query_parts.is_empty() {
        criteria.query = Some(query_parts.join(" "));
    }
    if criteria.from.is_none()
        && criteria.to.is_none()
        && criteria.subject.is_none()
        && criteria.query.is_none()
        && criteria.negated_query.is_none()
        && !criteria.has_attachment
        && !criteria.exclude_chats
        && criteria.size.is_none()
    {
        return Err(DomainError::InvalidConfig(format!(
            "rule `{rule_id}` compiled to empty Gmail filter criteria"
        )));
    }
    Ok(criteria)
}

fn place_top_level_conjunct(
    expr: &FilterExpr,
    criteria: &mut CompiledCriteria,
    query_parts: &mut Vec<String>,
) {
    match expr {
        FilterExpr::Atom(FilterAtom::From(value)) if criteria.from.is_none() => {
            criteria.from = Some(format_value(value));
        }
        FilterExpr::Atom(FilterAtom::To(value)) if criteria.to.is_none() => {
            criteria.to = Some(format_value(value));
        }
        FilterExpr::Atom(FilterAtom::Subject(value)) if criteria.subject.is_none() => {
            criteria.subject = Some(format_value(value));
        }
        FilterExpr::Atom(FilterAtom::HasAttachment) => {
            criteria.has_attachment = true;
        }
        FilterExpr::Atom(FilterAtom::ExcludeChats) => {
            criteria.exclude_chats = true;
        }
        FilterExpr::Atom(FilterAtom::Size { bytes, comparison }) if criteria.size.is_none() => {
            criteria.size = Some(*bytes);
            criteria.size_comparison = Some(*comparison);
        }
        FilterExpr::Or(items) => {
            if let Some(joined) = try_homogenous_field_or(items, FieldSlot::From)
                && criteria.from.is_none()
            {
                criteria.from = Some(joined);
                return;
            }
            if let Some(joined) = try_homogenous_field_or(items, FieldSlot::To)
                && criteria.to.is_none()
            {
                criteria.to = Some(joined);
                return;
            }
            if let Some(joined) = try_homogenous_field_or(items, FieldSlot::Subject)
                && criteria.subject.is_none()
            {
                criteria.subject = Some(joined);
                return;
            }
            query_parts.push(render_query_expr(expr, true));
        }
        other => query_parts.push(render_query_expr(other, true)),
    }
}

#[derive(Clone, Copy)]
enum FieldSlot {
    From,
    To,
    Subject,
}

fn try_homogenous_field_or(items: &[FilterExpr], slot: FieldSlot) -> Option<String> {
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        let ((FieldSlot::From, FilterExpr::Atom(FilterAtom::From(extracted)))
        | (FieldSlot::To, FilterExpr::Atom(FilterAtom::To(extracted)))
        | (FieldSlot::Subject, FilterExpr::Atom(FilterAtom::Subject(extracted)))) = (slot, item)
        else {
            return None;
        };
        values.push(format_value(extracted));
    }
    if values.len() == 1 {
        values.into_iter().next()
    } else {
        Some(format!("{{{}}}", values.join(" ")))
    }
}

fn render_query_expr(expr: &FilterExpr, top_level: bool) -> String {
    match expr {
        FilterExpr::Atom(FilterAtom::RawQuery(raw)) => {
            if top_level {
                raw.clone()
            } else {
                format!("({raw})")
            }
        }
        FilterExpr::Atom(atom) => render_atom(atom),
        FilterExpr::Not(inner) => match inner.as_ref() {
            FilterExpr::Atom(FilterAtom::RawQuery(raw)) => format!("-({raw})"),
            FilterExpr::Atom(atom) => format!("-{}", render_atom(atom)),
            FilterExpr::Or(items) => {
                if let Some(group) = try_homogenous_query_group(items) {
                    format!("-{}{{{}}}", group.prefix, group.values.join(" "))
                } else {
                    format!("-({})", render_query_expr(inner, true))
                }
            }
            complex => format!("-({})", render_query_expr(complex, true)),
        },
        FilterExpr::And(items) => {
            let joined = items
                .iter()
                .map(|item| render_query_expr(item, false))
                .collect::<Vec<_>>()
                .join(" ");
            if top_level {
                joined
            } else {
                format!("({joined})")
            }
        }
        FilterExpr::Or(items) => {
            if let Some(group) = try_homogenous_query_group(items) {
                return format!("{}{{{}}}", group.prefix, group.values.join(" "));
            }
            let joined = items
                .iter()
                .map(|item| render_query_expr(item, false))
                .collect::<Vec<_>>()
                .join(OR_SEPARATOR);
            if top_level && items.len() == 1 {
                joined
            } else {
                format!("({joined})")
            }
        }
    }
}

struct QueryFieldGroup {
    prefix: &'static str,
    values: Vec<String>,
}

fn try_homogenous_query_group(items: &[FilterExpr]) -> Option<QueryFieldGroup> {
    if items.len() < 2 {
        return None;
    }
    let mut prefix: Option<&'static str> = None;
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        let FilterExpr::Atom(atom) = item else {
            return None;
        };
        let (atom_prefix, raw_value) = match atom {
            FilterAtom::From(value) => ("from:", value.as_str()),
            FilterAtom::To(value) => ("to:", value.as_str()),
            FilterAtom::Cc(value) => ("cc:", value.as_str()),
            FilterAtom::Subject(value) => ("subject:", value.as_str()),
            FilterAtom::List(value) => ("list:", value.as_str()),
            _ => return None,
        };
        if let Some(first_prefix) = prefix {
            if atom_prefix != first_prefix {
                return None;
            }
        } else {
            prefix = Some(atom_prefix);
        }
        values.push(format_value(raw_value));
    }
    prefix.map(|kind| QueryFieldGroup {
        prefix: kind,
        values,
    })
}

fn render_atom(atom: &FilterAtom) -> String {
    match atom {
        FilterAtom::From(val) => format!("from:{}", format_value(val)),
        FilterAtom::To(val) => format!("to:{}", format_value(val)),
        FilterAtom::Cc(val) => format!("cc:{}", format_value(val)),
        FilterAtom::Subject(val) => format!("subject:{}", format_value(val)),
        FilterAtom::List(val) => format!("list:{}", format_value(val)),
        FilterAtom::HasWords(val) => format_has_words(val),
        FilterAtom::CalendarNotification(token) => {
            format!("header:X-Google-Calendar-Notification:{token}")
        }
        FilterAtom::HasAttachment => "has:attachment".to_owned(),
        FilterAtom::ExcludeChats => "-is:chat".to_owned(),
        FilterAtom::Size { bytes, comparison } => match comparison {
            SizeComparison::Larger => format!("larger:{bytes}"),
            SizeComparison::Smaller => format!("smaller:{bytes}"),
        },
        FilterAtom::Category(category) => format!("category:{}", category.as_query_str()),
        FilterAtom::RawQuery(raw) => format!("({raw})"),
    }
}

fn format_has_words(raw: &str) -> String {
    if raw.contains(':') {
        format!("\"{raw}\"")
    } else {
        format_value(raw)
    }
}

fn format_value(raw: &str) -> String {
    let needs_quotes = raw.chars().any(char::is_whitespace)
        || raw.contains(['(', ')', '{', '}'])
        || raw.starts_with('-')
        || matches!(raw, "OR" | "AND" | "AROUND")
        || (raw.contains('+') && !raw.contains('@'));
    if needs_quotes {
        format!("\"{raw}\"")
    } else {
        raw.to_owned()
    }
}

fn enforce_mailbox_budgets(
    account: &AccountId,
    filters: &[CompiledFilter],
) -> Result<(), DomainError> {
    if filters.len() > GMAIL_MAX_FILTERS {
        return Err(DomainError::FilterBudgetExceeded {
            account: account.as_str().to_owned(),
            count: filters.len(),
            limit: GMAIL_MAX_FILTERS,
            kind: "total",
        });
    }
    let forwarding = filters
        .iter()
        .filter(|filter| filter.action.forward.is_some())
        .count();
    if forwarding > GMAIL_MAX_FORWARDING_FILTERS {
        return Err(DomainError::FilterBudgetExceeded {
            account: account.as_str().to_owned(),
            count: forwarding,
            limit: GMAIL_MAX_FORWARDING_FILTERS,
            kind: "forwarding",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use crate::domain::{
        AccountConfig, AccountScope, AiPolicy, CalendarNotificationToken, EmailAddress, FacetVocab,
        RuleSpec, SweepSettings, TransportKind,
    };

    use super::*;

    fn test_profile(rules: Vec<RuleSpec>) -> ProfileConfig {
        ProfileConfig {
            profile_name: "test".to_owned(),
            state_dir: None,
            transport: TransportKind::Gog {
                bin: None,
                disabled_commands: vec![],
            },
            ai_policy: AiPolicy::Off,
            enable_direct_trash: false,
            accounts: vec![AccountConfig {
                id: AccountId::parse("main").unwrap(),
                email: EmailAddress::parse("me@example.com").unwrap(),
                aliases: vec![],
            }],
            vocab: FacetVocab::builtin_default(),
            rules,
            tests: vec![],
            sweeps: SweepSettings::default(),
            resolvers: vec![],
        }
    }

    #[test]
    fn splits_multi_user_labels_and_keeps_primary_actions_together() {
        let rule = RuleSpec {
            id: "cal_rsvp".to_owned(),
            description: "Archive accepted RSVPs".to_owned(),
            accounts: AccountScope::All,
            expr: FilterExpr::Atom(FilterAtom::CalendarNotification(
                CalendarNotificationToken::RsvpAccepted,
            )),
            exclude_rules: vec![],
            action: FilterAction {
                add_labels: vec![
                    LabelName::parse("kind/calendar").unwrap(),
                    LabelName::parse("@/done").unwrap(),
                ],
                delivery: FilterDelivery::Archive,
                importance: ImportanceAction::NeverImportant,
                ..FilterAction::default()
            },
            untestable_offline: false,
        };
        let profile = test_profile(vec![rule]);
        let account = AccountId::parse("main").unwrap();
        let plan = compile_account_filters(&profile, &account).unwrap();
        let user_label_counts: Vec<usize> = plan
            .filters
            .iter()
            .map(|filter| {
                filter
                    .action
                    .add_labels
                    .iter()
                    .filter(|label| !label.is_system())
                    .count()
            })
            .collect();

        assert_eq!(plan.filters.len(), 2);
        assert_eq!(
            plan.filters[0].criteria.query.as_deref(),
            Some("header:X-Google-Calendar-Notification:rsvpAccepted")
        );
        assert_eq!(user_label_counts, vec![1, 1]);
    }

    #[test]
    fn splits_user_labels_in_canonical_order_regardless_of_input_order() {
        let make_rule = |labels: &[&str]| RuleSpec {
            id: "docs_comments".to_owned(),
            description: "Label and archive comments".to_owned(),
            accounts: AccountScope::All,
            expr: FilterExpr::Atom(FilterAtom::From(
                "comments-noreply@docs.google.com".to_owned(),
            )),
            exclude_rules: vec![],
            action: FilterAction {
                add_labels: labels
                    .iter()
                    .map(|raw| LabelName::parse(raw).unwrap())
                    .collect(),
                delivery: FilterDelivery::Archive,
                ..FilterAction::default()
            },
            untestable_offline: false,
        };
        let account = AccountId::parse("main").unwrap();
        let plan_a = compile_account_filters(
            &test_profile(vec![make_rule(&["kind/doc", "@/fyi"])]),
            &account,
        )
        .unwrap();
        let plan_b = compile_account_filters(
            &test_profile(vec![make_rule(&["@/fyi", "kind/doc"])]),
            &account,
        )
        .unwrap();

        assert_eq!(plan_a.filters, plan_b.filters);
        assert!(
            plan_a.filters[0]
                .action
                .add_labels
                .contains(&LabelName::parse("@/fyi").unwrap())
        );
        assert!(
            plan_a.filters[0]
                .action
                .remove_labels
                .contains(&LabelName::parse("INBOX").unwrap())
        );
    }

    #[test]
    fn splits_large_or_conjunction_under_node_and_char_caps() {
        let senders: Vec<FilterExpr> = (0..60)
            .map(|index| {
                FilterExpr::Atom(FilterAtom::From(format!(
                    "newsletter-sender-{index:02}@notifications.example.com"
                )))
            })
            .collect();
        let rule = RuleSpec {
            id: "bulk_news".to_owned(),
            description: "Large sender list".to_owned(),
            accounts: AccountScope::All,
            expr: FilterExpr::And(vec![
                FilterExpr::Or(senders),
                FilterExpr::Not(Box::new(FilterExpr::Atom(FilterAtom::Subject(
                    "urgent".to_owned(),
                )))),
            ]),
            exclude_rules: vec![],
            action: FilterAction {
                add_labels: vec![LabelName::parse("kind/newsletter").unwrap()],
                delivery: FilterDelivery::Archive,
                ..FilterAction::default()
            },
            untestable_offline: false,
        };
        let profile = test_profile(vec![rule]);
        let account = AccountId::parse("main").unwrap();
        let plan = compile_account_filters(&profile, &account).unwrap();

        assert!(plan.filters.len() >= 3);
        assert!(
            plan.filters
                .iter()
                .all(|filter| filter.criteria.combined_char_len() <= GMAIL_MAX_QUERY_CHARS)
        );
    }

    #[test]
    fn renders_brace_groups_and_counts_homogeneous_negation_as_one_node() {
        let excluded_senders: Vec<FilterExpr> = (0..22)
            .map(|index| FilterExpr::Atom(FilterAtom::From(format!("s{index}@example.com"))))
            .collect();
        let rule = RuleSpec {
            id: "guarded_list".to_owned(),
            description: "Guarded mailing list".to_owned(),
            accounts: AccountScope::All,
            expr: FilterExpr::And(vec![
                FilterExpr::Atom(FilterAtom::List("team.example.com".to_owned())),
                FilterExpr::Not(Box::new(FilterExpr::Or(excluded_senders))),
            ]),
            exclude_rules: vec![],
            action: FilterAction {
                add_labels: vec![LabelName::parse("@/fyi").unwrap()],
                delivery: FilterDelivery::Archive,
                ..FilterAction::default()
            },
            untestable_offline: false,
        };
        let plan = compile_account_filters(
            &test_profile(vec![rule]),
            &AccountId::parse("main").unwrap(),
        )
        .unwrap();
        let query = plan.filters[0]
            .criteria
            .query
            .as_deref()
            .unwrap_or_default();

        assert_eq!(plan.filters.len(), 1);
        assert!(query.contains("-from:{s0@example.com"));
        assert!(plan.filters[0].criteria.combined_char_len() <= GMAIL_MAX_QUERY_CHARS);
    }

    proptest! {
        #[test]
        fn compiled_or_senders_never_exceed_char_budget(count in 1usize..60) {
            let senders: Vec<FilterExpr> = (0..count)
                .map(|index| {
                    FilterExpr::Atom(FilterAtom::From(format!(
                        "sender-{index:03}@subdomain-example.org"
                    )))
                })
                .collect();
            let rule = RuleSpec {
                id: "prop_or".to_owned(),
                description: String::new(),
                accounts: AccountScope::All,
                expr: FilterExpr::Or(senders),
                exclude_rules: vec![],
                action: FilterAction {
                    add_labels: vec![LabelName::parse("kind/notification").unwrap()],
                    ..FilterAction::default()
                },
                untestable_offline: false,
            };
            let profile = test_profile(vec![rule]);
            let account = AccountId::parse("main").unwrap();
            let plan = compile_account_filters(&profile, &account).unwrap();
            prop_assert!(
                plan.filters
                    .iter()
                    .all(|filter| filter.criteria.combined_char_len() <= GMAIL_MAX_QUERY_CHARS)
            );
        }
    }
}
