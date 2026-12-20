//! AST normalization, `exclude_rules` DAG expansion, and Gmail query syntax linting.

use std::collections::BTreeMap;

use crate::domain::{
    AccountId, AccountScope, DomainError, FilterAction, FilterAtom, FilterExpr,
    GMAIL_MAX_TOKEN_CHARS, RuleSpec,
};

const MAX_EXPANDED_ATOMS: usize = 512;

const MISTYPED_OPERATORS: [(&str, &str); 4] = [
    ("title:", "subject:"),
    ("sender:", "from:"),
    ("folder:", "label:"),
    ("body:", "(remove operator; bare terms search body)"),
];

/// Validated, normalized Layer 1 rule with `exclude_rules` expanded into the expression tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimplifiedRule {
    /// Stable rule identifier.
    pub id: String,
    /// Target accounts within the profile.
    pub accounts: AccountScope,
    /// Simplified boolean filter expression.
    pub expr: FilterExpr,
    /// Declarative actions for this rule.
    pub action: FilterAction,
    /// Whether the rule contains `RawQuery` and cannot be evaluated offline.
    pub untestable_offline: bool,
}

/// Simplifies all rules in `rules`, validating `exclude_rules` acyclicity, atom token limits,
/// and common Gmail query pitfalls.
///
/// # Errors
///
/// Returns [`DomainError`] if `exclude_rules` references an unknown rule, creates a cycle,
/// negates a `RawQuery` rule, exceeds the expanded-atom budget, or violates token/quoting lints.
pub fn simplify_rules(rules: &[RuleSpec]) -> Result<Vec<SimplifiedRule>, DomainError> {
    simplify_rules_scoped(rules, None)
}

/// Simplifies rules applicable to `account`, skipping `exclude_rules` targets that do not apply to
/// `account` while still validating all exclusion references and cycles globally.
///
/// # Errors
///
/// Returns [`DomainError`] if any exclusion reference is invalid, cyclic, negates `raw_query`,
/// exceeds the expanded-atom budget, or violates token/quoting lints.
pub fn simplify_rules_for_account(
    rules: &[RuleSpec],
    account: &AccountId,
) -> Result<Vec<SimplifiedRule>, DomainError> {
    simplify_rules_scoped(rules, Some(account))
}

/// Normalizes a single [`FilterExpr`] via bottom-up flattening, double-negation elimination,
/// deduplication, and deterministic sorting.
#[must_use]
pub fn normalize_expr(expr: FilterExpr) -> FilterExpr {
    normalize_once(expr)
}

fn simplify_rules_scoped(
    rules: &[RuleSpec],
    account: Option<&AccountId>,
) -> Result<Vec<SimplifiedRule>, DomainError> {
    let by_id: BTreeMap<&str, &RuleSpec> =
        rules.iter().map(|rule| (rule.id.as_str(), rule)).collect();
    let mut cache: BTreeMap<&str, FilterExpr> = BTreeMap::new();
    let mut visiting: BTreeMap<&str, bool> = BTreeMap::new();

    let mut output = Vec::with_capacity(rules.len());
    for rule in rules {
        if let Some(target_account) = account
            && !rule.accounts.matches(target_account)
        {
            continue;
        }
        let expanded = expand_rule_expr(rule, &by_id, account, &mut visiting, &mut cache)?;
        let normalized = normalize_expr(expanded);
        validate_expr_lints(&rule.id, &normalized)?;
        if normalized.atom_count() > MAX_EXPANDED_ATOMS {
            return Err(DomainError::QueryLimitExceeded {
                rule_id: rule.id.clone(),
                reason: format!(
                    "expanded expression has {} atoms (max {MAX_EXPANDED_ATOMS}); reduce `exclude_rules` chaining",
                    normalized.atom_count()
                ),
            });
        }
        output.push(SimplifiedRule {
            id: rule.id.clone(),
            accounts: rule.accounts.clone(),
            expr: normalized,
            action: rule.action.clone(),
            untestable_offline: rule.untestable_offline,
        });
    }
    Ok(output)
}

fn expand_rule_expr<'a>(
    rule: &'a RuleSpec,
    by_id: &BTreeMap<&'a str, &'a RuleSpec>,
    account: Option<&AccountId>,
    visiting: &mut BTreeMap<&'a str, bool>,
    cache: &mut BTreeMap<&'a str, FilterExpr>,
) -> Result<FilterExpr, DomainError> {
    if let Some(cached) = cache.get(rule.id.as_str()) {
        return Ok(cached.clone());
    }
    if visiting.get(rule.id.as_str()).copied().unwrap_or(false) {
        return Err(DomainError::RuleExclusion {
            rule_id: rule.id.clone(),
            reason: "cycle detected in `exclude_rules`".to_owned(),
        });
    }
    visiting.insert(rule.id.as_str(), true);

    let mut running_atoms = rule.expr.atom_count();
    if running_atoms > MAX_EXPANDED_ATOMS {
        return Err(DomainError::QueryLimitExceeded {
            rule_id: rule.id.clone(),
            reason: format!(
                "expanded expression has {running_atoms} atoms (max {MAX_EXPANDED_ATOMS}); reduce `exclude_rules` chaining"
            ),
        });
    }
    let mut conjuncts = vec![rule.expr.clone()];
    for excluded_id in &rule.exclude_rules {
        let target =
            by_id
                .get(excluded_id.as_str())
                .copied()
                .ok_or_else(|| DomainError::RuleExclusion {
                    rule_id: rule.id.clone(),
                    reason: format!("references unknown excluded rule `{excluded_id}`"),
                })?;
        let target_expr = expand_rule_expr(target, by_id, account, visiting, cache)?;
        if target_expr.contains_raw_query() {
            return Err(DomainError::RuleExclusion {
                rule_id: rule.id.clone(),
                reason: format!(
                    "cannot exclude rule `{excluded_id}` because it contains `raw_query`"
                ),
            });
        }
        if let Some(target_account) = account
            && !target.accounts.matches(target_account)
        {
            continue;
        }
        running_atoms = running_atoms.saturating_add(target_expr.atom_count());
        if running_atoms > MAX_EXPANDED_ATOMS {
            return Err(DomainError::QueryLimitExceeded {
                rule_id: rule.id.clone(),
                reason: format!(
                    "expanded expression exceeds {MAX_EXPANDED_ATOMS} atoms while expanding `exclude_rules` (`{excluded_id}`)"
                ),
            });
        }
        conjuncts.push(FilterExpr::Not(Box::new(target_expr)));
    }

    visiting.insert(rule.id.as_str(), false);
    let combined = if conjuncts.len() == 1 {
        conjuncts.swap_remove(0)
    } else {
        FilterExpr::And(conjuncts)
    };
    cache.insert(rule.id.as_str(), combined.clone());
    Ok(combined)
}

fn normalize_once(expr: FilterExpr) -> FilterExpr {
    match expr {
        FilterExpr::Atom(atom) => FilterExpr::Atom(atom),
        FilterExpr::Not(inner) => match normalize_once(*inner) {
            FilterExpr::Not(double_inner) => *double_inner,
            other => FilterExpr::Not(Box::new(other)),
        },
        FilterExpr::And(children) => normalize_nary(children, true),
        FilterExpr::Or(children) => normalize_nary(children, false),
    }
}

fn normalize_nary(children: Vec<FilterExpr>, is_and: bool) -> FilterExpr {
    let mut flattened = Vec::with_capacity(children.len());
    for child in children {
        let normalized = normalize_once(child);
        match (is_and, normalized) {
            (true, FilterExpr::And(nested)) | (false, FilterExpr::Or(nested)) => {
                flattened.extend(nested);
            }
            (_, other) => flattened.push(other),
        }
    }
    if is_and {
        flattened = coalesce_negated_field_terms(flattened);
    }
    flattened.sort();
    flattened.dedup();
    if flattened.len() == 1 {
        return flattened.swap_remove(0);
    }
    if is_and {
        FilterExpr::And(flattened)
    } else {
        FilterExpr::Or(flattened)
    }
}

fn coalesce_negated_field_terms(children: Vec<FilterExpr>) -> Vec<FilterExpr> {
    let mut grouped: BTreeMap<NegatedFieldKind, Vec<FilterAtom>> = BTreeMap::new();
    let mut others = Vec::with_capacity(children.len());
    for child in children {
        if let Some(group) = extract_negated_homogeneous_atoms(&child) {
            grouped.entry(group.kind).or_default().extend(group.atoms);
        } else {
            others.push(child);
        }
    }
    for mut atoms in grouped.into_values() {
        atoms.sort();
        atoms.dedup();
        let inner = if atoms.len() == 1 {
            FilterExpr::Atom(atoms.swap_remove(0))
        } else {
            FilterExpr::Or(atoms.into_iter().map(FilterExpr::Atom).collect())
        };
        others.push(FilterExpr::Not(Box::new(inner)));
    }
    others
}

struct NegatedFieldGroup {
    kind: NegatedFieldKind,
    atoms: Vec<FilterAtom>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NegatedFieldKind {
    From,
    To,
    Cc,
    Subject,
    List,
}

fn extract_negated_homogeneous_atoms(expr: &FilterExpr) -> Option<NegatedFieldGroup> {
    let FilterExpr::Not(inner) = expr else {
        return None;
    };
    match inner.as_ref() {
        FilterExpr::Atom(atom) => atom_negated_field_kind(atom).map(|kind| NegatedFieldGroup {
            kind,
            atoms: vec![atom.clone()],
        }),
        FilterExpr::Or(items) if !items.is_empty() => {
            let mut expected_kind = None;
            let mut atoms = Vec::with_capacity(items.len());
            for item in items {
                let FilterExpr::Atom(atom) = item else {
                    return None;
                };
                let kind = atom_negated_field_kind(atom)?;
                if let Some(first_kind) = expected_kind {
                    if kind != first_kind {
                        return None;
                    }
                } else {
                    expected_kind = Some(kind);
                }
                atoms.push(atom.clone());
            }
            expected_kind.map(|kind| NegatedFieldGroup { kind, atoms })
        }
        _ => None,
    }
}

const fn atom_negated_field_kind(atom: &FilterAtom) -> Option<NegatedFieldKind> {
    match atom {
        FilterAtom::From(_) => Some(NegatedFieldKind::From),
        FilterAtom::To(_) => Some(NegatedFieldKind::To),
        FilterAtom::Cc(_) => Some(NegatedFieldKind::Cc),
        FilterAtom::Subject(_) => Some(NegatedFieldKind::Subject),
        FilterAtom::List(_) => Some(NegatedFieldKind::List),
        _ => None,
    }
}

fn validate_expr_lints(rule_id: &str, expr: &FilterExpr) -> Result<(), DomainError> {
    match expr {
        FilterExpr::Atom(atom) => validate_atom_lints(rule_id, atom),
        FilterExpr::Not(inner) => {
            if matches!(inner.as_ref(), FilterExpr::Atom(FilterAtom::ExcludeChats)) {
                return Err(DomainError::InvalidConfig(format!(
                    "rule `{rule_id}` cannot negate `exclude_chats`"
                )));
            }
            validate_expr_lints(rule_id, inner)
        }
        FilterExpr::And(items) | FilterExpr::Or(items) => {
            if items.is_empty() {
                return Err(DomainError::InvalidConfig(format!(
                    "rule `{rule_id}` contains an empty boolean combinator"
                )));
            }
            for item in items {
                validate_expr_lints(rule_id, item)?;
            }
            Ok(())
        }
    }
}

fn validate_atom_lints(rule_id: &str, atom: &FilterAtom) -> Result<(), DomainError> {
    match atom {
        FilterAtom::From(value)
        | FilterAtom::To(value)
        | FilterAtom::Cc(value)
        | FilterAtom::Subject(value)
        | FilterAtom::List(value)
        | FilterAtom::HasWords(value) => validate_structured_value(rule_id, value),
        FilterAtom::RawQuery(query) => validate_raw_query_lints(rule_id, query),
        FilterAtom::CalendarNotification(_)
        | FilterAtom::Category(_)
        | FilterAtom::HasAttachment
        | FilterAtom::ExcludeChats
        | FilterAtom::Size { .. } => Ok(()),
    }
}

fn validate_structured_value(rule_id: &str, value: &str) -> Result<(), DomainError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(DomainError::InvalidConfig(format!(
            "rule `{rule_id}` contains an empty match value"
        )));
    }
    if value != trimmed || value.chars().any(char::is_control) {
        return Err(DomainError::InvalidConfig(format!(
            "rule `{rule_id}` contains leading/trailing whitespace or control characters in `{trimmed}`"
        )));
    }
    if trimmed.contains('"') {
        return Err(DomainError::InvalidConfig(format!(
            "rule `{rule_id}` contains `\"` in `{trimmed}`; Gmail cannot escape quotes inside filter values"
        )));
    }
    if trimmed.contains('|') {
        return Err(DomainError::InvalidConfig(format!(
            "rule `{rule_id}` contains `|` in `{trimmed}`; use a TOML array or `or = [...]` instead of pipe syntax"
        )));
    }
    if trimmed.chars().count() > GMAIL_MAX_TOKEN_CHARS {
        return Err(DomainError::QueryLimitExceeded {
            rule_id: rule_id.to_owned(),
            reason: format!(
                "single match token `{trimmed}` has {} chars (max {GMAIL_MAX_TOKEN_CHARS})",
                trimmed.chars().count()
            ),
        });
    }
    Ok(())
}

fn validate_raw_query_lints(rule_id: &str, query: &str) -> Result<(), DomainError> {
    if query.trim().is_empty() {
        return Err(DomainError::InvalidConfig(format!(
            "rule `{rule_id}` contains an empty `raw_query`"
        )));
    }
    let lower = query.to_ascii_lowercase();
    for (mistyped, replacement) in MISTYPED_OPERATORS {
        if has_operator_token(&lower, mistyped) {
            return Err(DomainError::InvalidConfig(format!(
                "rule `{rule_id}` uses invalid Gmail operator `{mistyped}` in raw_query; use `{replacement}`"
            )));
        }
    }
    if has_quoted_pipe(query) {
        return Err(DomainError::InvalidConfig(format!(
            "rule `{rule_id}` places `|` inside quotes in raw_query `{query}`; Gmail treats quoted `|` literally"
        )));
    }
    Ok(())
}

fn has_operator_token(lower_query: &str, operator: &str) -> bool {
    let mut search_start = 0usize;
    while let Some(offset) = lower_query[search_start..].find(operator) {
        let position = search_start + offset;
        let boundary_before = position == 0
            || matches!(
                lower_query.as_bytes()[position - 1],
                b' ' | b'\t' | b'(' | b'{' | b'-'
            );
        if boundary_before {
            return true;
        }
        search_start = position + operator.len();
    }
    false
}

fn has_quoted_pipe(query: &str) -> bool {
    let mut in_quotes = false;
    for character in query.chars() {
        if character == '"' {
            in_quotes = !in_quotes;
        } else if in_quotes && character == '|' {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rule(id: &str, expr: FilterExpr, exclude_rules: Vec<&str>) -> RuleSpec {
        RuleSpec {
            id: id.to_owned(),
            description: String::new(),
            accounts: AccountScope::All,
            expr,
            exclude_rules: exclude_rules.into_iter().map(str::to_owned).collect(),
            action: FilterAction::default(),
            untestable_offline: false,
        }
    }

    #[test]
    fn expands_acyclic_exclude_rules_and_eliminates_double_negation() {
        let base = make_rule(
            "alerts",
            FilterExpr::Atom(FilterAtom::From("security@example.com".to_owned())),
            vec![],
        );
        let broad = make_rule(
            "all_example",
            FilterExpr::Not(Box::new(FilterExpr::Not(Box::new(FilterExpr::Atom(
                FilterAtom::From("@example.com".to_owned()),
            ))))),
            vec!["alerts"],
        );
        let simplified = simplify_rules(&[base, broad]).unwrap();
        assert_eq!(simplified.len(), 2);
        assert_eq!(
            simplified[1].expr,
            FilterExpr::And(vec![
                FilterExpr::Atom(FilterAtom::From("@example.com".to_owned())),
                FilterExpr::Not(Box::new(FilterExpr::Atom(FilterAtom::From(
                    "security@example.com".to_owned()
                )))),
            ])
        );
    }

    #[test]
    fn rejects_exclude_rule_cycles() {
        let first = make_rule(
            "first",
            FilterExpr::Atom(FilterAtom::From("a@example.com".to_owned())),
            vec!["second"],
        );
        let second = make_rule(
            "second",
            FilterExpr::Atom(FilterAtom::From("b@example.com".to_owned())),
            vec!["first"],
        );
        assert!(matches!(
            simplify_rules(&[first, second]),
            Err(DomainError::RuleExclusion { .. })
        ));
    }

    #[test]
    fn rejects_excluding_raw_query_rules() {
        let mut raw_rule = make_rule(
            "raw",
            FilterExpr::Atom(FilterAtom::RawQuery("filename:invite.ics".to_owned())),
            vec![],
        );
        raw_rule.untestable_offline = true;
        let dependent = make_rule(
            "dep",
            FilterExpr::Atom(FilterAtom::From("cal@example.com".to_owned())),
            vec!["raw"],
        );
        assert!(matches!(
            simplify_rules(&[raw_rule, dependent]),
            Err(DomainError::RuleExclusion { .. })
        ));
    }

    #[test]
    fn rejects_quoted_pipe_in_raw_query() {
        let mut bad_pipe = make_rule(
            "pipe",
            FilterExpr::Atom(FilterAtom::RawQuery("subject:\"foo|bar\"".to_owned())),
            vec![],
        );
        bad_pipe.untestable_offline = true;
        assert!(simplify_rules(&[bad_pipe]).is_err());
    }

    #[test]
    fn rejects_mistyped_operators_in_raw_query() {
        let mut bad_operator = make_rule(
            "op",
            FilterExpr::Atom(FilterAtom::RawQuery("title:invoice".to_owned())),
            vec![],
        );
        bad_operator.untestable_offline = true;
        assert!(simplify_rules(&[bad_operator]).is_err());
    }

    #[test]
    fn coalesces_negated_same_field_exclusions_via_de_morgan() {
        let normalized = normalize_expr(FilterExpr::And(vec![
            FilterExpr::Atom(FilterAtom::List("team.example.com".to_owned())),
            FilterExpr::Not(Box::new(FilterExpr::Atom(FilterAtom::From(
                "alerts@example.com".to_owned(),
            )))),
            FilterExpr::Not(Box::new(FilterExpr::Or(vec![
                FilterExpr::Atom(FilterAtom::From("bot-a@example.com".to_owned())),
                FilterExpr::Atom(FilterAtom::From("bot-b@example.com".to_owned())),
            ]))),
        ]));

        let FilterExpr::And(parts) = normalized else {
            panic!("expected And");
        };
        assert_eq!(parts.len(), 2);
        assert!(matches!(
            &parts[1],
            FilterExpr::Not(inner) if matches!(inner.as_ref(), FilterExpr::Or(items) if items.len() == 3)
        ));
    }
}
